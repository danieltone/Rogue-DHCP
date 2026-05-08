#!/usr/bin/env python3
"""
dhcp_monitor.py — Discover and monitor DHCP servers on all active network
interfaces using nmap's broadcast-dhcp-discover script.

Features:
  • Auto-detects all active (UP) non-loopback interfaces
  • Runs nmap --script broadcast-dhcp-discover -e <iface> on each interface
  • Optional --anticipated flag: flags any unexpected DHCP server as ROGUE
    Supports exact IPs (192.168.1.1) and octet wildcards (192.168.1.x)
  • Web dashboard  (--host / --port, default http://0.0.0.0:8080)
  • Repeats every --interval minutes (default: 10)
  • Writes daily log files; purges logs older than --retention days (default: 7)

Requirements:
  sudo apt install nmap
  pip3 install flask          # only needed for the web dashboard

Usage:
  sudo python3 dhcp_monitor.py
  sudo python3 dhcp_monitor.py --anticipated 192.168.1.1
  sudo python3 dhcp_monitor.py --anticipated 192.168.1.x --interval 5
  sudo python3 dhcp_monitor.py --host 0.0.0.0 --port 8080
  sudo python3 dhcp_monitor.py --once --interfaces eth0 wlan0
  sudo python3 dhcp_monitor.py --no-web
"""

import argparse
import ipaddress
import logging
import os
import re
import json
import shutil
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime, timedelta
from pathlib import Path

try:
    from flask import Flask, Response, jsonify, request
    _FLASK_AVAILABLE = True
except ImportError:
    _FLASK_AVAILABLE = False


# ---------------------------------------------------------------------------
# Dependency helpers
# ---------------------------------------------------------------------------

def _prompt_install(question: str, install_cmd: list[str]) -> bool:
    """
    Ask the user yes/no. If yes, run install_cmd and return True on success.
    Returns False if the user declines or the install fails.
    """
    try:
        answer = input(f"{question} [y/N] ").strip().lower()
    except (EOFError, KeyboardInterrupt):
        print()
        return False
    if answer not in ("y", "yes"):
        return False
    print(f"Running: {' '.join(install_cmd)}")
    try:
        result = subprocess.run(install_cmd, check=True)
        return result.returncode == 0
    except (subprocess.CalledProcessError, FileNotFoundError) as exc:
        print(f"[ERROR] Installation failed: {exc}", file=sys.stderr)
        return False


def check_dependencies(need_web: bool) -> None:
    """
    Check that nmap (required) and flask (optional, only when web dashboard is
    enabled) are available. Offer to install any that are missing.
    """
    global _FLASK_AVAILABLE
    # ── nmap ────────────────────────────────────────────────────────────────
    if not shutil.which("nmap"):
        print(
            "\n[!] nmap is not installed — it is required to run DHCP discovery.",
            file=sys.stderr,
        )
        installed = _prompt_install(
            "    Install nmap now? (sudo apt install nmap)",
            ["sudo", "apt", "install", "-y", "nmap"],
        )
        if not installed:
            print(
                "[ERROR] nmap must be installed to continue. Exiting.",
                file=sys.stderr,
            )
            sys.exit(1)
        # Verify the install succeeded
        if not shutil.which("nmap"):
            print("[ERROR] nmap still not found after install attempt. Exiting.", file=sys.stderr)
            sys.exit(1)
        print("[OK] nmap installed successfully.")

    # ── flask ───────────────────────────────────────────────────────────────
    if need_web and not _FLASK_AVAILABLE:
        print(
            "\n[!] Flask is not installed — it is required for the web dashboard.",
            file=sys.stderr,
        )
        installed = _prompt_install(
            "    Install Flask now? (pip3 install flask)",
            [sys.executable, "-m", "pip", "install", "flask"],
        )
        if installed:
            # Attempt a live import after installation so the current process
            # can use flask without a restart.
            try:
                from flask import Flask, Response, jsonify, request  # noqa: F401
                _FLASK_AVAILABLE = True
                print("[OK] Flask installed and loaded successfully.")
            except ImportError:
                print(
                    "[WARNING] Flask was installed but could not be imported yet. "
                    "Please restart the script.",
                    file=sys.stderr,
                )
        else:
            print(
                "[WARNING] Flask not installed — the web dashboard will be disabled. "
                "Run: pip3 install flask",
                file=sys.stderr,
            )


# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

DEFAULT_LOG_DIR = Path("/var/log/dhcp_monitor")
DEFAULT_RETENTION_DAYS = 7
DEFAULT_INTERVAL_MINUTES = 10
DEFAULT_WEB_HOST = "0.0.0.0"
DEFAULT_WEB_PORT = 8080

# How long to wait before re-alerting on the same (unchanged) rogue server
ROGUE_REMINDER_INTERVAL_SEC = 6 * 3600  # 6 hours

# ---------------------------------------------------------------------------
# Telegram credentials — REPLACE THESE WITH YOUR OWN before running.
#
# How to get them:
#   1. Open Telegram and message @BotFather
#   2. Send /newbot and follow prompts → you will receive a BOT_TOKEN
#   3. Start a chat with your new bot, then open:
#        https://api.telegram.org/bot<BOT_TOKEN>/getUpdates
#      Find the "id" field inside "chat" — that is your CHAT_ID
#   4. Paste both values below.
#
# Leaving either value as an empty string ("") silently disables all alerts.
# ---------------------------------------------------------------------------
TELEGRAM_TOKEN = ""       # e.g. "123456789:AAFxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"
TELEGRAM_CHAT_ID = ""     # e.g. "987654321"


# ---------------------------------------------------------------------------
# Shared state (thread-safe, consumed by web dashboard)
# ---------------------------------------------------------------------------

_state: dict = {
    "last_scan": None,
    "scanning": False,
    "interfaces_scanned": [],
    "anticipated": None,
    "learned_server": None,
    "total_servers": 0,
    "rogue_count": 0,
    "results": [],
    "history": [],
    "telegram_enabled": False,
}
_state_lock = threading.Lock()
_scan_now_event = threading.Event()

# Tracks the last Telegram alert timestamp for each (iface, server_ip) rogue pair.
# Keyed by (interface, server_ip) -> time.time() of last alert sent.
_rogue_alert_times: dict[tuple, float] = {}


# ---------------------------------------------------------------------------
# Telegram notifications
# ---------------------------------------------------------------------------

def send_telegram(message: str) -> None:
    """Send a message via the Telegram Bot API. Fails silently if unreachable."""
    with _state_lock:
        enabled = _state["telegram_enabled"]
    if not enabled:
        return
    if not TELEGRAM_TOKEN or not TELEGRAM_CHAT_ID:
        return
    url = f"https://api.telegram.org/bot{TELEGRAM_TOKEN}/sendMessage"
    payload = json.dumps({"chat_id": TELEGRAM_CHAT_ID, "text": message}).encode()
    req = urllib.request.Request(
        url,
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=10):
            pass
    except Exception as exc:
        try:
            _log("warning", f"Telegram notification failed: {exc}")
        except Exception:
            print(f"[WARNING] Telegram notification failed: {exc}", file=sys.stderr)


# ---------------------------------------------------------------------------
# Logging helpers
# ---------------------------------------------------------------------------

# Module-level logger instances (console always present; file updated per-cycle)
_console_log: logging.Logger = logging.getLogger("dhcp_monitor.console")
_file_log: logging.Logger = logging.getLogger("dhcp_monitor.file")
_current_file_handler: logging.FileHandler | None = None


def _init_console_logger() -> None:
    if not _console_log.handlers:
        h = logging.StreamHandler(sys.stdout)
        h.setFormatter(
            logging.Formatter(
                "%(asctime)s [%(levelname)s] %(message)s",
                datefmt="%Y-%m-%d %H:%M:%S",
            )
        )
        _console_log.addHandler(h)
        _console_log.setLevel(logging.DEBUG)
        _console_log.propagate = False


def _refresh_file_logger(log_dir: Path) -> None:
    """Point the file logger at today's log file (rotates at midnight)."""
    global _current_file_handler
    log_dir.mkdir(parents=True, exist_ok=True)
    log_path = log_dir / f"dhcp_monitor_{datetime.now().strftime('%Y-%m-%d')}.log"

    # Only swap the handler when the date rolls over (or on first call)
    if _current_file_handler is not None:
        current_path = Path(_current_file_handler.baseFilename)
        if current_path == log_path:
            return  # still the same day; nothing to do
        _file_log.removeHandler(_current_file_handler)
        _current_file_handler.close()

    h = logging.FileHandler(log_path)
    h.setFormatter(
        logging.Formatter(
            "%(asctime)s [%(levelname)s] %(message)s",
            datefmt="%Y-%m-%d %H:%M:%S",
        )
    )
    _file_log.addHandler(h)
    _file_log.setLevel(logging.DEBUG)
    _file_log.propagate = False
    _current_file_handler = h


def _log(level: str, msg: str) -> None:
    """Write a message to both the console and the file logger."""
    getattr(_console_log, level)(msg)
    getattr(_file_log, level)(msg)


def _read_recent_log_lines(log_dir: Path, n: int = 200) -> list[str]:
    """Return up to n recent lines from today's log file."""
    log_path = log_dir / f"dhcp_monitor_{datetime.now().strftime('%Y-%m-%d')}.log"
    if not log_path.exists():
        return []
    try:
        with open(log_path) as fh:
            lines = fh.readlines()
        return [line.rstrip() for line in lines[-n:]]
    except OSError:
        return []


# ---------------------------------------------------------------------------
# Interface discovery
# ---------------------------------------------------------------------------

def get_active_interfaces() -> list[str]:
    """Return names of active (UP) non-loopback network interfaces."""
    # Primary: `ip -o link show up`
    try:
        out = subprocess.check_output(
            ["ip", "-o", "link", "show", "up"],
            text=True,
            stderr=subprocess.DEVNULL,
        )
        ifaces: list[str] = []
        for line in out.splitlines():
            parts = line.split()
            if len(parts) >= 2:
                # Strip trailing colon and any @parent suffix (for VLANs)
                name = parts[1].rstrip(":").split("@")[0]
                if name and name != "lo":
                    ifaces.append(name)
        return ifaces
    except (subprocess.CalledProcessError, FileNotFoundError):
        pass

    # Fallback: /proc/net/dev
    try:
        with open("/proc/net/dev") as fh:
            return [
                line.split(":")[0].strip()
                for line in fh.readlines()[2:]
                if line.split(":")[0].strip() not in ("", "lo")
            ]
    except OSError:
        return []


# ---------------------------------------------------------------------------
# nmap DHCP discovery
# ---------------------------------------------------------------------------

def run_nmap_discover(interface: str) -> str:
    """
    Run: nmap --script broadcast-dhcp-discover -e <interface>
    Returns combined stdout+stderr, or empty string on timeout/failure.
    """
    cmd = ["nmap", "--script", "broadcast-dhcp-discover", "-e", interface]
    _log("info", f"  Running: {' '.join(cmd)}")
    try:
        result = subprocess.run(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=30,
        )
        return result.stdout + result.stderr
    except subprocess.TimeoutExpired:
        _log("warning", f"  nmap timed out on interface {interface}")
    except FileNotFoundError:
        _log("error", "nmap not found (was it removed after startup?). Install: sudo apt install nmap")
        sys.exit(1)
    return ""


# ---------------------------------------------------------------------------
# Output parsing
# ---------------------------------------------------------------------------

# Field patterns applied to each stripped output line
_FIELD_PATTERNS: list[tuple[str, re.Pattern]] = [
    ("offered_ip",  re.compile(r"^IP Offered:\s+(\d+\.\d+\.\d+\.\d+)", re.I)),
    ("server_ip",   re.compile(r"^Server Identifier:\s+(\d+\.\d+\.\d+\.\d+)", re.I)),
    ("router",      re.compile(r"^Router:\s+([\d.,\s]+)", re.I)),
    ("subnet",      re.compile(r"^Subnet Mask:\s+(\d+\.\d+\.\d+\.\d+)", re.I)),
    ("dns",         re.compile(r"^Domain Name Server:\s+([\d.,\s]+)", re.I)),
    ("lease_time",  re.compile(r"^IP Address Lease Time:\s+(.+)", re.I)),
    ("msg_type",    re.compile(r"^DHCP Message Type:\s+(.+)", re.I)),
    ("broadcast",   re.compile(r"^Broadcast Address:\s+(\d+\.\d+\.\d+\.\d+)", re.I)),
]

_RESPONSE_RE = re.compile(r"^Response \d+ of \d+", re.I)


def parse_dhcp_responses(nmap_output: str) -> list[dict]:
    """
    Parse nmap broadcast-dhcp-discover output into a list of response dicts.

    nmap uses this format for each DHCP offer received:

        | broadcast-dhcp-discover:
        |   Response 1 of 1:
        |     IP Offered: 192.168.1.100
        |     DHCP Message Type: DHCPOFFER
        |     Server Identifier: 192.168.1.1
        |     IP Address Lease Time: 1 day, 0:00:00
        |     Subnet Mask: 255.255.255.0
        |     Router: 192.168.1.1
        |     Domain Name Server: 8.8.8.8
        |_    Broadcast Address: 192.168.1.255
    """
    responses: list[dict] = []
    current: dict | None = None

    for raw in nmap_output.splitlines():
        # Remove nmap pipe/underscore decorations e.g. "|   ", "|_  "
        line = raw.strip().lstrip("|_").strip()

        if _RESPONSE_RE.match(line):
            if current is not None:
                responses.append(current)
            current = {}
            continue

        if current is None:
            continue

        for key, pattern in _FIELD_PATTERNS:
            m = pattern.match(line)
            if m:
                current[key] = m.group(1).strip()
                break

    if current is not None:
        responses.append(current)

    return responses


# ---------------------------------------------------------------------------
# Rogue / anticipated detection
# ---------------------------------------------------------------------------

def build_anticipated_regex(pattern: str) -> re.Pattern:
    """
    Compile an IP match pattern.

    Supported forms:
      192.168.1.1    — exact match
      192.168.1.x    — any last octet  (i.e. 192.168.1.0–192.168.1.255)
      192.168.1.*    — same as above
    """
    escaped = re.escape(pattern)
    # Replace escaped wildcard tokens with a digit-octet pattern
    regex_str = (
        escaped
        .replace(r"\.x", r"\.\d{1,3}")
        .replace(r"\.\*", r"\.\d{1,3}")
    )
    return re.compile(f"^{regex_str}$")


def is_anticipated(server_ip: str, anticipated_re: re.Pattern) -> bool:
    return bool(anticipated_re.match(server_ip))


# ---------------------------------------------------------------------------
# Single scan cycle
# ---------------------------------------------------------------------------

def _fmt(iface: str, label: str, value: str) -> str:
    return f"  [{iface}]   {label:<14}: {value}"


def scan_all_interfaces(
    interfaces: list[str],
    anticipated_re: re.Pattern | None,
    anticipated_raw: str | None,
    log_dir: Path,
) -> None:
    sep = "=" * 64
    _log("info", sep)
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    _log("info", f"DHCP scan at {now_str}")
    _log("info", f"Interfaces : {', '.join(interfaces) if interfaces else 'none found'}")
    if anticipated_raw:
        _log("info", f"Anticipated: {anticipated_raw}")
    _log("info", sep)

    with _state_lock:
        _state["scanning"] = True
        _state["last_scan"] = now_str
        _state["interfaces_scanned"] = list(interfaces)
        _state["results"] = []
        _state["total_servers"] = 0
        _state["rogue_count"] = 0

    if not interfaces:
        _log("warning", "No active network interfaces found — nothing to scan.")
        with _state_lock:
            _state["scanning"] = False
        return

    scan_results: list[dict] = []
    total_servers = 0
    rogue_count = 0

    for iface in interfaces:
        _log("info", f"[{iface}] Scanning for DHCP servers...")
        output = run_nmap_discover(iface)
        responses = parse_dhcp_responses(output)

        if not responses:
            _log("info", f"  [{iface}] No DHCP server responded.")
            continue

        for resp in responses:
            total_servers += 1
            server_ip = resp.get("server_ip", "unknown")

            _log("info", f"  [{iface}] ── DHCP Server Found ───────────────────")
            _log("info", _fmt(iface, "Server IP", server_ip))
            for field, label in [
                ("offered_ip", "Offered IP"),
                ("router",     "Router"),
                ("subnet",     "Subnet Mask"),
                ("dns",        "DNS Servers"),
                ("lease_time", "Lease Time"),
                ("msg_type",   "Msg Type"),
                ("broadcast",  "Broadcast"),
            ]:
                if field in resp:
                    _log("info", _fmt(iface, label, resp[field]))

            status = "unknown"
            if anticipated_re is not None:
                # ── --anticipated was specified ──────────────────────────────
                if is_anticipated(server_ip, anticipated_re):
                    status = "ok"
                    _log(
                        "info",
                        f"  [{iface}]   Status        : [OK] Matches anticipated server ({anticipated_raw})",
                    )
                else:
                    status = "rogue"
                    rogue_count += 1
                    _log(
                        "warning",
                        f"  [{iface}]   Status        : [!!! ROGUE DHCP SERVER !!!]"
                        f" {server_ip} does NOT match anticipated {anticipated_raw}",
                    )
                    _alert_key = (iface, server_ip)
                    _now_ts = time.time()
                    _last_alert = _rogue_alert_times.get(_alert_key)
                    if _last_alert is None or (_now_ts - _last_alert) >= ROGUE_REMINDER_INTERVAL_SEC:
                        _prefix = "\u2757 NEW" if _last_alert is None else "\U0001f514 REMINDER"
                        send_telegram(
                            f"\u26a0\ufe0f {_prefix}: ROGUE DHCP SERVER DETECTED\n"
                            f"  Interface : {iface}\n"
                            f"  Rogue IP  : {server_ip}\n"
                            f"  Offered IP: {resp.get('offered_ip', 'n/a')}\n"
                            f"  Router    : {resp.get('router', 'n/a')}\n"
                            f"  Expected  : {anticipated_raw}\n"
                            f"  Time      : {now_str}"
                        )
                        _rogue_alert_times[_alert_key] = _now_ts
            else:
                # ── Auto-learn mode: no --anticipated given ──────────────────
                with _state_lock:
                    learned = _state["learned_server"]
                if learned is None:
                    # First server ever seen — register it as legitimate
                    with _state_lock:
                        _state["learned_server"] = server_ip
                    learned = server_ip
                    status = "ok"
                    _log(
                        "info",
                        f"  [{iface}]   Status        : [LEARNED] {server_ip} registered as legitimate DHCP server",
                    )
                elif server_ip == learned:
                    status = "ok"
                    _log(
                        "info",
                        f"  [{iface}]   Status        : [OK] Matches learned server ({learned})",
                    )
                else:
                    status = "rogue"
                    rogue_count += 1
                    _log(
                        "warning",
                        f"  [{iface}]   Status        : [!!! ROGUE DHCP SERVER !!!]"
                        f" {server_ip} does NOT match learned server {learned}",
                    )
                    _alert_key = (iface, server_ip)
                    _now_ts = time.time()
                    _last_alert = _rogue_alert_times.get(_alert_key)
                    if _last_alert is None or (_now_ts - _last_alert) >= ROGUE_REMINDER_INTERVAL_SEC:
                        _prefix = "\u2757 NEW" if _last_alert is None else "\U0001f514 REMINDER"
                        send_telegram(
                            f"\u26a0\ufe0f {_prefix}: ROGUE DHCP SERVER DETECTED\n"
                            f"  Interface  : {iface}\n"
                            f"  Rogue IP   : {server_ip}\n"
                            f"  Offered IP : {resp.get('offered_ip', 'n/a')}\n"
                            f"  Router     : {resp.get('router', 'n/a')}\n"
                            f"  Learned OK : {learned}\n"
                            f"  Time       : {now_str}"
                        )
                        _rogue_alert_times[_alert_key] = _now_ts

            scan_results.append({
                "interface":  iface,
                "server_ip":  server_ip,
                "offered_ip": resp.get("offered_ip", ""),
                "router":     resp.get("router", ""),
                "subnet":     resp.get("subnet", ""),
                "dns":        resp.get("dns", ""),
                "lease_time": resp.get("lease_time", ""),
                "msg_type":   resp.get("msg_type", ""),
                "broadcast":  resp.get("broadcast", ""),
                "status":     status,
                "scan_time":  now_str,
            })

    _log(
        "info",
        f"Scan complete — {total_servers} DHCP server(s) found across "
        f"{len(interfaces)} interface(s).",
    )

    with _state_lock:
        _state["scanning"] = False
        _state["results"] = scan_results
        _state["total_servers"] = total_servers
        _state["rogue_count"] = rogue_count
        _state["history"].append({
            "scan_time":     now_str,
            "interfaces":    list(interfaces),
            "total_servers": total_servers,
            "rogue_count":   rogue_count,
        })
        if len(_state["history"]) > 50:
            _state["history"] = _state["history"][-50:]


# ---------------------------------------------------------------------------
# Log maintenance
# ---------------------------------------------------------------------------

def purge_old_logs(log_dir: Path, retention_days: int) -> None:
    """Delete daily log files older than retention_days."""
    cutoff = datetime.now() - timedelta(days=retention_days)
    for f in log_dir.glob("dhcp_monitor_*.log"):
        try:
            date_str = f.stem[len("dhcp_monitor_"):]
            file_date = datetime.strptime(date_str, "%Y-%m-%d")
            if file_date < cutoff:
                f.unlink()
                _log("info", f"Purged old log: {f.name}")
        except (ValueError, OSError) as exc:
            _log("warning", f"Could not process log file {f.name}: {exc}")


# ---------------------------------------------------------------------------
# Web dashboard
# ---------------------------------------------------------------------------

_DASHBOARD_HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width, initial-scale=1"/>
<title>DHCP Monitor</title>
<style>
:root{--bg:#0d1117;--surface:#161b22;--border:#30363d;--text:#c9d1d9;--muted:#8b949e;--green:#3fb950;--red:#f85149;--yellow:#e3b341;--blue:#58a6ff}
*{box-sizing:border-box;margin:0;padding:0}
body{background:var(--bg);color:var(--text);font-family:'Segoe UI',system-ui,monospace;min-height:100vh}
a{color:var(--blue)}
header{background:var(--surface);border-bottom:1px solid var(--border);padding:16px 24px;display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:12px}
header h1{font-size:1.25rem;font-weight:700;display:flex;align-items:center;gap:10px}
.header-right{display:flex;align-items:center;gap:14px;flex-wrap:wrap}
.badge{font-size:.75rem;padding:3px 10px;border-radius:99px;border:1px solid var(--blue);color:var(--blue);background:var(--bg)}
#status-dot{width:10px;height:10px;border-radius:50%;background:var(--green);display:inline-block;flex-shrink:0;transition:background .3s}
#status-dot.scanning{background:var(--yellow);animation:pulse 1s infinite}
@keyframes pulse{0%,100%{opacity:1}50%{opacity:.35}}
button{cursor:pointer;border:1px solid var(--border);border-radius:6px;padding:6px 14px;font-size:.85rem;background:var(--surface);color:var(--text);transition:opacity .15s}
button:hover{opacity:.75}
#btn-scan{background:#238636;color:#fff;border-color:#2ea043}
#btn-scan:disabled{opacity:.4;cursor:not-allowed}
main{max-width:1340px;margin:0 auto;padding:24px}
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(175px,1fr));gap:16px;margin-bottom:28px}
.stat-card{background:var(--surface);border:1px solid var(--border);border-radius:10px;padding:18px 20px}
.stat-card .label{font-size:.73rem;color:var(--muted);text-transform:uppercase;letter-spacing:.07em;margin-bottom:6px}
.stat-card .value{font-size:1.9rem;font-weight:700;line-height:1}
.value.red{color:var(--red)}.value.green{color:var(--green)}.value.blue{color:var(--blue)}
.section{background:var(--surface);border:1px solid var(--border);border-radius:10px;margin-bottom:24px;overflow:hidden}
.section-header{padding:13px 20px;border-bottom:1px solid var(--border);display:flex;align-items:center;justify-content:space-between}
.section-header h2{font-size:.92rem;font-weight:600;letter-spacing:.03em}
.tbl-wrap{overflow-x:auto}
table{width:100%;border-collapse:collapse;font-size:.84rem}
th{text-align:left;padding:10px 14px;color:var(--muted);font-weight:500;border-bottom:1px solid var(--border);white-space:nowrap}
td{padding:10px 14px;border-bottom:1px solid var(--border);vertical-align:top;word-break:break-all}
tr:last-child td{border-bottom:none}
tr:hover td{background:rgba(255,255,255,.02)}
.status{display:inline-flex;align-items:center;gap:5px;padding:2px 10px;border-radius:99px;font-size:.75rem;font-weight:600;white-space:nowrap}
.status.ok{background:rgba(63,185,80,.15);color:var(--green);border:1px solid rgba(63,185,80,.3)}
.status.rogue{background:rgba(248,81,73,.15);color:var(--red);border:1px solid rgba(248,81,73,.3)}
.status.unknown{background:rgba(88,166,255,.1);color:var(--blue);border:1px solid rgba(88,166,255,.25)}
.iface-tag{background:rgba(88,166,255,.1);color:var(--blue);border:1px solid rgba(88,166,255,.25);border-radius:4px;padding:1px 7px;font-size:.8rem;font-family:monospace}
.empty{padding:36px;text-align:center;color:var(--muted);font-size:.9rem}
.log-box{background:var(--bg);padding:14px 16px;font-family:monospace;font-size:.78rem;line-height:1.6;max-height:340px;overflow-y:auto;white-space:pre-wrap;word-break:break-all}
.log-box .w{color:var(--yellow)}.log-box .e{color:var(--red)}
.h-rogue td:nth-child(4){color:var(--red);font-weight:600}
footer{text-align:center;padding:20px;color:var(--muted);font-size:.78rem}
#countdown{font-size:.82rem;color:var(--muted)}
</style>
</head>
<body>
<header>
  <h1>&#x1F4E1; DHCP Monitor</h1>
  <div class="header-right">
    <span id="ant-badge" class="badge" style="display:none"></span>
    <span id="tg-badge" class="badge" style="display:none"></span>
    <span id="countdown"></span>
    <span id="status-dot" title="Idle"></span>
    <button id="btn-scan" onclick="triggerScan()">&#x26A1; Scan Now</button>
  </div>
</header>
<main>
  <div class="stats">
    <div class="stat-card"><div class="label">Interfaces Scanned</div><div class="value blue" id="s-ifaces">&#x2014;</div></div>
    <div class="stat-card"><div class="label">DHCP Servers Found</div><div class="value" id="s-servers">&#x2014;</div></div>
    <div class="stat-card"><div class="label">Rogue Servers</div><div class="value red" id="s-rogue">&#x2014;</div></div>
    <div class="stat-card"><div class="label">Last Scan</div><div style="font-size:1rem;font-weight:600;margin-top:4px" id="s-time">Never</div></div>
  </div>

  <div class="section">
    <div class="section-header">
      <h2>Current Scan Results</h2>
      <span id="res-ts" style="font-size:.78rem;color:var(--muted)"></span>
    </div>
    <div class="tbl-wrap"><table>
      <thead><tr><th>Interface</th><th>Server IP</th><th>Status</th><th>Offered IP</th><th>Router</th><th>Subnet Mask</th><th>DNS</th><th>Lease Time</th><th>Msg Type</th></tr></thead>
      <tbody id="res-body"><tr><td colspan="9" class="empty">No scan data yet. Click "Scan Now" or wait for the next scheduled scan.</td></tr></tbody>
    </table></div>
  </div>

  <div class="section">
    <div class="section-header"><h2>Scan History (last 50)</h2></div>
    <div class="tbl-wrap"><table>
      <thead><tr><th>Scan Time</th><th>Interfaces</th><th>Servers Found</th><th>Rogue</th></tr></thead>
      <tbody id="hist-body"><tr><td colspan="4" class="empty">No history yet.</td></tr></tbody>
    </table></div>
  </div>

  <div class="section">
    <div class="section-header">
      <h2>Today's Log</h2>
      <button onclick="loadLogs()" style="font-size:.78rem;padding:4px 10px">&#x21BA; Refresh</button>
    </div>
    <div class="log-box" id="log-box">Loading&#x2026;</div>
  </div>
</main>
<footer>DHCP Monitor &mdash; auto-refreshes every 30&nbsp;s &mdash; <a href="/api/results" target="_blank">/api/results</a></footer>

<script>
"use strict";
let ticksLeft = 30, timer;

function esc(s){ return String(s||"").replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;"); }

function fmtStatus(s){
  if(s==="ok")    return '<span class="status ok">&#x2714; OK</span>';
  if(s==="rogue") return '<span class="status rogue">&#x26A0; ROGUE</span>';
  return '<span class="status unknown">? No Policy</span>';
}

async function fetchResults(){
  try{
    const d = await (await fetch("/api/results")).json();
    const dot = document.getElementById("status-dot");
    dot.className = d.scanning ? "scanning" : "";
    dot.title = d.scanning ? "Scanning\u2026" : "Idle";
    document.getElementById("btn-scan").disabled = d.scanning;

    const ab = document.getElementById("ant-badge");
    if(d.anticipated){ ab.textContent = "\uD83C\uDFAF Anticipated: "+d.anticipated; ab.style.display=""; }
    else if(d.learned_server){ ab.textContent = "\uD83D\uDCDA Learned: "+d.learned_server; ab.style.display=""; }
    else { ab.style.display="none"; }
    const tgb = document.getElementById("tg-badge");
    if(d.telegram_enabled){
      tgb.textContent = "\uD83D\uDCF2 Telegram ON";
      tgb.style.borderColor="var(--green)"; tgb.style.color="var(--green)";
    } else {
      tgb.textContent = "\uD83D\uDD15 Telegram OFF";
      tgb.style.borderColor="var(--muted)"; tgb.style.color="var(--muted)";
    }
    tgb.style.display="";

    document.getElementById("s-ifaces").textContent  = d.interfaces_scanned.length || "\u2014";
    document.getElementById("s-servers").textContent = d.total_servers ?? "\u2014";
    const re = document.getElementById("s-rogue");
    re.textContent = d.rogue_count ?? "\u2014";
    re.className   = "value " + (d.rogue_count > 0 ? "red" : "green");
    document.getElementById("s-time").textContent = d.last_scan || "Never";
    if(d.last_scan) document.getElementById("res-ts").textContent = "as of "+d.last_scan;

    const rb = document.getElementById("res-body");
    if(!d.results||!d.results.length){
      rb.innerHTML = '<tr><td colspan="9" class="empty">No DHCP servers responded on the last scan.</td></tr>';
    } else {
      rb.innerHTML = d.results.map(r =>
        `<tr>
          <td><span class="iface-tag">${esc(r.interface)}</span></td>
          <td><strong>${esc(r.server_ip)}</strong></td>
          <td>${fmtStatus(r.status)}</td>
          <td>${esc(r.offered_ip)}</td>
          <td>${esc(r.router)}</td>
          <td>${esc(r.subnet)}</td>
          <td>${esc(r.dns)}</td>
          <td>${esc(r.lease_time)}</td>
          <td>${esc(r.msg_type)}</td>
        </tr>`).join("");
    }

    const hb = document.getElementById("hist-body");
    if(!d.history||!d.history.length){
      hb.innerHTML = '<tr><td colspan="4" class="empty">No history yet.</td></tr>';
    } else {
      hb.innerHTML = [...d.history].reverse().map(h =>
        `<tr class="${h.rogue_count>0?"h-rogue":""}">
          <td>${esc(h.scan_time)}</td>
          <td>${esc(h.interfaces.join(", "))}</td>
          <td>${h.total_servers}</td>
          <td>${h.rogue_count>0 ? "\u26A0 "+h.rogue_count : h.rogue_count}</td>
        </tr>`).join("");
    }
  } catch(e){ console.error("fetch results:", e); }
}

async function loadLogs(){
  try{
    const d = await (await fetch("/api/logs")).json();
    const box = document.getElementById("log-box");
    if(!d.lines||!d.lines.length){ box.textContent="(no log entries yet)"; return; }
    box.innerHTML = d.lines.map(l => {
      const cls = l.includes("[WARNING]") ? "w" : l.includes("[ERROR]") ? "e" : "";
      return `<span class="${cls}">${esc(l)}</span>`;
    }).join("\n");
    box.scrollTop = box.scrollHeight;
  } catch(e){ document.getElementById("log-box").textContent="Error loading logs."; }
}

async function triggerScan(){
  document.getElementById("btn-scan").disabled = true;
  await fetch("/api/scan", {method:"POST"});
  setTimeout(fetchResults, 600);
  setTimeout(loadLogs, 3000);
}

function startTimer(){
  clearInterval(timer);
  ticksLeft = 30;
  timer = setInterval(()=>{
    ticksLeft--;
    document.getElementById("countdown").textContent = "next refresh in "+ticksLeft+"s";
    if(ticksLeft<=0){ ticksLeft=30; fetchResults(); loadLogs(); }
  }, 1000);
}

fetchResults(); loadLogs(); startTimer();
</script>
</body>
</html>"""


def create_flask_app(log_dir: Path) -> "Flask":
    app = Flask(__name__)
    logging.getLogger("werkzeug").setLevel(logging.WARNING)

    @app.route("/")
    def dashboard() -> Response:
        return Response(_DASHBOARD_HTML, mimetype="text/html")

    @app.route("/api/results")
    def api_results() -> Response:
        with _state_lock:
            data = dict(_state)
        return jsonify(data)

    @app.route("/api/logs")
    def api_logs() -> Response:
        n = min(int(request.args.get("n", 200)), 1000)
        return jsonify({"lines": _read_recent_log_lines(log_dir, n)})

    @app.route("/api/scan", methods=["POST"])
    def api_scan() -> Response:
        _scan_now_event.set()
        return jsonify({"queued": True})

    return app


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def main() -> None:
    parser = argparse.ArgumentParser(
        prog="dhcp_monitor.py",
        description="Discover and monitor DHCP servers on all active network interfaces.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
examples:
  sudo python3 dhcp_monitor.py
  sudo python3 dhcp_monitor.py --anticipated 192.168.1.1
  sudo python3 dhcp_monitor.py --anticipated 192.168.1.x
  sudo python3 dhcp_monitor.py --anticipated 192.168.1.x --interval 5
  sudo python3 dhcp_monitor.py --host 0.0.0.0 --port 8080
  sudo python3 dhcp_monitor.py --once --interfaces eth0 wlan0
  sudo python3 dhcp_monitor.py --no-web --log-dir ~/dhcp_logs --retention 14
        """,
    )
    parser.add_argument(
        "--anticipated",
        metavar="IP",
        help=(
            "Expected DHCP server IP or pattern (e.g. 192.168.1.1 or 192.168.1.x). "
            "Any server that does NOT match will be flagged as ROGUE."
        ),
    )
    parser.add_argument(
        "--interval",
        type=int,
        default=DEFAULT_INTERVAL_MINUTES,
        metavar="MINUTES",
        help=f"Scan interval in minutes (default: {DEFAULT_INTERVAL_MINUTES}).",
    )
    parser.add_argument(
        "--log-dir",
        type=Path,
        default=DEFAULT_LOG_DIR,
        metavar="DIR",
        help=f"Directory to store daily log files (default: {DEFAULT_LOG_DIR}).",
    )
    parser.add_argument(
        "--retention",
        type=int,
        default=DEFAULT_RETENTION_DAYS,
        metavar="DAYS",
        help=f"Days to retain log files before purging (default: {DEFAULT_RETENTION_DAYS}).",
    )
    parser.add_argument(
        "--interfaces",
        nargs="+",
        metavar="IFACE",
        help="Specific interface(s) to scan instead of all active interfaces.",
    )
    parser.add_argument(
        "--once",
        action="store_true",
        help="Run a single scan and exit (useful for cron / one-off checks).",
    )
    parser.add_argument(
        "--host",
        default=DEFAULT_WEB_HOST,
        metavar="HOST",
        help=f"Web dashboard bind address (default: {DEFAULT_WEB_HOST}).",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=DEFAULT_WEB_PORT,
        metavar="PORT",
        help=f"Web dashboard port (default: {DEFAULT_WEB_PORT}).",
    )
    parser.add_argument(
        "--no-web",
        action="store_true",
        help="Disable the web dashboard (CLI / log-only mode).",
    )
    parser.add_argument(
        "--telegram",
        action="store_true",
        help="Enable Telegram notifications for rogue detections and startup. Disabled by default.",
    )
    args = parser.parse_args()

    # ── Validate --anticipated ──────────────────────────────────────────────
    anticipated_re: re.Pattern | None = None
    if args.anticipated:
        test_ip = args.anticipated.replace(".x", ".0").replace(".*", ".0")
        try:
            ipaddress.ip_address(test_ip)
        except ValueError:
            parser.error(
                f"'{args.anticipated}' is not a valid IP or pattern. "
                "Use e.g. 192.168.1.1 or 192.168.1.x"
            )
        anticipated_re = build_anticipated_regex(args.anticipated)

    # ── Validate --port ─────────────────────────────────────────────────────
    if not (1 <= args.port <= 65535):
        parser.error(f"--port must be between 1 and 65535, got {args.port}.")

    # ── Dependency check ─────────────────────────────────────────────────────
    need_web = not args.once and not args.no_web
    check_dependencies(need_web)

    # ── Privilege check ─────────────────────────────────────────────────────
    if os.geteuid() != 0:
        print(
            "[WARNING] nmap broadcast-dhcp-discover requires raw socket access. "
            "Run this script with sudo.",
            file=sys.stderr,
        )

    # ── Init logging ────────────────────────────────────────────────────────
    _init_console_logger()
    _refresh_file_logger(args.log_dir)
    _log("info", "dhcp_monitor started.")
    if args.anticipated:
        _log("info", f"Anticipated DHCP server: {args.anticipated}")
    else:
        _log("info", "Anticipated DHCP server: (auto-learn — first responder will be trusted)")
    _log(
        "info",
        f"Interval: {args.interval} min | "
        f"Log dir: {args.log_dir} | "
        f"Retention: {args.retention} days",
    )

    # ── Startup Telegram notification ────────────────────────────────────────
    send_telegram(
        f"\U0001f6e1 Rogue DHCP Detection Started\n"
        f"  Interval   : every {args.interval} minute(s)\n"
        f"  Anticipated: {args.anticipated or '(auto-learn — first responder)'}\n"
        f"  Interfaces : {', '.join(args.interfaces) if args.interfaces else 'all active'}"
    )

    # ── Update shared state with config ─────────────────────────────────────
    with _state_lock:
        _state["anticipated"] = args.anticipated
        _state["telegram_enabled"] = args.telegram

    if args.telegram:
        _log("info", "Telegram notifications: ENABLED")
    else:
        _log("info", "Telegram notifications: DISABLED (use --telegram to enable)")

    # ── Web dashboard ────────────────────────────────────────────────────────
    if not args.once and not args.no_web:
        if not _FLASK_AVAILABLE:
            _log(
                "warning",
                "Flask not installed — web dashboard disabled. "
                "Run: pip3 install flask",
            )
        else:
            flask_app = create_flask_app(args.log_dir)
            web_thread = threading.Thread(
                target=lambda: flask_app.run(
                    host=args.host,
                    port=args.port,
                    debug=False,
                    use_reloader=False,
                ),
                daemon=True,
                name="web-dashboard",
            )
            web_thread.start()
            _log("info", f"Web dashboard: http://{args.host}:{args.port}/")

    # ── Main scan loop ───────────────────────────────────────────────────────
    interval_sec = args.interval * 60

    while True:
        _refresh_file_logger(args.log_dir)
        purge_old_logs(args.log_dir, args.retention)

        interfaces = args.interfaces if args.interfaces else get_active_interfaces()
        scan_all_interfaces(interfaces, anticipated_re, args.anticipated, args.log_dir)

        if args.once:
            break

        _log("info", f"Next scan in {args.interval} minute(s). Press Ctrl+C to stop.")

        # Wake early if "Scan Now" is clicked in the dashboard
        try:
            triggered = _scan_now_event.wait(timeout=interval_sec)
        except KeyboardInterrupt:
            _log("info", "Interrupted by user. Exiting.")
            break

        if triggered:
            _scan_now_event.clear()
            _log("info", "Manual scan triggered via web dashboard.")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nInterrupted. Exiting.")
