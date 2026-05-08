# Rogue DHCP Monitor

Monitors all active network interfaces for rogue DHCP servers using nmap's `broadcast-dhcp-discover` script. Any server that does not match your expected IP is flagged as **ROGUE** and — optionally — sends you an alert via Telegram.

![Dashboard](dash.png)

---

## Features

- Auto-detects all active (UP) non-loopback interfaces
- Flags any DHCP server that doesn't match `--anticipated` as rogue
- **Instant Telegram alert** the first time a rogue is seen
- **6-hour reminder** if the same rogue is still present and unresolved
- **Instant alert** if a new/different rogue IP appears
- Optional startup notification via Telegram
- Live web dashboard with scan history and log viewer
- Daily rotating log files with configurable retention
- `--telegram` flag to opt in to notifications — silent by default

---

## Files

| File | Description |
|---|---|
| `dhcp_monitor.py` | Main script — Telegram credentials are **blank**, fill in your own |
| `dash.png` | Screenshot of the web dashboard |
| `README.md` | This file |

---

## Requirements

### 1. Python 3.10+
Already installed on Kali Linux. Check with:
```bash
python3 --version
```

### 2. nmap
Required for DHCP discovery. The script will offer to auto-install it, or:
```bash
sudo apt install nmap
```

### 3. Flask *(web dashboard only — skip with `--no-web` if not needed)*

> **⚠️ Kali / Debian users:** Standard pip installs are blocked by the externally-managed environment. You **must** use `--break-system-packages`:

```bash
python3 -m pip install flask --break-system-packages
```

The script will attempt to auto-install Flask, but that will fail on Kali without the flag above — run the command manually if the dashboard does not start.

### 4. sudo / root access
nmap's broadcast script needs raw socket access. Always run with `sudo`, or see the [no-sudo tip](#removing-the-sudo-requirement) below.

---

## Telegram Setup

Telegram notifications are **disabled by default**. Pass `--telegram` to enable them.

You need your own Telegram bot — do not share credentials.

**Step 1 — Create a bot:**
1. Open Telegram and message **@BotFather**
2. Send `/newbot` and follow the prompts
3. BotFather replies with your `BOT_TOKEN`, e.g. `123456789:AAFxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx`

**Step 2 — Get your Chat ID:**
1. Start a conversation with your new bot (search its username → Start)
2. Open this URL in a browser (replace `<BOT_TOKEN>` with your actual token):
   ```
   https://api.telegram.org/bot<BOT_TOKEN>/getUpdates
   ```
3. Send any message to your bot, then refresh the URL
4. Find `"chat": { "id": 123456789 }` — that number is your `CHAT_ID`

**Step 3 — Set credentials in the script:**

Open `dhcp_monitor.py` and fill in the two constants near the top:
```python
TELEGRAM_TOKEN   = "123456789:AAFxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"
TELEGRAM_CHAT_ID = "123456789"
```

Leaving either value as `""` silently disables all Telegram alerts, even if `--telegram` is passed.

---

## Usage

```bash
# Basic — auto-learns the first DHCP server seen as legitimate
sudo python3 dhcp_monitor.py

# Specify the expected (legitimate) DHCP server — recommended
sudo python3 dhcp_monitor.py --anticipated 192.168.1.1

# Wildcard last octet — any IP in 192.168.1.0/24 is considered legitimate
sudo python3 dhcp_monitor.py --anticipated 192.168.1.x

# Enable Telegram alerts
sudo python3 dhcp_monitor.py --anticipated 192.168.1.1 --telegram

# Change scan interval to every 5 minutes (default: 10)
sudo python3 dhcp_monitor.py --anticipated 192.168.1.x --interval 5

# Scan specific interfaces only
sudo python3 dhcp_monitor.py --anticipated 192.168.1.x --interfaces eth0 wlan0

# Run a single scan and exit (good for cron jobs)
sudo python3 dhcp_monitor.py --anticipated 192.168.1.x --once

# Custom web dashboard bind address and port
sudo python3 dhcp_monitor.py --host 0.0.0.0 --port 9090

# Disable the web dashboard (terminal/log output only)
sudo python3 dhcp_monitor.py --no-web

# Custom log directory and retention period
sudo python3 dhcp_monitor.py --log-dir ~/dhcp_logs --retention 14
```

---

## All Switches

| Switch | Default | Description |
|---|---|---|
| `--anticipated IP` | *(auto-learn)* | Expected DHCP server IP or pattern. Exact: `192.168.1.1`. Wildcard: `192.168.1.x`. If omitted, the first server seen is trusted. |
| `--interval MINUTES` | `10` | Scan repeat interval in minutes. |
| `--interfaces IFACE ...` | *(all active)* | One or more interface names to scan, e.g. `eth0 wlan0`. |
| `--once` | — | Run a single scan then exit. Useful for cron. |
| `--telegram` | *(disabled)* | Enable Telegram notifications. No messages are sent without this flag. |
| `--log-dir DIR` | `/var/log/dhcp_monitor` | Directory for daily rotating log files. |
| `--retention DAYS` | `7` | Days to retain log files before purging. |
| `--host HOST` | `0.0.0.0` | Web dashboard bind address. |
| `--port PORT` | `8080` | Web dashboard TCP port. |
| `--no-web` | — | Disable the Flask web dashboard entirely. |

---

## Running as a Linux Executable

To run without typing `python3` each time, create a small wrapper script:

**Step 1 — Create the wrapper:**
```bash
nano ~/dhcp_monitor   # or any editor
```

**Step 2 — Paste this content** (adjust the path to where `dhcp_monitor.py` lives):
```bash
#!/bin/bash
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
exec sudo python3 "$SCRIPT_DIR/dhcp_monitor.py" "$@"
```

**Step 3 — Make it executable:**
```bash
chmod +x ~/dhcp_monitor
```

**Step 4 — Run it:**
```bash
~/dhcp_monitor --anticipated 192.168.1.x --telegram
```

**Step 5 (optional) — Install system-wide** so it works from any directory:
```bash
sudo cp ~/dhcp_monitor /usr/local/bin/dhcp_monitor
dhcp_monitor --anticipated 192.168.1.x --telegram
```

The wrapper uses `exec sudo` and passes all arguments through unchanged.

### Removing the sudo requirement

Grant nmap the raw socket capability so root is no longer needed:
```bash
sudo setcap cap_net_raw,cap_net_admin+eip $(which nmap)
```

Then change the `exec` line in your wrapper to drop `sudo`:
```bash
exec python3 "$SCRIPT_DIR/dhcp_monitor.py" "$@"
```

After this, `dhcp_monitor --anticipated 192.168.1.x` requires no password at all.

---

## Web Dashboard

| Endpoint | Description |
|---|---|
| `http://localhost:8080/` | Live dashboard — auto-refreshes every 30 s |
| `http://localhost:8080/api/results` | JSON output of the last scan |
| `http://localhost:8080/api/logs` | Last 200 log lines as JSON |

The header shows badges for the anticipated/learned server and whether **Telegram is ON or OFF**.  
A **Scan Now** button triggers an immediate scan without waiting for the next interval.

---

## Log Files

| Property | Value |
|---|---|
| Default location | `/var/log/dhcp_monitor/` |
| Format | `dhcp_monitor_YYYY-MM-DD.log` (one file per day) |
| Rotation | Automatic at midnight |
| Purge | Files older than `--retention` days are deleted each scan cycle |

---

## Notes

- The 6-hour rogue reminder timer is **in-memory** — it resets if the process is restarted. A fresh `NEW` alert will fire for any rogue still present after a restart.
- nmap's `broadcast-dhcp-discover` script sends a DHCP DISCOVER broadcast and listens for offers. It requires either `sudo` or the `setcap` capability grant described above.
- Tested on Kali Linux. Should work on any Debian/Ubuntu-based system with Python 3.10+.
