# NIDSBYDANI

A network intrusion detection system with a desktop GUI, built in Python. It captures live network traffic, applies rule-based detection for common attack patterns, and presents alerts through a real-time PyQt6 dashboard — extended with risk scoring, offline GeoIP attribution, attack correlation, automated notifications, PDF reporting, and a read-only remote web dashboard.

## Overview

Most introductory intrusion detection projects stop at raising an alert when a known pattern is matched. NIDSBYDANI goes a step further: it scores the severity of each alert, attributes the source to a likely network origin, groups related alerts into attack campaigns, and can notify an analyst in real time — bringing the project closer to how a lightweight SOC (Security Operations Center) tool actually behaves.

## Features

### Core detection
- Live packet capture (Scapy) running on a dedicated background thread
- Four rule-based detectors:
  - **Port Scan** — multiple unique destination ports probed by one source within a time window
  - **SYN Flood** — abnormal rate of SYN packets to a single host/port
  - **ICMP Flood / Ping Sweep** — echo-request floods and host-discovery sweeps
  - **ARP Spoofing** — IP-to-MAC mapping changes inconsistent with prior observations
- SQLite-backed alert and session storage (WAL mode for concurrent read/write)
- Unit-tested detection logic, storage layer, and supporting modules

### Interface
- Dashboard with live traffic graph, protocol distribution, top talkers, and recent alerts
- Live Traffic view with protocol/text filtering and pause/auto-scroll controls
- Alerts view with severity/type/time filtering, search, and CSV export
- Settings screen for interface selection and per-detector threshold tuning (saved to YAML)

### Extended capabilities
- **Risk scoring** — each alert receives a 0–100 score combining attack severity, attack intensity, and repeat-offender history, rather than a single fixed severity label
- **GeoIP attribution** — offline country lookup (MaxMind GeoLite2) for alert sources, with private/local addresses correctly labelled rather than guessed
- **Attack correlation** — alerts from the same source within a configurable time window are grouped into campaigns and labelled by stage (e.g. *Reconnaissance → Denial of Service*), similar in spirit to a MITRE ATT&CK-style kill chain
- **PDF incident reports** — one-click generation of a formatted report (summary statistics, filtered alert table) for record-keeping
- **Email / Telegram notifications** — critical alerts can trigger an automatic email and/or Telegram message, with credentials stored locally and excluded from version control
- **Remote web dashboard** — a lightweight, read-only Flask dashboard for viewing live alert statistics from a phone or browser on the same network

## Architecture

```
Network Traffic
      │
      ▼
  Sniffer (Scapy, background thread)
      │
      ▼
  Detection Engine ──► Risk Scoring ──► GeoIP Lookup
      │                                      │
      ▼                                      ▼
  SQLite Database  ◄───────────────  Notification Service
      │                                (email / Telegram)
      ├──────────────┬─────────────────────┐
      ▼              ▼                     ▼
  PyQt6 GUI    Attack Correlation    Web Dashboard (Flask)
 (Dashboard,     (campaign view)      (read-only, LAN)
  Alerts, etc.)
```

![Architecture](docs/architecture.png)

## Tech Stack

| Component | Technology |
|---|---|
| Packet capture | Scapy |
| GUI | PyQt6, pyqtgraph, qtawesome |
| Storage | SQLite (WAL mode) |
| Configuration | PyYAML |
| GeoIP | MaxMind GeoLite2 (offline), `geoip2` |
| PDF reports | ReportLab |
| Notifications | `smtplib`, Telegram Bot API |
| Web dashboard | Flask |

## Project Structure

```
NIDSBYDANI/
├── core/
│   ├── detectors/        # Port scan, SYN flood, ICMP/sweep, ARP spoof
│   ├── alerts.py
│   ├── config.py
│   ├── correlation.py
│   ├── engine.py
│   ├── geoip.py
│   ├── interfaces.py
│   ├── notifications.py
│   ├── notify_config.py
│   ├── parser.py
│   ├── pdf_report.py
│   ├── risk.py
│   └── sniffer.py
├── db/
│   └── storage.py
├── gui/                  # PyQt6 interface (dashboard, traffic, alerts, campaigns, settings)
├── web/                  # Read-only Flask remote dashboard
├── config/
│   └── rules.yaml        # Detector thresholds
├── tests/
├── docs/
├── appinfo.py
├── main.py
└── requirements.txt
```

## Installation

```bash
git clone https://github.com/Daniyal197/NIDSBYDANI.git
cd NIDSBYDANI
python -m venv venv
venv\Scripts\activate          # Windows
pip install -r requirements.txt
```

Packet capture on Windows requires [Npcap](https://npcap.com) to be installed.

### Optional setup

- **GeoIP lookups**: download `GeoLite2-Country.mmdb` from [MaxMind](https://www.maxmind.com/en/geolite2/signup) (free account required) and place it at `data/GeoLite2-Country.mmdb`. Without it, alert origins fall back to "Unknown" for non-private IPs.
- **Email / Telegram notifications**: configure through the Settings screen in the application — credentials are saved to `config/notifications.yaml`, which is excluded from version control.

## Running

```bash
# Run as Administrator (required for packet capture)
python main.py
```

To launch the read-only remote dashboard (also available from the Settings screen):
```bash
python web/app.py
```

## Testing

```bash
python -m unittest discover -s tests -t . -v
```

Detection logic was additionally validated against live traffic generated with Nmap, hping3, and forged ARP replies in an isolated VirtualBox lab (Kali Linux attacker, Windows host running NIDSBYDANI on a host-only network). Full results are in [`docs/test_results.md`](docs/test_results.md).

## Detection Logic

| Detector | Trigger condition | Configurable |
|---|---|---|
| Port Scan | N unique destination ports from one source within T seconds | Yes (Settings) |
| SYN Flood | N SYN packets to one host/port within T seconds | Yes (Settings) |
| ICMP Flood | N echo requests within T seconds | Yes (Settings) |
| Ping Sweep | N distinct hosts pinged by one source within T seconds | Yes (Settings) |
| ARP Spoof | A known IP address resolves to a new MAC address | Cooldown only |

Default thresholds are defined in `core/config.py` and can be changed at runtime from the Settings screen without restarting the application.

## Limitations

- GeoIP attribution only applies to public IP addresses; traffic within a private/lab network is correctly labelled as local rather than attributed to a country.
- The sensor only observes traffic that reaches its configured interface; deployment on a switched network would require a mirror/SPAN port.
- Detection is signature/threshold-based rather than behavioural or ML-based, so a sufficiently slow or low-volume scan can evade the current thresholds.
- Encrypted payloads are not inspected — detection relies on packet headers and timing, not content.
- IPv6 traffic is not currently parsed.

## Future Work

- Adaptive, statistically-derived baselines in place of fixed thresholds
- Optional automated mitigation (temporary firewall blocking) for critical alerts
- A lightweight ML-assisted classifier running alongside the rule-based engine
- WebSocket-based push updates for the remote dashboard instead of polling

## Author

**Daniyal Ahmed**
BS Information Technology (Cybersecurity), University of Gujrat
[GitHub](https://github.com/Daniyal197) · [LinkedIn](https://linkedin.com/in/daniyal-ahmed-208652372)