# Log Analyzer — Windows Security Event Monitor

A Python tool that reads your real Windows Security Event Log and flags suspicious activity — failed logins, brute-force patterns, account lockouts, and after-hours access. Built as part of a BSc Computer Networking & IT Security portfolio.

## Features

- Reads live Windows Security Event Log (no fake/sample data)
- Detects brute-force attacks by IP and username
- Flags account lockouts
- Highlights logins outside business hours
- Shows the 10 most recent failed login attempts
- Clean security report output

## Requirements

- Windows (uses built-in `wevtutil` — no install needed)
- Python 3.8 or higher
- **Must run Jupyter/terminal as Administrator** for Security log access
- No external libraries

## How to run as Administrator

1. Search **Jupyter Notebook** in Start Menu
2. Right-click → **Run as administrator**
3. Open the notebook and run normally

Or in terminal:
```bash
# Right-click Command Prompt → Run as administrator
python log_analyzer.py
```

## Usage

### In Jupyter Notebook

```python
import log_analyzer

log_analyzer.print_report()
```

Adjust sensitivity:
```python
log_analyzer.print_report(brute_threshold=3)  # alert after just 3 failures
```

### In terminal

```bash
python log_analyzer.py
```

## Example output

```
Reading Windows Security Event Log...
  Fetching failed logins (Event 4625)...
  Fetching successful logins (Event 4624)...
  Fetching account lockouts (Event 4740)...

  Loaded: 47 failures, 203 successes, 2 lockouts

==========================================================
  WINDOWS SECURITY LOG — ANALYSIS REPORT
==========================================================

  Failed login attempts  : 47
  Successful logins      : 203
  Account lockouts       : 2

──────────────────────────────────────────────────────────
  BRUTE-FORCE / REPEATED FAILURE ALERTS
──────────────────────────────────────────────────────────
  [HIGH]    IP: 192.168.1.44           12 attempts
            Accounts targeted: Administrator, admin

──────────────────────────────────────────────────────────
  ACCOUNT LOCKOUTS
──────────────────────────────────────────────────────────
  [LOCKOUT]  User: john.doe             From: DESKTOP-ABC
```

## Windows Event IDs used

| Event ID | Meaning |
|----------|---------|
| 4625 | Failed login attempt |
| 4624 | Successful login |
| 4740 | Account locked out |

## SIEM concepts demonstrated

| Concept | Implementation |
|---------|---------------|
| Log ingestion | Reading Windows Event Log via `wevtutil` |
| Alert correlation | Grouping events by IP and username |
| Threshold alerting | Configurable brute-force detection |
| Severity triage | HIGH / MEDIUM based on attempt count |
| Anomaly detection | After-hours login flagging |

## Project structure

```
log-analyzer/
├── log_analyzer.py    # Main script
└── README.md          # This file
```

## Skills demonstrated

- Python: subprocess, XML parsing, collections, regex
- Security: SIEM concepts, Windows event logging, threat detection
- Networking: authentication patterns, IP-based correlation


