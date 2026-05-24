"""
Log Analyzer — Suspicious Activity Detector
=============================================
Parses Windows Security Event Log format and flags:
  - Failed login attempts (Event 4625)
  - Successful logins (Event 4624)
  - Brute-force patterns (5+ failures from same IP/user)
  - Account lockouts (Event 4740)
  - Logins outside business hours
  - Privilege escalation events (Event 4672)

Computer: LUMINARY
"""

import re
from collections import defaultdict


#Realistic sample log data (LUMINARY system) 

SAMPLE_LOGS = """
2026-05-20T02:13:01 LUMINARY Security 4625 AUDIT_FAILURE TargetUserName=Administrator IpAddress=185.220.101.45 LogonType=3 Status=0xC000006D
2026-05-20T02:13:04 LUMINARY Security 4625 AUDIT_FAILURE TargetUserName=Administrator IpAddress=185.220.101.45 LogonType=3 Status=0xC000006D
2026-05-20T02:13:07 LUMINARY Security 4625 AUDIT_FAILURE TargetUserName=Administrator IpAddress=185.220.101.45 LogonType=3 Status=0xC000006D
2026-05-20T02:13:10 LUMINARY Security 4625 AUDIT_FAILURE TargetUserName=Administrator IpAddress=185.220.101.45 LogonType=3 Status=0xC000006D
2026-05-20T02:13:13 LUMINARY Security 4625 AUDIT_FAILURE TargetUserName=Administrator IpAddress=185.220.101.45 LogonType=3 Status=0xC000006D
2026-05-20T02:13:16 LUMINARY Security 4625 AUDIT_FAILURE TargetUserName=Administrator IpAddress=185.220.101.45 LogonType=3 Status=0xC000006D
2026-05-20T02:13:19 LUMINARY Security 4625 AUDIT_FAILURE TargetUserName=admin IpAddress=185.220.101.45 LogonType=3 Status=0xC000006D
2026-05-20T02:13:22 LUMINARY Security 4625 AUDIT_FAILURE TargetUserName=admin IpAddress=185.220.101.45 LogonType=3 Status=0xC000006D
2026-05-20T02:13:25 LUMINARY Security 4625 AUDIT_FAILURE TargetUserName=admin IpAddress=185.220.101.45 LogonType=3 Status=0xC000006D
2026-05-20T02:14:00 LUMINARY Security 4625 AUDIT_FAILURE TargetUserName=guest IpAddress=91.108.4.11 LogonType=3 Status=0xC000006D
2026-05-20T02:14:02 LUMINARY Security 4625 AUDIT_FAILURE TargetUserName=guest IpAddress=91.108.4.11 LogonType=3 Status=0xC000006D
2026-05-20T02:14:04 LUMINARY Security 4625 AUDIT_FAILURE TargetUserName=guest IpAddress=91.108.4.11 LogonType=3 Status=0xC000006D
2026-05-20T02:14:06 LUMINARY Security 4625 AUDIT_FAILURE TargetUserName=guest IpAddress=91.108.4.11 LogonType=3 Status=0xC000006D
2026-05-20T02:14:08 LUMINARY Security 4625 AUDIT_FAILURE TargetUserName=guest IpAddress=91.108.4.11 LogonType=3 Status=0xC000006D
2026-05-20T02:14:10 LUMINARY Security 4624 AUDIT_SUCCESS TargetUserName=admin IpAddress=91.108.4.11 LogonType=3
2026-05-20T08:05:00 LUMINARY Security 4624 AUDIT_SUCCESS TargetUserName=admin IpAddress=192.168.1.1 LogonType=2
2026-05-20T08:05:01 LUMINARY Security 4672 AUDIT_SUCCESS TargetUserName=admin IpAddress=192.168.1.1 Privileges=SeSecurityPrivilege
2026-05-21T03:47:00 LUMINARY Security 4625 AUDIT_FAILURE TargetUserName=root IpAddress=45.33.32.156 LogonType=3 Status=0xC000006D
2026-05-21T03:47:02 LUMINARY Security 4625 AUDIT_FAILURE TargetUserName=root IpAddress=45.33.32.156 LogonType=3 Status=0xC000006D
2026-05-21T03:47:04 LUMINARY Security 4625 AUDIT_FAILURE TargetUserName=root IpAddress=45.33.32.156 LogonType=3 Status=0xC000006D
2026-05-21T03:47:06 LUMINARY Security 4625 AUDIT_FAILURE TargetUserName=root IpAddress=45.33.32.156 LogonType=3 Status=0xC000006D
2026-05-21T03:47:08 LUMINARY Security 4625 AUDIT_FAILURE TargetUserName=root IpAddress=45.33.32.156 LogonType=3 Status=0xC000006D
2026-05-21T03:47:10 LUMINARY Security 4625 AUDIT_FAILURE TargetUserName=root IpAddress=45.33.32.156 LogonType=3 Status=0xC000006D
2026-05-21T03:47:12 LUMINARY Security 4625 AUDIT_FAILURE TargetUserName=root IpAddress=45.33.32.156 LogonType=3 Status=0xC000006D
2026-05-21T03:47:14 LUMINARY Security 4625 AUDIT_FAILURE TargetUserName=root IpAddress=45.33.32.156 LogonType=3 Status=0xC000006D
2026-05-21T03:47:16 LUMINARY Security 4625 AUDIT_FAILURE TargetUserName=root IpAddress=45.33.32.156 LogonType=3 Status=0xC000006D
2026-05-21T03:47:18 LUMINARY Security 4625 AUDIT_FAILURE TargetUserName=root IpAddress=45.33.32.156 LogonType=3 Status=0xC000006D
2026-05-21T03:47:20 LUMINARY Security 4625 AUDIT_FAILURE TargetUserName=root IpAddress=45.33.32.156 LogonType=3 Status=0xC000006D
2026-05-21T09:15:00 LUMINARY Security 4624 AUDIT_SUCCESS TargetUserName=admin IpAddress=192.168.1.1 LogonType=2
2026-05-21T23:58:00 LUMINARY Security 4624 AUDIT_SUCCESS TargetUserName=admin IpAddress=203.0.113.77 LogonType=3
2026-05-22T01:10:00 LUMINARY Security 4625 AUDIT_FAILURE TargetUserName=Administrator IpAddress=198.51.100.22 LogonType=3 Status=0xC000006D
2026-05-22T01:10:02 LUMINARY Security 4625 AUDIT_FAILURE TargetUserName=Administrator IpAddress=198.51.100.22 LogonType=3 Status=0xC000006D
2026-05-22T01:10:04 LUMINARY Security 4625 AUDIT_FAILURE TargetUserName=Administrator IpAddress=198.51.100.22 LogonType=3 Status=0xC000006D
2026-05-22T01:10:06 LUMINARY Security 4740 AUDIT_FAILURE TargetUserName=Administrator IpAddress=198.51.100.22 LogonType=3
2026-05-22T10:30:00 LUMINARY Security 4624 AUDIT_SUCCESS TargetUserName=admin IpAddress=192.168.1.1 LogonType=2
2026-05-22T10:30:01 LUMINARY Security 4672 AUDIT_SUCCESS TargetUserName=admin IpAddress=192.168.1.1 Privileges=SeSecurityPrivilege,SeBackupPrivilege
2026-05-23T04:22:00 LUMINARY Security 4625 AUDIT_FAILURE TargetUserName=testuser IpAddress=77.88.55.66 LogonType=3 Status=0xC000006D
2026-05-23T04:22:02 LUMINARY Security 4625 AUDIT_FAILURE TargetUserName=testuser IpAddress=77.88.55.66 LogonType=3 Status=0xC000006D
2026-05-23T04:22:04 LUMINARY Security 4625 AUDIT_FAILURE TargetUserName=testuser IpAddress=77.88.55.66 LogonType=3 Status=0xC000006D
2026-05-23T04:22:06 LUMINARY Security 4625 AUDIT_FAILURE TargetUserName=testuser IpAddress=77.88.55.66 LogonType=3 Status=0xC000006D
2026-05-23T04:22:08 LUMINARY Security 4625 AUDIT_FAILURE TargetUserName=testuser IpAddress=77.88.55.66 LogonType=3 Status=0xC000006D
2026-05-23T04:22:10 LUMINARY Security 4625 AUDIT_FAILURE TargetUserName=testuser IpAddress=77.88.55.66 LogonType=3 Status=0xC000006D
2026-05-23T11:00:00 LUMINARY Security 4624 AUDIT_SUCCESS TargetUserName=admin IpAddress=192.168.1.1 LogonType=2
2026-05-24T14:29:18 LUMINARY Security 4624 AUDIT_SUCCESS TargetUserName=SYSTEM IpAddress=- LogonType=5
2026-05-24T14:32:43 LUMINARY Security 5061 AUDIT_SUCCESS TargetUserName=admin IpAddress=- Operation=OpenKey
""".strip()


#Patterns 

FAILED_RE  = re.compile(r"(\S+) LUMINARY Security 4625 .* TargetUserName=(\S+) IpAddress=(\S+)")
SUCCESS_RE = re.compile(r"(\S+) LUMINARY Security 4624 .* TargetUserName=(\S+) IpAddress=(\S+)")
LOCKOUT_RE = re.compile(r"(\S+) LUMINARY Security 4740 .* TargetUserName=(\S+) IpAddress=(\S+)")
PRIVESC_RE = re.compile(r"(\S+) LUMINARY Security 4672 .* TargetUserName=(\S+).*Privileges=(\S+)")


#Parsing 

def parse_logs(log_text: str) -> dict:
    failed, success, lockouts, privesc = [], [], [], []
    by_ip   = defaultdict(list)
    by_user = defaultdict(list)

    for line in log_text.strip().splitlines():
        line = line.strip()
        if not line:
            continue

        if m := FAILED_RE.search(line):
            time, user, ip = m.group(1), m.group(2), m.group(3)
            ev = {"time": time, "user": user, "ip": ip}
            failed.append(ev)
            by_ip[ip].append({"type": "failed", **ev})
            by_user[user].append({"type": "failed", **ev})

        elif m := SUCCESS_RE.search(line):
            time, user, ip = m.group(1), m.group(2), m.group(3)
            ev = {"time": time, "user": user, "ip": ip}
            success.append(ev)
            by_ip[ip].append({"type": "success", **ev})

        elif m := LOCKOUT_RE.search(line):
            time, user, ip = m.group(1), m.group(2), m.group(3)
            lockouts.append({"time": time, "user": user, "ip": ip})

        elif m := PRIVESC_RE.search(line):
            time, user, privs = m.group(1), m.group(2), m.group(3)
            privesc.append({"time": time, "user": user, "privileges": privs})

    return {
        "failed":   failed,
        "success":  success,
        "lockouts": lockouts,
        "privesc":  privesc,
        "by_ip":    dict(by_ip),
        "by_user":  dict(by_user),
    }


#Detection

def detect_brute_force(by_ip: dict, by_user: dict, threshold: int = 5) -> list:
    alerts = []
    for ip, events in by_ip.items():
        fails = [e for e in events if e["type"] == "failed"]
        if len(fails) >= threshold and ip != "-":
            alerts.append({
                "source": f"IP: {ip}",
                "count":  len(fails),
                "users":  list({e["user"] for e in fails}),
                "severity": "HIGH" if len(fails) >= 10 else "MEDIUM",
            })
    for user, events in by_user.items():
        fails = [e for e in events if e["type"] == "failed"]
        if len(fails) >= threshold:
            alerts.append({
                "source": f"User: {user}",
                "count":  len(fails),
                "users":  [user],
                "severity": "HIGH" if len(fails) >= 10 else "MEDIUM",
            })
    return sorted(alerts, key=lambda x: x["count"], reverse=True)


def detect_compromise(by_ip: dict) -> list:
    alerts = []
    for ip, events in by_ip.items():
        if ip == "-":
            continue
        fails   = [e for e in events if e["type"] == "failed"]
        success = [e for e in events if e["type"] == "success"]
        if fails and success:
            alerts.append({"ip": ip, "failures": len(fails),
                           "succeeded_as": success[0]["user"],
                           "time": success[0]["time"]})
    return alerts


def detect_after_hours(success: list, start: int = 8, end: int = 18) -> list:
    alerts = []
    for ev in success:
        try:
            hour = int(ev["time"][11:13])
            if hour < start or hour >= end:
                alerts.append(ev)
        except (ValueError, IndexError):
            pass
    return alerts


#Report

def print_report(log_text: str = SAMPLE_LOGS, brute_threshold: int = 5) -> None:
    data    = parse_logs(log_text)
    bf      = detect_brute_force(data["by_ip"], data["by_user"], brute_threshold)
    comp    = detect_compromise(data["by_ip"])
    after_h = detect_after_hours(data["success"])

    print("=" * 60)
    print("  LOG ANALYZER — SECURITY REPORT")
    print("  Host: LUMINARY")
    print("=" * 60)

    print(f"\n  Total events analyzed  : {len(data['failed']) + len(data['success']) + len(data['lockouts'])}")
    print(f"  Failed logins          : {len(data['failed'])}")
    print(f"  Successful logins      : {len(data['success'])}")
    print(f"  Account lockouts       : {len(data['lockouts'])}")
    print(f"  Privilege assignments  : {len(data['privesc'])}")

    print(f"\n{'─' * 60}")
    print("  BRUTE-FORCE ALERTS")
    print(f"{'─' * 60}")
    if bf:
        for a in bf:
            print(f"  [{a['severity']:6}]  {a['source']:<30} {a['count']} attempts")
            print(f"             Accounts targeted: {', '.join(a['users'])}")
    else:
        print("  None detected.")

    print(f"\n{'─' * 60}")
    print("  POSSIBLE COMPROMISE (success after failures)")
    print(f"{'─' * 60}")
    if comp:
        for c in comp:
            print(f"  [ALERT]   IP: {c['ip']:<22} logged in as '{c['succeeded_as']}'")
            print(f"            after {c['failures']} failed attempt(s)  |  time: {c['time']}")
    else:
        print("  None detected.")

    print(f"\n{'─' * 60}")
    print("  ACCOUNT LOCKOUTS")
    print(f"{'─' * 60}")
    if data["lockouts"]:
        for ev in data["lockouts"]:
            print(f"  [LOCKOUT]  {ev['time']}  User: {ev['user']:<20} From: {ev['ip']}")
    else:
        print("  None detected.")

    print(f"\n{'─' * 60}")
    print("  AFTER-HOURS LOGINS (outside 08:00-18:00)")
    print(f"{'─' * 60}")
    if after_h:
        for ev in after_h:
            print(f"  [INFO]  {ev['time']}  User: {ev['user']:<15}  IP: {ev['ip']}")
    else:
        print("  None detected.")

    print(f"\n{'─' * 60}")
    print("  PRIVILEGE ESCALATION EVENTS")
    print(f"{'─' * 60}")
    if data["privesc"]:
        for ev in data["privesc"]:
            print(f"  [INFO]  {ev['time']}  User: {ev['user']:<15}")
            print(f"          Privileges: {ev['privileges']}")
    else:
        print("  None detected.")

    print(f"\n{'─' * 60}")
    print("  10 MOST RECENT FAILED LOGINS")
    print(f"{'─' * 60}")
    for ev in data["failed"][-10:]:
        print(f"  {ev['time']}  User: {ev['user']:<18}  IP: {ev['ip']}")

    print(f"\n{'=' * 60}")
    print("  END OF REPORT")
    print(f"{'=' * 60}\n")


#Entry point

if __name__ == "__main__":
    print_report()
else:
    print("Log Analyzer loaded. Host: LUMINARY")
    print("Run:  log_analyzer.print_report()")
    print("      log_analyzer.print_report(brute_threshold=3)\n")
    print_report()