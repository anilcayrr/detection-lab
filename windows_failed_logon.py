#!/usr/bin/env python3
"""
Windows failed logon detector (Event ID 4625)

Detects, per source IP, within a sliding time window:
  - Password Guessing  (MITRE ATT&CK T1110.001): many failures, few accounts
  - Password Spraying  (MITRE ATT&CK T1110.003): failures across many accounts

Input: JSON Lines, one Security event per line, e.g. exported with
Winlogbeat or PowerShell. Expected fields:
  TimeCreated, EventID, TargetUserName, IpAddress, LogonType

Usage:
    python windows_failed_logon.py events.jsonl --threshold 10 --window 300 --spray-users 5
"""
import argparse
import json
from collections import defaultdict, deque
from datetime import datetime

LOGON_TYPES = {2: "Interactive", 3: "Network", 7: "Unlock", 10: "RemoteInteractive (RDP)"}
IGNORED_IPS = {"", "-", "::1", "127.0.0.1"}

GUESSING = {"technique_id": "T1110.001", "technique": "Password Guessing",
            "tactic": "Credential Access"}
SPRAYING = {"technique_id": "T1110.003", "technique": "Password Spraying",
            "tactic": "Credential Access"}


def parse_ts(raw: str) -> datetime:
    return datetime.fromisoformat(raw.replace("Z", "+00:00"))


def read_events(path):
    with open(path, "r", errors="replace") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                ev = json.loads(line)
            except json.JSONDecodeError:
                continue  # skip malformed lines instead of crashing
            if int(ev.get("EventID", 0)) != 4625:
                continue
            yield ev


def detect(path, threshold=10, window=300, spray_users=5):
    window_events = defaultdict(deque)  # ip -> deque[(ts, user, logon_type)]
    alerts = {}  # (ip, technique_id) -> alert

    for ev in read_events(path):
        ip = str(ev.get("IpAddress", "")).strip()
        if ip in IGNORED_IPS:
            continue
        ts = parse_ts(ev["TimeCreated"])
        user = str(ev.get("TargetUserName", "")).lower()
        ltype = int(ev.get("LogonType", 0))

        q = window_events[ip]
        q.append((ts, user, ltype))
        while q and (ts - q[0][0]).total_seconds() > window:
            q.popleft()

        distinct_users = {u for _, u, _ in q}
        if len(distinct_users) >= spray_users:
            kind = SPRAYING
        elif len(q) >= threshold:
            kind = GUESSING
        else:
            continue

        key = (ip, kind["technique_id"])
        if key not in alerts:
            alerts[key] = {
                "ip": ip,
                "first_seen": q[0][0].isoformat(),
                "detected_at": ts.isoformat(),
                "failures_in_window": len(q),
                "distinct_users": len(distinct_users),
                "logon_types": sorted({LOGON_TYPES.get(t, str(t)) for _, _, t in q}),
                **kind,
            }
    return list(alerts.values())


def main():
    ap = argparse.ArgumentParser(description="Windows 4625 failed logon detector")
    ap.add_argument("events")
    ap.add_argument("--threshold", type=int, default=10)
    ap.add_argument("--window", type=int, default=300, help="seconds")
    ap.add_argument("--spray-users", type=int, default=5)
    args = ap.parse_args()

    alerts = detect(args.events, args.threshold, args.window, args.spray_users)
    if not alerts:
        print("No suspicious failed logon activity detected.")
        return
    for a in alerts:
        print(f"[ALERT] {a['ip']} | {a['technique_id']} {a['technique']} | "
              f"{a['failures_in_window']} failures, {a['distinct_users']} accounts "
              f"in {args.window}s | logon types: {', '.join(a['logon_types'])}")


if __name__ == "__main__":
    main()
