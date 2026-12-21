#!/usr/bin/env python3
"""
SSH brute force detector (MITRE ATT&CK T1110 - Brute Force)

Reads an auth.log style file and flags source IPs with many failed
logins inside a sliding time window.

Usage:
    python ssh_bruteforce_detector.py auth.log --threshold 5 --window 60
"""
import argparse
import re
from collections import defaultdict, deque
from datetime import datetime

# Example line:
# Dec 21 10:15:32 host sshd[1234]: Failed password for invalid user admin from 203.0.113.5 port 52114 ssh2
FAILED_RE = re.compile(
    r"^(?P<ts>\w{3}\s+\d+\s[\d:]{8}).*sshd.*Failed password for "
    r"(?:invalid user )?(?P<user>\S+) from (?P<ip>[\d.]+)"
)

ATTACK_MAPPING = {
    "technique_id": "T1110",
    "technique": "Brute Force",
    "tactic": "Credential Access",
}


def parse_ts(raw: str, year: int) -> datetime:
    return datetime.strptime(f"{year} {raw}", "%Y %b %d %H:%M:%S")


def detect(path: str, threshold: int, window: int, year: int):
    attempts = defaultdict(deque)  # ip -> deque of timestamps
    users = defaultdict(set)       # ip -> usernames tried
    alerts = {}

    with open(path, "r", errors="replace") as fh:
        for line in fh:
            m = FAILED_RE.search(line)
            if not m:
                continue
            ts = parse_ts(m.group("ts"), year)
            ip = m.group("ip")
            users[ip].add(m.group("user"))

            q = attempts[ip]
            q.append(ts)
            while q and (ts - q[0]).total_seconds() > window:
                q.popleft()

            if len(q) >= threshold and ip not in alerts:
                alerts[ip] = {
                    "first_seen": q[0].isoformat(),
                    "detected_at": ts.isoformat(),
                    "attempts_in_window": len(q),
                    **ATTACK_MAPPING,
                }

    for ip, alert in alerts.items():
        alert["usernames_tried"] = sorted(users[ip])
    return alerts


def main():
    ap = argparse.ArgumentParser(description="SSH brute force detector")
    ap.add_argument("logfile")
    ap.add_argument("--threshold", type=int, default=5)
    ap.add_argument("--window", type=int, default=60, help="seconds")
    ap.add_argument("--year", type=int, default=datetime.now().year)
    args = ap.parse_args()

    alerts = detect(args.logfile, args.threshold, args.window, args.year)
    if not alerts:
        print("No brute force activity detected.")
        return
    for ip, a in alerts.items():
        print(f"[ALERT] {ip} | {a['technique_id']} {a['technique']} "
              f"({a['tactic']}) | {a['attempts_in_window']} failures in "
              f"{args.window}s | users: {', '.join(a['usernames_tried'])}")


if __name__ == "__main__":
    main()
