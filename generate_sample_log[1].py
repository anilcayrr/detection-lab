#!/usr/bin/env python3
"""Generate a synthetic sshd auth.log (no real data) with normal and brute force traffic.

Usage:
    python tools/generate_sample_log.py sample_logs/auth.log
"""
import random
import sys
from datetime import datetime, timedelta

random.seed(42)  # reproducible output

HOST = "web01"
NORMAL_USERS = ["alice", "bob", "carol"]
NORMAL_IPS = ["192.0.2.10", "192.0.2.11", "198.51.100.7"]  # documentation ranges
ATTACKER_IP = "203.0.113.5"
GUESSED_USERS = ["root", "admin", "test", "oracle", "ubuntu"]


def fmt(ts):
    return ts.strftime("%b %e %H:%M:%S")


def line(ts, pid, msg):
    return f"{fmt(ts)} {HOST} sshd[{pid}]: {msg}"


def main(out_path):
    start = datetime(datetime.now().year, 12, 21, 9, 0, 0)
    events = []

    # Normal activity: mostly successful logins, occasional typo
    for i in range(30):
        ts = start + timedelta(minutes=i * 7 + random.randint(0, 5))
        user, ip = random.choice(NORMAL_USERS), random.choice(NORMAL_IPS)
        pid = random.randint(1000, 4000)
        if random.random() < 0.15:
            events.append((ts, line(ts, pid, f"Failed password for {user} from {ip} port {random.randint(30000, 60000)} ssh2")))
        events.append((ts + timedelta(seconds=5), line(ts, pid, f"Accepted password for {user} from {ip} port {random.randint(30000, 60000)} ssh2")))

    # Brute force burst: 12 failures in ~40 seconds
    burst_start = start + timedelta(hours=2, minutes=13)
    for i in range(12):
        ts = burst_start + timedelta(seconds=i * 3 + random.randint(0, 2))
        user = random.choice(GUESSED_USERS)
        pid = random.randint(5000, 6000)
        events.append((ts, line(ts, pid, f"Failed password for invalid user {user} from {ATTACKER_IP} port {random.randint(30000, 60000)} ssh2")))

    events.sort(key=lambda e: e[0])
    with open(out_path, "w") as fh:
        fh.write("\n".join(e[1] for e in events) + "\n")
    print(f"Wrote {len(events)} lines to {out_path}")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "sample_logs/auth.log")
