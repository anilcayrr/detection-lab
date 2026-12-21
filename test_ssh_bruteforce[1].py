import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "detectors"))

from ssh_bruteforce_detector import detect  # noqa: E402

YEAR = 2026


def write_log(tmp_path, lines):
    p = tmp_path / "auth.log"
    p.write_text("\n".join(lines) + "\n")
    return str(p)


def failed(sec, ip="203.0.113.5", user="root"):
    return (f"Dec 21 10:00:{sec:02d} host sshd[1]: Failed password for "
            f"{user} from {ip} port 5000 ssh2")


def test_alert_when_threshold_reached(tmp_path):
    log = write_log(tmp_path, [failed(s) for s in range(0, 10, 2)])  # 5 failures
    alerts = detect(log, threshold=5, window=60, year=YEAR)
    assert "203.0.113.5" in alerts
    assert alerts["203.0.113.5"]["technique_id"] == "T1110"


def test_no_alert_below_threshold(tmp_path):
    log = write_log(tmp_path, [failed(s) for s in range(0, 8, 2)])  # 4 failures
    assert detect(log, threshold=5, window=60, year=YEAR) == {}


def test_no_alert_when_failures_spread_outside_window(tmp_path):
    lines = [f"Dec 21 10:{m:02d}:00 host sshd[1]: Failed password for root "
             f"from 203.0.113.5 port 5000 ssh2" for m in range(0, 10)]
    log = write_log(tmp_path, lines)  # 1 failure per minute, window 30s
    assert detect(log, threshold=5, window=30, year=YEAR) == {}


def test_failures_counted_per_ip(tmp_path):
    lines = [failed(s, ip=f"198.51.100.{s}") for s in range(0, 10)]
    log = write_log(tmp_path, lines)  # 10 different IPs, 1 failure each
    assert detect(log, threshold=5, window=60, year=YEAR) == {}
