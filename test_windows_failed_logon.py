import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "detectors"))

from windows_failed_logon import detect  # noqa: E402


def write_events(tmp_path, events):
    p = tmp_path / "events.jsonl"
    p.write_text("\n".join(json.dumps(e) for e in events) + "\n")
    return str(p)


def ev(sec, user="administrator", ip="203.0.113.50", eid=4625, ltype=3):
    return {"TimeCreated": f"2026-12-21T10:{sec // 60:02d}:{sec % 60:02d}Z",
            "EventID": eid, "TargetUserName": user, "IpAddress": ip, "LogonType": ltype}


def test_password_guessing_detected(tmp_path):
    log = write_events(tmp_path, [ev(s) for s in range(0, 20, 2)])  # 10 failures, 1 account
    alerts = detect(log, threshold=10, window=300, spray_users=5)
    assert [a["technique_id"] for a in alerts] == ["T1110.001"]


def test_password_spraying_detected(tmp_path):
    log = write_events(tmp_path, [ev(s, user=f"user{s}") for s in range(5)])  # 5 accounts
    alerts = detect(log, threshold=10, window=300, spray_users=5)
    assert [a["technique_id"] for a in alerts] == ["T1110.003"]


def test_below_threshold_no_alert(tmp_path):
    log = write_events(tmp_path, [ev(s) for s in range(0, 8, 2)])  # 4 failures
    assert detect(log, threshold=10, window=300, spray_users=5) == []


def test_other_event_ids_ignored(tmp_path):
    log = write_events(tmp_path, [ev(s, eid=4624) for s in range(20)])  # successful logons
    assert detect(log, threshold=10, window=300, spray_users=5) == []


def test_local_and_empty_ips_ignored(tmp_path):
    events = [ev(s, ip="-") for s in range(15)] + [ev(s, ip="127.0.0.1") for s in range(15)]
    assert detect(write_events(tmp_path, events), threshold=10, window=300, spray_users=5) == []


def test_malformed_lines_skipped(tmp_path):
    p = tmp_path / "events.jsonl"
    p.write_text("not json\n" + "\n".join(json.dumps(ev(s)) for s in range(0, 20, 2)) + "\n")
    assert len(detect(str(p), threshold=10, window=300, spray_users=5)) == 1
