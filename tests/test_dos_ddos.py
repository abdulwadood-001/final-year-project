"""
HoneyBot-IoT — denial-of-service detection (intel.rules.denial_of_service).

    DOS_FLOOD        one source opening a burst of connections   -> T1499 / ICS T0814
    DISTRIBUTED_DOS  many sources flooding at once (botnet DDoS)  -> T1498 / T1499

A single test host cannot forge many source IPs, so the live simulator (scenario
"dos") exercises the single-source flood over the network and this test drives the
distributed case straight through the rule by inserting sessions from many IPs.
Each test uses a unique protocol string so the global DDoS rule is isolated from
other sessions in the shared test database, and small monkeypatched thresholds keep
it fast.
"""
import os
import sys
import uuid

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from test_v07 import needs_db          # noqa: E402


def _ip():
    return f"198.21.{uuid.uuid4().int % 250}.{uuid.uuid4().int % 250}"


def test_dos_types_are_mapped_everywhere():
    from intel.mitre import TECHNIQUES_BY_TYPE, NAMES
    from ml.features import TYPE_TO_CLASS
    from ml.narrator import ADVICE
    import yaml
    cfg = yaml.safe_load(open(os.path.join(os.path.dirname(__file__), "..", "alerts", "alerts.yaml"),
                              encoding="utf-8"))
    for t in ("DOS_FLOOD", "DISTRIBUTED_DOS"):
        assert TECHNIQUES_BY_TYPE[t] and all(i in NAMES for i in TECHNIQUES_BY_TYPE[t]), t
        assert t in TYPE_TO_CLASS and t in ADVICE and t in cfg["types"], t


@needs_db
def test_dos_flood_single_source(monkeypatch):
    from common.db import Session, flush
    from intel import rules
    monkeypatch.setattr(rules, "DOS_THRESHOLD", 5)
    ip = _ip()
    proto = "HTTPDOS_" + uuid.uuid4().hex[:6]
    for i in range(6):                               # 6 >= 5 -> fires, 6 < 15 -> HIGH not CRITICAL
        Session(proto, "cctv", ip, 40000 + i, 8080).close()
    flush(10)
    got = {d["attack_type"]: d for d in rules.denial_of_service() if d["ip"] == ip}
    assert "DOS_FLOOD" in got, "single-source connection flood not detected"
    assert got["DOS_FLOOD"]["protocol"] == proto
    assert got["DOS_FLOOD"]["severity"] == "HIGH"


@needs_db
def test_dos_flood_severity_escalates(monkeypatch):
    from common.db import Session, flush
    from intel import rules
    monkeypatch.setattr(rules, "DOS_THRESHOLD", 5)
    ip = _ip()
    proto = "HTTPDOS_" + uuid.uuid4().hex[:6]
    for i in range(16):                              # 16 >= 5*3 -> CRITICAL
        Session(proto, "cctv", ip, 40000 + i, 8080).close()
    flush(10)
    got = {d["attack_type"]: d for d in rules.denial_of_service() if d["ip"] == ip}
    assert got["DOS_FLOOD"]["severity"] == "CRITICAL"


@needs_db
def test_distributed_dos_many_sources(monkeypatch):
    from common.db import Session, flush
    from intel import rules
    monkeypatch.setattr(rules, "DDOS_MIN_IPS", 3)
    monkeypatch.setattr(rules, "DDOS_THRESHOLD", 9)
    monkeypatch.setattr(rules, "DOS_THRESHOLD", 1000)     # isolate: do not also trip single-source DoS
    proto = "HTTPDDOS_" + uuid.uuid4().hex[:6]
    ips = [_ip() for _ in range(4)]
    for ip in ips:
        for i in range(3):                           # 4 ips x 3 = 12 >= 9, 4 distinct >= 3
            Session(proto, "cctv", ip, 40000 + i, 8080).close()
    flush(10)
    ddos = [d for d in rules.denial_of_service()
            if d["attack_type"] == "DISTRIBUTED_DOS" and d["protocol"] == proto]
    assert len(ddos) == 1, "distributed flood from many sources not detected"
    assert ddos[0]["severity"] == "CRITICAL"
    assert "distinct sources" in ddos[0]["details"]
    assert "DOS_FLOOD" not in {d["attack_type"] for d in ddos}       # not mislabelled as single-source


@needs_db
def test_no_false_dos_on_light_traffic(monkeypatch):
    from common.db import Session, flush
    from intel import rules
    monkeypatch.setattr(rules, "DOS_THRESHOLD", 40)
    monkeypatch.setattr(rules, "DDOS_MIN_IPS", 5)
    monkeypatch.setattr(rules, "DDOS_THRESHOLD", 150)
    proto = "HTTPQUIET_" + uuid.uuid4().hex[:6]
    for i in range(4):                               # ordinary trickle: well under both thresholds
        Session(proto, "cctv", _ip(), 40000 + i, 8080).close()
    flush(10)
    hits = [d for d in rules.denial_of_service() if d["protocol"] == proto]
    assert hits == [], "DoS/DDoS rule fired on ordinary low-volume traffic"
