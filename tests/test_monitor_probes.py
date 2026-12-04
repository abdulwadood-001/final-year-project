"""Health probes (deploy/vps/uptime.sh) must not fill the event store, real activity must."""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from common import db  # noqa: E402


def _capture(monkeypatch):
    seen = []
    monkeypatch.setattr(db, "_enqueue", lambda kind, *a: seen.append(kind))
    monkeypatch.setattr(db, "_get_redis", lambda: None)
    monkeypatch.setattr(db, "MONITOR_IPS", {"172.31.76.1"})
    return seen


def test_probe_that_only_connects_is_not_stored(monkeypatch):
    seen = _capture(monkeypatch)
    s = db.Session("SSH", "smartlock", "172.31.76.1", 40000, 22)
    s.set_client_version("SSH-2.0-probe")
    s.event("malformed", error="EOF during banner")       # what Paramiko reports for a bare TCP probe
    s.close("probe")
    assert seen == []


def test_probe_address_doing_more_is_stored_in_order(monkeypatch):
    seen = _capture(monkeypatch)
    s = db.Session("Telnet", "sensor", "172.31.76.1", 40001, 23)
    s.auth("root", "root", True)
    s.close()
    assert seen[:3] == ["session", "event", "event"]          # insert, connect, auth
    assert seen[-1] == "session_close"


def test_other_addresses_are_stored_at_once(monkeypatch):
    seen = _capture(monkeypatch)
    s = db.Session("SSH", "smartlock", "203.0.113.9", 40002, 22)
    assert seen == ["session", "event"]
    s.close()
    assert seen[-2:] == ["event", "session_close"]
