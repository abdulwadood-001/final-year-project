"""
HoneyBot-IoT — tests for the final-milestone features: ClamAV client, PCAP per session,
GreyNoise, firewall guard, code integrity, H.264/RTP video, alert routing (Slack,
per-protocol/device thresholds), boot sequence, login, KPIs and JSON export.
"""
import io
import json
import os
import socket
import struct
import sys
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("REDIS_URL", "redis://127.0.0.1:1/0")
os.environ.setdefault("DB_CONNECT_RETRIES", "1")

import pytest

from test_v07 import FakeSession, needs_db

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


# ── ClamAV INSTREAM client against a fake clamd ────────────────────────────
def _fake_clamd(reply):
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    got = {}

    def serve():
        c, _ = srv.accept()
        buf = b""
        while not buf.endswith(b"\0\0\0\0"):
            buf += c.recv(65536)
        got["raw"] = buf
        c.sendall(reply)
        c.close()
        srv.close()
    threading.Thread(target=serve, daemon=True).start()
    return srv.getsockname()[1], got


def test_clamav_instream_protocol():
    from intel import clamav
    port, got = _fake_clamd(b"stream: Eicar-Test-Signature FOUND\0")
    data = b"X" * 150_000
    assert clamav.scan_bytes(data, "127.0.0.1", port) == "FOUND Eicar-Test-Signature"
    raw = got["raw"]
    assert raw.startswith(b"zINSTREAM\0")
    body, off, total = raw[10:], 0, b""
    while True:                                           # chunked: <len><data> … <0>
        n = struct.unpack("!L", body[off:off + 4])[0]
        off += 4
        if not n:
            break
        total += body[off:off + n]
        off += n
    assert total == data
    port, _ = _fake_clamd(b"stream: OK\0")
    assert clamav.scan_bytes(b"clean", "127.0.0.1", port) == "OK"


# ── PCAP cut per session ────────────────────────────────────────────────────
def _pkt(src, sp, dst, dp, payload=b"x"):
    ip = bytes([0x45, 0, 0, 40, 0, 0, 0, 0, 64, 6, 0, 0]) + bytes(map(int, src.split("."))) + bytes(map(int, dst.split(".")))
    return b"\x00" * 12 + b"\x08\x00" + ip + struct.pack("!HH", sp, dp) + b"\x00" * 16 + payload


def test_pcap_cut_keeps_only_the_session(tmp_path):
    from intel.pcap import session_pcap, _packets
    t = datetime(2026, 12, 1, 10, 0, tzinfo=timezone.utc).timestamp()
    pkts = [(t + 1, _pkt("203.0.113.5", 40000, "172.31.76.3", 2222)), (t + 2, _pkt("172.31.76.3", 2222, "203.0.113.5", 40000)),
            (t + 3, _pkt("203.0.113.5", 40001, "172.31.76.3", 2222)),             # other connection
            (t + 4, _pkt("198.51.100.7", 40000, "172.31.76.3", 2222)),            # other attacker
            (t + 999, _pkt("203.0.113.5", 40000, "172.31.76.3", 2222))]           # after the session
    f = tmp_path / "honeynet-20261201-10.pcap"
    with open(f, "wb") as o:
        o.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for ts, d in pkts:
            o.write(struct.pack("<IIII", int(ts), int((ts % 1) * 1e6), len(d), len(d)) + d)
    os.utime(f, (t + 10, t + 10))
    start = datetime.fromtimestamp(t, timezone.utc)
    data, n = session_pcap("203.0.113.5", 40000, start, start + timedelta(seconds=10), pcap_dir=str(tmp_path))
    assert n == 2 and data[:4] == b"\xd4\xc3\xb2\xa1"
    out = tmp_path / "s.pcap"
    out.write_bytes(data)
    assert len([p for p in _packets(str(out)) if p[0] != "header"]) == 2


# ── GreyNoise ───────────────────────────────────────────────────────────────
def test_greynoise_parsing_and_404(monkeypatch):
    from intel import reputation
    import urllib.error

    class R(io.BytesIO):
        def __enter__(self): return self
        def __exit__(self, *a): pass

    def fake(req, timeout=0):
        if req.full_url.endswith("8.8.8.8"):
            raise urllib.error.HTTPError(req.full_url, 404, "not found", {}, None)
        return R(json.dumps({"ip": "1.2.3.4", "noise": True, "riot": False, "classification": "malicious",
                             "name": "unknown", "link": "https://viz.greynoise.io/ip/1.2.3.4",
                             "last_seen": "2026-11-29"}).encode())
    monkeypatch.setattr(reputation.urllib.request, "urlopen", fake)
    d = reputation.lookup("1.2.3.4")
    assert d["noise"] and d["classification"] == "malicious"
    assert reputation.lookup("8.8.8.8")["classification"] == "unknown"


# ── firewall guard ──────────────────────────────────────────────────────────
def test_guard_waits_for_a_fresh_heartbeat(tmp_path, monkeypatch):
    from common import guard
    f = tmp_path / "ok"
    monkeypatch.setattr(guard, "STATE_FILE", str(f))
    monkeypatch.setattr(guard, "MAX_AGE", 30)
    assert not guard.firewall_ok() and guard.wait_for_firewall(timeout=0.1) is False
    f.write_text("now")
    assert guard.firewall_ok()
    old = time.time() - 120
    os.utime(f, (old, old))
    assert not guard.firewall_ok()
    monkeypatch.setattr(guard, "STATE_FILE", "")
    assert guard.firewall_ok()                            # disabled outside Docker


# ── code integrity ──────────────────────────────────────────────────────────
def test_integrity_detects_changes(tmp_path, monkeypatch):
    from common import integrity
    (tmp_path / "common").mkdir()
    (tmp_path / "common" / "a.py").write_text("print(1)")
    (tmp_path / "data").mkdir()
    (tmp_path / "data" / "key").write_text("runtime data is ignored")
    m = integrity.compute(str(tmp_path))
    (tmp_path / "INTEGRITY.json").write_text(json.dumps(m))
    assert integrity.check(str(tmp_path)) == []
    (tmp_path / "data" / "key").write_text("changed")
    assert integrity.check(str(tmp_path)) == []
    (tmp_path / "common" / "a.py").write_text("print('backdoor')")
    (tmp_path / "common" / "b.py").write_text("")
    assert sorted(integrity.check(str(tmp_path))) == ["added: common/b.py", "changed: common/a.py"]


# ── H.264 / RTP ─────────────────────────────────────────────────────────────
def test_clip_and_rtp_packetisation():
    from rtsp_honeypot import video
    c = video.Clip()
    assert len(c.frames) == 120 and c.sps[0] & 0x1F == 7 and c.pps[0] & 0x1F == 8
    assert "profile-level-id=42" in c.fmtp()                   # Baseline
    big = bytes([0x65]) + os.urandom(5000)
    pkts, seq = video.packetize(big, 10, 1234, 0xABCD, True)
    assert len(pkts) == 4 and seq == 14
    assert all(len(p) <= 12 + 2 + video.MTU for p in pkts)
    fu = [p[12:] for p in pkts]
    assert fu[0][0] & 0x1F == 28 and fu[0][1] & 0x80 and fu[-1][1] & 0x40 and (fu[0][1] & 0x1F) == 5
    assert b"".join(f[2:] for f in fu) == big[1:]
    assert pkts[-1][1] & 0x80 and not pkts[0][1] & 0x80        # marker on the last packet of the frame
    small, _ = video.packetize(bytes([0x41, 1, 2]), 0, 0, 1, False)
    assert len(small) == 1 and small[0][12:] == bytes([0x41, 1, 2])


def test_rtsp_streams_video_over_tcp(monkeypatch):
    import asyncio
    from rtsp_honeypot import rtsp_honeypot as r
    class S(FakeSession):
        username = None

        def auth(self, u, p, ok, **kw):
            self.events.append(("auth", dict(kw, username=u, success=ok)))

        def set_client_version(self, v):
            pass

        def close(self, reason="closed"):
            pass
    monkeypatch.setattr(r, "Session", lambda *a, **k: S(protocol="RTSP", device="cctv"))
    monkeypatch.setattr(r.video, "MAX_SECONDS", 1)

    async def run():
        srv = await asyncio.start_server(lambda rd, wr: r.RTSPConn(rd, wr).run(), "127.0.0.1", 0)
        port = srv.sockets[0].getsockname()[1]
        rd, wr = await asyncio.open_connection("127.0.0.1", port)
        url = f"rtsp://127.0.0.1:{port}/cam/realmonitor"
        auth = "Authorization: Basic YWRtaW46YWRtaW4=\r\n"

        async def req(method, extra="", track=""):
            wr.write(f"{method} {url}{track} RTSP/1.0\r\nCSeq: 1\r\n{auth}{extra}\r\n".encode())
            await wr.drain()
            head = await rd.readuntil(b"\r\n\r\n")
            n = int((head.split(b"Content-Length: ")[1].split(b"\r\n")[0]) if b"Content-Length" in head else 0)
            body = await rd.readexactly(n) if n else b""
            return head.decode(), body.decode()
        h, sdp = await req("DESCRIBE")
        assert "200 OK" in h and "sprop-parameter-sets=" in sdp and "m=audio" not in sdp
        h, _ = await req("SETUP", "Transport: RTP/AVP;unicast;client_port=5000-5001\r\n", "/trackID=0")
        assert "461" in h                                     # no UDP from behind the firewall
        h, _ = await req("SETUP", "Transport: RTP/AVP/TCP;unicast;interleaved=0-1\r\n", "/trackID=0")
        sess = h.split("Session: ")[1].split(";")[0]
        h, _ = await req("PLAY", f"Session: {sess}\r\n")
        assert "200 OK" in h
        got, nal_types = 0, set()
        end = time.time() + 3
        while time.time() < end and got < 40:
            b = await asyncio.wait_for(rd.readexactly(4), 3)
            assert b[0:1] == b"$" and b[1] == 0
            p = await rd.readexactly(struct.unpack("!H", b[2:])[0])
            assert p[0] == 0x80 and p[1] & 0x7F == 96
            nal_types.add(p[12] & 0x1F)
            got += 1
        wr.close()
        srv.close()
        return got, nal_types
    got, types = asyncio.run(run())
    assert got >= 40 and types & {1, 5, 7, 8, 28}


# ── alerts ──────────────────────────────────────────────────────────────────
def test_thresholds_per_protocol_and_device(monkeypatch):
    from alerts import notifier
    monkeypatch.setattr(notifier, "_cfg", {"min_severity": "HIGH",
                                           "devices": {"sensor": {"min_severity": "MEDIUM"}},
                                           "types": {"BRUTE_FORCE": {"min_severity": "HIGH",
                                                                     "protocols": {"SSH": {"min_severity": "CRITICAL"}}},
                                                     "WEB_SCAN": {"devices": {"cctv": {"enabled": False}}}}})
    d = lambda t, s, p=None, dev=None: dict(attack_type=t, severity=s, protocol=p, device=dev)
    assert not notifier._passes_threshold(d("BRUTE_FORCE", "HIGH", "SSH", "smartlock"))
    assert notifier._passes_threshold(d("BRUTE_FORCE", "CRITICAL", "SSH", "smartlock"))
    assert notifier._passes_threshold(d("BRUTE_FORCE", "HIGH", "Telnet", "smartlock"))
    assert notifier._passes_threshold(d("BOTNET_C2", "MEDIUM", "MQTT", "sensor"))
    assert not notifier._passes_threshold(d("WEB_SCAN", "CRITICAL", "HTTP", "cctv"))
    monkeypatch.setattr(notifier, "_cfg", None)


def test_slack_needs_a_slack_url(monkeypatch):
    from alerts import notifier
    monkeypatch.setattr(notifier, "_cfg", {})
    monkeypatch.delenv("SLACK_WEBHOOK_URL", raising=False)
    assert notifier.send_slack("x")[0] == "disabled"
    monkeypatch.setenv("SLACK_WEBHOOK_URL", "https://evil.example/hook")
    assert notifier.send_slack("x")[0] == "failed"
    sent = {}

    class R:
        status = 200
        def __enter__(self): return self
        def __exit__(self, *a): pass
    monkeypatch.setenv("SLACK_WEBHOOK_URL", "https://hooks.slack.com/services/T/B/x")
    monkeypatch.setattr(notifier.urllib.request, "urlopen", lambda req, timeout=0: (sent.update(body=req.data), R())[1])
    assert notifier.send_slack("hello")[0] == "sent" and json.loads(sent["body"]) == {"text": "hello"}
    monkeypatch.setattr(notifier, "_cfg", None)


def test_alert_text_has_credentials_and_ai():
    from alerts.notifier import format_text, format_html
    det = dict(attack_type="BRUTE_FORCE", severity="HIGH", ip="1.2.3.4", details="x", device="smartlock",
               protocol="SSH", mitre=[], mitre_names=[], timestamp="now")
    ctx = {"creds": "root/root ✔", "ai": "brute_force (97% confidence), novelty 0.12"}
    t = format_text(det, "", ctx)
    assert "Credentials: root/root" in t and "AI assessment: brute_force" in t
    assert "AI assessment" in format_html(det, "", ctx)


# ── boot sequence ───────────────────────────────────────────────────────────
def test_reboot_takes_the_device_away():
    from common.state import DeviceState
    from common.fakeshell import FakeShell
    st = DeviceState()
    s = FakeSession()
    sh = FakeShell("smartlock", session=s, state=st)
    out, ex = sh.run("reboot")
    assert ex and "going down for reboot" in out and st.booting("smartlock")
    assert s.of("state_change")[0]["value"] == "rebooting"
    st.set("smartlock", boot_until="0", booted_at=str(time.time() - 5))
    up = FakeShell("smartlock", state=st).run("cat /proc/uptime")[0]
    assert float(up.split()[0]) < 60                              # uptime starts again after the reboot
    assert "Booting Linux" in FakeShell("smartlock", state=st).run("dmesg")[0]


# ── login (needs Redis: uses an in-memory fake) ─────────────────────────────
@pytest.fixture
def auth_client(tmp_path, monkeypatch):
    pytest.importorskip("httpx")
    fakeredis = pytest.importorskip("fakeredis")
    import warnings
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        crypt = pytest.importorskip("crypt")
    h = crypt.crypt("correct horse battery", crypt.mksalt(crypt.METHOD_BLOWFISH, rounds=1 << 4))
    if not h or not h.startswith("$2"):
        pytest.skip("no bcrypt in this libc")
    (tmp_path / ".htpasswd").write_text(f"admin:{h}\n")
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    from api import auth
    r = fakeredis.FakeRedis(decode_responses=True)
    monkeypatch.setattr(auth, "AUTH_DIR", str(tmp_path))
    monkeypatch.setattr(auth, "redis_client", lambda: r)
    monkeypatch.setattr(auth.time, "sleep", lambda s: None)
    app = FastAPI()
    app.include_router(auth.router)
    return TestClient(app, base_url="https://testserver"), r


def test_login_session_and_idle_expiry(auth_client):
    c, r = auth_client
    assert c.get("/auth/check").status_code == 401
    bad = c.post("/auth/login", data={"username": "admin", "password": "nope"}, follow_redirects=False)
    assert bad.status_code == 401
    ok = c.post("/auth/login", data={"username": "admin", "password": "correct horse battery", "next": "/ai"},
                follow_redirects=False)
    assert ok.status_code == 303 and ok.headers["location"] == "/ai"
    cookie = ok.headers["set-cookie"].lower()
    assert "httponly" in cookie and "secure" in cookie and "samesite=strict" in cookie
    assert c.get("/auth/check").status_code == 204
    key = next(iter(r.scan_iter("auth:session:*")))
    r.expire(key, 5)
    c.get("/auth/check")
    assert r.ttl(key) > 3000                                    # sliding 60-minute idle timeout
    assert c.get("/auth/check", headers={"x-original-method": "POST", "origin": "https://evil.example",
                                         "x-original-host": "testserver"}).status_code == 403
    c.post("/auth/logout", follow_redirects=False)
    assert c.get("/auth/check").status_code == 401


def test_login_lockout_and_open_redirect(auth_client):
    c, r = auth_client
    for _ in range(10):
        c.post("/auth/login", data={"username": "admin", "password": "x"})
    assert c.post("/auth/login", data={"username": "admin", "password": "correct horse battery"}).status_code == 429
    r.flushall()
    ok = c.post("/auth/login", data={"username": "admin", "password": "correct horse battery",
                                     "next": "https://evil.example/"}, follow_redirects=False)
    assert ok.headers["location"] == "/"
    assert 'value="/"' in c.get("/auth/login?next=//evil.example").text


# ── API additions (PostgreSQL) ──────────────────────────────────────────────
@needs_db
def test_kpi_json_export_and_reputation_endpoint():
    pytest.importorskip("httpx")
    from fastapi.testclient import TestClient
    from common.db import Session, flush
    from common.fakeshell import FakeShell
    from api import api
    ip = f"198.21.{uuid.uuid4().int % 250}.{uuid.uuid4().int % 250}"
    s = Session("SSH", "smartlock", ip, 1, 2222)
    s.auth("root", "root", True)
    sh = FakeShell("smartlock", session=s)
    for cmd in ("id", "uname -a", "ps", "ls /", "cat /etc/passwd", "id"):
        sh.run(cmd)
    s.close()
    flush(10)
    c = TestClient(api.app)
    k = c.get("/api/kpi?hours=1").json()
    ssh = next(p for p in k["by_protocol"] if p["protocol"] == "SSH")
    assert ssh["sessions"] >= 1 and float(ssh["avg_unique_commands"]) > 0 and k["targets"]["avg_unique_commands"] == 5
    from common.privacy import pseudonym
    ev = c.get("/api/export/events.json?hours=1").json()                  # FR-TI-09: pseudonyms by default
    assert any(e["ip"] == pseudonym(ip) for e in ev) and not any(e["ip"] == ip for e in ev)
    raw = c.get("/api/export/events.json?hours=1&raw_ips=true").json()
    assert any(e["ip"] == ip and e["event_type"] == "command" for e in raw)
    assert ip not in c.get("/api/export/events.csv?hours=1").text
    assert "reputation" in c.get(f"/api/attackers/{ip}").json()
    assert c.get("/api/sessions/00000000-0000-0000-0000-000000000000/pcap").status_code == 404
