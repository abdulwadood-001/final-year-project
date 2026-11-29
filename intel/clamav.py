"""
HoneyBot-IoT — ClamAV scan of captured samples (FR-AD-07).

The `clamav` container runs clamd with freshclam signature updates. The intel engine
streams every new sample to it (clamd INSTREAM protocol, TCP 3310) – the file is sent as
data and never executed. An infected verdict raises a CRITICAL MALWARE_FAMILY detection
("ClamAV: <signature>") and so an immediate alert.
"""

import logging
import os
import socket
import struct

from common.db import execute, fetchall

log = logging.getLogger("clamav")
HOST = os.environ.get("CLAMAV_HOST", "")            # empty = ClamAV not deployed
PORT = int(os.environ.get("CLAMAV_PORT", 3310))
CAPTURE_DIR = os.environ.get("CAPTURE_DIR", "/app/captures")
CHUNK = 64 * 1024


def scan_bytes(data, host=None, port=None, timeout=60):
    """Return 'OK', 'FOUND <signature>' or raise. Pure socket client, no library."""
    with socket.create_connection((host or HOST, port or PORT), timeout=timeout) as s:
        s.sendall(b"zINSTREAM\0")
        for i in range(0, len(data), CHUNK):
            part = data[i:i + CHUNK]
            s.sendall(struct.pack("!L", len(part)) + part)
        s.sendall(struct.pack("!L", 0))
        reply = b""
        while not reply.endswith(b"\0"):
            got = s.recv(4096)
            if not got:
                break
            reply += got
    text = reply.rstrip(b"\0").decode("utf-8", "replace")      # "stream: OK" | "stream: Eicar-Test-Signature FOUND"
    body = text.split(":", 1)[-1].strip()
    if body.endswith("FOUND"):
        return "FOUND " + body[:-5].strip()
    if body == "OK":
        return "OK"
    raise RuntimeError(f"clamd: {text[:200]}")


def ping(host=None, port=None):
    try:
        with socket.create_connection((host or HOST, port or PORT), timeout=3) as s:
            s.sendall(b"zPING\0")
            return s.recv(16).startswith(b"PONG")
    except OSError:
        return False


def scan_pending(limit=50):
    if not HOST:
        return 0
    rows = fetchall("""SELECT id, sha256 FROM file_captures WHERE av_scanned_at IS NULL ORDER BY id LIMIT %s""", (limit,))
    done, cache = 0, {}
    for cid, sha in rows:
        sha = sha.strip()
        if sha not in cache:
            path = os.path.join(CAPTURE_DIR, sha[:2], f"{sha}.bin")
            try:
                with open(path, "rb") as f:
                    cache[sha] = scan_bytes(f.read())
            except FileNotFoundError:
                cache[sha] = "UNAVAILABLE"
            except Exception as e:
                log.warning("ClamAV not reachable (%s) – will retry", e)
                return done
        execute("UPDATE file_captures SET av_result=%s, av_scanned_at=NOW() WHERE id=%s", (cache[sha], cid))
        done += 1
        if cache[sha].startswith("FOUND"):
            log.info("ClamAV %s → %s", sha[:16], cache[sha])
    return done


def detections():
    """Infected samples of the last 30 minutes → detection dicts for intel/engine.store()."""
    return [dict(ip=ip, attack_type="MALWARE_FAMILY", severity="CRITICAL", protocol=proto, device=dev, session_id=sid,
                 details=f"ClamAV: {sig[6:]} (sha256 {sha[:16]}…)")
            for ip, proto, dev, sid, sig, sha in fetchall("""
                SELECT ip, protocol, device, session_id::text, max(av_result), max(sha256) FROM file_captures
                WHERE av_result LIKE 'FOUND %%' AND av_scanned_at > NOW() - INTERVAL '30 minutes'
                GROUP BY ip, protocol, device, session_id""")]
