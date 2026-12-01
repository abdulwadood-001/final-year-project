"""
HoneyBot-IoT — RTSP honeypot  (device: CCTV camera, port 8554 → publish as 554)

RFC 2326 signalling implemented with asyncio:
    OPTIONS · DESCRIBE · SETUP · PLAY · PAUSE · TEARDOWN · GET_PARAMETER · SET_PARAMETER
    ANNOUNCE / RECORD (stream-injection attempts) are logged and refused.
Authentication: Basic AND Digest (MD5).  Basic gives us the cleartext password;
for Digest we test the response against the device's weak-credential list and
store the digest fields so they can be cracked offline.
DESCRIBE returns the SDP of a real H.264 clip, and PLAY streams it as RTP over the
RTSP connection (video.py), so VLC / ffmpeg show a live camera picture.
"""

import os
import sys
import time
import random
import asyncio
import hashlib
import logging
import secrets
import struct
import re

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from common.db import Session, install_shutdown_handler
from common.state import STATE, start_heartbeat
from common.guard import wait_for_firewall
from common import integrity
from common.creds import is_weak, profile
from common.limits import ConnLimiter
try:
    from rtsp_honeypot import video
except ImportError:            # started as a script from its own folder
    import video

PORT = int(os.environ.get("RTSP_PORT", 8554))
BIND = os.environ.get("HONEYPOT_BIND", "0.0.0.0")      # set 127.0.0.1 for local testing
DEVICE = "cctv"
LIMIT = ConnLimiter(max_per_ip=30)
MAX_SESSION = 1800            # seconds
REALM = "IP Camera(21AB9)"
SERVER = "Rtsp Server/3.0"
VALID_ROUTES = ("/cam/realmonitor", "/Streaming/Channels/101", "/Streaming/Channels/102",
                "/stream1", "/stream2", "/h264", "/live", "/live/ch00_0", "/onvif1", "/11", "/12",
                "/ch0_0.h264", "/video1", "/")
PUBLIC = "OPTIONS, DESCRIBE, SETUP, TEARDOWN, PLAY, PAUSE, GET_PARAMETER, SET_PARAMETER"

logging.basicConfig(level=logging.INFO, format="%(asctime)s | rtsp | %(message)s")
log = logging.getLogger("rtsp")

def camera_channel(url):
    """Camera channel (1–4) a stream URL asks for: Dahua '?channel=N', Hikvision
    '/Streaming/Channels/N01', or '/chN' / '/channelN'; channel 1 otherwise."""
    m = (re.search(r"[?&]channel=(\d+)", url, re.I) or re.search(r"/Channels/(\d)0\d", url, re.I)
         or re.search(r"/ch(?:annel)?(\d+)(?![\d.])", url, re.I))
    n = int(m.group(1)) if m else 1
    return n if 1 <= n <= 4 else 1


def sdp(sess, cam=1):
    """SDP of the clip that is really streamed (video only); the old static SDP if no clip."""
    c = video.clip(cam)
    if c is None:
        return SDP_TEMPLATE.format(sess=sess)
    return ("v=0\r\n"
            f"o=- {sess} 1 IN IP4 0.0.0.0\r\n"
            "s=Media Server\r\nc=IN IP4 0.0.0.0\r\nt=0 0\r\na=control:*\r\n"
            "a=packetization-supported:DH\r\na=range:npt=now-\r\n"
            "m=video 0 RTP/AVP 96\r\na=control:trackID=0\r\n"
            f"a=framerate:{video.FPS}.000000\r\na=rtpmap:96 H264/90000\r\n"
            f"a=fmtp:96 {c.fmtp()}\r\na=recvonly\r\n")


SDP_TEMPLATE = (
    "v=0\r\n"
    "o=- {sess} 1 IN IP4 0.0.0.0\r\n"
    "s=Media Server\r\n"
    "c=IN IP4 0.0.0.0\r\n"
    "t=0 0\r\n"
    "a=control:*\r\n"
    "a=packetization-supported:DH\r\n"
    "a=rtppayloadinfo:1\r\n"
    "a=range:npt=now-\r\n"
    "m=video 0 RTP/AVP 96\r\n"
    "a=control:trackID=0\r\n"
    "a=framerate:25.000000\r\n"
    "a=rtpmap:96 H264/90000\r\n"
    "a=fmtp:96 packetization-mode=1;profile-level-id=64001F;"
    "sprop-parameter-sets=Z2QAH6zZQFAFuhAAAAMAEAAAAwPI8YMZYA==,aOvjyyLA\r\n"
    "a=recvonly\r\n"
    "m=audio 0 RTP/AVP 8\r\n"
    "a=control:trackID=1\r\n"
    "a=rtpmap:8 PCMA/8000\r\n"
    "a=recvonly\r\n"
)


def parse_auth_header(value):
    scheme, _, rest = value.partition(" ")
    params = {k: a or b for k, a, b in re.findall(r'(\w+)=(?:"([^"]*)"|([^,\s]*))', rest)}
    return scheme.lower(), rest.strip(), params


def digest_check(params, method):
    """Return the matching password from the weak list, or None."""
    user = params.get("username", "")
    for u, p in profile("cctv"):
        if u != user:
            continue
        # MD5 is mandated by RTSP/HTTP Digest auth (RFC 2617); not our own secret
        ha1 = hashlib.md5(f"{u}:{params.get('realm', REALM)}:{p}".encode(), usedforsecurity=False).hexdigest()
        ha2 = hashlib.md5(f"{method}:{params.get('uri', '')}".encode(), usedforsecurity=False).hexdigest()
        if params.get("qop"):
            exp = hashlib.md5(f"{ha1}:{params.get('nonce')}:{params.get('nc')}:"
                              f"{params.get('cnonce')}:{params.get('qop')}:{ha2}".encode(), usedforsecurity=False).hexdigest()
        else:
            exp = hashlib.md5(f"{ha1}:{params.get('nonce')}:{ha2}".encode(), usedforsecurity=False).hexdigest()
        if exp == params.get("response"):
            return p
    return None


class RTSPConn:
    def __init__(self, reader, writer):
        self.r, self.w = reader, writer
        peer = writer.get_extra_info("peername") or ("unknown", 0)
        self.ip, self.sport = peer[0], peer[1]
        self.s = Session("RTSP", DEVICE, self.ip, self.sport, PORT)
        self.nonce = secrets.token_hex(16)
        self.authed = False
        self.rtsp_session = None
        self.playing = False
        self.requests = 0
        self.channel = None            # interleaved RTP channel chosen in SETUP
        self.cam = 1                   # camera channel (1–4) from the stream URL
        self.stop = asyncio.Event()
        self.streamer = None

    async def read_request(self):
        while True:
            first = await asyncio.wait_for(self.r.readexactly(1), timeout=60 if not self.streamer else 600)
            if first != b"$":
                break
            # interleaved RTCP from the player ($ channel len payload) – read and ignore
            hdr = await asyncio.wait_for(self.r.readexactly(3), timeout=30)
            await asyncio.wait_for(self.r.readexactly(struct.unpack("!H", hdr[1:])[0]), timeout=30)
        head = first + await asyncio.wait_for(self.r.readuntil(b"\r\n\r\n"), timeout=60)
        if len(head) > 16384:
            raise ValueError("header too large")
        text = head.decode("utf-8", "replace")
        lines = text.split("\r\n")
        parts = lines[0].split(" ")
        if len(parts) != 3 or not parts[2].startswith("RTSP/"):
            return None, lines[0], {}, b""
        method, url, _ = parts
        headers = {}
        for l in lines[1:]:
            if ":" in l:
                k, v = l.split(":", 1)
                headers[k.strip().lower()] = v.strip()
        body = b""
        cl = int(headers.get("content-length", "0") or 0)
        if 0 < cl < 65536:
            body = await self.r.readexactly(cl)
        return method.upper(), url, headers, body

    def reply(self, code, reason, cseq, extra=None, body=""):
        hdr = [f"RTSP/1.0 {code} {reason}", f"CSeq: {cseq}", f"Server: {SERVER}",
               f"Date: {time.strftime('%a, %b %d %Y %H:%M:%S GMT', time.gmtime())}"]
        items = extra if isinstance(extra, list) else list((extra or {}).items())
        for k, v in items:
            hdr.append(f"{k}: {v}")
        if body:
            hdr.append(f"Content-Length: {len(body.encode())}")
        self.w.write(("\r\n".join(hdr) + "\r\n\r\n" + body).encode())

    def unauthorized(self, cseq):
        # many cameras advertise both – naive brute-forcers then send cleartext Basic
        self.reply(401, "Unauthorized", cseq, [
            ("WWW-Authenticate", f'Digest realm="{REALM}", nonce="{self.nonce}", stale="FALSE"'),
            ("WWW-Authenticate", f'Basic realm="{REALM}"')])

    def check_auth(self, method, headers):
        h = headers.get("authorization")
        if not h:
            return False
        scheme, raw, params = parse_auth_header(h)
        if scheme == "basic":
            import base64
            try:
                u, _, p = base64.b64decode(raw).decode("utf-8", "replace").partition(":")
            except Exception:
                u, p = "", ""
            ok = is_weak(DEVICE, u, p)
            self.s.auth(u, p, ok, method="basic", rtsp_method=method)
        elif scheme == "digest":
            pw = digest_check(params, method)
            ok = pw is not None
            self.s.auth(params.get("username", ""), pw, ok, method="digest", rtsp_method=method,
                        digest={k: params.get(k) for k in ("realm", "nonce", "uri", "response",
                                                            "qop", "nc", "cnonce")})
        else:
            return False
        log.info("%s | %s auth %s | %s", self.ip, scheme, self.s.username or params.get("username", ""),
                 "ACCEPT" if ok else "REJECT")
        if ok:
            self.authed = True
        return ok

    def bad_session(self, headers, required):
        """RFC 2326 §12.37: after SETUP the client must send the Session id it was given."""
        sid = headers.get("session", "").split(";")[0].strip()
        return sid != self.rtsp_session if (sid or required) else False

    async def run(self):
        try:
            while True:
                method, url, headers, body = await self.read_request()
                self.requests += 1
                if method is None:
                    self.s.event("malformed", payload=url[:300])
                    self.w.write(b"RTSP/1.0 400 Bad Request\r\n\r\n")
                    await self.w.drain()
                    return
                cseq = headers.get("cseq", "0")
                path = re.sub(r"^rtsp://[^/]*", "", url).split("?")[0] or "/"
                self.s.event("rtsp_request", command=f"{method} {url}"[:500],
                             payload=body.decode("utf-8", "replace")[:2000] if body else None,
                             method=method, url=url[:500], path=path,
                             user_agent=headers.get("user-agent"), cseq=cseq)
                if self.requests == 1:
                    self.s.set_client_version(headers.get("user-agent", "")[:200])
                await self.dispatch(method, url, path, headers, body, cseq)
                await self.w.drain()
                if method == "TEARDOWN":
                    return
        except (asyncio.IncompleteReadError, asyncio.TimeoutError, ConnectionError,
                asyncio.LimitOverrunError):
            pass
        except Exception as e:
            self.s.event("malformed", payload=f"{type(e).__name__}: {e}"[:300])
        finally:
            self.stop.set()
            if self.playing:
                v = max(0, int(STATE.field("cctv", "viewers", "1") or 1) - 1)
                STATE.set("cctv", actor="system", viewers=v)
            self.s.close()
            try:
                self.w.close()
            except Exception:
                pass

    async def dispatch(self, method, url, path, headers, body, cseq):
        if method == "OPTIONS":
            return self.reply(200, "OK", cseq, {"Public": PUBLIC})
        if method in ("ANNOUNCE", "RECORD"):
            self.s.event("stream_injection_attempt", payload=url, method=method)
            return self.reply(405, "Method Not Allowed", cseq, {"Allow": PUBLIC})
        if method not in ("DESCRIBE", "SETUP", "PLAY", "PAUSE", "TEARDOWN",
                          "GET_PARAMETER", "SET_PARAMETER"):
            return self.reply(501, "Not Implemented", cseq)
        base_path = path.split("/trackID")[0].rstrip("/") or "/"
        unknown = method == "DESCRIBE" and not any(
            base_path == r or base_path.startswith(r + "/") or (r != "/" and base_path.startswith(r))
            for r in VALID_ROUTES)
        if unknown:
            # route scanners (Cameradar) probe before they log in, so record it here
            self.s.event("rtsp_route_probe", payload=path)
        if not self.authed and not self.check_auth(method, headers):
            await asyncio.sleep(0.3)
            return self.unauthorized(cseq)
        if method in ("DESCRIBE", "SETUP") and not self.playing:
            self.cam = camera_channel(url)
        if method == "DESCRIBE":
            if unknown:
                return self.reply(404, "Stream Not Found", cseq)
            return self.reply(200, "OK", cseq, {"Content-Base": url.rstrip("/") + "/",
                                                "Content-Type": "application/sdp",
                                                "x-Accept-Dynamic-Rate": "1"},
                              sdp(random.randint(10**9, 10**10), self.cam))
        if method == "SETUP":
            if self.bad_session(headers, required=False):
                return self.reply(454, "Session Not Found", cseq)
            transport = headers.get("transport", "RTP/AVP;unicast;client_port=5000-5001")
            m = re.search(r"interleaved=(\d+)", transport)
            if not m:
                # UDP would need a NEW outbound connection to the attacker, which the isolation
                # firewall blocks – answer like a camera behind NAT; players retry over TCP
                self.s.event("rtsp_udp_setup", payload=transport[:200])
                return self.reply(461, "Unsupported Transport", cseq)
            if path.split("/trackID=")[-1] not in ("0", path) and "trackID" in path:
                return self.reply(404, "Stream Not Found", cseq)      # only the video track exists
            self.channel = min(int(m.group(1)), 254)
            self.rtsp_session = self.rtsp_session or f"{random.randint(10**8, 10**9)}"
            tr = f"RTP/AVP/TCP;unicast;interleaved={self.channel}-{self.channel + 1};ssrc={secrets.token_hex(4).upper()}"
            return self.reply(200, "OK", cseq, {"Session": f"{self.rtsp_session};timeout=60",
                                                "Transport": tr})
        if method in ("PLAY", "PAUSE", "TEARDOWN"):
            if not self.rtsp_session:
                return self.reply(455, "Method Not Valid in This State", cseq)
            if self.bad_session(headers, required=True):
                return self.reply(454, "Session Not Found", cseq)
        if method == "PLAY":
            if not self.playing:
                self.playing = True
                v = int(STATE.field("cctv", "viewers", "0") or 0) + 1
                STATE.set("cctv", actor=f"rtsp:{self.ip}", viewers=v)
                self.s.event("stream_access", payload=url, path=path, channel=self.cam)
            self.reply(200, "OK", cseq, {"Session": self.rtsp_session or "0", "Range": "npt=0.000-",
                                         "RTP-Info": f"url={url.rstrip('/')}/trackID=0;seq=0;rtptime=0"})
            await self.w.drain()
            if self.channel is not None and (self.streamer is None or self.streamer.done()):
                self.stop.clear()

                def done(nbytes, secs):
                    self.s.event("stream_sent", payload=f"{nbytes} bytes in {secs:.0f} s", bytes=nbytes,
                                 seconds=round(secs, 1))
                self.streamer = asyncio.create_task(video.stream(self.w, self.channel, self.stop, done,
                                                                  cam=self.cam))
            return None
        if method in ("PAUSE", "TEARDOWN"):
            self.stop.set()
        if method in ("PAUSE", "GET_PARAMETER", "SET_PARAMETER", "TEARDOWN"):
            return self.reply(200, "OK", cseq, {"Session": self.rtsp_session or "0"})


async def handle(reader, writer):
    ip = (writer.get_extra_info("peername") or ("unknown", 0))[0]
    if not LIMIT.acquire(ip):
        c = RTSPConn(reader, writer)
        c.s.event("rate_limited")
        c.s.close("rate_limited")
        writer.close()
        return
    try:
        await asyncio.wait_for(RTSPConn(reader, writer).run(), timeout=MAX_SESSION)
    except asyncio.TimeoutError:
        pass
    finally:
        LIMIT.release(ip)


async def main():
    install_shutdown_handler()
    wait_for_firewall()                 # fail closed: no isolation, no honeypot
    integrity.guard()                   # exits if the code is not the clean image
    STATE.init_defaults()
    start_heartbeat("rtsp", port=PORT, device=DEVICE, protocol="RTSP")
    server = await asyncio.start_server(handle, BIND, PORT, limit=32768)
    log.info("RTSP honeypot (CCTV) listening on :%d", PORT)
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    asyncio.run(main())
