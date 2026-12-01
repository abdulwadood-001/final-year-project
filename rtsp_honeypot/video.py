"""
HoneyBot-IoT — real H.264 video for the fake camera (FR-CC-01, FR-RT-02).

A short synthetic clip per channel (media/camera.h264 for channel 1, camera_ch2..4.h264,
made by make_clip.py) is played in a loop as an
RTP stream (RFC 6184: single NAL unit packets, FU-A fragments for large NAL units) inside
the RTSP TCP connection ("interleaved", RFC 2326 §10.12). UDP is not offered: sending UDP to
the attacker would be a NEW outbound connection, which the isolation firewall blocks on
purpose – so the camera answers UDP set-ups with 461 Unsupported Transport, as cameras
behind NAT do, and players such as VLC and ffmpeg retry over TCP.
"""

import asyncio
import base64
import os
import random
import struct
import time

MEDIA = os.path.join(os.path.dirname(os.path.abspath(__file__)), "media")
CLIP = os.environ.get("RTSP_CLIP", os.path.join(MEDIA, "camera.h264"))
CHANNELS = (1, 2, 3, 4)
FPS = 12
CLOCK = 90000
MTU = 1400
MAX_SECONDS = int(os.environ.get("RTSP_MAX_STREAM_SECONDS", 600))
MAX_STREAMS = int(os.environ.get("RTSP_MAX_STREAMS", 10))
_active = {"n": 0}


def split_nals(data):
    """Annex-B byte stream → list of NAL units (without start codes)."""
    out, i, n = [], 0, len(data)
    starts = []
    while i < n - 3:
        if data[i] == 0 and data[i + 1] == 0 and (data[i + 2] == 1 or (data[i + 2] == 0 and i + 3 < n and data[i + 3] == 1)):
            sc = 3 if data[i + 2] == 1 else 4
            starts.append((i, i + sc))
            i += sc
        else:
            i += 1
    for k, (s, body) in enumerate(starts):
        end = starts[k + 1][0] if k + 1 < len(starts) else n
        nal = data[body:end].rstrip(b"\x00") if k + 1 < len(starts) else data[body:end]
        if nal:
            out.append(nal)
    return out


def access_units(nals):
    """Group NAL units into frames: a new frame starts at SPS/AUD or at a slice with first_mb == 0."""
    frames, cur, has_slice = [], [], False
    for nal in nals:
        t = nal[0] & 0x1F
        first_mb_zero = t in (1, 5) and len(nal) > 1 and nal[1] & 0x80
        if (t in (7, 9) or first_mb_zero) and has_slice:
            frames.append(cur)
            cur, has_slice = [], False
        cur.append(nal)
        has_slice = has_slice or t in (1, 5)
    if cur and has_slice:
        frames.append(cur)
    return frames


class Clip:
    def __init__(self, path=CLIP):
        with open(path, "rb") as f:
            nals = split_nals(f.read())
        self.sps = next(n for n in nals if n[0] & 0x1F == 7)
        self.pps = next(n for n in nals if n[0] & 0x1F == 8)
        self.frames = access_units(nals)

    def fmtp(self):
        return (f"packetization-mode=1;profile-level-id={self.sps[1:4].hex()};sprop-parameter-sets="
                f"{base64.b64encode(self.sps).decode()},{base64.b64encode(self.pps).decode()}")


_clips = {}


def clip_path(cam=1):
    return CLIP if cam == 1 else os.path.join(MEDIA, f"camera_ch{cam}.h264")


def clip(cam=1):
    """The clip of camera channel `cam` (1–4); channel 1 if that channel has no clip."""
    cam = cam if cam in CHANNELS else 1
    if cam not in _clips:
        path = clip_path(cam)
        if os.path.exists(path):
            _clips[cam] = Clip(path)
        elif cam != 1:
            return clip(1)
        else:
            return None
    return _clips[cam]


def packetize(nal, seq, ts, ssrc, last_in_frame):
    """One NAL unit → list of RTP packets (RFC 6184 §5.6 single NAL, §5.8 FU-A)."""
    def rtp(payload, marker):
        nonlocal seq
        hdr = struct.pack("!BBHII", 0x80, (0x80 if marker else 0) | 96, seq & 0xFFFF, ts & 0xFFFFFFFF, ssrc)
        seq += 1
        return hdr + payload
    if len(nal) <= MTU:
        return [rtp(nal, last_in_frame)], seq
    out, nri, typ, body = [], nal[0] & 0x60, nal[0] & 0x1F, nal[1:]
    for i in range(0, len(body), MTU):
        part = body[i:i + MTU]
        start, end = i == 0, i + MTU >= len(body)
        fu = bytes([nri | 28, (0x80 if start else 0) | (0x40 if end else 0) | typ])
        out.append(rtp(fu + part, last_in_frame and end))
    return out, seq


async def stream(writer, channel, stop, session_event=None, cam=1):
    """Send the looped clip of camera channel `cam` (interleaved RTP `channel`) until `stop`
    is set, the client leaves or MAX_SECONDS pass."""
    c = clip(cam)
    if c is None or _active["n"] >= MAX_STREAMS:
        return 0
    _active["n"] += 1
    sent, seq, ssrc = 0, random.randint(0, 65535), random.getrandbits(32)
    ts0, t0 = random.getrandbits(31), time.monotonic()
    try:
        k = 0
        while not stop.is_set() and time.monotonic() - t0 < MAX_SECONDS:
            frame = c.frames[k % len(c.frames)]
            ts = ts0 + k * (CLOCK // FPS)
            for j, nal in enumerate(frame):
                pkts, seq = packetize(nal, seq, ts, ssrc, j == len(frame) - 1)
                for p in pkts:
                    writer.write(b"$" + bytes([channel]) + struct.pack("!H", len(p)) + p)
                    sent += len(p) + 4
            await writer.drain()
            k += 1
            delay = t0 + k / FPS - time.monotonic()
            if delay > 0:
                try:
                    await asyncio.wait_for(stop.wait(), timeout=delay)
                except asyncio.TimeoutError:
                    pass
    except (ConnectionError, OSError):
        pass
    finally:
        _active["n"] -= 1
        if session_event:
            session_event(sent, time.monotonic() - t0)
    return sent
