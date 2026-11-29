"""
HoneyBot-IoT — packet capture per session (FR-AD-08, NFR-P-04).

The `pcap` service runs tcpdump on the honeynet bridge (every packet between attackers and
honeypots) into hourly rotating files in the `pcap` volume. This module cuts the packets of
ONE session out of those files – same attacker IP and port, same time window – so a
session can be downloaded as its own .pcap for Wireshark (forensic replay).

Pure Python: classic pcap format, Ethernet/IPv4/TCP/UDP headers only.
"""

import glob
import io
import os
import struct
from datetime import datetime, timezone

PCAP_DIR = os.environ.get("PCAP_DIR", "/pcap")
MAGIC = {b"\xd4\xc3\xb2\xa1": "<", b"\xa1\xb2\xc3\xd4": ">", b"\x4d\x3c\xb2\xa1": "<", b"\xa1\xb2\x3c\x4d": ">"}


def _packets(path):
    with open(path, "rb") as f:
        head = f.read(24)
        if len(head) < 24 or head[:4] not in MAGIC:
            return
        e = MAGIC[head[:4]]
        nano = head[:4] in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")
        linktype = struct.unpack(e + "I", head[20:24])[0]
        yield ("header", head, linktype)
        while True:
            rec = f.read(16)
            if len(rec) < 16:
                return
            sec, frac, incl, orig = struct.unpack(e + "IIII", rec)
            data = f.read(incl)
            if len(data) < incl:
                return                       # file still being written
            yield (sec + frac / (1e9 if nano else 1e6), rec + data, data)


def _endpoints(data, linktype):
    """(src_ip, src_port, dst_ip, dst_port) of an IPv4 TCP/UDP frame, else None."""
    off = 14 if linktype == 1 else 16 if linktype == 113 else 0 if linktype in (101, 228) else None
    if off is None or len(data) < off + 20:
        return None
    if linktype == 1:
        etype = struct.unpack("!H", data[12:14])[0]
        if etype == 0x8100:                  # VLAN tag
            off, etype = 18, struct.unpack("!H", data[16:18])[0]
        if etype != 0x0800:
            return None
    ip = data[off:]
    if ip[0] >> 4 != 4 or ip[9] not in (6, 17):
        return None
    ihl = (ip[0] & 0x0F) * 4
    sp, dp = struct.unpack("!HH", ip[ihl:ihl + 4])
    return ".".join(map(str, ip[12:16])), sp, ".".join(map(str, ip[16:20])), dp


def session_pcap(ip, src_port, start, end, slack=5.0, pcap_dir=None):
    """Bytes of a .pcap with every packet between ip:src_port and the honeypot in [start, end]."""
    t0 = start.timestamp() - slack
    t1 = (end or datetime.now(timezone.utc)).timestamp() + slack
    out, header, linktype, n = io.BytesIO(), None, 1, 0
    for path in sorted(glob.glob(os.path.join(pcap_dir or PCAP_DIR, "*.pcap*"))):
        try:
            if os.path.getmtime(path) < t0:
                continue                     # file finished before the session started
        except OSError:
            continue
        for item in _packets(path):
            if item[0] == "header":
                if header is None:
                    header, linktype = item[1], item[2]
                    out.write(header)
                continue
            ts, raw, data = item
            if ts < t0 or ts > t1:
                continue
            ep = _endpoints(data, linktype)
            if ep and ((ep[0] == ip and (not src_port or ep[1] == src_port)) or
                       (ep[2] == ip and (not src_port or ep[3] == src_port))):
                out.write(raw)
                n += 1
    return (out.getvalue() if header else b""), n


def files():
    return [{"file": os.path.basename(p), "bytes": os.path.getsize(p),
             "modified": datetime.fromtimestamp(os.path.getmtime(p), timezone.utc).isoformat()}
            for p in sorted(glob.glob(os.path.join(PCAP_DIR, "*.pcap*")))]
