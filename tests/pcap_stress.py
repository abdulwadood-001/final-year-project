"""
NFR-P-04 — packet capture at 100 Mbit/s without loss.

Two roles, run in separate containers on the honeynet (see tests/pcap_stress.sh):
    python pcap_stress.py recv            # TCP sink on 9000, UDP sink on 9001
    python pcap_stress.py send HOST MBIT SECONDS tcp|udp [PAYLOAD]
The sender paces itself to the requested rate and prints what it sent; tcpdump's own
counters ("dropped by kernel") show whether the capture kept up.
"""
import socket
import sys
import threading
import time


def recv():
    def tcp():
        s = socket.socket()
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("0.0.0.0", 9000))
        s.listen(4)
        while True:
            c, _ = s.accept()
            threading.Thread(target=lambda c=c: [None for _ in iter(lambda: c.recv(1 << 16), b"")], daemon=True).start()

    def udp():
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        u.bind(("0.0.0.0", 9001))
        u.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 22)
        n = 0
        while True:
            u.recv(65535)
            n += 1

    threading.Thread(target=tcp, daemon=True).start()
    udp()


def send(host, mbit, seconds, proto, payload=1400):
    rate = mbit * 1_000_000 / 8          # bytes per second
    chunk = b"x" * payload
    if proto == "tcp":
        s = socket.create_connection((host, 9000))
        out = lambda: s.sendall(chunk)
    else:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect((host, 9001))
        out = lambda: s.send(chunk)
    t0 = time.perf_counter()
    sent = pkts = 0
    while (el := time.perf_counter() - t0) < seconds:
        if sent > rate * el:             # ahead of schedule: wait a little
            time.sleep(0.0005)
            continue
        for _ in range(16):
            try:
                out()
            except OSError:
                continue
            sent += payload
            pkts += 1
    el = time.perf_counter() - t0
    print(f"sent {proto} {pkts} payloads of {payload} B, {sent / 1e6:.1f} MB in {el:.1f} s "
          f"= {sent * 8 / el / 1e6:.1f} Mbit/s")


if __name__ == "__main__":
    if sys.argv[1] == "recv":
        recv()
    else:
        send(sys.argv[2], float(sys.argv[3]), float(sys.argv[4]), sys.argv[5],
             int(sys.argv[6]) if len(sys.argv) > 6 else 1400)
