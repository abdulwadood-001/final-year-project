#!/usr/bin/env python3
"""
HoneyBot-IoT — load and latency test (NFR-P-01, NFR-P-02, NFR-P-05, FR-SM-03).

Runs INSIDE the honeynet (the `attacker` container) against your own honeypot:

  1. concurrency: N simultaneous attacker sessions spread over SSH, Telnet, HTTP, MQTT, RTSP,
     each doing a login and a few commands/requests; response times per protocol (p50/p95)
     and errors – compared with a single-session baseline ("no measurable latency increase");
  2. writes a JSON result for docs/TEST_REPORT.md.

Dashboard latency (event → browser in < 2 s) and API response time are measured by
tests/latency_check.py from the management network.

    docker compose --profile sim run --rm -v "$PWD/tests:/app/tests" --entrypoint python attacker \\
        tests/load_test.py --sessions 50 --confirm-own-honeypot
"""

import argparse
import base64
import json
import os
import socket
import statistics
import struct
import sys
import threading
import time
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import simulate_attacks as sim  # noqa: E402


def t_ssh(host):
    sim.ssh_connect(host, 2222, "root", "root", commands=["id", "uname -a", "cat /proc/cpuinfo | head -2"])


def t_telnet(host):
    s = socket.create_connection((host, 2323), timeout=10)
    s.settimeout(10)

    def until(token):
        buf = b""
        while token not in buf:
            d = s.recv(4096)
            if not d:
                raise ConnectionError("closed")
            buf += d
    until(b"login:")
    s.sendall(b"root\r\n"); until(b"Password:")
    s.sendall(b"vizxv\r\n"); until(b"# ")
    for c in (b"id", b"cat /proc/sensor", b"ps"):
        s.sendall(c + b"\r\n"); until(b"# ")
    s.sendall(b"exit\r\n")
    s.close()


def t_http(host):
    for path in ("/", "/login", "/cgi-bin/magicBox.cgi"):
        req = urllib.request.Request(f"http://{host}:8080{path}")
        if "magic" in path:
            req.add_header("Authorization", "Basic " + base64.b64encode(b"admin:admin").decode())
        try:
            urllib.request.urlopen(req, timeout=10).read()
        except urllib.error.HTTPError:
            pass


def t_mqtt(host):
    m = sim.MQTT(host, 1883, timeout=10)
    if m.connect(cid=f"load{threading.get_ident()}")[3:4] != b"\x00":
        raise RuntimeError("CONNACK refused")
    m.subscribe("sensor/temperature")
    m.publish("lab/load", "x")
    m.disconnect()


def t_rtsp(host):
    r = sim.rtsp_request(host, 8554, "DESCRIBE", "/cam/realmonitor", 1,
                         "Authorization: Basic " + base64.b64encode(b"admin:admin").decode() + "\r\n", timeout=10)
    if "200 OK" not in r:
        raise RuntimeError(r[:40] or "no answer")


TASKS = {"SSH": t_ssh, "Telnet": t_telnet, "HTTP": t_http, "MQTT": t_mqtt, "RTSP": t_rtsp}


def run(n, hosts, rounds=1):
    results = {p: [] for p in TASKS}
    errors = {p: 0 for p in TASKS}
    lock = threading.Lock()
    start = threading.Barrier(n)

    def worker(i):
        proto = list(TASKS)[i % len(TASKS)]
        try:
            start.wait(timeout=30)
        except threading.BrokenBarrierError:
            pass
        for _ in range(rounds):
            t0 = time.perf_counter()
            try:
                TASKS[proto](hosts[proto])
                with lock:
                    results[proto].append(time.perf_counter() - t0)
            except Exception:
                with lock:
                    errors[proto] += 1
    threads = [threading.Thread(target=worker, args=(i,)) for i in range(n)]
    t0 = time.perf_counter()
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=120)
    return results, errors, time.perf_counter() - t0


def summary(results, errors):
    out = {}
    for p, v in results.items():
        v = sorted(v)
        out[p] = {"ok": len(v), "errors": errors[p],
                  "p50_s": round(statistics.median(v), 3) if v else None,
                  "p95_s": round(v[min(len(v) - 1, int(0.95 * len(v)))], 3) if v else None}
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--sessions", type=int, default=50)
    ap.add_argument("--rounds", type=int, default=2)
    ap.add_argument("--out", default="/app/tests/load_result.json")
    ap.add_argument("--confirm-own-honeypot", action="store_true")
    a = ap.parse_args()
    if not a.confirm_own_honeypot:
        sys.exit("only run this against your own honeypot (--confirm-own-honeypot)")
    hosts = {"SSH": "ssh_honeypot", "Telnet": "telnet_honeypot", "HTTP": "http_honeypot",
             "MQTT": "mqtt_honeypot", "RTSP": "rtsp_honeypot"}
    print("baseline: one session per protocol …", flush=True)
    base, berr, _ = run(len(TASKS), hosts, rounds=3)
    print(f"load: {a.sessions} concurrent sessions × {a.rounds} rounds …", flush=True)
    res, err, wall = run(a.sessions, hosts, rounds=a.rounds)
    b, l = summary(base, berr), summary(res, err)
    report = {"sessions": a.sessions, "rounds": a.rounds, "wall_s": round(wall, 1), "baseline": b, "load": l,
              "total_ok": sum(x["ok"] for x in l.values()), "total_errors": sum(x["errors"] for x in l.values())}
    print(json.dumps(report, indent=1))
    try:
        with open(a.out, "w") as f:
            json.dump(report, f, indent=1)
    except OSError:
        pass


if __name__ == "__main__":
    main()
