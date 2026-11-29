#!/usr/bin/env python3
"""
HoneyBot-IoT — dashboard and API latency (NFR-P-02, NFR-P-05, FR-DB-08).

Runs in the `api` container (management network):
  * live push: opens the dashboard WebSocket (/api/ws), makes a honeypot event through
    Redis (exactly the way a honeypot publishes it) and measures until the browser-side
    socket receives it. Target < 2 s.
  * API: response time of the dashboard endpoints. Target < 1 s.

    docker compose exec -T api python tests/latency_check.py
"""

import asyncio
import json
import os
import statistics
import sys
import time
import urllib.request
import uuid

API = os.environ.get("API", "http://127.0.0.1:5000")
ENDPOINTS = ["/api/stats", "/api/attacks/recent", "/api/timeline", "/api/attackers/top", "/api/detections",
             "/api/devices", "/api/map", "/api/mitre/summary", "/api/iocs", "/api/sessions/list",
             "/api/ai/summary", "/api/risk", "/api/kpi"]


async def push_latency(samples=20):
    import redis
    import websockets
    r = redis.Redis.from_url(os.environ["REDIS_URL"])
    out = []
    async with websockets.connect(API.replace("http", "ws") + "/api/ws") as ws:
        await asyncio.wait_for(ws.recv(), 5)                     # hello
        for _ in range(samples):
            tag = uuid.uuid4().hex
            t0 = time.perf_counter()
            r.publish("honeybot:events", json.dumps({"ip": "192.0.2.10", "event_type": "latency", "command": tag}))
            while True:
                m = json.loads(await asyncio.wait_for(ws.recv(), 5))
                if m.get("channel") == "event" and m["data"].get("command") == tag:
                    out.append(time.perf_counter() - t0)
                    break
            await asyncio.sleep(0.1)
    return out


def api_latency(rounds=5):
    out = {}
    for e in ENDPOINTS:
        times = []
        for _ in range(rounds):
            t0 = time.perf_counter()
            urllib.request.urlopen(API + e, timeout=10).read()
            times.append(time.perf_counter() - t0)
        out[e] = round(statistics.median(times), 3)
    return out


def main():
    push = asyncio.run(push_latency())
    api = api_latency()
    res = {"push_p50_s": round(statistics.median(push), 4), "push_max_s": round(max(push), 4), "push_target_s": 2,
           "api_median_s": api, "api_worst_s": max(api.values()), "api_target_s": 1}
    print(json.dumps(res, indent=1))
    ok = res["push_max_s"] < 2 and res["api_worst_s"] < 1
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
