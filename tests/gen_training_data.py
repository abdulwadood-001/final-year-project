"""
HoneyBot-IoT — labelled training traffic for Module 8 (lab only, your own honeypot).

Every run is ONE randomised scenario in its OWN container with its OWN source IP, and the
ground-truth file says which class that IP produced in that time window.

Why fixed addresses: `docker compose run` hands a freed address straight to the next
container, so 840 runs came from only 5 IPs – every "attacker" looked like the same few
machines, the per-IP context features were noise, and cross-validation grouped by IP had
almost nothing to group. Here each run gets an address from a pool, and an address is only
used again after it has been quiet for longer than the HTTP honeypot's 5-minute session.

    RUNS=40 PAR=6 python tests/gen_training_data.py                  # training set
    GROUND_TRUTH_FILE=holdout.jsonl RUNS=8 python tests/gen_training_data.py   # held-out set
"""

import os
import random
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
SCEN = ("scan brute stuffing payload discovery c2 webscan ics camera stream benign cam_bypass cam_inject "
        "firmware snapshots pin_brute unlock_replay log_wipe sensor_spoof alarm_off sensor_flood").split()
NETWORK = os.environ.get("HONEYNET", "honeybot100_honeynet")
PREFIX = os.environ.get("POOL_PREFIX", "172.31.76.")
POOL = [PREFIX + str(i) for i in range(int(os.environ.get("POOL_FIRST", 100)), int(os.environ.get("POOL_LAST", 249)) + 1)]
COOLDOWN = float(os.environ.get("IP_COOLDOWN_S", 330))       # > 300 s HTTP session idle time

_lock = threading.Lock()
_free_at = {ip: 0.0 for ip in POOL}


def take_ip():
    while True:
        with _lock:
            now = time.time()
            ip = min(POOL, key=lambda a: _free_at[a])
            if _free_at[ip] <= now:
                _free_at[ip] = float("inf")              # in use
                return ip
            wait = _free_at[ip] - now
        time.sleep(min(wait, 2))


def give_back(ip):
    with _lock:
        _free_at[ip] = time.time() + COOLDOWN


def run_one(job):
    scen, seed, gt = job
    ip = take_ip()
    try:
        cmd = ["docker", "run", "--rm", "--network", NETWORK, "--ip", ip,
               "-e", f"GROUND_TRUTH=/gt/{gt}",
               "-v", f"{os.path.join(ROOT, 'ml', 'data')}:/gt",
               "-v", f"{HERE}:/app/tests:ro",
               "honeybot/attacker:1.0", "--confirm-own-honeypot", "--vary", "-s", scen, "--seed", str(seed),
               "--gap", "0", "--host", "ssh_honeypot", "--http-host", "http_honeypot",
               "--mqtt-host", "mqtt_honeypot", "--telnet-host", "telnet_honeypot", "--rtsp-host", "rtsp_honeypot"]
        r = subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=600,
                           env=dict(os.environ, MSYS_NO_PATHCONV="1"))
        if r.returncode:
            print(f"run {scen} {seed} on {ip} failed: {r.stderr.decode(errors='replace')[-200:]}", flush=True)
            return False
        return True
    finally:
        give_back(ip)


def main():
    runs, par = int(os.environ.get("RUNS", 30)), int(os.environ.get("PAR", 6))
    gt = os.environ.get("GROUND_TRUTH_FILE", "ground_truth.jsonl")
    rnd = random.Random()
    jobs = [(s, rnd.randrange(2 ** 30), gt) for _ in range(runs) for s in SCEN]
    rnd.shuffle(jobs)
    t0, done = time.time(), 0
    with ThreadPoolExecutor(par) as ex:
        for i, ok in enumerate(ex.map(run_one, jobs), 1):
            done += ok
            if i % 100 == 0:
                print(f"  {i}/{len(jobs)} runs, {time.time() - t0:.0f} s", flush=True)
    print(f"done: {done} of {len(jobs)} scenario runs into ml/data/{gt} in {time.time() - t0:.0f} s "
          f"from {len(POOL)} source addresses")
    return 0 if done == len(jobs) else 1


if __name__ == "__main__":
    sys.exit(main())
