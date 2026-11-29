"""
HoneyBot-IoT — honeypots start only behind an active firewall, and stop without one.

docker-compose's `depends_on: firewall: service_healthy` only works for `docker compose
up`. When the PC or Docker restarts, Docker starts every container by itself, in any
order, so a honeypot could accept attackers before the isolation rules exist.

The firewall service writes a heartbeat file (FIREWALL_STATE) after every successful
check. Every honeypot calls `wait_for_firewall()` before it listens, and a watchdog
thread stops the process when the heartbeat gets old. Docker then restarts it, and it
waits again. Fail-closed: no fresh heartbeat, no honeypot.
"""

import logging
import os
import threading
import time

log = logging.getLogger("guard")
STATE_FILE = os.environ.get("FIREWALL_STATE", "")          # empty = guard disabled (unit tests, local runs)
MAX_AGE = float(os.environ.get("FIREWALL_MAX_AGE", 90))


def _age():
    try:
        return time.time() - os.path.getmtime(STATE_FILE)
    except OSError:
        return float("inf")


def firewall_ok():
    return not STATE_FILE or _age() <= MAX_AGE


def wait_for_firewall(timeout=None):
    if not STATE_FILE:
        return True
    end = None if timeout is None else time.time() + timeout
    warned = False
    while not firewall_ok():
        if not warned:
            log.warning("outbound isolation not confirmed yet (%s) – waiting before accepting attackers", STATE_FILE)
            warned = True
        if end is not None and time.time() > end:
            return False
        time.sleep(2)
    if warned:
        log.info("isolation confirmed – starting")
    threading.Thread(target=_watchdog, daemon=True, name="firewall-watchdog").start()
    return True


def _watchdog():
    while True:
        time.sleep(15)
        if not firewall_ok():
            log.critical("firewall heartbeat is %.0f s old – stopping this honeypot (fail closed)", _age())
            os._exit(3)
