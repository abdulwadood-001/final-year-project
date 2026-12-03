"""
HoneyBot-IoT — Device State Manager (scope M1-FE-4).

Keeps ONE consistent state per emulated device in Redis so that every protocol
handler tells the attacker the same story:

    HTTP  POST /api/v1/lock {"action":"unlock"}   ─┐
    MQTT  publish lock/cmd  "unlock"               ─┼─► redis hash device:smartlock
    SSH   lockctl unlock                           ─┘        │
                                                             ▼
    MQTT lock/status, HTTP /api/v1/status, SSH `cat /etc/lock_state` all read it.

If Redis is not reachable (unit tests, local runs) an in-memory dict is used.
Every change is published on Redis channel `honeybot:state`.
"""

import os
import re
import json
import time
import random
import logging
import threading
from datetime import datetime, timezone

log = logging.getLogger("state")

REDIS_URL = os.environ.get("REDIS_URL", "redis://redis:6379/0")

DEVICES = ("cctv", "smartlock", "sensor")

DEFAULTS = {
    "cctv": {
        "model": "IPC-HFW2431S", "vendor": "IPCam", "firmware": "V5.5.3 build 180512",
        "serial": "6C02E1A4B9F3", "status": "online", "recording": "on",
        "motion": "false", "last_motion": "", "viewers": "0", "resolution": "2688x1520",
        "channels": "4",
    },
    "smartlock": {
        "model": "SL-200", "vendor": "SecureHome", "firmware": "2.1.4",
        "serial": "SL200-0009A3F1", "lock_state": "locked", "door": "closed",
        "battery": "87", "auto_lock": "on", "last_action": "", "last_actor": "",
        "last_change": "", "api_token": "a1b2c3d4e5f60718293a4b5c6d7e8f90",
        "pin": "1234",          # keypad PIN (factory default; guessable on purpose)
    },
    "sensor": {
        "model": "ISN-4000", "vendor": "IndusSense", "firmware": "1.0.7",
        "serial": "ISN4K-21-00417", "temperature": "24.3", "pressure": "101.3",
        "humidity": "61.2", "temp_threshold": "80", "pressure_threshold": "150",
        "alarm": "none", "interval": "30", "mode": "auto", "plc_link": "up",
        "alarm_enabled": "on",  # 'off' = alarms suppressed (ICS T0878)
    },
}

_redis_client = None
_redis_checked = 0.0


def redis_client():
    """Return a connected redis client, or None if Redis is unavailable."""
    global _redis_client, _redis_checked
    if _redis_client is not None:
        return _redis_client
    if time.time() - _redis_checked < 5:
        return None
    _redis_checked = time.time()
    try:
        import redis
        c = redis.Redis.from_url(REDIS_URL, decode_responses=True,
                                 socket_connect_timeout=1, socket_timeout=2)
        c.ping()
        _redis_client = c
        log.info("Redis connected (%s)", re.sub(r"//([^:/@]*):[^@]*@", r"//\1:***@", REDIS_URL))  # never log the password
    except Exception as e:
        log.warning("Redis unavailable (%s) – using in-memory state", e)
        _redis_client = None
    return _redis_client


def _now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


HISTORY_LEN = 720          # sensor samples kept (720 × 5 s tick = 1 hour)
CHANGES_LEN = 200          # attacker-made state changes kept per device


class DeviceState:
    def __init__(self):
        self._mem = {d: dict(v) for d, v in DEFAULTS.items()}
        self._mem_lists = {}
        self._lock = threading.Lock()

    # ── bounded lists (sensor history, change log) ───────────────────────────
    def _push(self, key, item, maxlen):
        data = json.dumps(item)
        r = redis_client()
        if r:
            try:
                r.lpush(key, data)
                r.ltrim(key, 0, maxlen - 1)
                return
            except Exception:
                pass
        with self._lock:
            lst = self._mem_lists.setdefault(key, [])
            lst.insert(0, data)
            del lst[maxlen:]

    def _range(self, key, n):
        r = redis_client()
        if r:
            try:
                return [json.loads(x) for x in r.lrange(key, 0, n - 1)]
            except Exception:
                pass
        with self._lock:
            return [json.loads(x) for x in self._mem_lists.get(key, [])[:n]]

    def history(self, device="sensor", n=HISTORY_LEN):
        """Newest-first telemetry samples (sensor) written by the simulation tick."""
        return self._range(f"history:{device}", n)

    def changes(self, device, n=50):
        """Newest-first log of state changes made by attackers (or auto-lock)."""
        return self._range(f"changes:{device}", n)

    def clear_changes(self, device):
        """Wipe a device's change log – what an intruder does to hide (log tampering)."""
        key = f"changes:{device}"
        r = redis_client()
        if r:
            try:
                r.ltrim(key, 1, 0)          # empties the list; DEL is not in the honeypot ACL
                return
            except Exception:
                pass
        with self._lock:
            self._mem_lists.pop(key, None)

    # ── basic access ──────────────────────────────────────────────────────
    def init_defaults(self):
        r = redis_client()
        if r:
            for dev, fields in DEFAULTS.items():
                for k, v in fields.items():
                    r.hsetnx(f"device:{dev}", k, v)

    def get(self, device):
        r = redis_client()
        if r:
            try:
                data = r.hgetall(f"device:{device}")
                if data:
                    return {**DEFAULTS.get(device, {}), **data}
            except Exception:
                pass
        with self._lock:
            return dict(self._mem.get(device, {}))

    def field(self, device, name, default=""):
        return self.get(device).get(name, default)

    def set(self, device, actor="system", **fields):
        fields = {k: str(v) for k, v in fields.items()}
        r = redis_client()
        written = False
        if r:
            try:
                r.hset(f"device:{device}", mapping=fields)
                r.publish("honeybot:state", json.dumps(
                    {"device": device, "actor": actor, "fields": fields, "ts": _now()}))
                written = True
            except Exception:
                pass
        if not written:
            with self._lock:
                self._mem.setdefault(device, {}).update(fields)
        if actor != "system":           # the simulation tick is not interesting history
            self._push(f"changes:{device}", {"ts": _now(), "actor": actor, "fields": fields},
                       CHANGES_LEN)
        return fields

    # ── reboot / boot sequence (FR-DS-02) ─────────────────────────────────
    BOOT_SECONDS = 45

    def reboot(self, device, actor):
        """The attacker typed `reboot`: the device is gone for BOOT_SECONDS on every protocol,
        then comes back with a fresh uptime and its boot messages."""
        until = time.time() + self.BOOT_SECONDS
        self.set(device, actor=actor, status="rebooting", boot_until=f"{until:.0f}", booted_at=f"{until:.0f}")
        return until

    def booting(self, device):
        try:
            return float(self.field(device, "boot_until", "0") or 0) > time.time()
        except ValueError:
            return False

    def booted_at(self, device):
        try:
            return float(self.field(device, "booted_at", "0") or 0)
        except ValueError:
            return 0.0

    # ── device-level actions (used by every protocol) ─────────────────────
    def lock_action(self, action, actor):
        action = (action or "").strip().lower()
        if action in ("unlock", "open", "0", "off", "false"):
            new = "unlocked"
        elif action in ("lock", "close", "1", "on", "true"):
            new = "locked"
        else:
            return None
        self.set("smartlock", actor=actor, lock_state=new, last_action=action,
                 last_actor=actor, last_change=_now())
        return new

    SENSOR_WRITABLE = ("temp_threshold", "pressure_threshold", "interval", "mode", "alarm", "alarm_enabled")

    def sensor_config(self, actor, cfg):
        """Apply attacker-supplied sensor settings. `cfg` is a plain dict, so a
        form field called e.g. `actor` can no longer collide with the keyword."""
        clean = {k: str(v)[:64] for k, v in (cfg or {}).items() if k in self.SENSOR_WRITABLE}
        for k in ("temp_threshold", "pressure_threshold", "interval"):
            # like a real HMI, non-numeric values are refused (v0.7 stored them, and the
            # next tick then reset the whole device – an easy honeypot fingerprint)
            if k in clean and not re.fullmatch(r"-?\d{1,6}(\.\d{1,3})?", clean[k].strip()):
                del clean[k]
        if clean:
            self.set("sensor", actor=actor, **clean)
        return clean

    # ── simulation tick (run by the device_state service) ─────────────────
    def tick(self):
        s = self.get("sensor")
        try:
            t, p, h = float(s["temperature"]), float(s["pressure"]), float(s["humidity"])
            # random walk with mean reversion towards realistic baselines
            # FR-IS-02: Gaussian measurement noise
            t += (24.5 - t) * 0.15 + random.gauss(0, 0.35)
            p += (101.3 - p) * 0.15 + random.gauss(0, 0.45)
            h += (60.0 - h) * 0.10 + random.gauss(0, 0.30)
            # rare spike so threshold breaches are observable to attackers
            if random.random() < 0.01:
                t += random.uniform(55, 70)
            t, p, h = max(10.0, min(t, 120.0)), max(90.0, min(p, 160.0)), max(20.0, min(h, 95.0))
            alarm = "none"
            if t > float(s.get("temp_threshold", 80)):
                alarm = "TEMP_HIGH"
            elif p > float(s.get("pressure_threshold", 150)):
                alarm = "PRESSURE_HIGH"
            if s.get("alarm_enabled", "on").lower() in ("off", "0", "false", "disabled"):
                alarm = "none"                      # suppressed: the breach is not raised
            self.set("sensor", temperature=f"{t:.1f}", pressure=f"{p:.1f}",
                     humidity=f"{h:.1f}", alarm=alarm)
            self._push("history:sensor", {"ts": _now(), "temperature": round(t, 1),
                                          "pressure": round(p, 1), "humidity": round(h, 1),
                                          "alarm": alarm}, HISTORY_LEN)
        except (KeyError, ValueError):
            self.set("sensor", **DEFAULTS["sensor"])

        cam = self.get("cctv")
        if random.random() < 0.08:
            self.set("cctv", motion="true", last_motion=_now())
        elif cam.get("motion") == "true":
            self.set("cctv", motion="false")

        lock = self.get("smartlock")
        if random.random() < 0.02:
            b = max(5, int(lock.get("battery", 87)) - 1)
            self.set("smartlock", battery=b)
        # auto re-lock 60 s after an unlock
        if lock.get("lock_state") == "unlocked" and lock.get("auto_lock") == "on":
            try:
                changed = datetime.fromisoformat(lock.get("last_change"))
                if (datetime.now(timezone.utc) - changed).total_seconds() > 60:
                    self.set("smartlock", actor="auto_lock", lock_state="locked",
                             last_action="auto_lock", last_actor="system",
                             last_change=_now())
            except Exception:
                pass


STATE = DeviceState()


# ── service heartbeats (Device Status Monitor on the dashboard) ─────────────

def _cgroup():
    """(cpu_usec, mem_bytes, mem_limit) of this container from cgroup v2, or Nones."""
    def read(p):
        try:
            with open(p) as f:
                return f.read().strip()
        except OSError:
            return None
    cpu = read("/sys/fs/cgroup/cpu.stat")
    usec = int(cpu.split()[1]) if cpu and cpu.startswith("usage_usec") else None
    mem = read("/sys/fs/cgroup/memory.current")
    lim = read("/sys/fs/cgroup/memory.max")
    return usec, int(mem) if mem and mem.isdigit() else None, int(lim) if lim and lim.isdigit() else None


def start_heartbeat(service, interval=10, **info):
    def _beat():
        started = time.time()
        prev = (None, None)
        while True:
            usec, mem, lim = _cgroup()
            now = time.time()
            cpu = None
            if usec is not None and prev[0] is not None and now > prev[1]:
                cpu = round(100.0 * (usec - prev[0]) / 1e6 / (now - prev[1]), 1)   # % of one core
            prev = (usec, now)
            r = redis_client()
            if r:
                try:
                    r.setex(f"hb:{service}", interval * 3, json.dumps(
                        {"service": service, "ts": _now(), "uptime": int(time.time() - started),
                         "cpu_percent": cpu, "mem_mb": round(mem / 1048576, 1) if mem else None,
                         "mem_limit_mb": round(lim / 1048576) if lim else None,
                         "booting": STATE.booting(info.get("device", "").split(",")[0]) if info.get("device") else False,
                         **info}))
                except Exception:
                    pass
            time.sleep(interval)
    threading.Thread(target=_beat, daemon=True, name=f"hb-{service}").start()
