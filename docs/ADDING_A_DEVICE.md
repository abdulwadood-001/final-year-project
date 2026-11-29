# Adding a new emulated device (NFR-M-02)

HoneyBot-IoT is built so that a new IoT device type (for example a smart bulb, scope LI-9)
is added **without changing the protocol handlers**. A device is a set of plug-in points
that every protocol already reads. This guide adds a fictional smart bulb `bulb`.

## 1. Device state (`common/state.py`)

Add the device and its default state. Every protocol and the dashboard read it from Redis.

```python
DEVICES = ("cctv", "smartlock", "sensor", "bulb")
DEFAULTS["bulb"] = {
    "model": "LB-60", "vendor": "BrightHome", "firmware": "1.2.0", "serial": "LB60-000193",
    "power": "on", "brightness": "80", "color": "#ffd28a",
}
```

Device actions go in `DeviceState` next to `lock_action()`/`sensor_config()`, with a
whitelist of writable keys (never `**kwargs`):

```python
BULB_WRITABLE = ("power", "brightness", "color")

def bulb_set(self, actor, cfg):
    clean = {k: str(v)[:16] for k, v in (cfg or {}).items() if k in self.BULB_WRITABLE}
    if clean:
        self.set("bulb", actor=actor, **clean)
    return clean
```

## 2. Credentials (`common/creds.py`)

```python
DEFAULTS["bulb"] = _COMMON | {("admin", "bulb"), ("user", "1111")}
```

Operators can override them without code: `WEAK_CREDS_BULB="admin:admin,root:1234"`.

## 3. Protocols – only the parts the device uses

| Protocol | Where | What to add |
|---|---|---|
| MQTT | `mqtt_honeypot.py` | topics in `device_topics()`, a branch in `apply_control()` (e.g. `bulb/set`), the prefix in `device_for_topic()` |
| HTTP | `http_honeypot.py` | a new FastAPI app with `add_logging(app, "bulb", "<Server header>", PORT)` and its routes; one more `uvicorn.Server` in `main()` |
| Shell | `common/fakeshell.py` | a `PROFILES["bulb"]` entry (hostname, CPU, processes) and a `c_bulbctl` command |
| SSH/Telnet | new service | copy `telnet_honeypot.py`, set `DEVICE = "bulb"` and the port |

Every request is logged automatically through `common.db.Session` – nothing to add for
logging, detection, ML features, alerts, STIX or the dashboard's event views.

## 4. Detection and AI

* Existing rules already cover the new device (brute force, exploits, MQTT C2, state changes).
* A device-specific rule is one function in `intel/rules.py` added to `ALL_RULES`, plus its
  MITRE techniques in `intel/mitre.py` and its ML class in `ml/features.TYPE_TO_CLASS`.
* Risk scores: add the name to `ml/scoring.DEVICES`.

## 5. Dashboard

* `api/api.py` → `DEVICES["bulb"] = {"name": "Smart bulb", "protocols": [...], "services": [...]}`
* `dashboard/src/routes/devices.index.tsx` → an icon in `ICONS` and the fields in `SHOWN`.

## 6. Deployment and tests

* `docker-compose.yml`: a service from the `x-honeypot` anchor (it inherits isolation,
  seccomp, read-only file system, limits, the firewall guard and the integrity check).
* Publish its ports with `${PUBLISH_IP}`.
* Tests: a state-whitelist test like `test_sensor_rejects_non_numeric_threshold`, and one
  simulator scenario in `tests/simulate_attacks.py` with its class in `SCENARIO_CLASS`.
