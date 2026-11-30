"""
HoneyBot-IoT — Threat Intelligence Engine worker  (replaces attack_detector.py)

Every INTEL_INTERVAL seconds:
  1. YARA- and ClamAV-scan newly captured malware samples  (intel/yara_scan.py, intel/clamav.py)
  2. run all detection rules on the unified event store   (intel/rules.py)
  3. store new detections with MITRE ATT&CK technique IDs (intel/mitre.py)
     and push them on Redis `honeybot:detections` (dashboard WebSocket)
  4. correlate attackers, GeoIP, campaigns, IOCs          (intel/correlate.py)
     + GreyNoise reputation of HIGH/CRITICAL attackers     (intel/reputation.py)
  5. send alerts for new detections (threshold + dedupe)  (alerts/notifier.py)
  6. once a day: e-mail the daily threat summary report    (intel/report.py)
  7. Module 8: classify finished sessions, novelty alerts,
     hourly device risk, LLM narratives                     (ml/scoring.py → ml_api)
"""

import os
import sys
import json
import time
import logging

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from common.db import fetchdicts, execute
from common.state import start_heartbeat, redis_client
from common.schema import ensure_schema
from intel import rules, correlate, mitre, yara_scan, clamav, reputation
from alerts import notifier

INTERVAL = int(os.environ.get("INTEL_INTERVAL", 30))
BUCKET_MIN = int(os.environ.get("DETECTION_BUCKET_MIN", 60))
ML_ENABLED = os.environ.get("ML_ENABLED", "on").lower() != "off"

logging.basicConfig(level=logging.INFO, format="%(asctime)s | intel | %(message)s")
log = logging.getLogger("intel")


SEV_ORDER = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]
# detections of these types describe an IP/device, not one session
PER_SOURCE = ("BRUTE_FORCE", "RECONNAISSANCE", "WEB_SCAN", "MULTI_PROTOCOL_ATTACK", "CREDENTIAL_STUFFING",
              "BOTNET_C2", "PROTOCOL_EXPLOIT", "RTSP_ROUTE_ENUM", "CREDENTIAL_COMPROMISE",
              "ICS_PROCESS_MONITORING")


def base_key(d):
    scope = (d.get("device") if d["attack_type"] in PER_SOURCE else d.get("session_id")) or "-"
    return f"{d['ip']}|{d['attack_type']}|{d.get('protocol') or '-'}|{scope}"


def store(dets):
    """Insert detections; return the ones that are NEW or whose severity ROSE.

    De-duplication is a sliding window: the same activity stays one detection as long
    as it keeps matching at least every BUCKET_MIN minutes (24 h at most). v0.7 used
    clock-aligned buckets, so an attack at 11:58 was stored again at 12:00.
    A detection whose severity rises is returned with "escalated": True, so that the
    notifier can alert on it (v0.7 stayed silent: MEDIUM at first sight, CRITICAL later).
    """
    out, seen = [], {}
    # one pass may yield the same key twice (e.g. two exploit patterns): keep the worst
    for d in dets:
        key = base_key(d)
        if key not in seen or SEV_ORDER.index(d["severity"]) > SEV_ORDER.index(seen[key]["severity"]):
            seen[key] = d
    for key, d in seen.items():
        ids, names = mitre.techniques_for(d["attack_type"])
        cur = fetchdicts("""
            SELECT id, timestamp, severity FROM detections
            WHERE base_key = %s AND last_seen > NOW() - make_interval(mins => %s)
              AND timestamp > NOW() - INTERVAL '24 hours'
            ORDER BY id DESC LIMIT 1""", (key, BUCKET_MIN))
        if cur:
            rose = SEV_ORDER.index(d["severity"]) > SEV_ORDER.index(cur[0]["severity"])
            execute("""UPDATE detections SET details=%s, severity=%s, last_seen=NOW() WHERE id=%s""",
                    (d["details"], d["severity"] if rose else cur[0]["severity"], cur[0]["id"]))
            if rose:
                out.append({**d, "id": cur[0]["id"], "timestamp": cur[0]["timestamp"], "mitre": ids,
                            "mitre_names": names, "escalated": True})
            continue
        rows = fetchdicts("""
            INSERT INTO detections (ip, attack_type, severity, protocol, device, details, mitre, mitre_names,
                                    session_id, base_key, dedupe_key, last_seen)
            VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s, %s || '|' || to_char(clock_timestamp(), 'YYYYMMDDHH24MISSUS'), NOW())
            ON CONFLICT (dedupe_key) DO NOTHING
            RETURNING id, timestamp
        """, (d["ip"], d["attack_type"], d["severity"], d.get("protocol"), d.get("device"), d["details"],
              ids, names, d.get("session_id"), key, key))
        if rows:
            out.append({**d, "id": rows[0]["id"], "timestamp": rows[0]["timestamp"],
                        "mitre": ids, "mitre_names": names, "escalated": False})
    return out


def publish(new):
    """Push new detections to the dashboard (FastAPI WebSocket relays this channel)."""
    r = redis_client()
    if not r:
        return
    for d in new:
        try:
            r.publish("honeybot:detections", json.dumps({
                "id": d["id"], "timestamp": d["timestamp"], "ip": d["ip"], "attack_type": d["attack_type"],
                "severity": d["severity"], "protocol": d.get("protocol"), "device": d.get("device"),
                "details": d["details"], "mitre": d["mitre"], "mitre_names": d["mitre_names"],
                "session_id": d.get("session_id"), "escalated": d.get("escalated", False)}, default=str))
        except Exception:
            pass


_purged = {"day": None}


def purge_daily():
    """SRS §7.1: delete attack data older than RETENTION_DAYS, once a day."""
    from datetime import datetime, timezone
    from common.privacy import purge
    day = datetime.now(timezone.utc).date()
    if _purged["day"] != day:
        _purged["day"] = day
        log.info("retention: removed attack data older than %d days", purge(execute))


def run_once():
    t0 = time.time()
    scanned = 0
    try:
        scanned = yara_scan.scan_pending()
    except Exception as e:
        log.error("YARA scan failed: %s", e)
    try:
        clamav.scan_pending()
    except Exception as e:
        log.error("ClamAV scan failed: %s", e)
    dets = rules.run_rules()
    try:
        dets += clamav.detections()
    except Exception as e:
        log.warning("ClamAV detections skipped: %s", e)
    ml = {}
    if ML_ENABLED:
        from ml import scoring
        ml = scoring.run()
        try:
            dets += scoring.anomaly_detections()
        except Exception as e:
            log.warning("ML anomaly detections skipped: %s", e)
    new = store(dets)
    publish(new)
    try:
        correlate.run()
    except Exception as e:
        log.error("correlation failed: %s", e)
    try:
        reputation.update()
    except Exception as e:
        log.warning("reputation lookup failed: %s", e)
    sent = 0
    if new:
        try:
            sent = notifier.notify(new)
        except Exception as e:
            log.error("notifier failed: %s", e)
    for d in new:
        log.info("%s %-8s %-24s %-15s %s", "ESCALATED" if d["escalated"] else "DETECTION",
                 d["severity"], d["attack_type"], d["ip"], d["details"][:90])
    try:
        purge_daily()
    except Exception as e:
        log.error("retention purge failed: %s", e)
    try:
        from intel import report
        report.maybe_send_daily()
    except Exception as e:
        log.error("daily report failed: %s", e)
    fresh = sum(1 for d in new if not d["escalated"])
    log.info("pass: %d samples scanned, %d matches, %d new detections, %d escalated, %d alerts, %.2fs",
             scanned, len(dets), fresh, len(new) - fresh, sent, time.time() - t0)
    return {"samples_scanned": scanned, "matches": len(dets), "new_detections": fresh,
            "escalated": len(new) - fresh, "alerts_sent": sent, **ml}


# ── "Detect now" ────────────────────────────────────────────────────────────
# The API only QUEUES a request; the pass always runs in this process. (v0.7 ran it
# inside the API container, which has no route to Telegram/SMTP: the alert failed there
# and was then treated as already handled, and the daily report was marked as sent.)
REQ_QUEUE = "honeybot:detect:requests"
REPLY_PREFIX = "honeybot:detect:reply:"


def wait_for_request(timeout):
    """Sleep until the next scheduled pass, or return a request id as soon as one arrives."""
    r = redis_client()
    end = time.time() + timeout
    while time.time() < end:
        if r is None:
            time.sleep(min(1.0, max(0.0, end - time.time())))
            r = redis_client()
            continue
        try:
            item = r.blpop([REQ_QUEUE], timeout=1)      # short: the client socket timeout is 2 s
            if item:
                return item[1]
        except Exception:
            r = None
            time.sleep(1)
    return None


def reply(req_id, result):
    r = redis_client()
    if not (r and req_id):
        return
    try:
        key = REPLY_PREFIX + req_id
        r.rpush(key, json.dumps(result))
        r.expire(key, 60)
    except Exception:
        pass


def main():
    ensure_schema()
    start_heartbeat("intel", interval=10)
    log.info("Threat intelligence engine started (every %ds)", INTERVAL)
    try:                                 # load the local LLM in the background (slow cold start)
        import threading
        from ml import narrator
        threading.Thread(target=narrator.warm_up, name="llm-warm-up", daemon=True).start()
    except Exception as e:               # the engine must run without the AI modules
        log.warning("LLM warm-up not started: %s", e)
    req = None
    while True:
        try:
            result = run_once()
        except Exception as e:
            log.error("engine pass failed: %s", e)
            result = {"status": "error", "error": str(e)[:200]}
        reply(req, result)
        req = wait_for_request(INTERVAL)


if __name__ == "__main__":
    main()
