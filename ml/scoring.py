"""
HoneyBot-IoT — Module 8 online scoring, called by the intel engine every pass.

1. classify(): sessions that have ended (or are idle for 2 min) and have no ML result are
   sent to the ml_api service; class, confidence and anomaly score go to `ml_results`.
   A session whose anomaly score is above the threshold raises an ML_ANOMALY detection
   (FR-AI-08) so that it is alerted and shown like any other detection.
2. risk(): once an hour every device gets a 0–100 risk score from the LSTM forecast of
   its next 6 hours plus recent severity, anomalies and compromises (FR-AI-13..15).
3. narrate(): plain-language reports (ml/narrator.py) for new HIGH/CRITICAL sessions and
   a daily briefing (FR-AI-09..12).
"""

import json
import logging
import os
import time
import urllib.request
from datetime import datetime, timezone

from common.db import execute, fetchall, fetchdicts

log = logging.getLogger("ml")
ML_URL = os.environ.get("ML_API_URL", "http://ml_api:5100")
DEVICES = ("cctv", "smartlock", "sensor")
_last = {"risk": 0.0, "brief": ""}


def _post(path, body, timeout=20):
    req = urllib.request.Request(ML_URL + path, data=json.dumps(body, default=str).encode(),
                                 headers={"Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(req, timeout=timeout) as r:        # nosec B310 - fixed internal URL
        return json.loads(r.read())


def pending_sessions(limit=300):
    return [r[0] for r in fetchall("""
        SELECT s.session_id::text FROM sessions s LEFT JOIN ml_results m ON m.session_id = s.session_id
        WHERE m.session_id IS NULL AND s.started_at > NOW() - INTERVAL '7 days'
          AND (s.ended_at IS NOT NULL OR s.started_at < NOW() - INTERVAL '2 minutes')
        ORDER BY s.started_at LIMIT %s""", (limit,))]


def classify():
    from ml.features import build_dataset
    ids = pending_sessions()
    if not ids:
        return 0
    rows = build_dataset(7, session_ids=ids)
    if not rows:
        return 0
    res = _post("/classify", {"sessions": rows})
    by_id = {r["session_id"]: r for r in rows}
    for r in res["results"]:
        src = by_id.get(r["session_id"], {})
        execute("""INSERT INTO ml_results (session_id, ip, device, protocol, label, confidence, probs, anomaly,
                                           is_anomaly, rule_label, model_version)
                   VALUES (%s,%s,%s,%s,%s,%s,%s::jsonb,%s,%s,%s,%s) ON CONFLICT (session_id) DO NOTHING""",
                (r["session_id"], src.get("ip"), src.get("device"), src.get("protocol"), r["label"], r["confidence"],
                 json.dumps(r["probs"]), r["anomaly"], r["is_anomaly"], src.get("label"), r["model_version"]))
    return len(res["results"])


def anomaly_detections():
    """New anomalous sessions → detection dicts for intel/engine.store()."""
    return [dict(ip=ip, attack_type="ML_ANOMALY", severity="HIGH" if a >= 0.9 else "MEDIUM", protocol=proto, device=dev,
                 session_id=sid, details=f"Isolation Forest novelty score {a:.2f} (classifier: {label} "
                                         f"{conf:.0%}) – unusual behaviour, review manually")
            for sid, ip, proto, dev, a, label, conf in fetchall("""
                SELECT session_id::text, ip, protocol, device, anomaly, label, confidence FROM ml_results
                WHERE is_anomaly AND ts > NOW() - INTERVAL '15 minutes'""")]


# ── risk score per device ──────────────────────────────────────────────────
def device_series(device, hours=24):
    rows = dict(fetchall("""
        SELECT date_trunc('hour', ts), COUNT(*) FROM events
        WHERE device = %s AND event_type <> 'connect' AND ts > date_trunc('hour', NOW()) - make_interval(hours => %s)
        GROUP BY 1""", (device, hours)))
    now = datetime.now(timezone.utc).replace(minute=0, second=0, microsecond=0)
    from datetime import timedelta
    return [int(rows.get(now - timedelta(hours=hours - i), 0)) for i in range(hours + 1)]


SEV = {"CRITICAL": 40, "HIGH": 25, "MEDIUM": 10, "LOW": 3}


def risk_for(device, forecast):
    series = device_series(device)
    last6 = sum(series[-6:])
    prev = sum(series[:-6]) / max(len(series) - 6, 1) * 6
    expected6 = sum(forecast) if forecast else last6
    trend = (expected6 + 1) / (prev + 1)
    dets = fetchall("""SELECT attack_type, severity, COUNT(*) FROM detections
                       WHERE device=%s AND timestamp > NOW() - INTERVAL '6 hours' GROUP BY 1, 2""", (device,))
    sev_pts = min(40, max([SEV.get(s, 0) for _, s, _ in dets] or [0]) + 2 * len(dets))
    anom = fetchall("""SELECT COUNT(*) FILTER (WHERE is_anomaly), COUNT(*) FROM ml_results
                       WHERE device=%s AND ts > NOW() - INTERVAL '6 hours'""", (device,))[0]
    comp = fetchall("""SELECT COUNT(*) FROM events WHERE device=%s AND event_type='auth' AND success
                       AND ts > NOW() - INTERVAL '6 hours'""", (device,))[0][0]
    trend_pts = max(0.0, min(30.0, 10 * (trend - 1)))
    anom_pts = min(15.0, 60.0 * (anom[0] / anom[1])) if anom[1] else 0.0
    comp_pts = min(15.0, 3.0 * comp)
    score = int(round(min(100.0, sev_pts + trend_pts + anom_pts + comp_pts)))
    factors = []
    if trend_pts >= 3:
        if prev < 1:
            factors.append(f"about {expected6:.0f} events expected in the next 6 h after a quiet period")
        else:
            factors.append(f"activity expected to rise {min(trend, 99):.1f}x over the next 6 h "
                           f"({expected6:.0f} vs {prev:.0f} events)")
    if dets:
        worst = max(dets, key=lambda d: SEV.get(d[1], 0))
        factors.append(f"{sum(d[2] for d in dets)} detections in 6 h, worst {worst[1]} {worst[0]}")
    if anom[0]:
        factors.append(f"{anom[0]} of {anom[1]} sessions anomalous")
    if comp:
        factors.append(f"{comp} successful default-credential logins")
    return {"device": device, "score": score, "level": "CRITICAL" if score >= 70 else "HIGH" if score >= 40
            else "MEDIUM" if score >= 15 else "LOW", "forecast_6h": round(expected6, 1), "last_6h": last6,
            "factors": factors or ["no notable activity"],
            "parts": {"severity": sev_pts, "trend": round(trend_pts, 1), "anomaly": round(anom_pts, 1), "compromise": comp_pts}}


def risk(force=False):
    if not force and time.time() - _last["risk"] < 3600:
        return 0
    _last["risk"] = time.time()
    hour = datetime.now(timezone.utc).hour
    n = 0
    for dev in DEVICES:
        fc = None
        try:
            fc = _post("/forecast", {"series": device_series(dev), "last_hour": hour})["forecast"]
        except Exception as e:
            log.warning("forecast for %s unavailable: %s – retrying in 2 min", dev, e)
            _last["risk"] = time.time() - 3600 + 120
        r = risk_for(dev, fc)
        execute("""INSERT INTO risk_scores (device, score, level, forecast, factors, parts, model)
                   VALUES (%s,%s,%s,%s,%s::jsonb,%s::jsonb,%s)""",
                (dev, r["score"], r["level"], json.dumps(fc), json.dumps(r["factors"]), json.dumps(r["parts"]),
                 "lstm" if fc is not None else "trend"))
        n += 1
    return n


def narrate():
    from ml import narrator
    n = 0
    for sid, in fetchall("""
            SELECT DISTINCT d.session_id::text FROM detections d
            LEFT JOIN ml_narratives n ON n.scope='session' AND n.ref = d.session_id::text
            WHERE d.severity IN ('HIGH','CRITICAL') AND d.session_id IS NOT NULL AND n.id IS NULL
              AND d.timestamp > NOW() - INTERVAL '1 hour' LIMIT 3"""):
        narrator.store(narrator.session_report(sid))
        n += 1
    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    if _last["brief"] != today and not fetchall(
            "SELECT 1 FROM ml_narratives WHERE scope='daily' AND ref=%s", (today,)):
        narrator.store(narrator.daily_briefing(today))
        n += 1
    _last["brief"] = today
    return n


def run():
    """One ML step of the intel pass. Never raises: the rule engine must keep working."""
    out = {}
    for name, fn in (("classified", classify), ("risk_scores", risk), ("narratives", narrate)):
        try:
            out[name] = fn()
        except Exception as e:
            log.warning("ML %s skipped: %s", name, e)
            out[name] = 0
    return out


def latest_risk():
    return fetchdicts("""SELECT DISTINCT ON (device) device, ts, score, level, forecast, factors, parts, model
                         FROM risk_scores ORDER BY device, ts DESC""")
