"""
HoneyBot-IoT — Module 8 data preparation (WBS 10.1 "ML Data Preparation & Feature Eng.").

One feature vector per attacker SESSION, aggregated from the unified `events` table,
plus a WEAK LABEL derived from the rule engine's detections. This is the training set
for the XGBoost classifier and the Isolation Forest of the 100% milestone.

    GET /api/ml/dataset.csv   – full labelled dataset (CSV)
    GET /api/ml/summary       – class balance + feature list
    python -m ml.features out.csv   – same, from the command line

Weak-label mapping (docs/MILESTONE_60.md §5, scope M8-FE-1 six classes):
    malware_delivery  ← MALWARE_DELIVERY, MALWARE_FAMILY, MIRAI_SIGNATURE
    botnet_c2         ← BOTNET_C2, ICS_UNAUTHORIZED_COMMAND, DENIAL_OF_VIEW
    protocol_exploit  ← PROTOCOL_EXPLOIT
    brute_force       ← BRUTE_FORCE, CREDENTIAL_STUFFING, CREDENTIAL_COMPROMISE
    port_scan         ← RECONNAISSANCE, WEB_SCAN, RTSP_ROUTE_ENUM
    protocol_exploit  ← also POST_EXPLOITATION (abuse of a service after entry)
    brute_force       ← also VIDEO_STREAM_ACCESS (stream opened with a default password)
    port_scan         ← also MULTI_PROTOCOL_ATTACK, ICS_PROCESS_MONITORING (looking around)
    device-specific   ← FIRMWARE_TAMPERING → malware_delivery; CAMERA_AUTH_BYPASS,
                        CAMERA_CMD_INJECTION, LOCK_LOG_TAMPERING → protocol_exploit;
                        UNLOCK_REPLAY, SENSOR_SPOOFING, ALARM_SUPPRESSION, SENSOR_FLOOD → botnet_c2
                        (control of the device); LOCK_PIN_BRUTE, CAMERA_SNAPSHOT_THEFT → brute_force
    normal            ← no detection touches the session
(v0.7 left those four types out, so such sessions were labelled "normal".)
When several apply, the most severe class (top of the list) wins.

Caveat (stated in docs/MODEL_CARD.md): a model trained on rule labels can learn the
rules. The evaluation must therefore compare against the rule baseline and use
features that the rules do NOT look at (timing, ratios, protocol mix).
"""

import csv
import io
import math
import sys
from collections import Counter

from common.db import fetchdicts

CLASS_PRIORITY = ["malware_delivery", "botnet_c2", "protocol_exploit", "brute_force", "port_scan", "normal"]
TYPE_TO_CLASS = {
    "MALWARE_DELIVERY": "malware_delivery", "MALWARE_FAMILY": "malware_delivery",
    "MIRAI_SIGNATURE": "malware_delivery",
    "BOTNET_C2": "botnet_c2", "ICS_UNAUTHORIZED_COMMAND": "botnet_c2", "DENIAL_OF_VIEW": "botnet_c2",
    "PROTOCOL_EXPLOIT": "protocol_exploit",
    "BRUTE_FORCE": "brute_force", "CREDENTIAL_STUFFING": "brute_force", "CREDENTIAL_COMPROMISE": "brute_force",
    "RECONNAISSANCE": "port_scan", "WEB_SCAN": "port_scan", "RTSP_ROUTE_ENUM": "port_scan",
    "POST_EXPLOITATION": "protocol_exploit", "VIDEO_STREAM_ACCESS": "brute_force",
    "MULTI_PROTOCOL_ATTACK": "port_scan", "ICS_PROCESS_MONITORING": "port_scan",
    # device-specific attacks
    "CAMERA_AUTH_BYPASS": "protocol_exploit", "CAMERA_CMD_INJECTION": "protocol_exploit",
    "FIRMWARE_TAMPERING": "malware_delivery", "CAMERA_SNAPSHOT_THEFT": "brute_force",
    "LOCK_PIN_BRUTE": "brute_force", "UNLOCK_REPLAY": "botnet_c2", "LOCK_LOG_TAMPERING": "protocol_exploit",
    "SENSOR_SPOOFING": "botnet_c2", "ALARM_SUPPRESSION": "botnet_c2", "SENSOR_FLOOD": "botnet_c2",
    # DoS/DDoS are detected by rate-based RULES, not the per-session classifier; at the
    # per-session feature level a flood connection is content-free and short, like a scan.
    "DOS_FLOOD": "port_scan", "DISTRIBUTED_DOS": "port_scan",
    # post-exploitation shell behaviour (command-stream rules)
    "CRYPTOMINING": "malware_delivery", "DATA_DESTRUCTION": "malware_delivery",
    "DATA_EXFILTRATION": "botnet_c2", "TUNNELING_PIVOT": "botnet_c2",
}

# features that the detection rules look at directly. The evaluation also trains WITHOUT
# them, to show whether the model learned behaviour or only copied the rules.
RULE_FEATURES = {
    "auth_attempts", "auth_success", "distinct_usernames", "distinct_passwords", "download_attempts",
    "exec_attempts", "file_events", "http_404", "mqtt_publishes", "mqtt_wildcard_subs", "mqtt_control",
    "rtsp_route_probes", "malformed", "state_changes", "cmd_discovery", "cmd_busybox", "ip_protocols_1h",
    "captured_files", "captured_elf",
    # the device rules count these events directly
    "pin_attempts", "snapshot_grabs", "device_exploits", "firmware_uploads", "log_wipes", "reading_writes",
    "mqtt_retained",
}

FEATURE_SQL = """
WITH s AS (
    SELECT * FROM sessions WHERE started_at > NOW() - INTERVAL '{days} days' {only}
    ORDER BY started_at DESC LIMIT {limit}
),
ev AS (
    SELECT e.session_id,
           COUNT(*)                                                         AS events_total,
           max(e.ts)                                                        AS last_ts,
           COUNT(*) FILTER (WHERE e.event_type='auth')                      AS auth_attempts,
           COUNT(*) FILTER (WHERE e.event_type='auth' AND e.success)        AS auth_success,
           COUNT(DISTINCT e.username) FILTER (WHERE e.event_type='auth')    AS distinct_usernames,
           COUNT(DISTINCT e.password) FILTER (WHERE e.event_type='auth')    AS distinct_passwords,
           COUNT(*) FILTER (WHERE e.event_type='command')                   AS commands,
           COUNT(*) FILTER (WHERE e.event_type='download_attempt')          AS download_attempts,
           COUNT(*) FILTER (WHERE e.event_type='exec_attempt')              AS exec_attempts,
           COUNT(*) FILTER (WHERE e.event_type IN ('file_write','file_upload','file_capture')) AS file_events,
           COUNT(*) FILTER (WHERE e.event_type='http_request')              AS http_requests,
           COUNT(*) FILTER (WHERE e.event_type='http_request' AND e.raw->>'status' = '404') AS http_404,
           COUNT(*) FILTER (WHERE e.event_type='mqtt_publish')              AS mqtt_publishes,
           COUNT(*) FILTER (WHERE e.event_type='mqtt_publish' AND (e.raw->>'control')::boolean) AS mqtt_control,
           COUNT(*) FILTER (WHERE e.event_type='mqtt_subscribe' AND e.payload LIKE '%%#%%') AS mqtt_wildcard_subs,
           COUNT(*) FILTER (WHERE e.event_type='rtsp_request')              AS rtsp_requests,
           COUNT(*) FILTER (WHERE e.event_type='rtsp_route_probe')          AS rtsp_route_probes,
           COUNT(*) FILTER (WHERE e.event_type='malformed')                 AS malformed,
           COUNT(*) FILTER (WHERE e.event_type='state_change')              AS state_changes,
           COUNT(*) FILTER (WHERE e.command ~* '\\m(wget|curl|tftp|ftpget)\\M') AS cmd_download,
           COUNT(*) FILTER (WHERE e.command ~* '\\mchmod\\M')                AS cmd_chmod,
           COUNT(*) FILTER (WHERE e.command ~* 'busybox')                   AS cmd_busybox,
           COUNT(*) FILTER (WHERE e.command ~* '/tmp/|/var/tmp|/dev/shm')   AS cmd_tmp_paths,
           COUNT(*) FILTER (WHERE e.command ~* '\\m(uname|whoami|id|ps|ifconfig|netstat|cpuinfo|free|df)\\M')
                                                                            AS cmd_discovery,
           COALESCE(avg(length(e.command)) FILTER (WHERE e.event_type='command'), 0) AS mean_cmd_len,
           COALESCE(max(length(e.command)) FILTER (WHERE e.event_type='command'), 0) AS max_cmd_len,
           COUNT(DISTINCT e.command) FILTER (WHERE e.event_type='command')  AS distinct_cmds,
           COUNT(*) FILTER (WHERE e.command ~ '\\\\x[0-9a-fA-F]{{2}}')     AS cmd_hex_escapes,
           COUNT(*) FILTER (WHERE e.command ~* 'base64|/dev/tcp|\\mnc\\M')    AS cmd_encoding,
           COUNT(*) FILTER (WHERE e.command ~ '[;&|]')                      AS cmd_chained,
           COUNT(*) FILTER (WHERE e.raw->>'exit_code' = '127')              AS cmd_not_found,
           COALESCE(avg(length(e.payload)), 0)                              AS mean_payload_len,
           COALESCE(max(length(e.payload)), 0)                              AS max_payload_len,
           left(string_agg(e.command, ' ' ORDER BY e.id) FILTER (WHERE e.event_type='command'), 4000) AS cmd_text,
           -- device-specific behaviour (v1.0, 3 Dec)
           COUNT(*) FILTER (WHERE e.event_type='pin_attempt')               AS pin_attempts,
           COUNT(*) FILTER (WHERE e.event_type='snapshot_access')           AS snapshot_grabs,
           COUNT(*) FILTER (WHERE e.event_type IN ('camera_auth_bypass','camera_cmd_injection')) AS device_exploits,
           COUNT(*) FILTER (WHERE e.event_type='firmware_upload')           AS firmware_uploads,
           COUNT(*) FILTER (WHERE e.event_type='log_tamper'
                              OR e.command ~* '(lockctl\\s+log\\s+(clear|purge|reset|-c)|rm\\s.*(/var/log|lock\\.log))') AS log_wipes,
           COUNT(*) FILTER (WHERE e.event_type='sensor_spoof'
                              OR (e.event_type='mqtt_publish'
                                  AND e.raw->>'topic' ~ '^sensor/(temperature|pressure|humidity|alarm)$')) AS reading_writes,
           COUNT(*) FILTER (WHERE e.event_type='mqtt_publish' AND e.raw->>'retain' = 'true') AS mqtt_retained,
           COUNT(DISTINCT e.raw->>'topic') FILTER (WHERE e.event_type='mqtt_publish') AS distinct_topics,
           COUNT(*) FILTER (WHERE e.event_type='http_request'
                              AND e.raw->>'method' IN ('POST','PUT','DELETE','PATCH')) AS http_writes,
           COUNT(*) FILTER (WHERE e.event_type='http_request' AND e.raw->>'status' ~ '^5') AS http_5xx,
           COUNT(DISTINCT e.raw->>'path') FILTER (WHERE e.event_type='http_request') AS distinct_paths
    FROM events e JOIN s ON s.session_id = e.session_id
    GROUP BY e.session_id
),
-- what the same source IP did in the 2 minutes around this session: a login-only connection of
-- a malware run looks like brute force on its own, but the IP downloads a payload a moment later
-- (short window: one attacker's burst, not everything that IP did all hour)
ipsess AS (
    SELECT s2.session_id, s2.ip, s2.started_at FROM sessions s2
    WHERE s2.ip IN (SELECT ip FROM s)
      AND s2.started_at > NOW() - INTERVAL '{days} days' - INTERVAL '2 minutes'
),
ipev AS (
    SELECT e.session_id,
           COUNT(*) FILTER (WHERE e.event_type='auth')                       AS au,
           COUNT(*) FILTER (WHERE e.event_type='command')                    AS cm,
           COUNT(*) FILTER (WHERE e.event_type IN ('download_attempt','exec_attempt','file_capture')
                              OR e.command ~* '\\m(wget|curl|tftp|ftpget)\\M') AS dl,
           COUNT(*) FILTER (WHERE e.event_type IN ('mqtt_publish','state_change')) AS ctl,
           COUNT(*) FILTER (WHERE e.event_type='http_request')               AS ht,
           COUNT(*) FILTER (WHERE e.event_type IN ('rtsp_request','rtsp_route_probe')) AS rt,
           COUNT(*) FILTER (WHERE e.event_type IN ('pin_attempt','snapshot_access','camera_auth_bypass',
                              'camera_cmd_injection','firmware_upload','log_tamper','sensor_spoof')) AS dev
    FROM events e JOIN ipsess p ON p.session_id = e.session_id
    GROUP BY e.session_id
),
ipwin AS (
    SELECT s.session_id, sum(v.au) AS ip_auth_2m, sum(v.cm) AS ip_commands_2m, sum(v.dl) AS ip_payload_2m,
           sum(v.ctl) AS ip_control_2m, sum(v.ht) AS ip_http_2m, sum(v.rt) AS ip_rtsp_2m,
           sum(v.dev) AS ip_device_attacks_2m
    FROM s JOIN ipsess p ON p.ip = s.ip AND p.started_at BETWEEN s.started_at - INTERVAL '2 minutes'
                                                            AND s.started_at + INTERVAL '2 minutes'
           JOIN ipev v ON v.session_id = p.session_id
    GROUP BY s.session_id
),
gaps AS (
    SELECT session_id, avg(gap) AS mean_gap_s, coalesce(stddev_samp(gap), 0) AS std_gap_s
    FROM (SELECT e.session_id,
                 EXTRACT(EPOCH FROM e.ts - lag(e.ts) OVER (PARTITION BY e.session_id ORDER BY e.id)) AS gap
          FROM events e JOIN s ON s.session_id = e.session_id) g
    WHERE gap IS NOT NULL GROUP BY session_id
),
cap AS (
    SELECT f.session_id, COUNT(*) AS captured_files, COALESCE(sum(f.size), 0) AS captured_bytes,
           COUNT(*) FILTER (WHERE f.mime_type = 'application/x-elf') AS captured_elf
    FROM file_captures f JOIN s ON s.session_id = f.session_id
    GROUP BY f.session_id
),
ipctx AS (
    SELECT s.session_id,
           (SELECT COUNT(DISTINCT s2.protocol) FROM sessions s2
             WHERE s2.ip = s.ip AND s2.started_at BETWEEN s.started_at - INTERVAL '1 hour'
                                                      AND s.started_at + INTERVAL '1 hour') AS ip_protocols_1h,
           (SELECT COUNT(*) FROM sessions s2
             WHERE s2.ip = s.ip AND s2.started_at BETWEEN s.started_at - INTERVAL '1 hour'
                                                      AND s.started_at + INTERVAL '1 hour') AS ip_sessions_1h
    FROM s
),
lab AS (
    SELECT s.session_id, array_agg(DISTINCT d.attack_type) AS attack_types
    FROM s JOIN detections d
      ON d.session_id = s.session_id
      OR (d.session_id IS NULL AND d.ip = s.ip
          AND (d.protocol IS NULL OR d.protocol = s.protocol)
          AND d.timestamp <= COALESCE(s.ended_at, s.started_at) + INTERVAL '30 minutes'
          AND COALESCE(d.last_seen, d.timestamp) >= s.started_at - INTERVAL '5 minutes')
    GROUP BY s.session_id
)
SELECT s.session_id::text, s.ip, s.protocol, s.device, s.started_at,
       EXTRACT(EPOCH FROM COALESCE(s.ended_at, ev.last_ts, s.started_at) - s.started_at) AS duration_s,
       COALESCE(ev.events_total, 0) AS events_total, COALESCE(ev.auth_attempts, 0) AS auth_attempts,
       COALESCE(ev.auth_success, 0) AS auth_success, COALESCE(ev.distinct_usernames, 0) AS distinct_usernames,
       COALESCE(ev.distinct_passwords, 0) AS distinct_passwords, COALESCE(ev.commands, 0) AS commands,
       COALESCE(ev.download_attempts, 0) AS download_attempts, COALESCE(ev.exec_attempts, 0) AS exec_attempts,
       COALESCE(ev.file_events, 0) AS file_events, COALESCE(ev.http_requests, 0) AS http_requests,
       COALESCE(ev.http_404, 0) AS http_404, COALESCE(ev.mqtt_publishes, 0) AS mqtt_publishes,
       COALESCE(ev.mqtt_control, 0) AS mqtt_control, COALESCE(ev.mqtt_wildcard_subs, 0) AS mqtt_wildcard_subs,
       COALESCE(ev.rtsp_requests, 0) AS rtsp_requests, COALESCE(ev.rtsp_route_probes, 0) AS rtsp_route_probes,
       COALESCE(ev.malformed, 0) AS malformed, COALESCE(ev.state_changes, 0) AS state_changes,
       COALESCE(ev.cmd_download, 0) AS cmd_download, COALESCE(ev.cmd_chmod, 0) AS cmd_chmod,
       COALESCE(ev.cmd_busybox, 0) AS cmd_busybox, COALESCE(ev.cmd_tmp_paths, 0) AS cmd_tmp_paths,
       COALESCE(ev.cmd_discovery, 0) AS cmd_discovery, round(COALESCE(ev.mean_cmd_len, 0)::numeric, 2) AS mean_cmd_len,
       COALESCE(ev.max_cmd_len, 0) AS max_cmd_len, COALESCE(ev.distinct_cmds, 0) AS distinct_cmds,
       COALESCE(ev.cmd_hex_escapes, 0) AS cmd_hex_escapes, COALESCE(ev.cmd_encoding, 0) AS cmd_encoding,
       COALESCE(ev.cmd_chained, 0) AS cmd_chained, COALESCE(ev.cmd_not_found, 0) AS cmd_not_found,
       round(COALESCE(ev.mean_payload_len, 0)::numeric, 2) AS mean_payload_len,
       COALESCE(ev.max_payload_len, 0) AS max_payload_len,
       COALESCE(cap.captured_files, 0) AS captured_files, COALESCE(cap.captured_bytes, 0) AS captured_bytes,
       COALESCE(cap.captured_elf, 0) AS captured_elf, COALESCE(ev.cmd_text, '') AS cmd_text,
       round(COALESCE(gaps.mean_gap_s, 0)::numeric, 3) AS mean_gap_s,
       round(COALESCE(gaps.std_gap_s, 0)::numeric, 3) AS std_gap_s,
       ipctx.ip_protocols_1h, ipctx.ip_sessions_1h,
       COALESCE(ev.pin_attempts, 0) AS pin_attempts, COALESCE(ev.snapshot_grabs, 0) AS snapshot_grabs,
       COALESCE(ev.device_exploits, 0) AS device_exploits, COALESCE(ev.firmware_uploads, 0) AS firmware_uploads,
       COALESCE(ev.log_wipes, 0) AS log_wipes, COALESCE(ev.reading_writes, 0) AS reading_writes,
       COALESCE(ev.mqtt_retained, 0) AS mqtt_retained, COALESCE(ev.distinct_topics, 0) AS distinct_topics,
       COALESCE(ev.http_writes, 0) AS http_writes, COALESCE(ev.http_5xx, 0) AS http_5xx,
       COALESCE(ev.distinct_paths, 0) AS distinct_paths,
       COALESCE(ipwin.ip_auth_2m, 0) AS ip_auth_2m, COALESCE(ipwin.ip_commands_2m, 0) AS ip_commands_2m,
       COALESCE(ipwin.ip_payload_2m, 0) AS ip_payload_2m, COALESCE(ipwin.ip_control_2m, 0) AS ip_control_2m,
       COALESCE(ipwin.ip_http_2m, 0) AS ip_http_2m, COALESCE(ipwin.ip_rtsp_2m, 0) AS ip_rtsp_2m,
       COALESCE(ipwin.ip_device_attacks_2m, 0) AS ip_device_attacks_2m,
       COALESCE(lab.attack_types, '{{}}') AS attack_types
FROM s
LEFT JOIN ev ON ev.session_id = s.session_id
LEFT JOIN ipwin ON ipwin.session_id = s.session_id
LEFT JOIN gaps ON gaps.session_id = s.session_id
LEFT JOIN cap ON cap.session_id = s.session_id
LEFT JOIN ipctx ON ipctx.session_id = s.session_id
LEFT JOIN lab ON lab.session_id = s.session_id
ORDER BY s.started_at
"""

META_COLS = ["session_id", "ip", "protocol", "device", "started_at"]


def weak_label(attack_types):
    # ML_ANOMALY comes from the model itself; it must never become a training label
    classes = {TYPE_TO_CLASS[t] for t in (attack_types or []) if t in TYPE_TO_CLASS}
    for c in CLASS_PRIORITY:
        if c in classes:
            return c
    return "normal"


def entropy(text):
    """Shannon entropy (bits per character): high for encoded or binary command text."""
    if not text:
        return 0.0
    n = len(text)
    return round(-sum(c / n * math.log2(c / n) for c in Counter(text).values()), 3)


def build_dataset(days=30, limit=200_000, session_ids=None):
    """One feature row per session. `session_ids` limits it to those sessions (online scoring)."""
    if session_ids is not None:
        if not session_ids:
            return []
        rows = fetchdicts(FEATURE_SQL.format(days=int(days), limit=int(limit),
                                             only="AND session_id = ANY(%s::uuid[])"), (list(session_ids),))
    else:
        rows = fetchdicts(FEATURE_SQL.format(days=int(days), limit=int(limit), only=""))
    for r in rows:
        r["cmd_entropy"] = entropy(r.pop("cmd_text", "") or "")
        r["label"] = weak_label(r.get("attack_types"))
        r["attack_types"] = ";".join(sorted(r.get("attack_types") or []))
        for k, v in list(r.items()):
            if hasattr(v, "isoformat"):
                r[k] = v.isoformat()
            elif v is not None and type(v).__name__ == "Decimal":
                r[k] = float(v)
    return rows


def feature_names(rows):
    if not rows:
        return []
    return [k for k in rows[0] if k not in META_COLS + ["label", "attack_types"]]


def to_csv(rows):
    buf = io.StringIO()
    if rows:
        tail = [c for c in ("attack_types", "label", "truth") if c in rows[0]]
        w = csv.DictWriter(buf, fieldnames=[c for c in rows[0] if c not in tail] + tail)
        w.writeheader()
        w.writerows(rows)
    return buf.getvalue()


def summary(rows):
    counts = {c: 0 for c in CLASS_PRIORITY}
    for r in rows:
        counts[r["label"]] = counts.get(r["label"], 0) + 1
    return {"sessions": len(rows), "classes": counts, "features": feature_names(rows),
            "label_source": "weak labels from rule-engine detections (see ml/features.py)"}


if __name__ == "__main__":                      # python -m ml.features dataset.csv
    out = sys.argv[1] if len(sys.argv) > 1 else "honeybot_ml_dataset.csv"
    data = build_dataset()
    with open(out, "w", newline="") as f:
        f.write(to_csv(data))
    print(f"wrote {len(data)} sessions to {out}: {summary(data)['classes']}")
