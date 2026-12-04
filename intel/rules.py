"""
HoneyBot-IoT — rule-based attack detection (scope M3 + M4).

All rules work on the unified `events` table and use TIME WINDOWS
(fix: v0.3 counted brute-force attempts over all time).
Each rule returns a list of detection dicts; engine.py stores them with a
dedupe key  ip | type | protocol | time-bucket  so a sustained attack gives
one detection per bucket instead of one per run.

The six ML classes planned for Module 8 map onto these rule outputs, so the
rules double as weak labels for the classifier later:
    brute-force      ← BRUTE_FORCE, CREDENTIAL_STUFFING
    malware delivery ← MALWARE_DELIVERY, MIRAI_SIGNATURE, MALWARE_FAMILY
    botnet C2        ← BOTNET_C2, ICS_UNAUTHORIZED_COMMAND
    port scan        ← RECONNAISSANCE, WEB_SCAN, RTSP_ROUTE_ENUM
    protocol exploit ← PROTOCOL_EXPLOIT
    normal           ← sessions with none of the above
"""

import os
import re

from common.db import fetchall

BF_WINDOW_MIN = int(os.environ.get("BF_WINDOW_MIN", 10))
BF_THRESHOLD = int(os.environ.get("BF_THRESHOLD", 5))
SCAN_WINDOW_MIN = 5
WEB404_THRESHOLD = 10

DEVICE_TOPICS_RE = r"^(sensor|lock|camera|devices)/"

EXPLOIT_PATTERNS = [
    (r"\.\./|%2e%2e|\.\.%2f|%252e",                    "path traversal"),
    (r"(;|\||`|\$\(|%3b|%7c|%60)\s*(wget|curl|sh|busybox|tftp|cd|echo|rm|nc)\b", "command injection"),
    (r"/shell\?|/cgi-bin/.*\b(cmd|exec)=",             "web shell / CGI command execution"),
    (r"/HNAP1|/GponForm/diag_Form|/boaform/admin/formPing|/tmUnblock\.cgi|/picsdesc\.xml"
     r"|/ctrlt/DeviceUpgrade_1|/setup\.cgi\?next_file|/goform/|/cgi-bin/luci/;stok="
     r"|/language/Swedish|/apply\.cgi|/HNAP1/",        "known IoT exploit path"),
    (r"/\.env|/\.git/|/wp-login\.php|/phpmyadmin|/actuator/|/vendor/phpunit", "web app probe"),
    (r"<script|%3cscript|union\s+select|' or '1'='1",  "XSS / SQL injection"),
    (r"\$\{jndi:",                                     "Log4Shell"),
]
_EXPLOIT = [(re.compile(rx, re.I), name) for rx, name in EXPLOIT_PATTERNS]

DISCOVERY_RE = re.compile(r"\b(uname|cat /proc/(cpuinfo|version|meminfo)|nproc|ps|ifconfig|id|whoami|"
                          r"netstat|free|df|ls|cat /etc/passwd|route|w)\b")
MIRAI_RE = re.compile(r"/bin/busybox\s+[A-Z]{4,}|\b(ECCHI|MIRAI|SATORI|OKIRU|MASUTA|GAFGYT)\b|"
                      r"/bin/busybox\s+(ps|cat|echo|wget|tftp)|cat /proc/mounts", re.I)


def _det(ip, attack_type, severity, details, protocol=None, device=None, session_id=None):
    return dict(ip=ip, attack_type=attack_type, severity=severity, details=details,
                protocol=protocol, device=device, session_id=session_id)


def brute_force():
    out = []
    rows = fetchall(f"""
        SELECT ip, protocol, min(device), COUNT(*) FILTER (WHERE success IS NOT TRUE) AS fails,
               COUNT(*) FILTER (WHERE success) AS ok, COUNT(DISTINCT username) AS users,
               COUNT(DISTINCT password) AS pwds
        FROM events
        WHERE event_type='auth' AND ts > NOW() - INTERVAL '{BF_WINDOW_MIN} minutes'
        GROUP BY ip, protocol
        HAVING COUNT(*) FILTER (WHERE success IS NOT TRUE) >= %s
    """, (BF_THRESHOLD,))
    for ip, proto, dev, fails, ok, users, pwds in rows:
        sev = "CRITICAL" if fails >= 50 else "HIGH" if fails >= 20 else "MEDIUM"
        out.append(_det(ip, "BRUTE_FORCE", sev,
                        f"{fails} failed {proto} logins in {BF_WINDOW_MIN} min "
                        f"({users} usernames, {pwds} passwords){'; ' + str(ok) + ' succeeded' if ok else ''}",
                        proto, dev))
    return out


def credential_compromise():
    """Successful default-credential logins, aggregated per IP/device/protocol."""
    rows = fetchall("""
        SELECT e.ip, e.protocol, e.device,
               string_agg(DISTINCT coalesce(e.username,'') || ':' || coalesce(e.password,''), ', '),
               COUNT(*), max(e.session_id::text),
               SUM((SELECT COUNT(*) FROM events f WHERE f.ip=e.ip AND f.event_type='auth'
                      AND f.success IS NOT TRUE AND f.ts < e.ts
                      AND f.ts > e.ts - INTERVAL '30 minutes')) AS prior
        FROM events e
        WHERE e.event_type='auth' AND e.success AND e.ts > NOW() - INTERVAL '15 minutes'
        GROUP BY e.ip, e.protocol, e.device
    """)
    out = []
    for ip, proto, dev, creds, n, sid, prior in rows:
        sev = "HIGH" if (prior or 0) >= 3 else "MEDIUM"
        creds = creds if creds and creds.strip(" ,:") else "(anonymous)"
        out.append(_det(ip, "CREDENTIAL_COMPROMISE", sev,
                        f"Default credentials accepted on {dev}/{proto}: {creds[:120]} "
                        f"({n} successful logins after {prior or 0} failures)", proto, dev,
                        sid if sid else None))
    return out


def credential_stuffing():
    rows = fetchall("""
        SELECT ip, password, COUNT(DISTINCT username), string_agg(DISTINCT username, ','),
               string_agg(DISTINCT protocol, ',')
        FROM events
        WHERE event_type='auth' AND password IS NOT NULL AND password <> ''
          AND ts > NOW() - INTERVAL '30 minutes'
        GROUP BY ip, password HAVING COUNT(DISTINCT username) >= 3
    """)
    return [_det(ip, "CREDENTIAL_STUFFING", "MEDIUM",
                 f"Password '{pw}' tried with {n} usernames ({users[:60]}) over {protos}", protos.split(",")[0])
            for ip, pw, n, users, protos in rows]


def reconnaissance():
    out = []
    rows = fetchall(f"""
        SELECT s.ip, COUNT(DISTINCT s.dst_port), string_agg(DISTINCT s.protocol, ','),
               COUNT(*) FILTER (WHERE s.auth_attempts = 0 AND s.commands = 0)
        FROM sessions s
        WHERE s.started_at > NOW() - INTERVAL '{SCAN_WINDOW_MIN} minutes'
        GROUP BY s.ip HAVING COUNT(DISTINCT s.dst_port) >= 3
    """)
    for ip, ports, protos, empty in rows:
        sev = "MEDIUM" if ports >= 5 else "LOW"
        out.append(_det(ip, "RECONNAISSANCE", sev,
                        f"Probed {ports} honeypot ports in {SCAN_WINDOW_MIN} min ({protos}); "
                        f"{empty} connections without login", None))
    rows = fetchall("""
        SELECT ip, COUNT(*), COUNT(DISTINCT raw->>'path')
        FROM events WHERE event_type='http_request' AND (raw->>'status')::int = 404
          AND ts > NOW() - INTERVAL '10 minutes'
        GROUP BY ip HAVING COUNT(*) >= %s
    """, (WEB404_THRESHOLD,))
    for ip, n, paths in rows:
        out.append(_det(ip, "WEB_SCAN", "MEDIUM" if n < 100 else "HIGH",
                        f"{n} requests to {paths} non-existent paths (vulnerability scanner)", "HTTP"))
    rows = fetchall("""
        SELECT ip, COUNT(DISTINCT payload) FROM events
        WHERE event_type='rtsp_route_probe' AND ts > NOW() - INTERVAL '10 minutes'
        GROUP BY ip HAVING COUNT(DISTINCT payload) >= 3
    """)
    for ip, n in rows:
        out.append(_det(ip, "RTSP_ROUTE_ENUM", "MEDIUM",
                        f"{n} RTSP stream paths enumerated (Cameradar-style)", "RTSP", "cctv"))
    return out


def malware_delivery():
    out = []
    rows = fetchall("""
        SELECT ip, protocol, device, session_id, string_agg(DISTINCT payload, ' ' ORDER BY payload),
               COUNT(*)
        FROM events WHERE event_type='download_attempt' AND ts > NOW() - INTERVAL '15 minutes'
        GROUP BY ip, protocol, device, session_id
    """)
    for ip, proto, dev, sid, urls, n in rows:
        executed = fetchall("SELECT COUNT(*) FROM events WHERE session_id=%s AND event_type='exec_attempt'",
                            (sid,))
        sev = "CRITICAL" if executed and executed[0][0] else "HIGH"
        out.append(_det(ip, "MALWARE_DELIVERY", sev,
                        f"Download of {n} payload(s): {urls[:180]}"
                        + (" — and attempted to execute it" if sev == "CRITICAL" else ""),
                        proto, dev, sid))
    # samples quarantined by common/capture.py (uploads, SSH stdin/scp, shell drops, MQTT blobs)
    rows = fetchall("""
        SELECT ip, protocol, device, session_id, COUNT(*), string_agg(DISTINCT coalesce(arch, mime_type), ', '),
               string_agg(DISTINCT source, ', ')
        FROM file_captures WHERE ts > NOW() - INTERVAL '15 minutes'
        GROUP BY ip, protocol, device, session_id
    """)
    for ip, proto, dev, sid, n, kinds, sources in rows:
        out.append(_det(ip, "MALWARE_DELIVERY", "HIGH",
                        f"{n} sample(s) captured via {sources}: {kinds}", proto, dev, sid))
    return out


def malware_family():
    """YARA identified a known IoT malware family in a captured sample."""
    rows = fetchall("""
        SELECT ip, protocol, device, session_id, string_agg(DISTINCT yara_result, '; '),
               string_agg(DISTINCT left(sha256, 16), ', ')
        FROM file_captures
        WHERE scanned_at > NOW() - INTERVAL '30 minutes'
          AND yara_result NOT IN ('CLEAN', 'UNAVAILABLE', 'ERROR')
        GROUP BY ip, protocol, device, session_id
    """)
    out = []
    for ip, proto, dev, sid, fams, shas in rows:
        generic_only = all(f.strip() in ("generic-iot-elf", "upx-packed")
                           for part in (fams or "").split(";") for f in part.split(","))
        out.append(_det(ip, "MALWARE_FAMILY", "HIGH" if generic_only else "CRITICAL",
                        f"YARA: {fams} (sha256 {shas}…)", proto, dev, sid))
    return out


def _command_sessions():
    """Per-session command lists for the last 15 min. Both command-stream rules use this,
    and run_rules() fetches it once per pass so the query is not run twice."""
    return fetchall("""
        SELECT session_id, ip, protocol, device, array_agg(command ORDER BY ts)
        FROM events WHERE event_type='command' AND ts > NOW() - INTERVAL '15 minutes'
        GROUP BY session_id, ip, protocol, device
    """)


def mirai_and_post_exploitation(cmd_rows=None):
    out = []
    rows = _command_sessions() if cmd_rows is None else cmd_rows
    for sid, ip, proto, dev, cmds in rows:
        cmds = [c for c in cmds if c]
        joined = " ; ".join(cmds)
        preamble = sum(1 for c in cmds if c.strip() in ("enable", "system", "shell", "sh", "linuxshell"))
        if MIRAI_RE.search(joined) or preamble >= 3:
            out.append(_det(ip, "MIRAI_SIGNATURE", "HIGH",
                            f"Mirai-family bot command pattern: {joined[:160]}", proto, dev, sid))
        disc = sum(1 for c in cmds if DISCOVERY_RE.search(c))
        if disc >= 3:
            out.append(_det(ip, "POST_EXPLOITATION", "MEDIUM",
                            f"{disc} system-discovery commands after login ({len(cmds)} commands total)",
                            proto, dev, sid))
    return out


CRYPTOMINER_RE = re.compile(r"xmrig|minerd|cpuminer|cgminer|\bstratum\+tcp\b|donate-level|cryptonight|"
                            r"randomx|/c3pool/|pool\.(?:minexmr|supportxmr|hashvault)|\bnanopool\b|\bmonero\b", re.I)
EXFIL_RE = re.compile(r"(?:cat|tar|cp|dd|gzip|zip)\b[^|;]*(?:/etc/shadow|/etc/passwd|\.db\b|\.sqlite|config\.json|"
                      r"lock\.log|id_rsa|\.pem)[^|;]*\|\s*(?:nc|ncat|curl|wget|socat)\b"
                      r"|curl\s+[^|;]*-T\s|wget\s+[^|;]*--post-file|\bscp\s+\S+@|\bnc\b[^|;]*<\s*/", re.I)
TUNNEL_RE = re.compile(r"\bssh\b[^|;]*\s-[RLD]\b|\bproxychains\b|\bchisel\b|\bsocat\b[^|;]*(?:TCP|OPENSSL|EXEC)|"
                       r"-o\s*ProxyCommand|\bfrp[cs]\b|\bngrok\b", re.I)
DESTRUCT_RE = re.compile(r"\brm\s+-rf\s+/(?!tmp\b)|\bmkfs\b|\bdd\s+if=/dev/(?:zero|urandom)\s+of=/|"
                         r":\(\)\s*\{\s*:\s*\|\s*:|\bshred\b|openssl\s+enc\b[^|;]*-out|\bwipefs\b", re.I)


def advanced_post_exploitation(cmd_rows=None):
    """Command-stream detections for what an intruder does AFTER a shell: cryptomining,
    data exfiltration, tunnelling/pivoting and destructive (ransomware-style) actions."""
    out = []
    rows = _command_sessions() if cmd_rows is None else cmd_rows
    for sid, ip, proto, dev, cmds in rows:
        joined = " ; ".join(c for c in cmds if c)
        if not joined:
            continue
        if CRYPTOMINER_RE.search(joined):
            out.append(_det(ip, "CRYPTOMINING", "HIGH",
                            f"Cryptominer deployed / mining-pool command: {joined[:160]}", proto, dev, sid))
        if EXFIL_RE.search(joined):
            out.append(_det(ip, "DATA_EXFILTRATION", "HIGH",
                            f"Sensitive data staged for exfiltration: {joined[:160]}", proto, dev, sid))
        if TUNNEL_RE.search(joined):
            out.append(_det(ip, "TUNNELING_PIVOT", "HIGH",
                            f"Tunnelling / pivot attempt from the honeypot: {joined[:160]}", proto, dev, sid))
        if DESTRUCT_RE.search(joined):
            out.append(_det(ip, "DATA_DESTRUCTION", "CRITICAL",
                            f"Destructive / ransomware-style command: {joined[:160]}", proto, dev, sid))
    return out


def mqtt_and_ics():
    out = []
    rows = fetchall(f"""
        SELECT ip, COUNT(*) FILTER (WHERE event_type='mqtt_publish' AND raw->>'topic' !~ '{DEVICE_TOPICS_RE}'),
               COUNT(*) FILTER (WHERE event_type='mqtt_subscribe' AND payload IN ('#','$SYS/#','+/#')),
               COUNT(*) FILTER (WHERE event_type='mqtt_publish'),
               string_agg(DISTINCT raw->>'topic', ',')
        FROM events WHERE protocol='MQTT' AND ts > NOW() - INTERVAL '10 minutes'
        GROUP BY ip
    """)
    for ip, foreign_pub, wildcard_sub, pubs, topics in rows:
        if foreign_pub >= 3 or (wildcard_sub and pubs >= 5):
            out.append(_det(ip, "BOTNET_C2", "HIGH",
                            f"Broker abused as C2 channel: {pubs} publishes ({foreign_pub} to non-device topics), "
                            f"wildcard subscriptions={wildcard_sub}; topics: {(topics or '')[:120]}", "MQTT"))
        elif wildcard_sub:
            out.append(_det(ip, "ICS_PROCESS_MONITORING", "LOW",
                            "Subscribed to all topics (#) – monitoring live process values", "MQTT", "sensor"))
    rows = fetchall("""
        SELECT ip, protocol, device, session_id, string_agg(payload, '; ')
        FROM events WHERE event_type='state_change' AND ts > NOW() - INTERVAL '15 minutes'
        GROUP BY ip, protocol, device, session_id
    """)
    for ip, proto, dev, sid, changes in rows:
        sev = "CRITICAL" if "unlocked" in (changes or "") else "HIGH"
        out.append(_det(ip, "ICS_UNAUTHORIZED_COMMAND", sev,
                        f"Device state changed by attacker via {proto}: {changes[:160]}", proto, dev, sid))
        if "recording" in (changes or "") and "off" in (changes or ""):
            out.append(_det(ip, "DENIAL_OF_VIEW", "HIGH", "Camera recording disabled", proto, "cctv", sid))
    return out


def protocol_exploit():
    out = []
    rows = fetchall("""
        SELECT ip, protocol, device, session_id, command, payload FROM events
        WHERE event_type IN ('http_request','rtsp_request','command') AND ts > NOW() - INTERVAL '15 minutes'
    """)
    seen = set()
    for ip, proto, dev, sid, cmd, payload in rows:
        if proto not in ("HTTP", "RTSP"):
            continue
        text = f"{cmd or ''} {payload or ''}"
        for rx, name in _EXPLOIT:
            if rx.search(text) and (ip, name) not in seen:
                seen.add((ip, name))
                out.append(_det(ip, "PROTOCOL_EXPLOIT", "HIGH", f"{name}: {text.strip()[:160]}",
                                proto, dev, sid))
    rows = fetchall("""
        SELECT ip, protocol, COUNT(*), min(payload) FROM events
        WHERE event_type IN ('malformed','stream_injection_attempt','port_forward_request','channel_request')
          AND ts > NOW() - INTERVAL '15 minutes'
        GROUP BY ip, protocol
    """)
    for ip, proto, n, sample in rows:
        out.append(_det(ip, "PROTOCOL_EXPLOIT", "MEDIUM" if n < 5 else "HIGH",
                        f"{n} malformed/abusive {proto} packets, e.g. {str(sample)[:100]}", proto))
    return out


def stream_access():
    rows = fetchall("""
        SELECT ip, session_id, min(payload), min(protocol) FROM events
        WHERE event_type='stream_access' AND ts > NOW() - INTERVAL '15 minutes'
        GROUP BY ip, session_id
    """)
    # RTSP (port 554) or the web live view (HTTP) – same act, same detection
    return [_det(ip, "VIDEO_STREAM_ACCESS", "MEDIUM", f"Camera stream opened with default credentials: {url}",
                 proto or "RTSP", "cctv", sid) for ip, sid, url, proto in rows]


# ── device-specific attacks ────────────────────────────────────────────────────
SNAPSHOT_THRESHOLD = 5          # still images in 10 min
PIN_THRESHOLD = 5               # wrong PINs in 10 min
FLOOD_THRESHOLD = 100           # publishes to sensor topics in 5 min
LOG_WIPE_RE = re.compile(r"(\brm\b|\btruncate\b|\bshred\b|^\s*>|[;&|]\s*>|\becho\b[^|]*>|\bcat\s+/dev/null\s*>)"
                         r"[^;|&]*(/var/log|lock\.log|messages)", re.I)
READING_TOPIC_RE = r"^sensor/(temperature|pressure|humidity|alarm)$"
SETTING_RE = re.compile(r'"?(temp_threshold|pressure_threshold|alarm_enabled)"?\s*[:=]\s*"?([^",}\s]+)')


def camera_attacks():
    """CCTV: CVE-2017-7921 auth bypass, CVE-2021-36260 command injection, firmware
    tampering and snapshot harvesting."""
    out = []
    for ip, sid, paths, n in fetchall("""
            SELECT ip, session_id, string_agg(DISTINCT raw->>'path', ', '), COUNT(*) FROM events
            WHERE event_type='camera_auth_bypass' AND ts > NOW() - INTERVAL '15 minutes'
            GROUP BY ip, session_id"""):
        stolen = "configurationFile" in (paths or "") or "/Security/users" in (paths or "")
        out.append(_det(ip, "CAMERA_AUTH_BYPASS", "CRITICAL" if stolen else "HIGH",
                        f"Hikvision auth bypass (CVE-2017-7921) used {n}x on {paths}"
                        + (" — camera config with user passwords downloaded" if stolen else ""),
                        "HTTP", "cctv", sid))
    for ip, sid, cmds, n in fetchall("""
            SELECT ip, session_id, string_agg(payload, ' ; ' ORDER BY ts), COUNT(*) FROM events
            WHERE event_type='camera_cmd_injection' AND ts > NOW() - INTERVAL '15 minutes'
            GROUP BY ip, session_id"""):
        out.append(_det(ip, "CAMERA_CMD_INJECTION", "CRITICAL",
                        f"Command injection via /SDK/webLanguage (CVE-2021-36260), {n} command(s): {(cmds or '')[:150]}",
                        "HTTP", "cctv", sid))
    for ip, sid, files, kinds in fetchall("""
            SELECT ip, session_id, string_agg(DISTINCT payload, '; '), string_agg(DISTINCT raw->>'kind', ',')
            FROM events WHERE event_type='firmware_upload' AND ts > NOW() - INTERVAL '15 minutes'
            GROUP BY ip, session_id"""):
        bad = any(k in (kinds or "") for k in ("elf", "script"))
        out.append(_det(ip, "FIRMWARE_TAMPERING", "CRITICAL" if bad else "HIGH",
                        f"Firmware image pushed to the camera: {(files or '')[:150]}"
                        + (" — not a vendor image (backdoored firmware)" if bad else ""),
                        "HTTP", "cctv", sid))
    for ip, n, via in fetchall("""
            SELECT ip, COUNT(*), string_agg(DISTINCT coalesce(raw->>'via', 'login'), ',') FROM events
            WHERE event_type='snapshot_access' AND ts > NOW() - INTERVAL '10 minutes'
            GROUP BY ip HAVING COUNT(*) >= %s""", (SNAPSHOT_THRESHOLD,)):
        out.append(_det(ip, "CAMERA_SNAPSHOT_THEFT", "HIGH" if n >= 30 else "MEDIUM",
                        f"{n} still images taken from the camera in 10 min (via {via})", "HTTP", "cctv"))
    return out


def lock_attacks():
    """Smart lock: keypad PIN brute force, replayed / retained unlock commands, wiping the
    access log."""
    out = []
    for ip, fails, ok, protos, pins in fetchall("""
            SELECT ip, COUNT(*) FILTER (WHERE success IS NOT TRUE), COUNT(*) FILTER (WHERE success),
                   string_agg(DISTINCT protocol, ','), COUNT(DISTINCT payload) FROM events
            WHERE event_type='pin_attempt' AND ts > NOW() - INTERVAL '10 minutes'
            GROUP BY ip HAVING COUNT(*) FILTER (WHERE success IS NOT TRUE) >= %s""", (PIN_THRESHOLD,)):
        out.append(_det(ip, "LOCK_PIN_BRUTE", "CRITICAL" if ok else "HIGH",
                        f"{fails} wrong keypad PINs ({pins} different) in 10 min over {protos}"
                        + (" — the PIN was found and the door opened" if ok else ""),
                        protos.split(",")[0], "smartlock"))
    for ip, sid, topic, via in fetchall(r"""
            SELECT ip, session_id, raw->>'topic', coalesce(raw->>'via', 'mqtt') FROM events
            WHERE event_type='mqtt_publish' AND raw->>'topic' IN ('lock/cmd', 'lock/set')
              AND payload ~* '(unlock|open|"action"\s*:\s*"(unlock|open)")'
              AND (raw->>'retain' = 'true' OR raw->>'via' = 'mqtt-will')
              AND ts > NOW() - INTERVAL '15 minutes'"""):
        how = "Last-Will message" if via == "mqtt-will" else "retained message"
        out.append(_det(ip, "UNLOCK_REPLAY", "HIGH",
                        f"Unlock planted as an MQTT {how} on {topic}: it fires again on every reconnect",
                        "MQTT", "smartlock", sid))
    for ip, n, protos in fetchall("""
            SELECT ip, COUNT(*), string_agg(DISTINCT protocol, ',') FROM events
            WHERE event_type='state_change' AND device='smartlock' AND payload LIKE '%%unlocked%%'
              AND ts > NOW() - INTERVAL '10 minutes'
            GROUP BY ip HAVING COUNT(*) >= 3"""):
        out.append(_det(ip, "UNLOCK_REPLAY", "HIGH",
                        f"Same unlock command repeated {n}x in 10 min ({protos}) – replayed command",
                        protos.split(",")[0], "smartlock"))
    for ip, sid, proto, what in fetchall("""
            SELECT ip, session_id, protocol, string_agg(payload, '; ') FROM events
            WHERE event_type='log_tamper' AND ts > NOW() - INTERVAL '15 minutes'
            GROUP BY ip, session_id, protocol"""):
        out.append(_det(ip, "LOCK_LOG_TAMPERING", "HIGH", f"Lock access log wiped: {(what or '')[:150]}",
                        proto, "smartlock", sid))
    for ip, sid, proto, dev, cmd in fetchall("""
            SELECT ip, session_id, protocol, device, command FROM events
            WHERE event_type='command' AND device IN ('smartlock', 'sensor')
              AND ts > NOW() - INTERVAL '15 minutes'"""):
        if cmd and LOG_WIPE_RE.search(cmd):
            out.append(_det(ip, "LOCK_LOG_TAMPERING" if dev == "smartlock" else "POST_EXPLOITATION", "HIGH",
                            f"Log files deleted on the {dev}: {cmd[:150]}", proto, dev, sid))
    return out


def sensor_attacks():
    """Industrial sensor: spoofed readings, suppressed alarms, flooding the telemetry topics."""
    out = []
    for ip, n, topics in fetchall(f"""
            SELECT ip, COUNT(*), string_agg(DISTINCT coalesce(raw->>'topic', 'HMI /api/readings'), ',') FROM events
            WHERE ((event_type='mqtt_publish' AND raw->>'topic' ~ '{READING_TOPIC_RE}')
                   OR event_type='sensor_spoof')
              AND ts > NOW() - INTERVAL '15 minutes'
            GROUP BY ip"""):
        out.append(_det(ip, "SENSOR_SPOOFING", "HIGH",
                        f"{n} fake sensor readings injected ({(topics or '')[:100]}) – operators see false values",
                        "MQTT" if "sensor/" in (topics or "") else "HTTP", "sensor"))
    for ip, proto, sid, changes in fetchall("""
            SELECT ip, protocol, session_id, string_agg(payload, '; ') FROM events
            WHERE event_type='state_change' AND device='sensor' AND ts > NOW() - INTERVAL '15 minutes'
            GROUP BY ip, protocol, session_id"""):
        why = []
        for key, val in SETTING_RE.findall(changes or ""):
            if key == "alarm_enabled" and val.lower() in ("off", "0", "false", "disabled"):
                why.append("alarms switched off")
                continue
            try:
                v = float(val)
            except ValueError:
                continue
            if key == "temp_threshold" and (v >= 150 or v <= -40):
                why.append(f"temperature alarm moved to {val} °C")
            if key == "pressure_threshold" and (v >= 1000 or v <= 0):
                why.append(f"pressure alarm moved to {val} kPa")
        if why:
            out.append(_det(ip, "ALARM_SUPPRESSION", "CRITICAL",
                            "Safety alarms suppressed: " + ", ".join(dict.fromkeys(why)), proto, "sensor", sid))
    for ip, n in fetchall("""
            SELECT ip, COUNT(*) FROM events
            WHERE event_type='mqtt_publish' AND raw->>'topic' LIKE 'sensor/%%'
              AND ts > NOW() - INTERVAL '5 minutes'
            GROUP BY ip HAVING COUNT(*) >= %s""", (FLOOD_THRESHOLD,)):
        out.append(_det(ip, "SENSOR_FLOOD", "CRITICAL" if n >= 1000 else "HIGH",
                        f"{n} messages flooded onto the sensor's MQTT topics in 5 min (denial of view)",
                        "MQTT", "sensor"))
    return out


def multi_protocol():
    rows = fetchall("""
        SELECT ip, COUNT(DISTINCT protocol), string_agg(DISTINCT protocol, ','),
               COUNT(DISTINCT device)
        FROM events WHERE ts > NOW() - INTERVAL '60 minutes' AND event_type <> 'connect'
        GROUP BY ip HAVING COUNT(DISTINCT protocol) >= 2
    """)
    return [_det(ip, "MULTI_PROTOCOL_ATTACK", "CRITICAL" if n >= 3 else "HIGH",
                 f"Same source attacked {n} protocols ({protos}) on {devs} device(s) within 1 h")
            for ip, n, protos, devs in rows]


DOS_WINDOW_MIN = int(os.environ.get("DOS_WINDOW_MIN", 1))
DOS_THRESHOLD = int(os.environ.get("DOS_THRESHOLD", 40))        # sessions from ONE ip in the window
DDOS_MIN_IPS = int(os.environ.get("DDOS_MIN_IPS", 5))           # distinct sources flooding together
DDOS_THRESHOLD = int(os.environ.get("DDOS_THRESHOLD", 150))     # total sessions in the window


FLOOD_EVENTS = ("connect", "http_request")   # one per TCP connection and per HTTP request


def denial_of_service():
    """Connection/request-flood DoS (one source) and distributed DDoS (many sources).

    Counts transport-level events (a `connect` per TCP connection, an `http_request` per
    HTTP request) rather than sessions, because the HTTP honeypot groups a client's many
    requests into a single session — a request flood is one session with hundreds of
    events. Thresholds sit far above organic internet background noise (tens of events an
    hour), so the rule does not fire on ordinary traffic."""
    out = []
    # DoS: a single source generating a burst of connections/requests (resource exhaustion)
    for ip, proto, n in fetchall(f"""
        SELECT ip, COALESCE(string_agg(DISTINCT protocol, ','), ''), COUNT(*) AS n
        FROM events
        WHERE event_type IN {FLOOD_EVENTS} AND ts > NOW() - INTERVAL '{DOS_WINDOW_MIN} minutes'
        GROUP BY ip HAVING COUNT(*) >= %s
    """, (DOS_THRESHOLD,)):
        sev = "CRITICAL" if n >= DOS_THRESHOLD * 3 else "HIGH"
        out.append(_det(ip, "DOS_FLOOD", sev,
                        f"{n} connections/requests in {DOS_WINDOW_MIN} min from one source "
                        f"({proto or '-'}) — connection/request flood / resource exhaustion", proto or None))
    # DDoS: many distinct sources flooding the same protocol in the same window
    for proto, n, ips, sample in fetchall(f"""
        SELECT protocol, COUNT(*) AS n, COUNT(DISTINCT ip) AS ips, (array_agg(ip ORDER BY ip))[1]
        FROM events
        WHERE event_type IN {FLOOD_EVENTS} AND ts > NOW() - INTERVAL '{DOS_WINDOW_MIN} minutes'
        GROUP BY protocol HAVING COUNT(DISTINCT ip) >= %s AND COUNT(*) >= %s
    """, (DDOS_MIN_IPS, DDOS_THRESHOLD)):
        out.append(_det(sample, "DISTRIBUTED_DOS", "CRITICAL",
                        f"Distributed flood: {n} {proto} connections/requests from {ips} distinct "
                        f"sources in {DOS_WINDOW_MIN} min — coordinated DDoS / botnet", proto))
    return out


ALL_RULES = [brute_force, credential_compromise, credential_stuffing, reconnaissance,
             malware_delivery, malware_family, mirai_and_post_exploitation, mqtt_and_ics, protocol_exploit,
             stream_access, camera_attacks, lock_attacks, sensor_attacks, multi_protocol, denial_of_service,
             advanced_post_exploitation]


def run_rules():
    dets = []
    cmd_rows = _command_sessions()                       # fetched once, shared by the command-stream rules
    command_rules = (mirai_and_post_exploitation, advanced_post_exploitation)
    for rule in ALL_RULES:
        try:
            dets.extend(rule(cmd_rows) if rule in command_rules else rule())
        except Exception as e:  # one broken rule must not stop the others
            import logging
            logging.getLogger("rules").error("%s failed: %s", rule.__name__, e)
    return dets
