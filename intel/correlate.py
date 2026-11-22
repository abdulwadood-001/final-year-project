"""
HoneyBot-IoT — cross-session correlation, GeoIP enrichment and IOC extraction (scope M4).

* attackers  : one row per source IP, aggregated across ALL sessions, protocols and devices
* campaigns  : IPs whose credential lists overlap strongly (Jaccard >= 0.6 to the
               group leader, >= 5 pairs) are grouped – the same wordlist/botnet working from several addresses
* threat score 0-100 per IP from its detections, logins and downloads
* iocs       : URLs, domains, IPs and SHA-256 hashes extracted from events
"""

import re
import hashlib
import logging
from collections import Counter
from urllib.parse import urlparse

from common.db import fetchall, execute
from intel import geo

log = logging.getLogger("correlate")

SEV_WEIGHT = {"CRITICAL": 40, "HIGH": 20, "MEDIUM": 10, "LOW": 3}
IP_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")


def update_attackers():
    execute("""
        INSERT INTO attackers (ip, first_seen, last_seen, sessions, events, auth_attempts, auth_success,
                               commands, downloads, protocols, devices, updated_at)
        SELECT e.ip, min(e.ts), max(e.ts), COUNT(DISTINCT e.session_id), COUNT(*),
               COUNT(*) FILTER (WHERE e.event_type='auth'),
               COUNT(*) FILTER (WHERE e.event_type='auth' AND e.success),
               COUNT(*) FILTER (WHERE e.event_type='command'),
               COUNT(*) FILTER (WHERE e.event_type='download_attempt'),
               array_agg(DISTINCT e.protocol), array_agg(DISTINCT e.device), NOW()
        FROM events e
        WHERE e.ip IN (SELECT DISTINCT ip FROM events WHERE ts > NOW() - INTERVAL '10 minutes')
        GROUP BY e.ip
        ON CONFLICT (ip) DO UPDATE SET
            first_seen=EXCLUDED.first_seen, last_seen=EXCLUDED.last_seen, sessions=EXCLUDED.sessions,
            events=EXCLUDED.events, auth_attempts=EXCLUDED.auth_attempts,
            auth_success=EXCLUDED.auth_success, commands=EXCLUDED.commands,
            downloads=EXCLUDED.downloads, protocols=EXCLUDED.protocols, devices=EXCLUDED.devices,
            updated_at=NOW()
    """)
    # GeoIP for IPs not located yet
    for (ip,) in fetchall("SELECT ip FROM attackers WHERE geo_source IS NULL LIMIT 500"):
        g = geo.lookup(ip)
        execute("""UPDATE attackers SET country=%s, country_code=%s, city=%s, lat=%s, lon=%s, geo_source=%s
                   WHERE ip=%s""", (g["country"], g["country_code"], g["city"], g["lat"], g["lon"],
                                    g["geo_source"], ip))
    # threat score / level from detections + behaviour
    rows = fetchall("""
        SELECT a.ip, a.auth_success, a.downloads,
               COALESCE(array_agg(DISTINCT d.attack_type) FILTER (WHERE d.id IS NOT NULL), '{}'),
               COALESCE(array_agg(d.severity) FILTER (WHERE d.id IS NOT NULL), '{}')
        FROM attackers a LEFT JOIN detections d ON d.ip = a.ip
        WHERE a.updated_at > NOW() - INTERVAL '15 minutes'
        GROUP BY a.ip, a.auth_success, a.downloads
    """)
    for ip, succ, dl, types, sevs in rows:
        # worst severity + breadth of behaviour + successful logins + payload downloads
        score = max([SEV_WEIGHT.get(s, 0) for s in sevs] or [0]) + 6 * len(types)
        score += min(succ, 3) * 8 + min(dl, 3) * 10
        score = max(0, min(100, score))
        level = "CRITICAL" if score >= 70 else "HIGH" if score >= 40 else "MEDIUM" if score >= 15 else "LOW"
        execute("UPDATE attackers SET threat_score=%s, threat_level=%s, attack_types=%s WHERE ip=%s",
                (score, level, list(types), ip))


def cluster(sets, threshold=0.6):
    """Group IPs whose credential sets are similar (Jaccard >= threshold to the group's
    leader). Leader clustering does not chain: in v0.7 A~B~C~D… ended in one group whose
    members shared nothing. Sets are bit masks, so a comparison is one AND + popcount."""
    bit, masks = {}, {}
    for ip, creds in sets.items():
        m = 0
        for c in creds:
            m |= 1 << bit.setdefault(c, len(bit))
        masks[ip] = m
    leaders, groups = [], []
    for ip in sorted(masks, key=lambda x: (-masks[x].bit_count(), x)):
        m, n = masks[ip], masks[ip].bit_count()
        for i, (lm, ln) in enumerate(leaders):
            if n < threshold * ln:            # cannot reach the threshold any more
                continue
            if lm == m or (lm & m).bit_count() / (lm | m).bit_count() >= threshold:
                groups[i].append(ip)
                break
        else:
            leaders.append((m, n))
            groups.append([ip])
    return [g for g in groups if len(g) > 1]


def core_credentials(members, sets, share=0.6):
    """Credential pairs used by at least `share` of the members."""
    n = Counter(c for m in members for c in sets[m])
    return sorted(c for c, k in n.items() if k >= share * len(members))


def update_campaigns(min_pairs=5, threshold=0.6, max_ips=3000):
    rows = fetchall("""
        SELECT ip, array_agg(DISTINCT coalesce(username,'') || ':' || coalesce(password,''))
        FROM events WHERE event_type='auth' AND ts > NOW() - INTERVAL '7 days'
        GROUP BY ip HAVING COUNT(DISTINCT coalesce(username,'') || ':' || coalesce(password,'')) >= %s
        ORDER BY max(ts) DESC LIMIT %s
    """, (min_pairs, max_ips))
    sets = {ip: set(c) for ip, c in rows}
    groups = cluster(sets, threshold)
    if not groups:
        return
    # a campaign keeps its id while it grows: re-use the known campaign with which a
    # group shares most members
    known = {cid: set(ips or []) for cid, ips in fetchall(
        "SELECT campaign_id, ips FROM campaigns WHERE last_seen > NOW() - INTERVAL '30 days'")}
    used = set()
    for members in sorted(groups, key=len, reverse=True):
        core = core_credentials(members, sets)
        best = max((c for c in known if c not in used), key=lambda c: len(known[c] & set(members)), default=None)
        if best is not None and known[best] & set(members):
            cid = best
        else:
            cid = "CMP-" + hashlib.sha1("|".join(core + ["#"] + sorted(members)).encode(),
                                        usedforsecurity=False).hexdigest()[:8].upper()
        used.add(cid)
        fp = hashlib.sha1("|".join(core).encode(), usedforsecurity=False).hexdigest()
        execute("""
            INSERT INTO campaigns (campaign_id, fingerprint, first_seen, last_seen, ips, credentials, description)
            SELECT %s, %s, min(first_seen), max(last_seen), %s, %s, %s FROM attackers WHERE ip = ANY(%s)
            ON CONFLICT (campaign_id) DO UPDATE SET ips=EXCLUDED.ips, last_seen=EXCLUDED.last_seen,
                   fingerprint=EXCLUDED.fingerprint, credentials=EXCLUDED.credentials,
                   description=EXCLUDED.description
        """, (cid, fp, sorted(members), core[:50],
              f"{len(members)} IPs sharing {len(core)} credential pairs (same wordlist/botnet)",
              members))
        execute("UPDATE attackers SET campaign_id=%s WHERE ip = ANY(%s)", (cid, members))


def _upsert_ioc(typ, value, ip, sid, proto, context, source, source_id, seen_at=None):
    """Record one sighting of an IOC.

    `hits` counts DISTINCT sightings (one per source event / detection / capture).
    v0.6 did `hits+1` on every 30-s pass over the last 10 min of events, inflating
    the counter ~20x. The sighting row is inserted with ON CONFLICT DO NOTHING, and
    the IOC counter only grows when that insert actually created a row.
    """
    value = (value or "")[:1000]
    if not value:
        return
    execute("""
        WITH s AS (
            INSERT INTO ioc_sightings (source, source_id, type, value, seen_at)
            VALUES (%s, %s, %s, %s, COALESCE(%s, NOW()))
            ON CONFLICT DO NOTHING
            RETURNING 1
        )
        INSERT INTO iocs (type, value, source_ip, session_id, protocol, context, first_seen, last_seen, hits)
        SELECT %s, %s, %s, %s, %s, %s, COALESCE(%s, NOW()), COALESCE(%s, NOW()), 1
        WHERE EXISTS (SELECT 1 FROM s)
        ON CONFLICT (type, value) DO UPDATE
           SET hits = iocs.hits + 1,
               last_seen = GREATEST(iocs.last_seen, EXCLUDED.last_seen),
               first_seen = LEAST(iocs.first_seen, EXCLUDED.first_seen)
    """, (source, source_id, typ, value, seen_at,
          typ, value, ip, sid, proto, context[:300] if context else None, seen_at, seen_at))


def extract_iocs():
    # events are re-scanned over a sliding window so rows committed late by a
    # honeypot writer are never missed; sightings make the re-scan idempotent
    rows = fetchall("""
        SELECT e.id, e.ts, e.ip, e.session_id, e.protocol, e.event_type, e.payload,
               e.raw->>'sha256', e.command
        FROM events e
        WHERE e.event_type IN ('download_attempt','file_write','file_upload')
          AND e.ts > NOW() - INTERVAL '30 minutes'
    """)
    for eid, ts, ip, sid, proto, et, payload, sha, cmd in rows:
        if et == "download_attempt" and payload:
            _upsert_ioc("url", payload, ip, sid, proto, cmd or "", "event", eid, ts)
            host = urlparse(payload).hostname or ""
            if host:
                _upsert_ioc("ipv4" if IP_RE.match(host) else "domain", host, ip, sid, proto,
                            f"payload host for {payload}", "event", eid, ts)
        elif sha and et in ("file_write", "file_upload"):
            _upsert_ioc("sha256", sha, ip, sid, proto, f"{et}: {(payload or '')[:80]}", "event", eid, ts)
    # every stored malware sample is an IOC (with its YARA verdict as context)
    for cid, ts, ip, sid, proto, sha, fname, verdict in fetchall("""
            SELECT id, ts, ip, session_id, protocol, sha256, filename, yara_result FROM file_captures
            WHERE ts > NOW() - INTERVAL '30 minutes'"""):
        _upsert_ioc("sha256", sha, ip, sid, proto,
                    f"captured sample {fname or ''} [{verdict or 'not scanned'}]".strip(), "capture", cid, ts)
    # attacker IPs with HIGH/CRITICAL activity become IOCs too (one sighting per detection)
    for did, ts, ip in fetchall("""SELECT id, timestamp, ip FROM detections
                                   WHERE severity IN ('HIGH','CRITICAL')
                                     AND timestamp > NOW() - INTERVAL '30 minutes'"""):
        if not geo.is_private(ip) or geo.DEMO:
            _upsert_ioc("ipv4", ip, ip, None, None, "attacker source address", "detection", did, ts)


def run():
    update_attackers()
    update_campaigns()
    extract_iocs()
