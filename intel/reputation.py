"""
HoneyBot-IoT — IP reputation from GreyNoise (FR-TI-04).

GreyNoise says whether an address is known internet-wide scanning ("noise"), a known
benign service ("riot"), or malicious. The free Community API works without a key
(rate-limited); a key in GREYNOISE_API_KEY raises the limit. Results are cached for 24 h
in `ip_reputation`; only public addresses of HIGH/CRITICAL attackers are looked up, a few
per pass, from the intel container (the only one with internet egress).
"""

import json
import logging
import os
import urllib.error
import urllib.request

from common.db import execute, fetchall
from intel.geo import is_private

log = logging.getLogger("reputation")
URL = os.environ.get("GREYNOISE_URL", "https://api.greynoise.io/v3/community/")
KEY = os.environ.get("GREYNOISE_API_KEY", "")
ENABLED = os.environ.get("GREYNOISE", "on").lower() != "off"
PER_PASS = int(os.environ.get("GREYNOISE_PER_PASS", 3))
_backoff = {"until": 0.0}


def lookup(ip, timeout=8):
    req = urllib.request.Request(URL + ip, headers={"Accept": "application/json", "User-Agent": "honeybot-iot",
                                                    **({"key": KEY} if KEY else {})})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:          # nosec B310 - fixed https URL
            d = json.loads(r.read())
    except urllib.error.HTTPError as e:
        if e.code == 404:                    # "IP not observed scanning the internet"
            return {"ip": ip, "noise": False, "riot": False, "classification": "unknown", "name": None,
                    "link": None, "last_seen": None}
        raise
    return {"ip": ip, "noise": bool(d.get("noise")), "riot": bool(d.get("riot")),
            "classification": d.get("classification") or "unknown", "name": d.get("name"),
            "link": d.get("link"), "last_seen": d.get("last_seen")}


def update(now=None):
    import time
    if not ENABLED or time.time() < _backoff["until"]:
        return 0
    rows = fetchall("""
        SELECT a.ip FROM attackers a LEFT JOIN ip_reputation r ON r.ip = a.ip
        WHERE a.threat_level IN ('HIGH', 'CRITICAL')
          AND (r.ip IS NULL OR r.fetched_at < NOW() - INTERVAL '24 hours')
        ORDER BY a.threat_score DESC LIMIT 50""")
    n = 0
    for (ip,) in rows:
        if is_private(ip):
            continue
        if n >= PER_PASS:
            break
        try:
            d = lookup(ip)
        except urllib.error.HTTPError as e:
            if e.code == 429:                # rate limit: try again in an hour
                _backoff["until"] = time.time() + 3600
                log.info("GreyNoise rate limit reached – pausing lookups for 1 h")
                return n
            log.warning("GreyNoise %s: HTTP %s", ip, e.code)
            continue
        except Exception as e:
            log.warning("GreyNoise unreachable: %s", e)
            _backoff["until"] = time.time() + 600
            return n
        execute("""INSERT INTO ip_reputation (ip, source, noise, riot, classification, name, link, last_seen, fetched_at)
                   VALUES (%s,'greynoise',%s,%s,%s,%s,%s,%s,NOW())
                   ON CONFLICT (ip) DO UPDATE SET noise=EXCLUDED.noise, riot=EXCLUDED.riot,
                       classification=EXCLUDED.classification, name=EXCLUDED.name, link=EXCLUDED.link,
                       last_seen=EXCLUDED.last_seen, fetched_at=NOW()""",
                (ip, d["noise"], d["riot"], d["classification"], d["name"], d["link"], d["last_seen"]))
        n += 1
    return n
