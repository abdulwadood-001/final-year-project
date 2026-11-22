"""
HoneyBot-IoT — independent labels for evaluating the classifier (Module 8).

The weak labels in ml/features.py come from the detection rules. A model that is
trained AND tested on them can only show that it copied the rules. This module adds
labels that do not come from the rules:

  1. simulator ground truth: tests/simulate_attacks.py --ground-truth FILE writes one
     JSON line per scenario run (class, source IPs, start, end). A session gets the class
     of the scenario during which most of its events happened.
  2. hand labels: a CSV with the columns session_id,label (and optionally labeller).
     `agreement()` gives Cohen's kappa between two people.
"""

import csv
import json
from collections import Counter, defaultdict
from datetime import datetime, timezone

CLASSES = ["malware_delivery", "botnet_c2", "protocol_exploit", "brute_force", "port_scan", "normal"]


def _ts(v):
    t = v if isinstance(v, datetime) else datetime.fromisoformat(str(v).replace("Z", "+00:00"))
    return t if t.tzinfo else t.replace(tzinfo=timezone.utc)


def load_runs(path):
    runs = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            if line.strip():
                r = json.loads(line)
                r["start"], r["end"] = _ts(r["start"]), _ts(r["end"])
                runs.append(r)
    return runs


def label_sessions(runs, session_events, slack_s=2.0):
    """session_events: iterable of (session_id, ip, ts). Returns {session_id: class}.
    Sessions that no run explains, or that are split evenly between classes, get no label."""
    by_ip = defaultdict(list)
    for r in runs:
        for ip in r["ips"]:
            by_ip[ip].append(r)
    votes = defaultdict(Counter)
    for sid, ip, ts in session_events:
        ts = _ts(ts)
        # exactly inside a run beats "a moment before/after it" (events are written with a
        # small delay, e.g. the disconnect of the last connection)
        runs_here = by_ip.get(ip, ())
        hits = {r["class"] for r in runs_here if r["start"] <= ts <= r["end"]} or \
               {r["class"] for r in runs_here
                if (r["start"] - ts).total_seconds() <= slack_s and (ts - r["end"]).total_seconds() <= slack_s}
        if len(hits) == 1:
            votes[str(sid)][hits.pop()] += 1
    out = {}
    for sid, c in votes.items():
        top = c.most_common(2)
        if len(top) == 1 or top[0][1] > top[1][1]:
            out[sid] = top[0][0]
    return out


def from_database(path, days=30):
    from common.db import fetchall
    return label_sessions(load_runs(path), fetchall(
        "SELECT session_id, ip, ts FROM events WHERE ts > NOW() - make_interval(days => %s)", (int(days),)))


def load_hand_labels(path):
    with open(path, encoding="utf-8-sig", newline="") as f:
        out = {}
        for row in csv.DictReader(f):
            label = (row.get("label") or "").strip()
            if label:
                if label not in CLASSES:
                    raise ValueError(f"unknown class {label!r} for session {row['session_id']}")
                out[row["session_id"].strip()] = label
        return out


def agreement(a, b):
    """(observed agreement, Cohen's kappa, number of sessions labelled by both people)."""
    ids = sorted(set(a) & set(b))
    if not ids:
        return 0.0, 0.0, 0
    n = len(ids)
    po = sum(a[i] == b[i] for i in ids) / n
    ca, cb = Counter(a[i] for i in ids), Counter(b[i] for i in ids)
    pe = sum(ca[c] * cb[c] for c in CLASSES) / (n * n)
    return po, (1.0 if pe == 1 else (po - pe) / (1 - pe)), n
