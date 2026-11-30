"""
HoneyBot-IoT — hand-labelling of real sessions (FR-AI-04 change request, Module 8).

Two people label the same sample of real sessions independently; Cohen's kappa shows how
far they agree; the agreed labels become ml/data/hand_labels.csv, which ml.train uses.

    # 1. sample sessions into a sheet (open it in Excel, fill the "label" column)
    python -m ml.label_tool sheet --days 7 --n 150 --out ml/data/label_sheet.csv
    #    copy it twice: label_wadood.csv, label_rahman.csv – each person labels alone.
    #    Allowed labels: malware_delivery botnet_c2 protocol_exploit brute_force port_scan normal

    # 2. agreement + list of disagreements
    python -m ml.label_tool agree ml/data/label_wadood.csv ml/data/label_rahman.csv

    # 3. after discussing the disagreements (fill "final" in disagreements.csv):
    python -m ml.label_tool merge ml/data/label_wadood.csv ml/data/label_rahman.csv \
        --resolved ml/data/disagreements.csv --out ml/data/hand_labels.csv

The sheet hides the model's own prediction on purpose, so it cannot bias the labellers.
Source IPs are left out (not needed to judge behaviour).
"""

import argparse
import csv
import os
import random
import sys

from ml.ground_truth import CLASSES, agreement, load_hand_labels

SHEET_COLS = ["session_id", "started_at", "protocol", "device", "auth_attempts", "login_success",
              "usernames_tried", "commands", "first_commands", "requests", "label", "notes"]

GUIDE = {
    "malware_delivery": "downloads / writes a binary or script (wget, curl, tftp, echo > file, chmod +x)",
    "botnet_c2": "MQTT/HTTP traffic that looks like bot check-ins or commands from a controller",
    "protocol_exploit": "malformed packets, exploit URLs (shell injection, path traversal, CVE paths)",
    "brute_force": "many logins tried, little or nothing done after",
    "port_scan": "connect and leave, banner grab, no real interaction",
    "normal": "looks like a legitimate client or harmless crawler",
}


def _short(v, n=200):
    v = (v or "").replace("\r", " ").replace("\n", " ⏎ ")
    return v if len(v) <= n else v[:n] + " …"


def make_sheet(days, n, out, seed=7):
    from common.db import fetchall
    rows = fetchall(
        """SELECT s.session_id::text, s.started_at, s.protocol, s.device, s.auth_attempts,
                  s.login_success, s.commands,
                  (SELECT string_agg(DISTINCT e.username, ', ') FROM events e
                    WHERE e.session_id = s.session_id AND e.username IS NOT NULL) AS users,
                  (SELECT string_agg(c, ' ; ') FROM (SELECT e.command AS c FROM events e
                    WHERE e.session_id = s.session_id AND e.command IS NOT NULL ORDER BY e.ts LIMIT 8) x) AS cmds,
                  (SELECT string_agg(p, ' ; ') FROM (SELECT left(e.payload, 120) AS p FROM events e
                    WHERE e.session_id = s.session_id AND e.event_type IN
                      ('http_request','mqtt_publish','mqtt_subscribe','rtsp_request','malformed')
                    ORDER BY e.ts LIMIT 5) y) AS reqs
             FROM sessions s
            WHERE s.started_at > NOW() - make_interval(days => %s)""", (int(days),))
    # stratify by protocol so the rare ones (MQTT, RTSP) are not drowned out by SSH/Telnet
    by_proto = {}
    for r in rows:
        by_proto.setdefault(r[2], []).append(r)
    rnd = random.Random(seed)
    for v in by_proto.values():
        rnd.shuffle(v)
    pick = []
    while len(pick) < n and any(by_proto.values()):
        for p in sorted(by_proto):
            if by_proto[p] and len(pick) < n:
                pick.append(by_proto[p].pop())
    rnd.shuffle(pick)
    os.makedirs(os.path.dirname(out) or ".", exist_ok=True)
    with open(out, "w", encoding="utf-8-sig", newline="") as f:
        w = csv.writer(f)
        w.writerow(SHEET_COLS)
        for r in pick:
            # same order as SHEET_COLS
            w.writerow([r[0], r[1].isoformat(timespec="seconds"), r[2], r[3], r[4], r[5],
                        _short(r[7], 80), r[6], _short(r[8]), _short(r[9]), "", ""])
    print(f"{len(pick)} sessions (of {len(rows)} in {days} days) -> {out}")
    print("labels:\n" + "\n".join(f"  {k:18} {v}" for k, v in GUIDE.items()))


def agree(a_path, b_path, out_dis):
    a, b = load_hand_labels(a_path), load_hand_labels(b_path)
    po, kappa, n = agreement(a, b)
    print(f"sessions labelled by both: {n}")
    print(f"observed agreement: {po:.1%}   Cohen's kappa: {kappa:.3f}  "
          f"({'almost perfect' if kappa > .8 else 'substantial' if kappa > .6 else 'moderate' if kappa > .4 else 'weak'})")
    # confusion table between the two people
    print("\nrows = " + os.path.basename(a_path) + ", columns = " + os.path.basename(b_path))
    ids = sorted(set(a) & set(b))
    print(" " * 18 + "".join(f"{c[:8]:>9}" for c in CLASSES))
    for ca in CLASSES:
        print(f"{ca:18}" + "".join(f"{sum(a[i] == ca and b[i] == cb for i in ids):>9}" for cb in CLASSES))
    dis = [i for i in ids if a[i] != b[i]]
    with open(out_dis, "w", encoding="utf-8-sig", newline="") as f:
        w = csv.writer(f)
        w.writerow(["session_id", "label_a", "label_b", "final"])
        for i in dis:
            w.writerow([i, a[i], b[i], ""])
    print(f"\n{len(dis)} disagreements -> {out_dis} (discuss, fill 'final', then run merge)")
    return kappa


def merge(a_path, b_path, resolved, out):
    a, b = load_hand_labels(a_path), load_hand_labels(b_path)
    final = {i: a[i] for i in set(a) & set(b) if a[i] == b[i]}
    open_ = 0
    if resolved and os.path.exists(resolved):
        with open(resolved, encoding="utf-8-sig", newline="") as f:
            for row in csv.DictReader(f):
                lab = (row.get("final") or "").strip()
                if lab in CLASSES:
                    final[row["session_id"].strip()] = lab
                elif lab:
                    sys.exit(f"unknown class {lab!r} in {resolved}")
                else:
                    open_ += 1
    with open(out, "w", encoding="utf-8", newline="") as f:
        w = csv.writer(f)
        w.writerow(["session_id", "label", "labeller"])
        for i in sorted(final):
            w.writerow([i, final[i], "agreed"])
    print(f"{len(final)} labels -> {out}" + (f"  ({open_} disagreements still without 'final', left out)" if open_ else ""))


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("sheet")
    s.add_argument("--days", type=int, default=7)
    s.add_argument("--n", type=int, default=150)
    s.add_argument("--out", default="ml/data/label_sheet.csv")
    g = sub.add_parser("agree")
    g.add_argument("a")
    g.add_argument("b")
    g.add_argument("--out", default="ml/data/disagreements.csv")
    m = sub.add_parser("merge")
    m.add_argument("a")
    m.add_argument("b")
    m.add_argument("--resolved", default="ml/data/disagreements.csv")
    m.add_argument("--out", default="ml/data/hand_labels.csv")
    x = ap.parse_args(argv)
    if x.cmd == "sheet":
        make_sheet(x.days, x.n, x.out)
    elif x.cmd == "agree":
        agree(x.a, x.b, x.out)
    else:
        merge(x.a, x.b, x.resolved, x.out)


if __name__ == "__main__":
    main()
