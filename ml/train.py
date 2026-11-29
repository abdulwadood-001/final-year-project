"""
HoneyBot-IoT — train and evaluate the Module 8 models (WBS 10.2–10.5, 11.4).

    python -m ml.train                      # uses ml/data/ground_truth.jsonl (+ hand labels)
    python -m ml.train --hand ml/data/hand_labels.csv --days 30

Outputs ml/models/{classifier.json, anomaly.npz, forecast.npz, metadata.json} and
ml/models/evaluation.json + evaluation.md (the numbers for the report).

Evaluation design (answers "isn't the model just learning your rules?"):
  * labels come from the simulator's ground truth and hand labels, NOT from the rules;
  * 5-fold cross-validation GROUPED BY SOURCE IP, stratified – an attacker is never in
    both train and test;
  * compared with the rule baseline (weak labels) on exactly the same sessions;
  * repeated without the features the rules look at (ml.features.RULE_FEATURES).
"""

import argparse
import json
import os
import sys
import time
from collections import Counter
from datetime import datetime, timezone

import numpy as np

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from ml.model import CLASSES, MODEL_DIR, SCALE, export_forest, feature_names, feature_vector, forecast_input  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
WINDOW, HORIZON = 24, 6


# ── data ────────────────────────────────────────────────────────────────────
def load_rows(days, truth_path, hand_path):
    from ml.features import build_dataset
    from ml.ground_truth import from_database, load_hand_labels
    rows = build_dataset(days)
    truth = from_database(truth_path, days) if truth_path and os.path.exists(truth_path) else {}
    hand = load_hand_labels(hand_path) if hand_path and os.path.exists(hand_path) else {}
    truth.update(hand)                                  # a person's label wins
    for r in rows:
        r["truth"] = truth.get(r["session_id"])
    return rows, len(hand)


def metrics(y, p, classes):
    y, p = np.asarray(y), np.asarray(p)
    out = {"n": int(len(y)), "accuracy": round(float((y == p).mean()), 4) if len(y) else 0.0, "per_class": {}}
    f1s = []
    for c in classes:
        tp = int(((p == c) & (y == c)).sum()); fp = int(((p == c) & (y != c)).sum()); fn = int(((p != c) & (y == c)).sum())
        prec = tp / (tp + fp) if tp + fp else 0.0
        rec = tp / (tp + fn) if tp + fn else 0.0
        f1 = 2 * prec * rec / (prec + rec) if prec + rec else 0.0
        out["per_class"][c] = {"precision": round(prec, 4), "recall": round(rec, 4), "f1": round(f1, 4),
                               "support": int((y == c).sum())}
        if (y == c).sum():
            f1s.append(f1)
    out["macro_f1"] = round(float(np.mean(f1s)), 4) if f1s else 0.0
    out["confusion"] = [[int(((y == a) & (p == b)).sum()) for b in classes] for a in classes]
    return out


def cross_validate(X, y, groups, folds=5, seed=42):
    import xgboost as xgb
    from sklearn.model_selection import StratifiedGroupKFold
    k = min(folds, min(Counter(y).values()), len(set(groups)))
    pred = np.empty(len(y), dtype=object)
    cv = StratifiedGroupKFold(n_splits=max(2, k), shuffle=True, random_state=seed)
    yi = np.array([CLASSES.index(c) for c in y])
    for tr, te in cv.split(X, yi, groups):
        m = xgb.XGBClassifier(**PARAMS)
        m.fit(X[tr], yi[tr], sample_weight=weights(yi[tr]))
        proba = np.zeros((len(te), len(CLASSES)))
        proba[:, :] = 0
        got = m.predict_proba(X[te])
        for j, c in enumerate(m.classes_):
            proba[:, c] = got[:, j]
        pred[te] = [CLASSES[i] for i in proba.argmax(1)]
    return list(pred), max(2, k)


PARAMS = dict(n_estimators=200, max_depth=4, learning_rate=0.1, subsample=0.9, colsample_bytree=0.8,
              objective="multi:softprob", eval_metric="mlogloss", tree_method="hist", random_state=42)


def weights(yi):
    """Balanced class weights: rare classes count as much as common ones."""
    n = np.bincount(yi, minlength=len(CLASSES)).astype(float)
    return (len(yi) / (np.count_nonzero(n) * np.maximum(n, 1)))[yi]


# ── forecaster training data ───────────────────────────────────────────────
def hourly_series(days):
    """Real hourly event counts per device from the event store."""
    from common.db import fetchall
    rows = fetchall("""
        SELECT device, date_trunc('hour', ts) AS h, COUNT(*) FROM events
        WHERE ts > NOW() - make_interval(days => %s) AND event_type <> 'connect'
        GROUP BY 1, 2 ORDER BY 2""", (int(days),))
    series = {}
    for dev, h, n in rows:
        series.setdefault(dev, {})[h] = n
    out = []
    for dev, d in series.items():
        hs = sorted(d)
        start, end = hs[0], hs[-1]
        n = int((end - start).total_seconds() // 3600) + 1
        vals = [d.get(start + __import__("datetime").timedelta(hours=i), 0) for i in range(n)]
        out.append((dev, start.hour, vals))
    return out


def synthetic_series(n_series, hours, seed=1):
    """Documented generator for honeypot-like activity: a daily rhythm, background scanning,
    and attack campaigns that ramp up over several hours and then fade. Used because a
    new honeypot has only days of real data; the report states this (scope LI-6)."""
    rng = np.random.default_rng(seed)
    out = []
    for _ in range(n_series):
        base = rng.uniform(2, 40)
        t = np.arange(hours)
        rate = base * (1 + 0.5 * np.sin(2 * np.pi * (t + rng.uniform(0, 24)) / 24))
        for _ in range(rng.poisson(hours / 40)):
            start, length = rng.integers(0, hours), rng.integers(3, 20)
            peak = base * rng.uniform(3, 30)
            ramp = np.clip((t - start) / max(length / 3, 1), 0, 1) * np.clip((start + length - t) / 3, 0, 1)
            rate = rate + peak * ramp
        out.append(("synthetic", int(rng.integers(0, 24)), list(rng.poisson(rate))))
    return out


def windows(series_list):
    X, Y = [], []
    for _dev, first_hour, vals in series_list:
        vals = np.asarray(vals, float)
        for e in range(WINDOW, len(vals) - HORIZON + 1):
            X.append(forecast_input(vals[:e], (first_hour + e - 1) % 24, WINDOW))
            # residual target: change against the last observed hour (the model starts from
            # "same as last hour" and learns the correction – it cannot be worse by design)
            Y.append(np.log1p(vals[e:e + HORIZON]) / SCALE - np.log1p(vals[e - 1]) / SCALE)
    return np.array(X), np.array(Y)


def train_forecaster(days, seed=7):
    from ml.lstm import LSTM
    real = [s for s in hourly_series(days) if len(s[2]) >= WINDOW + HORIZON]
    synth = synthetic_series(60, 24 * 14, seed)
    Xs, Ys = windows(synth)
    rng = np.random.default_rng(seed)
    idx = rng.permutation(len(Xs))
    cut = int(0.8 * len(idx))
    tr, te = idx[:cut], idx[cut:]
    if len(tr) > 6000:
        tr = tr[:6000]
    model = LSTM(n_in=3, n_hidden=24, n_out=HORIZON, seed=seed)
    t0 = time.time()
    hist = model.fit(Xs[tr], Ys[tr], epochs=60, lr=0.005, batch=128, seed=seed)

    def mae(X, Y, delta):
        last = X[:, -1:, 0]
        return float(np.mean(np.abs(np.expm1((last + delta) * SCALE) - np.expm1((last + Y) * SCALE))))
    # baseline: "the next hours look like the last hour" = zero change
    naive = np.zeros((len(te), HORIZON))
    res = {"train_windows": int(len(tr)), "test_windows": int(len(te)), "epochs": len(hist),
           "train_seconds": round(time.time() - t0, 1), "final_train_mse": round(hist[-1], 5),
           "mae_events_per_hour": round(mae(Xs[te], Ys[te], model.predict(Xs[te])), 2),
           "naive_last_hour_mae": round(mae(Xs[te], Ys[te], naive), 2), "real_series": len(real)}
    if real:
        Xr, Yr = windows(real)
        if len(Xr):
            res["real_windows"] = int(len(Xr))
            res["real_mae"] = round(mae(Xr, Yr, model.predict(Xr)), 2)
            res["real_naive_mae"] = round(mae(Xr, Yr, np.zeros((len(Xr), HORIZON))), 2)
    model.save(os.path.join(MODEL_DIR, "forecast.npz"), window=WINDOW, horizon=HORIZON, residual=1)
    return res


# ── main ────────────────────────────────────────────────────────────────────
def main():
    import xgboost as xgb
    from sklearn.ensemble import IsolationForest
    from ml.features import RULE_FEATURES
    ap = argparse.ArgumentParser()
    ap.add_argument("--days", type=int, default=30)
    ap.add_argument("--truth", default=os.path.join(HERE, "data", "ground_truth.jsonl"))
    ap.add_argument("--hand", default=os.path.join(HERE, "data", "hand_labels.csv"))
    ap.add_argument("--min-sessions", type=int, default=50)
    a = ap.parse_args()
    os.makedirs(MODEL_DIR, exist_ok=True)
    rows, n_hand = load_rows(a.days, a.truth, a.hand)
    if not rows:
        sys.exit("no sessions in the event store")
    labelled = [r for r in rows if r["truth"]]
    if len(labelled) < a.min_sessions:
        sys.exit(f"only {len(labelled)} labelled sessions – run tests/gen_training_data.sh first")
    names = feature_names(rows)
    X = np.array([feature_vector(r, names) for r in labelled])
    y = [r["truth"] for r in labelled]
    groups = [r["ip"] for r in labelled]
    print(f"{len(rows)} sessions, {len(labelled)} labelled ({n_hand} by hand): {dict(Counter(y))}")

    pred, k = cross_validate(X, y, groups)
    full = metrics(y, pred, CLASSES)
    keep = [i for i, n in enumerate(names) if n not in RULE_FEATURES]
    pred_nr, _ = cross_validate(X[:, keep], y, groups)
    no_rules = metrics(y, pred_nr, CLASSES)
    baseline = metrics(y, [r["label"] for r in labelled], CLASSES)

    # final models on all labelled sessions
    yi = np.array([CLASSES.index(c) for c in y])
    clf = xgb.XGBClassifier(**PARAMS)
    clf.fit(X, yi, sample_weight=weights(yi))
    booster = clf.get_booster()
    booster.feature_names = names
    booster.save_model(os.path.join(MODEL_DIR, "classifier.json"))
    if sorted(set(yi)) != list(range(len(CLASSES))):
        print("WARNING: not every class is present in the training data")
    t0 = time.time()
    Xall = np.array([feature_vector(r, names) for r in rows])
    t_feat = time.time() - t0
    t0 = time.time()
    booster.predict(xgb.DMatrix(Xall[:1], feature_names=names))
    latency_ms = (time.time() - t0) * 1000

    forest = IsolationForest(n_estimators=100, max_samples=min(256, len(Xall)), random_state=42).fit(Xall)
    fd = export_forest(forest)
    from ml.model import Forest
    raw = Forest(fd).raw_score(Xall)
    fd["lo"], fd["hi"] = float(np.percentile(raw, 1)), float(np.percentile(raw, 99.5))
    sc = np.clip((raw - fd["lo"]) / max(fd["hi"] - fd["lo"], 1e-9), 0, 1)
    threshold = float(np.percentile(sc, 97))
    np.savez(os.path.join(MODEL_DIR, "anomaly.npz"), forest=np.asarray(json.dumps(fd)))
    # novelty check: hide one class from the forest and see whether it stands out
    novelty = {}
    for c in CLASSES:
        mask = np.array([t != c for t in y])
        if mask.sum() < 20 or (~mask).sum() < 5:
            continue
        f2 = IsolationForest(n_estimators=100, max_samples=min(256, int(mask.sum())), random_state=1).fit(X[mask])
        s_known, s_new = -f2.score_samples(X[mask]), -f2.score_samples(X[~mask])
        novelty[c] = round(float((s_new[:, None] > s_known[None, :]).mean()), 3)      # AUC

    fc = train_forecaster(a.days)
    importance = booster.get_score(importance_type="gain")
    top = sorted(importance.items(), key=lambda kv: -kv[1])[:12]
    version = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M")
    ev = {"version": version, "trained_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
          "sessions_total": len(rows), "sessions_labelled": len(labelled), "hand_labelled": n_hand,
          "class_counts": dict(Counter(y)), "folds": k, "cv": "StratifiedGroupKFold by source IP",
          "xgboost": full, "xgboost_without_rule_features": no_rules, "rule_baseline": baseline,
          "isolation_forest": {"threshold": round(threshold, 4), "unseen_class_auc": novelty},
          "forecaster": fc, "inference_latency_ms": round(latency_ms, 2),
          "feature_extraction_ms_per_session": round(1000 * t_feat / max(len(rows), 1), 3),
          "top_features": [[n, round(v, 2)] for n, v in top]}
    meta = {"version": version, "features": names, "classes": CLASSES, "anomaly_threshold": round(threshold, 4),
            "anomaly_features_idx": list(range(len(names))), "params": PARAMS, "evaluation": ev}
    with open(os.path.join(MODEL_DIR, "metadata.json"), "w", encoding="utf-8") as f:
        json.dump(meta, f, indent=1)
    with open(os.path.join(MODEL_DIR, "evaluation.json"), "w", encoding="utf-8") as f:
        json.dump(ev, f, indent=1)
    with open(os.path.join(MODEL_DIR, "evaluation.md"), "w", encoding="utf-8") as f:
        f.write(report_md(ev))
    print(report_md(ev))


def report_md(ev):
    def row(name, m):
        return f"| {name} | {m['n']} | {m['accuracy']:.3f} | {m['macro_f1']:.3f} |"
    lines = [f"# Module 8 evaluation ({ev['trained_at']})", "",
             f"{ev['sessions_labelled']} labelled sessions of {ev['sessions_total']}; "
             f"{ev['folds']}-fold {ev['cv']}. Classes: {ev['class_counts']}.", "",
             "| Model | Sessions | Accuracy | Macro F1 |", "|---|---|---|---|",
             row("XGBoost (all features)", ev["xgboost"]), row("XGBoost without rule features", ev["xgboost_without_rule_features"]),
             row("Rule baseline (weak labels)", ev["rule_baseline"]), "",
             "Per class (XGBoost, all features):", "", "| Class | Precision | Recall | F1 | Support |", "|---|---|---|---|---|"]
    for c, m in ev["xgboost"]["per_class"].items():
        lines.append(f"| {c} | {m['precision']:.3f} | {m['recall']:.3f} | {m['f1']:.3f} | {m['support']} |")
    lines += ["", "Confusion matrix (rows = true, columns = predicted):", "",
              "| | " + " | ".join(CLASSES) + " |", "|---" * (len(CLASSES) + 1) + "|"]
    for c, r in zip(CLASSES, ev["xgboost"]["confusion"]):
        lines.append(f"| {c} | " + " | ".join(map(str, r)) + " |")
    fc = ev["forecaster"]
    lines += ["", f"Isolation Forest: alert threshold {ev['isolation_forest']['threshold']}; AUC when a class was "
              f"never seen in training: {ev['isolation_forest']['unseen_class_auc']}.", "",
              f"LSTM forecaster ({fc['epochs']} epochs, {fc['train_windows']} windows): MAE {fc['mae_events_per_hour']} "
              f"events/hour vs {fc['naive_last_hour_mae']} for 'same as last hour'"
              + (f"; on real data {fc['real_mae']} vs {fc['real_naive_mae']}" if "real_mae" in fc else "; no real series of "
                 f"{WINDOW + HORIZON} h yet") + ".", "",
              f"Inference latency: {ev['inference_latency_ms']} ms per session (target < 100 ms).", "",
              "Top features: " + ", ".join(n for n, _ in ev["top_features"])]
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    main()
