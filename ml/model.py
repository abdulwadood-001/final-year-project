"""
HoneyBot-IoT — Module 8 model files and inference (shared by ml/train.py and ml/service.py).

    ml/models/classifier.json   XGBoost (native JSON, no pickle)
    ml/models/anomaly.npz       Isolation Forest, as plain tree arrays (no pickle)
    ml/models/forecast.npz      LSTM risk forecaster (ml/lstm.py)
    ml/models/metadata.json     feature list, classes, thresholds, evaluation results
"""

import json
import os
import time

import numpy as np

MODEL_DIR = os.environ.get("ML_MODEL_DIR", os.path.join(os.path.dirname(os.path.abspath(__file__)), "models"))
CLASSES = ["malware_delivery", "botnet_c2", "protocol_exploit", "brute_force", "port_scan", "normal"]
PROTOCOLS = ["SSH", "Telnet", "HTTP", "MQTT", "RTSP"]
META = {"session_id", "ip", "protocol", "device", "started_at", "label", "attack_types", "truth"}


def feature_vector(row, names):
    """One session dict → numbers in the order the model was trained with."""
    x = []
    for n in names:
        if n.startswith("proto_"):
            x.append(1.0 if row.get("protocol") == n[6:] else 0.0)
        else:
            v = row.get(n)
            try:
                x.append(float(v) if v is not None else 0.0)
            except (TypeError, ValueError):
                x.append(0.0)
    return x


def feature_names(rows, exclude=()):
    names = [k for k, v in rows[0].items() if k not in META and k not in exclude and isinstance(v, (int, float))]
    return names + [f"proto_{p}" for p in PROTOCOLS]


# ── Isolation Forest without pickle ──────────────────────────────────────────
def export_forest(forest):
    """sklearn IsolationForest → dict of arrays (stable across library versions)."""
    trees = []
    for est, feats in zip(forest.estimators_, forest.estimators_features_):
        t = est.tree_
        trees.append({"left": t.children_left.tolist(), "right": t.children_right.tolist(),
                      "feature": [int(feats[f]) if f >= 0 else -1 for f in t.feature],
                      "threshold": t.threshold.tolist(), "n": t.n_node_samples.tolist()})
    return {"trees": trees, "max_samples": int(forest.max_samples_)}


def _c(n):
    """Average path length of an unsuccessful BST search (Liu et al. 2008)."""
    n = np.asarray(n, dtype=float)
    out = np.where(n > 2, 2.0 * (np.log(np.maximum(n - 1.0, 1.0)) + 0.5772156649) - 2.0 * (n - 1.0) / np.maximum(n, 1.0), 0.0)
    return np.where(n == 2, 1.0, out)


class Forest:
    def __init__(self, d):
        self.trees = [{k: np.asarray(v) for k, v in t.items()} for t in d["trees"]]
        self.max_samples = d["max_samples"]
        self.lo, self.hi = d.get("lo", 0.0), d.get("hi", 1.0)

    def raw_score(self, X):
        """2^(-E[h(x)]/c(n)): ~1 = isolated quickly (anomalous), ~0.5 or less = normal."""
        X = np.asarray(X, dtype=float)
        depth = np.zeros(len(X))
        for t in self.trees:
            for r, x in enumerate(X):
                node, d = 0, 0
                while t["left"][node] != -1:
                    node = t["left"][node] if x[t["feature"][node]] <= t["threshold"][node] else t["right"][node]
                    d += 1
                depth[r] += d + _c(t["n"][node])
        return 2.0 ** (-(depth / len(self.trees)) / _c(self.max_samples))

    def score(self, X):
        """0–1 novelty score, scaled with the training distribution (FR-AI-08)."""
        s = (self.raw_score(X) - self.lo) / max(self.hi - self.lo, 1e-9)
        return np.clip(s, 0.0, 1.0)


# ── loading + prediction ─────────────────────────────────────────────────────
class Models:
    def __init__(self, path=MODEL_DIR):
        import xgboost as xgb
        with open(os.path.join(path, "metadata.json"), encoding="utf-8") as f:
            self.meta = json.load(f)
        self.features = self.meta["features"]
        self.classes = self.meta["classes"]
        self.booster = xgb.Booster()
        self.booster.load_model(os.path.join(path, "classifier.json"))
        with np.load(os.path.join(path, "anomaly.npz"), allow_pickle=False) as d:
            self.forest = Forest(json.loads(str(d["forest"])))
        self.anomaly_threshold = float(self.meta.get("anomaly_threshold", 0.8))
        self.forecaster = None
        fp = os.path.join(path, "forecast.npz")
        if os.path.exists(fp):
            from ml.lstm import LSTM
            self.forecaster = LSTM.load(fp)
        self.loaded_at = time.time()

    @property
    def version(self):
        return self.meta.get("version", "unknown")

    def classify(self, rows):
        import xgboost as xgb
        X = np.array([feature_vector(r, self.features) for r in rows], dtype=float)
        if not len(X):
            return []
        proba = self.booster.predict(xgb.DMatrix(X, feature_names=self.features))
        anomaly = self.forest.score(X[:, self.meta["anomaly_features_idx"]])
        out = []
        for r, p, a in zip(rows, proba, anomaly):
            k = int(np.argmax(p))
            out.append({"session_id": r.get("session_id"), "label": self.classes[k], "confidence": round(float(p[k]), 4),
                        "probs": {c: round(float(v), 4) for c, v in zip(self.classes, p)},
                        "anomaly": round(float(a), 4), "is_anomaly": bool(a >= self.anomaly_threshold),
                        "model_version": self.version})
        return out

    def forecast(self, series, last_hour):
        """series: hourly event counts, oldest → newest, the newest ending at hour-of-day
        `last_hour` (UTC). Returns the expected counts for the next hours."""
        if self.forecaster is None:
            return None
        x = forecast_input(series, last_hour, int(self.forecaster.meta["window"]))
        out = self.forecaster.predict(x[None])[0]
        if int(self.forecaster.meta.get("residual", 0)):
            out = out + x[-1, 0]                     # the model predicts the change from the last hour
        return [max(0.0, float(np.expm1(v * SCALE))) for v in out]


SCALE = 8.0          # log1p(counts) / SCALE keeps LSTM inputs around 0..1


def forecast_input(series, last_hour, window):
    s = np.log1p(np.maximum(np.asarray(series[-window:], dtype=float), 0.0))
    if len(s) < window:
        s = np.concatenate([np.zeros(window - len(s)), s])
    hours = (np.arange(window) - (window - 1) + last_hour) % 24
    return np.stack([s / SCALE, np.sin(2 * np.pi * hours / 24), np.cos(2 * np.pi * hours / 24)], axis=1)
