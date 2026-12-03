"""
HoneyBot-IoT — held-out test of the saved classifier (Module 8).

Cross-validation re-trains on part of the training data. This script instead takes the
FINISHED model in ml/models and scores sessions from simulator runs that were recorded
in a SEPARATE ground-truth file after training (new seeds, new source IPs), so none of
them was ever seen by the model:

    GROUND_TRUTH_FILE=holdout.jsonl RUNS=10 python tests/gen_training_data.py
    docker compose --profile train run --rm ml-train python -m ml.holdout /app/ml/data/holdout.jsonl
"""

import json
import os
import sys
from collections import Counter

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from ml.features import build_dataset                    # noqa: E402
from ml.ground_truth import from_database                 # noqa: E402
from ml.model import CLASSES, MODEL_DIR, Models           # noqa: E402
from ml.train import metrics                              # noqa: E402


def main(path, days=2):
    truth = from_database(path, days)
    rows = [r for r in build_dataset(days) if r["session_id"] in truth]
    if not rows:
        sys.exit("no labelled sessions for that file")
    m = Models()
    pred = [p["label"] for p in m.classify(rows)]
    y = [truth[r["session_id"]] for r in rows]
    model = metrics(y, pred, CLASSES)
    rules = metrics(y, [r["label"] for r in rows], CLASSES)
    out = {"model_version": m.version, "file": os.path.basename(path), "sessions": len(rows),
           "ips": len({r["ip"] for r in rows}), "classes": dict(Counter(y)),
           "xgboost": model, "rule_baseline": rules}
    with open(os.path.join(MODEL_DIR, "holdout.json"), "w", encoding="utf-8") as f:
        json.dump(out, f, indent=1)
    print(f"held-out: {len(rows)} sessions from {out['ips']} source IPs, model {m.version}")
    print(f"  XGBoost   accuracy {model['accuracy']:.1%}  macro F1 {model['macro_f1']:.3f}")
    print(f"  rules     accuracy {rules['accuracy']:.1%}  macro F1 {rules['macro_f1']:.3f}")
    for c in CLASSES:
        pc = model["per_class"][c]
        print(f"  {c:17s} P {pc['precision']:.2f}  R {pc['recall']:.2f}  F1 {pc['f1']:.2f}  n={pc['support']}")
    print("  confusion (rows true):", model["confusion"])
    return out


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(__file__), "data", "holdout.jsonl"))
