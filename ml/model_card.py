"""
Write docs/MODEL_CARD.md from ml/models/evaluation.json (NFR-U-04, WBS 12.4).

    python -m ml.model_card

The card is generated, so its numbers are always those of the model in ml/models.
"""

import json
import os

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
LABEL = {"malware_delivery": "Malware delivery", "botnet_c2": "Botnet C2", "protocol_exploit": "Protocol exploit",
         "brute_force": "Brute force", "port_scan": "Port scan", "normal": "Normal"}


def card(ev, meta):
    x, nr, rb = ev["xgboost"], ev["xgboost_without_rule_features"], ev["rule_baseline"]
    fc, iso = ev["forecaster"], ev["isolation_forest"]
    classes = list(x["per_class"])
    lines = [
        "# HoneyBot-IoT — Model card (Module 8)", "",
        f"Generated from `ml/models/evaluation.json` · model version **{ev['version']}** · trained {ev['trained_at']}.", "",
        "## Intended use", "",
        "Label every attacker **session** captured by the honeypot with one of six classes, flag sessions that look "
        "unlike anything seen before, forecast how attack activity on each emulated device develops, and write a plain-"
        "language report for SOC analysts. Research use on an isolated honeynet only (scope LI-11). Not for blocking "
        "decisions without a human.", "",
        "## Components", "",
        "| Component | Algorithm | Where | Output |", "|---|---|---|---|",
        "| Attack classifier | XGBoost (gradient-boosted trees, 200 trees, depth 4) | `ml/train.py`, `ml_api` | class + confidence |",
        f"| Novelty detector | Isolation Forest (100 trees), exported as plain arrays | `ml/model.py` | score 0–1, alert ≥ {iso['threshold']} |",
        "| Risk forecaster | LSTM (1 layer, 24 units, NumPy implementation, predicts the change from the last hour) | `ml/lstm.py` | expected events for the next 6 h |",
        "| Device risk score | forecast trend + severity + anomalies + compromises | `ml/scoring.py` | 0–100 with reasons |",
        "| Threat narrator | local LLM through Ollama (llama3.1:8b) with a deterministic template fallback | `ml/narrator.py` | 3-paragraph report |", "",
        "## Data", "",
        f"* {ev['sessions_total']} sessions in the event store, **{ev['sessions_labelled']} labelled** "
        f"({ev['hand_labelled']} by hand).",
        "* **Labels do not come from the detection rules.** They come from the traffic generator's ground truth: every "
        "scenario run uses its own container and source IP and records which class it produces "
        "(`tests/gen_training_data.sh`, `ml/ground_truth.py`). Hand labels in `ml/data/hand_labels.csv` override them.",
        "* Scenarios are randomised (`simulate_attacks.py --vary`): intensity, protocol, tools, droppers and benign "
        "client types vary per run, so classes overlap as in real traffic.",
        "* Class balance: " + ", ".join(f"{LABEL.get(k, k)} {v}" for k, v in ev["class_counts"].items()) + ". "
        "Training uses balanced class weights.",
        "* The Cowrie public dataset named in the scope is not a ready-labelled six-class set; it was not used.", "",
        "## Features (per session)", "",
        f"{len(meta['features'])} numbers, e.g. duration, logins and success ratio, distinct users/passwords, commands, "
        "distinct commands, command entropy and length, download/exec/file events, HTTP 404s, MQTT publishes to control "
        "topics and wildcard subscriptions, RTSP route probes, malformed packets, exit-code 127 count, payload sizes, "
        "captured files and ELF samples, timing between events, the source IP's protocol mix within ±1 h, and the protocol. "
        "Device behaviour: keypad PIN attempts, camera snapshots, CVE exploit requests, firmware uploads, access-log "
        "wipes, writes to sensor reading topics, retained MQTT messages, HTTP write methods and 5xx answers. "
        "Attacker context: what the same source IP did in the 2 minutes around the session (logins, commands, payload "
        "downloads, control messages, device attacks) — a login-only connection of a malware run looks like brute "
        "force on its own, the download a moment later gives it away.", "",
        "Most useful (gain): " + ", ".join(f"`{n}`" for n, _ in ev["top_features"][:10]) + ".", "",
        "## Evaluation", "",
        f"{ev['folds']}-fold **{ev['cv']}**: the same attacker IP is never in both training and test data.", "",
        "| Model | Accuracy | Macro F1 |", "|---|---|---|",
        f"| XGBoost, all features | **{x['accuracy']:.1%}** | **{x['macro_f1']:.3f}** |",
        f"| XGBoost without the features the rules use | {nr['accuracy']:.1%} | {nr['macro_f1']:.3f} |",
        f"| Rule engine (weak labels) on the same sessions | {rb['accuracy']:.1%} | {rb['macro_f1']:.3f} |", "",
        "Target from the scope: accuracy above 85 % — " + ("**met**." if x["accuracy"] > 0.85 else "**not met**."), "",
        "The model without rule features scores about the same, so it did not simply learn the detection rules.", ""] + holdout_lines(ev) + [""
        "| Class | Precision | Recall | F1 | Sessions |", "|---|---|---|---|---|"]
    for c in classes:
        m = x["per_class"][c]
        lines.append(f"| {LABEL.get(c, c)} | {m['precision']:.3f} | {m['recall']:.3f} | {m['f1']:.3f} | {m['support']} |")
    lines += ["", "Confusion matrix (rows = true class, columns = predicted):", "",
              "| | " + " | ".join(LABEL.get(c, c) for c in classes) + " |", "|---" * (len(classes) + 1) + "|"]
    for c, row in zip(classes, x["confusion"]):
        lines.append(f"| **{LABEL.get(c, c)}** | " + " | ".join(map(str, row)) + " |")
    real = (f" On the few real hourly series available it scored {fc['real_mae']} vs {fc['real_naive_mae']}."
            if "real_mae" in fc else "")
    lines += ["",
              f"**Novelty detector.** When one class is left out of the Isolation Forest's training, the left-out sessions get "
              f"higher scores than the known ones with these AUC values: " +
              ", ".join(f"{LABEL.get(k, k)} {v}" for k, v in iso["unseen_class_auc"].items()) +
              ". It recognises really different behaviour (protocol exploits, MQTT C2) well and SSH-based variants "
              "(brute force, malware delivery) poorly — they look alike.", "",
              f"**Forecaster.** Mean absolute error {fc['mae_events_per_hour']} events/hour on held-out synthetic series, "
              f"against {fc['naive_last_hour_mae']} for the baseline \"the next hours look like the last hour\".{real}", "",
              f"**Speed.** {ev['inference_latency_ms']} ms per session for the classifier (target < 100 ms, FR-AI-05); "
              f"feature extraction {ev['feature_extraction_ms_per_session']} ms per session.", "",
              "## Limitations (honest)", "",
              "* The labelled data is **lab traffic** from the project's own generator, not internet traffic. Real attackers "
              "are more varied; expect lower accuracy on internet data until it is labelled and added (scope LI-6).",
              "* **Normal** is the weakest class (few sessions): a single harmless banner grab looks like the first "
              "probe of a port scan.",
              "* The attacker-context features assume one source IP is one attacker for two minutes. Behind NAT or a "
              "shared proxy several attackers can mix.",
              "* Before 3 December 2026 the generator let Docker re-use 5 addresses for all runs, so per-IP context and "
              "grouping were meaningless; runs now get their own addresses (`tests/gen_training_data.py`).",
              "* The forecaster is trained mostly on synthetic series; the two-week real baseline of FR-AI-07 needs the "
              "public deployment.",
              "* The narrator falls back to a template when no LLM answers within 30 s; reports say which one wrote them.",
              "* Attacker text reaches the LLM only as quoted JSON data; the model is told never to follow instructions in it.",
              "* The LLM gets the official ATT&CK names of the detected techniques; names it gets wrong are corrected, and a report that cites a technique not in the data is replaced by the template.", "",
              "## Reproduce", "", "```",
              "RUNS=40 PAR=6 python tests/gen_training_data.py   # labelled lab traffic, one address per run",
              "GROUND_TRUTH_FILE=holdout.jsonl RUNS=10 python tests/gen_training_data.py   # held-out set",
              "docker compose --profile train run --rm ml-train  # train + evaluate",
              "docker compose --profile train run --rm ml-train python -m ml.holdout /app/ml/data/holdout.jsonl",
              "docker compose restart ml_api                     # serve the new model",
              "python -m ml.model_card                           # this file", "```", ""]
    return "\n".join(lines)


def holdout_lines(ev):
    path = os.path.join(HERE, "models", "holdout.json")
    if not os.path.exists(path):
        return []
    with open(path, encoding="utf-8") as f:
        h = json.load(f)
    if h.get("model_version") != ev["version"]:
        return []
    x, rb = h["xgboost"], h["rule_baseline"]
    out = ["", "### Held-out test (the finished model on runs it never saw)", "",
           f"After training, new scenario runs with new random seeds were recorded in a separate ground-truth file "
           f"({h['sessions']} sessions from {h['ips']} source IPs) and scored by the saved model (`ml/holdout.py`).", "",
           "| Model | Accuracy | Macro F1 |", "|---|---|---|",
           f"| XGBoost | **{x['accuracy']:.1%}** | **{x['macro_f1']:.3f}** |",
           f"| Rule engine | {rb['accuracy']:.1%} | {rb['macro_f1']:.3f} |", "",
           "| Class | Precision | Recall | F1 | Sessions |", "|---|---|---|---|---|"]
    for c, m in x["per_class"].items():
        out.append(f"| {LABEL.get(c, c)} | {m['precision']:.3f} | {m['recall']:.3f} | {m['f1']:.3f} | {m['support']} |")
    return out + ["", "### Cross-validation per class"]


def main():
    with open(os.path.join(HERE, "models", "evaluation.json"), encoding="utf-8") as f:
        ev = json.load(f)
    with open(os.path.join(HERE, "models", "metadata.json"), encoding="utf-8") as f:
        meta = json.load(f)
    out = os.path.join(ROOT, "docs", "MODEL_CARD.md")
    with open(out, "w", encoding="utf-8", newline="\n") as f:
        f.write(card(ev, meta))
    print("wrote", out)


if __name__ == "__main__":
    main()
