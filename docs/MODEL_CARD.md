# HoneyBot-IoT — Model card (Module 8)

Generated from `ml/models/evaluation.json` · model version **20261203-1701** · trained 2026-12-03T17:01:25+00:00.

## Intended use

Label every attacker **session** captured by the honeypot with one of six classes, flag sessions that look unlike anything seen before, forecast how attack activity on each emulated device develops, and write a plain-language report for SOC analysts. Research use on an isolated honeynet only (scope LI-11). Not for blocking decisions without a human.

## Components

| Component | Algorithm | Where | Output |
|---|---|---|---|
| Attack classifier | XGBoost (gradient-boosted trees, 200 trees, depth 4) | `ml/train.py`, `ml_api` | class + confidence |
| Novelty detector | Isolation Forest (100 trees), exported as plain arrays | `ml/model.py` | score 0–1, alert ≥ 0.6344 |
| Risk forecaster | LSTM (1 layer, 24 units, NumPy implementation, predicts the change from the last hour) | `ml/lstm.py` | expected events for the next 6 h |
| Device risk score | forecast trend + severity + anomalies + compromises | `ml/scoring.py` | 0–100 with reasons |
| Threat narrator | local LLM through Ollama (llama3.1:8b) with a deterministic template fallback | `ml/narrator.py` | 3-paragraph report |

## Data

* 5086 sessions in the event store, **1871 labelled** (0 by hand).
* **Labels do not come from the detection rules.** They come from the traffic generator's ground truth: every scenario run uses its own container and source IP and records which class it produces (`tests/gen_training_data.sh`, `ml/ground_truth.py`). Hand labels in `ml/data/hand_labels.csv` override them.
* Scenarios are randomised (`simulate_attacks.py --vary`): intensity, protocol, tools, droppers and benign client types vary per run, so classes overlap as in real traffic.
* Class balance: Port scan 475, Protocol exploit 240, Brute force 669, Malware delivery 131, Botnet C2 320, Normal 36. Training uses balanced class weights.
* The Cowrie public dataset named in the scope is not a ready-labelled six-class set; it was not used.

## Features (per session)

64 numbers, e.g. duration, logins and success ratio, distinct users/passwords, commands, distinct commands, command entropy and length, download/exec/file events, HTTP 404s, MQTT publishes to control topics and wildcard subscriptions, RTSP route probes, malformed packets, exit-code 127 count, payload sizes, captured files and ELF samples, timing between events, the source IP's protocol mix within ±1 h, and the protocol. Device behaviour: keypad PIN attempts, camera snapshots, CVE exploit requests, firmware uploads, access-log wipes, writes to sensor reading topics, retained MQTT messages, HTTP write methods and 5xx answers. Attacker context: what the same source IP did in the 2 minutes around the session (logins, commands, payload downloads, control messages, device attacks) — a login-only connection of a malware run looks like brute force on its own, the download a moment later gives it away.

Most useful (gain): `proto_RTSP`, `mean_cmd_len`, `ip_payload_2m`, `device_exploits`, `rtsp_requests`, `ip_rtsp_2m`, `snapshot_grabs`, `reading_writes`, `ip_commands_2m`, `ip_control_2m`.

## Evaluation

5-fold **StratifiedGroupKFold by source IP**: the same attacker IP is never in both training and test data.

| Model | Accuracy | Macro F1 |
|---|---|---|
| XGBoost, all features | **98.2%** | **0.935** |
| XGBoost without the features the rules use | 98.0% | 0.934 |
| Rule engine (weak labels) on the same sessions | 64.5% | 0.525 |

Target from the scope: accuracy above 85 % — **met**.

The model without rule features scores about the same, so it did not simply learn the detection rules.


### Held-out test (the finished model on runs it never saw)

After training, new scenario runs with new random seeds were recorded in a separate ground-truth file (439 sessions from 149 source IPs) and scored by the saved model (`ml/holdout.py`).

| Model | Accuracy | Macro F1 |
|---|---|---|
| XGBoost | **95.9%** | **0.854** |
| Rule engine | 56.7% | 0.468 |

| Class | Precision | Recall | F1 | Sessions |
|---|---|---|---|---|
| Malware delivery | 0.938 | 0.968 | 0.952 | 31 |
| Botnet C2 | 0.941 | 1.000 | 0.970 | 80 |
| Protocol exploit | 0.983 | 0.967 | 0.975 | 60 |
| Brute force | 1.000 | 0.983 | 0.991 | 173 |
| Port scan | 0.920 | 0.931 | 0.926 | 87 |
| Normal | 0.400 | 0.250 | 0.308 | 8 |

### Cross-validation per class
| Class | Precision | Recall | F1 | Sessions |
|---|---|---|---|---|
| Malware delivery | 0.985 | 0.985 | 0.985 | 131 |
| Botnet C2 | 0.997 | 0.988 | 0.992 | 320 |
| Protocol exploit | 0.976 | 0.996 | 0.986 | 240 |
| Brute force | 0.997 | 1.000 | 0.999 | 669 |
| Port scan | 0.981 | 0.968 | 0.975 | 475 |
| Normal | 0.658 | 0.694 | 0.676 | 36 |

Confusion matrix (rows = true class, columns = predicted):

| | Malware delivery | Botnet C2 | Protocol exploit | Brute force | Port scan | Normal |
|---|---|---|---|---|---|---|
| **Malware delivery** | 129 | 0 | 2 | 0 | 0 | 0 |
| **Botnet C2** | 0 | 316 | 4 | 0 | 0 | 0 |
| **Protocol exploit** | 0 | 1 | 239 | 0 | 0 | 0 |
| **Brute force** | 0 | 0 | 0 | 669 | 0 | 0 |
| **Port scan** | 1 | 0 | 0 | 1 | 460 | 13 |
| **Normal** | 1 | 0 | 0 | 1 | 9 | 25 |

**Novelty detector.** When one class is left out of the Isolation Forest's training, the left-out sessions get higher scores than the known ones with these AUC values: Malware delivery 0.703, Botnet C2 0.793, Protocol exploit 0.794, Brute force 0.503, Port scan 0.736, Normal 0.556. It recognises really different behaviour (protocol exploits, MQTT C2) well and SSH-based variants (brute force, malware delivery) poorly — they look alike.

**Forecaster.** Mean absolute error 46.54 events/hour on held-out synthetic series, against 50.52 for the baseline "the next hours look like the last hour".

**Speed.** 2.65 ms per session for the classifier (target < 100 ms, FR-AI-05); feature extraction 0.028 ms per session.

## Limitations (honest)

* The labelled data is **lab traffic** from the project's own generator, not internet traffic. Real attackers are more varied; expect lower accuracy on internet data until it is labelled and added (scope LI-6).
* **Normal** is the weakest class (few sessions): a single harmless banner grab looks like the first probe of a port scan.
* The attacker-context features assume one source IP is one attacker for two minutes. Behind NAT or a shared proxy several attackers can mix.
* Before 3 December 2026 the generator let Docker re-use 5 addresses for all runs, so per-IP context and grouping were meaningless; runs now get their own addresses (`tests/gen_training_data.py`).
* The forecaster is trained mostly on synthetic series; the two-week real baseline of FR-AI-07 needs the public deployment.
* The narrator falls back to a template when no LLM answers within 30 s; reports say which one wrote them.
* Attacker text reaches the LLM only as quoted JSON data; the model is told never to follow instructions in it.
* The LLM gets the official ATT&CK names of the detected techniques; names it gets wrong are corrected, and a report that cites a technique not in the data is replaced by the template.

## Reproduce

```
RUNS=40 PAR=6 python tests/gen_training_data.py   # labelled lab traffic, one address per run
GROUND_TRUTH_FILE=holdout.jsonl RUNS=10 python tests/gen_training_data.py   # held-out set
docker compose --profile train run --rm ml-train  # train + evaluate
docker compose --profile train run --rm ml-train python -m ml.holdout /app/ml/data/holdout.jsonl
docker compose restart ml_api                     # serve the new model
python -m ml.model_card                           # this file
```
