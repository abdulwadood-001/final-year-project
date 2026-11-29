# HoneyBot-IoT — Model card (Module 8)

Generated from `ml/models/evaluation.json` · model version **20261129-2041** · trained 2026-11-29T20:41:17+00:00.

## Intended use

Label every attacker **session** captured by the honeypot with one of six classes, flag sessions that look unlike anything seen before, forecast how attack activity on each emulated device develops, and write a plain-language report for SOC analysts. Research use on an isolated honeynet only (scope LI-11). Not for blocking decisions without a human.

## Components

| Component | Algorithm | Where | Output |
|---|---|---|---|
| Attack classifier | XGBoost (gradient-boosted trees, 200 trees, depth 4) | `ml/train.py`, `ml_api` | class + confidence |
| Novelty detector | Isolation Forest (100 trees), exported as plain arrays | `ml/model.py` | score 0–1, alert ≥ 0.7672 |
| Risk forecaster | LSTM (1 layer, 24 units, NumPy implementation, predicts the change from the last hour) | `ml/lstm.py` | expected events for the next 6 h |
| Device risk score | forecast trend + severity + anomalies + compromises | `ml/scoring.py` | 0–100 with reasons |
| Threat narrator | local LLM through Ollama (llama3.1:8b) with a deterministic template fallback | `ml/narrator.py` | 3-paragraph report |

## Data

* 1797 sessions in the event store, **1710 labelled** (0 by hand).
* **Labels do not come from the detection rules.** They come from the traffic generator's ground truth: every scenario run uses its own container and source IP and records which class it produces (`tests/gen_training_data.sh`, `ml/ground_truth.py`). Hand labels in `ml/data/hand_labels.csv` override them.
* Scenarios are randomised (`simulate_attacks.py --vary`): intensity, protocol, tools, droppers and benign client types vary per run, so classes overlap as in real traffic.
* Class balance: Protocol exploit 61, Brute force 812, Port scan 562, Malware delivery 141, Botnet C2 96, Normal 38. Training uses balanced class weights.
* The Cowrie public dataset named in the scope is not a ready-labelled six-class set; it was not used.

## Features (per session)

46 numbers, e.g. duration, logins and success ratio, distinct users/passwords, commands, distinct commands, command entropy and length, download/exec/file events, HTTP 404s, MQTT publishes to control topics and wildcard subscriptions, RTSP route probes, malformed packets, exit-code 127 count, payload sizes, captured files and ELF samples, timing between events, the source IP's protocol mix within ±1 h, and the protocol.

Most useful (gain): `distinct_cmds`, `commands`, `cmd_entropy`, `exec_attempts`, `mqtt_control`, `state_changes`, `mqtt_publishes`, `rtsp_requests`, `proto_SSH`, `proto_RTSP`.

## Evaluation

5-fold **StratifiedGroupKFold by source IP**: the same attacker IP is never in both training and test data.

| Model | Accuracy | Macro F1 |
|---|---|---|
| XGBoost, all features | **87.9%** | **0.834** |
| XGBoost without the features the rules use | 87.9% | 0.832 |
| Rule engine (weak labels) on the same sessions | 54.3% | 0.485 |

Target from the scope: accuracy above 85 % — **met**.

The model without rule features scores about the same, so it did not simply learn the detection rules.

| Class | Precision | Recall | F1 | Sessions |
|---|---|---|---|---|
| Malware delivery | 0.422 | 0.674 | 0.519 | 141 |
| Botnet C2 | 0.979 | 0.979 | 0.979 | 96 |
| Protocol exploit | 1.000 | 1.000 | 1.000 | 61 |
| Brute force | 0.928 | 0.839 | 0.881 | 812 |
| Port scan | 0.979 | 0.977 | 0.978 | 562 |
| Normal | 0.697 | 0.605 | 0.648 | 38 |

Confusion matrix (rows = true class, columns = predicted):

| | Malware delivery | Botnet C2 | Protocol exploit | Brute force | Port scan | Normal |
|---|---|---|---|---|---|---|
| **Malware delivery** | 95 | 0 | 0 | 46 | 0 | 0 |
| **Botnet C2** | 0 | 94 | 0 | 1 | 1 | 0 |
| **Protocol exploit** | 0 | 0 | 61 | 0 | 0 | 0 |
| **Brute force** | 130 | 0 | 0 | 681 | 0 | 1 |
| **Port scan** | 0 | 2 | 0 | 2 | 549 | 9 |
| **Normal** | 0 | 0 | 0 | 4 | 11 | 23 |

**Novelty detector.** When one class is left out of the Isolation Forest's training, the left-out sessions get higher scores than the known ones with these AUC values: Malware delivery 0.466, Botnet C2 0.866, Protocol exploit 0.929, Brute force 0.566, Port scan 0.807, Normal 0.736. It recognises really different behaviour (protocol exploits, MQTT C2) well and SSH-based variants (brute force, malware delivery) poorly — they look alike.

**Forecaster.** Mean absolute error 46.54 events/hour on held-out synthetic series, against 50.52 for the baseline "the next hours look like the last hour". On the few real hourly series available it scored 4.14 vs 2.63.

**Speed.** 3.24 ms per session for the classifier (target < 100 ms, FR-AI-05); feature extraction 0.023 ms per session.

## Limitations (honest)

* The labelled data is **lab traffic** from the project's own generator, not internet traffic. Real attackers are more varied; expect lower accuracy on internet data until it is labelled and added (scope LI-6).
* Malware delivery and brute force are confused most: a malware scenario starts with password guessing, and those login-only sessions carry the malware label.
* The forecaster is trained mostly on synthetic series; the two-week real baseline of FR-AI-07 needs the public deployment.
* The narrator falls back to a template when no LLM answers within 30 s; reports say which one wrote them.
* Attacker text reaches the LLM only as quoted JSON data; the model is told never to follow instructions in it.

## Reproduce

```
RUNS=60 PAR=8 bash tests/gen_training_data.sh     # labelled lab traffic
docker compose --profile train run --rm ml-train  # train + evaluate
docker compose restart ml_api                     # serve the new model
python -m ml.model_card                           # this file
```
