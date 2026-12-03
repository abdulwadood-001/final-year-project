#!/usr/bin/env bash
# HoneyBot-IoT — labelled training traffic for Module 8 (lab only, your own honeypot).
# Each scenario run gets its own container and its own source address; see gen_training_data.py.
#     RUNS=40 PAR=6 bash tests/gen_training_data.sh
#     GROUND_TRUTH_FILE=holdout.jsonl RUNS=8 bash tests/gen_training_data.sh   (held-out test set)
cd "$(dirname "$0")/.." && exec python3 tests/gen_training_data.py 2>/dev/null || exec python tests/gen_training_data.py
