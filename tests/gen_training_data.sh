#!/usr/bin/env bash
# HoneyBot-IoT — labelled training traffic for Module 8 (lab only, your own honeypot).
#
# Every run is ONE randomised scenario in its OWN container, so it has its own source IP
# and ml/data/ground_truth.jsonl says exactly which class that IP produced. Runs go in
# parallel. Usage (stack running):
#     RUNS=30 PAR=10 bash tests/gen_training_data.sh
set -u
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")/.."
RUNS="${RUNS:-30}"; PAR="${PAR:-8}"
mkdir -p ml/data
SCEN="scan brute stuffing payload discovery c2 webscan ics camera stream benign"
jobs_list() {
    for r in $(seq 1 "$RUNS"); do for s in $SCEN; do echo "$s $((RANDOM * 32768 + RANDOM))"; done; done | shuf
}
run_one() {
    docker compose --profile sim run --rm -T -v "$PWD/tests:/app/tests:ro" attacker \
        --confirm-own-honeypot --vary -s "$1" --seed "$2" --gap 0 \
        --host ssh_honeypot --http-host http_honeypot --mqtt-host mqtt_honeypot \
        --telnet-host telnet_honeypot --rtsp-host rtsp_honeypot >/dev/null 2>&1 || echo "run $1 $2 failed"
}
export -f run_one
start=$(date +%s)
jobs_list | xargs -P "$PAR" -L 1 bash -c 'run_one "$0" "$1"'
echo "done: $(wc -l < ml/data/ground_truth.jsonl) scenario runs recorded in $(( $(date +%s) - start )) s"
