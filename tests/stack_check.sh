#!/usr/bin/env bash
# HoneyBot-IoT — checks a RUNNING stack (docker compose up -d) from the Docker host.
# Read-only apart from one simulator run (SIM=1). Only use it on your own deployment.
#     bash tests/stack_check.sh            checks
#     SIM=1 bash tests/stack_check.sh      checks + attack simulator
set -u
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")/.."
PASS=0; FAIL=0
ok()   { PASS=$((PASS + 1)); echo "  PASS  $*"; }
bad()  { FAIL=$((FAIL + 1)); echo "  FAIL  $*"; }
t()    { local d="$1"; shift; if "$@" >/dev/null 2>&1; then ok "$d"; else bad "$d"; fi; }
not()  { ! "$@"; }
dc()   { docker compose "$@"; }
sql()  { dc exec -T db sh -c 'psql -At -U "$POSTGRES_USER" -d "$POSTGRES_DB" -c "$1"' _ "$1"; }
conn() { dc exec -T "$1" python -c "import socket,sys; socket.create_connection((sys.argv[1],int(sys.argv[2])),4)" "$2" "$3"; }

echo "== services"
for s in db redis firewall device_state ssh_honeypot telnet_honeypot http_honeypot mqtt_honeypot rtsp_honeypot api intel nginx backup; do
    t "$s running" test "$(dc ps --format '{{.State}}' "$s")" = running
done
t "db-init finished with 0" test "$(dc ps -a --format '{{.ExitCode}}' db-init)" = 0

echo "== network isolation (real packets)"
GW=$(docker network inspect honeybot100_honeynet --format '{{(index .IPAM.Config 0).Gateway}}')
for s in ssh_honeypot http_honeypot telnet_honeypot; do
    t "$s cannot reach the internet (1.1.1.1:443)"  not conn "$s" 1.1.1.1 443
    t "$s cannot reach external DNS (8.8.8.8:53)"   not conn "$s" 8.8.8.8 53
    t "$s cannot reach a LAN address"               not conn "$s" 192.168.1.1 80
done
t "honeypot still reaches the database" conn ssh_honeypot db 5432
# prove the host rule with a real listener on the Docker host's network namespace
docker rm -f hb_host_probe >/dev/null 2>&1
docker run -d --rm --name hb_host_probe --network host --entrypoint python honeybot/honeypot:1.0 -m http.server 18999 >/dev/null
sleep 3
t "host probe is really listening" docker run --rm --network host --entrypoint python honeybot/honeypot:1.0 -c "import socket; socket.create_connection(('127.0.0.1',18999),4)"
t "honeypot cannot reach the Docker host ($GW:18999)" not conn ssh_honeypot "$GW" 18999
docker rm -f hb_host_probe >/dev/null 2>&1
t "firewall check passes" dc exec -T firewall firewall.sh check

echo "== secrets and privileges"
for s in ssh_honeypot telnet_honeypot http_honeypot mqtt_honeypot rtsp_honeypot device_state; do
    t "$s has no foreign secrets" not sh -c "docker compose exec -T $s env | grep -E 'POSTGRES_PASSWORD|DASHBOARD|SMTP|TELEGRAM|DB_APP'"
    t "$s filesystem is read-only" not dc exec -T "$s" sh -c 'echo x > /app/x'
    t "$s is not root" test "$(dc exec -T "$s" id -u | tr -d '\r')" != 0
done
roledb() { dc exec -T ssh_honeypot python -c "import os,sys,psycopg2; c=psycopg2.connect(os.environ['DATABASE_URL']); c.autocommit=True; c.cursor().execute(sys.argv[1])" "$1"; }
t "honeypot role cannot read events"   not roledb "SELECT * FROM events"
t "honeypot role cannot delete events" not roledb "DELETE FROM events"
t "honeypot role cannot run programs"  not roledb "COPY (SELECT 1) TO PROGRAM 'id'"

echo "== dashboard gateway"
PORT=$(grep -E '^DASHBOARD_PORT=' .env | cut -d= -f2); PORT=${PORT:-80}
code() { curl -s -o /dev/null -w '%{http_code}' --max-time 15 "$@"; }
t "dashboard needs a login" test "$(code "http://127.0.0.1:$PORT/")" = 401
t "API needs a login"       test "$(code "http://127.0.0.1:$PORT/api/stats")" = 401
t "API port is not published" not sh -c 'curl -s --max-time 4 http://127.0.0.1:5000/api/health'
H=$(dc exec -T api python -c "import urllib.request as u;print(u.urlopen('http://127.0.0.1:5000/api/health').read().decode())")
case "$H" in *'"db":true'*'"redis":true'*) ok "API health $H";; *) bad "API health $H";; esac

echo "== backup"
t "backup once"   dc run --rm -T backup once
t "backup verify" dc run --rm -T backup verify
t "backup with a wrong database host fails" not dc run --rm -T -e PGHOST=nosuchhost backup once

if [ "${SIM:-0}" = 1 ]; then
    echo "== attack simulator inside the honeynet"
    dc --profile sim run --rm attacker --confirm-own-honeypot --host ssh_honeypot --http-host http_honeypot \
        --mqtt-host mqtt_honeypot --telnet-host telnet_honeypot --rtsp-host rtsp_honeypot --seed "${SEED:-11}" \
        > /tmp/hb_sim.log 2>&1 || bad "simulator failed (see /tmp/hb_sim.log)"
    # an ELF-like sample over SSH shell, so that YARA has something to identify
    dc --profile sim run --rm --entrypoint python attacker -c "
import paramiko,time
c=paramiko.SSHClient();c.set_missing_host_key_policy(paramiko.AutoAddPolicy())
c.connect('ssh_honeypot',2222,'root','root',allow_agent=False,look_for_keys=False)
p='\\\\x7fELF\\\\x01\\\\x01\\\\x01'+'\\\\x00'*9+'\\\\x02\\\\x00\\\\x28\\\\x00/dev/watchdog TSource Engine Query LCOGQGPTGP '+'A'*40
for cmd in (\"echo -ne '%s' > /tmp/m\"%p,'chmod +x /tmp/m','/tmp/m'):
    c.exec_command(cmd)[1].read()
c.close()" >/dev/null 2>&1 || bad "sample upload failed"
    sleep 75                                   # two intel passes (YARA verdict, then the detection)
    for p in SSH Telnet HTTP MQTT RTSP; do
        n=$(sql "SELECT count(*) FROM events WHERE protocol='$p'" | tr -d '\r'); t "$p events stored ($n)" test "${n:-0}" -gt 0
    done
    n=$(sql "SELECT count(DISTINCT attack_type) FROM detections" | tr -d '\r'); t "detection types: $n" test "${n:-0}" -ge 15
    t "YARA identified the sample" test "$(sql "SELECT count(*) FROM file_captures WHERE yara_result ILIKE '%mirai%'" | tr -d '\r')" -gt 0
    t "MALWARE_FAMILY raised" test "$(sql "SELECT count(*) FROM detections WHERE attack_type='MALWARE_FAMILY'" | tr -d '\r')" -gt 0
    t "three separate SSH execs shared one filesystem" test "$(sql "SELECT count(*) FROM events WHERE event_type='exec_attempt' AND payload='/tmp/m'" | tr -d '\r')" -gt 0
    t "MQTT unlock is stored under the lock" test "$(sql "SELECT count(*) FROM events WHERE protocol='MQTT' AND event_type='state_change' AND device='smartlock'" | tr -d '\r')" -gt 0
    sql "SELECT string_agg(DISTINCT attack_type, ' ' ORDER BY attack_type) FROM detections"
    if [ -f ml/data/ground_truth.jsonl ]; then ok "ground truth written ($(wc -l < ml/data/ground_truth.jsonl) runs)"; else bad "no ground truth"; fi
fi
echo "== result: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
