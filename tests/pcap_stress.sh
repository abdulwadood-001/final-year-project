#!/usr/bin/env bash
# NFR-P-04: can the packet capture keep up with 100 Mbit/s on the honeynet?
# Starts a second capture exactly like the pcap service (same image, CPU/memory limits and
# tcpdump options, writing to a temporary volume; it stays root so the timer can stop it), sends paced traffic between two
# throw-away containers on the honeynet, and prints tcpdump's own packet counters.
#     bash tests/pcap_stress.sh [MBIT=100] [SECONDS=60]
set -u
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")/.."
MBIT=${1:-100}; SECS=${2:-60}
NET=honeybot100_honeynet; IMG=honeybot/attacker:1.0
SRC="$(pwd)/tests/pcap_stress.py"
case "$(uname -s)" in MINGW*|MSYS*|CYGWIN*) SRC=$(cygpath -m "$SRC");; esac

cleanup() { docker rm -f hbs_recv hbs_cap >/dev/null 2>&1; docker volume rm hbs_pcap >/dev/null 2>&1; }
trap cleanup EXIT
cleanup

docker run -d --name hbs_recv --network $NET -v "$SRC:/s.py:ro" --entrypoint python $IMG /s.py recv >/dev/null
RECV_IP=$(docker inspect -f "{{(index .NetworkSettings.Networks \"$NET\").IPAddress}}" hbs_recv)

run() {   # proto payload
    docker rm -f hbs_cap >/dev/null 2>&1
    docker run -d --name hbs_cap --network host --cpus 0.5 --memory 128m \
        --cap-drop ALL --cap-add NET_RAW --cap-add NET_ADMIN --cap-add SETUID --cap-add SETGID --cap-add CHOWN \
        -v hbs_pcap:/pcap --entrypoint sh honeybot/pcap:1.0 -c \
        "exec timeout -s INT $((SECS + 8)) tcpdump -i hb-honeynet -s 262144 -U -n -w /pcap/stress.pcap 'ip and host $RECV_IP'" >/dev/null
    sleep 3
    docker run --rm --network $NET -v "$SRC:/s.py:ro" --entrypoint python $IMG /s.py send "$RECV_IP" "$MBIT" "$SECS" "$1" "$2"
    docker wait hbs_cap >/dev/null
    docker logs hbs_cap 2>&1 | grep -E "captured|received|dropped" | tr '\n' ' '; echo
    docker run --rm -v hbs_pcap:/pcap --entrypoint sh honeybot/pcap:1.0 -c 'ls -la /pcap/stress.pcap | awk "{print \"file: \" \$5/1e6 \" MB\"}"; rm -f /pcap/stress.pcap'
}
echo "== TCP stream, $MBIT Mbit/s, $SECS s"; run tcp 1400
echo "== UDP 512-byte packets, $MBIT Mbit/s, $SECS s (worst case: many small packets)"; run udp 512
