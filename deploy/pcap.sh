#!/bin/sh
# ═══════════════════════════════════════════════════════════════════════════
#  HoneyBot-IoT — full packet capture of the honeynet (scope M3 "PCAP Recording")
#
#  tcpdump listens on the Docker bridge of the honeynet (all attacker <-> honeypot
#  traffic, nothing of the internal networks) and writes one file per hour
#  (honeynet-YYYYmmdd-HH.pcap). Files older than PCAP_KEEP_HOURS are deleted; the
#  backup service archives the finished ones. The API cuts a single session out
#  of these files: GET /api/sessions/<id>/pcap
# ═══════════════════════════════════════════════════════════════════════════
set -eu
IFACE="${PCAP_IFACE:-hb-honeynet}"
DIR="${PCAP_DIR:-/pcap}"
KEEP="${PCAP_KEEP_HOURS:-168}"
SNAP="${PCAP_SNAPLEN:-262144}"
mkdir -p "$DIR" && chown nobody "$DIR"     # tcpdump drops to nobody, then opens each new hourly file
for i in $(seq 1 60); do ip link show "$IFACE" >/dev/null 2>&1 && break; echo "[pcap] waiting for $IFACE"; sleep 2; done
( while true; do find "$DIR" -name 'honeynet-*.pcap' -mmin "+$((KEEP * 60))" -delete; sleep 600; done ) &
echo "[pcap] capturing $IFACE into $DIR (hourly files, kept ${KEEP} h)"
# -U: write every packet at once (a session can be downloaded while it runs)
# -Z root is avoided: the files must be readable by the API (uid 10001)
exec tcpdump -i "$IFACE" -s "$SNAP" -U -n -G 3600 -w "$DIR/honeynet-%Y%m%d-%H.pcap" -Z nobody "${PCAP_FILTER:-ip}"
