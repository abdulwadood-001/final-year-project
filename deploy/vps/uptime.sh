#!/usr/bin/env bash
# NFR-R-01: every 5 minutes, record whether each honeypot answers on its public port.
# Uptime = share of OK samples:  grep -c ' OK' /var/log/honeybot-uptime.log  /  total lines
# Summary:  bash deploy/vps/uptime.sh report
set -u
LOG=/var/log/honeybot-uptime.log
if [ "${1:-}" = report ]; then
    for p in 22 23 80 443 554 1883 8081 8082; do
        t=$(grep -c " port=$p " "$LOG" 2>/dev/null); ok=$(grep -c " port=$p OK" "$LOG" 2>/dev/null)
        [ "${t:-0}" -gt 0 ] && echo "port $p: $ok/$t samples up ($(( 100 * ok / t ))%)"
    done
    exit 0
fi
ts=$(date -u +%FT%TZ)
for p in 22 23 80 443 554 1883 8081 8082; do
    if timeout 5 bash -c "exec 3<>/dev/tcp/127.0.0.1/$p" 2>/dev/null; then echo "$ts port=$p OK"; else echo "$ts port=$p DOWN"; fi
done
