#!/usr/bin/env bash
# ═══════════════════════════════════════════════════════════════════════════
#  HoneyBot-IoT — prepare a fresh Ubuntu 24.04 server and start the honeypot
#
#  Run as the admin user (with sudo) from the project folder on the server:
#      sudo bash deploy/vps/setup.sh
#
#  1. moves the server's OWN SSH to ADMIN_SSH_PORT (default 50022) – port 22 becomes the
#     honeypot. Open that port in the cloud firewall first, or you lock yourself out.
#  2. installs Docker Engine + Compose from Docker's repository (rootful: the isolation
#     firewall needs iptables), and enables unattended security updates
#  3. creates .env with random passwords (keeps an existing one), sets PUBLISH_IP=0.0.0.0
#  4. downloads the offline GeoIP database, starts the stack with the production overlay
#  5. installs the integrity check (every 15 min) and a daily uptime record
# ═══════════════════════════════════════════════════════════════════════════
set -euo pipefail
cd "$(dirname "$0")/../.."
ADMIN_SSH_PORT="${ADMIN_SSH_PORT:-50022}"
log() { echo "[setup] $*"; }
[ "$(id -u)" = 0 ] || { echo "run with sudo"; exit 1; }
OWNER="${SUDO_USER:-root}"

# ── 1. admin SSH on another port (Ubuntu 24.04 uses socket activation) ─────────
if ! ss -tlnp | grep -q ":$ADMIN_SSH_PORT "; then
    log "moving the server's SSH to port $ADMIN_SSH_PORT"
    mkdir -p /etc/ssh/sshd_config.d /etc/systemd/system/ssh.socket.d
    printf 'Port %s\nPasswordAuthentication no\nPermitRootLogin no\n' "$ADMIN_SSH_PORT" > /etc/ssh/sshd_config.d/50-honeybot.conf
    printf '[Socket]\nListenStream=\nListenStream=0.0.0.0:%s\nListenStream=[::]:%s\n' "$ADMIN_SSH_PORT" "$ADMIN_SSH_PORT" \
        > /etc/systemd/system/ssh.socket.d/50-honeybot.conf
    systemctl daemon-reload
    systemctl restart ssh.socket 2>/dev/null || true
    systemctl restart ssh 2>/dev/null || systemctl restart sshd
    sleep 2
    ss -tlnp | grep -q ":$ADMIN_SSH_PORT " || { log "ERROR: SSH is not listening on $ADMIN_SSH_PORT"; exit 1; }
    log "admin SSH now on $ADMIN_SSH_PORT (the current session stays open)"
fi
if ss -tlnp | grep -qE ':22 .*sshd'; then
    log "ERROR: sshd still holds port 22 – fix before starting the honeypot"; exit 1
fi

# ── 2. Docker + updates ────────────────────────────────────────────────────────
if ! command -v docker >/dev/null; then
    log "installing Docker Engine"
    apt-get update -qq
    apt-get install -y -qq ca-certificates curl gnupg python3 unattended-upgrades >/dev/null
    install -m 0755 -d /etc/apt/keyrings
    curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
    echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/ubuntu $(. /etc/os-release && echo "$VERSION_CODENAME") stable" \
        > /etc/apt/sources.list.d/docker.list
    apt-get update -qq
    apt-get install -y -qq docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin >/dev/null
    usermod -aG docker "$OWNER" || true
fi
dpkg-reconfigure -f noninteractive unattended-upgrades >/dev/null 2>&1 || true

# ── 3. configuration ───────────────────────────────────────────────────────────
[ -f .env ] || sudo -u "$OWNER" python3 deploy/make-env.py
setv() { if grep -q "^$1=" .env; then sed -i "s|^$1=.*|$1=$2|" .env; else echo "$1=$2" >> .env; fi; }
setv PUBLISH_IP 0.0.0.0
setv DASHBOARD_IP 127.0.0.1
setv GEO_DEMO_MODE false
setv MQTT_PUBLISH_PORT 1883
setv DASHBOARD_PORT 9080          # 80/443 belong to the honeypot (docker-compose.prod.yml)
setv DASHBOARD_TLS_PORT 9443
setv MONITOR_IPS 172.31.76.1        # uptime probes connect from the Docker gateway; not stored
grep -qE '^DASHBOARD_PASSWORD=.{10,}' .env || log "NOTE: DASHBOARD_PASSWORD is empty – a random one is printed by: docker compose logs auth-init"
chown "$OWNER" .env && chmod 600 .env

# ── 4. GeoIP + start ───────────────────────────────────────────────────────────
ls geoip/*.mmdb >/dev/null 2>&1 || bash deploy/get_geoip.sh || log "GeoIP download failed – locations stay empty"
log "building and starting (first build takes 5–10 minutes)"
docker compose -f docker-compose.yml -f docker-compose.prod.yml up -d --build
docker compose ps

# ── 5. scheduled checks ────────────────────────────────────────────────────────
DIR="$(pwd)"
cat > /etc/cron.d/honeybot <<CRON
*/15 * * * * root cd $DIR && bash deploy/integrity.sh >> /var/log/honeybot-integrity.log 2>&1
*/5 * * * *  root cd $DIR && bash deploy/vps/uptime.sh >> /var/log/honeybot-uptime.log 2>&1
CRON
log "done. Dashboard:  ssh -p $ADMIN_SSH_PORT -L 8443:127.0.0.1:9443 $OWNER@<server-ip>   then  https://localhost:8443/"
