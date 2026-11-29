#!/usr/bin/env bash
# ═══════════════════════════════════════════════════════════════════════════
#  HoneyBot-IoT — container integrity check and clean redeployment (FR-SD-06)
#
#  For every running HoneyBot container:
#    1. the container must run the image its tag points to now (not an old or swapped image);
#    2. `docker diff` must show no changes outside the allowed writable paths
#       (honeypots have a read-only root file system, so this catches anything odd);
#    3. inside the honeypots, the code must match the build-time hash manifest.
#  Any failure: the container is recreated from its clean image (--force-recreate).
#
#  Run by hand, or from cron / a systemd timer on the server, e.g. every 15 minutes:
#     */15 * * * *  cd /opt/honeybot-iot && bash deploy/integrity.sh >> /var/log/honeybot-integrity.log 2>&1
#  CHECK_ONLY=1 reports without recreating.
# ═══════════════════════════════════════════════════════════════════════════
set -u
cd "$(dirname "$0")/.."
export MSYS_NO_PATHCONV=1
HONEYPOTS="ssh_honeypot telnet_honeypot http_honeypot mqtt_honeypot rtsp_honeypot device_state"
ALLOWED='^(C|A) /(tmp|run|var/run|var/cache|var/lib/postgresql|data|root/\.cache|app/data|app/captures|pcap|fwstate)'
bad=()
log() { echo "[integrity] $(date -u +%FT%TZ) $*"; }

for svc in $(docker compose ps --services --status running); do
    cid=$(docker compose ps -q "$svc")
    [ -n "$cid" ] || continue
    img_tag=$(docker inspect -f '{{.Config.Image}}' "$cid")
    running=$(docker inspect -f '{{.Image}}' "$cid")
    current=$(docker image inspect -f '{{.Id}}' "$img_tag" 2>/dev/null || echo missing)
    if [ "$running" != "$current" ]; then
        log "$svc: runs $running but $img_tag is $current"; bad+=("$svc"); continue
    fi
    # file-system diff only where the root file system is read-only by design (honeypots,
    # API, intel); nginx, ClamAV, the database etc. write to their image layer normally
    ro=$(docker inspect -f '{{.HostConfig.ReadonlyRootfs}}' "$cid")
    changes=""
    if [ "$ro" = "true" ]; then
        # Docker creates mount points (and their parent folders) in the container layer: not a change
        mounts=$(docker inspect -f '{{range .Mounts}}{{.Destination}} {{end}}' "$cid")
        changes=$(docker diff "$cid" 2>/dev/null | grep -Ev "$ALLOWED" | while read -r kind path; do
            skip=0
            for m in $mounts; do
                case "$m/" in "$path"/*) skip=1 ;; esac
                case "$path" in "$m"/*) skip=1 ;; esac
            done
            [ "$skip" = 1 ] || echo "$kind $path"
        done)
    fi
    if [ -n "$changes" ]; then
        log "$svc: unexpected file-system changes:"; echo "$changes" | head -5; bad+=("$svc"); continue
    fi
    case " $HONEYPOTS " in *" $svc "*)
        if ! docker compose exec -T "$svc" python -m common.integrity --check >/dev/null 2>&1; then
            log "$svc: code differs from the build-time manifest"; bad+=("$svc"); continue
        fi ;;
    esac
done

if [ ${#bad[@]} -eq 0 ]; then log "all containers match their clean images"; exit 0; fi
if [ "${CHECK_ONLY:-0}" = 1 ]; then log "FAILED: ${bad[*]}"; exit 1; fi
log "redeploying from clean images: ${bad[*]}"
docker compose up -d --no-build --force-recreate "${bad[@]}"
exit 1
