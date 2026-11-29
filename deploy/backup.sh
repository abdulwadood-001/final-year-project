#!/bin/sh
# ═══════════════════════════════════════════════════════════════════════════
#  HoneyBot-IoT — backup & recovery (scope M7: "automated scheduled backups of the
#  PostgreSQL log database and PCAP/sample archive with SHA256 integrity
#  verification and clean-image restore capability")
#
#  Runs as the `backup` service (postgres:16-alpine image, so pg_dump matches the
#  server). Every BACKUP_INTERVAL_HOURS it writes to ./backups on the host:
#      honeybot-db-<stamp>.dump         pg_dump custom format
#      honeybot-samples-<stamp>.tar.gz  quarantined malware samples
#      honeybot-pcap-<stamp>.tar.gz     packet captures (only if /pcap is mounted)
#      honeybot-<stamp>.sha256          checksums of all of them
#  and keeps the newest BACKUP_KEEP sets.
#
#  A set only counts when EVERY step succeeded: the checksum file is written last,
#  and old sets are pruned only after that. (v0.7 called `take || log` – which
#  switches `set -e` off inside the function – so a failed pg_dump was logged as
#  "written", passed `verify` and even pushed good old backups out.)
#
#  Commands (docker compose run --rm backup <cmd>):
#      once                     take one backup now
#      verify [stamp]           check SHA-256 of a set (default: newest)
#      restore <stamp>          verify, then restore DB (+ samples) — clean restore
#      list                     show available backup sets
# ═══════════════════════════════════════════════════════════════════════════
set -eu
DIR="${BACKUP_DIR:-/backups}"
SAMPLES="${BACKUP_SAMPLES_DIR:-/app/captures}"
PCAP="${BACKUP_PCAP_DIR:-/pcap}"
KEEP="${BACKUP_KEEP:-7}"
INTERVAL_H="${BACKUP_INTERVAL_HOURS:-24}"
START_DELAY="${BACKUP_START_DELAY:-60}"
RETRY_S="${BACKUP_RETRY_SECONDS:-900}"
export PGPASSWORD="${POSTGRES_PASSWORD:?POSTGRES_PASSWORD not set}"
DBARGS="-h ${PGHOST:-db} -U ${POSTGRES_USER:-honeybot} -d ${POSTGRES_DB:-honeybot}"

log() { echo "[backup] $(date -u +%FT%TZ) $*"; }

# BusyBox tar refuses to write an archive without members ("empty archive"), so an empty
# archive is made from an empty folder
EMPTY="$(mktemp -d)"

latest() { ls -1 "$DIR"/honeybot-*.sha256 2>/dev/null | sed 's/.*honeybot-\(.*\)\.sha256/\1/' | sort | tail -1; }

# remove everything a failed run left behind, so it can never look like a backup
discard() {
    rm -f "$DIR/honeybot-db-$1.dump" "$DIR/honeybot-db-$1.dump.part" \
          "$DIR/honeybot-samples-$1.tar.gz" "$DIR/honeybot-samples-$1.tar.gz.part" \
          "$DIR/honeybot-pcap-$1.tar.gz" "$DIR/honeybot-pcap-$1.tar.gz.part" \
          "$DIR/honeybot-$1.sha256" "$DIR/honeybot-$1.sha256.part"
}

fail() { log "ERROR: $2 – backup $1 discarded, older backups kept"; discard "$1"; return 1; }

# NOTE: every step is checked explicitly; `set -e` is inactive inside `take || …`
take() {
    mkdir -p "$DIR" || return 1
    stamp="$(date -u +%Y%m%d-%H%M%S)"
    db="honeybot-db-$stamp.dump"; tar="honeybot-samples-$stamp.tar.gz"; pc="honeybot-pcap-$stamp.tar.gz"
    files="$db $tar"
    # shellcheck disable=SC2086
    pg_dump $DBARGS -Fc -f "$DIR/$db.part" || { fail "$stamp" "pg_dump failed"; return 1; }
    [ -s "$DIR/$db.part" ] || { fail "$stamp" "pg_dump produced an empty file"; return 1; }
    mv "$DIR/$db.part" "$DIR/$db" || { fail "$stamp" "cannot store the dump"; return 1; }
    if [ -d "$SAMPLES" ]; then
        tar -czf - -C "$SAMPLES" . > "$DIR/$tar.part" || { fail "$stamp" "sample archive failed"; return 1; }
    else
        tar -czf - -C "$EMPTY" . > "$DIR/$tar.part" || { fail "$stamp" "sample archive failed"; return 1; }
    fi
    mv "$DIR/$tar.part" "$DIR/$tar" || { fail "$stamp" "cannot store the sample archive"; return 1; }
    if [ -d "$PCAP" ]; then
        # the newest capture file is still being written, so it is left for the next run
        rc=0
        ( cd "$PCAP" && ls -1t ./*.pcap 2>/dev/null | tail -n +2 > "/tmp/pcap-$stamp.lst" ) || true
        if [ -s "/tmp/pcap-$stamp.lst" ]; then
            tar -czf - -C "$PCAP" -T "/tmp/pcap-$stamp.lst" > "$DIR/$pc.part" || rc=1
        else                                     # only the file being written exists yet
            tar -czf - -C "$EMPTY" . > "$DIR/$pc.part" || rc=1
        fi
        rm -f "/tmp/pcap-$stamp.lst"
        [ "$rc" -eq 0 ] || { fail "$stamp" "PCAP archive failed"; return 1; }
        mv "$DIR/$pc.part" "$DIR/$pc" || { fail "$stamp" "cannot store the PCAP archive"; return 1; }
        files="$files $pc"
    fi
    # shellcheck disable=SC2086
    (cd "$DIR" && sha256sum $files > "honeybot-$stamp.sha256.part") || { fail "$stamp" "checksum failed"; return 1; }
    mv "$DIR/honeybot-$stamp.sha256.part" "$DIR/honeybot-$stamp.sha256" || { fail "$stamp" "cannot store checksums"; return 1; }
    check "$stamp" >/dev/null 2>&1 || { fail "$stamp" "verification after writing failed"; return 1; }
    log "backup $stamp written ($(du -h "$DIR/$db" | cut -f1) db, $(du -h "$DIR/$tar" | cut -f1) samples)"
    # retention: keep the newest $KEEP sets – reached only after a complete, verified backup
    ls -1 "$DIR"/honeybot-*.sha256 | sort -r | tail -n "+$((KEEP + 1))" | while read -r old; do
        s="$(echo "$old" | sed 's/.*honeybot-\(.*\)\.sha256/\1/')"
        discard "$s"
        log "pruned old backup $s"
    done
    return 0
}

# a set is valid only if it contains the DB dump and the samples, and all hashes match
check() {
    c="$DIR/honeybot-$1.sha256"
    [ -s "$c" ] || { log "ERROR: no checksum file for $1"; return 1; }
    grep -q "honeybot-db-$1\.dump" "$c" || { log "ERROR: backup $1 has no database dump"; return 1; }
    grep -q "honeybot-samples-$1\.tar\.gz" "$c" || { log "ERROR: backup $1 has no sample archive"; return 1; }
    (cd "$DIR" && sha256sum -c "honeybot-$1.sha256") || return 1
}

verify() {
    s="${1:-$(latest)}"
    [ -n "$s" ] || { log "no backups found"; exit 1; }
    check "$s" || { log "backup $s is NOT valid"; exit 1; }
    log "backup $s integrity OK"
}

restore() {
    s="${1:?usage: restore <stamp>  (see: list)}"
    verify "$s"
    log "restoring database from $s (existing objects are dropped first)"
    # shellcheck disable=SC2086
    pg_restore $DBARGS --clean --if-exists --no-owner "$DIR/honeybot-db-$s.dump"
    if [ -w "$SAMPLES" ]; then
        tar -xzf "$DIR/honeybot-samples-$s.tar.gz" -C "$SAMPLES" && log "samples restored"
    else
        log "sample volume is read-only here – samples not restored (mount it rw to restore them)"
    fi
    log "restore of $s complete – run 'docker compose up -d db-init' to re-apply database roles"
}

case "${1:-loop}" in
    loop)
        log "scheduled backups every ${INTERVAL_H}h, keeping $KEEP"
        sleep "$START_DELAY"                        # let the database settle after start-up
        while true; do
            if take; then
                wait_s=$((INTERVAL_H * 3600))
            else
                log "backup FAILED – retrying in ${RETRY_S}s"
                wait_s="$RETRY_S"
            fi
            [ "${BACKUP_LOOP_ONCE:-0}" = "1" ] && exit 0     # used by the tests
            sleep "$wait_s"
        done ;;
    once)    take || { log "backup FAILED"; exit 1; } ;;
    verify)  verify "${2:-}" ;;
    restore) restore "${2:-}" ;;
    list)    ls -1 "$DIR"/honeybot-*.sha256 2>/dev/null | sed 's/.*honeybot-\(.*\)\.sha256/\1/' | sort ;;
    *) echo "usage: $0 {loop|once|verify [stamp]|restore <stamp>|list}"; exit 1 ;;
esac
