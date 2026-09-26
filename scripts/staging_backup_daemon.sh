#!/usr/bin/env bash
#
# scripts/staging_backup_daemon.sh — staging backup scheduler.
#
# Proves the backup control against real staging infrastructure:
#   immediate pg_dump of sentinel_staging, then one every 120s,
#   each uploaded as a timestamped object to the sentinel-backups bucket
#   (Garage S3) using a backup-scoped S3 key (NOT the root key).
#
# Usage:
#   scripts/staging_backup_daemon.sh install   # (re)start the daemon
#   scripts/staging_backup_daemon.sh run-loop  # internal: the daemon body
#   scripts/staging_backup_daemon.sh stop      # stop the daemon
#
# pidfile: /tmp/staging_pids/backup_daemon.pid   log: /tmp/staging_logs/backup_daemon.log
#
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VENV="$ROOT/.venv"
PIDFILE=/tmp/staging_pids/backup_daemon.pid
LOG=/tmp/staging_logs/backup_daemon.log
INTERVAL=120

cmd="${1:-install}"

log() { echo "[$(date -u +%FT%TZ)] $*" >>"$LOG"; }

run_loop() {
    [ -f /tmp/staging_secrets.env ] || { log "FATAL: no secrets file"; exit 1; }
    # shellcheck disable=SC1091
    . /tmp/staging_secrets.env
    export LD_LIBRARY_PATH="/tmp/pgserver.libs:/tmp/pginstall/lib:${LD_LIBRARY_PATH:-}"
    export PGPASSWORD="$PG_APP_PASSWORD"
    log "backup daemon started (interval ${INTERVAL}s, bucket sentinel-backups)"
    while true; do
        ts="$(date -u +%Y%m%dT%H%M%SZ)"
        dump="/tmp/staging_backup_${ts}.sql"
        key="sentinel_staging_${ts}.sql"
        if /tmp/pginstall/bin/pg_dump -h 127.0.0.1 -p 8554 -U sentinel_app \
                sentinel_staging >"$dump" 2>>"$LOG"; then
            S3_EP="http://127.0.0.1:8556" S3_BK="$S3_BACKUP_KEY" S3_BS="$S3_BACKUP_SECRET" \
            DUMP="$dump" S3_KEY="$key" \
            "$VENV/bin/python" - >>"$LOG" 2>&1 <<'PYEOF'
import os, boto3
s3 = boto3.client("s3", endpoint_url=os.environ["S3_EP"],
                  aws_access_key_id=os.environ["S3_BK"],
                  aws_secret_access_key=os.environ["S3_BS"],
                  region_name="garage")
with open(os.environ["DUMP"], "rb") as f:
    s3.put_object(Bucket="sentinel-backups", Key=os.environ["S3_KEY"], Body=f.read())
print(f"uploaded backups/{os.environ['S3_KEY']}")
PYEOF
            log "backup ok: $key ($(stat -c%s "$dump") bytes)"
        else
            log "backup FAILED: pg_dump exit $?"
        fi
        rm -f "$dump"
        sleep "$INTERVAL"
    done
}

case "$cmd" in
    install)
        mkdir -p /tmp/staging_pids /tmp/staging_logs
        if [ -f "$PIDFILE" ] && kill -0 "$(cat "$PIDFILE")" 2>/dev/null; then
            echo "backup daemon already running (pid $(cat "$PIDFILE"))"
            exit 0
        fi
        nohup "$0" run-loop >>"$LOG" 2>&1 &
        echo $! > "$PIDFILE"
        echo "backup daemon started (pid $(cat "$PIDFILE"), log $LOG)"
        ;;
    run-loop) run_loop ;;
    stop)
        if [ -f "$PIDFILE" ]; then
            kill "$(cat "$PIDFILE")" 2>/dev/null || true
            rm -f "$PIDFILE"
            echo "backup daemon stopped"
        else
            echo "backup daemon not running"
        fi
        ;;
    *) echo "usage: $0 {install|run-loop|stop}" >&2; exit 1 ;;
esac
