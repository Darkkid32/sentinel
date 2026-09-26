#!/usr/bin/env bash
#
# scripts/staging_teardown.sh — stop the WS-A staging topology.
#
# Kills the PIDs recorded in /tmp/staging_pids/*.pid (no pkill sweeps,
# so nothing else on the host is touched), then sweeps the staging-exclusive
# loopback ports as a backstop for orphaned listeners whose pidfile went
# stale. PostgreSQL is stopped cleanly via pg_ctl; everything else gets
# SIGTERM then SIGKILL after a grace period.
#
# Data in /tmp (PG data dir, object store, secrets, certs) is LEFT IN PLACE so
# a later staging_topology.sh run can reuse it; pass --wipe to also delete it.
#
set -u

PIDDIR=/tmp/staging_pids
PGDATA=/tmp/staging_pgdata

log() { echo "[teardown] $*"; }

kill_pidfile() { # kill_pidfile <name>
    local pf="$PIDDIR/$1.pid"
    [ -f "$pf" ] || return 0
    local pid
    pid="$(cat "$pf" 2>/dev/null || true)"
    rm -f "$pf"
    [ -n "${pid:-}" ] || return 0
    kill -0 "$pid" 2>/dev/null || { log "$1: pid $pid already gone"; return 0; }
    log "$1: stopping pid $pid"
    kill "$pid" 2>/dev/null || true
    for _ in $(seq 1 50); do
        kill -0 "$pid" 2>/dev/null || break
        sleep 0.1
    done
    if kill -0 "$pid" 2>/dev/null; then
        log "$1: SIGKILL pid $pid"
        kill -9 "$pid" 2>/dev/null || true
    fi
}

# order: front door first, data plane last
for svc in backup_daemon caddy api_8551 api_8552 api_8553 browser_worker \
           test_target oast celery_worker control_worker beat garage redis; do
    kill_pidfile "$svc"
done

# postgres: clean shutdown via pg_ctl as the pgstaging user
if [ -f "$PIDDIR/postgres.pid" ]; then
    pgpid="$(cat "$PIDDIR/postgres.pid" 2>/dev/null || true)"
    rm -f "$PIDDIR/postgres.pid"
    if [ -n "${pgpid:-}" ] && kill -0 "$pgpid" 2>/dev/null; then
        log "postgres: pg_ctl stop (pid $pgpid)"
        su -s /bin/bash pgstaging -c \
            "LD_LIBRARY_PATH=/tmp/pgserver.libs:/tmp/pginstall/lib /tmp/pginstall/bin/pg_ctl -D $PGDATA -m fast stop" \
            >/dev/null 2>&1 || kill "$pgpid" 2>/dev/null || true
    else
        log "postgres: already gone"
    fi
fi

# Backstop for orphaned listeners: a pidfile can name an intermediate parent
# instead of the service itself when the start line forks an extra level
# (the recorded parent exits, the real service is reparented to PID 1, and
# the pidfile kill then misses it). After the targeted kills above, sweep
# every staging-exclusive loopback port and stop anything still listening.
# Nothing else on the host uses these ports.
sweep_staging_ports() {
    command -v ss >/dev/null 2>&1 || return 0
    local pids
    pids="$(ss -ltnp 2>/dev/null | awk '
        $4 ~ /^127\.0\.0\.1:(8543|8544|8545|855[1-9])$/ {
            while (match($0, /pid=[0-9]+/)) {
                print substr($0, RSTART+4, RLENGTH-4)
                $0 = substr($0, RSTART+RLENGTH)
            }
        }' | sort -u || true)"
    [ -n "${pids:-}" ] || return 0
    log "port sweep: stopping orphaned listeners on staging ports: $(echo $pids | tr '\n' ' ')"
    # shellcheck disable=SC2086
    kill $pids 2>/dev/null || true
    sleep 2
    local p
    for p in $pids; do
        kill -0 "$p" 2>/dev/null && kill -9 "$p" 2>/dev/null || true
    done
}

sweep_staging_ports

# Celery workers and beat hold no TCP ports, so the port sweep cannot see
# them. Their `-n` node names, the beat schedule path, and the backup
# daemon script name are staging-unique; kill any leftovers by pattern.
# Precise: nothing else on the host runs under these names.
for pat in "staging-scan-worker" "staging-control-worker" \
           "staging_beat_schedule.db" "staging_backup_daemon.sh"; do
    pkill -f "$pat" 2>/dev/null || true
done
sleep 2
for pat in "staging-scan-worker" "staging-control-worker" \
           "staging_beat_schedule.db" "staging_backup_daemon.sh"; do
    pkill -9 -f "$pat" 2>/dev/null || true
done

if [ "${1:-}" = "--wipe" ]; then
    log "--wipe: removing /tmp staging state"
    rm -rf /tmp/staging_pgdata /tmp/staging_s3data /tmp/staging_garage_meta \
           /tmp/staging_tls /tmp/staging_secrets.env /tmp/staging_redis.acl \
           /tmp/staging_redis_data /tmp/staging_api.env /tmp/staging_worker.env \
           /tmp/staging_control.env /tmp/staging_beat.env /tmp/staging_beat_schedule.db \
           /tmp/staging_Caddyfile \
           /tmp/staging_garage.toml /tmp/staging_oast.db /tmp/staging_pids \
           /tmp/staging_logs /tmp/staging_logs_pg /tmp/staging_topology.json \
           /tmp/e2e_scan_id.txt
    log "wipe complete (binaries in /tmp/pginstall kept; postgres user kept)"
fi

log "teardown complete"
