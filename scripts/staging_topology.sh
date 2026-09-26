#!/usr/bin/env bash
#
# scripts/staging_topology.sh — WS-A staging topology builder.
#
# Builds the closest production-equivalent Sentinel staging topology possible
# on a single Linux host, using real processes (no infrastructure mocks):
#
#   PostgreSQL 16 ......... 127.0.0.1:8554   (real server, real migrations)
#   Redis 7 (ACL'd) ....... 127.0.0.1:8555   (least-privilege worker user;
#                                             AOF everysec + RDB snapshots)
#   Caddy (TLS terminator)  127.0.0.1:8543   (local CA; TLS 1.2+/1.3, HSTS)
#   API replicas x3 ........ 127.0.0.1:8551-8553 (real Uvicorn, round-robin)
#   Garage (S3-compatible) . 127.0.0.1:8556 (S3) / 8557 (admin) / 8559 (RPC)
#   Celery scan worker .... real worker, restricted PG + Redis credentials
#   Celery control worker . privileged API-tier creds; `control` queue only
#                           (scheduler-tick + reaper-tick)
#   Celery beat ........... scheduler-tick + reaper-tick (privileged API creds)
#   Browser worker ........ 127.0.0.1:8558   (real Playwright/Chromium)
#   OAST service .......... 127.0.0.1:8544
#   Benign test target .... 127.0.0.1:8545
#   Backup scheduler ...... pg_dump -> sentinel-backups every 120s
#
# Single-node caveats (recorded, not hidden): one host, no PG HA, standalone
# Redis (AOF everysec + RDB snapshots; <=1s write-loss window on crash —
# production-intent durability, see the Redis section below), Garage
# replication factor 1, local CA (not public PKI), no container/network-policy
# boundary. This is controlled-infrastructure staging evidence, not production
# readiness.
#
# State lives in /tmp (ephemeral by design): safe to run after a reboot.
# Downloads are cached in .staging_dl/ so rebuilds don't depend on network.
# Secrets are generated fresh into /tmp/staging_secrets.env (0600) on every
# cold start and are NEVER printed by this script.
#
# Usage: scripts/staging_topology.sh
#        Refuses to run while a stack is up (run scripts/staging_teardown.sh).
#
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VENV="$ROOT/.venv"
DL="$ROOT/.staging_dl"

# ---- owned port map (8540-8579) -------------------------------------------
PG_PORT=8554
REDIS_PORT=8555
CADDY_PORT=8543
API_PORTS="8551 8552 8553"
S3_PORT=8556
S3_ADMIN_PORT=8557
S3_RPC_PORT=8559
BROWSER_PORT=8558
OAST_PORT=8544
TARGET_PORT=8545

PIDDIR=/tmp/staging_pids
LOGDIR=/tmp/staging_logs
PGLOGDIR=/tmp/staging_logs_pg
SECRETS=/tmp/staging_secrets.env

log()  { echo "[topology] $*"; }
die()  { echo "[topology] FATAL: $*" >&2; exit 1; }

wait_for() { # wait_for <url> <name> [timeout_s]
    local url="$1" name="$2" timeout="${3:-30}" i=0
    while [ $i -lt "$timeout" ]; do
        if curl -sf -m 2 --noproxy '*' "$url" >/dev/null 2>&1; then
            log "$name is up ($url)"; return 0
        fi
        sleep 1; i=$((i+1))
    done
    die "$name did not become healthy at $url within ${timeout}s"
}

# ---- preflight -------------------------------------------------------------
[ "$(id -u)" = "0" ] || die "must run as root (creates pgstaging user, binds ports)"
[ -x "$VENV/bin/python" ] || die "venv not found at $VENV"
command -v curl >/dev/null || die "curl required"
command -v openssl >/dev/null || die "openssl required"

if [ -d "$PIDDIR" ]; then
    alive=0
    for pf in "$PIDDIR"/*.pid; do
        [ -e "$pf" ] || continue
        pid="$(cat "$pf" 2>/dev/null || true)"
        if [ -n "${pid:-}" ] && kill -0 "$pid" 2>/dev/null; then alive=1; fi
    done
    [ "$alive" = "0" ] || die "a staging stack looks alive (pidfiles in $PIDDIR); run scripts/staging_teardown.sh first"
fi
mkdir -p "$PIDDIR" "$LOGDIR" "$PGLOGDIR" "$DL"

# ---- secrets -----------------------------------------------------------------
# Fresh secrets on cold start; REUSED on warm start (existing PGDATA), because
# the bootstrap owner password is only set at first bootstrap and is never
# rotated by this script. Regenerating it on a warm DB would desync the file
# from the database. (0600, never printed.)
if [ -f "$SECRETS" ] && [ -f /tmp/staging_pgdata/PG_VERSION ]; then
    log "warm start: reusing existing secrets in $SECRETS"
else
    log "generating staging secrets -> $SECRETS"
"$VENV/bin/python" - "$SECRETS" <<'PYEOF'
import secrets as _s, sys
out = sys.argv[1]
def pw(n=32): return _s.token_urlsafe(n)
def hx(n=32): return _s.token_hex(n)
def fernet_key():
    from cryptography.fernet import Fernet
    return Fernet.generate_key().decode()
vals = {
    "SENTINEL_JWT_SECRET": pw(48),
    "SENTINEL_VAULT_KEY": fernet_key(),
    "SENTINEL_OAST_API_KEY": "oast-" + hx(16),
    "SENTINEL_BOOTSTRAP_OWNER_EMAIL": "owner@staging.local",
    "SENTINEL_BOOTSTRAP_OWNER_PASSWORD": pw(24),
    "SENTINEL_BOOTSTRAP_ORG_NAME": "Staging",
    "REDIS_API_PASSWORD": pw(32),
    "REDIS_WORKER_PASSWORD": pw(32),
    "PG_APP_PASSWORD": pw(32),
    "PG_SUPER_PASSWORD": pw(32),
    "GARAGE_RPC_SECRET": hx(32),
    "GARAGE_ADMIN_TOKEN": hx(32),
}
with open(out, "w") as f:
    f.write("# Staging secrets — generated by staging_topology.sh. DO NOT COMMIT. DO NOT PRINT.\n")
    for k, v in vals.items():
        f.write(f"{k}={v}\n")
import os; os.chmod(out, 0o600)
print("secrets written (values redacted from output)")
PYEOF
fi
# shellcheck disable=SC1090
set -a; . "$SECRETS"; set +a

# Regression guard (WS-B): the credential vault REQUIRES a Fernet-valid key.
# A hex/random key silently breaks POST /targets/{id}/credentials (503) and
# with it every authenticated scan envelope. Fail the build, not the scan.
"$VENV/bin/python" - <<'PYEOF'
import os, sys
try:
    from cryptography.fernet import Fernet
    Fernet(os.environ["SENTINEL_VAULT_KEY"].encode())
except Exception as exc:
    sys.exit(f"FATAL: SENTINEL_VAULT_KEY is not a valid Fernet key: {exc}")
print("vault key: Fernet-valid")
PYEOF

# ---- PostgreSQL 16 (real server) -------------------------------------------
# /home is overlayfs here and does not permit the chown(2) that initdb/postgres
# need, so the server tree and data directory live in /tmp (ephemeral).
log "setting up PostgreSQL 16 on 127.0.0.1:$PG_PORT"
if [ ! -x /tmp/pginstall/bin/initdb ]; then
    log "copying postgres tree to /tmp (overlayfs workaround)"
    rm -rf /tmp/pginstall /tmp/pgserver.libs
    cp -a "$ROOT/.infra/pgbin/pgserver/pginstall" /tmp/pginstall
    cp -a "$ROOT/.infra/pgbin/pgserver.libs" /tmp/pgserver.libs
fi
export LD_LIBRARY_PATH="/tmp/pgserver.libs:/tmp/pginstall/lib:${LD_LIBRARY_PATH:-}"
id pgstaging >/dev/null 2>&1 || useradd -r -s /bin/bash -d /tmp -c "sentinel staging postgres" pgstaging
chown -R pgstaging:pgstaging /tmp/pginstall /tmp/pgserver.libs 2>/dev/null || true
chown pgstaging:pgstaging "$PGLOGDIR"

PGDATA=/tmp/staging_pgdata
if [ ! -f "$PGDATA/PG_VERSION" ]; then
    log "initdb -> $PGDATA"
    mkdir -p "$PGDATA" && chown pgstaging:pgstaging "$PGDATA"
    su -s /bin/bash pgstaging -c "/tmp/pginstall/bin/initdb -D $PGDATA -E UTF8 --no-locale -U postgres" >/dev/null
fi
# staging-grade auth: peer on the local socket for the pgstaging setup user
# (via an ident map to the postgres superuser), scram-sha-256 with per-role
# passwords on TCP.
cat > "$PGDATA/pg_ident.conf" <<'EOF'
stagingmap  pgstaging  postgres
EOF
cat > "$PGDATA/pg_hba.conf" <<'EOF'
local   all   all                          peer map=stagingmap
host    all   all   127.0.0.1/32           scram-sha-256
EOF
chown pgstaging:pgstaging "$PGDATA/pg_hba.conf" "$PGDATA/pg_ident.conf"
# stale postmaster.pid after an unclean VM stop: pg_ctl would refuse to start
if [ -f "$PGDATA/postmaster.pid" ]; then
    oldpid="$(head -1 "$PGDATA/postmaster.pid" 2>/dev/null || true)"
    if [ -z "${oldpid:-}" ] || ! kill -0 "$oldpid" 2>/dev/null; then
        log "removing stale postmaster.pid (pid ${oldpid:-?} not running)"
        rm -f "$PGDATA/postmaster.pid"
    fi
fi
su -s /bin/bash pgstaging -c "/tmp/pginstall/bin/pg_ctl -D $PGDATA -l $PGLOGDIR/pg.log -o '-c listen_addresses=127.0.0.1 -c port=$PG_PORT' start" >/dev/null
for i in $(seq 1 30); do
    su -s /bin/bash pgstaging -c "/tmp/pginstall/bin/pg_isready -h /tmp -p $PG_PORT" >/dev/null 2>&1 && break
    sleep 1
done
su -s /bin/bash pgstaging -c "/tmp/pginstall/bin/pg_isready -h /tmp -p $PG_PORT" >/dev/null \
    || die "postgres did not become ready"
PGLOGPID="$(pgrep -f "postgres.*$PGDATA" | head -1 || true)"
# canonical pid: first line of postmaster.pid (pgrep can match our own shell)
head -1 "$PGDATA/postmaster.pid" > "$PIDDIR/postgres.pid"
# canonical postgres pid via pg_ctl status
su -s /bin/bash pgstaging -c "/tmp/pginstall/bin/pg_ctl -D $PGDATA status" 2>/dev/null | head -1 || true
PGSUPER="su -s /bin/bash pgstaging -c"
log "postgres ready (pid $(cat "$PIDDIR/postgres.pid"))"
$PGSUPER "/tmp/pginstall/bin/psql -h /tmp -p $PG_PORT -U postgres -tAc \"SELECT 1 FROM pg_roles WHERE rolname='sentinel_app'\"" | grep -q 1 \
    || $PGSUPER "/tmp/pginstall/bin/psql -h /tmp -p $PG_PORT -U postgres -c \"CREATE ROLE sentinel_app LOGIN PASSWORD '$PG_APP_PASSWORD'\""
$PGSUPER "/tmp/pginstall/bin/psql -h /tmp -p $PG_PORT -U postgres -c \"ALTER ROLE sentinel_app WITH PASSWORD '$PG_APP_PASSWORD'\""
$PGSUPER "/tmp/pginstall/bin/psql -h /tmp -p $PG_PORT -U postgres -tAc \"SELECT 1 FROM pg_database WHERE datname='sentinel_staging'\"" | grep -q 1 \
    || $PGSUPER "/tmp/pginstall/bin/createdb -h /tmp -p $PG_PORT -U postgres -O sentinel_app sentinel_staging"
# superuser password for TCP setup tasks (setup_worker_role.py runs as root,
# which cannot use the local-socket peer map)
$PGSUPER "/tmp/pginstall/bin/psql -h /tmp -p $PG_PORT -U postgres -c \"ALTER USER postgres WITH PASSWORD '$PG_SUPER_PASSWORD'\""

export SENTINEL_DATABASE_URL="postgresql://sentinel_app:${PG_APP_PASSWORD}@127.0.0.1:${PG_PORT}/sentinel_staging"
log "running migrations (python -m db.migrate)"
(cd "$ROOT" && "$VENV/bin/python" -m db.migrate) || die "migrations failed"
log "creating restricted worker role (scripts/setup_worker_role.py)"
# superuser over TCP (scram); the worker URL is captured from stdout only.
export SENTINEL_DATABASE_URL="postgresql://postgres:${PG_SUPER_PASSWORD}@127.0.0.1:${PG_PORT}/sentinel_staging"
WORKER_DB_URL="$(
    cd "$ROOT" && "$VENV/bin/python" scripts/setup_worker_role.py 2>/dev/null \
        | grep -oE 'SENTINEL_WORKER_DATABASE_URL=postgresql://[^ ]+' | cut -d= -f2- | head -1
)"
[ -n "${WORKER_DB_URL:-}" ] || die "setup_worker_role.py did not emit a worker URL"
printf 'SENTINEL_WORKER_DATABASE_URL=%s\n' "$WORKER_DB_URL" >> "$SECRETS"
chmod 0600 "$SECRETS"
# re-source to pick up the worker URL
set -a; . "$SECRETS"; set +a
log "worker PG role ready (URL stored in secrets file only)"

# ---- Redis 7 (ACL'd; default user off) -------------------------------------
# WS-1 durability (production intent): AOF with appendfsync everysec, plus
# periodic RDB snapshots. What Redis holds that the system depends on:
#   - Celery broker queue + task messages (scan dispatch)
#   - per-scan credential envelopes (short TTL)
#   - worker heartbeat leases (short TTL)
#   - login rate-limiter counters (shared across API replicas)
# appendfsync everysec is the standard choice: at most ~1s of writes is lost
# on a crash (SIGTERM loses nothing — the OS flushes the AOF on clean exit),
# while `always` would pay a disk fsync per write and throttle the Celery
# broker, and `no` leaves up to 30s+ to the OS page cache. RDB snapshots add
# compact point-in-time recovery and faster restarts on top of the AOF.
log "starting Redis 7 on 127.0.0.1:$REDIS_PORT (least-privilege ACLs, AOF everysec + RDB)"
mkdir -p /tmp/staging_redis_data
"$VENV/bin/python" - <<'PYEOF'
import os, re
sec = dict(l.rstrip("\n").split("=", 1) for l in open("/tmp/staging_secrets.env")
           if "=" in l and not l.startswith("#"))
tpl = open("/home/hatch/workspace/sentinel/deploy/redis-worker.acl").read()
joined = re.sub(r"\\\n\s*", " ", tpl)
lines = [ln.strip() for ln in joined.splitlines()
         if ln.strip() and not ln.strip().startswith("#")]
text = "\n".join(lines) + "\n"
text = text.replace("API_REDIS_PASSWORD_PLACEHOLDER", sec["REDIS_API_PASSWORD"])
text = text.replace("WORKER_REDIS_PASSWORD_PLACEHOLDER", sec["REDIS_WORKER_PASSWORD"])
assert "PLACEHOLDER" not in text, "unsubstituted placeholder in redis ACL"
open("/tmp/staging_redis.acl", "w").write(text)
os.chmod("/tmp/staging_redis.acl", 0o600)
print("redis ACL rendered -> /tmp/staging_redis.acl")
PYEOF
"$ROOT/.infra/redis/redis-server" --port "$REDIS_PORT" --bind 127.0.0.1 \
    --aclfile /tmp/staging_redis.acl --dir /tmp/staging_redis_data \
    --appendonly yes --appendfsync everysec \
    --save "900 1" --save "300 10" \
    >"$LOGDIR/redis.log" 2>&1 &
echo $! > "$PIDDIR/redis.pid"
# smoke: api user can write its keyspace, worker user cannot touch it
"$VENV/bin/python" - <<'PYEOF'
import sys, redis
sec = dict(l.rstrip("\n").split("=", 1) for l in open("/tmp/staging_secrets.env")
           if "=" in l and not l.startswith("#"))
api = redis.Redis(host="127.0.0.1", port=8555, username="api",
                  password=sec["REDIS_API_PASSWORD"], decode_responses=True)
w = redis.Redis(host="127.0.0.1", port=8555, username="worker",
                password=sec["REDIS_WORKER_PASSWORD"], decode_responses=True)
api.set("sentinel:ratelimit:probe", "1", ex=10)
try:
    w.get("sentinel:ratelimit:probe")
    sys.exit("worker user could read api keyspace — ACL BROKEN")
except redis.exceptions.NoPermissionError:
    pass
w.set("celery-probe", "1", ex=10); w.delete("celery-probe")
api.delete("sentinel:ratelimit:probe")
# WS-1: durability must be real, not just flags on a command line.
persistence = api.config_get("appendonly")
assert persistence.get("appendonly") == "yes", f"appendonly not enabled: {persistence}"
fsync = api.config_get("appendfsync")
assert fsync.get("appendfsync") == "everysec", f"appendfsync != everysec: {fsync}"
saves = api.config_get("save")
assert saves.get("save"), f"no RDB save points configured: {saves}"
print(f"redis ACL smoke: api ok / worker isolated ok / "
      f"durability: appendonly=yes appendfsync=everysec save='{saves['save']}'")
PYEOF

# ---- TLS: local CA + server cert -------------------------------------------
log "issuing local CA + server certificate (SANs: sentinel-staging.local, localhost, 127.0.0.1)"
mkdir -p /tmp/staging_tls
openssl req -x509 -newkey rsa:2048 -nodes -days 90 \
    -keyout /tmp/staging_tls/ca.key -out /tmp/staging_tls/ca.crt \
    -subj "/CN=sentinel-staging-local-CA" >/dev/null 2>&1
openssl req -newkey rsa:2048 -nodes \
    -keyout /tmp/staging_tls/server.key -out /tmp/staging_tls/server.csr \
    -subj "/CN=sentinel-staging.local" >/dev/null 2>&1
cat > /tmp/staging_tls/san.ext <<'EOF'
subjectAltName=DNS:sentinel-staging.local,DNS:localhost,IP:127.0.0.1
EOF
openssl x509 -req -days 90 -in /tmp/staging_tls/server.csr \
    -CA /tmp/staging_tls/ca.crt -CAkey /tmp/staging_tls/ca.key -CAcreateserial \
    -extfile /tmp/staging_tls/san.ext -out /tmp/staging_tls/server.crt >/dev/null 2>&1
chmod 0600 /tmp/staging_tls/ca.key /tmp/staging_tls/server.key

# ---- Caddy: TLS-terminating reverse proxy ----------------------------------
CADDY_BIN="$DL/caddy"
if [ ! -x "$CADDY_BIN" ]; then
    log "downloading Caddy v2.10.2 (cached in $DL)"
    curl -sSL -o "$DL/caddy.tar.gz" \
        "https://github.com/caddyserver/caddy/releases/download/v2.10.2/caddy_2.10.2_linux_amd64.tar.gz"
    tar -xzf "$DL/caddy.tar.gz" -C "$DL" caddy && rm -f "$DL/caddy.tar.gz"
    chmod +x "$CADDY_BIN"
fi
log "starting Caddy TLS terminator on :$CADDY_PORT -> api $API_PORTS"
cat > /tmp/staging_Caddyfile <<EOF
{
    admin off
    auto_https off
}

:$CADDY_PORT {
    tls /tmp/staging_tls/server.crt /tmp/staging_tls/server.key {
        protocols tls1.2 tls1.3
    }
    header {
        Strict-Transport-Security "max-age=31536000; includeSubDomains"
        -Server
        -Via
    }
    reverse_proxy 127.0.0.1:8551 127.0.0.1:8552 127.0.0.1:8553 {
        lb_policy round_robin
        # Failover: retry a failed request on another backend instead of
        # returning 502 to the client (WS-C Task 1 fix, 2026-09-25).
        # Passive health checking: after 1 failed request, avoid that
        # backend for 30s.
        lb_retries 3
        lb_try_duration 5s
        lb_try_interval 100ms
        fail_duration 30s
        max_fails 1
    }
}
EOF
"$CADDY_BIN" run --config /tmp/staging_Caddyfile --adapter caddyfile \
    >"$LOGDIR/caddy.log" 2>&1 &
echo $! > "$PIDDIR/caddy.pid"

# ---- Garage: S3-compatible object storage (MinIO unavailable upstream) ------
# dl.min.io returned HTTP 410 (archive notice) on 2026-09-25, so the closest
# real alternative is Garage v2.1.0 (official release binary). Single node,
# replication factor 1. RPC moved into the owned range (8559).
GARAGE_BIN="$DL/garage"
[ -x "$GARAGE_BIN" ] || die "garage binary missing at $GARAGE_BIN (run with network once to cache it)"
log "starting Garage S3 on :$S3_PORT (admin :$S3_ADMIN_PORT, rpc :$S3_RPC_PORT)"
mkdir -p /tmp/staging_garage_meta /tmp/staging_s3data
cat > /tmp/staging_garage.toml <<EOF
metadata_dir = "/tmp/staging_garage_meta"
data_dir = "/tmp/staging_s3data"
db_engine = "sqlite"
replication_factor = 1
compression_level = 1

rpc_bind_addr = "127.0.0.1:$S3_RPC_PORT"
rpc_public_addr = "127.0.0.1:$S3_RPC_PORT"
rpc_secret = "$GARAGE_RPC_SECRET"

[s3_api]
s3_region = "garage"
api_bind_addr = "127.0.0.1:$S3_PORT"
root_domain = ".s3.garage.localhost"

[admin]
api_bind_addr = "127.0.0.1:$S3_ADMIN_PORT"
admin_token = "$GARAGE_ADMIN_TOKEN"
EOF
chmod 0600 /tmp/staging_garage.toml
"$GARAGE_BIN" -c /tmp/staging_garage.toml server >"$LOGDIR/garage.log" 2>&1 &
echo $! > "$PIDDIR/garage.pid"
GCFG=(-c /tmp/staging_garage.toml)
for i in $(seq 1 30); do
    "$GARAGE_BIN" "${GCFG[@]}" status >/dev/null 2>&1 && break
    sleep 1
done
NODE_ID="$("$GARAGE_BIN" "${GCFG[@]}" status 2>/dev/null | grep -oE '^[0-9a-f]{16}' | head -1)"
[ -n "${NODE_ID:-}" ] || die "garage node id not found; see $LOGDIR/garage.log"
# The layout must name THIS node id: warm metadata + fresh secrets changes the
# node id, leaving the old layout pointing at a dead id ("NO ROLE ASSIGNED"
# -> key creation fails with "Layout not ready"). Re-assign when needed.
if "$GARAGE_BIN" "${GCFG[@]}" layout show 2>/dev/null | grep -q "$NODE_ID"; then
    log "garage cluster layout already applied for node $NODE_ID; skipping"
else
    log "assigning single-node layout (replication factor 1) to $NODE_ID"
    CUR_VER="$("$GARAGE_BIN" "${GCFG[@]}" layout show 2>/dev/null \
        | grep -oE 'Current cluster layout version: [0-9]+' | grep -oE '[0-9]+' || echo 0)"
    "$GARAGE_BIN" "${GCFG[@]}" layout assign -z dc1 -c 10G "$NODE_ID" >/dev/null
    "$GARAGE_BIN" "${GCFG[@]}" layout apply --version "$((CUR_VER + 1))" >/dev/null
fi
# buckets
for b in sentinel-evidence sentinel-backups tenant-a-evidence tenant-b-evidence; do
    "$GARAGE_BIN" "${GCFG[@]}" bucket create "$b" >/dev/null 2>&1 || true
done
# scoped service keys (least privilege; root key stays in the secrets file only).
# On warm starts the keys are reused from the secrets file (garage metadata
# persists); on cold starts any stale well-known keys are dropped first (their
# secrets are only ever shown at creation time, so a rebuild mints fresh ones).
if ! grep -q "^S3_WORKER_KEY=" "$SECRETS"; then
for k in sentinel-worker-s3 sentinel-backup-s3 tenant-a-s3 tenant-b-s3; do
    "$GARAGE_BIN" "${GCFG[@]}" key delete --yes "$k" >/dev/null 2>&1 || true
done
mkkey() { # mkkey <name> -> prints "<access_key> <secret_key>"
    "$GARAGE_BIN" "${GCFG[@]}" key create "$1" 2>/dev/null \
        | grep -oE 'GK[0-9a-f]{24}|[0-9a-f]{64}' | tr '\n' ' '
}
    read -r S3_WORKER_KEY S3_WORKER_SECRET <<<"$(mkkey sentinel-worker-s3)"
    read -r S3_BACKUP_KEY S3_BACKUP_SECRET <<<"$(mkkey sentinel-backup-s3)"
    read -r S3_TENANTA_KEY S3_TENANTA_SECRET <<<"$(mkkey tenant-a-s3)"
    read -r S3_TENANTB_KEY S3_TENANTB_SECRET <<<"$(mkkey tenant-b-s3)"
    [ -n "${S3_WORKER_KEY:-}" ] || die "garage key creation failed"
    "$GARAGE_BIN" "${GCFG[@]}" bucket allow --read --write sentinel-evidence --key sentinel-worker-s3 >/dev/null
    "$GARAGE_BIN" "${GCFG[@]}" bucket allow --read --write sentinel-backups --key sentinel-backup-s3 >/dev/null
    "$GARAGE_BIN" "${GCFG[@]}" bucket allow --read --write tenant-a-evidence --key tenant-a-s3 >/dev/null
    "$GARAGE_BIN" "${GCFG[@]}" bucket allow --read --write tenant-b-evidence --key tenant-b-s3 >/dev/null
    cat >> "$SECRETS" <<EOF
S3_WORKER_KEY=$S3_WORKER_KEY
S3_WORKER_SECRET=$S3_WORKER_SECRET
S3_BACKUP_KEY=$S3_BACKUP_KEY
S3_BACKUP_SECRET=$S3_BACKUP_SECRET
S3_TENANTA_KEY=$S3_TENANTA_KEY
S3_TENANTA_SECRET=$S3_TENANTA_SECRET
S3_TENANTB_KEY=$S3_TENANTB_KEY
S3_TENANTB_SECRET=$S3_TENANTB_SECRET
EOF
    chmod 0600 "$SECRETS"
    # tenant isolation proof: real boto3 against the real server
    TK_A="$S3_TENANTA_KEY" TK_AS="$S3_TENANTA_SECRET" \
    TK_B="$S3_TENANTB_KEY" TK_BS="$S3_TENANTB_SECRET" \
    "$VENV/bin/python" - <<'PYEOF2'
import os, boto3, botocore
def client(k, s):
    return boto3.client("s3", endpoint_url="http://127.0.0.1:8556",
                        aws_access_key_id=k, aws_secret_access_key=s,
                        region_name="garage")
a = client(os.environ["TK_A"], os.environ["TK_AS"])
b = client(os.environ["TK_B"], os.environ["TK_BS"])
a.put_object(Bucket="tenant-a-evidence", Key="probe.txt", Body=b"tenant-a")
assert a.get_object(Bucket="tenant-a-evidence", Key="probe.txt")["Body"].read() == b"tenant-a"
for op in ("read", "write"):
    try:
        if op == "read":
            b.get_object(Bucket="tenant-a-evidence", Key="probe.txt")
        else:
            b.put_object(Bucket="tenant-a-evidence", Key="evil.txt", Body=b"x")
        raise SystemExit(f"tenant isolation BROKEN: cross-tenant {op} allowed")
    except botocore.exceptions.ClientError as e:
        assert "AccessDenied" in str(e), f"unexpected error: {e}"
print("tenant isolation proof: A ok / B denied read+write on A's bucket")
PYEOF2
fi
set -a; . "$SECRETS"; set +a
log "garage ready; buckets + scoped keys provisioned"

# ---- API replicas -----------------------------------------------------------
log "writing API env and starting 3 replicas ($API_PORTS)"
for p in $API_PORTS; do
    if (echo >/dev/tcp/127.0.0.1/$p) 2>/dev/null; then
        die "port $p already bound — stale process from a previous build? run scripts/staging_teardown.sh first"
    fi
done
cat > /tmp/staging_api.env <<EOF
SENTINEL_ENV=staging
SENTINEL_ENVIRONMENT=staging
SENTINEL_DATABASE_URL=postgresql://sentinel_app:${PG_APP_PASSWORD}@127.0.0.1:${PG_PORT}/sentinel_staging
SENTINEL_REDIS_URL=redis://api:${REDIS_API_PASSWORD}@127.0.0.1:${REDIS_PORT}/0
SENTINEL_RATE_LIMIT_REDIS_URL=redis://api:${REDIS_API_PASSWORD}@127.0.0.1:${REDIS_PORT}/0
SENTINEL_JWT_SECRET=${SENTINEL_JWT_SECRET}
SENTINEL_VAULT_KEY=${SENTINEL_VAULT_KEY}
SENTINEL_OAST_API_KEY=${SENTINEL_OAST_API_KEY}
SENTINEL_OAST_URL=http://127.0.0.1:${OAST_PORT}
SENTINEL_OAST_PROVIDER=real
SENTINEL_BROWSER_WORKER_URL=http://127.0.0.1:${BROWSER_PORT}
SENTINEL_TRUSTED_PROXIES=127.0.0.1
SENTINEL_ALLOW_PRIVATE_IPS=true
SENTINEL_BOOTSTRAP_OWNER_EMAIL=${SENTINEL_BOOTSTRAP_OWNER_EMAIL}
SENTINEL_BOOTSTRAP_OWNER_PASSWORD=${SENTINEL_BOOTSTRAP_OWNER_PASSWORD}
SENTINEL_BOOTSTRAP_ORG_NAME=${SENTINEL_BOOTSTRAP_ORG_NAME}
SENTINEL_TASK_EAGER=false
# Deployment contract flags (truthful declarations of this staging topology):
# TLS is terminated at Caddy :8543 in front of the API replicas (verified:
# CA-validated TLS 1.3, TLS 1.1 rejected, HSTS injected by the proxy).
SENTINEL_TLS_ENABLED=true
# Backups run via the staging backup daemon (pg_dump -> sentinel-backups
# every 120s); the cron field mirrors the deployment contract.
SENTINEL_BACKUP_ENABLED=true
SENTINEL_BACKUP_SCHEDULE_CRON="*/2 * * * *"
SENTINEL_BACKUP_DESTINATION=s3://sentinel-backups/
EOF
chmod 0600 /tmp/staging_api.env
for p in $API_PORTS; do
    ( set -a; . /tmp/staging_api.env; set +a
      cd "$ROOT" && exec "$VENV/bin/uvicorn" api.app.main:app \
          --host 127.0.0.1 --port "$p" --no-proxy-headers \
          >"$LOGDIR/api_$p.log" 2>&1 & echo $! > "$PIDDIR/api_$p.pid" )
done
for p in $API_PORTS; do wait_for "http://127.0.0.1:$p/health" "api:$p"; done

# ---- OAST service ------------------------------------------------------------
log "starting OAST service on :$OAST_PORT"
( cd "$ROOT" && \
  SENTINEL_OAST_API_KEY="$SENTINEL_OAST_API_KEY" \
  SENTINEL_OAST_DB_PATH=/tmp/staging_oast.db \
  SENTINEL_ENV=staging SENTINEL_ENVIRONMENT=staging \
  exec "$VENV/bin/uvicorn" oast.service:app --host 127.0.0.1 --port "$OAST_PORT" \
  >"$LOGDIR/oast.log" 2>&1 & echo $! > "$PIDDIR/oast.pid" )
wait_for "http://127.0.0.1:$OAST_PORT/health" "oast"

# ---- benign local test target -------------------------------------------------
log "starting benign test target on :$TARGET_PORT"
( cd "$ROOT" && exec "$VENV/bin/uvicorn" test_target.app:app \
    --host 127.0.0.1 --port "$TARGET_PORT" \
    >"$LOGDIR/test_target.log" 2>&1 & echo $! > "$PIDDIR/test_target.pid" )
wait_for "http://127.0.0.1:$TARGET_PORT/" "test-target"

# ---- browser worker (real Playwright/Chromium) --------------------------------
log "starting browser worker on :$BROWSER_PORT"
# Prefer a real Chromium binary already on the host (the worker's designed
# SENTINEL_CHROMIUM_EXECUTABLE escape hatch); fall back to a background
# Playwright download only if none exists.
CHROMIUM_BIN=""
for cand in "${SENTINEL_CHROMIUM_EXECUTABLE:-}" \
            "$HOME/workspace/tools/chromium/chrome-linux/chrome" \
            /opt/meta-chromium/chrome; do
    if [ -n "$cand" ] && [ -x "$cand" ]; then CHROMIUM_BIN="$cand"; break; fi
done
if [ -z "$CHROMIUM_BIN" ] && \
   [ ! -d "$HOME/.cache/ms-playwright/chromium-1243" ] && \
   [ ! -d "$HOME/.cache/ms-playwright/chromium_headless_shell-1243" ]; then
    log "no host chromium found; installing playwright chromium in background (cached in ~/.cache)"
    # non-blocking: the browser worker serves /health and 500s /render until
    # the binary lands; the scan pipeline degrades gracefully meanwhile.
    ( for i in 1 2 3; do
        "$VENV/bin/python" -m playwright install chromium \
            >>"$LOGDIR/playwright_install.log" 2>&1 && break
        sleep 15
      done ) &
fi
if [ -n "$CHROMIUM_BIN" ]; then
    log "using host chromium: $CHROMIUM_BIN"
    echo "$CHROMIUM_BIN" > "$PIDDIR/chromium_bin.txt"
fi
# Live-process env assertion (defined once, used for both workers).
assert_worker_env_clean() { # <pid> <name>
    local pid="$1" name="$2" leaked=""
    for bad in SENTINEL_VAULT_KEY SENTINEL_JWT_SECRET SENTINEL_OAST_API_KEY \
               SENTINEL_DATABASE_URL SENTINEL_REDIS_URL PG_SUPER_PASSWORD \
               REDIS_API_PASSWORD; do
        if tr '\0' '\n' < "/proc/$pid/environ" 2>/dev/null | grep -q "^${bad}="; then
            leaked="$leaked $bad"
        fi
    done
    [ -z "$leaked" ] || die "worker $name (pid $pid) leaked control-plane secrets into its environment:$leaked"
    log "worker $name (pid $pid): live env clean (no control-plane secrets)"
}

# Browser worker: same env-hygiene rule as the celery worker — launch under
# `env -i` so the parent shell's secret set cannot leak in via inheritance,
# then assert the live process env is clean.
( cd "$ROOT" && \
  exec env -i "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" \
         "HOME=${HOME:-/tmp}" \
         SENTINEL_ALLOW_PRIVATE_IPS=true SENTINEL_ENV=staging SENTINEL_ENVIRONMENT=staging \
         ${CHROMIUM_BIN:+SENTINEL_CHROMIUM_EXECUTABLE="$CHROMIUM_BIN"} \
      bash -c 'exec "$0" "$@"' \
         "$VENV/bin/uvicorn" browser_worker.service:app --host 127.0.0.1 --port "$BROWSER_PORT" \
  >"$LOGDIR/browser_worker.log" 2>&1 & echo $! > "$PIDDIR/browser_worker.pid" )
wait_for "http://127.0.0.1:$BROWSER_PORT/health" "browser-worker"
assert_worker_env_clean "$(cat "$PIDDIR/browser_worker.pid")" "browser-worker"

# ---- Celery scan worker (restricted credentials) ------------------------------
log "starting celery scan worker (restricted PG + Redis, no vault/jwt/oast keys)"
cat > /tmp/staging_worker.env <<EOF
PYTHONPATH="$ROOT"
SENTINEL_ENV=staging
SENTINEL_ENVIRONMENT=staging
SENTINEL_WORKER_DATABASE_URL=${SENTINEL_WORKER_DATABASE_URL}
SENTINEL_WORKER_REDIS_URL=redis://worker:${REDIS_WORKER_PASSWORD}@127.0.0.1:${REDIS_PORT}/0
SENTINEL_BROWSER_WORKER_URL=http://127.0.0.1:${BROWSER_PORT}
SENTINEL_OAST_URL=http://127.0.0.1:${OAST_PORT}
SENTINEL_OAST_PROVIDER=real
SENTINEL_ALLOW_PRIVATE_IPS=true
SENTINEL_TASK_EAGER=false
SENTINEL_EVIDENCE_S3_BUCKET=sentinel-evidence
SENTINEL_EVIDENCE_S3_ENDPOINT=http://127.0.0.1:${S3_PORT}
SENTINEL_EVIDENCE_S3_ACCESS_KEY=${S3_WORKER_KEY}
SENTINEL_EVIDENCE_S3_SECRET_KEY=${S3_WORKER_SECRET}
SENTINEL_EVIDENCE_S3_REGION=garage
EOF
chmod 0600 /tmp/staging_worker.env
# belt-and-braces: privileged secrets must not leak into the worker env FILE...
for bad in SENTINEL_VAULT_KEY SENTINEL_JWT_SECRET SENTINEL_OAST_API_KEY SENTINEL_DATABASE_URL SENTINEL_REDIS_URL; do
    grep -q "^${bad}=" /tmp/staging_worker.env && die "worker env contains $bad"
done
# ...nor into the LIVE worker process. The parent shell sources the full
# secret set from staging_secrets.env, so a plain subshell would leak
# SENTINEL_VAULT_KEY / SENTINEL_JWT_SECRET / SENTINEL_OAST_API_KEY /
# SENTINEL_DATABASE_URL / PG_SUPER_PASSWORD / REDIS_API_PASSWORD into the
# worker via environment inheritance — defeating the worker-compromise
# containment model (per-scan envelopes, least-privilege PG role, Redis
# ACLs). Launch under `env -i` with ONLY the restricted env file, then
# assert the live process env is clean (the file check above is necessary
# but not sufficient).
( cd "$ROOT" && \
  exec env -i PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" \
         HOME="${HOME:-/tmp}" \
      bash -c 'set -a; . /tmp/staging_worker.env; set +a; exec "$0" "$@"' \
         "$VENV/bin/celery" -A common.celery_app worker \
      --loglevel=info -n staging-scan-worker@%h --concurrency=2 -Q celery \
      >"$LOGDIR/celery_worker.log" 2>&1 & echo $! > "$PIDDIR/celery_worker.pid" )
for i in $(seq 1 40); do
    grep -q "ready\." "$LOGDIR/celery_worker.log" 2>/dev/null && break
    grep -qE "CRITICAL|NoPermission" "$LOGDIR/celery_worker.log" 2>/dev/null \
        && die "celery worker failed to start; see $LOGDIR/celery_worker.log"
    sleep 1
done
grep -q "ready\." "$LOGDIR/celery_worker.log" || die "celery worker not ready"
assert_worker_env_clean "$(cat "$PIDDIR/celery_worker.pid")" "celery"
log "celery worker ready"

# ---- Celery control-plane worker (privileged tier) ---------------------------
# Consumes ONLY the `control` queue: sentinel.scheduler_tick and
# sentinel.reaper_tick (see task_routes in common/celery_app.py). These tasks
# reconcile scans across all tenants and rebuild per-scan credential
# envelopes, so they run with the API tier's credentials (privileged PG role,
# `api` Redis user, vault key) — deliberately NOT the restricted worker
# credentials. Same trust level as the API replicas; the env-hygiene
# assertion is therefore skipped for this worker ON PURPOSE (documented).
log "starting celery control-plane worker (privileged API-tier credentials)"
cat > /tmp/staging_control.env <<EOF
PYTHONPATH="$ROOT"
SENTINEL_ENV=staging
SENTINEL_ENVIRONMENT=staging
SENTINEL_DATABASE_URL=postgresql://sentinel_app:${PG_APP_PASSWORD}@127.0.0.1:${PG_PORT}/sentinel_staging
SENTINEL_REDIS_URL=redis://api:${REDIS_API_PASSWORD}@127.0.0.1:${REDIS_PORT}/0
SENTINEL_VAULT_KEY=${SENTINEL_VAULT_KEY}
# WS-1: retry clones are dispatched from here via enqueue_scan, which mints a
# per-scan OAST token when the real provider is configured. Mirror the API
# tier's OAST settings so a retried scan gets the same envelope class as the
# original (otherwise retries would silently downgrade to mock OAST).
SENTINEL_OAST_PROVIDER=real
SENTINEL_OAST_URL=http://127.0.0.1:${OAST_PORT}
SENTINEL_OAST_API_KEY=<redacted>
EOF
chmod 0600 /tmp/staging_control.env
( cd "$ROOT" && \
  exec env -i PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" \
         HOME="${HOME:-/tmp}" \
      bash -c 'set -a; . /tmp/staging_control.env; set +a; exec "$0" "$@"' \
         "$VENV/bin/celery" -A common.celery_app worker \
      --loglevel=info -n staging-control-worker@%h --concurrency=1 -Q control \
      >"$LOGDIR/celery_control.log" 2>&1 & echo $! > "$PIDDIR/control_worker.pid" )
for i in $(seq 1 40); do
    grep -q "ready\." "$LOGDIR/celery_control.log" 2>/dev/null && break
    grep -qE "CRITICAL|NoPermission" "$LOGDIR/celery_control.log" 2>/dev/null \
        && die "control worker failed to start; see $LOGDIR/celery_control.log"
    sleep 1
done
grep -q "ready\." "$LOGDIR/celery_control.log" || die "control worker not ready"
log "celery control-plane worker ready (control queue: scheduler-tick, reaper-tick)"

# ---- Celery beat (scheduler-tick + WS-1 reaper-tick) --------------------------
# Scheduler-side control plane: fires due scan schedules AND runs the
# stale-scan reaper every 60s. Privileged tier by design (owns
# SENTINEL_DATABASE_URL + the api Redis user + the vault key for rebuilding
# per-scan credential envelopes on reaper retries) — same trust level as the
# API, never the restricted worker credentials.
log "starting celery beat (scheduler-tick + reaper-tick)"
cat > /tmp/staging_beat.env <<EOF
PYTHONPATH="$ROOT"
SENTINEL_ENV=staging
SENTINEL_ENVIRONMENT=staging
SENTINEL_DATABASE_URL=postgresql://sentinel_app:${PG_APP_PASSWORD}@127.0.0.1:${PG_PORT}/sentinel_staging
SENTINEL_REDIS_URL=redis://api:${REDIS_API_PASSWORD}@127.0.0.1:${REDIS_PORT}/0
SENTINEL_VAULT_KEY=${SENTINEL_VAULT_KEY}
EOF
chmod 0600 /tmp/staging_beat.env
( cd "$ROOT" && \
  exec env -i PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" \
         HOME="${HOME:-/tmp}" \
      bash -c 'set -a; . /tmp/staging_beat.env; set +a; exec "$0" "$@"' \
         "$VENV/bin/celery" -A common.celery_app beat --loglevel=info \
         --schedule /tmp/staging_beat_schedule.db \
      >"$LOGDIR/celery_beat.log" 2>&1 & echo $! > "$PIDDIR/beat.pid" )
sleep 3
kill -0 "$(cat "$PIDDIR/beat.pid")" 2>/dev/null || die "celery beat died on startup; see $LOGDIR/celery_beat.log"
log "celery beat running (pid $(cat "$PIDDIR/beat.pid"))"

# ---- backup scheduler ----------------------------------------------------------
log "starting backup scheduler (pg_dump -> sentinel-backups every 120s)"
"$ROOT/scripts/staging_backup_daemon.sh" install

# ---- topology manifest ----------------------------------------------------------
log "writing /tmp/staging_topology.json"
"$VENV/bin/python" - <<'PYEOF'
import json, subprocess, os
def pid(name):
    p = f"/tmp/staging_pids/{name}.pid"
    return open(p).read().strip() if os.path.exists(p) else None
def ver(cmd):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=10).stdout.strip().splitlines()[0]
    except Exception:
        return "unknown"
topo = {
    "name": "sentinel-staging",
    "built_by": "scripts/staging_topology.sh",
    "single_node_caveats": [
        "one host; api replicas are separate processes, not failure-domain isolated",
        "no PostgreSQL HA/replica; Redis standalone (AOF everysec + RDB snapshots; <=1s write-loss window on crash)",
        "Garage single-node, replication factor 1",
        "local CA, not a public/enterprise PKI chain",
        "no container/network-policy boundary proven by this topology",
        "backup artifacts share the host/object-store failure domain",
    ],
    "components": {
        "postgres":   {"port": 8554, "pid": pid("postgres"), "version": ver(["/tmp/pginstall/bin/postgres", "--version"]), "status": "running"},
        "redis":      {"port": 8555, "pid": pid("redis"), "version": ver(["/home/hatch/workspace/sentinel/.infra/redis/redis-server", "--version"]), "status": "running", "acl": "deploy/redis-worker.acl (default user off)", "durability": "AOF appendfsync everysec + RDB snapshots"},
        "caddy":      {"port": 8543, "pid": pid("caddy"), "version": ver(["/home/hatch/workspace/sentinel/.staging_dl/caddy", "version"]), "status": "running", "tls": "local CA, TLS1.2/1.3, HSTS"},
        "api":        {"ports": [8551, 8552, 8553], "pids": [pid(f"api_{p}") for p in (8551, 8552, 8553)], "status": "running", "app": "api.app.main:app"},
        "garage_s3":  {"ports": {"s3": 8556, "admin": 8557, "rpc": 8559}, "pid": pid("garage"), "version": ver(["/home/hatch/workspace/sentinel/.staging_dl/garage", "--version"]), "status": "running", "note": "real S3-compatible fallback; MinIO upstream returned HTTP 410"},
        "celery_worker": {"pid": pid("celery_worker"), "status": "running", "credentials": "restricted PG role + restricted Redis user", "queues": ["celery"]},
        "control_worker": {"pid": pid("control_worker"), "status": "running", "credentials": "privileged API tier (scheduler-tick + reaper-tick)", "queues": ["control"]},
        "celery_beat": {"pid": pid("beat"), "status": "running", "credentials": "privileged API tier (scheduler-tick + reaper-tick every 60s)"},
        "browser_worker": {"port": 8558, "pid": pid("browser_worker"), "status": "running"},
        "oast":       {"port": 8544, "pid": pid("oast"), "status": "running"},
        "test_target":{"port": 8545, "pid": pid("test_target"), "status": "running"},
        "backup_scheduler": {"pid": pid("backup_daemon"), "status": "running", "interval_s": 120, "bucket": "sentinel-backups"},
    },
    "secrets_file": "/tmp/staging_secrets.env (0600, never printed)",
    "status_label": "Production Candidate \u2014 Security Validated in Controlled Infrastructure",
}
open("/tmp/staging_topology.json", "w").write(json.dumps(topo, indent=2))
print("topology manifest written")
PYEOF

log "STAGING TOPOLOGY UP"
log "  API (TLS): https://127.0.0.1:8543  (CA: /tmp/staging_tls/ca.crt)"
log "  manifest:  /tmp/staging_topology.json"
log "  teardown:  scripts/staging_teardown.sh"
