# Production Pipeline — Sentinel (Phase 6)

Two gates stand between a commit and production. They prove different
things, in this order:

```
security_gate.py  (gate 1: is the CODE correct?)
        |
        v
production_readiness.py  (gate 2: is the DEPLOYMENT TARGET correct?)
        |
        v
DEPLOY
```

## Gate 1 — `scripts/security_gate.py`: code correctness

Runs the functional/security stages against throwaway fixtures (own
ports, own temp DBs). Proves the product behaves correctly:

- auth: production boot refuses dev-default secrets, login rate limits,
  refresh-token rotation + reuse detection, sessions, password reset
- OAST evidence survives restarts (Postgres persistence)
- audit-log hash chain verifies end-to-end and detects tampering
- secret redaction in logs/evidence
- cross-tenant attack matrix + per-tenant quotas
- Phase 4 end-to-end product smoke

A green gate 1 means the code is safe to ship. It says nothing about
*where* it will run.

## Gate 2 — `scripts/production_readiness.py`: deployment-target correctness

Check-only (never mutates infrastructure) and fail-closed: exits non-zero
unless ALL of the following hold against the real target environment:

| # | Check | What it proves |
|---|-------|----------------|
| 1 | `SENTINEL_ENVIRONMENT=production` | production code paths (HSTS, fail-closed boot) are armed |
| 2 | secrets strong & non-default | reuses `common.config.validate_production_settings()` — the exact function `api/app/main.py` calls at startup; prints each failure reason verbatim |
| 3 | `DATABASE_URL` is PostgreSQL | parsed with sqlalchemy's `make_url` (same parser family as the app's `create_engine`); sqlite rejected |
| 4 | `SENTINEL_REDIS_URL` set + Redis reachable | real socket connect + RESP `PING` via redis-py, 4s timeout |
| 5 | distributed rate limiter | `SENTINEL_RATE_LIMIT_REDIS_URL` set (the shared limiter key — distinct from `SENTINEL_REDIS_URL`, which is the Celery broker) and the resolved limiter carries a Redis client (fail-closed 503 on Redis outage, see `docs/rate-limiting.md`) |
| 6 | TLS enabled | `SENTINEL_TLS_ENABLED=true` declares the deployment contract. Honest limitation, printed by the check: TLS terminates at the ingress/LB (never in app containers) and cannot be fully proven from inside the sandbox — verify the real certificate at the LB |
| 7 | secure cookie attributes | `SENTINEL_COOKIE_SECURE/HttpOnly=true`, `SameSite=Lax\|Strict`; also reports how the app sets cookies today (currently: none — auth is bearer-token based; the flags are the forward contract) |
| 8 | worker isolation | `k8s/networkpolicy-worker.yaml` + `k8s/networkpolicy-api.yaml` exist and parse as valid `NetworkPolicy` manifests (pyyaml); `SENTINEL_WORKER_ISOLATION_MODEL` set; `docs/DEPLOYMENT_HARDENING.md` references the model |
| 9 | backup configuration | `SENTINEL_BACKUP_ENABLED=true`, 5-field cron, non-empty destination. The actual pg_dump cron / object-store wiring is deployment-side (see `docs/DEPLOYMENT_HARDENING.md` §5) |
| 10 | startup is fail-closed | check-only static proof that `api/app/main.py` calls `validate_production_settings()` when `environment == "production"` and raises instead of booting |

## Example invocation

Generate the secrets (never commit them):

```bash
export SENTINEL_JWT_SECRET="$(python -c 'import secrets;print(secrets.token_urlsafe(64))')"
export SENTINEL_OAST_API_KEY="$(python -c 'import secrets;print(secrets.token_urlsafe(32))')"
export SENTINEL_VAULT_KEY="$(python -c 'from cryptography.fernet import Fernet;print(Fernet.generate_key().decode())')"
```

Then run both gates against the target environment:

```bash
export SENTINEL_ENVIRONMENT=production
export SENTINEL_DATABASE_URL="postgresql+psycopg2://sentinel:<pw>@postgres:5432/sentinel"
export SENTINEL_REDIS_URL="redis://redis:6379/0"
export SENTINEL_TLS_ENABLED=true
export SENTINEL_BACKUP_ENABLED=true
export SENTINEL_BACKUP_SCHEDULE_CRON="0 2 * * *"
export SENTINEL_BACKUP_DESTINATION="s3://sentinel-backups/prod"
export SENTINEL_RATE_LIMIT_REDIS_URL="redis://redis-limits:6379/1"  # shared limiter counter (NOT the Celery broker)

.venv/bin/python scripts/security_gate.py        # gate 1: code
.venv/bin/python scripts/production_readiness.py # gate 2: target
# both exit 0  ->  DEPLOY
```

## Pending-for-user items (cannot be proven from inside a sandbox)

- **Real TLS termination**: gate 2 asserts the contract flag; someone must
  verify the ingress/LB serves a valid, auto-renewing certificate.
- **Real backup cron**: the flags are the contract; verify the pg_dump /
  pg_basebackup cron actually exists in the target environment and run the
  quarterly restore game-day (`docs/DEPLOYMENT_HARDENING.md` §5).
- **External staging**: gate 2's Redis/Postgres checks should be re-run
  from the actual deploy network (compose service names / cluster DNS),
  not just from a build sandbox.
- **WS-B dependency (RESOLVED)**: check 5 now probes the merged
  implementation (`SENTINEL_RATE_LIMIT_REDIS_URL` + introspected
  `RedisRateLimiter`).

## Config flags added for this gate (all in `common/config.py`, additive)

- `SENTINEL_TLS_ENABLED` (default false) — TLS-termination contract
- `SENTINEL_COOKIE_SECURE` / `SENTINEL_COOKIE_HTTPONLY` (default true),
  `SENTINEL_COOKIE_SAMESITE` (default `Lax`) — cookie attribute contract
- `SENTINEL_WORKER_ISOLATION_MODEL` (default `k8s-networkpolicy`)
- `SENTINEL_BACKUP_ENABLED` (default false),
  `SENTINEL_BACKUP_SCHEDULE_CRON` (default `0 2 * * *`),
  `SENTINEL_BACKUP_DESTINATION` (default empty)

None of these change runtime behavior; they are contract flags asserted by
gate 2. No existing validation was weakened.
