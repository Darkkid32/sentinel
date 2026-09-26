# 13 — Reproduction Commands

Run from the release tree (sha256 `c3f8da5e…`, `RELEASE_VERSION.txt`) at `~/workspace/sentinel`.
Every command below is exact as written; **I did not execute these for this package** — they are the reproduction paths for the reviewer. Exit codes: suites exit non-zero on failure.

Conventions: `SENTINEL_DATABASE_URL` / `SENTINEL_OAST_DATABASE_URL` set → the phase-5/6 scripts run against real PostgreSQL instead of scratch SQLite (see `scripts/dbshim.py`). Scratch databases are created and dropped by the scripts themselves.

## 1. Auth + session control plane

```bash
cd ~/workspace/sentinel
# full phase-5 auth suite (fail-closed secrets, rate limiting, rotation, reuse, sessions, password reset)
.venv/bin/python scripts/test_phase5_auth.py
# multi-replica global login limit + cross-replica refresh rotation/reuse (needs real PG + Redis)
.venv/bin/python scripts/test_multireplica_ratelimit.py
# Redis-backed limiter: counts, kill-mid-run 503 fail-closed, no enumeration oracle, recovery
.venv/bin/python scripts/test_redis_ratelimit.py          # needs real redis-server (.infra/redis builds on ports 8470-8473)
# trusted-proxy client-IP derivation: 22 unit + 9 live-uvicorn integration tests
.venv/bin/python scripts/test_trusted_proxy.py
```

## 2. Audit + redaction

```bash
cd ~/workspace/sentinel
.venv/bin/python scripts/test_audit_integrity.py   # writes events, tampers a row via SQL, asserts break reported at right id
.venv/bin/python scripts/test_redaction.py         # 22 planted-secret cases
```

## 3. Tenant isolation

```bash
cd ~/workspace/sentinel
.venv/bin/python scripts/security_regression.py                 # cross-org attack matrix
.venv/bin/python scripts/security_regression.py  # + SENTINEL_DATABASE_URL set for real-PG mode
.venv/bin/python scripts/test_quotas.py                         # max_concurrent_scans / max_scans_per_day / max_targets → 429
```

## 4. Data-plane / adversarial suites

```bash
cd ~/workspace/sentinel
.venv/bin/python scripts/test_hostile_target.py      # Cases 1-7; needs real Chromium (Playwright)
.venv/bin/python scripts/test_cred_exfil.py          # Case 8
.venv/bin/python scripts/test_dns_pinning.py         # Case 9; T1 is the live pre-fix hole reproduction
.venv/bin/python scripts/test_dataplane_trust.py    # Case 10 (+1 documented deliberate residual U8)
.venv/bin/python scripts/test_browser_dns_pinning.py # pinned-egress proxy; needs real Chromium
.venv/bin/python scripts/test_egress_primitive.py    # resolve_and_authorize_target() every-path TOCTOU closure
.venv/bin/python scripts/test_no_direct_egress.py    # AST guard (syntactic backstop — see 05/11)
.venv/bin/python scripts/test_worker_least_privilege.py  # needs real PG + real Redis
```

## 5. Gates

```bash
cd ~/workspace/sentinel
.venv/bin/python scripts/security_gate.py        # first gate: auth → OAST persistence → audit → redaction → isolation → phase-4 smoke
SENTINEL_PG_ADMIN_URL="postgresql+psycopg2://sentinel:<pw>@127.0.0.1:8460/postgres" \
  .venv/bin/python scripts/security_gate_pg.py   # same stages, each on a FRESH scratch database of real PG

# second gate: production readiness — exact env from the script's own docstring header:
cd ~/workspace/sentinel
SENTINEL_ENVIRONMENT=production \
SENTINEL_JWT_SECRET="$(python -c 'import secrets;print(secrets.token_urlsafe(64))')" \
SENTINEL_OAST_API_KEY="$(python -c 'import secrets;print(secrets.token_urlsafe(32))')" \
SENTINEL_VAULT_KEY="$(python -c 'from cryptography.fernet import Fernet;print(Fernet.generate_key().decode())')" \
SENTINEL_DATABASE_URL="postgresql+psycopg2://sentinel:...@postgres:5432/sentinel" \
SENTINEL_REDIS_URL="redis://redis:6379/0" \
SENTINEL_TLS_ENABLED=true \
SENTINEL_BACKUP_ENABLED=true \
SENTINEL_BACKUP_DESTINATION="s3://sentinel-backups/prod" \
.venv/bin/python scripts/production_readiness.py
```

## 6. Failure modes + backup drill

```bash
cd ~/workspace/sentinel
.venv/bin/python scripts/test_failure_modes.py   # kill -9 API, immediate PG stop; needs real PG (scratch db sentinel_wse_fail)
.venv/bin/python scripts/test_backup_restore.py  # pg_dump/drop/pg_restore round-trip; needs real PG (scratch db sentinel_wse_drill)
```

## 7. Staging-only commands (REQUIRES-STAGING — not runnable in this environment)

```bash
# readiness gate against the real staging target (env from item 5, pointing at staging)
# TLS from a client:
openssl s_client -connect <staging-lb-hostname>:443 -tls1_2 -servername <hostname> </dev/null 2>&1 | grep -E "Verify return code|Protocol|Cipher"
# Redis ACL: worker user must be denied other tiers' keyspace:
redis-cli -u "$SENTINEL_WORKER_REDIS_URL" GET sentinel:ratelimit:1.2.3.4   # expect NOPERM
# worker-role PG permission / RLS demo:
psql "$SENTINEL_WORKER_DATABASE_URL" -c "SELECT * FROM users LIMIT 1;"     # expect permission denied
# backup artifact fresh + restore drill:
aws s3 ls s3://${BACKUP_BUCKET}/postgres/ --recursive | sort | tail -1    # expect artifact < 26h old
# object storage check (future implementation):
aws s3 ls "s3://${EVIDENCE_BUCKET}/<tenant>/" | head                       # per-tenant prefixes
# hostile-target suite against the staging build (needs real Chromium + flipping-DNS rig):
.venv/bin/python scripts/test_hostile_target.py
```

## 8. Verifying this package's own release version

```bash
cd ~/workspace/sentinel
cat docs/EXTERNAL_REVIEW/RELEASE_VERSION.txt
# recompute:
find . \( -path './.venv' -o -path './.infra' -o -path './__pycache__' -o -name '__pycache__' -o -name '*.pyc' -o -name '*.db' -o -name '*.db-shm' -o -name '*.db-wal' -o -path './.git' -o -path './docs/EXTERNAL_REVIEW' \) -prune -o -type f -print | sort | sed 's|^\./||' > /tmp/fl.txt
( cat /tmp/fl.txt; while IFS= read -r f; do sha256sum "./$f"; done < /tmp/fl.txt ) | sha256sum
# NOTE: the package files themselves are excluded from the tree hash above (they were created after the release).
```
