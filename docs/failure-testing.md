# Failure testing & backup/restore drill (WS-E, Phase 6)

Date: 2026-09-25. All tests ran against **real** infrastructure — no mocks,
no SQLite, no fakeredis.

## Test infrastructure

| Component | Detail |
|---|---|
| Postgres | 16.2 from the `pgserver` wheel (`/tmp/pgbin/...whl`); binaries at `~/workspace/sentinel/.infra/pgserver/`, runnable copy in `/tmp/wse_pginstall` (the overlay FS refuses non-root `exec`, so binaries were copied to tmpfs). Data dir `/tmp/wse_pgdata`, owned by unprivileged user `pg` (postgres refuses root). Port **8543**, trust auth on loopback. |
| Redis | 7.4.0 built from source (`https://download.redis.io/releases/redis-7.4.0.tar.gz`) into `~/workspace/sentinel/.infra/redis/bin/`. Port **8563**. |
| API / demo target | uvicorn on loopback, ports **8650–8653**, `SENTINEL_TASK_EAGER=true` (no Celery), `SENTINEL_ALLOW_PRIVATE_IPS=true`, real scan against the repo's `test_target` demo app. |
| Scripts | `scripts/test_backup_restore.py` (23/23 PASS), `scripts/test_failure_modes.py` (40/40 PASS) — self-contained, repeatable, PASS/FAIL output, exit 0 on success. |

Scratch databases (`-O sentinel`, see gotcha below): `sentinel_wse_drill`, `sentinel_wse_fail`.

## A. Backup/restore drill — PASS (23/23)

`scripts/test_backup_restore.py`: migrated a fresh DB, created org/user/project/
target, ran a real scan (safe profile, 3 pages, completed in 3.4 s, **17 findings**),
rotated a refresh token, then `pg_dump -Fc` → drop → recreate → `pg_restore` →
API restart → verified.

| Check | Result |
|---|---|
| pg_dump custom format | PASS — 56.8 KiB in 0.1 s |
| pg_restore into fresh DB | PASS — 0.1 s |
| Row counts identical before/after | PASS — orgs 2, users 1, projects 1, targets 1, scans 1, scan_tasks 10, endpoints 10, findings 17, audit_log 10, auth_sessions 1, password_reset_tokens 0 |
| Audit hash chain verifies after restore | PASS — 7/7 rows (`common.audit.verify_audit_chain`) |
| Refresh-token family survives restore | PASS — pre-restore rotated token still rotates (new token differs, 200) |
| Password login works after restore | PASS — 200 |
| Findings query byte-identical after restore | PASS — 17 rows |
| Scan row intact (status, risk_score=13.5) | PASS |

Total drill time: **20.0 s** (migrate 2.3 s, scan 3.4 s, dump 0.1 s, restore 0.1 s).

## B. Failure/restart testing — PASS (40/40)

`scripts/test_failure_modes.py` — 23.1 s total.

### T1. `kill -9` the API mid-scan — PASS (with documented orphan)

- Scan (standard profile) reached `running`; API process SIGKILLed ~2 s into the crawl stage.
- Post-kill DB: **0 orphaned findings, 0 orphaned scan_tasks** (FK integrity holds; the dead backend's uncommitted work rolled back).
- Scan row left as `status=running, finished_at=NULL`; 1 `scan_tasks` row stuck at `running`.
- API restarted on the same DB: health OK, login OK, audit chain verifies (6 rows), findings endpoint returns the consistent committed set (0 rows — kill landed before any finding commit).
- **Residual risk (no reaper):** nothing ever flips the orphaned scan to `failed`. The `/scans/{id}/kill` endpoint only sets `kill_requested=true`; the status flip to `killed` is done by a *live* worker thread noticing the flag — with the process dead, the row stays `running` forever. A stale-scan reaper (or startup reconciliation marking scans `running` with no live worker as `failed`) does not exist.

### T2. Kill redis-server during login attempts — PASS (fail-closed proven)

`common/rate_limit.py` **does** contain WS-B's Redis backend (`RedisRateLimiter`,
Lua-atomic check/increment; any Redis error raises `RateLimitUnavailable`).
`SENTINEL_RATE_LIMIT_REDIS_URL` selects it; unset = in-memory per-process
fallback. The auth router fails closed: `RateLimitUnavailable` → **503**
`{"detail":"login temporarily unavailable; try again"}` + `Retry-After: 5`.

- **T2a (in-memory fallback, no REDIS_URL):** rapid bad-password logins →
  `[401, 401, 401, 429, 429, 429]` before the kill, `[429 × 6]` after. Redis
  is not consulted on this path; behavior unchanged. No unlimited logins.
- **T2b (Redis-backed, `SENTINEL_RATE_LIMIT_REDIS_URL` set):** login → 200
  with redis up. `kill -9 redis-server` → logins for known-good-password,
  known-bad-password, and unknown-account all return **503** in **0.01 s**
  (fail fast, no hang on the 0.5 s socket timeout). The 503 body is byte-
  identical for known and unknown accounts (no enumeration oracle) and
  contains no secret material. Redis restarted → API recovered **without
  an API restart** (redis-py reconnects on demand; the process-wide
  singleton keeps working).
- **Residual risk:** the in-memory fallback is still per-process; a
  deployment that forgets `SENTINEL_RATE_LIMIT_REDIS_URL` gets per-replica
  counters (fail-open *across replicas*, though each replica still throttles).
  Consider refusing to boot multi-replica without the URL, or at least a
  loud startup warning (one already exists in the logs).

### T3. `pg_ctl stop -m immediate` while API runs — PASS

- `POST /auth/login` → **500 `Internal Server Error`** (generic body).
- `GET /auth/me` (valid token) → **500**, generic body.
- **No secret leakage:** response bodies scanned for the actual JWT secret, OAST key, vault key, DB URL, and owner password values — none present. Error shape is FastAPI's default generic 500.
- `GET /health` → 200 (no DB dependency).

### T4. Restart Postgres — PASS, no API restart needed

- `pg_ctl start -w`; API recovered on its own (`pool_pre_ping=True` discards dead pooled connections): login → 200, `/auth/me` → 200, audit chain verifies (7 rows).

## Gotchas found while testing

1. **PG16 fresh databases:** a non-owner role gets `permission denied for schema public`. The drill/failure scripts use `createdb -O sentinel`. Production provisioning must grant ownership or `GRANT CREATE ON SCHEMA public` — worth a line in deployment docs.
2. **One transient migrate failure** (run 2 of 3): `db.migrate` failed mid-file on a fresh DB, then succeeded on retry with no code change. Possibly leftover state from the crashed prior run (dropdb raced a dying backend). `db.migrate` has no retry; consider one, or at least fail loudly (it currently only prints FAIL and the API then boots against a half-migrated schema → 500s).
3. httpx keep-alive race: after a dependency outage, a pooled connection can RST; the scripts use a fresh client + retry for health probes.

## Residual risks / pending-for-user items

- [ ] **Stale-scan reaper**: SIGKILL (or OOM, deploy rollout) mid-scan leaves `running` scans forever. Add a reaper or startup reconciliation.
- [ ] **Celery worker path untested**: everything ran `TASK_EAGER` (in-process thread). Worker kill, broker outage, task redelivery/duplication, and result-backend failure are unproven.
- [ ] **Redis fail-closed limiter**: proven working (503 + fast + no oracle + recovery without API restart). Remaining: the in-memory fallback is per-process — a deployment that omits `SENTINEL_RATE_LIMIT_REDIS_URL` silently gets per-replica counters. Consider a fail-closed boot check for multi-replica.
- [ ] **Real network partition / multi-node**: only single-node kills tested. No LB behavior, no split-brain, no AZ failure.
- [ ] **Backup at scale**: dump was 56.8 KiB. Large-DB backup windows, WAL archiving/PITR, encrypted offsite copies, and restore-time RTO are untested.
- [ ] **Staging chaos**: chaos-mesh style fault injection, load testing, and secret-rotation-during-outage drills belong in a real staging environment.
- [ ] The append-only `audit_log` trigger (007 migration) survived pg_restore and the chain verified — but trigger *absence* (e.g. partial restore) is not detected by the app; consider a startup check.
