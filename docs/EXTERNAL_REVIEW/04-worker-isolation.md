# 04 — Worker Isolation Model

There is **no worker→API ingestion endpoint**. Workers never call the API over HTTP; they write results straight to Postgres via SQLAlchemy (`worker/orchestrator.py`). Verified by static scan (`scripts/test_dataplane_trust.py` U7). The worker tier is therefore isolated by credentials, database grants, Redis ACLs, and network policy — not by an API gate.

## Postgres: `sentinel_worker` role + row-level security

Migration `db/migrations/008_worker_least_privilege.sql`; role created by `scripts/setup_worker_role.py` (needs CREATEROLE — deliberately not in the migration, so plain `migrate` without the role is a safe no-op).

Grants (and only these):
- `scans`: SELECT (whole row — no secret columns) + UPDATE limited to `(status, started_at, finished_at, risk_score, error)`.
- `scan_tasks`: SELECT, INSERT, UPDATE (stage rows).
- `scan_sessions, endpoints, captured_traffic, authz_cells`: SELECT, INSERT.
- `findings`: SELECT, INSERT + column-limited UPDATE `(ai_summary, ai_remediation, ai_cluster)` — the reasoning stage enriches the worker's own findings; severity/status are not updatable.
- `evidence, validations, remediations`: SELECT, INSERT (scoped via their finding).
- `verifications`: SELECT (scoped via its finding).
- `reports`: SELECT, INSERT (SELECT is required for SQLAlchemy's `INSERT ... RETURNING`; RLS still scopes reads).
- `targets`: SELECT on `(id, project_id, name, url, allowed_domains, excluded_paths, notes, created_at)` — **`auth_config` and `auth_config_enc` excluded**, so even `SELECT *` fails. The worker loads the row with those columns deferred.
- `projects`: SELECT on `(id, organization_id)` only.
- `audit_log`: SELECT, INSERT (append + own-org chain-head reads).
- **No grant at all** (permission denied, provable): `users`, `auth_sessions`, `password_reset_tokens`, `project_members`, `organizations`, `scan_schedules`, `integrations`, `integration_outbox`, `schema_migrations`.

Row-level security: every granted table has `ENABLE ROW LEVEL SECURITY` with policies keyed on session settings the worker sets at task start (`worker/orchestrator.py::_scope_session`, via `set_config(..., false)` so they survive commits; cleared in `run_scan`'s `finally`): `app.current_scan_id`, `app.current_target_id`, `app.current_project_id`, `app.current_org_id`. Unset ⇒ every policy evaluates to *no rows* (fail closed).

What RLS does NOT cover: RLS is bypassed for table *owners*. If `SENTINEL_WORKER_DATABASE_URL` is unset/misconfigured and the worker connects with the API's credentials, none of this applies. Check W0 of the proof script asserts the role does not own the tables. The scheduler/beat *creates* scans across tenants and intentionally keeps the privileged role — it must not run as `sentinel_worker`.

## Per-scan credential envelope

`common/scan_envelope.py`. At dispatch, the API (the only tier holding `SENTINEL_VAULT_KEY`) decrypts the target's credential material and re-encrypts it under a **fresh random per-scan data key** (Fernet). Stored in Redis as `sentinel:scanenv:<scan_id>` with a 1-hour TTL; the worker fetches it with GETDEL at task start and decrypts with pure cryptography — no vault key, no DB read, no settings. Legacy `{"env": "VAR"}` indirections are resolved by the API at dispatch. The worker-side `{"env"}` seam and vault-direct path remain only for backward compatibility (dev/tests); the vault-direct path raises under `SENTINEL_WORKER_DATABASE_URL`, and the orchestrator fails closed (refuses to silently run an anonymous scan) when a target has credential material but no envelope and no vault key.

## Redis ACLs

`deploy/redis-worker.acl` (rendered with generated passwords by `scripts/setup_worker_redis.py`). The `worker` user is default-deny (`-@all`) plus only: `+@connection`, `+@transaction`, `+@scripting`, the list/string/pub-sub commands Celery/kombu and the envelope fetch need, on key patterns `celery*`, `_kombu*`, `sentinel:scanenv:*`, `sentinel:worker:*` (plus pub/sub channels `celery*`, `_kombu*`). The `default` user is OFF (a compromised worker cannot dodge the ACL by reconnecting without credentials). Proven: `SET`/`GET` on `sentinel:ratelimit:*` / `sentinel:api:*` → NOPERM; `FLUSHDB`, `CONFIG`, `KEYS *`, `INFO`, `DEBUG` → NOPERM; broker ops and envelope GETDEL work.

## Task-scoped identity (OAST)

Per-scan OAST API tokens (`oast/service.py`): the API mints a token via `POST /api/scan-tokens` (master key only), scoped to one `scan_id` with a 2h TTL, placed in the credential envelope. The service accepts the master key (full access) or a per-scan token (register/poll/correlate only for its own scan; admin endpoints 403). Raw tokens are never stored (sha256 only).

## Deployment env (proven in the proof script)

Under the hardened `docker-compose.yml`, the worker env holds only `SENTINEL_WORKER_DATABASE_URL` / `SENTINEL_WORKER_REDIS_URL` (fail-fast required) plus non-secret scan config. Absent: `SENTINEL_DATABASE_URL`, `SENTINEL_VAULT_KEY`, `SENTINEL_JWT_SECRET`, `SENTINEL_OAST_API_KEY`, bootstrap credentials.

## What a compromised worker can STILL do (blunt — do not treat this as "workers are untrusted")

- Read/write **its assigned scan's** rows and its org's audit slice; forge that scan's findings/evidence/status.
- Recover **that scan's** target credentials (the envelope is a bearer capability) for the TTL window and exfiltrate them to the target or any egress-allowed host. The target *server* necessarily sees the login POST anyway.
- Spend LLM quota via the shared `SENTINEL_LLM_API_KEY` (residual: per-scan scoping needs an LLM proxy — the key cannot be de-privileged in-repo).
- Drive the browser worker arbitrarily within network reach (no auth; NetworkPolicy only).
- Read/write the shared evidence volume across scans (filesystem, not DB-scoped; per-scan dirs + read-only mounts are deployment work).
- It **cannot**: read any other tenant's rows, users, auth sessions, password-reset tokens, other targets' credential blobs, or the master vault/JWT/OAST keys; run dangerous Redis commands; or touch the API's Redis keyspace.

## Integration fan-out gap (documented behavior change)

The restricted worker skips notification dispatch (no grant on `integrations` tables, which hold third-party credentials), so scans completed by a restricted worker do not fan out to Slack/Jira/webhooks — an API-side completion hook is future work.

## Stale-scan reaper (worker death / Redis loss)

**Design.** Each running scan task holds a short-TTL Redis lease plus a worker heartbeat (`common/task_lease.py`; heartbeat marker written into `scans.config`, migration `010_worker_heartbeat_config.sql` grants the restricted worker `UPDATE(config)` — RLS row scope unchanged, `config` holds scan parameters/markers only, never credentials). A reaper (`worker/reaper.py`, beat schedule `reaper-tick` every 60s on the privileged `control` queue) owns the timeout transition:

```text
lease/heartbeat timeout
      ↓
ScanTask → FAILED / INTERRUPTED (reaper owns this; a fenced worker never writes terminal state itself)
      ↓
parent Scan reconciled (failed/interrupted — never silently `running`)
      ↓
audit event `scan.stale_reaped` as `system:reaper` (hash chain verified over 46 events in proof)
      ↓
safe retry or explicit failure, per stage:
        verify-target / crawl / browser-render → one retry clone (provably safe, idempotent stages)
        security-checks (mutation-capable)      → explicit failure, "manual re-run required", zero clones
```

**Fencing.** On positive lease loss the worker fences itself: rollback, stop target I/O, leave the scan `running` for the reaper — it must not write terminal state, because a partitioned worker cannot know whether a retry already started. Retry dispatch is commit-then-send; dispatch failure records `scan.retry_dispatch_failed` without rolling back the reap (fixes a commit-before-dispatch race found during implementation). Direct re-dispatch of a terminal scan's original Celery message is refused by a redelivery guard (`scan.redelivery_skipped` audit).

**Redis durability.** Staging and production Redis run `appendonly yes`, `appendfsync everysec`, `save '900 1 300 10'`. Proven: a queued Celery message and marker keys survive SIGTERM+restart via AOF replay; the queued scan completes after restart. Residual: the sub-second AOF window is still losable; total data loss (FLUSHALL) loses in-flight queue state by design — the reaper is the recovery path, not the persistence layer.

**Evidence.** `scripts/test_stale_scan_reaper.py` — **35/35** on the full staging topology (TLS, 3 API replicas, PG, Redis, Garage, browser worker, real OAST): worker SIGKILL mid-scan → reaped to `failed`, interrupted task only, retry clone completed; Redis FLUSHALL → fenced worker wrote no terminal state, reaper marked `failed`/`interrupted` + audit, retry clone dispatched post-flush and completed; Redis SIGTERM + restart → queue metadata survived via AOF; unsafe `security-checks` stage → explicit failure, zero clones; audit hash chain verified. Tenant-isolation matrix 57/57 re-run with all changed code loaded.

**Known limits.** After fencing, canary teardown is skipped (no further target I/O by design) — leftover fixtures on the benign target are possible. No stale-scan reaper race exists against live scans: the reaper only acts on lease/heartbeat timeout.

## Evidence

`scripts/test_worker_least_privilege.py` — real PostgreSQL + real Redis, no mocks: forbidden reads fail with permission denied / RLS empty sets while legitimate scan writes succeed; envelope build/open round-trip with the vault key absent from the worker env; full authenticated scan (7 findings) via the worker role (last reported 62/62).
