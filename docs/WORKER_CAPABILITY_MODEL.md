# Sentinel Worker Capability Model (WS-3)

**Status:** implemented. Proven by `scripts/test_worker_least_privilege.py`
(real PostgreSQL + real Redis, no mocks).

## 1. Threat model

**Adversary:** a compromised scan worker — arbitrary code execution inside a
worker process/container, with everything that process legitimately holds.

**Before WS-3**, a compromised worker held:
- `SENTINEL_DATABASE_URL` — god credentials: read/write every table,
  every tenant (users, auth sessions, password-reset tokens, audit log,
  all targets' encrypted credential blobs).
- `SENTINEL_VAULT_KEY` — the master key decrypting **every** target's
  stored credentials (`targets.auth_config_enc`) for **all** tenants.
- `SENTINEL_JWT_SECRET` — mint/forge API tokens for any user (it never
  needed it; it just had it via the shared env file).
- `SENTINEL_OAST_API_KEY` — the shared OAST service master key.
- Unrestricted Redis (no AUTH at all): the broker, result backend, the
  API's login rate-limiter counters, everything.

That was a **multi-tenant total compromise** from one worker, mitigated
only by deployment controls (container isolation, NetworkPolicy).

**After WS-3**, the worker's ambient authority is:

| Secret / credential | Before | After |
|---|---|---|
| DB credentials | god role | `sentinel_worker`: table/column grants + RLS scoped to the one assigned scan (§2) |
| `SENTINEL_VAULT_KEY` | held | **not set** on workers; per-scan envelope instead (§3) |
| `SENTINEL_JWT_SECRET` | held (unused) | **not set** on workers (worker never used it; verified by audit) |
| `SENTINEL_OAST_API_KEY` | held | **not set** on workers; per-scan OAST token in the envelope (§5) |
| Redis | unrestricted, no auth | `worker` user: ACL default-deny, only its queue/result/envelope keys (§4) |
| `SENTINEL_LLM_API_KEY` | held | **still held** — residual (§6) |
| Target credentials | all tenants' (via vault key) | only the assigned scan's, for the envelope TTL window (§3) |

## 2. Postgres: `sentinel_worker` role + row-level security

Migration `db/migrations/008_worker_least_privilege.sql`; role created by
`scripts/setup_worker_role.py` (needs CREATEROLE — deliberately not in the
migration, so plain `migrate` without the role is a safe no-op).

**Grants (and only these):**
- `scans`: `SELECT` (whole row — no secret columns) + `UPDATE` limited to
  `(status, started_at, finished_at, risk_score, error)`.
- `scan_tasks`: `SELECT, INSERT, UPDATE` (stage rows).
- `scan_sessions, endpoints, captured_traffic, authz_cells`:
  `SELECT, INSERT`.
- `findings`: `SELECT, INSERT` + column-limited
  `UPDATE(ai_summary, ai_remediation, ai_cluster)` — the reasoning stage
  enriches the worker's own findings with AI summaries; severity/status
  and all other columns are not updatable.
- `evidence, validations, remediations`: `SELECT, INSERT` (scoped via
  their finding).
- `verifications`: `SELECT` (scoped via its finding).
- `reports`: `SELECT, INSERT` (SELECT is required for SQLAlchemy's
  `INSERT ... RETURNING`; RLS still scopes reads to the assigned scan).
- `targets`: `SELECT` on
  `(id, project_id, name, url, allowed_domains, excluded_paths, notes,
  created_at)` — **`auth_config` and `auth_config_enc` excluded**, so even
  `SELECT *` fails. The worker loads the row with those columns deferred
  and never touches them in envelope mode.
- `projects`: `SELECT` on `(id, organization_id)` only.
- `audit_log`: `SELECT, INSERT` (append + own-org chain-head reads).
- **No grant at all** (permission denied, provable): `users`,
  `auth_sessions`, `password_reset_tokens`, `project_members`,
  `organizations`, `scan_schedules`, `integrations`, `integration_outbox`,
  `schema_migrations`.

**Row-level security:** every granted table has `ENABLE ROW LEVEL SECURITY`
with policies keyed on session settings the worker sets at task start
(`worker/orchestrator.py::_scope_session`, via `set_config(..., false)` so
they survive the pipeline's commits; cleared in `run_scan`'s `finally`):
`app.current_scan_id`, `app.current_target_id`, `app.current_project_id`,
`app.current_org_id`. Unset ⇒ every policy evaluates to *no rows* (fail
closed). A compromised worker therefore sees exactly one scan, its target,
its project, and its org's audit slice — other tenants' rows are invisible,
and cross-scan/cross-org writes are rejected.

**What this does NOT cover:**
- RLS is bypassed for table *owners*. If `SENTINEL_WORKER_DATABASE_URL` is
  unset/misconfigured and the worker connects with the API's credentials,
  none of this applies. The proof script's check W0 asserts the role does
  not own the tables; deployment must ensure the worker role is never the
  owner and never a superuser.
- The scheduler/beat (`sentinel.scheduler_tick`) *creates* scans across
  tenants and intentionally keeps the privileged role — it must not run as
  `sentinel_worker` (`worker/tasks.py` documents this).
- A compromised worker can still **write** findings/evidence/audit rows for
  its assigned scan (it must, to do its job) — i.e. it can forge scan
  results for that scan and pollute its org's audit slice. It cannot touch
  any other scan/org.
- Per-scan scoping is enforced at the *database* layer, but the scan-id
  binding itself comes from the task dispatch (see §3 residual).

## 3. Per-scan credential envelope

`common/scan_envelope.py`. At dispatch, the API (the only tier holding
`SENTINEL_VAULT_KEY`) decrypts the target's credential material and
re-encrypts it under a **fresh random per-scan data key** (Fernet). The
envelope is stored in Redis as `sentinel:scanenv:<scan_id>` with a 1-hour
TTL; the worker fetches it with GETDEL at task start and the orchestrator
decrypts it with pure cryptography — no vault key, no DB read, no settings.

Legacy `{"env": "VAR"}` indirections are resolved by the API at dispatch
against the API's environment. The worker-side `{"env"}` seam
(`worker/auth_engine._resolve_secret`) and the vault-direct path
(`resolve_target_auth_config`) remain **only** for backward compatibility
(dev/tests); the vault-direct path raises when the worker runs under
`SENTINEL_WORKER_DATABASE_URL`, and the orchestrator fails closed (refuses
to silently run an anonymous scan) when a target has credential material
but no envelope arrived and no vault key is set.

**What this does NOT cover (stated plainly):**
- The envelope is a **bearer capability**: a compromised worker *for that
  scan* recovers *that scan's* target credentials — inherent, since it must
  log in to the target. What it can no longer do is pivot to any other
  target's credentials or decrypt the at-rest vault blobs.
- Anyone who can read the worker's Redis keyspace during the TTL window
  (or a Redis persistence snapshot) can grab the envelope. Mitigations in
  place: Redis ACL (§4), GETDEL-on-pickup, short TTL, and never putting the
  envelope in the Celery message or task logs. Residual: encrypt the Redis
  persistence volume / run Redis on a private network — a deployment
  control, not code.
- Envelope↔scan binding relies on the dispatcher writing the right key.
  A compromised *API* is out of scope (it legitimately holds everything).

## 4. Redis ACLs

`deploy/redis-worker.acl` (rendered with a generated password by
`scripts/setup_worker_redis.py`; the worker tier gets
`SENTINEL_WORKER_REDIS_URL=redis://worker:<pw>@…`, the API/beat keep the
unrestricted URL). The `worker` user is default-deny (`-@all`) plus only:
`+@connection`, `+@transaction`, `+@scripting`, the list/string/pub-sub
commands Celery/kombu and the envelope fetch need, on key patterns
`celery*`, `_kombu*`, `sentinel:scanenv:*`, `sentinel:worker:*`.

Proven: `SET`/`GET` on `sentinel:ratelimit:*` and `sentinel:api:*` →
NOPERM; `FLUSHDB`, `CONFIG`, `KEYS *`, `INFO`, `DEBUG` → NOPERM; broker
queue ops, result-backend keys, and envelope GETDEL work.

**What this does NOT cover:** the worker can still read *its own* queue's
messages (inherent — it processes them) and can `PUBLISH` on
`celery.pidbox`. It cannot reach other tenants' limiter counters or API
state. Redis AUTH is not TLS: on an untrusted network use TLS/proxy —
deployment control.

## 5. Task-scoped identity (audit + what was implemented)

Audit of every shared secret the worker touched (worker→anything auth):

| Secret | Used by worker? | After WS-3 |
|---|---|---|
| `SENTINEL_JWT_SECRET` | **Never** (verified: no reference in `worker/`) | Removed from worker env |
| `SENTINEL_VAULT_KEY` | Yes (vault-direct decrypt) | Removed; envelope replaces it |
| DB god credentials | Yes | Restricted role + RLS (§2) |
| Redis (shared/none) | Yes (broker) | Per-tier ACL user (§4) |
| `SENTINEL_OAST_API_KEY` | Yes, in `real` OAST mode | **Per-scan OAST token** (below) |
| `SENTINEL_LLM_API_KEY` | Yes (reasoning layer calls external LLM) | **Residual** — external key, cannot be scoped without a proxy |
| browser-worker | No auth (network-level only) | Residual — relies on NetworkPolicy |

**Implemented:** per-scan OAST API tokens (`oast/service.py`). The API
mints a token via `POST /api/scan-tokens` (master key only), scoped to one
`scan_id` with a 2h TTL, and places it in the credential envelope. The
service accepts the master key (full access) or a valid per-scan token
(scoped: register/poll/correlate only for its own scan; admin endpoints
403). The worker's OAST provider (`oast/__init__.py:RealOASTProvider`)
sends the per-scan token *instead of* the master key, so
`SENTINEL_OAST_API_KEY` is omitted from worker deployments. Raw tokens are
never stored (sha256 only), mirroring the existing callback-token design.

**Residuals (could not be de-privileged, and why):**
- **`SENTINEL_LLM_API_KEY`**: the reasoning layer calls an external
  LLM API directly from the worker with a single account key. There is no
  in-repo service to mint per-task tokens against; scoping it requires an
  LLM proxy that issues per-scan credentials — future work. A compromised
  worker can spend the account's LLM quota / exfiltrate scan summaries to
  the LLM provider (summaries already go there by design).
- **browser-worker**: no auth between worker and browser-worker; isolation
  is purely `k8s/networkpolicy-worker.yaml`. A compromised worker can drive
  the browser worker arbitrarily within network reach.
- **Egress**: the worker legitimately makes network requests to targets;
  a compromised worker can exfiltrate its scan's credentials to any
  allowlisted target domain (inherent to authenticated scanning) — the
  EgressGuard still bounds *where*, but the target itself is trusted with
  the creds by design.
- **Evidence store**: the worker writes evidence files to the shared
  volume; a compromised worker can read/overwrite other scans' evidence
  files on that volume (filesystem, not DB-scoped). Per-scan directories
  + read-only mounts for other scans are deployment work.

## 6. Behavior changes (explicit)

1. `worker/orchestrator.py::run_scan(scan_id, credential_envelope=None,
   credentials_expected=False)` — new optional params; RLS session scoping
   on Postgres; target loaded with credential columns deferred.
2. `worker/orchestrator.py::resolve_target_auth_config` — legacy only;
   raises under `SENTINEL_WORKER_DATABASE_URL`.
3. New fail-closed: target has credential material but no envelope and no
   vault key ⇒ scan raises instead of running anonymously.
4. `worker/tasks.py::run_scan_task(scan_id, credentials_expected=False)` —
   fetches+deletes the envelope from Redis at pickup. Celery beat
   (`scheduler_tick_task`) deliberately keeps the privileged DB URL but now
   dispatches scheduled scans through the API's `enqueue_scan`, so
   scheduled *authenticated* scans also get a per-scan envelope
   (`worker/scheduler.py::tick`'s `launch` contract is now
   `Callable[[Scan, Target], Any]`; `scripts/run_scheduler.py` updated to
   match).
5. `api/app/routers/scans.py::enqueue_scan(scan_id, db, target)` — builds
   the envelope at dispatch, stores it in Redis (TTL 1h), passes
   `credentials_expected` to the task. Eager mode passes the envelope
   in-process.
6. `common/celery_app.py` — broker/backend prefer `SENTINEL_WORKER_REDIS_URL`.
7. `common/config.py` — new `worker_database_url`, `worker_redis_url`
   (empty ⇒ legacy fallback with a warning in the docs).
8. OAST service: new `oast_api_tokens` table (auto-created),
   `POST /api/scan-tokens`, scoped key checks; per-scan tokens 403 on
   admin endpoints. Master-key behavior unchanged.
9. `docker-compose.yml` — worker service: hardened to least privilege —
   no `env_file: .env`, no privileged DB/Redis URLs, no JWT secret, vault
   key, OAST master key, or bootstrap credentials; only
   `SENTINEL_WORKER_DATABASE_URL` / `SENTINEL_WORKER_REDIS_URL` (required,
   fail-fast) plus non-secret scan config. Scheduler/API remain the
   privileged control-plane services.
10. Migration `008_worker_least_privilege.sql` is a safe no-op when the
    `sentinel_worker` role does not exist.
11. Worker DB sessions use `expire_on_commit=False` so a post-commit ORM
    refresh never re-SELECTs Target's denied credential columns; scalars
    needed after commits are snapshotted into locals.
12. Integration fan-out (Slack/Jira/webhook) is skipped when
    `SENTINEL_WORKER_DATABASE_URL` is set — the worker role has no grant
    on the `integrations` tables (they hold third-party credentials), so
    the API tier owns dispatch. **Behavior change:** scans completed by a
    restricted worker no longer fan out from the worker; an API-side
    completion hook is future work. (Legacy privileged mode still
    dispatches.)

## 7. Deployment checklist (what the operator must do)

1. `scripts/setup_worker_role.py` as a superuser → store
   `SENTINEL_WORKER_DATABASE_URL` in the worker's secret manager.
2. `scripts/setup_worker_redis.py` → start Redis with the rendered ACL →
   store `SENTINEL_WORKER_REDIS_URL` in the worker's secret manager.
3. Worker env: set the two URLs above; **unset** `SENTINEL_DATABASE_URL`,
   `SENTINEL_VAULT_KEY`, `SENTINEL_JWT_SECRET`, `SENTINEL_OAST_API_KEY`.
4. Beat/scheduler keeps the privileged env (it creates scans) and now
   dispatches through `enqueue_scan` so scheduled authenticated scans get
   envelopes too.
5. Still required from deployment (not code): k8s NetworkPolicy (shipped),
   container isolation, TLS to Redis/Postgres, encrypted Redis persistence,
   backups, per-tenant DB credentials (future work — the current model is
   per-*scan* scoping inside one shared database).

## 8. Blunt summary: what a compromised worker can still do

- Read/write **its assigned scan's** rows and its org's audit slice; forge
  that scan's findings.
- Recover **that scan's** target credentials (bearer envelope) for the TTL
  window and exfiltrate them to the target or any egress-allowed host.
- Spend LLM quota via the shared `SENTINEL_LLM_API_KEY`; drive the
  browser-worker; read/write the shared evidence volume.
- It **cannot**: read any other tenant's rows, users, auth sessions,
  password-reset tokens, other targets' credential blobs, or the master
  vault/JWT/OAST keys; run dangerous Redis commands; or touch the API's
  Redis keyspace. Those claims are proven by
  `scripts/test_worker_least_privilege.py`, not asserted.
- **Integration fan-out gap:** the restricted worker skips notification
  dispatch (it cannot read the `integrations` tables), so scans completed
  by a restricted worker do not currently fan out to Slack/Jira/webhooks —
  an API-side completion hook is future work (documented behavior change,
  §6 item 12).
