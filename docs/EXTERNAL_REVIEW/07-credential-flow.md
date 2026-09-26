# 07 — Credential Flow

## Vault → per-scan envelope → worker

```
 tenant configures target credentials (API UI)
        |
        v
 API encrypts auth_config with Fernet under SENTINEL_VAULT_KEY
        |  (common/vault.py; stored in targets.auth_config_enc; never logged/persisted decrypted)
        v
 scan dispatched (api/app/routers/scans.py::enqueue_scan)
        |
        +-- API decrypts auth_config (only tier holding the vault key)
        +-- re-encrypts under a FRESH RANDOM per-scan data key (Fernet)
        +-- stores in Redis: sentinel:scanenv:<scan_id>, 1h TTL
        +-- task carries scan_id only (envelope never in Celery message/logs)
        v
 worker picks up task: GETDEL sentinel:scanenv:<scan_id> (single-use)
        |
        +-- decrypts with pure cryptography (no vault key, no DB read)
        +-- target row loaded with auth_config/auth_config_enc DEFERRED (no grant)
        +-- form login: requests POST of {user_field, pass_field} only (worker/auth_engine.py:238-262; no JS executes)
        +-- token login: Authorization header on role session; basic login: HTTPBasicAuth
        v
 scan runs; envelope data key discarded when the scan finishes
```

- Legacy `{"env": "VAR"}` indirections are resolved by the API at dispatch against the API's environment.
- Fail-closed: target has credential material but no envelope arrived and no vault key is set → the orchestrator raises instead of running an anonymous scan.
- **Bearer-capability residual:** the envelope is a bearer token — a compromised worker *for that scan* recovers *that scan's* credentials (inherent: it must log in to the target). What it cannot do is pivot to any other target's credentials or decrypt at-rest vault blobs.
- Anyone able to read the worker's Redis keyspace during the TTL window (or a Redis persistence snapshot) could grab the envelope; mitigations in place: Redis ACL, GETDEL-on-pickup, short TTL, never in the Celery message or task logs. Residual: encrypt the Redis persistence volume / run Redis on a private network — a deployment control.

## JWT / refresh lifecycle

```
 login (POST /auth/login)
        +-- rate-limited (IP + account keys; fail-closed 503)
        +-- bcrypt verify (common/auth.py)
        v
 access token (15 min, HS256, sub+org+role)  +  refresh token (7 days, sub+fam)
        v
 POST /auth/refresh
        +-- decode + signature check
        +-- SELECT ... FOR UPDATE on auth_sessions (serializes concurrent refreshes)
        +-- presented jti == current jti ? rotate (new jti, old invalidated)
        +-- presented jti valid-but-stale ? REUSE: revoke whole family, 401
        v
 logout (POST /auth/logout) revokes the family; password reset revokes all user families
```

Raw refresh tokens and reset tokens are never stored — only SHA-256 hashes (`common/auth.py::hash_token_id`).

## OAST per-scan tokens

```
 API (master SENTINEL_OAST_API_KEY)
        +-- POST /api/scan-tokens (master key only): mints token scoped to one scan_id, 2h TTL, sha256 stored
        +-- token placed in the scan's credential envelope
        v
 worker: RealOASTProvider sends the per-scan token INSTEAD of the master key
        v
 oast/service.py: master key = full access; per-scan token = register/poll/correlate for its own scan only; admin endpoints 403
```

## Database permission model (role matrix)

| Role / credential | Scope | Key tables it can touch |
|---|---|---|
| App/API role (privileged) | all tenants (org-scoped in app code) | all tables; creates scans across tenants (scheduler) |
| `sentinel_worker` | one scan + its target/project/org (RLS) | `scans` (SELECT + UPDATE of 5 status columns), `scan_tasks` (SELECT/INSERT/UPDATE), `findings` (SELECT/INSERT + 3-column UPDATE), `scan_sessions/endpoints/captured_traffic/authz_cells` (SELECT/INSERT), `evidence/validations/remediations` (SELECT/INSERT), `verifications` (SELECT), `reports` (SELECT/INSERT), `targets` (SELECT of 8 non-secret columns), `projects` (SELECT of id+org), `audit_log` (SELECT/INSERT) |
| `sentinel_worker` | **denied** | `users`, `auth_sessions`, `password_reset_tokens`, `project_members`, `organizations`, `scan_schedules`, `integrations`, `integration_outbox`, `schema_migrations`, `auth_config`/`auth_config_enc` columns |
| OAST service | its own store | `oast_api_tokens` (sha256 only) |

RLS session settings: `app.current_scan_id`, `app.current_target_id`, `app.current_project_id`, `app.current_org_id` — unset ⇒ no rows (fail closed). RLS is bypassed for table owners: the worker role must never own tables and never be superuser (proof script check W0).

## Redis ACL model (user → key/command matrix)

| Redis user | Key patterns | Commands | Channels |
|---|---|---|---|
| `api` (privileged tier: API/beat) | `~*` | `+@all` | all |
| `worker` (scan worker) | `~celery*`, `~_kombu*`, `~sentinel:scanenv:*`, `~sentinel:worker:*` | `-@all` + `+@connection +@transaction +@scripting` + list/string ops (blpop/brpop/brpoplpush/lpush/rpush/llen/lrem/ltrim/lrange/lindex) + get/set/getdel/del/expire/pexpire/persist/ttl/exists/type + publish/subscribe/unsubscribe/psubscribe/punsubscribe | `&celery*`, `&_kombu*` |
| `default` | — | `off` (disabled) | — |

Proven: worker `SET`/`GET` on `sentinel:ratelimit:*` / `sentinel:api:*` → NOPERM; `FLUSHDB`, `CONFIG`, `KEYS *`, `INFO`, `DEBUG` → NOPERM; broker queue ops, result-backend keys, envelope GETDEL work. Caveat: Redis AUTH is not TLS — on an untrusted network use TLS/proxy (deployment control).
