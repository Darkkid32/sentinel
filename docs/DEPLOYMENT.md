# Sentinel production deployment guide (Phase 4)

## Services (docker-compose)

`docker compose up --build` starts: `postgres`, `redis`, `browser-worker`,
`oast`, `api` (:8000), `worker` (Celery), `scheduler` (Celery beat, fires
`sentinel.scheduler_tick` every 60s — configured in `common/celery_app.py`
`beat_schedule`), and the demo `test-target` (local smoke tests only; never
expose it).

Migrations run automatically on api/worker startup (`python -m db.migrate`);
the Postgres DDL lives in `db/migrations/` (`004_phase4.sql` adds
users/project_members/scan_schedules/integrations/integration_outbox plus the
vault + fingerprint columns).

## Secrets management

All secrets are env vars (never committed; `.env` is gitignored — copy from
`.env.example`):

| Variable | Purpose | Generate | Rotate |
|---|---|---|---|
| `SENTINEL_JWT_SECRET` | Signs API tokens | `python -c "import secrets; print(secrets.token_urlsafe(64))"` | Change + restart api (all sessions invalidated) |
| `SENTINEL_VAULT_KEY` | Fernet key for the credential vault | `python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"` | See rotation below |
| `SENTINEL_BOOTSTRAP_OWNER_PASSWORD` | First owner | — | Unset after bootstrap; manage users via API |
| `SENTINEL_OAST_API_KEY`, integration tokens | service auth | — | Rotate at the provider, update project integration config |

### Vault key rotation

1. Generate the new key.
2. `SENTINEL_VAULT_KEY_OLD=<old> SENTINEL_VAULT_KEY=<new> python scripts/rotate_vault_key.py`
   — re-encrypts every `targets.auth_config_enc` blob and verifies the
   round-trip before committing each row.
3. Update `SENTINEL_VAULT_KEY` on api + worker, restart.
4. Destroy the old key.

If the vault key is lost, stored credentials are unrecoverable by design
(Fernet authenticated encryption) — re-register them via
`POST /targets/{id}/credentials`.

### Swapping in HashiCorp Vault / KMS

`common/vault.py` defines the `VaultProvider` protocol
(`encrypt_json`/`decrypt_json`). To use HashiCorp Vault instead of Fernet:

1. Implement the protocol against `hvac` (Transit engine `encrypt`/`decrypt`
   maps 1:1 onto the interface).
2. Change `get_vault()` to return your implementation (read its config from
   env: `VAULT_ADDR`, `VAULT_TOKEN` / AppRole / K8s auth).
3. Keep the fail-closed behavior: raise `VaultNotConfigured` when unconfigured.

Nothing else changes: the API and orchestrator only touch the protocol.

### SSO (OIDC) plug-in point

`SENTINEL_OIDC_ISSUER/_CLIENT_ID/_CLIENT_SECRET/_REDIRECT_URL` are config
stubs. To wire a real provider (Okta/Auth0/Keycloak/Azure AD):

1. Add `GET /auth/oidc/login` (redirect to the provider) and
   `GET /auth/oidc/callback` (exchange code, validate ID token).
2. Map claims → `(email, org, role)`; create or link the `User` row
   (bcrypt password unused for SSO users — set an unusable random hash).
3. Mint Sentinel JWTs with `common/auth.create_access_token` so the rest of
   the RBAC stack works unchanged.
4. Optionally map IdP groups → Sentinel roles, and enforce `is_active` from
   the IdP (deprovisioning).

SCIM provisioning is not implemented; manage users via `POST /users` or the
future SCIM endpoint.

## Scaling

- **API**: stateless (JWT) — scale horizontally behind a load balancer.
- **Workers**: Celery workers are the scan executors; scale `worker` replicas
  with the scan queue. Scans are CPU/network-bound, not memory-heavy; keep
  `task_acks_late` + `prefetch_multiplier=1` semantics.
- **Browser worker**: Playwright is the bottleneck (one Chromium per render);
  run dedicated replicas, raise `shm_size`, and tune
  `SENTINEL_BROWSER_PAGE_CAP`.
- **Scheduler**: exactly one `scheduler` (beat) replica — two beats would
  double-fire schedules. For HA, use a distributed beat scheduler
  (e.g. redbeat) with a lock.
- **Postgres**: the source of truth for findings/audit. Tune connection pool
  (`pool_pre_ping` is on); findings tables grow per scan — partition or
  archive old scans per your retention policy.

## Network & safety in production

- `SENTINEL_ALLOW_PRIVATE_IPS=false` (default). The scanner's EgressGuard
  (allowlist + scheme + private-IP DNS blocking, `trust_env=False`) is
  enforced at the transport layer for scan traffic, OAST polling, and
  integration dispatch (public-only variant for customer-configured
  endpoints).
- Deploy workers in an isolated network segment; the scanner is a loaded
  tool. Never point scans at infrastructure you don't own (canary-only PoI,
  no destructive payloads, Safe Mode = passive checks only).
- Put the API behind TLS (terminate at the LB / ingress); JWTs are bearer
  tokens — never log them.
- Integration dispatch in live mode (`SENTINEL_INTEGRATIONS_STUB=false`)
  makes outbound HTTPS to customer-configured URLs; keep stub mode on until
  integrations are actually configured.

## Backups

- **Postgres**: `pg_dump` on a schedule; test restores. The DB holds
  findings, audit log, vault ciphertext (useless without the vault key —
  back that up separately, e.g. in your cloud KMS / secret manager).
- **Evidence dir** (`/data/evidence` volume): backs the report files and
  finding blobs referenced by `storage_path`. Snapshot the volume alongside
  the DB.
- **Audit log**: append-only by convention — don't delete rows; export
  (`GET /audit-log`) to your SIEM for long-term retention.

## Health & ops endpoints

- `GET /health` (unauthenticated) — liveness.
- `GET /audit-log` (owner/admin) — who did what, org-scoped.
- `GET /projects/{id}/integrations/outbox` (admin) — dispatch history incl.
  failures.

## Local / dev parity

`scripts/run_scheduler.py` is the dev-mode scheduler (one-shot with
`--once`, or loop). The smoke tests (`scripts/smoke_test*.py`) run the whole
stack on loopback with SQLite + eager tasks; Phase 4's is
`scripts/smoke_test_phase4.py`.
