# Sentinel API reference (Phase 4)

Base URL: `http://localhost:8000`. All endpoints except `GET /health`,
`POST /auth/login` and `POST /auth/refresh` require a JWT bearer token.

## Auth flow

```
POST /auth/login            {"email","password"} -> {access_token, refresh_token, expires_in}
GET  /auth/me               bearer -> {id, email, organization_id, role}
POST /auth/refresh          {"refresh_token"} -> {access_token, expires_in}
```

- Passwords are bcrypt-hashed; tokens are signed JWTs (`SENTINEL_JWT_SECRET`).
- Access tokens live `SENTINEL_JWT_ACCESS_MINUTES` (default 15); refresh
  tokens `SENTINEL_JWT_REFRESH_DAYS` (default 7).
- Every request re-validates the user against the DB, so role changes and
  deactivation take effect immediately (no waiting for token expiry).
- Every auth event (login success/failure, refresh) is audit-logged.
- The first-ever API startup seeds an owner from
  `SENTINEL_BOOTSTRAP_OWNER_EMAIL` / `SENTINEL_BOOTSTRAP_OWNER_PASSWORD`
  (only when the users table is empty).
- The old `X-API-Key` seam is removed. Unauthenticated requests get `401`.

### SSO seam (stub)

`SENTINEL_OIDC_ISSUER / _CLIENT_ID / _CLIENT_SECRET / _REDIRECT_URL` are
config placeholders only — no provider is wired up. To plug in an OIDC
provider: add an `/auth/oidc/callback` route that validates the ID token,
maps claims to (email, org, role), creates/links the `User` row, and mints
Sentinel JWTs via `common/auth.py`. See `docs/DEPLOYMENT.md`.

## RBAC matrix

Roles form a hierarchy: `viewer < analyst < admin < owner`.

| Capability | viewer | analyst | admin | owner |
|---|---|---|---|---|
| Read scans/findings/reports/endpoints/diff/trends | ✅ | ✅ | ✅ | ✅ |
| Create/kill scans, verify-fix, manage schedules | ❌ | ✅ | ✅ | ✅ |
| Manage targets, credentials, integrations, project members | ❌ | ❌ | ✅ | ✅ |
| Manage users (create/update/delete) | ❌ | ❌ | ✅* | ✅ |
| Query audit log | ❌ | ❌ | ✅ | ✅ |
| Manage organization | ❌ | ❌ | ❌ | ✅ |

\* Admins can only manage `analyst`/`viewer` accounts (never `owner`/`admin`)
— privilege-escalation guard. Owners manage everyone; the last active owner
cannot be deleted.

Cross-org access returns `404` (never `403`) so resource existence doesn't
leak across organizations.

### Tenancy model

- A user belongs to exactly one organization with one role.
- `POST /organizations` (any authenticated user) creates an org and **moves
  the caller into it as owner**. (Known limitation, documented for a future
  multi-org membership model.)
- Projects have an explicit member list. Owners/admins see every project in
  their org; analysts/viewers only see projects they are members of (the
  project creator is auto-added).
- `POST /projects/{id}/members` / `DELETE .../members/{user_id}` (admin+).

## Endpoint reference

### Catalog
| Method & path | Role | Notes |
|---|---|---|
| `POST /organizations` | any | creates org, caller becomes owner |
| `GET /organizations` | any | caller's org |
| `GET /organizations/{id}` | any | 404 if foreign |
| `POST /projects` | admin+ | creator auto-added as member |
| `GET /projects/{id}` | any | membership-checked |
| `GET/POST /projects/{id}/members` | any / admin+ | list / add |
| `DELETE /projects/{id}/members/{uid}` | admin+ | remove |
| `POST /targets` | admin+ | `auth_config` legacy JSON accepted |
| `GET /targets/{id}` | any | `auth_config` redacted |
| `DELETE /targets/{id}` | admin+ | cascades scans |
| `POST /targets/{id}/credentials` | admin+ | encrypts to vault |
| `GET /targets/{id}/credentials` | admin+ | redacted metadata only |
| `DELETE /targets/{id}/credentials` | admin+ | clears vault blob |
| `GET /targets/{id}/endpoints` | viewer+ | attack-surface nodes |

### Scans & findings
| Method & path | Role | Notes |
|---|---|---|
| `POST /scans` | analyst+ | enqueues (Celery) or inline (eager) |
| `GET /scans/{id}` | viewer+ | |
| `POST /scans/{id}/kill` | analyst+ | 409 if already terminal |
| `GET /scans/{id}/findings` | viewer+ | risk-ordered |
| `GET /scans/{id}/diff` | viewer+ | new/recurring/resolved vs previous completed scan of the target |
| `GET /scans/{id}/report` | viewer+ | HTML report metadata |
| `GET /scans/{id}/report.html` | viewer+ | HTML file |
| `GET /scans/{id}/report.pdf` | viewer+ | PDF generated on demand (reportlab) |
| `GET /scans/{id}/authz-matrix` | viewer+ | |
| `GET /scans/{id}/sessions` | viewer+ | redacted session metadata |
| `POST /findings/{id}/verify-fix` | analyst+ | re-runs validation, records Verification |
| `GET /findings/{id}/verifications` | viewer+ | |

### Schedules (analyst+)
| Method & path | Notes |
|---|---|
| `POST /targets/{id}/schedules` | `{name, interval_seconds>=60}` **or** `{cron: "0 */6 * * *"}` (croniter), `profile`, `config` overrides |
| `GET /targets/{id}/schedules` | list |
| `PATCH /targets/{id}/schedules/{sid}` | update incl. enable/disable |
| `DELETE /targets/{id}/schedules/{sid}` | delete |

Firing: `scripts/run_scheduler.py` (one-shot / loop; eager mode runs scans
inline) or the Celery beat task `sentinel.scheduler_tick` (every 60s, see
`docker-compose.yml` `scheduler` service).

### Trends & diff
- `GET /projects/{id}/trends?days=30` (viewer+) — per-day buckets:
  `{date, scans, total, by_severity: {Critical: n, ...}}` across completed scans.
- `GET /scans/{id}/diff` (viewer+) — fingerprint-based
  (`check_id|title|endpoint|parameter`): `{previous_scan_id, new[], recurring[], resolved[]}`.

### Integrations (admin+)
| Method & path | Notes |
|---|---|
| `POST /projects/{id}/integrations` | `{kind: slack\|jira\|webhook\|email, name, config, severity_threshold}` |
| `GET /projects/{id}/integrations` | config redacted |
| `PATCH .../{iid}` | update incl. enable/disable |
| `DELETE .../{iid}` | delete |
| `GET /projects/{id}/integrations/outbox` | dispatch history |

On scan completion the dispatcher fans out: a summary event per enabled
integration, plus per-finding events for findings at/above
`severity_threshold` (Jira creates one issue per such finding). With
`SENTINEL_INTEGRATIONS_STUB=true` (default) dispatches are **recorded to the
outbox table, no network**. Live mode enforces the egress guard on every
request (https scheme + private-IP DNS blocking, `trust_env=False`). The
`email` kind is a **stub**: it logs instead of sending (clearly marked).

### Users & audit (admin+/owner)
| Method & path | Role | Notes |
|---|---|---|
| `POST /users` | admin+ | `{email, password>=8, role}` in caller's org |
| `GET /users` | admin+ | org users |
| `PATCH /users/{id}` | admin+ | role / is_active |
| `DELETE /users/{id}` | admin+ | never self, never last owner |
| `GET /audit-log` | admin+ | filters: `action`, `actor`, `since`, `until`, `limit` |

## Credential vault

`POST /targets/{id}/credentials` stores credential material encrypted with
Fernet (`SENTINEL_VAULT_KEY`) in `targets.auth_config_enc`. The scanner
decrypts in memory at scan time; the API never returns plaintext (reads are
redacted), never logs it. Legacy plaintext `auth_config` JSON (incl.
`{"env": ...}` indirection) is still read; the encrypted blob wins on key
conflicts. Swap in HashiCorp Vault by implementing `VaultProvider`
(`common/vault.py`) — see `docs/DEPLOYMENT.md`.

## Error codes

`400` validation · `401` missing/invalid/expired token · `403` insufficient
role · `404` not found *or* foreign-org (deliberate) · `409` conflict (e.g.
kill on finished scan) · `503` vault not configured.
