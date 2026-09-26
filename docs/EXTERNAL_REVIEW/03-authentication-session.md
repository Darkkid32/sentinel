# 03 — Authentication and Session Management

## Password policy

- User passwords: min 8 chars, max 72 (bcrypt 72-byte limit enforced by callers; `common/schemas.py:142,197,202`).
- Bootstrap owner password: min 12 chars in production config validation (`common/config.py:224`).
- Hashing: bcrypt via `common/auth.py::hash_password` / `verify_password`.
- Production startup refuses to boot unless `SENTINEL_JWT_SECRET`, `SENTINEL_OAST_API_KEY`, `SENTINEL_VAULT_KEY` are set, non-default, and long enough (`common/config.py::validate_production_settings`, mirrored by `scripts/production_readiness.py` check 2 and statically asserted by check 10 on `api/app/main.py`).
- **Gaps (honest):** no breached-password-list checking; TOTP MFA is mandatory for owner/admin roles and opt-in for analyst/viewer — see "Multi-factor authentication (WS-2)" below and ASVS 4.3.1 in 12-owasp-mapping.md.

## Login rate limiting

- Keyed on derived client IP **and** account; both IP and account keys are blocked (`common/rate_limit.py`).
- Derived client IP: `derive_client_ip(peer_host, x_forwarded_for)` — peer comes from the ASGI connection (`request.client.host`), never a header; `X-Forwarded-For` is honored only when the direct peer is inside `SENTINEL_TRUSTED_PROXIES` (CIDR list); then the rightmost untrusted XFF entry is the client IP (right-to-left walk past trusted entries; all-trusted → leftmost; malformed entries skipped; never returns empty, never raises). Uvicorn runs `--no-proxy-headers` (`api/Dockerfile`) so the peer cannot be spoofed by a header before the app sees it.
- Distributed (Redis-backed) in production: `SENTINEL_RATE_LIMIT_REDIS_URL` set → shared counter; unset → in-memory per-process limiter (dev/single-replica only; production readiness gate check 5 fails without Redis).
- Fail-closed: Redis down → login returns **503 "login temporarily unavailable"** (never 401/200), resumes cleanly after Redis recovers. Known and unknown accounts are throttled identically (no account-enumeration oracle). Proven: `scripts/test_redis_ratelimit.py` (last reported PASS) and multi-replica: `scripts/test_multireplica_ratelimit.py` (3 API replicas, global limit enforced across replicas; T1/T2/T3 PASS).

## Refresh-token rotation

- JWT access tokens: short-lived (default `SENTINEL_JWT_ACCESS_MINUTES=15`), signed HS256; refresh tokens: default `SENTINEL_JWT_REFRESH_DAYS=7`, carrying `sub` + `fam` (family id).
- Server keeps the SHA-256 of the *current* refresh-token jti per family (`auth_sessions.current_token_hash`); raw tokens are never stored.
- `common/sessions.py::rotate_session`: validates signature, takes a row-level lock (`SELECT ... FOR UPDATE` on Postgres) to serialize concurrent refreshes of the same family (a real race found and fixed in Phase 6: two racing refreshes both returned 200 on PostgreSQL without the lock), rotates to a new jti, and — if the presented jti is valid but not current — treats it as **reuse**: revokes the whole family and raises `ReuseDetected` (401; message `refresh token reuse detected for family <id>`).
- Reuse detection works across replicas (proven in `scripts/test_multireplica_ratelimit.py` T2, including the concurrent-refresh race: exactly one winner).

## Session lifecycle

- `POST /auth/login` → creates a token family (`common/sessions.py::create_session`), returns access + refresh tokens (`api/app/routers/auth.py:108-136`).
- `POST /auth/refresh` → rotates; `POST /auth/logout` → revokes the family; `GET /auth/sessions` lists families; `DELETE /auth/sessions/{family_id}` revokes one (after re-authentication of ownership — the family must belong to the caller).
- Access-token expiry is enforced server-side on every request (`get_current_user`); refresh TTL is enforced at decode (`common/auth.py`).

## Password reset

- `POST /auth/password-reset/request` always returns 200 (even for unknown emails — no enumeration oracle).
- Outstanding reset tokens for the user are invalidated first (single-use); new token is `secrets.token_urlsafe(32)`, **30-minute expiry** (`_RESET_TOKEN_MINUTES = 30`), stored as SHA-256 hash only (`auth_mod.hash_token_id`).
- Delivery via the integrations outbox/email path (`_deliver_reset_token`); a dev seam returns the token in the response **only in non-production**.
- `POST /auth/password-reset/confirm` validates the hash, checks expiry, consumes the token, and revokes the user's sessions.
- Reset events are audited (`auth.password_reset_requested`).

## Multi-factor authentication (WS-2: TOTP)

- TOTP per RFC 6238/RFC 4226 (stdlib `hmac`/`hashlib` SHA-1, 30-second period, 6 digits, ±1-step window; 20-byte secrets) — no third-party TOTP dependency.
- **Mandatory for `owner` and `admin`** (`SENTINEL_MFA_REQUIRED_ROLES`, default `"owner,admin"`); opt-in for `analyst`/`viewer`.
- Two-step login: a correct password returns only a short-lived (default 10 min) `mfa_pending` JWT — **no access/refresh tokens, no `AuthSession`** — until TOTP or a single-use recovery code verifies. Owners/admins without MFA get an enrollment-purpose pending token and cannot obtain a session until enrollment completes.
- Secrets stored encrypted with the existing Fernet vault; enrollment confirm requires a valid current code before the secret is activated (pending secret never becomes active on its own).
- 10 recovery codes (`XXXX-XXXX-XXXX`), SHA-256 hashes only, single-use under `FOR UPDATE`, exhaustion flagged; enabling/disabling/regenerating revokes all sessions.
- No password-only self-service disable: self-disable requires current TOTP or an unused recovery code. Admin-assisted reset (`POST /users/{id}/mfa/disable`) is RBAC-gated and audited — cannot target owners/admins, cannot target self; users cannot reset their own MFA through it.
- TOTP verification and enrollment-confirm are rate-limited through the distributed limiter (fail-closed on Redis outage), with purpose-bound pending tokens (enroll vs verify) rejected cross-purpose (403).

## Evidence

- `scripts/test_phase5_auth.py` — fail-closed secrets, rate limiting, token rotation, reuse detection, sessions, password reset (last reported ALL PASS).
- `scripts/test_mfa.py` — **76/76** against real PostgreSQL 16 + Redis 7.4: RFC 6238 Appendix B vectors, pending-token confinement (no tokens/sessions before MFA), replay/dead-code rejection, recovery-code exhaustion, session revocation on disable/reset, admin-RBAC denials (403 on owner/self), 429 throttle with Retry-After, migration-009 schema checks, audit-chain verification.
- `scripts/test_multireplica_ratelimit.py` — global login limit, cross-replica rotation/reuse, concurrent-refresh race fix (last reported PASS).
- `scripts/test_trusted_proxy.py` — 22 unit + 9 integration (last reported 31/31).
- `scripts/security_gate.py` / `scripts/security_gate_pg.py` — run the auth suites as pipeline stages.
