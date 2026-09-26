# TOTP MFA for Sentinel (Phase 8, WS-2)

Closes the ASVS 4.3.1 gap ("verify admin interfaces use MFA"). Scope is
deliberately **TOTP only** (RFC 6238 / RFC 4226). WebAuthn / passkeys are
explicitly out of scope (see Residual risks).

## Design decision: mandatory vs opt-in

- **Mandatory for `owner` and `admin`** (configurable via
  `SENTINEL_MFA_REQUIRED_ROLES`, default `"owner,admin"`). Rationale: these
  roles can read every project's findings, manage users, and rotate
  credentials — the blast radius of a password-only compromise is the whole
  tenant. A security-assessment SaaS cannot credibly leave its most
  privileged logins on a single factor.
- **Opt-in for `analyst` and `viewer`** (available, not required). Their
  blast radius is bounded by project membership and read-mostly access;
  forcing MFA on every read-only seat would push users toward shared
  accounts, which is worse.

Enforcement point: at password login. An owner/admin without MFA enrolled
receives `mfa_setup_required: true` plus an **enroll-purpose** MFA-pending
token — no session, no tokens, no API access until enrollment completes.
There is no bypass: the pending token authorizes only
`POST /auth/mfa/enroll/start|confirm`.

## Login flow (explicit behavior change)

`POST /auth/login` now returns `LoginOut`:

| situation | response |
|---|---|
| password ok, no MFA | `access_token` / `refresh_token` as before |
| password ok, MFA enrolled | `mfa_required: true` + `mfa_pending_token` (NOT a session) |
| password ok, owner/admin, MFA not enrolled | `mfa_setup_required: true` + `mfa_pending_token` (purpose=enroll) |

The MFA-pending token is a short-lived JWT (`type: "mfa_pending"`,
default TTL `SENTINEL_MFA_PENDING_MINUTES=5`) carrying `purpose`
(`verify` | `enroll`). It is **rejected everywhere else** (wrong token
type on `/auth/refresh`, purpose mismatch across MFA endpoints). No
`AuthSession` row is created until the second factor verifies — the
password step alone can never mint a session for an MFA user.

`POST /auth/mfa/verify {mfa_pending_token, totp_code | recovery_code}`
exchanges the pending token for real access + refresh tokens (exactly one
of the two codes; both/neither → 400).

## Enrollment

Two-step, secret shown once:

1. `POST /auth/mfa/enroll/start` — credential: enroll-purpose pending
   token (fresh password login, ≤5 min old) **or** a live access token
   (opt-in / re-enrollment from an active session). Generates a 160-bit
   secret, stores it **Fernet-encrypted** (`users.pending_totp_secret_enc`,
   same vault as target credentials; enrollment refuses with 503 if
   `SENTINEL_VAULT_KEY` is unset — fail closed, never silently skip MFA).
   Returns the `otpauth://` provisioning URI + secret **once**.
2. `POST /auth/mfa/enroll/confirm {totp_code}` — proves the authenticator
   app was provisioned. On success: secret promoted to
   `users.totp_secret_enc`, `mfa_enabled=true`, 10 recovery codes issued
   (plaintext returned once), **all existing sessions revoked**
   (`reason=mfa_enabled`), audited as `auth.mfa_enabled`.

## Recovery codes

- 10 codes (`SENTINEL_MFA_RECOVERY_CODE_COUNT`), format `XXXX-XXXX-XXXX`
  from an unambiguous alphabet. **Only SHA-256 hashes stored**
  (`mfa_recovery_codes.code_hash`, globally unique); plaintext exists only
  in the generation response.
- Single-use: consumed via `used_at` under a row lock (`FOR UPDATE`), so
  concurrent use of one code succeeds at most once. Use is audited
  (`auth.mfa_recovery_code_used`, with remaining count).
- Regeneration: `POST /auth/mfa/recovery-codes/regenerate` from an
  authenticated session + current TOTP; old codes invalidated, new set
  returned once, audited. Sessions are NOT revoked (caller proved
  possession of the enrolled factor).
- **Exhaustion behavior (defined):** when zero unused codes remain,
  TOTP login keeps working; the login/verify responses carry
  `recovery_codes_exhausted: true` and `recovery_codes_remaining: 0` as
  the signal to regenerate from an authenticated session. A recovery-code
  login with zero codes left is impossible (no valid code exists), and a
  user who has lost *both* the authenticator and all codes must use the
  admin-assisted reset below.

## Session revocation hooks

Enabling, self-disabling, and admin-assisted disabling MFA all call the
existing `sessions.revoke_all_user_sessions()`:

| event | reason | audit action |
|---|---|---|
| enroll confirmed | `mfa_enabled` | `auth.mfa_enabled` |
| self disable | `mfa_disabled` | `auth.mfa_disabled` |
| admin-assisted disable | `mfa_admin_disabled` | `auth.mfa_admin_disabled` |

The caller's own session is included: after any of these, the client must
log in again (and for owner/admin, re-enroll before a session exists).

## Brute-force throttling

`POST /auth/mfa/verify` is throttled through the **same distributed
limiter** as password login (`common/rate_limit.py`, Redis-backed when
`SENTINEL_RATE_LIMIT_REDIS_URL` is set) with `mfa:`-prefixed keys
(`mfa:ip:<ip>`, `mfa:acct:<email>`) — a separate budget from password
logins, so password-guessing cannot eat the TOTP budget or vice versa.
Same fail-closed semantics: limiter unreachable → 503, attempt refused.
Exceeding the limit → 429 with `Retry-After`. TOTP verification window is
±1 step (30 s) with constant-time comparison.

## MFA reset requirements (account-takeover analysis)

There is **intentionally no self-service password-only MFA reset**: a
stolen password alone must never strip the second factor (that would
reduce MFA to password-only auth against exactly the attacker MFA is
meant to stop).

Allowed reset paths, in order of preference:

1. **Recovery code** (user has codes): `POST /auth/mfa/verify` with a
   recovery code → full session → `POST /auth/mfa/disable` (with TOTP or
   another recovery code) or re-enroll. Code use audited; sessions revoked.
2. **Self-service disable with factor proof**: `POST /auth/mfa/disable`
   requires the current TOTP code **or** an unused recovery code.
   Password-only disable is **refused** (400/401). This is the tested
   "reset without recent password auth is refused" property: presenting
   only a password (or nothing) never disables MFA.
3. **Admin-assisted reset** (lost authenticator AND lost codes):
   `POST /users/{user_id}/mfa/disable` by an owner, or by an admin for
   analyst/viewer only (same `user_can_manage` privilege rules as user
   management — admins can never reset an owner/admin). Requires:
   - the admin's own live session (no anonymous reset),
   - the target is in the admin's org (cross-org → 404),
   - the admin cannot reset their *own* MFA here (would bypass possession
     proof; self-service endpoint instead).
   Effects: MFA state + codes wiped, **all target sessions revoked**,
   audited as `auth.mfa_admin_disabled` with the admin as actor. For
   owner/admin targets the next login forces re-enrollment.

"Recent password authentication" is enforced structurally: the only
credential that can *start* a fresh enrollment outside an active session
is an enroll-purpose MFA-pending token, which exists only for 5 minutes
after a successful password verification. A stale, expired, wrong-purpose,
or missing token is refused (401/403) — proven in `scripts/test_mfa.py`.

## Storage

- `users.totp_secret_enc` — Fernet-encrypted secret (vault key from
  `SENTINEL_VAULT_KEY`; same mechanism as target credentials).
- `users.mfa_enabled`, `users.mfa_enrolled_at`.
- `users.pending_totp_secret_enc`, `users.pending_enrollment_expires_at`
  — in-flight enrollment (multi-replica safe, no server-side cache).
- `mfa_recovery_codes` — `(user_id, code_hash UNIQUE, used_at)`.
- Migration: `db/migrations/009_mfa.sql` (Postgres); SQLite dev uses
  `create_all`. The restricted `sentinel_worker` role (008) is granted
  **nothing** on the new tables/columns — least privilege by default.

## Residual risks

- **No WebAuthn/passkeys** — out of scope by design (WS-2 is TOTP-only).
  TOTP is phishable; a future pass would add WebAuthn for owner/admin.
- **TOTP replay within the 30 s window** is accepted (standard TOTP
  semantics; no used-code cache — would need Redis-coupled state with its
  own fail-closed story).
- **Authenticator-app provisioning is out-of-band**: the API returns the
  `otpauth://` URI/secret once over the existing TLS-terminated channel;
  QR rendering is UI. If the enrollment response is intercepted, the
  attacker still needs the password to start enrollment.
- **Admin-assisted reset is a social-engineering target**: mitigated by
  audit + full session revocation + RBAC, but an attacker who convinces an
  owner to run it gets the account. Owner actions should be out-of-band
  verified (operational policy, not code).
