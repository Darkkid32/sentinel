# 12 — OWASP Mapping

**Method:** ASVS 4.0 section contents were verified against the real ASVS 4.0 requirement text (official chapter material), not from memory. Only requirements with verified contents are listed. "Evidence" = repo file or a last-reported suite count (NOT re-run for this package). Gaps are stated as gaps.

## ASVS 4.0 — covered

### V2 Authentication
| Req | Verified content | Sentinel evidence | Status |
|---|---|---|---|
| 2.2.1 | Anti-automation against excessive credential attacks | distributed Redis-backed login throttle; keyed on derived IP + account; fail-closed 503; multi-replica global enforcement | covered by test evidence |
| 2.2.3 (related) | account enumeration resistance | login + password-reset-request always uniform (429 shape identical; reset always 200) | covered by test evidence |

### V3 Session Management
| Req | Verified content | Sentinel evidence | Status |
|---|---|---|---|
| 3.1.1 | no session tokens in URLs | access/refresh tokens only in JSON bodies and Authorization headers (`api/app/routers/auth.py`) | covered (code-reviewed) |
| 3.2.1 | new token on authentication | `create_session` mints fresh family + jti on login (`common/sessions.py`) | covered by test evidence |
| 3.2.2 | tokens with ≥64 bits entropy | `secrets.token_urlsafe(32)` reset tokens; JWT jti via `uuid4` | covered (code-reviewed) |
| 3.3.1 | logout/expiration invalidates session | family revocation on logout; expiry enforced server-side (`get_current_user`) | covered by test evidence |
| 3.3.3 | option to terminate sessions after password change | password-reset confirm revokes all user families; per-session delete endpoint | covered (code-reviewed) |
| 3.3.4 | view/revoke active sessions | `GET /auth/sessions`, `DELETE /auth/sessions/{family_id}` | covered (code-reviewed) |
| 3.5.2 | session tokens rather than static API keys | JWT access + rotating refresh family; OAST per-scan tokens are scoped, expiring, one-scan | covered by test evidence |
| 3.5.3 | signed/encrypted stateless tokens; replay/tamper countermeasures | HS256 access tokens; refresh reuse detection revokes the family; server-stored current-jti hash | covered by test evidence |
| 3.7.1 | full login/re-authentication before sensitive changes | credential add/modify requires owner/admin role (role gate on the credentials routers) | covered (code-reviewed) |

### V4 Access Control
| Req | Verified content | Sentinel evidence | Status |
|---|---|---|---|
| 4.1.1 | trusted server-side access control | every protected endpoint depends on `get_current_user`; org scoping re-checked per resource | covered by test evidence (57/57 matrix) |
| 4.1.3 | least privilege | `sentinel_worker` role + RLS; Redis ACL keyspace; OAST per-scan tokens; Redis `default` user off | covered by test evidence (62/62) |
| 4.1.5 | fail-secure | RLS unset ⇒ no rows; envelope missing ⇒ scan refuses; Redis down ⇒ login 503; malformed pin seed ⇒ 400 | covered by test evidence |
| 4.2.1 | IDOR protection | `organization_id` from server-side user record, never request params; cross-org 404/401 | covered by test evidence (57/57 matrix) |
| **4.3.1** | **verify admin interfaces use MFA** | TOTP MFA (RFC 6238/4226, stdlib HMAC-SHA1) mandatory for owner+admin roles (configurable); two-step login issues short-lived `mfa_pending` JWT, never access/refresh or sessions, until TOTP/recovery-code verification; mandatory-enrollment pending token for owner/admin without MFA; 20-byte secrets encrypted with Fernet vault; SHA-256-hashed 10 recovery codes with single-use consumption; disable requires TOTP or recovery code (no password-only self-reset); admin-assisted reset is RBAC-gated, audited, cannot target owner/admin or self; TOTP verify throttled via distributed limiter, Redis-down fail-closed | covered by test evidence (76/76, real PG16 + Redis 7.4: RFC vectors, pending-token confinement, replay/dead-code, exhaustion, revocation, admin-RBAC denials, 429 throttle, audit chain) |

### V6 Cryptography
| Req | Verified content | Sentinel evidence | Status |
|---|---|---|---|
| 6.2.1 | cryptographic modules fail securely (no padding oracle) | Fernet envelope + vault; decryption failures raise, never echo plaintext | covered (code-reviewed) |
| 6.2.2 | industry-proven libraries/algorithms | cryptography lib (Fernet), bcrypt, HS256, SHA-256; no hand-rolled crypto | covered (code-reviewed) |

### V7 Logging / V8 Sensitive Data
| Req | Verified content | Sentinel evidence | Status |
|---|---|---|---|
| 7.1.1 | no credentials/payment details in logs; tokens only irreversibly hashed | `redact()` on audit/outbox paths; raw tokens never stored (sha256 only); vault decrypted memory-only | covered by test evidence (22/22 redaction) |
| 7.1.2 | no other sensitive data in logs | same redaction; secrets are memory-only (`worker/orchestrator.py:56-68`) | covered by test evidence |
| 7.1.3 | log security-relevant events | audit events: auth lifecycle, scan lifecycle, credential/integration changes, password reset | covered (code-reviewed) |
| 7.3.3 | security logs protected against unauthorized access/tampering | PG append-only trigger (UPDATE/DELETE rejected); per-org hash chain with chain verification | covered by test evidence |
| 8.3.1 | means of sensitive data going in headers/body, not query strings | tokens/secrets in bodies and Authorization headers; reset tokens posted in bodies | covered (code-reviewed) |
| 8.3.4 | sensitive-data identification/policy | `redact.py` sensitive patterns; audit detail redaction on the write path | covered by test evidence |
| 8.3.5 | audit access to sensitive data without logging the data | credential changes audited; the audit payload is redacted | covered (code-reviewed) |
| 8.3.7 | encryption of sensitive/private data with confidentiality and integrity | vault Fernet (`auth_config_enc`); per-scan envelope Fernet; at-rest PG encryption is deployment-level (REQUIRES-STAGING) | partially — app-layer crypto covered by test evidence; disk-level encryption NOT evidenced |

### V9 Communications
| Req | Verified content | Sentinel evidence | Status |
|---|---|---|---|
| 9.1.1 | TLS for all client connectivity, no insecure fallback | design: TLS terminates at LB, HSTS emitted in production; **NO real-TLS proof exists** (loopback local runs only) | NOT evidenced (deployment) |
| 9.1.2 | strong cipher suites | **NO proof** (no ingress existed to scan) | NOT evidenced (deployment) |
| 9.1.3 | current TLS versions (1.2/1.3) | **NO proof** | NOT evidenced (deployment) |

### V14 Configuration
| Req | Verified content | Sentinel evidence | Status |
|---|---|---|---|
| 14.2.1 | all components up to date, preferably checked at build time | evidenced 2026-09-25: pip-audit 2.10.1 scanned all 88 installed distributions against the live PyPI vulnerability service — 0 known vulnerabilities (see 14-dependency-evidence.md, 14-pip-audit.json, 14-vuln-scan-summary.md) | evidenced (Python app venv; image-level scan + frozen-pin Docker builds still recommended — residual in 14-dependency-evidence.md) |
| 14.2.4 | dependencies from trusted maintained repositories | packages install from PyPI/NPM (defaults); no vendored mirrors | covered (code-reviewed) |
| 14.2.5 | maintain dependency inventory / SBOM | evidenced 2026-09-25: CycloneDX 1.6 SBOM 14-sbom.cdx.json (syft 1.30.0; 88 library components == 88 installed dists) + frozen inventory requirements-frozen.txt | evidenced |

### V10 — explicitly NOT mapped
10.2 is malicious-code search; Sentinel's worker isolation does not map to 10.2.x. Omitted deliberately rather than stretched.

## WSTG categories (category-level; specific test IDs not independently verified)

- **WSTG-ATHN** (authentication): fail-closed secrets, rate limiting, password reset flow, no enumeration oracles — see 03.
- **WSTG-ATHZ** (authorization): cross-tenant matrix (57/57), role gates, IDOR shapes — see 06.
- **WSTG-SESS** (session management): rotation, reuse detection, concurrent-refresh race fix, sessions endpoints — see 03.
- **WSTG-INPV** (input validation): hostile-target Cases 1–7 (SSRF, redirectors, bombs, traversal, malformed HTTP, giant DOM) — see 05.
- **WSTG-ERRH** (error handling): failure-modes suite — generic 500s with no secret leaks on DB loss; kill -9 leaves consistent DB.
- **WSTG-CRYP** (cryptography): vault, envelopes, token hashing, bcrypt — see 07.
- **WSTG-CONF** (configuration): production readiness gate (11 checks), bootstrap fail-closed — see `13-reproduction-commands.md` item 5.
- **WSTG-BUSL** (business logic): quotas (429 naming the quota), schedules, fan-out idempotency — documented behavior changes in the release notes.
- **WSTG-CLNT / WSTG-APIT**: dashboard XSS tests (`scripts/test_dashboard_xss.py`, 15/15 last reported) — client side; API testing in this package covers the API test items via the adversarial suites.

## Deliberate non-mappings

NetworkPolicy, the Redis ACL keyspace design, the per-scan envelope capability model, backup scheduling, and container sandboxing have **no exact one-to-one OWASP ASVS requirement**; they are platform controls and are documented as such rather than force-fit to ASVS text.
