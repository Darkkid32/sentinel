# Sentinel Data-Plane Threat Model

**Status:** Phase 7 + Phase 7 release-blocker closeout (2026-09-25) — the scanner
visits hostile websites for a living. This document describes what a malicious
target can and cannot do to the Sentinel scanner, what was proven adversarially in
the sandbox, and what remains open. The closeout closed the three code/design
residuals that were open at Phase 7 end (Chromium DNS pinning, WebSocket/httpx
check/connect races, broad worker credentials); see §1.1 and §4.

**Threat actor:** the scan target itself. Assume it is fully malicious:
hostile JavaScript, SSRF redirectors, DNS rebinding, decompression bombs,
path-traversal filenames, malformed HTTP, credential-exfiltration attempts.

**Out of scope here:** control-plane hardening (Phases 5–6: auth, tenant
isolation, audit chains, rate limiting) and deployment-environment controls
(staging certification) — see `docs/STAGING_CERTIFICATION.md`.

---

## 1. The fetch path and its guards

All Python-side HTTP issued by a scan goes through `common/net.py`:

- `EgressGuard.check_url(url, pin=None)` (`common/net.py:93`) — allowlist (target
  domains), scheme check, and private-IP policy (`SENTINEL_ALLOW_PRIVATE_IPS=false`
  by default in production). Every redirect hop re-enters the guard
  (`GuardedAdapter.send`, `common/net.py:572-...`) — a redirect to
  `169.254.169.254` or `127.0.0.1` is blocked *before* the fetch, per hop.
- `SENTINEL_MAX_RESPONSE_BYTES` (default 10 MB, `common/config.py`) —
  `GuardedAdapter` streams the body, checks the unencoded `Content-Length`
  first, then counts **decompressed** bytes. gzip/deflate/chunked bombs abort
  with `ResponseTooLarge` and ~0 MB RSS delta (proven: 100 MB plain/gzip/
  deflate/chunked bombs, `scripts/test_hostile_target.py` Case 4).
- Redirect depth is bounded (`TooManyRedirects`; 20-hop chain OK, A↔B loop and
  50-hop chain terminate, Case 3).
- Malformed HTTP (garbage status line, bad chunked encoding, colon-less
  headers, premature close) surfaces as clean `ConnectionError`/`ProtocolError`
  — no crash, no hang (Case 6).

### 1.1 DNS rebinding — HOLE FOUND AND FIXED (Phase 7)

**Exposure (pre-fix):** `EgressGuard.check_url()` resolved DNS at *check time*;
urllib3 re-resolved at *connect time*. A hostile authoritative DNS flipping
`rebind.test` from a public IP to `127.0.0.1` between the two calls let the
fetch reach the internal address while the policy saw the public one.
**Demonstrated live:** fetched an `INTERNAL-SECRET` marker from 127.0.0.1
despite the private-IP policy (`scripts/test_dns_pinning.py` T1).

**Fix (`common/net.py`):** per-scan DNS pinning.
- `DnsPin` (`common/net.py:123`): resolve-once cache, one instance per scan,
  created in `_ScanCtx` (`worker/orchestrator.py`) and shared by `self.http`,
  `self.active_http`, every `SessionManager` role session
  (`worker/auth_engine.py`), and the OAST provider (`oast/__init__.py`).
- `check_url(url, pin=...)` (`common/net.py:93`) evaluates the private-IP policy
  against the **pinned** answer; `PinnedHTTP(S)Connection` overrides urllib3's
  dial target while **Host header, TLS SNI, and cert hostname verification keep
  using the real hostname** (proven with a throwaway CA cert, T5).
- Thread-local handoff in `GuardedAdapter.send` (`common/net.py:572`): check and
  dial provably share one answer on the calling thread. Exactly one resolver call
  per hostname per scan (T3), even against flipping answers.

**Proven:** 6/6 in `scripts/test_dns_pinning.py`.

**Phase 7 closeout updates (the former residuals are now closed):**
- **Chromium DNS pinning (was: open, needed `--host-resolver-rules` plumbing).**
  Now: per-render, loopback-only forward proxy (`browser_worker/egress_proxy.py`);
  Chromium launches via Playwright `proxy=` with `--disable-quic`, so **every**
  browser TCP connection traverses the proxy and is dialed at the scan's pinned IP
  verbatim (hostname never re-resolved; TLS end-to-end — SNI always the real
  hostname, cert chain intact). The scan worker ships its pin table per render
  (`dns_pin` on the render request; first-answer-wins, malformed seeds 400
  fail-closed); browser-first-seen hosts resolve once per render. Playwright
  request interception still fires before proxying (defense in depth). The work
  caught and fixed two genuine bugs: a proxy hang on empty upstream responses
  (now 502) and an **unpinned** DNS lookup in the `on_response` capture filter.
  Proven: `scripts/test_browser_dns_pinning.py` **16/16**. Honest residual:
  Chromium background connections and WebRTC/UDP traffic do not traverse the TCP
  proxy (`--disable-quic` removes the main side channel) — adjacent hardening
  (e.g. `--disable-webrtc`) is future work, not a DNS-rebinding vector.
- **WebSocket/httpx check/connect races (was: open on `discover_websockets` and
  the browser-worker's `httpx` `post_setup` POST).** Now: one central egress
  primitive, `common/net.py::resolve_and_authorize_target()` (`common/net.py:256`)
  — resolve once via `DnsPin`, authorize the pinned answer via `EgressGuard`, dial
  the pinned IP directly, original hostname preserved for Host/TLS SNI/cert
  verification. All former stragglers converted: websockets discovery
  (`pinned_websocket_connect`, incl. a fixed double-TLS-wrap bug), browser-worker
  `post_setup` httpx POST (`PinnedHTTPXTransport`, no redirects), TLS checks
  (`pinned_tls_socket`), OAST clients, API OAST token-mint, and the browser proxy
  dialer — 69 files swept with zero violations. Proven:
  `scripts/test_egress_primitive.py` **31/31** live rebinding/SSRF attempts, plus
  `scripts/test_no_direct_egress.py` **3/3** (AST CI guard against new direct
  DNS/socket calls; syntactic backstop — it cannot catch implicit
  `sock.connect((hostname, port))` DNS or dynamic dispatch).

---

## 2. The browser worker

`browser_worker/service.py` runs Playwright/Chromium; `worker/browser_client.py`
exposes only `render` / `xss-validate` — **neither takes secrets**.

- **Egress route interception (fixed Phase 7):** previously the worker only
  *hid* out-of-scope responses after Chromium had already fetched them.
  `_install_egress_route()` now aborts out-of-scope navigations, redirect hops,
  iframes, scripts, images, and JS fetches *before* any network I/O, on every
  context (`/render` and `/xss-validate`).
- **Stored-XSS plant POST (fixed Phase 7):** the plant request used Playwright's
  API request context which follows redirects; only the initial URL was
  guard-checked. Now `max_redirects=0` (fail-closed).
- **Malicious JS containment:** hostile pages probing `process`/`process.env`/
  Playwright bindings see `undefined`; metadata-IP and `file://` fetches
  blocked; a 30-alert storm survived; exfil POSTs reached only the hostile
  target itself (Case 1, `scripts/test_hostile_target.py`).
- **Huge DOM:** a 200k-node / 8.7 MB page parsed in ~5 s; the worker stayed
  responsive (Case 7). Fresh browser process per render + render timeout bound
  the blast radius.

**Lab limitation (honest):** the sandbox's Chromium hard-blocks all loopback
navigations and only loopback TCP is permitted, so full-page `/render` could
not complete here; the interception fix is proven non-vacuously at the
interception point (worker aborts surface as `net::ERR_FAILED`, distinguished
from Chromium's own blocks by control runs).

---

## 3. Credential handling — how injection actually works

There is **no browser-based credential injection anywhere in Sentinel**.
Grepped the whole repo; the only consumption points:

| Step | Location | Mechanism |
|---|---|---|
| Vault decrypt (memory only, never logged/persisted) | `worker/orchestrator.py:56-68` | Fernet via `common/vault.py` |
| Form login | `worker/auth_engine.py:238-262` | `requests` POST of `{user_field, pass_field}` only — **no JS executes** |
| Token login | `worker/auth_engine.py:217-223` | `Authorization` header on the role's own session |
| Basic login | `worker/auth_engine.py:224-228` | `requests.auth.HTTPBasicAuth` |
| Origin checks | `worker/auth_engine.py:245,254` | `guard.check_url` on login URL **and** form action before any credential moves |
| Redirects | `common/net.py:248-260` | re-checked per hop; 307/308 to an off-allowlist host → `EgressBlocked`, role fails closed (`auth_engine.py:182-213`) |

**Adversarial proof** (`scripts/test_cred_exfil.py`, 11/11): a hostile target
whose JS scraped all inputs + `document.cookie` + localStorage/sessionStorage
and beaconed to a **different-origin** collector received **zero hits** — the
exfil JS never executes because injection is requests-only. Cross-origin form
actions and 307 redirects to the collector were blocked before any credential
moved. Persisted `ScanSession` rows contain only `{role, logged_in, method,
username, rank}` — no secrets.

**Inherent residual (not a bug):** the target *server* necessarily sees the
login POST (you hand credentials to the site you are testing), and a 307 to a
*same-allowlist* host would receive the POST — the trust decision is the
allowlist itself, identical to browser behavior.

---

## 4. Worker trust boundaries — the blast radius, stated plainly

**There is no worker→API ingestion endpoint.** Workers never call the API over
HTTP; they write results straight to Postgres via SQLAlchemy
(`worker/orchestrator.py`). Verified by static scan
(`scripts/test_dataplane_trust.py` U7).

**Phase 7 closeout — the broad-credential residual is closed.** The worker no
longer holds god credentials:

- **Restricted Postgres role** (`db/migrations/008_worker_least_privilege.sql`,
  `scripts/setup_worker_role.py`): `sentinel_worker` gets only scan-scoped
  SELECT/INSERT on `scans`, `scan_tasks`, `endpoints`, `captured_traffic`,
  `authz_cells`, `findings`, `evidence`, `validations`, `remediations` (RLS pins
  the role to the assigned scan/target/project), column-limited SELECT on
  `targets`/`projects` (**no `auth_config`/`auth_config_enc`**), and
  `audit_log` append. **Zero grants** on `users`, `auth_sessions`,
  `password_reset_tokens`, `organizations`, `integrations`, `schema_migrations`.
- **Per-scan credential envelope** (`common/scan_envelope.py`): the API encrypts
  each scan's target credentials under a per-scan data key at dispatch; the
  worker receives only the envelope (short-TTL, single-use Redis key,
  GETDEL-consumed) — never the master `SENTINEL_VAULT_KEY`.
  `worker/auth_engine.py` decrypts from the envelope. Proven with
  `SENTINEL_VAULT_KEY`, `SENTINEL_DATABASE_URL`, `SENTINEL_JWT_SECRET`, and
  `SENTINEL_OAST_API_KEY` **absent from the worker environment** — a full
  authenticated scan completes and form-login succeeds via the envelope.
- **Redis ACLs** (`deploy/redis-worker.acl`, `scripts/setup_worker_redis.py`):
  the worker Redis user is restricted to its own queue/result keys; access to
  other tiers' keys returns NOPERM (proven against real Redis). The worker
  compose service no longer receives the shared environment file.
- Proven: `scripts/test_worker_least_privilege.py` **62/62** against real
  PostgreSQL + Redis — forbidden reads fail with permission denied while
  legitimate scan writes succeed; envelope single-use; full authenticated scan
  (7 findings) via the worker role.

What a **compromised scan worker can STILL do (explicit limits):** it sees the
assigned target's URL/config and its credentials in memory during execution; it
can forge that scan's findings/evidence/status/audit rows; the bearer envelope
is stealable within its TTL if Redis/network isolation fails;
`SENTINEL_LLM_API_KEY` is still shared (per-scan scoping needs an LLM proxy);
the browser worker has no auth of its own (NetworkPolicy only); the evidence
volume is cross-scan readable/writable; per-tenant DB credentials are future
work; the scheduler and API remain the privileged control plane.

**Bottom line:** a compromised worker is no longer a silent multi-tenant
compromise — it is confined to its assigned scan's data by the restricted role,
RLS, the envelope, and Redis ACLs. Deployment isolation (k8s NetworkPolicy,
container boundaries) remains the required outer layer, and the residual
abilities above are real: these controls reduce but do not eliminate
worker-compromise risk.

### 4.1 Worker→DB write validation — BUG FOUND AND FIXED

Hostile-target-controlled strings flowed into persisted columns unclamped: a
500-char hostile cookie name interpolated into a finding title exceeded
`Finding.title String(255)` → Postgres `DataError` → **scan crash** (a
target-controlled denial of scan integrity). Fix: `_fit()`/`_fit_headers()`/
`_fit_str_list()` clamps in `worker/orchestrator.py` across `_persist_finding`,
`_persist_traffic`, `_persist_browser`, `_persist_graphql`,
`_persist_websockets` (titles→255, URLs→8192, headers→200×4096, descriptions→
20000, etc.). Proven: `scripts/test_dataplane_trust.py` 9/9.

**Deliberate residual (U8):** a worker instructed to write to another tenant's
`scan_id` succeeds — in-process checks against a compromised worker holding DB
credentials would be theater. Real mitigations are broker ACLs + signed task
payloads + the k8s network policy (deployment-level).

---

## 5. Artifact and evidence handling

- `EvidenceStore.save("../../../etc/evil.txt")` stays inside the scan dir
  (`_safe()` strips separators; pre-existing, verified U4).
- Traversal filenames (`../../evil.sh`, `/abs/...`, `..\..`, `....//`, 300-char
  names) are all contained with clean single-component names (Case 5).
- Evidence files land only in the scan's own directory; `report.html`
  generated normally after a hostile full scan (19 findings, canary zero hits).

---

## 6. What the hostile suite proved (sandbox)

| Suite | Result |
|---|---|
| `scripts/test_hostile_target.py` (Cases 1–7) | **72/72 PASS** — real scans vs real malicious server (71/71 at the Phase 7 data-plane validation; one render-smoke check added in the release-blocker closeout — see `docs/EXTERNAL_REVIEW/10-regression-suite-inventory.md` reconciliation note) |
| `scripts/test_cred_exfil.py` (Case 8) | **11/11 PASS** |
| `scripts/test_dns_pinning.py` (Case 9) | **6/6 PASS** (incl. live reproduction of the pre-fix hole) |
| `scripts/test_dataplane_trust.py` (Case 10) | **9/9 PASS** + 1 documented deliberate residual |
| `scripts/test_trusted_proxy.py` (WS-2) | **31/31 PASS** |
| `scripts/test_browser_dns_pinning.py` (closeout) | **16/16 PASS** (Chromium pinned egress via per-render proxy) |
| `scripts/test_egress_primitive.py` (closeout) | **31/31 PASS** (central `resolve_and_authorize_target()`) |
| `scripts/test_worker_least_privilege.py` (closeout) | **62/62 PASS** (restricted PG role + per-scan envelopes + Redis ACLs) |
| Regressions after fixes | `test_phase5_auth.py` green; `test_redaction.py` 22/22; `security_regression.py` 57/57 |

---

## 7. Open items (not fixed — be honest about them)

1. **Chromium background/WebRTC egress** — the pinned-egress proxy covers all TCP
   (with `--disable-quic`); background connections and WebRTC/UDP do not traverse
   it. Not a DNS-rebinding vector, but adjacent hardening (e.g.
   `--disable-webrtc`) is future work.
2. **`_read_snippet` gzip edge** — a gzip bomb with a *small* declared
   `Content-Length` is still fully decoded by `resp.text()`; mitigated by
   fresh-browser-per-render + render timeout + the fetch-layer cap.
3. **True Internet DNS-rebinding rig** — no public DNS in the sandbox; proven
   at the identical code layer via fake `getaddrinfo`. Staging recipe is in
   `scripts/test_dns_pinning.py`'s docstring.
4. **Deployment-level isolation** (k8s NetworkPolicy, signed task payloads,
   per-tenant DB credentials) — asserted by `scripts/production_readiness.py`,
   must be verified in staging (`docs/STAGING_CERTIFICATION.md`). Redis ACLs and
   the restricted worker PG role + scan-scoped RLS are **done** (closeout,
   proven against real Redis/Postgres); NetworkPolicy manifests are reviewed,
   not yet exercised against live traffic.
