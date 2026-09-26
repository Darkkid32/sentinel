# 02 — Threat Model

Synthesized from `docs/DATA_PLANE_THREAT_MODEL.md` and `docs/WORKER_CAPABILITY_MODEL.md`.

## Adversaries

### A1. Malicious scan target
The target being scanned is **fully hostile**: hostile JavaScript, SSRF redirectors, DNS rebinding, decompression bombs, path-traversal filenames, malformed HTTP, credential-exfiltration beacons. Sentinel visits hostile websites for a living, so this is the primary data-plane adversary.

### A2. Compromised scan worker
Arbitrary code execution inside a worker process/container, holding everything that process legitimately holds. Pre-WS-3 this was a multi-tenant total compromise (god DB credentials, master vault key, JWT secret, OAST master key, unrestricted Redis). Post-WS-3 (proven by `scripts/test_worker_least_privilege.py`, 62/62 last reported), the blast radius is contained to one scan (see 04-worker-isolation.md and the blunt residual list there).

### A3. Malicious tenant
A tenant with valid credentials attempts to read/modify another tenant's resources: projects, targets, scans, findings, reports, credentials, integrations, schedules, audit events. Proven defended by the 57-case adversarial cross-organization matrix (`scripts/security_regression.py`, 57/57 last reported). Residual: per-tenant DB credentials are future work — isolation is org-scoping in the app layer + RLS at the DB layer, inside one shared database.

### A4. Network attacker
Spoofed `X-Forwarded-For` against the login throttle; DNS rebinding against scanner connections; TLS downgrade/strip. Defenses: trusted-proxy IP derivation (`common/rate_limit.py`, proven `scripts/test_trusted_proxy.py` 31/31 last reported), per-scan DNS pinning + pinned egress proxy (proven `scripts/test_dns_pinning.py` 6/6, `scripts/test_browser_dns_pinning.py` 16/16 last reported), TLS-at-LB contract with HSTS (design-level).

## Trust boundaries

```
[ untrusted ] scan targets (A1)
      | EgressGuard + DnsPin + pinned egress proxy + browser interception
[ scan worker ]  (A2 contained here)
      | sentinel_worker PG role + RLS, Redis ACL, per-scan envelope, NetworkPolicy
[ control plane ]  API, scheduler, Postgres, Redis, vault/JWT/OAST master keys
      | JWT auth + org scoping + role gates (owner/admin/analyst/viewer)
[ tenants ]  (A3 isolated here)
```

### Boundary 1: target ↔ worker (data plane)
Enforces: the allowlist, scheme checks, and private-IP policy are evaluated on the **pinned** DNS answer at `common/net.py::resolve_and_authorize_target()`; every redirect hop re-enters `EgressGuard.check_url`; Chromium egress is intercepted *before* network I/O (`browser_worker/service.py::_install_egress_route`) and dialed through the pinned egress proxy; response bodies are streamed with decompressed-byte caps (`SENTINEL_MAX_RESPONSE_BYTES`, default 10 MB); hostile-controlled strings are clamped to column budgets before DB writes (`worker/orchestrator.py::_fit*`). Browser-based credential injection does not exist anywhere in the product (requests-only injection; proven `scripts/test_cred_exfil.py` 11/11 last reported).

### Boundary 2: worker ↔ control plane
Enforces: no worker→API HTTP path exists (workers write to PG directly — verified by static scan); the worker holds `sentinel_worker` PG credentials only (RLS pins it to one scan/target/project/org; zero grants on users, auth sessions, reset tokens, integrations); Redis `worker` ACL user can only touch its queue/result/envelope keys; the worker holds no vault key, JWT secret, or OAST master key; per-scan OAST tokens scope OAST access. Residuals: the worker legitimately holds its assigned scan's credentials in memory, can forge that scan's findings, holds the shared `SENTINEL_LLM_API_KEY`, can drive the unauthenticated browser worker, and can read/write the shared evidence volume — all stated bluntly in 04.

### Boundary 3: tenant ↔ tenant (control plane)
Enforces: every protected endpoint depends on `get_current_user`; `organization_id` comes from the JWT/server-side user record, never from request parameters; every resource read/write re-checks `resource.organization_id == user.organization_id` (see `api/app/deps.py`); role gates (owner/admin/analyst/viewer) on top. Proven by the adversarial matrix; deliberate residual: cross-scan writes by a compromised worker are a deployment-layer problem, not an app-layer one.

### Boundary 4: network ↔ app (edge)
Enforces: TLS terminates at the LB (app emits HSTS only in production); uvicorn runs with `--no-proxy-headers` so client-IP derivation cannot be spoofed via `X-Forwarded-For` from untrusted peers; login throttling is keyed on the derived IP and fails closed (503) when Redis is unavailable.

## What each boundary does NOT cover (cross-cutting residuals)

- No per-tenant DB credentials (future work); one shared database with app-level org scoping + RLS.
- Container escape boundaries exist as documented design targets, not in-repo manifests (`k8s/` ships only the two NetworkPolicies).
- Browser WebRTC/UDP side channels are not forced through the pinned TCP proxy (QUIC disabled via `--disable-quic`; `--disable-webrtc` is future work).
- LLM API key is shared with the worker tier (per-scan scoping needs an LLM proxy).
