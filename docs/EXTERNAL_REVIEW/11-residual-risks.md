# 11 — Residual Risks

These are stated as-is and must not be softened. Divided into (a) code/design residuals and (b) environmental residuals, per the product's 2026-09-25 release framing.

## (a) Code / design residuals

- **Assigned-target credentials exist in worker memory.** The worker must hold its scan's login credentials to perform authenticated scans. Inherent to the product's function; containment is blast-radius (envelope, TTL, GETDEL), not elimination.
- **Shared `SENTINEL_LLM_API_KEY`.** The worker tier holds the provider key. Full blast-radius analysis in `15-llm-compromise-model.md`: a stolen key yields provider-API quota spend only (zero Sentinel authority, no tenant crossing); a hostile provider sees finding-cluster briefs (vulnerability summaries, by design) and can poison the `[AI-generated]` analyst note persisted to that scan's own findings (RLS-bounded); prompt injection via hostile-controlled finding titles has the same bounded impact; a compromised worker gains nothing material beyond what it already holds. Fixes (per-scan LLM proxy, per-tenant keys, output validation) are future work.
- **Browser worker has no application-level authentication.** Isolation is network-level only. `k8s/networkpolicy-browser.yaml` restricts ingress to the worker tier; anything with network reach to the browser worker can render pages.
- **No-direct-egress AST guard is a syntactic backstop.** It cannot catch `sock.connect((hostname, port))` implicit DNS or dynamic dispatch — it is a CI backstop, not a proof.
- **Per-tenant DB credentials are future work.** Isolation is app-level org scoping + RLS in one shared database. A bug in org-scoping code is a cross-tenant read risk; the 57-case matrix is the guard.
- **Envelope is a bearer capability during its TTL.** Whoever holds the Redis key (or a persistence snapshot) during the 1h window recovers the scan's credentials.
- **Integration fan-out skipped by restricted workers.** Notification dispatch (Slack/Jira/webhooks) does not run on restricted worker scans; API-side completion hook is future work. This is a correctness gap, not a security hole, but it changes alerting guarantees.
- **Chromium background connections / WebRTC-UDP** are adjacent egress-hardening residuals (`--disable-quic` removes the main side channel; `--disable-webrtc` is future work).

## (b) Environmental residuals (REQUIRES-STAGING)

- **Real LB/TLS proof is outstanding.** Phase 8 exercised Caddy 2.10.2 TLS termination (local CA, TLS ≥1.2, strong ciphers, HSTS) on the staging topology — `docs/STAGING_CERTIFICATION.md` §1. Still required: public-PKI certificate, cloud load balancer behavior, cipher-suite scan from the real ingress.
- **Real object-storage proof is outstanding.** Phase 8 exercised Garage 2.1.0 S3-compatible storage with tenant bucket-policy isolation proven (§3, §9 of the staging report). Still required: multi-node / managed object store, versioning/lifecycle/retention policies.
- **Managed backup scheduler proof is outstanding.** Phase 8 ran a supervised backup daemon (pg_dump → S3 every ~120s, 15+ artifacts) and restored a daemon-produced artifact with full verification (§10 of the staging report). Still required: managed scheduler (k8s CronJob or equivalent), off-site copy, retention policy, restore game-days on a cadence.
- **Container escape boundaries require real staging proof.** `k8s/` ships only two NetworkPolicies as manifests; no pod-security, seccomp, or gVisor/Firecracker-style sandboxing exists in-repo.
- **NetworkPolicies were reviewed, not exercised.** No k8s cluster existed in the sandbox; worker NetworkPolicy says "allow kube-dns / broker / OAST / targets 80/443" — unverified against real traffic.
- **Rolling deploys** (two migrations coexisting), **managed-PostgreSQL failover**, and **restore game-days** are staging-only items with no current evidence.
- **Redis AUTH is not transport encryption.** On an untrusted network, TLS/proxy for Redis and Postgres is deployment work.
- **External review remains outstanding** — this package is the input to it, not the outcome.

## Deliberate residual from the dataplane-trust suite (documented in-repo)

- **U8:** cross-scan writes by a compromised worker *succeed* because cross-scan detection lives in the deployment layer (NetworkPolicy/service mesh), not the app layer. Recorded as a deliberate architectural residual.

## What is NOT a residual (already closed)

- Chromium DNS rebinding and WebSocket/httpx check-connect races are closed by the pinned egress proxy and `resolve_and_authorize_target()` (Phase 7 closeout) — `05-egress-ssrf.md`, `docs/DATA_PLANE_THREAT_MODEL.md` §1.1.
- The broad worker-credential model is closed by the restricted `sentinel_worker` Postgres role + scan-scoped RLS, per-scan credential envelopes, and Redis ACLs (Phase 7 closeout) — `04-worker-isolation.md`, `07-credential-flow.md`, `docs/DATA_PLANE_THREAT_MODEL.md` §4.
- **Worker death / Redis loss no longer orphans scans.** Stale-scan reaper (`worker/reaper.py`, `common/task_lease.py`, migration `010_worker_heartbeat_config.sql`): lease/heartbeat timeout → ScanTask FAILED/INTERRUPTED → Scan reconciled → `scan.stale_reaped` audit → retry only for provably safe stages (verify-target/crawl/browser-render), explicit failure for mutation-capable `security-checks`. Redis runs `appendonly yes` / `appendfsync everysec` / RDB snapshots. Proven by `scripts/test_stale_scan_reaper.py` 35/35 on the full staging topology (SIGKILL, FLUSHALL, SIGTERM+restart) — `04-worker-isolation.md` §"Stale-scan reaper". Sub-second AOF window remains losable by design; total data loss is recovered by the reaper, not the persistence layer.
- **TOTP MFA for owner/admin is implemented and proven** (was an ASVS 4.3.1 gap): two-step login with `mfa_pending` JWT, 20-byte secrets encrypted at rest, hashed single-use recovery codes, session revocation on disable/reset, distributed-limiter throttling on the TOTP step. `scripts/test_mfa.py` 76/76 on real PG16 + Redis 7.4; ASVS 4.3.1 → covered — `03-authentication-session.md` §"Multi-factor authentication (WS-2)", `docs/MFA.md`.
