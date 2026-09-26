# Staging Certification Checklist — Sentinel (Phase 7 closeout)

**Status label: Release Candidate — Internally Security-Validated; External and Production-Infrastructure Certification Outstanding**

Date: 2026-09-25. Owner: Phase 7-closeout coordinator. This is NOT a
"production ready" claim: the three code/design release blockers are now
proven in the sandbox (items 8 and 9 below), but the REQUIRES-STAGING items
and the external security review remain unproven against real deployment
infrastructure.

This checklist certifies each production-readiness item against what was
**actually proven**, not what was assumed. Status definitions:

- **PROVEN-IN-SANDBOX** — a named test script passed in this sandbox and
  proved the item. The evidence section names the script and states exactly
  what it tested. It does not claim more than that.
- **PROVEN-BY-DESIGN** — no sandbox test exists; the item rests on code or
  config reviewed in the repo (cited as file:line) plus a gate that asserts
  the contract. Must still be verified once in staging.
- **REQUIRES-STAGING** — cannot be faked in this sandbox. The item gets the
  exact command(s) to run in staging.
- **IN-PROGRESS-PHASE7** — a parallel workstream (WS-1 hostile-target
  survival, WS-2 trusted-proxy client IP) will prove this. Not certified yet.

## Summary table

| # | Item | Status |
|---|------|--------|
| 1 | TLS termination | PROVEN-BY-DESIGN |
| 2 | Secure cookies | PROVEN-BY-DESIGN |
| 3 | Reverse-proxy headers (trusted client IP) | PROVEN-IN-SANDBOX |
| 4 | Real object storage | REQUIRES-STAGING |
| 5 | Real scheduled backups | REQUIRES-STAGING |
| 6 | Restore from actual backup artifact | PROVEN-IN-SANDBOX |
| 7 | Worker network isolation | PROVEN-BY-DESIGN |
| 8 | SSRF → internal blocking | PROVEN-IN-SANDBOX |
| 9 | Credential isolation | PROVEN-IN-SANDBOX |
| 10 | Container escape boundaries | PROVEN-BY-DESIGN |
| 11 | Horizontal scaling | PROVEN-IN-SANDBOX |
| 12 | Rolling deploys | REQUIRES-STAGING |
| 13 | Migration during deploy | REQUIRES-STAGING |
| 14 | API restart during active scan | PROVEN-IN-SANDBOX |
| 15 | Worker death during active scan | REQUIRES-STAGING |
| 16 | Redis restart during auth | PROVEN-IN-SANDBOX |
| 17 | Postgres failover/restart | PROVEN-IN-SANDBOX (restart) / failover REQUIRES-STAGING |

---

## 1. TLS termination — PROVEN-BY-DESIGN

**Evidence.**
- Deployment contract: TLS terminates at the ingress / load balancer, never
  inside app containers. `common/config.py:131`
  (`SENTINEL_TLS_ENABLED`); asserted by `scripts/production_readiness.py:182`
  (`check_tls`), which is the second gate (exit 1 unless production env).
- App-side HTTPS enforcement: `api/app/security_headers.py:44,58` emits
  `Strict-Transport-Security: max-age=31536000; includeSubDomains` only when
  `SENTINEL_ENVIRONMENT=production` (so dev HTTP demos are not bricked).
- Guidance: `docs/DEPLOYMENT_HARDENING.md` §4 (TLS 1.2 minimum, prefer 1.3;
  cert-manager/ACM renewal; alert < 21 days to expiry; internal cluster
  traffic inside network policies).

**Blunt note.** No TLS listener was ever terminated in this sandbox. The
design contract and HSTS code are real, but "TLS works" can only be proven
against a real ingress.

**Staging verification (recommended, not gate-blocking):**
```bash
openssl s_client -connect sentinel.example.com:443 -servername sentinel.example.com </dev/null 2>/dev/null | openssl x509 -noout -dates -issuer
curl -sI https://sentinel.example.com/ | grep -i strict-transport-security
nmap --script ssl-enum-ciphers -p 443 sentinel.example.com | grep -E "TLSv1\.[01]"   # must show nothing
```

## 2. Secure cookies — PROVEN-BY-DESIGN

**Evidence.**
- `common/config.py:139-141` defaults: `SENTINEL_COOKIE_SECURE=True`,
  `SENTINEL_COOKIE_HTTPONLY=True`, `SENTINEL_COOKIE_SAMESITE="Lax"`.
- `scripts/production_readiness.py:199` (`check_cookies`) asserts those flags
  AND greps the codebase for `set_cookie(`/`Set-Cookie` call sites to hold
  any future cookie-setting code to the same contract.

**Blunt note.** There is no cookie-setting code in the app today — auth is
bearer-token based (`production_readiness.py` documents this). This item
certifies a *forward contract*, not behavior. The moment a cookie is added,
the readiness gate's call-site scan is the enforcement.

**Staging verification:**
```bash
# If/when cookies exist:
curl -sI https://sentinel.example.com/login | grep -i set-cookie
# every Set-Cookie line must carry Secure; HttpOnly; SameSite=Lax|Strict
```

## 3. Reverse-proxy headers (trusted client IP) — PROVEN-IN-SANDBOX

**Evidence.**
- `common/rate_limit.py`: `derive_client_ip(peer_host, x_forwarded_for)` —
  peer comes from the ASGI connection (`request.client.host`), never a header.
  `X-Forwarded-For` is honored **only** when the direct peer is inside
  `SENTINEL_TRUSTED_PROXIES` (CIDR list, `common/config.py`); then the
  rightmost untrusted XFF entry is the client IP (walk right-to-left past
  trusted entries; all-trusted → leftmost). Spoofed XFF from an untrusted
  peer is ignored; malformed/empty entries are skipped safely; never returns
  empty, never raises. Full rule in the function docstring.
- `api/app/routers/auth.py`: login throttling and session IP recording use
  the derived IP. Behavior identical when the setting is unset.
- **Required companion fix (behavior change, explicit):** uvicorn ≥0.53
  enables `--proxy-headers` by default, which rewrites `request.client` from
  XFF *before* the app sees it — a forged header reached the app as the
  "peer" in testing, which would have bypassed the trust check. `api/Dockerfile`
  now passes `--no-proxy-headers`; XFF is interpreted solely by the app's
  trusted-proxy logic. Nothing else depended on the rewritten client
  (verified by grep). **Staging must boot the API with proxy-headers disabled
  or the trust model silently degrades** — see `docs/DEPLOYMENT_HARDENING.md`
  §7 (nginx/haproxy snippets included there).
- `scripts/test_trusted_proxy.py`: **31/31 PASS** — 22 unit (spoof from
  untrusted peer ignored, `client, p1, p2` chain → client, prepended spoof
  ignored, all-trusted → leftmost, IPv6/port forms, malformed CIDR skipped)
  + 9 integration against real uvicorn boots (independent throttle buckets
  per XFF client behind one trusted proxy; untrusted-peer spoof still 429s
  on the peer bucket). Regression: `scripts/test_phase5_auth.py` still
  ALL PASS.

**Residual (staging-only):** the LB must actually sanitize/append XFF (never
blindly forward) and `SENTINEL_TRUSTED_PROXIES` must match the real LB CIDRs —
verify in staging with the test script's matrix.

**Staging verification:**
```bash
# From outside the LB, with a forged header — must be throttled on the real client IP, not the forged one:
for i in $(seq 1 8); do curl -s -o /dev/null -w "%{http_code}\n" -H "X-Forwarded-For: 9.9.9.9" -X POST https://sentinel.example.com/auth/login -d '{"email":"nobody@example.com","password":"x"}' -H 'Content-Type: application/json'; done
# Expect 401 xN then 429 — and the 429 bucket must be keyed to YOUR real IP (repeat from a second source IP: it must get its own budget).
```

## 4. Real object storage — REQUIRES-STAGING

**Evidence (of the gap).**
- `common/evidence.py` (`EvidenceStore`) writes scan evidence blobs to a
  **local filesystem path** (`<evidence_dir>/<scan_id>/...`). There is no S3,
  GCS, or other object-store code in the repo.
- The DR checklist (`docs/DEPLOYMENT_HARDENING.md`, "DR checklist") lists
  "Evidence bucket restore tested, per-tenant prefixes intact" — that item
  is unwritten work.

**Staging verification:**
```bash
# After the evidence store is pointed at a real bucket (deployment-side):
aws s3 ls "s3://${EVIDENCE_BUCKET}/" | head
# Trigger a scan, then confirm artifacts landed under the per-tenant prefix:
SCAN=<scan-id from API>
aws s3 ls "s3://${EVIDENCE_BUCKET}/${TENANT}/${SCAN}/" --recursive
# Confirm no evidence remains on local worker disk after upload:
kubectl exec -n sentinel deploy/sentinel-worker -- sh -c 'ls /var/lib/sentinel/evidence 2>/dev/null | head'
```

## 5. Real scheduled backups — REQUIRES-STAGING

**Evidence (of the contract).**
- `common/config.py:155-157`: `SENTINEL_BACKUP_ENABLED`,
  `SENTINEL_BACKUP_SCHEDULE_CRON` (default `0 2 * * *`),
  `SENTINEL_BACKUP_DESTINATION` (e.g. `s3://bucket/prefix`). The comments
  state plainly that the actual pg_dump/pg_basebackup cron and object-store
  destination wiring is **deployment-side**; the readiness gate
  (`scripts/production_readiness.py:282`, `check_backup`) only asserts the
  variables are set so a deploy cannot go out with "we'll wire backups later".

**Blunt note.** A scheduled backup job has never run anywhere — not in this
sandbox, not anywhere else. The config contract is real, the cron job is not.

**Staging verification:**
```bash
kubectl get cronjob -n sentinel
# Expect a backup cronjob named e.g. sentinel-pg-backup on schedule "0 2 * * *":
kubectl get cronjob -n sentinel sentinel-pg-backup -o jsonpath='{.spec.schedule}{"\n"}{.status.lastSuccessfulTime}{"\n"}'
# Confirm the latest artifact exists at the destination and is fresh (< 26h):
aws s3 ls "s3://${BACKUP_BUCKET}/postgres/" --recursive | sort | tail -3
# Confirm retention policy actually prunes (no unbounded growth):
aws s3 ls "s3://${BACKUP_BUCKET}/postgres/" --recursive | wc -l
```

## 6. Restore from actual backup artifact — PROVEN-IN-SANDBOX

**Evidence.**
- `scripts/test_backup_restore.py` — **23/23 checks passed** on real
  PostgreSQL: `pg_dump` → drop database → `pg_restore` → identical row
  counts across tables, audit hash-chain verifies end-to-end,
  refresh-token family survives intact, findings byte-identical.

**Blunt note.** The artifact was generated by the test itself against a
scratch DB, not by a real scheduled backup job (see item 5). The restore
*mechanics* are proven; the *process* (restore from a production cron
artifact, quarterly game-day per `docs/DEPLOYMENT_HARDENING.md` §5) still
belongs in staging.

**Staging verification (quarterly game-day):**
```bash
LATEST=$(aws s3 ls "s3://${BACKUP_BUCKET}/postgres/" --recursive | sort | tail -1 | awk '{print $4}')
aws s3 cp "s3://${BACKUP_BUCKET}/${LATEST}" /tmp/restore.dump
pg_restore -h <isolated-pg-host> -U sentinel -d sentinel_restore /tmp/restore.dump
~/workspace/sentinel/.venv/bin/python scripts/check_postgres.py --dsn "postgresql://sentinel@<isolated-pg-host>/sentinel_restore"
# then: decrypt one vault credential, render one report, verify audit chain,
# and record RTO/RPO achieved vs. targets (per DEPLOYMENT_HARDENING.md §5).
```

## 7. Worker network isolation — PROVEN-BY-DESIGN

**Evidence.**
- `k8s/networkpolicy-worker.yaml`: worker pods allow egress only to
  kube-dns (:53), the Celery broker (Redis :6379), the OAST collector
  (:8200), and scan targets on 80/443 — with explicit `except` denials for
  10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, and 169.254.169.254/32 (IMDS).
  Ingress limited to kubelet health probes.
- `k8s/networkpolicy-api.yaml`: API ingress only from ingress-nginx and the
  scheduler; egress only to Postgres, Redis, OAST, browser-worker. Workers
  are never allowed to reach the API.
- Asserted by `scripts/production_readiness.py:234`
  (`check_worker_isolation`, manifests + `SENTINEL_WORKER_ISOLATION_MODEL`).

**Blunt note.** No sandbox test applied these policies to live traffic
(there is no k8s cluster in this sandbox). The manifests were reviewed, not
exercised. WS-1 will attack the *worker process*; these policies are the
network-layer backstop and must be verified under a real CNI.

**Staging verification:**
```bash
kubectl apply --dry-run=server -f k8s/networkpolicy-worker.yaml -f k8s/networkpolicy-api.yaml
# From a worker pod: IMDS and RFC1918 must fail, public 443 must work:
kubectl exec -n sentinel deploy/sentinel-worker -- sh -c 'timeout 5 curl -sI https://169.254.169.254/ || echo IMDS-BLOCKED; timeout 5 curl -sI https://10.0.0.1/ || echo RFC1918-BLOCKED; timeout 8 curl -sI https://example.com/ | head -1'
# From a worker pod: API and Postgres must be unreachable:
kubectl exec -n sentinel deploy/sentinel-worker -- sh -c 'timeout 5 bash -c "</dev/tcp/sentinel-api/8000" && echo API-REACHABLE-BAD || echo API-BLOCKED; timeout 5 bash -c "</dev/tcp/sentinel-postgres/5432" && echo PG-REACHABLE-BAD || echo PG-BLOCKED'
```

## 8. SSRF → internal blocking — PROVEN-IN-SANDBOX

**Evidence (adversarial, Phase 7).**
- `common/net.py` `EgressGuard.check_url`: scheme allowlist, no URL-embedded
  credentials, private-IP policy (`is_private`/`is_loopback`/`is_link_local`/
  `is_multicast`/`is_reserved`) — now evaluated against the **pinned** DNS
  answer (see below). Every redirect hop re-enters the guard before the fetch.
- **DNS-rebinding TOCTOU found and fixed:** pre-fix, check-time DNS vs
  connect-time DNS let a flipping hostile DNS reach 127.0.0.1 while the
  policy saw a public IP — demonstrated live (fetched an internal marker).
  Fix: per-scan `DnsPin` resolve-once cache (`common/net.py:100-138`) shared
  by all scan HTTP sessions; pinned connections override urllib3's dial target
  while Host/TLS-SNI/cert verification keep the real hostname.
  `scripts/test_dns_pinning.py` 6/6.
- **Browser worker:** `_install_egress_route()` (`browser_worker/service.py`)
  aborts out-of-scope navigations, redirect hops, iframes, scripts, images,
  and JS fetches *before* network I/O (previously responses were only hidden
  after fetching — fixed). Stored-XSS plant POST now `max_redirects=0`.
- `scripts/test_hostile_target.py` Case 2: metadata/loopback/`10.0.0.1`/
  IPv4-mapped-loopback blocked at the guard primitive and per redirect hop;
  browser interception aborts all four; canary zero hits. **72/72 PASS.**
- Network-layer second opinion: `k8s/networkpolicy-worker.yaml` denies worker
  egress to RFC1918 and 169.254.169.254/32.

**Phase 7 closeout — the two former residuals are now closed, proven:**

- **Chromium DNS pinning (P0):** the second network stack is gone.
  `browser_worker/egress_proxy.py` is a per-render, loopback-only forward
  proxy; Chromium launches via Playwright `proxy=` with `--disable-quic`, so
  **every** browser TCP connection traverses the proxy and is dialed at the
  scan's pinned IP verbatim (hostname never re-resolved; TLS stays
  end-to-end — SNI always the real hostname, cert chain intact). The scan
  worker ships its pin table per render (`dns_pin` on the render request;
  first-answer-wins, malformed seeds 400 fail-closed); browser-first-seen
  hosts resolve once per render. Playwright interception still fires before
  proxying (defense in depth). The test also caught and fixed two genuine
  bugs: proxy hanging on empty upstream responses (now 502) and an
  **unpinned** DNS lookup in the `on_response` capture filter.
  `scripts/test_browser_dns_pinning.py`: **16/16** — seeded pin honored with
  zero browser-side DNS, seeded/unseeded rebinding never touches loopback
  after the flip (exactly 1 resolver call), redirect-hop and JS-discovered
  host rebinding pinned, flipped loopback refused 403, self-signed cert
  rejected through the proxy, stored-XSS plant POST uses the scan pin.
- **One central egress primitive:** `common/net.py::resolve_and_authorize_target()`
  is now the single choke point — resolve once via `DnsPin`, authorize the
  pinned answer via `EgressGuard`, dial the pinned IP directly, original
  hostname preserved for Host/TLS SNI/cert verification. All former stragglers
  converted: websockets discovery (`pinned_websocket_connect`, incl. a fixed
  double-TLS-wrap bug), browser-worker `post_setup` httpx POST
  (`PinnedHTTPXTransport`, no redirects), TLS checks (`pinned_tls_socket`),
  OAST clients, API OAST token-mint — 69 files swept with **zero violations**.
  `scripts/test_egress_primitive.py`: **31/31** live rebinding/SSRF attempts
  (controls prove the race is real; the primitive blocks all of it).
  `scripts/test_no_direct_egress.py` (AST CI guard, R1–R6): **3/3** — fails
  CI if a new direct-socket/direct-DNS call appears in worker network paths.
  (Caveat: the guard is syntactic — it can't catch `sock.connect((hostname,
  port))` implicit DNS or dynamic dispatch; it's a backstop, not a proof.)

**Remaining honest residual:** Chromium background connections and any
WebRTC/UDP traffic do not traverse the TCP proxy (`--disable-quic` removes
the main side channel); not DNS-rebinding vectors, but adjacent browser
egress hardening (e.g. `--disable-webrtc`) is future work.

**Staging verification:**
```bash
# Point a real domain at a flipping authoritative DNS (public→127.0.0.1),
# run a scan against it, pcap the worker: every TCP SYN for that hostname
# must go to the scan's first answer. Full recipe in scripts/test_dns_pinning.py docstring.
```

## 9. Credential isolation — PROVEN-IN-SANDBOX

**Evidence (Phase 7 closeout: worker least-privilege, real PostgreSQL + Redis).**
The worker no longer holds god credentials:

1. **Restricted Postgres role** (`db/migrations/008_worker_least_privilege.sql`,
   `scripts/setup_worker_role.py`): `sentinel_worker` gets only
   `scans` (SELECT + column-limited UPDATE), `scan_tasks`/`endpoints`/
   `captured_traffic`/`authz_cells`/`findings`/`evidence`/`validations`/
   `remediations` (scan-scoped SELECT/INSERT via RLS), column-limited
   `targets`/`projects` SELECT (**no `auth_config`/`auth_config_enc`**), and
   `audit_log` append. **Zero grants** on `users`, `auth_sessions`,
   `password_reset_tokens`, `organizations`, `integrations`,
   `schema_migrations`. RLS pins the role to the assigned scan/target/project.
2. **Per-scan credential envelope** (`common/scan_envelope.py`): the API
   encrypts each scan's target credentials under a per-scan data key at
   dispatch; the worker receives only the envelope (short-TTL Redis key,
   GETDEL-consumed), never the master `SENTINEL_VAULT_KEY`.
   `worker/auth_engine.py` decrypts from the envelope. Proven with
   `SENTINEL_VAULT_KEY` (and `SENTINEL_DATABASE_URL`, `SENTINEL_JWT_SECRET`,
   `SENTINEL_OAST_API_KEY`) **absent from the worker environment** —
   full authenticated scan completes, form-login succeeds via the envelope.
3. **Redis ACLs** (`deploy/redis-worker.acl`, `scripts/setup_worker_redis.py`):
   worker Redis user restricted to its queue/result keys; forbidden access
   returns NOPERM (proven against real Redis).
4. Worker pod env under the hardened `docker-compose.yml` exposes only
   `SENTINEL_WORKER_DATABASE_URL` / `SENTINEL_WORKER_REDIS_URL` (fail-fast).

- `scripts/test_worker_least_privilege.py`: **62/62** — forbidden reads fail
  with permission denied while legitimate scan writes succeed; envelope
  single-use; full authenticated scan (7 findings) via the worker role.
- Regressions: `test_cred_exfil.py` 11/11, `test_hostile_target.py` 72/72,
  `security_regression.py` 57/57.

**Blunt residuals (what a compromised worker can STILL do).** It sees the
assigned target's URL/config and its credentials in memory during execution;
it can forge that scan's findings/evidence/status/audit rows; the bearer
envelope is stealable during its TTL if Redis/network isolation fails;
`SENTINEL_LLM_API_KEY` is still shared (per-scan scoping needs an LLM
proxy); browser-worker has no auth (NetworkPolicy only); the evidence
volume is cross-scan readable/writable; per-tenant DB creds are future
work; the scheduler/API remain the privileged control plane. The threat
model is written up honestly in `docs/WORKER_CAPABILITY_MODEL.md` — do not
treat this as "workers are untrusted"; treat it as "a compromised worker is
contained to one scan's blast radius, not the whole tenant estate."

**Staging verification:**
```bash
# Worker pod must not see control-plane secrets in env or mounts:
kubectl exec -n sentinel deploy/sentinel-worker -- sh -c 'env | grep -iE "jwt|vault|secret|password" || echo NO-SECRETS-IN-ENV; ls /var/run/secrets 2>/dev/null'
# Then confirm the DB role actually in use is the restricted one:
psql "$STAGING_DSN" -c "SELECT current_user;"   # run as the worker role → sentinel_worker
# (Then attempt a real compromise drill: run a reverse shell in the worker
#  pod and confirm it cannot reach the API, Postgres as another role, or IMDS — see item 7.)
```

## 10. Container escape boundaries — PROVEN-BY-DESIGN

**Evidence.**
- `docs/DEPLOYMENT_HARDENING.md` §1 design target: read-only root
  filesystem, tmpfs scratch, no host mounts, CPU/memory/process cgroups
  limits, short worker TTL (one scan per worker where feasible), no
  control-plane secrets mounted.

**Blunt note.** This is the weakest "proven" item on this list: the
boundaries exist **as a documented design target**, not as manifests in
this repo (`k8s/` contains only the two NetworkPolicies — no Deployments,
no `securityContext`, no PodSecurity). Treat this as design + docs until
staging proves it.

**Staging verification:**
```bash
kubectl get pod -n sentinel -l app.kubernetes.io/component=scan-worker -o jsonpath='{range .items[*]}{.metadata.name}{" readOnlyRootFilesystem="}{.spec.containers[0].securityContext.readOnlyRootFilesystem}{" runAsNonRoot="}{.spec.securityContext.runAsNonRoot}{" allowPrivilegeEscalation="}{.spec.containers[0].securityContext.allowPrivilegeEscalation}{"\n"}{end}'
# Expected: readOnlyRootFilesystem=true runAsNonRoot=true allowPrivilegeEscalation=false
# Escape drill from a worker pod:
kubectl exec -n sentinel deploy/sentinel-worker -- sh -c 'touch /etc/evil && echo WROTE-ROOTFS-BAD || echo ROOTFS-READONLY; cat /proc/self/status | grep -i cap; whoami'
```

## 11. Horizontal scaling — PROVEN-IN-SANDBOX

**Evidence.**
- `scripts/test_multireplica_ratelimit.py` — **3 API replicas sharing one
  PostgreSQL + one Redis**: global login limit enforced across replicas
  (5×401 then 429 at attempt 6 with limit 5), refresh-token rotation and
  reuse-revocation work across replicas, the concurrent-refresh race was
  fixed with `FOR UPDATE` (exactly one winner; loser triggers family
  revocation), client budgets are independent. No replica holds auth state
  the others cannot see.

**Blunt note.** This proves the API tier is horizontally safe for the
auth/rate-limit path — it is not a load test, it had no load balancer, and
Celery worker-tier scaling (broker throughput, result backend contention)
was not measured. Do not read "scales to 50 replicas" into it.

**Staging verification:**
```bash
kubectl scale deployment sentinel-api -n sentinel --replicas=5
kubectl rollout status deployment/sentinel-api -n sentinel
# Confirm no sticky sessions needed: same login flow through different pods:
for i in 1 2 3 4 5 6; do curl -s -o /dev/null -w "%{http_code}\n" -X POST https://sentinel.example.com/api/v1/auth/login -d '{"email":"probe@example.com","password":"wrong"}' -H 'Content-Type: application/json'; done
# Expect 401 x5 then 429 — the global limit from item 16, proving shared state:
```

## 12. Rolling deploys — REQUIRES-STAGING

**Evidence (of the gap).**
- No Deployment manifests exist in this repo (`k8s/` holds only the two
  NetworkPolicies); there is no rolling-update strategy, readiness probe
  definition, or old+new API version coexistence test.
- Partial support: `scripts/production_readiness.py` gates the pipeline
  (exit 1 unless production env, strong secrets, PG URL, Redis reachable,
  distributed limiter, TLS flag, secure cookies, worker-isolation config,
  backup config) — it gates *whether* a deploy proceeds, not *how*.

**Staging verification:**
```bash
# Deploy a new image with maxUnavailable: 0, maxSurge: 1 and readiness probes:
kubectl set image deployment/sentinel-api -n sentinel api=sentinel/api:<new-tag>
kubectl rollout status deployment/sentinel-api -n sentinel
# During the rollout, in a loop from outside: expect zero 5xx and steady p99:
while true; do curl -s -o /dev/null -w "%{http_code} %{time_total}\n" https://sentinel.example.com/api/v1/health; sleep 1; done
kubectl rollout history deployment/sentinel-api -n sentinel
```

## 13. Migration during deploy — REQUIRES-STAGING

**Evidence (of the gap).**
- Migrations live in `db/migrations/` (`db/migrate.py`); `scripts/check_postgres.py`
  validates schema; `scripts/test_backup_restore.py` proved restore mechanics.
- Never tested: running a migration while old and new API versions both
  serve traffic (expand/migrate contract), or rolling back a migration.

**Blunt note.** Schema changes are the classic rolling-deploy killer. Until
a migration is applied to a live staging DB with both API versions running,
this is unverified.

**Staging verification:**
```bash
# On a staging clone, with the OLD api still serving:
~/workspace/sentinel/.venv/bin/python db/migrate.py --dsn "$STAGING_DSN"
~/workspace/sentinel/.venv/bin/python scripts/check_postgres.py --dsn "$STAGING_DSN"
# Exercise old-version and new-version API pods against the migrated schema:
curl -s https://sentinel.example.com/api/v1/health
# Rollback drill:
~/workspace/sentinel/.venv/bin/python db/migrate.py --dsn "$STAGING_DSN" --down 1   # if supported; otherwise restore from the pre-migration backup (item 6)
```

## 14. API restart during active scan — PROVEN-IN-SANDBOX

**Evidence.**
- `scripts/test_failure_modes.py` **T1, 40/40 checks passed overall**:
  `kill -9` the API process mid-scan — in the test the scan runs in eager
  mode *inside* the API process, which is the harder case — then: DB left
  consistent with no orphaned rows, API restarted, audit hash-chain still
  verifies end-to-end. The orphan scan row is documented behavior (there is
  no stale-scan reaper).

**Blunt note.** In production, scans run in Celery workers, not the API
process, so an API restart does not touch running scans at all. The sandbox
test covered the worse topology (scan dies with the API). What is *not*
covered: a Celery worker dying mid-scan — that is item 15.

## 15. Worker death during active scan — REQUIRES-STAGING

**Evidence (of the gap).**
- Design support exists: `common/celery_app.py:11`
  (`task_acks_late=True`) means a task killed with its worker is requeued to
  another worker rather than silently lost (`worker_prefetch_multiplier=1`,
  `task_time_limit=3600`, `task_track_started=True`).
- But: no test has killed a Celery worker mid-scan, and the failure-mode
  suite explicitly documents that **there is no stale-scan reaper** — a scan
  whose worker vanishes may sit in `running` forever in the DB.

**Staging verification:**
```bash
# Start a long scan via the API, find its worker pod, kill it mid-scan:
SCAN=$(curl -s -X POST https://sentinel.example.com/api/v1/scans -H "Authorization: Bearer $TOKEN" -d '{"target_id":"<id>"}' | python3 -c 'import sys,json;print(json.load(sys.stdin)["id"])')
WORKER_POD=$(kubectl get pod -n sentinel -l app.kubernetes.io/component=scan-worker -o jsonpath='{.items[0].metadata.name}')
kubectl delete pod -n sentinel "$WORKER_POD" --grace-period=0 --force
sleep 30
# Expect: the scan task is picked up by a surviving worker (acks_late requeue)
# and completes; then check for stuck rows:
psql "$STAGING_DSN" -c "SELECT id, status, started_at FROM scans WHERE status='running' AND started_at < now() - interval '2 hours';"
# Any row returned is a stale-scan leak — file it against the missing reaper.
```

## 16. Redis restart during auth — PROVEN-IN-SANDBOX

**Evidence.**
- `scripts/test_redis_ratelimit.py`: Redis killed mid-login-attempts →
  limiter fails **closed** (503, no 200s leak through uncounted), restart →
  limiter resumes and is **not stuck closed**; known and unknown accounts
  are throttled identically (no account-enumeration oracle); production
  boots without a Redis URL only with a loud warning plus in-memory fallback.
- Cross-checked at scale in `scripts/test_multireplica_ratelimit.py`
  (Redis-down → 503 fail-closed with recovery, across 3 replicas).

**Blunt note.** Fail-closed is the safe direction (logins refused rather
than unthrottled), which this test confirmed — including that the outage
does not get permanently wedged.

## 17. Postgres failover/restart — PROVEN-IN-SANDBOX (restart only; failover REQUIRES-STAGING)

**Evidence (restart — proven).**
- `scripts/test_failure_modes.py` **T3/T4, 40/40 checks passed**:
  `pg_ctl stop -m immediate` mid-run → login and authed endpoints return
  generic 500s **with no secret material leaked** (JWT secret, vault key, DB
  URL, passwords absent from error responses — checked against live secret
  values), `/health` unaffected; on restart the API **recovers without a
  restart** (`pool_pre_ping`), and the audit chain remains intact.

**Blunt note (failover — NOT proven).** The test killed *one* Postgres
instance. It did not test primary→replica promotion, a managed-DB
failover, connection-string switchover, or split-brain behavior. Calling
this "failover tested" would be a lie; this is the deliberate scope gap.

**Staging verification (failover):**
```bash
# With a real primary/replica (e.g. Cloud SQL, RDS, or Patroni/Stolon):
# 1. Record the current primary:
psql "$STAGING_DSN" -c "SELECT pg_is_in_recovery();"   # f = primary
# 2. Trigger a failover via the platform (example: gcloud):
gcloud sql instances failover <staging-pg> --project=<project>   # or RDS: aws rds failover-db-cluster
# 3. During promotion, the API must 500 generically (no secret leaks — same
#    assertion as T3) and then recover WITHOUT an API restart (same as T4):
while true; do curl -s -o /dev/null -w "%{http_code}\n" https://sentinel.example.com/api/v1/health; sleep 2; done
# 4. After: audit chain verifies, refresh-token families survive, no stuck scans:
~/workspace/sentinel/.venv/bin/python scripts/test_audit_integrity.py --dsn "$STAGING_DSN"
# 5. Record RTO actually achieved vs. the 4h target (DEPLOYMENT_HARDENING.md DR checklist).
```

---

## Certification statement

Items marked **PROVEN-IN-SANDBOX** (3, 6, 8, 9, 11, 14, 16, 17-restart)
passed named test scripts in this sandbox and are certified for exactly what
those scripts tested — scopes are stated inline, no broader. Phase 7
closeout moved items 8 and 9 here from PROVEN-BY-DESIGN with real adversarial
and least-privilege test evidence; no IN-PROGRESS items remain.

Items marked **PROVEN-BY-DESIGN** (1, 2, 7, 10) rest on reviewed code,
config, manifests, or docs, each with a file:line citation. Item 10
(container escape boundaries) is the weakest: it is design-doc intent with
no manifests in-repo yet.

Items **REQUIRES-STAGING** (4, 5, 12, 13, 15, 17-failover) cannot be proven
in this sandbox. This product is **Production Candidate — Security
Validated in Controlled Infrastructure**: it is **not production-certified**
until every REQUIRES-STAGING item has its command run and its output
recorded in the staging sign-off log, and an external security review has
been conducted. Application code is frozen as of 2026-09-26 except for
deployment-critical fixes and reviewer findings.
