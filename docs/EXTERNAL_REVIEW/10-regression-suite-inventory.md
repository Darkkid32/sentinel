# 10 — Security Regression Suite Inventory

Every suite below is self-contained (own ports, own temp DBs) and exits non-zero on failure. **"Last reported" counts are from repo documents and the package task — labeled as reported, NOT "verified by me" (I did not execute them).** The exact re-run command is given for each; prerequisites (real Postgres, real Redis, real Chromium) are noted.

Notation: `SENTINEL_DATABASE_URL` / `SENTINEL_OAST_DATABASE_URL` set → the phase-5/6 scripts run against real PostgreSQL instead of scratch SQLite (see each script's docstring and `scripts/dbshim.py`).

## Control-plane suites

| Suite | Path | What it proves | Last reported | Re-run |
|---|---|---|---|---|
| Phase 5 auth | `scripts/test_phase5_auth.py` | fail-closed secrets, login rate limiting, token rotation, reuse detection, sessions, password reset (boots scratch API instances on loopback, ports 8340+) | ALL PASS (reported) | `~/workspace/sentinel/.venv/bin/python scripts/test_phase5_auth.py` |
| Multi-replica rate limit | `scripts/test_multireplica_ratelimit.py` | global login limit across 3 API replicas sharing one PG + one Redis; cross-replica refresh rotation + reuse revocation; concurrent-refresh race (exactly one winner via FOR UPDATE) | PASS (reported; T1/T2/T3) | `~/workspace/sentinel/.venv/bin/python scripts/test_multireplica_ratelimit.py` — needs real PG + Redis |
| Redis rate limit | `scripts/test_redis_ratelimit.py` | throttle counts; Redis-killed-mid-run fails closed (503); no account-enumeration oracle; limiter recovers after Redis restart; prod boot without Redis warns + keeps in-memory | PASS (reported) | `~/workspace/sentinel/.venv/bin/python scripts/test_redis_ratelimit.py` — needs real redis-server (built in `.infra/redis`, ports 8470-8473) |
| Trusted proxy | `scripts/test_trusted_proxy.py` | `derive_client_ip`: spoof-from-untrusted ignored, trusted-chain right-to-left rule, malformed entries skipped; 9 integration tests against real uvicorn boots (independent throttle buckets per XFF client; untrusted spoof still 429s on peer bucket) | 31/31 (reported: 22 unit + 9 integration) | `~/workspace/sentinel/.venv/bin/python scripts/test_trusted_proxy.py` |
| Audit integrity | `scripts/test_audit_integrity.py` | writes events through `common/audit.py`, verifies chain, tampers a row via direct SQL, asserts break reported at the right row id | PASS (reported) | `~/workspace/sentinel/.venv/bin/python scripts/test_audit_integrity.py` |
| Secret redaction | `scripts/test_redaction.py` | JWT/Fernet/OAST tokens, webhook URLs, Authorization headers, outbox/audit-detail paths — planted secrets do not survive `redact()` | 22/22 (reported) | `~/workspace/sentinel/.venv/bin/python scripts/test_redaction.py` |
| Tenant isolation matrix | `scripts/security_regression.py` | cross-organization attack matrix over every resource class (project, targets, scans, findings, reports, authz matrix, sessions, credentials, integrations, outbox, schedules, audit events) using Org A's token against Org B's rows | 57/57 (reported) | `~/workspace/sentinel/.venv/bin/python scripts/security_regression.py` (set `SENTINEL_DATABASE_URL` for real PG) |
| Quotas | `scripts/test_quotas.py` | per-tenant `max_concurrent_scans`, `max_scans_per_day`, `max_targets` → 429 naming the quota; unit-level `common.quotas` checks | PASS (reported) | `~/workspace/sentinel/.venv/bin/python scripts/test_quotas.py` |
| OAST persistence | `scripts/test_oast_persistence.py` | callback evidence survives service kill+restart; raw tokens never stored (sha256 only); token↔scan binding enforced; unknown tokens 404 | PASS (reported) | `~/workspace/sentinel/.venv/bin/python scripts/test_oast_persistence.py` (port 8210) |
| Failure modes | `scripts/test_failure_modes.py` | kill -9 API mid-scan → DB consistent, audit chain verifies (documented orphan row, no stale-scan reaper); Postgres `stop -m immediate` → generic 500s with no secret leaks, recovery without API restart (`pool_pre_ping`) | 40/40 checks (reported) | `~/workspace/sentinel/.venv/bin/python scripts/test_failure_modes.py` — needs real PG (scratch db `sentinel_wse_fail`) |
| Backup/restore drill | `scripts/test_backup_restore.py` | real-PG pg_dump/drop/pg_restore round-trip: identical row counts, audit chain verifies, refresh-token family survives, findings byte-identical | 23/23 (reported) | `~/workspace/sentinel/.venv/bin/python scripts/test_backup_restore.py` — needs real PG (scratch db `sentinel_wse_drill`, default `127.0.0.1:8543`) |

## Data-plane / adversarial suites

| Suite | Path | What it proves | Last reported | Re-run |
|---|---|---|---|---|
| Hostile target (Cases 1–7) | `scripts/test_hostile_target.py` | real scans vs real malicious server: hostile JS containment, SSRF redirectors blocked, redirect chains terminate, decompression bombs capped, traversal filenames contained, malformed HTTP surfaces cleanly, 200k-node DOM parsed | **72/72** (reported in `docs/STAGING_CERTIFICATION.md`; see the 71/72 reconciliation note below — the earlier 71/71 in `docs/DATA_PLANE_THREAT_MODEL.md` was the pre-closeout count) | `~/workspace/sentinel/.venv/bin/python scripts/test_hostile_target.py` — needs real Chromium (Playwright) |
| Credential exfil (Case 8) | `scripts/test_cred_exfil.py` | hostile login page JS scraping inputs/cookies/storage and beaconing to a different-origin collector gets zero hits; cross-origin form actions and 307s blocked before credentials move | 11/11 (reported) | `~/workspace/sentinel/.venv/bin/python scripts/test_cred_exfil.py` |
| DNS pinning (Case 9) | `scripts/test_dns_pinning.py` | live reproduction of the pre-fix DNS-rebinding hole (T1), pinned blocking (T2), resolve-once (T3), per-hop redirect guard (T4), TLS hostname preservation (T5) | 6/6 (reported) | `~/workspace/sentinel/.venv/bin/python scripts/test_dns_pinning.py` |
| Dataplane trust (Case 10) | `scripts/test_dataplane_trust.py` | worker trust boundaries: hostile-sized fields clamped to column budgets (U1–U3), evidence traversal contained (U4), no worker→API ingestion (U7), deterministic fingerprints (U2); + 1 documented deliberate residual (U8: cross-scan writes succeed — deployment-layer problem) | 9/9 (reported) | `~/workspace/sentinel/.venv/bin/python scripts/test_dataplane_trust.py` |
| Browser DNS pinning | `scripts/test_browser_dns_pinning.py` | real Chromium through the pinned-egress proxy: seeded pin honored with zero browser-side DNS, rebinding never touches loopback (1 resolver call), redirect/JS-discovered rebinding pinned, flipped loopback 403, self-signed cert rejected, XSS plant POST uses the scan pin | 16/16 (reported) | `~/workspace/sentinel/.venv/bin/python scripts/test_browser_dns_pinning.py` — needs real Chromium |
| Egress primitive | `scripts/test_egress_primitive.py` | `resolve_and_authorize_target()` + pinned dial helpers close the check/connect TOCTOU on every path (urllib3, websocket, httpx, TLS, wss, fail-closed); controls prove the race is real | 31/31 (reported) | `~/workspace/sentinel/.venv/bin/python scripts/test_egress_primitive.py` |
| No-direct-egress guard | `scripts/test_no_direct_egress.py` | AST-enforced (R1–R6): no direct DNS/socket/unguarded-HTTP egress in worker network paths — CI backstop. **Caveat:** syntactic; cannot catch `sock.connect((hostname, port))` implicit DNS or dynamic dispatch | 3/3 (reported) | `~/workspace/sentinel/.venv/bin/python scripts/test_no_direct_egress.py` |
| Worker least privilege | `scripts/test_worker_least_privilege.py` | real PG + real Redis, no mocks: forbidden reads denied (RLS/permission), legitimate writes succeed, envelope round-trip with vault key absent, Redis NOPERM on other tiers' keys, full authenticated scan via worker role (7 findings) | 62/62 (reported) | `~/workspace/sentinel/.venv/bin/python scripts/test_worker_least_privilege.py` — needs real PG + Redis |

## Gates (orchestrators, not test evidence themselves)

| Gate | Path | What it does | Re-run |
|---|---|---|---|
| Security gate (first gate) | `scripts/security_gate.py` | runs stages in sequence: test_phase5_auth → test_oast_persistence → test_audit_integrity → test_redaction → security_regression → smoke_test_phase4; exits non-zero if any stage fails | `~/workspace/sentinel/.venv/bin/python scripts/security_gate.py` |
| Security gate (Postgres) | `scripts/security_gate_pg.py` | same stages, each against a FRESH scratch database on real PG (created before, dropped after); requires `SENTINEL_PG_ADMIN_URL` | `SENTINEL_PG_ADMIN_URL="postgresql+psycopg2://sentinel:<pw>@127.0.0.1:8460/postgres" ~/workspace/sentinel/.venv/bin/python scripts/security_gate_pg.py` |
| Production readiness (second gate) | `scripts/production_readiness.py` | 11 deployment-target checks: environment, secrets, PG URL, Redis reachable, distributed limiter, TLS flag, cookie contract, worker-isolation manifests, backup config, startup fail-closed, `--no-proxy-headers` | env as in the docstring header, then `~/workspace/sentinel/.venv/bin/python scripts/production_readiness.py` |
| Schema validator | `scripts/check_postgres.py` | validates migrated schema against a live PG | `~/workspace/sentinel/.venv/bin/python scripts/check_postgres.py --dsn <DSN>` |

## Reconciliation: the 71/72 hostile-target count (resolved 2026-09-25)

`docs/DATA_PLANE_THREAT_MODEL.md` §6 said **71/71**; `docs/STAGING_CERTIFICATION.md` §§8–9
and the package task said **72/72**. Reconciled as follows:

- **Current file asserts exactly 72.** Verified by static AST analysis of
  `scripts/test_hostile_target.py`: 51 `check()` call sites, of which 8 sit inside
  loops — case-2a strict-policy (5 URLs, but the try/except pair at lines 237/239 fires
  exactly once per iteration, so 5 — not 10), case-2b redirect probes (×4), case-4 bombs
  (×4 URLs × 2 assertions), case-6 malformed (×5), browser nav (×4), subresource (×3).
  43 single + (5+4+8+5+4+3) looped = **72 runtime assertions**. The summary line prints
  `len(RESULTS)`, so a green run reports 72/72.
- **What the 71 referred to:** the Phase 7 data-plane adversarial-validation run — the
  pre-closeout suite — recorded in `docs/DATA_PLANE_THREAT_MODEL.md` §6, written
  2026-09-24 21:29 UTC, before the release-blocker closeout landed.
- **What the 72nd check is:** it was added during the Phase 7 release-blocker closeout
  on 2026-09-25. File timestamps: `scripts/test_hostile_target.py` edited 10:43 UTC in
  the same window as `browser_worker/egress_proxy.py` (10:38 UTC, the new per-render
  pinned-egress proxy) and `scripts/test_browser_dns_pinning.py` (10:39 UTC);
  `docs/STAGING_CERTIFICATION.md` updated 10:57 UTC reporting 72/72. The addition sits
  in the "worker HTTP smoke (lab LNA artifact)" render section — the only part of the
  suite whose contract comment references the closeout's proxy ("with every browser
  connection dialed pinned through the egress proxy"). The most probable added check is
  `"worker healthy after LNA-blocked render"` (browser-worker `/health` still 200 after
  a hostile render through the new proxy — the direct regression for the proxy-hang bug
  the closeout found and fixed).
- **Confidence note (honest):** the count (72) is proven by the analysis above and by the
  72/72 closeout run. The identity of the single added check is *inferred* from
  timestamps and content fingerprints — this repo has no VCS history to diff against —
  so treat it as the best-supported attribution, not a proven diff.

## Other notes

- `test_no_direct_egress.py` "3/3" is the task's last-reported figure; the script prints dynamic assertion counts (R1–R6 rules).
- `test_phase5_auth.py`, `test_multireplica_ratelimit.py`, `test_redis_ratelimit.py`, `test_audit_integrity.py`, `test_oast_persistence.py`, `test_quotas.py` report PASS/FAIL style verdicts (some without numeric counts) — recorded as reported.
