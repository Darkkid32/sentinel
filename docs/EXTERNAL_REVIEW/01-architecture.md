# 01 — Architecture

Components, data flows, and ports/process topology. Diagram: `architecture.mmd` (mermaid source — `graphviz` is not available in this environment, so rendering needs the reviewer's toolchain).

## Components

| Component | Code | Port (container) | Role |
|---|---|---|---|
| API | `api/app/` (FastAPI, uvicorn) | 8000 | Control plane: auth, tenants, scan dispatch, credential-envelope minting, integration fan-out |
| Scan worker | `worker/` (Celery) | — | Data plane: runs scans; writes results to PG directly via SQLAlchemy |
| Browser worker | `browser_worker/service.py` (Playwright/Chromium) | 8100 | Renders pages on worker request (`/render`, `/xss-validate`); no secrets accepted |
| OAST service | `oast/service.py` | 8200 | Out-of-band interaction callbacks; master key + per-scan tokens |
| Scheduler (Celery beat) | `worker/scheduler.py`, launched by `scripts/run_scheduler.py` | — | Creates due scans; intentionally keeps privileged DB role; dispatches via API's `enqueue_scan` |
| PostgreSQL | — | 5432 | All tiers' data; `sentinel_worker` least-privilege role + RLS |
| Redis | — | 6379 | Celery broker, rate-limiter state, per-scan credential envelopes; ACL users `api` (full) and `worker` (restricted); `default` user OFF |
| Evidence | `common/evidence.py` | — | Local volume `/data/evidence/<scan_id>/`; real object storage is REQUIRES-STAGING |

## Process topology (production shape, `docker-compose.yml`)

- `api` — boots `db.migrate` then `uvicorn api.app.main:app --no-proxy-headers` (see `api/Dockerfile`). Holds the privileged env: `SENTINEL_DATABASE_URL`, `SENTINEL_JWT_SECRET`, `SENTINEL_VAULT_KEY`, `SENTINEL_OAST_API_KEY`.
- `worker` — hardened env (WS-3): **no** `env_file: .env`; only `SENTINEL_WORKER_DATABASE_URL`, `SENTINEL_WORKER_REDIS_URL` (both fail-fast required), plus non-secret scan config. No vault key, no JWT secret, no OAST master key.
- `scheduler` — keeps the privileged env (it must create scans across tenants) and dispatches scheduled authenticated scans through the API's `enqueue_scan` so they also receive envelopes.
- `browser-worker` — no auth between worker and browser-worker; isolation is NetworkPolicy-only (residual).
- `oast` — runs with the OAST master key (`SENTINEL_OAST_API_KEY`).

## Data flows

1. **User → API:** operator/tenant browser hits the LB (TLS terminates there). The LB must sanitize and append `X-Forwarded-For`; the API runs uvicorn with `--no-proxy-headers` so the app sees the true TCP peer and derives the client IP itself (`common/rate_limit.py::derive_client_ip`, gated by `SENTINEL_TRUSTED_PROXIES`).
2. **API → dispatch:** `api/app/routers/scans.py::enqueue_scan` builds a per-scan credential envelope (`common/scan_envelope.py`: target credentials re-encrypted under a fresh random per-scan Fernet data key by the API — the only tier holding `SENTINEL_VAULT_KEY`), stores it in Redis as `sentinel:scanenv:<scan_id>` (1h TTL), and sends the Celery task.
3. **Worker → scan:** the task fetches+deletes the envelope (`GETDEL`), decrypts it with pure cryptography, sets PG session RLS settings (`app.current_scan_id`, `app.current_target_id`, `app.current_project_id`, `app.current_org_id`) at task start, runs the pipeline (crawl, discovery, auth, checks, reasoning), writes results straight to PG (no worker→API ingestion endpoint exists — verified by static scan, `scripts/test_dataplane_trust.py` U7).
4. **Worker → browser worker:** HTTP `POST /render` / `/xss-validate` (`worker/browser_client.py`); neither endpoint takes secrets. The browser worker launches Chromium with Playwright `proxy=` pointing at a per-render loopback pinned-egress proxy (`browser_worker/egress_proxy.py`), so every browser TCP connection is dialed at the scan's pinned IP with TLS end-to-end.
5. **Worker → OAST:** `register`/`poll`/`correlate` with the per-scan OAST token from the envelope (`oast/__init__.py:RealOASTProvider` sends the token instead of the master key).
6. **Worker → targets:** all HTTP leaves through `common/net.py` (`GuardedSession`); websockets via `pinned_websocket_connect`; browser-worker post-setup via `PinnedHTTPXTransport`; every path funnels through `resolve_and_authorize_target()` (single DNS resolution per scan per hostname; private-IP policy on the pinned answer).

## Ports

| From | To | Port | Purpose |
|---|---|---|---|
| LB/ingress | API | 8000 | HTTPS-terminated API traffic |
| API | Postgres | 5432 | Control-plane DB access (privileged role) |
| API | Redis | 6379 | Broker + rate-limiter + envelope storage |
| Worker | Postgres | 5432 | `sentinel_worker` role, RLS-scoped |
| Worker | Redis | 6379 | `worker` ACL user: queue/result/envelope keys only |
| Worker | browser-worker | 8100 | `/render`, `/xss-validate` |
| Worker | OAST | 8200 | per-scan token scoped API |
| Worker | targets | 80/443 | scan traffic only (EgressGuard + pinned DNS) |
| Scheduler | Postgres/Redis | 5432/6379 | privileged (creates scans, beat) |

## Lab limitation (honest)

The sandbox proved application-layer controls against real local services. k8s NetworkPolicies were reviewed, not applied to live traffic; no real LB, no real TLS termination, no real object storage, no rolling deploy — those are REQUIRES-STAGING (`docs/STAGING_CERTIFICATION.md`).
