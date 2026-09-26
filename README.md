# Sentinel — Automated Web/API Security Assessment

> **Release Candidate — Internally Security-Validated; External and Production-Infrastructure Certification Outstanding.**
> Not "production ready" — external security review and real-deployment proof are outstanding. See `docs/EXTERNAL_REVIEW/`.

Sentinel is a security-assessment SaaS skeleton: a customer registers an **authorized
target with an explicit scope**, the system crawls it, builds an attack-surface graph,
runs plugin-based security checks, validates findings with controlled proof-of-impact
(PoI) techniques, and renders an evidence-backed HTML report.

> **Phase 3 rule:** detect → validate → prove → explain → fix → verify.
> Injection checks are canary-only PoI (differential/error-based SQLi, OAST-backed
> SSRF/XXE, arithmetic SSTI, planted-canary traversal, browser-execution XSS,
> time-differential CMDi in pentest only). The LLM reasoning layer NEVER sets
> confidence — confirmation comes only from instrumentation evidence.
> **Only ever scan targets you are authorized to test.**

## Architecture

```
                    CUSTOMER
                       │
              ┌─────────────────┐
              │   API (FastAPI) │  orgs / projects / targets / scans / findings / reports
              └────────┬────────┘  + kill-scan + audit log
                       │  Celery (or eager inline in dev)
                       ▼
             ┌──────────────────┐
             │ Scan Orchestrator │  pipeline stages, each recorded as a ScanTask
             └────────┬─────────┘
                      │
        ┌─────────────┼──────────────┐
        ▼             ▼              ▼
   Crawler+API    Browser Worker   Check plugins
   discovery      (Playwright)     (passive + active)
        │             │              │
        └─────────────┼──────────────┘
                      ▼
              ┌─────────────────┐
              │ Evidence store  │  full blobs on disk, truncated previews in DB
              └────────┬────────┘
                       ▼
        dedup → risk scoring → HTML report
```

**Safety is step zero, not a feature:** every outbound request from a worker passes
through `EgressGuard` (`common/net.py`) — hostname allowlist + scheme check +
private/loopback IP blocking via live DNS resolution — enforced at the HTTP transport
layer (`GuardedSession`), and the browser-worker re-validates every render URL itself.
Scanner traffic also ignores ambient proxy env vars (`trust_env=False`) so nothing
can silently reroute it. Active checks additionally draw from a per-scan **payload
budget**, and scans honor **rate limits, concurrency limits, deadlines, and kill
requests** checked at every stage boundary.

## Repo layout

| Path | What |
|---|---|
| `api/` | FastAPI service (`api/app/main.py`), routers for catalog + scans |
| `worker/` | Celery task, `orchestrator.py` (pipeline), `discovery.py` (crawl + API map), `browser_client.py`, `ratelimit.py`, `report.py` + Jinja2 template |
| `browser_worker/` | Playwright render service (`POST /render`), allowlist re-validation per request |
| `checks/` | `SecurityCheck` plugin interface (`base.py`), registry (`__init__.py`), 6 Phase 1 checks |
| `common/` | Shared: `config.py` (env-driven), `models.py` (SQLAlchemy), `schemas.py` (pydantic), `net.py` (EgressGuard), `evidence.py`, `audit.py`, `celery_app.py` |
| `db/` | `migrations/001_initial.sql` (Postgres) + `db/migrate.py` runner |
| `oast/` | OAST interface + mock provider + real callback service (`service.py`, Dockerfile) |
| `reasoning/` | LLM reasoning layer (provider seam + rule-based fallback), post-scoring stage |
| `integrations/` | Notification dispatcher: Slack/Jira/webhook/email-stub, outbox table |
| `test_target/` | Intentionally-misconfigured demo app (missing headers, bad CORS/cookies, open redirect, stack trace, source map, robots.txt) + multi-role API (seeded users/orders, intentional BOLA/BFLA/mass-assignment/priv-esc flaws, canary fixture endpoints) + Phase 3 sandboxed injection flaws (SQLi/SSRF/SSTI/traversal/XXE/CMDi/XSS/GraphQL, flaw toggles at `/scan-admin/flaws`) — local smoke tests only |
| `scripts/smoke_test.py` | End-to-end proof: boots target + API, submits a scan, asserts findings, fetches report |
| `scripts/smoke_test_phase2.py` | Phase 2 proof: authenticated multi-role scan, asserts authz findings + matrix + no credential leakage |

## Run it

### Option A — Docker (production-like)

```bash
cp .env.example .env        # adjust; never commit a real .env
docker compose up --build
# API: http://localhost:8000   Browser-worker: :8100   Demo target: :8099
```

Migrations run automatically on api/worker startup (`python -m db.migrate`).

### Option B — Local (no Docker; what the smoke test does)

```bash
python -m venv .venv && .venv/bin/pip install -r requirements.txt python-multipart
export PYTHONPATH=$PWD
export SENTINEL_DATABASE_URL="sqlite:///$PWD/dev.db"
export SENTINEL_EVIDENCE_DIR="$PWD/storage/evidence"
export SENTINEL_ALLOW_PRIVATE_IPS=true     # loopback-only lab
export SENTINEL_TASK_EAGER=true            # run scans inline, no Celery/Redis
python -m db.migrate
python -m uvicorn test_target.app:app --port 8099 &
python -m uvicorn api.app.main:app --port 8000 &
```

### Submit a scan

```bash
ORG=$(curl -s -X POST localhost:8000/organizations -H 'Content-Type: application/json' \
  -d '{"name":"Acme"}' | python -c 'import sys,json;print(json.load(sys.stdin)["id"])')
PROJ=$(curl -s -X POST localhost:8000/projects -H 'Content-Type: application/json' \
  -d "{\"organization_id\":\"$ORG\",\"name\":\"web\"}" | python -c 'import sys,json;print(json.load(sys.stdin)["id"])')
TGT=$(curl -s -X POST localhost:8000/targets -H 'Content-Type: application/json' -d "{
  \"project_id\":\"$PROJ\", \"name\":\"demo\",
  \"url\":\"http://127.0.0.1:8099\",
  \"allowed_domains\":[\"127.0.0.1\"],
  \"excluded_paths\":[\"/logout\"]}" | python -c 'import sys,json;print(json.load(sys.stdin)["id"])')
SCAN=$(curl -s -X POST localhost:8000/scans -H 'Content-Type: application/json' -d "{
  \"target_id\":\"$TGT\", \"profile\":\"standard\",
  \"rate_rps\":5, \"max_duration_s\":600, \"payload_budget\":200, \"max_pages\":50}" \
  | python -c 'import sys,json;print(json.load(sys.stdin)["id"])')

curl -s localhost:8000/scans/$SCAN | python -m json.tool          # poll status
curl -s localhost:8000/scans/$SCAN/findings | python -m json.tool # findings
curl -s localhost:8000/scans/$SCAN/report.html -o report.html     # HTML report
curl -s -X POST localhost:8000/scans/$SCAN/kill                    # kill a running scan

# Verify-fix loop (Phase 3): re-run one finding's validation against the live
# target, record a Verification row, regenerate the report.
FID=$(curl -s localhost:8000/scans/$SCAN/findings | python -c 'import sys,json;print(json.load(sys.stdin)[0]["id"])')
curl -s -X POST localhost:8000/findings/$FID/verify-fix | python -m json.tool
curl -s localhost:8000/findings/$FID/verifications | python -m json.tool
```

Profiles: `safe` (passive checks only) · `standard` (passive + canary active checks) ·
`pentest` (reserved for authorized-pentest extras in Phase 2).

### Run the smoke tests

```bash
.venv/bin/python scripts/smoke_test.py          # Phase 1: scan pipeline (JWT login)
.venv/bin/python scripts/smoke_test_phase2.py   # Phase 2: authenticated multi-role scan
.venv/bin/python scripts/smoke_test_phase3.py   # Phase 3: injection checks + AI layer
.venv/bin/python scripts/smoke_test_phase4.py   # Phase 4: auth/RBAC, schedules, integrations, PDF, vault
```

It boots the demo target + API on loopback, submits a `standard` scan, asserts all six
check families fire (25 findings against the demo), downloads the report, and verifies
the kill endpoint rejects finished scans. No public-internet traffic.

## Add a new check plugin

1. Create `checks/my_check.py`:

```python
from .base import Candidate, CheckContext, RawFinding, SecurityCheck, ValidationResult

class MyCheck(SecurityCheck):
    id = "my.check"          # unique, stable — used in dedup + reports
    name = "My check"
    owasp = "A05:2025"
    passive = True           # False => active: canary-only, budget-counted
    profiles = {"safe", "standard", "pentest"}  # drop "safe" for active checks

    def discover(self, ctx):      # -> list[Candidate]
        ...
    def test(self, ctx, cand):    # -> list[RawFinding]
        ...
    def validate(self, ctx, raw): # -> ValidationResult  (PoI goes here)
        return ValidationResult(status="detected", method="...", detail="...")
```

2. Register it in `checks/__init__.py` → `REGISTRY`.
3. Done — the orchestrator picks it up for every scan whose profile allows it.

Rules for checks: **canary values only**, read-only unless the profile allows active
testing, every finding needs evidence + a validation record + remediation text.

## Finding data model (the system contract)

Every finding carries: `finding_uid`, `check_id`, `title`, `category` (OWASP),
`severity`, `confidence` (`detected`/`confirmed`/`false_positive`), `asset`,
`endpoint`, `parameter`, `method`, `description`, `impact`, `remediation`,
`references[]`, plus linked `Evidence` blobs, a `Validation` (PoI) record, and a
`Remediation` row. Deduplicated per scan on `(check_id, title, endpoint, parameter)`.
Risk = Σ severity_weight × confidence_multiplier.

## ROADMAP

### Phase 2 — Real pentest capability ✅ (built)
- [x] Authenticated scanning: per-role sessions (`worker/auth_engine.py`), auth matrix
      (`worker/authz_matrix.py`), credential vault **seam** (JSON + `{"env": ...}`
      indirection; Vault/KMS still TODO — see Phase 3)
- [x] Authorization engine: BOLA/IDOR (`checks/bola.py`), BFLA (`checks/bfla.py`),
      mass assignment (`checks/authz_fields.py`), priv-esc spot checks
      (`checks/priv_esc.py`) — all via cross-role canary-object PoI
- [x] Canary fixture system (`worker/canary.py`): per-role marker objects,
      created at setup, deleted at teardown; safe profile never writes
- [x] Real OAST callback service (HTTP) behind the existing `oast/` interface
      (`oast/service.py` + `RealOASTProvider`; per-scan unguessable tokens;
      DNS capture intentionally out of scope — needs a public wildcard
      nameserver; documented in `oast/service.py`)
- [x] Browser-confirmed PoI (isolated Playwright contexts, execution
      screenshots) for XSS (`POST /xss-validate` on the browser-worker)
- [x] Verify-fix loop: `POST /findings/{id}/verify-fix` re-runs validation,
      records a Verification row, marks remediations verified
- [x] GraphQL + WebSocket discovery; SQLi/SSRF/SSTI/path-traversal/XXE/CMDi/XSS
      check plugins (all canary-only, profile-aware)
- [ ] Real authN (SSO/OAuth2 + RBAC), per-org audit isolation, Jira/Slack integrations

### Authenticated scans (Phase 2)

Declare test roles on the target's `auth_config` (customer-provisioned **test**
accounts only — never real user credentials):

```json
{
  "roles": [
    {"name": "user", "rank": 10,
     "login": {"type": "form", "login_url": "/login",
               "username": "alice", "password": "alice-pass"}},
    {"name": "admin", "rank": 30,
     "login": {"type": "token", "token": {"env": "ADMIN_API_TOKEN"}}}
  ],
  "verify_url": "/api/users/me",
  "seed_urls": ["/api/users/me", "/api/admin/users"],
  "canary_fixtures": {
    "create_url": "/api/scan-canaries",
    "delete_url_template": "/api/scan-canaries/{id}"
  },
  "write_endpoints": [
    {"url": "/api/profile", "method": "PATCH", "kind": "profile", "read_url": "/api/profile"},
    {"url": "/api/users/{username}/promote", "method": "POST", "kind": "promote"}
  ]
}
```

Login types: `form` (login-form detection + POST), `token` (bearer/header),
`basic`. Secrets are held in memory only, never logged or persisted;
`ScanSession` rows and API reads carry redacted metadata. The pipeline gains
two stages — `auth-setup` (sessions + canary fixtures) and `authz-matrix`
(endpoint × role × method probing, capped by `max_authz_cells`) — and the
report renders both the session table and the authorization matrix.

New API endpoints: `GET /scans/{id}/authz-matrix`, `GET /scans/{id}/sessions`.
New smoke test: `scripts/smoke_test_phase2.py` (multi-role scan against the
extended demo target; asserts BOLA/BFLA/mass-assignment/priv-esc findings,
403-vs-404 distinction, and zero credential leakage).

Known Phase 2 limitations: BOLA needs the canary-fixture protocol (no
ownership guessing without fixtures); BFLA flags privileged-*looking* paths
only (ordinary authenticated endpoints are everyone's business — see the full
matrix); form login covers server-rendered logins, not SPA/JS flows
(Playwright interactive login is Phase 3); credential vault is a seam, not
Vault/KMS yet.

### Phase 3 — Injection & AI layer ✅ (built)
- [x] Injection check plugins, all canary-only PoI, profile-aware, budget-counted:
      `inject.sqli` (error-based + boolean differential, validate reproduces x2),
      `ssrf.callback` (OAST callback, `.invalid`/OAST targets only),
      `ssti.template` (arithmetic canary, strict output confirmation),
      `traversal.path` (scan-planted canary file only — never real system files),
      `xxe.entity` (OAST-validated, never file exfiltration),
      `xss.browser` (browser-execution confirmed with screenshot evidence),
      `cmdi.time` (**pentest-only**, time-differential, detected-never-confirmed,
      always flagged "requires manual review")
- [x] LLM reasoning layer (`reasoning/`): provider-agnostic HTTP seam
      (`SENTINEL_LLM_API_KEY`; OpenAI-compatible endpoint), local rule-based
      fallback (correlation, attack-path chaining, impact summaries, remediation
      enrichment). Runs as a pipeline stage after risk scoring. The LLM NEVER
      sets confidence; every LLM string is labeled `[AI-generated]` in the DB
      and report (rule-based: `[Rule-based]`).
- [x] Demo target extended with sandboxed intentional flaws + flaw toggles
      (`/scan-admin/flaws`) for the verify-fix break-fix cycle
- [x] Smoke test `scripts/smoke_test_phase3.py` (pentest scan: all injection
      checks confirm, CMDi detected-only, verify-fix end-to-end, GraphQL schema
      in the attack-surface graph, safe profile runs zero active checks)

### Phase 4 — Enterprise ✅ (built)
- [x] Real authN/authZ: JWT login (`POST /auth/login`, `POST /auth/refresh`,
      bcrypt passwords), roles owner/admin/analyst/viewer, RBAC on every
      endpoint, per-org isolation (cross-org reads are 404), bootstrap owner
      via `SENTINEL_BOOTSTRAP_OWNER_EMAIL/PASSWORD`. OIDC is a config stub +
      docs (no fake "working SSO").
- [x] Teams & projects: single-org users, per-project member lists
      (owner/admin manage; analysts/viewers see member projects only)
- [x] Scheduled & continuous scanning: `scan_schedules` per target
      (interval or cron via croniter), `scripts/run_scheduler.py` one-shot +
      Celery beat task `sentinel.scheduler_tick`; trend data
      (`GET /projects/{id}/trends`); fingerprint-based "new since last scan"
      diffing (`GET /scans/{id}/diff`)
- [x] Notifications & integrations: per-project Slack/Jira/generic-webhook
      + email stub; stub mode (`SENTINEL_INTEGRATIONS_STUB=true`, default)
      records dispatches to the outbox table with zero network traffic;
      every dispatch audit-logged; egress-guarded in live mode
- [x] PDF reports: `GET /scans/{id}/report.pdf` (reportlab — pure Python,
      no system/browser deps; documented choice in `worker/pdf_report.py`)
- [x] Credential vault: Fernet (`SENTINEL_VAULT_KEY`) encrypted-at-rest
      store (`Target.auth_config_enc`), `VaultProvider` seam with
      HashiCorp-Vault swap docs, `scripts/rotate_vault_key.py`; backward
      compatible with the legacy `auth_config`/`{"env": ...}` seam
- [x] Audit log completeness: auth events, scan actions, schedules,
      verifications, dispatches — all actor+timestamp+org scoped;
      `GET /audit-log` (owner/admin) with filters
- [x] Smoke test `scripts/smoke_test_phase4.py` (JWT+RBAC, org isolation,
      scheduler→scan→trends, diff, stub outbox, PDF, vault, audit)
- [ ] Source upload (GitHub/ZIP/Docker) → SAST+DAST correlation
- [ ] Compliance mapping (ASVS, SOC 2), SCIM, usage metering + billing

## Security notes for operators
- The scanner is a loaded tool: deploy workers in an isolated network segment.
- Keep `SENTINEL_ALLOW_PRIVATE_IPS=false` in production.
- Rotate `SENTINEL_JWT_SECRET` (invalidates all sessions) and
  `SENTINEL_VAULT_KEY` (via `scripts/rotate_vault_key.py`); unset the bootstrap
  owner password after first login. Never commit `.env`.
- Target credentials live in the Fernet vault (`SENTINEL_VAULT_KEY`),
  encrypted at rest, redacted on read; the legacy `auth_config` JSON seam
  (with `{"env": ...}` indirection) is still read for backward compatibility.
  Only ever register customer-provisioned **test** accounts.
