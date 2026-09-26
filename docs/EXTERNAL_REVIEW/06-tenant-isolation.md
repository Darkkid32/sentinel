# 06 — Tenant Isolation Model

## Org scoping (application layer)

- Every protected endpoint depends on `get_current_user` (`api/app/deps.py`). The `organization_id` comes from the server-side user record (bound to the JWT), **never from request parameters**.
- Every resource read/write re-checks `resource.organization_id == user.organization_id` (`api/app/deps.py:124,134` and per-router guards, e.g. `api/app/routers/scans.py:159-162`).
- Role gates on top: owner / admin / analyst / viewer (`require_role` checkers in `api/app/deps.py`).
- Cross-tenant requests fail closed with 404/401 (not 403 with distinguishing content — the adversarial matrix asserts 404/401/403 shapes).

## The 57-case adversarial regression matrix

`scripts/security_regression.py` (permanent Phase 5 suite; runs on scratch SQLite or real PostgreSQL when `SENTINEL_DATABASE_URL` is set, and real PG for the OAST store when `SENTINEL_OAST_DATABASE_URL` is set):

- Creates Org A and Org B, each with: owner, project, target, completed scan row, finding, evidence row, report row, vault credentials, integration, schedule, audit events. Org A also gets admin/analyst/viewer users.
- Using Org A's owner token, attempts to touch **every** Org B resource class: project, targets, target, scans, scan, findings, report meta/html/pdf, authz matrix, sessions, diff, trends, credentials, integrations, outbox, schedules, audit events, quota endpoints — expecting denial on all of them.
- Also exercises role-level escalation (analyst→admin actions) and validates quotas per org (`scripts/test_quotas.py` covers `max_concurrent_scans`, `max_scans_per_day`, `max_targets` → 429 naming the quota).
- Last reported: **57/57**. Runs as a stage of `scripts/security_gate.py` ("isolation: cross-tenant attack matrix + quotas").

## Database layer

- Per-tenant DB credentials are **future work** — isolation today is app-level org scoping inside one shared database, plus RLS at the DB layer for the *worker* tier (`app.current_org_id` policy) and the audit append-only trigger.
- A compromised worker cannot reach other tenants' rows (RLS) — but a compromised *API* is out of scope (it legitimately holds everything).

## Object storage separation (deployment-level)

- Evidence today lands on a local volume (`common/evidence.py` `EvidenceStore`: `<evidence_dir>/<scan_id>/...`; `_safe()` strips separators — path traversal contained, proven U4 / hostile Case 5).
- Real object storage is REQUIRES-STAGING: the design requires per-tenant prefixes (e.g. `s3://<bucket>/<tenant>/<scan_id>/`) and no evidence left on local worker disk after upload (`docs/STAGING_CERTIFICATION.md` item 4).
- Backup DR checklist (`docs/DEPLOYMENT_HARDENING.md` §5): "Evidence bucket restore tested, per-tenant prefixes intact" is unwritten work — a genuine open item, listed in 11-residual-risks.md.
