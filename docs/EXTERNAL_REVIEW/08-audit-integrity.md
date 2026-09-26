# 08 — Audit Integrity

## Hash-chain design (`common/audit.py`)

- Every audit entry (`AuditLog`) is linked into a **per-organization chain**: `prev_hash` = the previous entry's `entry_hash` (or `GENESIS` for the first), and `entry_hash` = SHA-256 over a canonical form of `(organization_id, actor, action, detail, created_at_iso, prev_hash)` (`_canonical` / `_entry_hash`, `common/audit.py:74-99`).
- Monotonic per-org timestamps: if the clock has not ticked since the chain head, the new entry's `created_at` is head + 1 microsecond, so `created_at` totally orders the chain in insertion order.
- `verify_audit_chain(db, organization_id)` recomputes every link and returns `{ok, checked, first_bad_id}`. Detail payloads pass through `common/redact.py` on the write path so secrets never enter the log.

## Append-only trigger (PostgreSQL)

Migration `db/migrations/007_phase5_audit.sql`:
- Adds `prev_hash` / `entry_hash` columns (+ index); `scripts/backfill_audit_chain.py` fills them idempotently.
- Installs `sentinel_audit_log_no_mutation()` as a `BEFORE UPDATE OR DELETE` trigger on `audit_log` — **any** UPDATE or DELETE raises; the table is append-only at the database layer.
- Verified by grep during migration that no repository code UPDATEs/DELETEs audit rows; `common/audit.py` behaves identically on both engines.
- Chain integrity is re-verified after every failure-mode and backup/restore drill (`scripts/test_failure_modes.py`, `scripts/test_backup_restore.py`).

## Redaction (`common/redact.py`, 22/22)

`scripts/test_redaction.py` (last reported 22/22): JWT-shaped strings, Fernet tokens, OAST (`token_urlsafe`) tokens, webhook URLs with secrets, `Authorization` headers, and the integration-outbox / audit-detail payload paths — a planted secret must not survive `redact()`. This is the enforcement behind "secrets are memory-only, never logged/persisted" (`worker/orchestrator.py:56-68` decrypts the vault in memory only).

## What the audit log does and does not prove

- **Proves:** tamper-evidence of the org's event history (login/refresh/reuse/logout, scan lifecycle, credential and integration changes, password-reset events). A modified row breaks the chain at that row id (`scripts/test_audit_integrity.py` asserts the break is reported at the right row).
- **Does not prove:** completeness against a privileged attacker who can truncate *and* re-anchor the chain (the chain is hash-linked, not anchored to an external witness); a compromised API tier could rewrite history from genesis. Chain re-anchoring after a suspected control-plane compromise is on the DR checklist (`docs/DEPLOYMENT_HARDENING.md` §5) as an operational runbook item.

## Evidence

- `scripts/test_audit_integrity.py` — writes events, verifies the chain, tampers via direct SQL, asserts the break is reported at the right row id (last reported PASS).
- `scripts/test_redaction.py` — 22/22 (last reported).
- `scripts/test_failure_modes.py` — audit chain still verifies after kill -9 and Postgres restart (40/40 checks last reported).
- `scripts/test_backup_restore.py` — audit hash-chain verifies end-to-end after pg_dump/drop/restore (23/23 last reported).
