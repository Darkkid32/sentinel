-- Sentinel Phase 5: audit-log tamper evidence (Postgres).
--
-- NOTE: This file is Postgres-only. The SQLite dev/test path uses
-- Base.metadata.create_all() from common/models.py and never executes the
-- migration files, so the trigger below does NOT apply on SQLite. On SQLite,
-- write protection relies on application discipline: no code in this
-- repository UPDATEs or DELETEs audit_log rows (verified by grep during
-- Phase 5). The hash chain itself (prev_hash / entry_hash) is enforced by
-- common/audit.py on both engines.
--
-- Columns are nullable for backward compatibility with pre-Phase-5 rows;
-- scripts/backfill_audit_chain.py fills them idempotently.

ALTER TABLE audit_log ADD COLUMN IF NOT EXISTS prev_hash TEXT;
ALTER TABLE audit_log ADD COLUMN IF NOT EXISTS entry_hash TEXT;

CREATE INDEX IF NOT EXISTS idx_audit_log_entry_hash ON audit_log(entry_hash);

-- Write protection: reject any UPDATE or DELETE of audit rows.
CREATE OR REPLACE FUNCTION sentinel_audit_log_no_mutation()
RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION 'audit_log is append-only: % not permitted (row id=%)', TG_OP, COALESCE(OLD.id::text, NEW.id::text);
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_audit_log_no_mutation ON audit_log;
CREATE TRIGGER trg_audit_log_no_mutation
    BEFORE UPDATE OR DELETE ON audit_log
    FOR EACH ROW
    EXECUTE FUNCTION sentinel_audit_log_no_mutation();
