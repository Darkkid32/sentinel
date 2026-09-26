-- Phase 3: verify-fix loop, reasoning annotations, endpoint metadata.
-- (SQLite dev path uses SQLAlchemy create_all instead; this is for Postgres.)
CREATE TABLE IF NOT EXISTS verifications (
    id VARCHAR(36) PRIMARY KEY,
    finding_id VARCHAR(36) NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    before_status VARCHAR(32) NOT NULL,
    after_status VARCHAR(32) NOT NULL,
    verified BOOLEAN NOT NULL DEFAULT FALSE,
    method VARCHAR(128) NOT NULL DEFAULT '',
    detail TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS ix_verifications_finding ON verifications(finding_id);

ALTER TABLE findings ADD COLUMN IF NOT EXISTS ai_summary TEXT;
ALTER TABLE findings ADD COLUMN IF NOT EXISTS ai_remediation TEXT;
ALTER TABLE findings ADD COLUMN IF NOT EXISTS ai_cluster VARCHAR(64);

ALTER TABLE endpoints ADD COLUMN IF NOT EXISTS meta JSON;
