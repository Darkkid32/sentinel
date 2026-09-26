-- Sentinel Phase 4 schema (Postgres). Mirrors common/models.py additions.
-- SQLite (dev/tests) uses Base.metadata.create_all instead; this file is
-- Postgres-only.
--
-- Phase 6 note (2026-09-24): CHAR(36) changed to VARCHAR(36) to mirror
-- common/models.py String(36) — CHAR blank-pads on Postgres and the padded
-- values diverged from the models/SQLite schema (broke audit hash-chain
-- verification; see 001_initial.sql header).

CREATE TABLE IF NOT EXISTS users (
    id VARCHAR(36) PRIMARY KEY,
    organization_id VARCHAR(36) NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    email VARCHAR(255) NOT NULL UNIQUE,
    password_hash VARCHAR(255) NOT NULL,
    role VARCHAR(16) NOT NULL DEFAULT 'viewer',
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_users_org ON users(organization_id);
CREATE INDEX IF NOT EXISTS idx_users_email ON users(email);

CREATE TABLE IF NOT EXISTS project_members (
    id VARCHAR(36) PRIMARY KEY,
    project_id VARCHAR(36) NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    user_id VARCHAR(36) NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (project_id, user_id)
);
CREATE INDEX IF NOT EXISTS idx_project_members_project ON project_members(project_id);
CREATE INDEX IF NOT EXISTS idx_project_members_user ON project_members(user_id);

CREATE TABLE IF NOT EXISTS scan_schedules (
    id VARCHAR(36) PRIMARY KEY,
    target_id VARCHAR(36) NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
    name VARCHAR(255) NOT NULL,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    interval_seconds INTEGER,
    cron VARCHAR(128),
    profile VARCHAR(32) NOT NULL DEFAULT 'standard',
    config JSONB NOT NULL DEFAULT '{}',
    created_by VARCHAR(36),
    last_run_at TIMESTAMPTZ,
    next_run_at TIMESTAMPTZ,
    last_scan_id VARCHAR(36),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_schedules_target ON scan_schedules(target_id);
CREATE INDEX IF NOT EXISTS idx_schedules_next ON scan_schedules(enabled, next_run_at);

CREATE TABLE IF NOT EXISTS integrations (
    id VARCHAR(36) PRIMARY KEY,
    project_id VARCHAR(36) NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    kind VARCHAR(32) NOT NULL,
    name VARCHAR(255) NOT NULL,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    config JSONB NOT NULL DEFAULT '{}',
    severity_threshold VARCHAR(16) NOT NULL DEFAULT 'High',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_integrations_project ON integrations(project_id);

CREATE TABLE IF NOT EXISTS integration_outbox (
    id VARCHAR(36) PRIMARY KEY,
    project_id VARCHAR(36),
    integration_id VARCHAR(36),
    kind VARCHAR(32) NOT NULL,
    target_label VARCHAR(255) NOT NULL DEFAULT '',
    payload JSONB NOT NULL DEFAULT '{}',
    status VARCHAR(32) NOT NULL DEFAULT 'recorded',
    error TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_outbox_project ON integration_outbox(project_id);
CREATE INDEX IF NOT EXISTS idx_outbox_created ON integration_outbox(created_at);

-- Encrypted credential blob (Phase 4 vault); legacy auth_config JSON kept.
ALTER TABLE targets ADD COLUMN IF NOT EXISTS auth_config_enc TEXT;
-- Target-stable finding fingerprint for cross-scan diffing.
ALTER TABLE findings ADD COLUMN IF NOT EXISTS fingerprint VARCHAR(64) NOT NULL DEFAULT '';
UPDATE findings SET fingerprint = dedup_key WHERE fingerprint = '';
CREATE INDEX IF NOT EXISTS idx_findings_fingerprint ON findings(fingerprint);
