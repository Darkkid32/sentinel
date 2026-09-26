-- Sentinel initial schema (Postgres). Mirrors common/models.py.
-- IDs are uuid4 hex strings generated in Python (VARCHAR(36)).
--
-- Phase 6 note (2026-09-24): this file previously used CHAR(36). On real
-- PostgreSQL CHAR(n) blank-pads values shorter than n, while the models use
-- String(36) (VARCHAR, no padding) and the SQLite path never executes this
-- file — so the migrated schema diverged from both. The padding broke the
-- audit hash chain: audit() hashes organization_id as the Python string,
-- but verify_audit_chain() re-hashes the blank-padded value read back from
-- the DB, so verification failed on Postgres for any org id < 36 chars.
-- All CHAR(36)/CHAR(64) are now VARCHAR to mirror common/models.py exactly.
-- (These migrations had never been applied to a non-scratch database
-- before Phase 6, so the in-place fix is safe.)

CREATE TABLE IF NOT EXISTS organizations (
    id VARCHAR(36) PRIMARY KEY,
    name VARCHAR(255) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS projects (
    id VARCHAR(36) PRIMARY KEY,
    organization_id VARCHAR(36) NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name VARCHAR(255) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS targets (
    id VARCHAR(36) PRIMARY KEY,
    project_id VARCHAR(36) NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    name VARCHAR(255) NOT NULL,
    url TEXT NOT NULL,
    allowed_domains JSONB NOT NULL DEFAULT '[]',
    excluded_paths JSONB NOT NULL DEFAULT '[]',
    auth_config JSONB,
    notes TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS scans (
    id VARCHAR(36) PRIMARY KEY,
    target_id VARCHAR(36) NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
    profile VARCHAR(32) NOT NULL DEFAULT 'standard',
    status VARCHAR(32) NOT NULL DEFAULT 'queued',
    config JSONB NOT NULL DEFAULT '{}',
    risk_score DOUBLE PRECISION,
    kill_requested BOOLEAN NOT NULL DEFAULT FALSE,
    error TEXT,
    started_at TIMESTAMPTZ,
    finished_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_scans_target ON scans(target_id);
CREATE INDEX IF NOT EXISTS idx_scans_status ON scans(status);

CREATE TABLE IF NOT EXISTS scan_tasks (
    id VARCHAR(36) PRIMARY KEY,
    scan_id VARCHAR(36) NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    stage VARCHAR(64) NOT NULL,
    status VARCHAR(32) NOT NULL DEFAULT 'running',
    detail JSONB,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_scan_tasks_scan ON scan_tasks(scan_id);

CREATE TABLE IF NOT EXISTS endpoints (
    id VARCHAR(36) PRIMARY KEY,
    scan_id VARCHAR(36) NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    url TEXT NOT NULL,
    method VARCHAR(16) NOT NULL DEFAULT 'GET',
    discovered_via VARCHAR(64) NOT NULL DEFAULT 'crawl',
    params JSONB NOT NULL DEFAULT '[]',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_endpoints_scan ON endpoints(scan_id);

CREATE TABLE IF NOT EXISTS captured_traffic (
    id VARCHAR(36) PRIMARY KEY,
    scan_id VARCHAR(36) NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    endpoint_id VARCHAR(36) REFERENCES endpoints(id) ON DELETE SET NULL,
    method VARCHAR(16) NOT NULL,
    url TEXT NOT NULL,
    status INTEGER,
    req_headers JSONB NOT NULL DEFAULT '{}',
    req_body TEXT,
    resp_headers JSONB NOT NULL DEFAULT '{}',
    resp_set_cookies JSONB NOT NULL DEFAULT '[]',
    resp_body TEXT,
    source VARCHAR(32) NOT NULL DEFAULT 'crawl',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_traffic_scan ON captured_traffic(scan_id);

CREATE TABLE IF NOT EXISTS scan_sessions (
    id VARCHAR(36) PRIMARY KEY,
    scan_id VARCHAR(36) NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    role VARCHAR(64) NOT NULL DEFAULT 'anonymous',
    state JSONB NOT NULL DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS findings (
    id VARCHAR(36) PRIMARY KEY,
    scan_id VARCHAR(36) NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    finding_uid VARCHAR(16) NOT NULL,
    check_id VARCHAR(64) NOT NULL,
    title VARCHAR(255) NOT NULL,
    category VARCHAR(32) NOT NULL,
    severity VARCHAR(16) NOT NULL,
    confidence VARCHAR(16) NOT NULL,
    asset VARCHAR(255) NOT NULL,
    endpoint TEXT,
    parameter VARCHAR(255),
    method VARCHAR(16),
    description TEXT NOT NULL,
    impact TEXT NOT NULL DEFAULT '',
    remediation TEXT NOT NULL DEFAULT '',
    "references" JSONB NOT NULL DEFAULT '[]',
    dedup_key VARCHAR(64) NOT NULL,
    risk_points DOUBLE PRECISION NOT NULL DEFAULT 0,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (scan_id, dedup_key)
);
CREATE INDEX IF NOT EXISTS idx_findings_scan ON findings(scan_id);

CREATE TABLE IF NOT EXISTS evidence (
    id VARCHAR(36) PRIMARY KEY,
    finding_id VARCHAR(36) NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    kind VARCHAR(64) NOT NULL,
    filename VARCHAR(255) NOT NULL,
    storage_path TEXT NOT NULL,
    meta JSONB,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS validations (
    id VARCHAR(36) PRIMARY KEY,
    finding_id VARCHAR(36) NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    status VARCHAR(32) NOT NULL,
    method VARCHAR(128) NOT NULL,
    detail TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS remediations (
    id VARCHAR(36) PRIMARY KEY,
    finding_id VARCHAR(36) NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    text TEXT NOT NULL,
    verified BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS reports (
    id VARCHAR(36) PRIMARY KEY,
    scan_id VARCHAR(36) NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    format VARCHAR(16) NOT NULL DEFAULT 'html',
    storage_path TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS audit_log (
    id VARCHAR(36) PRIMARY KEY,
    organization_id VARCHAR(36),
    actor VARCHAR(255) NOT NULL,
    action VARCHAR(128) NOT NULL,
    detail JSONB NOT NULL DEFAULT '{}',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_audit_org ON audit_log(organization_id);
