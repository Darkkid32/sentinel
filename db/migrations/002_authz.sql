-- Phase 2: authorization matrix cells.
-- (SQLite dev path uses SQLAlchemy create_all instead; this is for Postgres.)
CREATE TABLE IF NOT EXISTS authz_cells (
    id VARCHAR(36) PRIMARY KEY,
    scan_id VARCHAR(36) NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    endpoint_url TEXT NOT NULL,
    method VARCHAR(16) NOT NULL DEFAULT 'GET',
    role VARCHAR(64) NOT NULL,
    status_code INTEGER,
    outcome VARCHAR(32) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS ix_authz_cells_scan ON authz_cells(scan_id);
