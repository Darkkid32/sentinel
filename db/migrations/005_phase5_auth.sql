-- Sentinel Phase 5 schema (Postgres): server-side session lifecycle +
-- password reset. Mirrors common/models.py additions.
-- SQLite (dev/tests) uses Base.metadata.create_all instead; this file is
-- Postgres-only.
--
-- Phase 6 note (2026-09-24): CHAR(36)/CHAR(64) changed to VARCHAR to mirror
-- common/models.py String(36)/String(64) — CHAR blank-pads on Postgres
-- (see 001_initial.sql header).

-- Token families: one row per login; refresh tokens rotate within the family.
CREATE TABLE IF NOT EXISTS auth_sessions (
    id VARCHAR(36) PRIMARY KEY,
    user_id VARCHAR(36) NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    current_token_hash VARCHAR(64) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_used_at TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ,
    revoked_reason VARCHAR(64),
    ip VARCHAR(64),
    user_agent VARCHAR(255)
);
CREATE INDEX IF NOT EXISTS idx_auth_sessions_user ON auth_sessions(user_id);
CREATE INDEX IF NOT EXISTS idx_auth_sessions_revoked ON auth_sessions(revoked_at) WHERE revoked_at IS NULL;

-- Single-use expiring password-reset tokens (hash only at rest).
CREATE TABLE IF NOT EXISTS password_reset_tokens (
    id VARCHAR(36) PRIMARY KEY,
    user_id VARCHAR(36) NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash VARCHAR(64) NOT NULL UNIQUE,
    expires_at TIMESTAMPTZ NOT NULL,
    used_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_pwreset_user ON password_reset_tokens(user_id);
