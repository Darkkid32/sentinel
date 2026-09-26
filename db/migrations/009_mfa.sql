-- Sentinel Phase 8 (WS-2) schema: TOTP MFA. Mirrors common/models.py.
-- SQLite (dev/tests) uses Base.metadata.create_all instead; this file is
-- Postgres-only.
--
-- New columns on users:
--   totp_secret_enc              Fernet-encrypted TOTP secret (at rest)
--   mfa_enabled                  whether the TOTP second factor is active
--   mfa_enrolled_at              when enrollment was confirmed
--   pending_totp_secret_enc      in-progress enrollment secret (start->confirm)
--   pending_enrollment_expires_at expiry of the in-progress enrollment
-- New table mfa_recovery_codes: single-use recovery codes, SHA-256 hash
-- only at rest, consumed via used_at (row retained for auditability).
--
-- NOTE: no grants for the restricted `sentinel_worker` role (008): the scan
-- worker has no business reading TOTP secrets or recovery-code hashes.
-- Least privilege by default.

ALTER TABLE users
    ADD COLUMN IF NOT EXISTS totp_secret_enc TEXT,
    ADD COLUMN IF NOT EXISTS mfa_enabled BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS mfa_enrolled_at TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS pending_totp_secret_enc TEXT,
    ADD COLUMN IF NOT EXISTS pending_enrollment_expires_at TIMESTAMPTZ;

CREATE TABLE IF NOT EXISTS mfa_recovery_codes (
    id VARCHAR(36) PRIMARY KEY,
    user_id VARCHAR(36) NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    code_hash VARCHAR(64) NOT NULL UNIQUE,
    used_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_mfa_recovery_codes_user ON mfa_recovery_codes(user_id);
CREATE INDEX IF NOT EXISTS idx_mfa_recovery_codes_hash ON mfa_recovery_codes(code_hash);
