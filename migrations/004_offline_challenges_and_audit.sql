-- Migration 004: Offline OCRA login challenges and immutable audit logs

CREATE TABLE IF NOT EXISTS offline_challenges (
    id BIGSERIAL PRIMARY KEY,
    lag_id TEXT NOT NULL REFERENCES accounts(lag_id) ON DELETE CASCADE,
    device_id TEXT NOT NULL REFERENCES devices(device_id) ON DELETE CASCADE,
    key_version INTEGER NOT NULL,
    challenge TEXT NOT NULL,
    browser_session_id TEXT NOT NULL,
    service_id TEXT NOT NULL REFERENCES registered_services(id),
    attempts INTEGER NOT NULL DEFAULT 0,
    max_attempts INTEGER NOT NULL DEFAULT 3,
    expires_at TIMESTAMPTZ NOT NULL,
    consumed_at TIMESTAMPTZ NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_offline_challenges_credential_challenge UNIQUE (device_id, key_version, challenge)
);

CREATE INDEX IF NOT EXISTS idx_offline_challenges_lookup
    ON offline_challenges (lag_id, device_id, expires_at);

CREATE TABLE IF NOT EXISTS audit_logs (
    id BIGSERIAL PRIMARY KEY,
    event_type TEXT NOT NULL,
    lag_id TEXT NULL,
    device_id TEXT NULL,
    request_id TEXT NULL,
    outcome TEXT NOT NULL,
    detail_json TEXT NOT NULL DEFAULT '{}',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_audit_logs_lag_created ON audit_logs (lag_id, created_at);
CREATE INDEX IF NOT EXISTS idx_audit_logs_request_created ON audit_logs (request_id, created_at);
