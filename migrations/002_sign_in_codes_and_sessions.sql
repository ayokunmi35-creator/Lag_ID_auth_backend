-- Migration 002: One-time sign-in codes and bearer sessions

CREATE TABLE IF NOT EXISTS sign_in_codes (
    id BIGSERIAL PRIMARY KEY,
    code_hash TEXT NOT NULL UNIQUE,
    lag_id TEXT NOT NULL REFERENCES accounts(lag_id) ON DELETE CASCADE,
    device_id TEXT NOT NULL REFERENCES devices(device_id) ON DELETE CASCADE,
    expires_at TIMESTAMPTZ NOT NULL,
    consumed_at TIMESTAMPTZ NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_sign_in_codes_lag_id_expires ON sign_in_codes (lag_id, expires_at);

CREATE TABLE IF NOT EXISTS sessions (
    id BIGSERIAL PRIMARY KEY,
    token_hash TEXT NOT NULL UNIQUE,
    lag_id TEXT NOT NULL REFERENCES accounts(lag_id) ON DELETE CASCADE,
    device_id TEXT NOT NULL REFERENCES devices(device_id) ON DELETE CASCADE,
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_sessions_device_revoked ON sessions (device_id, revoked_at);
CREATE INDEX IF NOT EXISTS idx_sessions_lag_id_revoked ON sessions (lag_id, revoked_at);
