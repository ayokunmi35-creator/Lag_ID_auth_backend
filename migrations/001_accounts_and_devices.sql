-- Migration 001: Registered services, resident accounts, and provisioned devices

CREATE TABLE IF NOT EXISTS registered_services (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    default_purpose TEXT NOT NULL DEFAULT '',
    callback_url TEXT NOT NULL,
    allowed_scopes_json TEXT NOT NULL DEFAULT '["login"]',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS accounts (
    lag_id TEXT PRIMARY KEY,
    first_name TEXT NOT NULL,
    middle_name TEXT NULL,
    last_name TEXT NOT NULL,
    date_of_birth DATE NOT NULL,
    phone_number TEXT NOT NULL DEFAULT '',
    email TEXT NOT NULL DEFAULT '',
    verification_status BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS devices (
    device_id TEXT PRIMARY KEY,
    lag_id TEXT NOT NULL REFERENCES accounts(lag_id) ON DELETE CASCADE,
    -- NOTE: In production, encrypt online_key_hex and offline_key_hex at rest
    -- using a server-side key from DEVICE_KEY_ENCRYPTION_KEY.
    online_key_hex TEXT NOT NULL DEFAULT '',
    offline_key_hex TEXT NOT NULL DEFAULT '',
    key_version INTEGER NOT NULL DEFAULT 1,
    revoked_at TIMESTAMPTZ NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_devices_lag_id ON devices (lag_id);
