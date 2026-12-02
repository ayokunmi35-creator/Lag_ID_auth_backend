-- Migration 003: Consent requests and single-use decision nonces

CREATE TABLE IF NOT EXISTS consent_requests (
    id TEXT PRIMARY KEY,
    reference TEXT NOT NULL,
    lag_id TEXT NOT NULL REFERENCES accounts(lag_id) ON DELETE CASCADE,
    service_id TEXT NOT NULL REFERENCES registered_services(id),
    client_name TEXT NOT NULL,
    purpose TEXT NOT NULL,
    scope TEXT NOT NULL CHECK (scope IN ('login', 'profile')),
    attributes_json TEXT NOT NULL DEFAULT '[]',
    browser_session_id TEXT NOT NULL,
    callback_url TEXT NOT NULL,
    oauth_state TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('PENDING', 'APPROVED', 'DENIED', 'COMPLETED', 'EXPIRED')),
    decided_device_id TEXT NULL REFERENCES devices(device_id),
    decided_at TIMESTAMPTZ NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_consent_requests_lag_status_expires
    ON consent_requests (lag_id, status, expires_at);

CREATE TABLE IF NOT EXISTS consent_nonces (
    id BIGSERIAL PRIMARY KEY,
    nonce_hash TEXT NOT NULL UNIQUE,
    request_id TEXT NOT NULL REFERENCES consent_requests(id) ON DELETE CASCADE,
    device_id TEXT NOT NULL REFERENCES devices(device_id) ON DELETE CASCADE,
    expires_at TIMESTAMPTZ NOT NULL,
    consumed_at TIMESTAMPTZ NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_consent_nonces_request_device
    ON consent_nonces (request_id, device_id);
