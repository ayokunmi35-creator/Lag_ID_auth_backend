-- Migration 005: Two-step Identiko-validated signup and username/password credentials

ALTER TABLE accounts
    ADD COLUMN IF NOT EXISTS username TEXT NULL,
    ADD COLUMN IF NOT EXISTS password_hash TEXT NULL,
    ADD COLUMN IF NOT EXISTS signup_completed BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS signup_token_hash TEXT NULL,
    ADD COLUMN IF NOT EXISTS signup_expires_at TIMESTAMPTZ NULL;

CREATE UNIQUE INDEX IF NOT EXISTS uq_accounts_username_lower
    ON accounts (LOWER(username))
    WHERE username IS NOT NULL;
