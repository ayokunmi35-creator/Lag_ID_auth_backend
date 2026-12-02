ALTER TABLE consent_requests ALTER COLUMN lag_id DROP NOT NULL;
ALTER TABLE consent_requests ADD COLUMN IF NOT EXISTS scanned_at TIMESTAMPTZ NULL;
ALTER TABLE consent_requests ADD CONSTRAINT consent_requests_unassigned_login CHECK (lag_id IS NOT NULL OR (scope='login' AND status IN ('PENDING','EXPIRED')));
