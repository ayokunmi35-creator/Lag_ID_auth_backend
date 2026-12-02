ALTER TABLE registered_services ADD COLUMN IF NOT EXISTS secret_hash TEXT NULL;
CREATE TABLE IF NOT EXISTS portal_subjects (
service_id TEXT NOT NULL REFERENCES registered_services(id) ON DELETE CASCADE,
lag_id TEXT NOT NULL REFERENCES accounts(lag_id) ON DELETE CASCADE,
subject TEXT NOT NULL UNIQUE,
PRIMARY KEY(service_id,lag_id));
