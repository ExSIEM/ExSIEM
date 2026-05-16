-- EULA acceptance tracking
ALTER TABLE users 
  ADD COLUMN IF NOT EXISTS eula_accepted_at TIMESTAMP,
  ADD COLUMN IF NOT EXISTS eula_version VARCHAR(20);
