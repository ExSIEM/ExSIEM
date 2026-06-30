-- Centralized agent configuration: lets the SIEM push settings (FIM paths,
-- collection intervals, SCA/inventory toggles) to a lightweight endpoint
-- agent instead of requiring local file edits per host.

ALTER TABLE agents ADD COLUMN IF NOT EXISTS config jsonb DEFAULT '{}'::jsonb;
ALTER TABLE agents ADD COLUMN IF NOT EXISTS config_updated_at timestamp DEFAULT now();
