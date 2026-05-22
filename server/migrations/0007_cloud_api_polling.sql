-- Add cloud API polling fields to log_ingestion_sources
ALTER TABLE log_ingestion_sources
  ADD COLUMN IF NOT EXISTS poll_interval_minutes integer DEFAULT 5,
  ADD COLUMN IF NOT EXISTS last_polled_at timestamp,
  ADD COLUMN IF NOT EXISTS poll_cursor text,
  ADD COLUMN IF NOT EXISTS poll_credentials jsonb;
