-- Add hourly rate-tracking columns to log_ingestion_sources
-- These support per-source EPS (events per second) rate calculation
ALTER TABLE log_ingestion_sources
  ADD COLUMN IF NOT EXISTS events_last_hour integer DEFAULT 0,
  ADD COLUMN IF NOT EXISTS hourly_window_start timestamp without time zone;
