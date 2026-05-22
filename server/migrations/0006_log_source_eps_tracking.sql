-- Add rolling EPS tracking columns to log_ingestion_sources
ALTER TABLE log_ingestion_sources
  ADD COLUMN IF NOT EXISTS events_last_hour integer DEFAULT 0,
  ADD COLUMN IF NOT EXISTS hourly_window_start timestamp;
