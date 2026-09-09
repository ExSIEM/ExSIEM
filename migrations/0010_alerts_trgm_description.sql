-- 0010_alerts_trgm_description.sql
-- Trigram GIN index on alerts.description so the "related alerts" enrichment
-- query (which does `description ILIKE '%<ip>%' OR ...` across the last 24h
-- of a tenant's alerts) can use an index instead of a sequential scan.
-- The previous plan scanned every row in the (tenant_id, created_at) slice
-- and filtered with ILIKE, which got progressively slower as the alert
-- volume grew.

-- pg_trgm ships with PostgreSQL contrib (installed by install.sh).
CREATE EXTENSION IF NOT EXISTS pg_trgm;

-- gin_trgm_ops lets the planner satisfy ILIKE '%substring%' via the index.
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_alerts_description_trgm
    ON alerts USING GIN (description gin_trgm_ops);
