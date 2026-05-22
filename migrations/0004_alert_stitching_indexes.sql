-- ExSIEM v0.1.1 Alert Stitching Index Improvements
-- Adds composite indexes needed by the alert stitching engine hot-path queries.

-- Stitching SmartScore query: SELECT * FROM alerts WHERE offense_id = $1
-- Adding tenant_id to the index turns this into a covering index for tenant-scoped reads.
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_alerts_offense_tenant
  ON alerts (offense_id, tenant_id)
  WHERE offense_id IS NOT NULL;

-- Unstitched alert fetch: WHERE offense_id IS NULL AND created_at >= $since
-- Existing idx_alerts_offense only covers offense_id IS NOT NULL (partial).
-- A separate partial index for the IS NULL case speeds up the stitching poller.
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_alerts_unstitched
  ON alerts (tenant_id, created_at)
  WHERE offense_id IS NULL;

-- Auto-vacuum tuning to match high-churn stitching updates
ALTER TABLE alerts SET (
  autovacuum_vacuum_scale_factor = 0.03,
  autovacuum_analyze_scale_factor = 0.01
);

ANALYZE alerts;
