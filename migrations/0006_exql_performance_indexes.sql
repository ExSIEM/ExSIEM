-- ExSIEM v0.1.2 ExQL Performance Indexes
-- Adds composite indexes for common ExQL query patterns:
-- category-filtered searches and source-filtered searches with tenant isolation.

-- category+timestamp: used by cat:X, category:X, virtual source queries
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_security_logs_tenant_category_ts
  ON security_logs (tenant_id, category, timestamp);

-- source+timestamp: used by source:X, vendor prefix searches
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_security_logs_tenant_source_ts
  ON security_logs (tenant_id, source, timestamp);

-- Tune autovacuum for high-ingest security_logs table
ALTER TABLE security_logs SET (
  autovacuum_vacuum_scale_factor = 0.02,
  autovacuum_analyze_scale_factor = 0.01,
  autovacuum_vacuum_cost_delay = 2
);

ANALYZE security_logs;
