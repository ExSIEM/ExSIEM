-- ExSIEM v0.1.4 Alerts Time Range Indexes
-- Adds composite time-range indexes to the alerts table for fast time-bounded
-- alert queries (dashboard widgets, SIEM alert page, correlation queries).

-- tenant + created_at: for time-range alert lookups per tenant
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_alerts_tenant_created
  ON alerts (tenant_id, created_at);

-- tenant + severity + created_at: for severity-filtered time-range queries
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_alerts_tenant_severity_created
  ON alerts (tenant_id, severity, created_at);

ANALYZE alerts;
