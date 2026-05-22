-- ExSIEM v0.1.3 ExQL Field Indexes
-- Adds indexes for destination_ip, protocol, action, user, and batch ingestion
-- which are common ExQL filter/shortcut targets (proto:, action:, user:, ip: dst side).

-- destination_ip: used by ip:X shortcuts (both src and dst), dst filters
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_security_logs_destination_ip
  ON security_logs (destination_ip);

-- protocol: used by proto:tcp/udp/icmp shortcuts
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_security_logs_protocol
  ON security_logs (protocol);

-- action: used by action:allow/block/deny shortcuts
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_security_logs_action
  ON security_logs (action);

-- user: used by user:X shortcuts and user= filters
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_security_logs_user
  ON security_logs ("user");

-- Composite: tenant + source_ip + timestamp — for IP threat hunts scoped to tenant
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_security_logs_tenant_src_ip_ts
  ON security_logs (tenant_id, source_ip, timestamp);

-- Composite: tenant + destination_ip + timestamp — for lateral movement detection
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_security_logs_tenant_dst_ip_ts
  ON security_logs (tenant_id, destination_ip, timestamp);

-- Composite: tenant + user + timestamp — for UEBA and user-scoped searches
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_security_logs_tenant_user_ts
  ON security_logs (tenant_id, "user", timestamp);

-- ingest_batch_id: for batch correlation and replay queries
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_security_logs_ingest_batch
  ON security_logs (ingest_batch_id)
  WHERE ingest_batch_id IS NOT NULL;

ANALYZE security_logs;
