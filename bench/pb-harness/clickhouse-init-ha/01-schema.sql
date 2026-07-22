-- HA variant: ReplicatedMergeTree via Keeper ({shard}/{replica} macros from
-- ch-ha-config/replicaN.xml). Otherwise mirrors server/clickhouseClient.ts initSchema() (v2.424.0 codecs included)
-- so the harness measures the REAL production table shape, not a benchmark
-- special. The go-processor writer INSERTs into this table.
CREATE DATABASE IF NOT EXISTS exsiem;

CREATE TABLE IF NOT EXISTS exsiem.security_logs (
  id           String DEFAULT generateUUIDv4(),
  tenant_id    String,
  timestamp    DateTime64(3) DEFAULT now64() CODEC(DoubleDelta, ZSTD(1)),
  source       LowCardinality(String) DEFAULT '',
  level        LowCardinality(String) DEFAULT 'info',
  category     LowCardinality(String) DEFAULT 'general',
  message      String DEFAULT '' CODEC(ZSTD(3)),
  source_ip    String DEFAULT '',
  dest_ip      String DEFAULT '',
  port         UInt16 DEFAULT 0,
  protocol     LowCardinality(String) DEFAULT '',
  action       LowCardinality(String) DEFAULT '',
  user         LowCardinality(String) DEFAULT '',
  hostname     String DEFAULT '',
  application  LowCardinality(String) DEFAULT '',
  raw_line     String DEFAULT '' CODEC(ZSTD(3)),
  parser_used  LowCardinality(String) DEFAULT 'raw',
  ai_threat_score   Float32 DEFAULT 0,
  ai_category       LowCardinality(String) DEFAULT '',
  ai_mitre_technique LowCardinality(String) DEFAULT '',
  ai_confidence     Float32 DEFAULT 0,
  ai_action         LowCardinality(String) DEFAULT '',
  INDEX idx_source source TYPE bloom_filter(0.01) GRANULARITY 1,
  INDEX idx_message message TYPE tokenbf_v1(32768, 3, 0) GRANULARITY 1,
  INDEX idx_source_ip source_ip TYPE bloom_filter(0.01) GRANULARITY 1
) ENGINE = ReplicatedMergeTree('/clickhouse/tables/{shard}/security_logs', '{replica}')
PARTITION BY toYYYYMM(timestamp)
ORDER BY (tenant_id, timestamp, source)
SETTINGS index_granularity = 8192;

-- Pivot projections (CH_PIVOT_PROJECTIONS default-on in the app client).
ALTER TABLE exsiem.security_logs ADD PROJECTION IF NOT EXISTS proj_by_source_ip (
  SELECT id, tenant_id, timestamp, source, level, category, message, source_ip, dest_ip, port, protocol, action, user, hostname, application, parser_used, ai_threat_score, ai_category, ai_mitre_technique, ai_confidence, ai_action ORDER BY (tenant_id, source_ip, timestamp));
ALTER TABLE exsiem.security_logs ADD PROJECTION IF NOT EXISTS proj_by_user (
  SELECT id, tenant_id, timestamp, source, level, category, message, source_ip, dest_ip, port, protocol, action, user, hostname, application, parser_used, ai_threat_score, ai_category, ai_mitre_technique, ai_confidence, ai_action ORDER BY (tenant_id, user, timestamp));
