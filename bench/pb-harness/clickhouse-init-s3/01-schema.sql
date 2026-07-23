-- S3 cold-tiering variant of the raw-store schema. Identical column shape and
-- codecs to clickhouse-init/01-schema.sql (the production table) EXCEPT it
-- attaches the `hot_cold` storage policy and a two-expression TTL: parts older
-- than 30 days MOVE to the `s3` volume (cheap object storage, still queryable),
-- then DELETE at 90 days. Mirrors server/clickhouseClient.ts with CH_S3_TIER=on,
-- CH_S3_TIER_DAYS=30, CH_RAW_TTL_DAYS=90. The `s3` disk/policy are defined in
-- ch-s3-config/storage.xml.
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
) ENGINE = MergeTree()
PARTITION BY toYYYYMM(timestamp)
ORDER BY (tenant_id, timestamp, source)
TTL toDateTime(timestamp) + INTERVAL 30 DAY TO VOLUME 's3',
    toDateTime(timestamp) + INTERVAL 90 DAY DELETE
SETTINGS index_granularity = 8192, storage_policy = 'hot_cold';
