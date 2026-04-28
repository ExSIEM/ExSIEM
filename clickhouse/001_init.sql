-- ExSIEM ClickHouse Schema
-- Optimized for 500K+ EPS ingestion and sub-second analytical queries

-- Main hot log table: MergeTree with aggressive compression
CREATE TABLE IF NOT EXISTS security_logs (
    id           UUID            DEFAULT generateUUIDv4(),
    tenant_id    LowCardinality(String),
    timestamp    DateTime64(3, 'UTC'),
    source       LowCardinality(String),
    level        LowCardinality(String),
    category     LowCardinality(String),
    message      String          CODEC(ZSTD(3)),
    source_ip    String,
    dest_ip      String,
    port         UInt16          DEFAULT 0,
    protocol     LowCardinality(String),
    action       LowCardinality(String),
    user         String,
    hostname     String,
    application  LowCardinality(String),
    raw_line     String          CODEC(ZSTD(6)),
    parser_used  LowCardinality(String),
    -- AI enrichment fields (written async after classification)
    ai_threat_score   Float32    DEFAULT 0,
    ai_category       LowCardinality(String) DEFAULT '',
    ai_mitre_technique String    DEFAULT '',
    ai_confidence     Float32    DEFAULT 0,
    ai_action         String     DEFAULT '',
    -- Token bloom filter on message for full-text search
    INDEX idx_msg     message     TYPE tokenbf_v1(65536, 3, 0) GRANULARITY 4,
    INDEX idx_src_ip  source_ip   TYPE bloom_filter(0.01)      GRANULARITY 4,
    INDEX idx_user    user        TYPE bloom_filter(0.01)       GRANULARITY 4,
    INDEX idx_host    hostname    TYPE bloom_filter(0.01)       GRANULARITY 4
) ENGINE = MergeTree()
PARTITION BY (tenant_id, toYYYYMMDD(timestamp))
ORDER BY (tenant_id, timestamp, level, source)
TTL timestamp + INTERVAL 90 DAY TO VOLUME 'cold'
SETTINGS
    index_granularity          = 8192,
    merge_with_ttl_timeout     = 3600,
    min_compress_block_size    = 65536,
    max_compress_block_size    = 1048576;

-- Materialized view: per-minute EPS counter per tenant
CREATE TABLE IF NOT EXISTS eps_counters (
    tenant_id  LowCardinality(String),
    minute     DateTime,
    level      LowCardinality(String),
    count      UInt64
) ENGINE = SummingMergeTree()
ORDER BY (tenant_id, minute, level)
TTL minute + INTERVAL 7 DAY;

CREATE MATERIALIZED VIEW IF NOT EXISTS mv_eps_counters
TO eps_counters AS
SELECT
    tenant_id,
    toStartOfMinute(timestamp) AS minute,
    level,
    count() AS count
FROM security_logs
GROUP BY tenant_id, minute, level;

-- Materialized view: source breakdown per hour
CREATE TABLE IF NOT EXISTS source_hourly (
    tenant_id  LowCardinality(String),
    hour       DateTime,
    source     LowCardinality(String),
    level      LowCardinality(String),
    count      UInt64
) ENGINE = SummingMergeTree()
ORDER BY (tenant_id, hour, source, level)
TTL hour + INTERVAL 30 DAY;

CREATE MATERIALIZED VIEW IF NOT EXISTS mv_source_hourly
TO source_hourly AS
SELECT
    tenant_id,
    toStartOfHour(timestamp) AS hour,
    source,
    level,
    count() AS count
FROM security_logs
GROUP BY tenant_id, hour, source, level;

-- Materialized view: AI-classified threat counts per hour
CREATE TABLE IF NOT EXISTS threat_hourly (
    tenant_id      LowCardinality(String),
    hour           DateTime,
    ai_category    LowCardinality(String),
    mitre_technique String,
    count          UInt64,
    avg_score      Float64
) ENGINE = SummingMergeTree()
ORDER BY (tenant_id, hour, ai_category, mitre_technique)
TTL hour + INTERVAL 30 DAY;

CREATE MATERIALIZED VIEW IF NOT EXISTS mv_threat_hourly
TO threat_hourly AS
SELECT
    tenant_id,
    toStartOfHour(timestamp) AS hour,
    ai_category,
    ai_mitre_technique AS mitre_technique,
    count()            AS count,
    avg(ai_threat_score) AS avg_score
FROM security_logs
WHERE ai_threat_score > 0
GROUP BY tenant_id, hour, ai_category, mitre_technique;

-- Distributed table for multi-node horizontal scaling (no-op on single node)
-- Uncomment when running a ClickHouse cluster:
-- CREATE TABLE IF NOT EXISTS security_logs_dist AS security_logs
-- ENGINE = Distributed('exsiem_cluster', 'default', 'security_logs', cityHash64(tenant_id));
