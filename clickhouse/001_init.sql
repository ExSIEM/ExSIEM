-- ExSIEM ClickHouse Schema
-- Optimized for 500K+ EPS ingestion and sub-second analytical queries
--
-- This file is the manual bootstrap for deployments where the Node app's
-- initSchema (server/clickhouseClient.ts) hasn't run — e.g. go-processor-only
-- ingest nodes. It MUST stay structurally identical to initSchema (same table
-- shapes and MV names, both with IF NOT EXISTS) so applying both is a no-op,
-- never a conflict.
--
-- THAT CLAIM WAS ONCE FALSE, AND THE FAILURE IS SILENT. This file had
--   ORDER BY (tenant_id, timestamp, level, source)
-- while initSchema had
--   ORDER BY (tenant_id, timestamp, source)
-- (plus a different index set, a different raw_line codec and a different
-- tenant_id type). Because BOTH use CREATE TABLE IF NOT EXISTS, whichever ran
-- FIRST won and the other silently did nothing — so the physical sort key of
-- the largest table in the product depended on whether a Go ingest node or the
-- Node app booted first. Nothing errors; queries just read a table ordered
-- differently from the one the planner, the projections and the code's cost
-- assumptions were built for.
--
-- tests/clickhouse-guardrails.test.ts now diffs the two definitions, so this
-- cannot drift again without failing the build.
--
-- Validated against clickhouse-server 24.3 (the version pinned in
-- docker-compose.clickhouse-only.yml). Two things 24.3 rejects, so don't
-- reintroduce them:
--   * TTL on a DateTime64 column must be wrapped: toDateTime(timestamp).
--   * TTL ... TO VOLUME 'x' requires a storage policy that defines that
--     volume; the shipped single-node config has none, so the TTL deletes.
--   * Never put avg() in a SummingMergeTree — merges SUM the averages
--     (3 rows of avg 0.5 merge to 1.5). Store sum + count instead.

-- Main hot log table: MergeTree with aggressive compression
CREATE TABLE IF NOT EXISTS security_logs (
    id           String          DEFAULT generateUUIDv4(),
    tenant_id    String,
    timestamp    DateTime64(3) DEFAULT now64() CODEC(DoubleDelta, ZSTD(1)),
    source       LowCardinality(String) DEFAULT '',
    level        LowCardinality(String) DEFAULT 'info',
    category     LowCardinality(String) DEFAULT 'general',
    message      String          DEFAULT '' CODEC(ZSTD(3)),
    source_ip    String          DEFAULT '',
    dest_ip      String          DEFAULT '',
    port         UInt16          DEFAULT 0,
    protocol     LowCardinality(String) DEFAULT '',
    action       LowCardinality(String) DEFAULT '',
    user         LowCardinality(String) DEFAULT '',
    hostname     String          DEFAULT '',
    application  LowCardinality(String) DEFAULT '',
    raw_line     String          DEFAULT '' CODEC(ZSTD(3)),
    parser_used  LowCardinality(String) DEFAULT 'raw',
    -- AI enrichment fields (written async after classification)
    ai_threat_score   Float32    DEFAULT 0,
    ai_category       LowCardinality(String) DEFAULT '',
    ai_mitre_technique LowCardinality(String) DEFAULT '',
    ai_confidence     Float32    DEFAULT 0,
    ai_action         LowCardinality(String) DEFAULT '',
    -- Custom parser fields (parser-defined names → values). Must match
    -- initSchema in server/clickhouseClient.ts (see the header).
    custom_fields Map(LowCardinality(String), String) DEFAULT map() CODEC(ZSTD(1)),
    -- Index set MUST match initSchema exactly (see the header). The message
    -- index is an ngrambf_v1 on lowerUTF8(message) because that is the exact
    -- expression the search predicate uses; a tokenbf_v1 here would be dead
    -- weight, since no predicate in this codebase can use one.
    INDEX idx_source        source                TYPE bloom_filter(0.01)       GRANULARITY 1,
    INDEX idx_message_lower lowerUTF8(message)    TYPE ngrambf_v1(3, 32768, 3, 0) GRANULARITY 1,
    INDEX idx_source_ip     source_ip             TYPE bloom_filter(0.01)       GRANULARITY 1,
    -- dest_ip gets the same treatment as source_ip: the sort key is
    -- (tenant_id, timestamp, source), so a dest_ip equality prunes nothing
    -- without a skip index, and "who talked to this address?" is as routine a
    -- hunt as "what did this host do?".
    INDEX idx_dest_ip       dest_ip               TYPE bloom_filter(0.01)       GRANULARITY 1,
    -- user: pushed down by the row and count paths (clickhouseClient
    -- applyEntityPushdowns); the bloom filter is what makes that push-down a
    -- granule skip instead of a full read of the time range.
    INDEX idx_user          user                  TYPE bloom_filter(0.01)       GRANULARITY 1
) ENGINE = MergeTree()
-- Month partitions, NOT (tenant_id, day): per-tenant daily partitions explode
-- the part count (tenants x days x inserts) and hit max_parts_in_total.
PARTITION BY toYYYYMM(timestamp)
ORDER BY (tenant_id, timestamp, source)
TTL toDateTime(timestamp) + INTERVAL 90 DAY
SETTINGS
    -- Non-replicated MergeTree keeps a block-hash dedup log ONLY when this is
    -- non-zero (it defaults to 0). Both writers retry failed inserts, so
    -- without it a transient timeout stores the batch twice and nothing can
    -- collapse the duplicate. Must match _chDedupSetting in
    -- server/clickhouseClient.ts.
    non_replicated_deduplication_window = 1000,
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
) ENGINE = SummingMergeTree(count)
ORDER BY (tenant_id, minute, level)
TTL minute + INTERVAL 30 DAY;

CREATE MATERIALIZED VIEW IF NOT EXISTS eps_counters_mv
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
    tenant_id   LowCardinality(String),
    hour        DateTime,
    source      LowCardinality(String),
    count       UInt64,
    error_count UInt64
) ENGINE = SummingMergeTree((count, error_count))
ORDER BY (tenant_id, hour, source)
TTL hour + INTERVAL 90 DAY;

CREATE MATERIALIZED VIEW IF NOT EXISTS source_hourly_mv
TO source_hourly AS
SELECT
    tenant_id,
    toStartOfHour(timestamp) AS hour,
    source,
    count() AS count,
    countIf(level = 'error') AS error_count
FROM security_logs
GROUP BY tenant_id, hour, source;

-- Materialized view: AI-classified threat counts per hour.
-- total_score (sum) + count let readers derive the average safely:
-- avg = total_score / count. A stored avg would be summed on merge.
CREATE TABLE IF NOT EXISTS threat_hourly (
    tenant_id       LowCardinality(String),
    hour            DateTime,
    ai_category     LowCardinality(String),
    mitre_technique LowCardinality(String),
    count           UInt64,
    total_score     Float64
) ENGINE = SummingMergeTree((count, total_score))
ORDER BY (tenant_id, hour, ai_category, mitre_technique)
TTL hour + INTERVAL 90 DAY;

-- threat_hourly_mv is deliberately NOT created here.
--
-- It cannot ever hold correct data. AI category/technique/score are applied
-- POST-insert via an ALTER ... UPDATE mutation (see updateAIEnrichment), and
-- ClickHouse mutations do NOT fire materialized views -- so every row reached
-- this view with ai_category = '' and was removed by its own WHERE clause. The
-- view was permanently empty by construction, while still running its SELECT
-- and GROUP BY on every inserted block.
--
-- getThreatSummary aggregates the base table instead, which sees the enriched
-- values. clickhouseClient.initSchema() drops this view where earlier releases
-- created it. The threat_hourly TABLE above is kept: it is TTL'd, and dropping
-- an operator's table is a different decision from not writing garbage into it.

-- Distributed table for multi-node horizontal scaling (no-op on single node)
-- Uncomment when running a ClickHouse cluster:
-- CREATE TABLE IF NOT EXISTS security_logs_dist AS security_logs
-- ENGINE = Distributed('exsiem_cluster', 'default', 'security_logs', cityHash64(tenant_id));
