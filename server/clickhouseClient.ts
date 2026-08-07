/**
 * ExSIEM ClickHouse Client
 *
 * Drop-in replacement for PostgreSQL security_logs reads/writes.
 * Handles 500K+ EPS via:
 *   - Batch inserts (never single-row)
 *   - Connection pool reuse
 *   - Async non-blocking writes (fire-and-forget with error capture)
 *   - Materialized views for pre-aggregated dashboards
 *
 * Falls back gracefully to PostgreSQL if ClickHouse is not configured.
 *
 * #StumpIndustriesLLC;)
 */

import { createClient, type ClickHouseClient } from "@clickhouse/client";
import { createChildLogger } from "./logger";

const chLog = createChildLogger("clickhouse");

// Raw-log retention horizon for the ClickHouse `security_logs` table, as a DAY
// count. This is the SINGLE source of truth: it drives the table's `TTL` in the
// DDL below AND is exported so the ExQL fan-out knows exactly how far back CH can
// serve — past this horizon a long-range query must fall through to the cold tier
// (see exqlEngine's useFanout gap-fill). initSchema also issues an idempotent
// `MODIFY TTL` so an ALREADY-created table is reconciled to this value (the DDL is
// CREATE TABLE IF NOT EXISTS and never re-applies the TTL on its own), keeping the
// constant genuinely authoritative for the live table.
export const CH_RAW_TTL_DAYS = parseInt(process.env.CH_RAW_TTL_DAYS ?? "90", 10);

// Rollup horizons for the three aggregate tables (eps_counters / source_hourly /
// threat_hourly). These were hardcoded 30/90/90-day TTLs while the RAW table's TTL
// is operator-configurable via CH_RAW_TTL_DAYS — so raising the raw horizon (say to
// 365) left the rollups silently expiring first, and a dashboard reading them would
// show LESS history than the raw store can still serve. A rollup must never have a
// shorter horizon than the table it summarizes: it is orders of magnitude smaller
// (SummingMergeTree over minute/hour buckets), so there is no cost argument for
// aging it out sooner. Floor each at its historical default and at the raw horizon,
// with an explicit env override for operators who want them longer still.
const _chRollupTtl = (envVar: string, historicalDefault: number): number => {
  const raw = parseInt(process.env[envVar] ?? "", 10);
  if (Number.isFinite(raw) && raw >= 1) return raw;
  return Math.max(historicalDefault, CH_RAW_TTL_DAYS);
};

// CH_REPLICATED=on switches the security_logs engine to ReplicatedMergeTree —
// the production HA posture: every part exists on >=2 replicas coordinated by
// ClickHouse Keeper, a node death is a non-event, and replica-side block
// dedup makes retried inserts exactly-once. The zk path/replica name use the
// standard {shard}/{replica} macros each node defines in its own config (see
// bench/pb-harness/docker-compose.ha.yml for a working 2-replica topology).
// Off by default: single-node deployments (and the chdb dev server, which has
// no Keeper) keep plain MergeTree. Engine choice ONLY affects table creation —
// every query/insert in this client is engine-agnostic.
const _CH_REPLICATED = /^(1|on|true)$/i.test(process.env.CH_REPLICATED ?? "");
const _CH_ENGINE = _CH_REPLICATED
  ? "ReplicatedMergeTree('/clickhouse/tables/{shard}/security_logs', '{replica}')"
  : "MergeTree()";

// CH_S3_TIER=on enables ClickHouse-native cold tiering to object storage: parts
// older than CH_S3_TIER_DAYS are MOVED (by TTL) to the `s3` volume of a
// storage policy (default name `hot_cold`) while staying fully queryable, then
// DELETEd at CH_RAW_TTL_DAYS. This is the biggest $/PB lever after the codecs —
// hot NVMe holds only the recent window; the long tail lives on S3-class
// storage at a fraction of the cost, with no query federation seam (one engine,
// one query language). The policy + s3 disk are defined in the ClickHouse SERVER
// config (see bench/pb-harness/ch-s3-config/storage.xml) — the app only
// references the policy by name, so this is opt-in and requires the operator to
// provision the disk first. Off by default: single-node deployments and the
// chdb dev server (no multi-disk config) keep the plain single-DELETE TTL.
const _CH_S3_TIER = /^(1|on|true)$/i.test(process.env.CH_S3_TIER ?? "");
const _CH_S3_TIER_DAYS = parseInt(process.env.CH_S3_TIER_DAYS ?? "30", 10);
const _CH_STORAGE_POLICY = process.env.CH_STORAGE_POLICY ?? "hot_cold";
const _CH_S3_VOLUME = process.env.CH_S3_VOLUME ?? "s3";

// TTL clause: when S3 tiering is on, a two-expression TTL that MOVEs to the
// cold volume then DELETEs; otherwise the plain single-DELETE TTL. The move
// horizon must be < the delete horizon (clamped) or CH rejects the TTL.
function _chTtlClause(): string {
  if (_CH_S3_TIER && _CH_S3_TIER_DAYS < CH_RAW_TTL_DAYS) {
    return `TTL toDateTime(timestamp) + INTERVAL ${_CH_S3_TIER_DAYS} DAY TO VOLUME '${_CH_S3_VOLUME}',\n              toDateTime(timestamp) + INTERVAL ${CH_RAW_TTL_DAYS} DAY DELETE`;
  }
  return `TTL toDateTime(timestamp) + INTERVAL ${CH_RAW_TTL_DAYS} DAY`;
}
const _chStorageSetting = _CH_S3_TIER ? `, storage_policy = '${_CH_STORAGE_POLICY}'` : "";

// CH_PIVOT_PROJECTIONS=off disables the alternate-sort-order projections
// (below). Default ON: entity pivots ("everything from IP X / user Y over 90
// days") are the second-most-common SOC query shape after time ranges, and
// without a projection they are full scans of the (tenant_id, timestamp)
// ordering. The projections exclude raw_line — the fattest column, which
// queryLogs never selects — so the storage overhead is a fraction of a full
// second copy.
const _CH_PIVOT_PROJECTIONS = !/^(0|off|false)$/i.test(process.env.CH_PIVOT_PROJECTIONS ?? "");

// The exact column set queryLogs/countTotal/countBy touch (SELECT + WHERE).
// A projection is only chosen by the planner when it covers every referenced
// column, so this list and queryLogs must stay in sync (locked by the live
// suite's EXPLAIN assertion).
const _PROJECTION_COLS =
  "id, tenant_id, timestamp, source, level, category, message, source_ip, dest_ip, " +
  "port, protocol, action, user, hostname, application, parser_used, " +
  "ai_threat_score, ai_category, ai_mitre_technique, ai_confidence, ai_action";

export interface CHSecurityLog {
  id?: string;
  tenant_id: string;
  timestamp: Date;
  source: string;
  level: "error" | "warn" | "info" | "debug";
  category: string;
  message: string;
  source_ip?: string;
  dest_ip?: string;
  port?: number;
  protocol?: string;
  action?: string;
  user?: string;
  hostname?: string;
  application?: string;
  raw_line?: string;
  parser_used?: string;
  ai_threat_score?: number;
  ai_category?: string;
  ai_mitre_technique?: string;
  ai_confidence?: number;
  ai_action?: string;
}

export interface CHQueryOptions {
  tenantId: string;
  since?: Date;
  until?: Date;
  level?: string;
  source?: string;
  search?: string;
  sourceIp?: string;
  limit?: number;
  offset?: number;
  orderBy?: "timestamp" | "ai_threat_score";
  orderDir?: "ASC" | "DESC";
  // Compute the exact `total` alongside the rows. Default true (back-compat).
  // Set FALSE when the caller will discard it: the count is an UNBOUNDED scan of
  // the whole filtered range — with a `search` term it reads the entire message
  // column over that range — while the rows query stops early at LIMIT using the
  // (tenant_id, timestamp) primary key. It is by far the most expensive half of
  // this call, so paying for it and throwing the answer away is pure waste.
  withTotal?: boolean;
}

export interface CHCountOptions {
  tenantId: string;
  since?: Date;
  until?: Date;
  level?: string;
  source?: string;
  sourceIp?: string;
  category?: string;
  search?: string;
}

export interface CHTimeSeriesPoint {
  minute: Date;
  count: number;
  level: string;
}

export interface CHSourceBreakdown {
  source: string;
  count: number;
  errorCount: number;
}

class ClickHouseService {
  private client: ClickHouseClient | null = null;
  private enabled = false;

  constructor() {
    const url = process.env.CLICKHOUSE_URL;
    if (!url) {
      chLog.info("CLICKHOUSE_URL not set — ClickHouse disabled, using PostgreSQL for logs");
      return;
    }
    try {
      this.client = createClient({
        url,
        username: process.env.CLICKHOUSE_USER || "default",
        password: process.env.CLICKHOUSE_PASSWORD || "",
        database: process.env.CLICKHOUSE_DB || "exsiem",
        request_timeout: 30_000,
        compression: { request: true, response: true },
        clickhouse_settings: {
          // Async inserts batch many small inserts server-side for throughput,
          // but wait_for_async_insert MUST be 1: with 0 the server acks before
          // the buffer is durably flushed, so insertLogs() resolves and the
          // caller drops the source batch even if the flush later fails — silent
          // loss of security evidence. 1 keeps the throughput win (still batched)
          // while guaranteeing the awaited insert only resolves once persisted.
          async_insert: 1,
          wait_for_async_insert: 1,
          async_insert_max_data_size: "10000000",
          async_insert_busy_timeout_ms: 200,
          // insertLogs sends timestamps as ISO-8601 with a trailing Z
          // (Date.toISOString()). ClickHouse's DEFAULT date_time_input_format is
          // 'basic', which REJECTS that form in JSONEachRow ("Cannot parse
          // input: expected '\"' before: 'Z…'") — so on a stock server every
          // batch insert would throw and the dual-write would permanently fall
          // back to PG. best_effort accepts full ISO-8601 (Z = UTC), making the
          // wire format timezone-exact regardless of the server's own timezone.
          // Found by live bring-up against a real engine, not unit tests.
          date_time_input_format: "best_effort",
        },
      });
      this.enabled = true;
      chLog.info("ClickHouse client initialized", { url });
    } catch (err: any) {
      chLog.error(`ClickHouse init failed: ${err?.message ?? String(err)}`, { stack: err?.stack });
    }
  }

  get isEnabled(): boolean {
    return this.enabled && this.client !== null;
  }

  async insertLogs(logs: CHSecurityLog[]): Promise<void> {
    if (!this.client || !logs.length) return;
    try {
      await this.client.insert({
        table: "security_logs",
        values: logs.map(l => ({
          // Honor a caller-supplied row id so post-hoc AI enrichment
          // (updateAIEnrichment) can target the SAME row. Without this the
          // insert omitted id, ClickHouse assigned its own generateUUIDv4(), and
          // the classifier's enrichment update — keyed on the ingest-side id —
          // never matched any row (a permanent silent no-op). Omit when absent so
          // the schema DEFAULT still applies.
          ...(l.id ? { id: l.id } : {}),
          tenant_id:          l.tenant_id,
          timestamp:          l.timestamp.toISOString(),
          source:             l.source || "unknown",
          level:              l.level || "info",
          category:           l.category || "general",
          message:            l.message || "",
          source_ip:          l.source_ip || "",
          dest_ip:            l.dest_ip || "",
          port:               l.port || 0,
          protocol:           l.protocol || "",
          action:             l.action || "",
          user:               l.user || "",
          hostname:           l.hostname || "",
          application:        l.application || "",
          raw_line:           l.raw_line || "",
          parser_used:        l.parser_used || "raw",
          ai_threat_score:    l.ai_threat_score || 0,
          ai_category:        l.ai_category || "",
          ai_mitre_technique: l.ai_mitre_technique || "",
          ai_confidence:      l.ai_confidence || 0,
          ai_action:          l.ai_action || "",
        })),
        format: "JSONEachRow",
      });
    } catch (err: any) {
      chLog.error(`ClickHouse insert failed: ${err?.message ?? String(err)}`, { stack: err?.stack });
      throw err;
    }
  }

  async queryLogs(opts: CHQueryOptions): Promise<{ rows: any[]; total: number }> {
    if (!this.client) throw new Error("ClickHouse not enabled");

    const conditions: string[] = ["tenant_id = {tenantId:String}"];
    const params: Record<string, any> = { tenantId: opts.tenantId };

    // Time bounds are passed as ISO-8601 STRINGS and parsed server-side with
    // parseDateTime64BestEffort — NOT as {x:DateTime64(3)} typed params. The
    // typed-param cast uses strict 'basic' parsing that rejects the trailing
    // 'Z' Date.toISOString() emits (Code 457: "cannot be parsed as
    // DateTime64(3) … isn't parsed completely"), so on a stock server every
    // time-bounded query threw and the ExQL fan-out logged a warning and
    // silently served ZERO ClickHouse rows. best_effort honors the Z (UTC),
    // making the comparison timezone-exact on any server. Live-bring-up find.
    if (opts.since) {
      conditions.push("timestamp >= parseDateTime64BestEffort({since:String}, 3)");
      params.since = opts.since.toISOString();
    }
    if (opts.until) {
      conditions.push("timestamp <= parseDateTime64BestEffort({until:String}, 3)");
      params.until = opts.until.toISOString();
    }
    if (opts.level) {
      conditions.push("level = {level:String}");
      params.level = opts.level;
    }
    if (opts.source) {
      conditions.push("source = {source:String}");
      params.source = opts.source;
    }
    if (opts.sourceIp) {
      conditions.push("source_ip = {sourceIp:String}");
      params.sourceIp = opts.sourceIp;
    }
    if (opts.search) {
      // Substring search: position(message, search) > 0. Do NOT also AND in
      // hasToken(message, tok) per alphanumeric run — hasToken is a ROW-LEVEL
      // predicate (not merely a tokenbf_v1 index hint) that is true only when
      // the needle is a WHOLE token (delimited by non-alphanumerics). A partial
      // search like "passw" is a substring of the token "password" but not a
      // token itself, so hasToken returned 0 and excluded rows that position()
      // matched — silently dropping legitimate results for any sub-word query
      // (auth, fail, block, IP fragments…), which analysts routinely use.
      // Case-INSENSITIVE, to match the other two tiers: the hot tier (Postgres)
      // uses ILIKE and the cold Parquet/NDJSON readers lowercase both sides, but
      // position() is case-sensitive — so `contains "failed"` matched
      // "Failed password" in hot/cold results yet silently dropped every
      // ClickHouse-tier occurrence, making older-than-fanout events vanish from
      // the merged output regardless of the case typed.
      conditions.push("positionCaseInsensitive(message, {search:String}) > 0");
      params.search = opts.search;
    }

    const where = conditions.join(" AND ");
    const limit = Math.min(opts.limit || 100, 10_000);
    const offset = opts.offset || 0;
    const SAFE_COLS = new Set(["timestamp", "ai_threat_score", "level", "source", "source_ip"]);
    const orderBy = SAFE_COLS.has(opts.orderBy ?? "") ? opts.orderBy! : "timestamp";
    const orderDir = opts.orderDir === "ASC" ? "ASC" : "DESC";

    // The count is opt-out (see CHQueryOptions.withTotal). When the caller has
    // residual filters this client cannot express, it recomputes the total from
    // the materialized rows anyway and discards `total` — so issuing the scan is
    // work with no consumer. `total: -1` marks "not computed" so a future caller
    // can't mistake a skipped count for a genuine zero.
    const wantTotal = opts.withTotal !== false;
    const [rowsResult, countResult] = await Promise.all([
      this.client.query({
        // timestamp is returned as epoch milliseconds (toUnixTimestamp64Milli),
        // not as ClickHouse's default naive "YYYY-MM-DD hh:mm:ss.SSS" string:
        // that string carries no offset, so JS `new Date(...)` downstream parses
        // it in the NODE PROCESS's local timezone — every CH-tier row shown to
        // an analyst would be skewed by the server/client offset unless both
        // happened to run UTC. Epoch ms is timezone-free; rows are normalized
        // to ISO-8601 UTC below before callers ever see them.
        query: `
          SELECT id, tenant_id, toUnixTimestamp64Milli(timestamp) AS timestamp_ms,
                 source, level, category, message,
                 source_ip, dest_ip, port, protocol, action, user, hostname,
                 application, parser_used, ai_threat_score, ai_category,
                 ai_mitre_technique, ai_confidence, ai_action
          FROM security_logs
          WHERE ${where}
          ORDER BY ${orderBy} ${orderDir}
          LIMIT {limit:UInt32} OFFSET {offset:UInt32}
        `,
        query_params: { ...params, limit, offset },
        format: "JSONEachRow",
      }),
      wantTotal
        ? this.client.query({
            query: `SELECT count() AS total FROM security_logs WHERE ${where}`,
            query_params: params,
            format: "JSONEachRow",
          })
        : Promise.resolve(null),
    ]);

    const rawRows = (await rowsResult.json<any>()) as any[];
    // Materialize the epoch-ms column back into an ISO-8601 UTC `timestamp` so
    // callers (ExQL merge, UI) keep the field name/shape they've always had.
    const rows = rawRows.map((r: any) => {
      const { timestamp_ms, ...rest } = r;
      return { ...rest, timestamp: new Date(Number(timestamp_ms)).toISOString() };
    });
    let total = -1;
    if (countResult) {
      const countRows = await countResult.json<{ total: string }>();
      total = parseInt((countRows as any)[0]?.total || "0");
    }

    return { rows, total };
  }

  async getTimeSeries(tenantId: string, since: Date, until: Date): Promise<CHTimeSeriesPoint[]> {
    if (!this.client) throw new Error("ClickHouse not enabled");
    // Bounds go over the wire as full ISO-8601 UTC strings parsed with
    // parseDateTimeBestEffort, and `minute` comes back as epoch seconds — the
    // previous naive "YYYY-MM-DD hh:mm" strings (both directions) were
    // interpreted in the SERVER's timezone on the way in and the NODE
    // process's timezone on the way out (`new Date("2026-07-22 04:00:00")`),
    // skewing the whole series unless every host ran UTC.
    const result = await this.client.query({
      query: `
        SELECT toUnixTimestamp(minute) AS minute_ts, level, sum(count) AS count
        FROM eps_counters
        WHERE tenant_id = {tenantId:String}
          AND minute >= parseDateTimeBestEffort({since:String})
          AND minute <= parseDateTimeBestEffort({until:String})
        GROUP BY minute_ts, level
        ORDER BY minute_ts ASC
      `,
      query_params: {
        tenantId,
        since: since.toISOString(),
        until: until.toISOString(),
      },
      format: "JSONEachRow",
    });
    const rows = (await result.json<any>()) as any[];
    return rows.map(r => ({ minute: new Date(Number(r.minute_ts) * 1000), count: Number(r.count), level: r.level }));
  }

  async getSourceBreakdown(tenantId: string, since: Date): Promise<CHSourceBreakdown[]> {
    if (!this.client) throw new Error("ClickHouse not enabled");
    const result = await this.client.query({
      query: `
        SELECT
          source,
          sum(count)       AS count,
          sum(error_count) AS errorCount
        FROM source_hourly
        WHERE tenant_id = {tenantId:String} AND hour >= parseDateTimeBestEffort({since:String})
        GROUP BY source
        ORDER BY count DESC
        LIMIT 20
      `,
      query_params: {
        tenantId,
        since: since.toISOString(),
      },
      format: "JSONEachRow",
    });
    const rows = (await result.json<any>()) as any[];
    return rows.map(r => ({ source: r.source, count: Number(r.count), errorCount: Number(r.errorCount) }));
  }

  async getEPS(tenantId: string): Promise<number> {
    if (!this.client) throw new Error("ClickHouse not enabled");
    const result = await this.client.query({
      query: `
        SELECT count() / 60 AS eps
        FROM security_logs
        WHERE tenant_id = {tenantId:String}
          AND timestamp >= now() - INTERVAL 60 SECOND
      `,
      query_params: { tenantId },
      format: "JSONEachRow",
    });
    const rows = (await result.json<{ eps: string }>()) as any[];
    return parseFloat(rows[0]?.eps || "0");
  }

  // ── Count aggregation over the long-range tier (for ExQL `stats count` fan-out) ──
  // Only equality filters that map to a real CH column are accepted; the ExQL
  // engine must NOT fan out a count when the query carries a filter this can't
  // represent, or the count would over-include. Column names here are a fixed
  // allowlist (never caller input).
  private buildCountWhere(opts: CHCountOptions): { where: string; params: Record<string, any> } {
    const conditions: string[] = ["tenant_id = {tenantId:String}"];
    const params: Record<string, any> = { tenantId: opts.tenantId };
    // String + parseDateTime64BestEffort, not {x:DateTime64(3)} — see queryLogs.
    if (opts.since) { conditions.push("timestamp >= parseDateTime64BestEffort({since:String}, 3)"); params.since = opts.since.toISOString(); }
    if (opts.until) { conditions.push("timestamp < parseDateTime64BestEffort({until:String}, 3)"); params.until = opts.until.toISOString(); }
    if (opts.level)    { conditions.push("level = {level:String}"); params.level = opts.level; }
    if (opts.source)   { conditions.push("source = {source:String}"); params.source = opts.source; }
    if (opts.sourceIp) { conditions.push("source_ip = {sourceIp:String}"); params.sourceIp = opts.sourceIp; }
    if (opts.category) { conditions.push("category = {category:String}"); params.category = opts.category; }
    if (opts.search)   { conditions.push("positionCaseInsensitive(message, {search:String}) > 0"); params.search = opts.search; }
    return { where: conditions.join(" AND "), params };
  }

  /** Total row count over the tier for a filtered range. */
  async countTotal(opts: CHCountOptions): Promise<number> {
    if (!this.client) throw new Error("ClickHouse not enabled");
    const { where, params } = this.buildCountWhere(opts);
    const r = await this.client.query({
      query: `SELECT count() AS cnt FROM security_logs WHERE ${where}`,
      query_params: params, format: "JSONEachRow",
    });
    const rows = (await r.json<any>()) as any[];
    return Number(rows[0]?.cnt ?? 0);
  }

  /** Per-group counts over the tier. `groupColumn` MUST be an allowlisted CH column. */
  async countBy(opts: CHCountOptions & { groupColumn: string; limit?: number }): Promise<Array<{ grp: string; cnt: number }>> {
    if (!this.client) throw new Error("ClickHouse not enabled");
    if (!/^[a-z_]+$/.test(opts.groupColumn)) throw new Error(`bad group column: ${opts.groupColumn}`);
    const { where, params } = this.buildCountWhere(opts);
    const lim = Math.min(Math.max(opts.limit ?? 1000, 1), 100_000);
    const r = await this.client.query({
      query: `SELECT ${opts.groupColumn} AS grp, count() AS cnt FROM security_logs WHERE ${where} GROUP BY grp ORDER BY cnt DESC LIMIT ${lim}`,
      query_params: params, format: "JSONEachRow",
    });
    const rows = (await r.json<any>()) as any[];
    return rows.map((x) => ({ grp: String(x.grp ?? ""), cnt: Number(x.cnt) }));
  }

  async getThreatSummary(tenantId: string, since: Date): Promise<any[]> {
    if (!this.client) throw new Error("ClickHouse not enabled");
    // Compute directly from security_logs, NOT the threat_hourly materialized
    // view. AI category/technique/score are applied post-insert via
    // `updateAIEnrichment` (an ALTER … UPDATE mutation), and ClickHouse mutations
    // do NOT fire materialized views — so every row entered threat_hourly_mv with
    // ai_category='' and was filtered out, leaving the MV permanently empty and
    // this summary always []. Aggregating the base table sees the enriched values.
    const result = await this.client.query({
      query: `
        SELECT
          ai_category,
          ai_mitre_technique                            AS mitre_technique,
          count()                                       AS total,
          sum(ai_threat_score) / nullIf(count(), 0)     AS avgScore
        FROM security_logs
        WHERE tenant_id = {tenantId:String}
          AND timestamp >= parseDateTime64BestEffort({since:String}, 3)
          AND ai_category != ''
        GROUP BY ai_category, ai_mitre_technique
        ORDER BY total DESC
        LIMIT 50
      `,
      query_params: {
        tenantId,
        since: since.toISOString(),
      },
      format: "JSONEachRow",
    });
    return (await result.json<any>()) as any[];
  }

  async updateAIEnrichment(ids: string[], enrichment: {
    ai_threat_score: number;
    ai_category: string;
    ai_mitre_technique: string;
    ai_confidence: number;
    ai_action: string;
  }, tenantId?: string): Promise<void> {
    if (!this.client || !ids.length) return;
    const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
    const validIds = ids.filter(id => UUID_RE.test(id));
    if (!validIds.length) return;
    // Scope the mutation to the tenant when known (defense-in-depth): a mutation
    // must never touch another tenant's row even if an id ever collides.
    const tenantPredicate = tenantId ? " AND tenant_id = {tenantId:String}" : "";
    await this.client.command({
      query: `
        ALTER TABLE security_logs UPDATE
          ai_threat_score    = {score:Float32},
          ai_category        = {category:String},
          ai_mitre_technique = {mitre:String},
          ai_confidence      = {confidence:Float32},
          ai_action          = {action:String}
        WHERE id IN {ids:Array(String)}${tenantPredicate}
      `,
      query_params: {
        score:      enrichment.ai_threat_score,
        category:   enrichment.ai_category,
        mitre:      enrichment.ai_mitre_technique,
        confidence: enrichment.ai_confidence,
        action:     enrichment.ai_action,
        ids:        validIds,
        ...(tenantId ? { tenantId } : {}),
      },
    });
  }

  // ── Historical reparse support ─────────────────────────────────────────────
  // Read a bounded batch of rows (id + raw text + current extracted fields) for
  // reparsing. tenant-scoped; time-bounded via best_effort (see queryLogs).
  async selectForReparse(opts: {
    tenantId: string; since?: Date; until?: Date; limit: number;
  }): Promise<Array<{
    id: string; source: string; message: string; raw_line: string;
    source_ip: string; dest_ip: string; port: number; protocol: string;
    action: string; user: string; category: string; parser_used: string;
  }>> {
    if (!this.client) throw new Error("ClickHouse not enabled");
    const conds = ["tenant_id = {tenantId:String}"];
    const params: Record<string, any> = { tenantId: opts.tenantId, lim: Math.max(1, Math.min(opts.limit, 100_000)) };
    if (opts.since) { conds.push("timestamp >= parseDateTime64BestEffort({since:String}, 3)"); params.since = opts.since.toISOString(); }
    if (opts.until) { conds.push("timestamp <= parseDateTime64BestEffort({until:String}, 3)"); params.until = opts.until.toISOString(); }
    const r = await this.client.query({
      query: `SELECT id, source, message, raw_line, source_ip, dest_ip, port, protocol, action, user, category, parser_used
              FROM security_logs WHERE ${conds.join(" AND ")} ORDER BY timestamp DESC LIMIT {lim:UInt32}`,
      query_params: params, format: "JSONEachRow",
    });
    return (await r.json<any>()) as any[];
  }

  // Apply a reparse to ONE row (a distinct field-tuple per row, so unlike the
  // AI-enrichment batch this is per-id). CH mutations are heavy — the reparse
  // engine caps how many it will apply. Tenant-scoped defense-in-depth.
  async applyReparseRow(id: string, tenantId: string, fields: {
    source_ip?: string; dest_ip?: string; port?: number; protocol?: string;
    action?: string; user?: string; category?: string; parser_used: string;
  }): Promise<void> {
    if (!this.client) throw new Error("ClickHouse not enabled");
    const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
    if (!UUID_RE.test(id)) return;
    // Only set columns the reparse populated; parser_used always set.
    const sets: string[] = ["parser_used = {parser_used:String}"];
    const qp: Record<string, any> = { id, tenantId, parser_used: fields.parser_used };
    const put = (col: string, key: string, type: string, val: any) => {
      if (val != null && val !== "") { sets.push(`${col} = {${key}:${type}}`); qp[key] = val; }
    };
    put("source_ip", "src", "String", fields.source_ip);
    put("dest_ip", "dst", "String", fields.dest_ip);
    put("port", "prt", "UInt16", fields.port);
    put("protocol", "proto", "String", fields.protocol);
    put("action", "act", "String", fields.action);
    put("user", "usr", "String", fields.user);
    put("category", "cat", "String", fields.category);
    await this.client.command({
      query: `ALTER TABLE security_logs UPDATE ${sets.join(", ")} WHERE id = {id:String} AND tenant_id = {tenantId:String}`,
      query_params: qp,
    });
  }

  // ── S3 cold tiering (observability + operator move) ────────────────────────
  // Bytes stored per disk for security_logs, from system.parts. Lets an
  // operator (and the storage-tier stats UI) see how much of the raw store has
  // aged onto S3-class storage vs hot NVMe. Empty when disabled / no S3 tier.
  async getStorageTierBreakdown(): Promise<Array<{ disk: string; bytes: number; parts: number; rows: number }>> {
    if (!this.client) return [];
    try {
      const r = await this.client.query({
        query: `SELECT disk_name AS disk, sum(bytes_on_disk) AS bytes, count() AS parts, sum(rows) AS rows
                FROM system.parts WHERE table = 'security_logs' AND active
                GROUP BY disk_name ORDER BY bytes DESC`,
        format: "JSONEachRow",
      });
      const rows = (await r.json<any>()) as any[];
      return rows.map((x) => ({ disk: String(x.disk ?? ""), bytes: Number(x.bytes ?? 0), parts: Number(x.parts ?? 0), rows: Number(x.rows ?? 0) }));
    } catch (err: any) {
      chLog.warn(`getStorageTierBreakdown failed: ${err?.message ?? String(err)}`);
      return [];
    }
  }

  // Force-move partitions older than `olderThanDays` onto the S3 volume NOW
  // (rather than waiting for the TTL merge). Operator-triggered; requires the
  // storage policy to define the volume. Returns the partitions moved.
  async moveColdPartitionsToS3(olderThanDays: number): Promise<{ moved: string[] }> {
    if (!this.client || !_CH_S3_TIER) return { moved: [] };
    const cutoffYYYYMM = new Date(Date.now() - olderThanDays * 86_400_000);
    const cutoffPart = cutoffYYYYMM.getUTCFullYear() * 100 + (cutoffYYYYMM.getUTCMonth() + 1);
    // Partitions are toYYYYMM(timestamp); find active parts still on the hot
    // (default) disk whose partition is older than the cutoff month.
    const r = await this.client.query({
      query: `SELECT DISTINCT partition FROM system.parts
              WHERE table = 'security_logs' AND active AND disk_name = 'default'
                AND toInt32(partition) < {cutoff:Int32}`,
      query_params: { cutoff: cutoffPart }, format: "JSONEachRow",
    });
    const parts = ((await r.json<any>()) as any[]).map((x) => String(x.partition));
    const moved: string[] = [];
    for (const p of parts) {
      try {
        await this.client.command({ query: `ALTER TABLE security_logs MOVE PARTITION '${p}' TO VOLUME '${_CH_S3_VOLUME}'` });
        moved.push(p);
      } catch (err: any) {
        chLog.warn(`MOVE PARTITION ${p} to ${_CH_S3_VOLUME} failed: ${err?.message ?? String(err)}`);
      }
    }
    if (moved.length) chLog.info(`Moved ${moved.length} partition(s) to ${_CH_S3_VOLUME}: ${moved.join(", ")}`);
    return { moved };
  }

  get s3TierEnabled(): boolean { return _CH_S3_TIER; }

  // Delete a tenant's logs older than `cutoff` from the ClickHouse mirror.
  // security_logs is dual-written at ingest (batchLogWriter) and read back for
  // long-range queries (exqlEngine fan-out), but the table's only lifecycle
  // control was a fixed 90-day TTL — the retention engine deleted the Postgres
  // rows and purged the cold-tier objects yet never touched this copy, so a
  // tenant told "retention purged N logs" (or a GDPR erasure) still had a
  // queryable mirror here until the TTL aged it out. Uses a lightweight
  // mutation scoped to tenant_id + timestamp; returns silently when disabled.
  async deleteLogsOlderThan(tenantId: string, cutoff: Date): Promise<void> {
    if (!this.client || !tenantId) return;
    await this.client.command({
      query: `
        ALTER TABLE security_logs DELETE
        WHERE tenant_id = {tenantId:String} AND timestamp < parseDateTime64BestEffort({cutoff:String}, 3)
      `,
      query_params: { tenantId, cutoff: cutoff.toISOString() },
    });
  }

  async ping(): Promise<boolean> {
    if (!this.client) return false;
    try {
      const result = await this.client.query({ query: "SELECT 1", format: "JSONEachRow" });
      await result.json();
      return true;
    } catch {
      return false;
    }
  }

  async initSchema(): Promise<void> {
    if (!this.client) return;
    try {
      // Main logs table — MergeTree, partitioned by month, ordered for fast tenant+time queries
      await this.client.command({
        query: `
          CREATE TABLE IF NOT EXISTS security_logs (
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
          ) ENGINE = ${_CH_ENGINE}
          PARTITION BY toYYYYMM(timestamp)
          ORDER BY (tenant_id, timestamp, source)
          ${_chTtlClause()}
          SETTINGS index_granularity = 8192${_chStorageSetting}
        `,
      });

      // Pivot projections: alternate sort orders maintained automatically
      // inside the same table parts, so "everything from IP X / user Y" is an
      // index lookup instead of a full scan of the (tenant_id, timestamp)
      // ordering. IF NOT EXISTS makes this idempotent; projections apply to
      // NEW parts automatically — backfilling existing parts is an optional,
      // expensive operator action:
      //   ALTER TABLE security_logs MATERIALIZE PROJECTION proj_by_source_ip
      // Best-effort like the codec reconcile: never blocks init.
      if (_CH_PIVOT_PROJECTIONS) {
        try {
          await this.client.command({
            query: `ALTER TABLE security_logs ADD PROJECTION IF NOT EXISTS proj_by_source_ip (
              SELECT ${_PROJECTION_COLS} ORDER BY (tenant_id, source_ip, timestamp))`,
          });
          await this.client.command({
            query: `ALTER TABLE security_logs ADD PROJECTION IF NOT EXISTS proj_by_user (
              SELECT ${_PROJECTION_COLS} ORDER BY (tenant_id, user, timestamp))`,
          });
        } catch (projErr) {
          chLog.warn(`pivot projections skipped: ${(projErr as any)?.message ?? String(projErr)}`);
        }
      }

      // Reconcile an ALREADY-existing table's TTL to CH_RAW_TTL_DAYS. CREATE TABLE
      // IF NOT EXISTS above is a no-op when the table exists, so a changed constant
      // would otherwise leave the physical TTL diverged from the code's notion of
      // the CH horizon (which the ExQL cold-tier gap-fill relies on). MODIFY TTL is
      // a cheap metadata update; `materialize_ttl_after_modify = 0` avoids a costly
      // full-table rewrite — existing parts pick up the new TTL lazily on their next
      // merge, new parts immediately. Best-effort: never block init on it.
      // When S3 tiering is on the reconcile also installs the TO VOLUME move
      // rule (same two-expression TTL as the DDL). A storage_policy change on an
      // existing table is NOT applied here — moving to a policy with a different
      // disk set is an operator action (ALTER TABLE … MODIFY SETTING
      // storage_policy=…, only valid when the new policy is a superset) so a
      // reconcile can't accidentally orphan data on a disk the new policy drops.
      try {
        await this.client.command({
          query: `ALTER TABLE security_logs MODIFY ${_chTtlClause()} SETTINGS materialize_ttl_after_modify = 0`,
        });
      } catch (ttlErr) {
        chLog.warn(`security_logs MODIFY TTL reconcile skipped: ${(ttlErr as any)?.message ?? String(ttlErr)}`);
      }

      // Reconcile storage codecs on an ALREADY-existing table (CREATE IF NOT
      // EXISTS never re-applies column definitions). timestamp: DoubleDelta is
      // the standard columnar codec for near-monotonic time series — within a
      // part (sorted tenant_id, timestamp) deltas-of-deltas are ~0 and compress
      // to almost nothing. message: ZSTD(3) over the default LZ4 — log text is
      // highly repetitive; at PB scale this is a large slice of $/PB. Metadata-
      // only ALTERs: existing parts recompress lazily on their next merge, new
      // parts immediately. Best-effort, never blocks init.
      try {
        await this.client.command({
          query: `ALTER TABLE security_logs MODIFY COLUMN timestamp DateTime64(3) DEFAULT now64() CODEC(DoubleDelta, ZSTD(1))`,
        });
        await this.client.command({
          query: `ALTER TABLE security_logs MODIFY COLUMN message String DEFAULT '' CODEC(ZSTD(3))`,
        });
      } catch (codecErr) {
        chLog.warn(`security_logs codec reconcile skipped: ${(codecErr as any)?.message ?? String(codecErr)}`);
      }

      // Per-minute EPS counters materialized view
      await this.client.command({
        query: `
          CREATE TABLE IF NOT EXISTS eps_counters (
            tenant_id  String,
            minute     DateTime,
            level      LowCardinality(String),
            count      UInt64
          ) ENGINE = SummingMergeTree(count)
          ORDER BY (tenant_id, minute, level)
          TTL minute + INTERVAL ${_chRollupTtl("CH_EPS_TTL_DAYS", 30)} DAY
        `,
      });

      await this.client.command({
        query: `
          CREATE MATERIALIZED VIEW IF NOT EXISTS eps_counters_mv
          TO eps_counters AS
          SELECT
            tenant_id,
            toStartOfMinute(timestamp) AS minute,
            level,
            count() AS count
          FROM security_logs
          GROUP BY tenant_id, minute, level
        `,
      });

      // Hourly source breakdown
      await this.client.command({
        query: `
          CREATE TABLE IF NOT EXISTS source_hourly (
            tenant_id  String,
            hour       DateTime,
            source     LowCardinality(String),
            count      UInt64,
            error_count UInt64
          ) ENGINE = SummingMergeTree((count, error_count))
          ORDER BY (tenant_id, hour, source)
          TTL hour + INTERVAL ${_chRollupTtl("CH_SOURCE_HOURLY_TTL_DAYS", 90)} DAY
        `,
      });

      await this.client.command({
        query: `
          CREATE MATERIALIZED VIEW IF NOT EXISTS source_hourly_mv
          TO source_hourly AS
          SELECT
            tenant_id,
            toStartOfHour(timestamp) AS hour,
            source,
            count() AS count,
            countIf(level = 'error') AS error_count
          FROM security_logs
          GROUP BY tenant_id, hour, source
        `,
      });

      // Hourly threat summary for AI analysis
      await this.client.command({
        query: `
          CREATE TABLE IF NOT EXISTS threat_hourly (
            tenant_id       String,
            hour            DateTime,
            ai_category     LowCardinality(String),
            mitre_technique LowCardinality(String),
            count           UInt64,
            total_score     Float64
          ) ENGINE = SummingMergeTree((count, total_score))
          ORDER BY (tenant_id, hour, ai_category, mitre_technique)
          TTL hour + INTERVAL ${_chRollupTtl("CH_THREAT_HOURLY_TTL_DAYS", 90)} DAY
        `,
      });

      await this.client.command({
        query: `
          CREATE MATERIALIZED VIEW IF NOT EXISTS threat_hourly_mv
          TO threat_hourly AS
          SELECT
            tenant_id,
            toStartOfHour(timestamp) AS hour,
            ai_category,
            ai_mitre_technique       AS mitre_technique,
            count()                  AS count,
            sum(ai_threat_score)     AS total_score
          FROM security_logs
          WHERE ai_category != ''
          GROUP BY tenant_id, hour, ai_category, mitre_technique
        `,
      });

      // Reconcile the ROLLUP TTLs on an already-existing table, exactly as the
      // security_logs reconcile above does. CREATE TABLE IF NOT EXISTS is a no-op
      // once the table exists, so without this a changed CH_RAW_TTL_DAYS (or a
      // CH_*_TTL_DAYS override) only ever applied to a fresh install — every
      // upgraded deployment kept the original 30/90/90-day horizons forever while
      // the code believed otherwise. Metadata-only + materialize_ttl_after_modify=0,
      // best-effort: a failure here must never block init.
      for (const [table, col, days] of [
        ["eps_counters",  "minute", _chRollupTtl("CH_EPS_TTL_DAYS", 30)],
        ["source_hourly", "hour",   _chRollupTtl("CH_SOURCE_HOURLY_TTL_DAYS", 90)],
        ["threat_hourly", "hour",   _chRollupTtl("CH_THREAT_HOURLY_TTL_DAYS", 90)],
      ] as Array<[string, string, number]>) {
        try {
          await this.client.command({
            query: `ALTER TABLE ${table} MODIFY TTL ${col} + INTERVAL ${days} DAY SETTINGS materialize_ttl_after_modify = 0`,
          });
        } catch (rollupTtlErr) {
          chLog.warn(`${table} MODIFY TTL reconcile skipped: ${(rollupTtlErr as any)?.message ?? String(rollupTtlErr)}`);
        }
      }

      chLog.info("ClickHouse schema initialized");
    } catch (err: any) {
      chLog.error(`ClickHouse schema init failed: ${err?.message ?? String(err)}`, { stack: err?.stack });
      // Non-fatal — log it and continue; tables may already exist
    }
  }

  async close(): Promise<void> {
    if (this.client) await this.client.close();
  }
}

export const clickhouse = new ClickHouseService();
