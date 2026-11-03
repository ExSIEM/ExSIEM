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
/** The only columns countBy may group on — the targets of exqlEngine's AGG_FIELD_TO_CH_COL map. */
const CH_GROUP_COLS = new Set(["action", "application", "category", "dest_ip", "hostname", "level", "port", "protocol", "source", "source_ip", "user"]);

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

// The horizon actually in force. Starts at the configured value and is RAISED
// (never lowered) by retentionEngine.reconcileClickHouseHorizon when a tenant's
// logRetentionDays needs longer. Raise-only on purpose: this table TTL is the
// safety net under per-tenant deletion, and quietly SHORTENING a net is how
// evidence disappears. Shortening stays an explicit operator act via
// CH_RAW_TTL_DAYS.
let _chEffectiveTtlDays = CH_RAW_TTL_DAYS;
export function chEffectiveRetentionDays(): number { return _chEffectiveTtlDays; }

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
// cold volume then DELETEs; otherwise the plain single-DELETE TTL.
//
// The move horizon must be < the delete horizon or ClickHouse rejects the TTL.
// This used to say the horizon was "clamped". It is not — nothing here clamps
// anything. When CH_S3_TIER_DAYS >= the effective horizon the move rule is
// silently OMITTED, which means S3 tiering is entirely OFF while the operator
// who set CH_S3_TIER=on believes it is running and, reading that comment, would
// have assumed their value had been adjusted to fit. Note the horizon is now
// mutable (setRawRetentionDays raises it to cover the longest tenant retention),
// so a configuration that was valid at boot can become inert later. The
// omission is still the right behaviour — moving data at a horizon the operator
// did not ask for would be worse — but it is now announced.
// Tenants under legal hold / WORM (OPS-22). The raw-log TTL used to expire
// their rows like anyone else's — ClickHouse holds the only raw copy after the
// warm window, so a hold was a warning, not a preservation. The DELETE part of
// the TTL now carries `WHERE tenant_id NOT IN (…)`; `"*"` (a hold with no
// tenant, i.e. platform-wide) suspends TTL deletion entirely.
let _chHeldTenants: string[] = [];
let _chHoldsPushFailed = false;
const _chQuote = (v: string) => `'${v.replace(/\\/g, "\\\\").replace(/'/g, "\\'")}'`;
export function _chHoldWhere(held: readonly string[]): string {
  if (held.length === 0) return "";
  if (held.includes("*")) return " WHERE 0";
  return ` WHERE tenant_id NOT IN (${[...new Set(held)].sort().map(_chQuote).join(", ")})`;
}
/** The raw-log TTL clause for the current horizon and holds (exported for the OPS-22 gate). */
export function _chTtlClauseForTests(): string { return _chTtlClause(); }

function _chTtlClause(): string {
  if (_CH_S3_TIER && _CH_S3_TIER_DAYS >= _chEffectiveTtlDays) {
    chLog.warn(
      `CH_S3_TIER is ON but CH_S3_TIER_DAYS (${_CH_S3_TIER_DAYS}) is not below the raw-log horizon ` +
      `(${_chEffectiveTtlDays} days), so NO data would ever reach the S3 volume before being deleted. ` +
      `S3 tiering is inactive for this table. Lower CH_S3_TIER_DAYS below the horizon to enable it.`,
    );
  }
  if (_CH_S3_TIER && _CH_S3_TIER_DAYS < _chEffectiveTtlDays) {
    return `TTL toDateTime(timestamp) + INTERVAL ${_CH_S3_TIER_DAYS} DAY TO VOLUME '${_CH_S3_VOLUME}',\n              toDateTime(timestamp) + INTERVAL ${_chEffectiveTtlDays} DAY DELETE${_chHoldWhere(_chHeldTenants)}`;
  }
  return `TTL toDateTime(timestamp) + INTERVAL ${_chEffectiveTtlDays} DAY DELETE${_chHoldWhere(_chHeldTenants)}`;
}
// Per-insert rollup materialized views (eps_counters_mv, source_hourly_mv).
//
// Every materialized view runs its SELECT on EVERY inserted block — that is
// ingest-path CPU on the hottest path in the product. Both of these have reader
// methods written (getTimeSeries, getSourceBreakdown) but NOTHING in this
// repository calls either one, so on a stock deployment the cost is paid and the
// benefit is never collected.
//
// Default ON, deliberately: unlike the dead `proj_by_user` projection dropped in
// 2.839.0 — which had no reader code at all — these have complete read paths
// someone intended to wire up, and an out-of-repo consumer could be reading the
// rollup tables directly. Removing that silently is not this release's call to
// make. What it can do is name the cost and hand over the switch.
const _CH_ROLLUP_MVS = !/^(0|off|false)$/i.test(process.env.CH_ROLLUP_MVS ?? "on");

// Block-hash deduplication window for the SINGLE-NODE engine.
//
// ReplicatedMergeTree dedups inserted blocks via Keeper and needs nothing here.
// A non-replicated MergeTree only keeps a deduplication log when this table
// setting is non-zero — the default of 0 means the server instantiates no log,
// so `async_insert_deduplicate` (and insert_deduplicate) are inert no matter
// what the client sends. Both the Node client and the Go processor retry failed
// inserts, so without this a transient timeout stores the batch twice, and a
// plain MergeTree has no key to ever collapse it.
//
// 1000 blocks is a window over recent inserts, not a global set: it covers a
// retry that lands seconds later (the Go writer backs off 0.5s/1.0s across 3
// attempts) without asking the server to remember hashes forever.
const _CH_DEDUP_WINDOW = Math.max(0, parseInt(process.env.CH_DEDUP_WINDOW ?? "1000", 10) || 0);
const _chDedupSetting = !_CH_REPLICATED && _CH_DEDUP_WINDOW > 0
  ? `, non_replicated_deduplication_window = ${_CH_DEDUP_WINDOW}`
  : "";

const _chStorageSetting = _CH_S3_TIER ? `, storage_policy = '${_CH_STORAGE_POLICY}'` : "";

// CH_TTL_ONLY_DROP_PARTS=on makes TTL expiry DROP whole parts instead of
// rewriting each part to strip expired rows. Dropping is close to free — an
// unlink — while the rewrite reads and re-writes every surviving row in the
// part, which at SIEM volume is a continuous background tax on the same disks
// ingest is using.
//
// OFF BY DEFAULT, and that is a compliance decision rather than a performance
// one. With drop-only, a row is deleted when its WHOLE PART has expired, not
// when the row itself crosses CH_RAW_TTL_DAYS — so data can outlive the stated
// horizon by up to the age span of its part. This product states a retention
// horizon to operators and deletes on it; quietly extending that to "somewhere
// between 90 days and whenever the part ages out" would make the retention
// claim untrue, which is the failure mode this codebase most consistently
// removes. Operators who care more about merge cost than exact-day deletion can
// turn it on deliberately, knowing the trade.
const _chTtlDropParts = /^(1|on|true)$/i.test(process.env.CH_TTL_ONLY_DROP_PARTS ?? "")
  ? ", ttl_only_drop_parts = 1"
  : "";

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
// column, so this list and queryLogs must stay in sync.
//
// This previously claimed to be "locked by the live suite's EXPLAIN assertion".
// There is no EXPLAIN anywhere in tests/clickhouse-live.test.ts — the check
// there is a SHOW CREATE TABLE string match plus a row-set comparison, neither
// of which establishes that a projection is ever CHOSEN. Nothing locks this
// today; saying otherwise invited exactly the drift that left proj_by_user in
// the schema for a query shape that does not exist. Locking it honestly needs a
// query_log read (system.query_log.projections for a known query_id), not an
// EXPLAIN, whose projection reporting varies by ClickHouse version.
const _PROJECTION_COLS =
  "id, tenant_id, timestamp, source, level, category, message, source_ip, dest_ip, " +
  "port, protocol, action, user, hostname, application, parser_used, " +
  "ai_threat_score, ai_category, ai_mitre_technique, ai_confidence, ai_action";

/**
 * Build the case-insensitive substring predicate for `message`, and the LIKE
 * pattern that goes with it.
 *
 * WHY LIKE AND NOT position(). The predicate this replaces was
 * `positionCaseInsensitive(message, needle) > 0`. It is correct, and it can use
 * NO index whatsoever: ClickHouse's index analysis cannot serve a general
 * substring function, so every `contains` search — the single most common thing
 * an analyst types into a SIEM — read every message byte in the time range.
 * Meanwhile the table carried `INDEX idx_message message TYPE tokenbf_v1`,
 * which only `hasToken`/`LIKE` can use, so it cost write amplification on every
 * insert and was never once consulted. (The comment above the old predicate
 * explains that `hasToken` was correctly REMOVED for dropping sub-word matches —
 * the index only `hasToken` could use was left behind.)
 *
 * `lowerUTF8(message) LIKE '%needle%'` is the same set of rows and IS
 * index-eligible: an ngrambf_v1 index declared on the identical expression
 * `lowerUTF8(message)` lets ClickHouse skip whole granules that cannot contain
 * the needle's ngrams.
 *
 * ESCAPING IS NOT OPTIONAL. In LIKE, `%` and `_` are wildcards and `\` escapes.
 * An analyst searching for `100%`, `user_name` or a Windows path would silently
 * get wildcard behaviour — `user_name` would match `username`, and `%` alone
 * would match every row in the tenant. Escaping is applied to the needle before
 * it is wrapped, and is unit-tested, because a wrong result here is invisible:
 * it looks like a successful search that simply found different things.
 *
 * FOLDING DIFFERS, AND THAT IS AN IMPROVEMENT. `positionCaseInsensitive` folds
 * ASCII only; `lowerUTF8` folds full Unicode. So a search for `ÄPFEL` now
 * matches `äpfel`, which it previously did not. That moves this tier TOWARD the
 * hot tier, where Postgres `ILIKE` is locale-aware — the tiers disagreeing on
 * case was already a known bug class here (see the comment at the old predicate
 * about case-sensitivity silently dropping ClickHouse-tier rows).
 */
export function escapeLikeNeedle(needle: string): string {
  // Backslash first, or the escapes we add below get escaped again.
  return needle.replace(/\\/g, "\\\\").replace(/%/g, "\\%").replace(/_/g, "\\_");
}

/** The SQL fragment and bound parameter for a case-insensitive `contains`. */
/**
 * A bare keyword as a ClickHouse pre-filter: the term occurs, case-insensitively,
 * in the row's columns, its normalized document or its raw line. The documents
 * are JSON text here, so their key names are searched too — a superset of the
 * keyword rule (values only), which the engine applies exactly afterwards. A
 * term that JSON escaping changes (a quote, backslash or control character) is
 * not pushed at all (null): it could be in a value and not in the text.
 */
export function keywordRowPredicate(term: string, param: string): { sql: string; param: string } | null {
  if (/["\\\u0000-\u001f]/.test(term)) return null;
  return {
    sql: `lowerUTF8(concat(message, ' ', source, ' ', user, ' ', source_ip, ' ', dest_ip, ' ', category, ' ', action, ' ', normalized_payload, ' ', raw_line)) LIKE {${param}:String}`,
    param: `%${escapeLikeNeedle(term.toLowerCase())}%`,
  };
}

export function messageContainsPredicate(needle: string): { sql: string; param: string } {
  return {
    sql: "lowerUTF8(message) LIKE {search:String}",
    param: `%${escapeLikeNeedle(needle.toLowerCase())}%`,
  };
}

/** The five columns the classifier writes back after the row is already in CH. */
export interface AIEnrichment {
  ai_threat_score: number;
  ai_category: string;
  ai_mitre_technique: string;
  ai_confidence: number;
  ai_action: string;
}

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

// Enrichment coalescing. The window is the trade: longer means fewer full-table
// mutations but a longer lag before an analyst sees the AI verdict on a row.
// 5s keeps the verdict effectively live while cutting mutations by ~3 orders of
// magnitude at SOC volume.
const CH_ENRICH_INTERVAL_MS = Math.max(250, parseInt(process.env.CH_ENRICH_INTERVAL_MS ?? "5000", 10) || 5000);
const CH_ENRICH_BATCH = Math.max(1, parseInt(process.env.CH_ENRICH_BATCH ?? "500", 10) || 500);
const CH_ENRICH_MAX_PENDING = Math.max(CH_ENRICH_BATCH, parseInt(process.env.CH_ENRICH_MAX_PENDING ?? "20000", 10) || 20000);
// Consecutive failed flushes before a batch is abandoned. Bounds the re-queue:
// a transient ClickHouse blip is retried, a malformed query is not spun on for
// the life of the process.
const CH_ENRICH_MAX_RETRIES = Math.max(1, parseInt(process.env.CH_ENRICH_MAX_RETRIES ?? "5", 10) || 5);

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
  // Custom (non-core) fields extracted by tenant custom parsers — the parser's
  // own field names, mirrored from normalizedPayload.labels on the Node lane
  // and ParsedLog.Fields on the Go lane. Map column so ad-hoc ClickHouse SQL
  // can filter with custom_fields['key'] = 'value' at any scale.
  custom_fields?: Record<string, string>;
  // The normalized document (the ExNorm ECS tree) as JSON text; '' when the row
  // has none. The hot tier holds it as JSONB. Without it here a long-range
  // `where process.name = …` had nothing on this tier to evaluate against, so
  // the predicate was dropped and every historical row came back (2026-10-14).
  normalized_payload?: string;
}

export interface CHQueryOptions {
  tenantId: string;
  since?: Date;
  until?: Date;
  level?: string;
  source?: string;
  search?: string;
  // Bare search keywords, ANDed: each must occur somewhere in the row's text —
  // the columns, the normalized document or the raw record (keywordRowPredicate).
  // A SUPERSET of the keyword rule, which ignores key names: the caller
  // re-applies the exact rule to the rows that come back.
  keywords?: string[];
  // SELECT the raw record column too (JSON text), for that exact pass. Asked
  // for by keyword searches only; like the document it is outside the pivot
  // projections, which a keyword search cannot use in any case — its WHERE
  // already reads both documents.
  withRaw?: boolean;
  sourceIp?: string;
  // Destination IP. Held its own column since the table was created, but had no
  // predicate here — so `dst:X` could not be pushed to ClickHouse at all and the
  // row fan-out fetched an UNFILTERED newest-N page and dropped non-matches in
  // memory. Any dest-side hit older than that page silently did not exist.
  destIp?: string;
  limit?: number;
  offset?: number;
  orderBy?: "timestamp" | "ai_threat_score" | "level" | "source" | "source_ip";
  orderDir?: "ASC" | "DESC";
  /** Direction of the `id` tie-break; defaults to orderDir. The engine passes the display's (Q-R01). */
  idDir?: "ASC" | "DESC";
  // Equality predicates over the custom_fields Map column, ANDed. When present,
  // the custom_fields column is also SELECTed (rows carry `custom_fields`).
  // Deliberately NOT selected otherwise: the column is outside _PROJECTION_COLS,
  // so adding it unconditionally would break projection coverage and regress the
  // entity-pivot fast path — a query filtering on custom fields cannot use those
  // projections anyway.
  customFields?: Record<string, string>;
  // SELECT custom_fields even with no pushed equality (Q02): a residual
  // `np.labels.x contains y` / `!=` / `in` is decided in memory against the
  // map, and a row that came back without it could not be decided at all.
  withCustomFields?: boolean;
  // SELECT the normalized_payload column too; rows then carry
  // `normalized_payload` (JSON text, '' when the row has none). Asked for only
  // when the query has a document predicate or projects a document field: the
  // column is the widest after raw_line and, like custom_fields, outside
  // _PROJECTION_COLS.
  withNormalized?: boolean;
  // Compute the exact `total` alongside the rows. Default true (back-compat).
  // Set FALSE when the caller will discard it: the count is an UNBOUNDED scan of
  // the whole filtered range — with a `search` term it reads the entire message
  // column over that range — while the rows query stops early at LIMIT using the
  // (tenant_id, timestamp) primary key. It is by far the most expensive half of
  // this call, so paying for it and throwing the answer away is pure waste.
  withTotal?: boolean;
  // How the total is computed when it IS computed. "exact" (default, back-
  // compat) is the unbounded scan above. "bounded" applies `countBudget` and
  // returns `totalIsLowerBound` honestly — see the CHCountBudget notes. The
  // fan-out passes "bounded" for interactive searches; exports keep "exact".
  countMode?: "exact" | "bounded";
  countBudget?: CHCountBudget;
  // Entity push-downs (roadmap item 3). Exact equality on real, indexed
  // columns — see applyEntityPushdowns. Anything the caller does not push here
  // stays a residual filter it re-applies in memory.
  category?: string;
  action?: string;
  protocol?: string;
  user?: string;
  port?: number;
}

export interface CHCountOptions {
  tenantId: string;
  since?: Date;
  until?: Date;
  level?: string;
  source?: string;
  sourceIp?: string;
  destIp?: string;
  category?: string;
  action?: string;
  protocol?: string;
  user?: string;
  port?: number;
  search?: string;
  // Equality predicates over the custom_fields Map column (parser-defined
  // custom fields), ANDed: custom_fields['key'] = 'value'. Bounded and
  // key-shape-validated by applyCustomFieldConditions.
  customFields?: Record<string, string>;
}

// Custom-field equality pushdown, shared by queryLogs and buildCountWhere.
// Keys and values go over the wire as BOUND PARAMETERS (never interpolated);
// the key-shape check mirrors the parser engines' custom-field name rule and
// the count is bounded so a pathological caller can't build a mile-long WHERE.
const CH_CUSTOM_FIELD_KEY_RE = /^[A-Za-z][A-Za-z0-9_.-]{0,63}$/;
const CH_CUSTOM_FIELD_MAX_PREDICATES = 8;
function applyCustomFieldConditions(
  conditions: string[],
  params: Record<string, any>,
  customFields: Record<string, string> | undefined,
): number {
  if (!customFields) return 0;
  let i = 0;
  for (const [k, v] of Object.entries(customFields)) {
    if (i >= CH_CUSTOM_FIELD_MAX_PREDICATES) break;
    if (!CH_CUSTOM_FIELD_KEY_RE.test(k)) continue;
    // Case-INSENSITIVE equality, to match the hot tier: the PG path compares
    // np.* values with ILIKE (see buildCondition's np. branch in exqlEngine),
    // and the in-memory residual pass folds case too. A case-sensitive `=`
    // here would silently drop CH-tier matches the other tiers return. Keys
    // stay case-sensitive on every tier (PG's #>> path lookup is exact).
    conditions.push(`lowerUTF8(custom_fields[{cfk${i}:String}]) = {cfv${i}:String}`);
    params[`cfk${i}`] = k;
    params[`cfv${i}`] = String(v).toLowerCase();
    i++;
  }
  return i;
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

export interface CHDashboardAggregate {
  rows: Array<{ bucket: string; n: number }>;
  servedFrom: "rollup:source_hourly" | "rollup:eps_counters" | "base_table";
  /** True when the read carried `use_query_cache` (rollup reads only). */
  queryCache: boolean;
  /** The minute-floored window actually queried. */
  window: { since: string; until: string };
}

/**
 * Which store answers a dashboard aggregate, and how. Pure so the gate can
 * pin every branch without an engine; getDashboardAggregate applies it.
 */
export function planDashboardAggregate(
  groupBy: "source" | "level" | "hour" | "category",
  since: Date,
  until: Date,
  rollupsMaintained: boolean,
): { store: "source_hourly" | "eps_counters" | "base_table"; bucketExpr: string; timeCol: string; reason: string } {
  const base = (reason: string) => ({ store: "base_table" as const, bucketExpr: groupBy, timeCol: "timestamp", reason });
  if (!rollupsMaintained) return base("CH_ROLLUP_MVS=off — the rollup tables are not maintained");
  if (until.getTime() - since.getTime() < 3600_000) return base("window is shorter than an hour — hour buckets cannot resolve it");
  switch (groupBy) {
    case "source": return { store: "source_hourly", bucketExpr: "source", timeCol: "hour", reason: "source_hourly holds per-(hour, source) counts" };
    case "level":  return { store: "eps_counters", bucketExpr: "level", timeCol: "minute", reason: "eps_counters holds per-(minute, level) counts" };
    case "hour":   return { store: "eps_counters", bucketExpr: "toUnixTimestamp(toStartOfHour(minute))", timeCol: "minute", reason: "eps_counters minute buckets roll up to hours" };
    default:       return base("no rollup carries category");
  }
}

/** Hour buckets come back as epoch seconds (timezone-free) and are rendered ISO-8601 UTC; string buckets pass through. */
function formatDashboardBucket(groupBy: string, raw: unknown): string {
  if (groupBy === "hour") {
    const n = Number(raw);
    return Number.isFinite(n) ? new Date(n * 1000).toISOString() : String(raw ?? "");
  }
  return String(raw ?? "");
}

/**
 * Per-READ guards. These bound what a single query may cost the CLUSTER; the
 * client's `request_timeout` bounds only what it costs THIS process, and the
 * difference is the whole point.
 *
 * WHAT WENT WRONG WITHOUT THESE. `request_timeout: 30_000` aborts the HTTP
 * request on the Node side. ClickHouse does NOT stop executing when an HTTP
 * client walks away — it finishes the query and only then discovers nobody is
 * listening. So an analyst running a broad substring search over the full
 * retention horizon saw a timeout, retried, and retried again, and each attempt
 * left a full scan still grinding on the server. A handful of analysts doing
 * that at once is an unbounded pile of concurrent scans on the tier that holds
 * every log the company has: the SIEM stops answering during exactly the
 * incident it exists for.
 *
 * Each setting, and why this value:
 *   max_execution_time                 the server-side stop. Matched to the
 *                                      client timeout so a slow query fails
 *                                      once, deterministically, on both sides
 *                                      rather than being killed mid-flight by
 *                                      one and not the other.
 *   cancel_http_readonly_queries_on_client_close
 *                                      when the analyst closes the tab or the
 *                                      client aborts, stop the work. This is
 *                                      the setting that actually reclaims the
 *                                      CPU a retry storm would otherwise pin.
 *   max_memory_usage                   one query may not OOM the node. A SIEM
 *                                      GROUP BY over a high-cardinality column
 *                                      (source_ip, user) across 90 days is the
 *                                      realistic way to hit this.
 *   max_bytes_before_external_group_by spill that aggregation to disk instead
 *                                      of failing it. Half of max_memory_usage
 *                                      is the documented ratio: the merge phase
 *                                      needs headroom above the spill point.
 *
 * Applied to READS only. DDL, TTL reconciles, MATERIALIZE PROJECTION and
 * OPTIMIZE legitimately run for minutes and go through `command()`, which this
 * deliberately does not touch — a 30-second cap there would make maintenance
 * fail in a way that looks like corruption.
 */
const CH_READ_TIMEOUT_SECS = Math.max(1, parseInt(process.env.CH_MAX_EXECUTION_SECS ?? "30", 10) || 30);
const CH_MAX_QUERY_MEMORY = process.env.CH_MAX_QUERY_MEMORY_BYTES ?? "4000000000";
const CH_READ_SETTINGS: Record<string, string | number> = {
  max_execution_time: CH_READ_TIMEOUT_SECS,
  cancel_http_readonly_queries_on_client_close: 1,
  max_memory_usage: CH_MAX_QUERY_MEMORY,
  max_bytes_before_external_group_by: String(Math.floor(Number(CH_MAX_QUERY_MEMORY) / 2)),
};

// ── Bounded counts ───────────────────────────────────────────────────────────
//
// An exact `count()` over a filtered range is an unbounded scan of that range
// — with a `search` term it reads every message byte in the window — and its
// cost grows with retention, not with the page the analyst is looking at. Most
// consumers of the number do not need it exact: a results header can say
// "100,000+" (every major search product does), and a dashboard tile is a
// trend, not a ledger. Exports and reports DO need it exact, and keep it.
//
// Two bounds, both visible in the SQL the builder emits:
//   • a READ budget — `SETTINGS max_rows_to_read = N, read_overflow_mode =
//     'break'` stops the scan after ~N rows and returns what was counted so
//     far, which is by construction ≤ the true count;
//   • a MATCH cap — `SELECT count() FROM (… LIMIT cap+1)` stops as soon as
//     cap+1 matches exist, so the answer is either exact (≤ cap) or "cap+".
//
// The answer is reported with `isLowerBound`, and that flag is decided
// conservatively: it is TRUE whenever the match cap was exceeded, whenever the
// read budget was reached, and whenever the engine did not say how many rows
// it read (no X-ClickHouse-Summary). A bounded count is therefore never
// presented as exact unless the engine's own accounting says the scan ran to
// completion under budget. Never a fake exact number.
export interface CHCountBudget {
  /** Rows the scan may read before it breaks (SETTINGS max_rows_to_read). */
  maxRowsToRead: number;
  /** Matches after which the answer is reported as "cap+" (LIMIT cap+1). */
  matchCap?: number;
}
export interface CHBoundedCount {
  total: number;
  /** True when `total` is a floor, not the count. */
  isLowerBound: boolean;
  /** Rows the engine reported reading, or null when it did not report. */
  rowsRead: number | null;
}

/** The SETTINGS clause that bounds a count's scan. Exported so the gate can pin its exact shape. */
export function boundedCountSettingsClause(maxRowsToRead: number): string {
  const n = Math.max(1, Math.floor(Number(maxRowsToRead) || 1));
  return `SETTINGS max_rows_to_read = ${n}, read_overflow_mode = 'break'`;
}

/**
 * `read_rows` from an X-ClickHouse-Summary response header, or null when the
 * header is absent or unparseable. With `wait_end_of_query = 1` the summary is
 * final (the server buffers the — one-row — result before sending headers).
 */
export function readRowsFromSummary(headers: unknown): number | null {
  if (!headers || typeof headers !== "object") return null;
  const raw = (headers as Record<string, unknown>)["x-clickhouse-summary"] ?? (headers as Record<string, unknown>)["X-ClickHouse-Summary"];
  const text = Array.isArray(raw) ? raw[0] : raw;
  if (typeof text !== "string" || !text) return null;
  try {
    const parsed = JSON.parse(text);
    const n = Number(parsed?.read_rows);
    return Number.isFinite(n) && n >= 0 ? n : null;
  } catch {
    return null;
  }
}

/** Decide the bounded-count verdict from what the engine returned. Pure; exported for the gate. */
export function resolveBoundedCount(matched: number, budget: CHCountBudget, rowsRead: number | null): CHBoundedCount {
  const cap = budget.matchCap != null && budget.matchCap > 0 ? Math.floor(budget.matchCap) : null;
  const capExceeded = cap != null && matched > cap;
  const readBudgetHit = rowsRead === null || rowsRead >= Math.max(1, Math.floor(budget.maxRowsToRead));
  return {
    total: capExceeded ? cap! : matched,
    isLowerBound: capExceeded || readBudgetHit,
    rowsRead,
  };
}

// ── Dashboard query cache ────────────────────────────────────────────────────
//
// Dashboards issue the same tenant-scoped aggregate on a refresh interval, from
// every open tab. ClickHouse's query cache answers a repeat without re-reading
// the rollup. Bounded TTL (clamped to 10 minutes; 0 disables), and applied ONLY
// to the dashboard aggregate readers below — never to queryLogs/countTotal/
// countBy, the ad-hoc analyst search path, where a stale answer is a wrong one.
//
// Tenant keying: the cache key is the query AST after parameter substitution,
// so two tenants' otherwise-identical queries are distinct entries (verified on
// a live engine in tools/verify-clickhouse.ts). The time bounds are floored to
// the minute by the caller so repeats within a minute share an entry.
//
// The cached queries must be deterministic: `query_cache_nondeterministic_
// function_handling` defaults to `throw`, so a `now()` inside a cached query is
// an ERROR, not a stale answer. getEPS keeps now() and therefore does not cache.
//
// Requires a server with the query cache (ClickHouse ≥ 23.1). A server whose
// cache is sized to 0 (chdb's embedded engine reports query_cache.max_size_in_
// bytes = 0) accepts the setting and simply never stores — harmless. A server
// that rejects the setting outright fails the rollup read, which falls back to
// the plain base-table query.
export const CH_QUERY_CACHE_TTL_SECS = Math.min(600, Math.max(0, parseInt(process.env.CH_QUERY_CACHE_TTL_SECS ?? "30", 10) || 0));
export function dashboardQueryCacheClause(ttlSecs: number = CH_QUERY_CACHE_TTL_SECS): string {
  const t = Math.min(600, Math.max(0, Math.floor(Number(ttlSecs) || 0)));
  return t > 0 ? `SETTINGS use_query_cache = 1, query_cache_ttl = ${t}` : "";
}

/** EXQL_CH_PRIMARY: ClickHouse is the primary event tier (PG is a hot buffer). Same switch exqlEngine reads. */
export function chPrimaryEnabled(): boolean {
  return /^(1|on|true)$/i.test(process.env.EXQL_CH_PRIMARY ?? "");
}

// Equality push-downs shared by the row path (queryLogs) and the count path
// (buildCountWhere). Every one of these is a real, indexed column, so a filter
// applied HERE prunes parts and granules; applied in Node after the transfer it
// only shrinks what the analyst sees, after the network and the merge layer
// have already paid for every non-matching row. Exact equality on purpose: the
// hot tier compiles `field = value` to an exact `=` too (exqlEngine
// buildCondition), and the existing level/source/source_ip push-downs are exact
// — the tiers must agree. `port` is validated to a UInt16 or not pushed.
export interface CHEntityPushdowns {
  destIp?: string;
  category?: string;
  action?: string;
  protocol?: string;
  user?: string;
  port?: number;
}
export function isPushablePort(v: unknown): v is number {
  return typeof v === "number" && Number.isInteger(v) && v >= 0 && v <= 65535;
}
function applyEntityPushdowns(conditions: string[], params: Record<string, any>, o: CHEntityPushdowns): void {
  if (o.destIp)   { conditions.push("dest_ip = {destIp:String}");     params.destIp = o.destIp; }
  if (o.category) { conditions.push("category = {category:String}"); params.category = o.category; }
  if (o.action)   { conditions.push("action = {action:String}");     params.action = o.action; }
  if (o.protocol) { conditions.push("protocol = {protocol:String}"); params.protocol = o.protocol; }
  if (o.user)     { conditions.push("user = {user:String}");         params.user = o.user; }
  if (isPushablePort(o.port)) { conditions.push("port = {port:UInt16}"); params.port = o.port; }
}

class ClickHouseService {
  private client: ClickHouseClient | null = null;
  private enabled = false;

  /**
   * Every read goes through here so the guards above cannot be forgotten at a
   * call site. A future `this.client.query(...)` added directly would silently
   * be unguarded, which is why tests/clickhouse-guardrails.test.ts asserts that
   * no such call exists outside this wrapper.
   */
  private read(args: Parameters<ClickHouseClient["query"]>[0]) {
    return this.client!.query({
      ...args,
      clickhouse_settings: { ...CH_READ_SETTINGS, ...(args.clickhouse_settings ?? {}) } as any,
    });
  }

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
          // Opt async inserts INTO the block-hash dedup mechanism, so a retry
          // after a timeout or a dropped connection does not store the same
          // block twice. Plain MergeTree has no key to collapse a duplicate, so
          // it is permanent and silently inflates every count an analyst sees.
          //
          // THIS SESSION SETTING IS NOT SUFFICIENT ON ITS OWN, and an earlier
          // version of this comment claimed it was. Dedup needs somewhere to
          // remember block hashes: ReplicatedMergeTree keeps one in Keeper
          // (replicated_deduplication_window), and a NON-replicated MergeTree
          // keeps one only when the TABLE setting
          // non_replicated_deduplication_window is non-zero — it defaults to 0,
          // meaning no dedup log is instantiated at all and no session setting
          // can change that. The DDL now sets it for the single-node engine
          // (see _chDedupSetting), so this line does what it says in both
          // postures rather than only under CH_REPLICATED.
          async_insert_deduplicate: 1,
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

  /**
   * `opts.dedupToken` (roadmap item 8): an explicit `insert_deduplication_token`
   * for the block. Without it, a retried insert is deduplicated only when its
   * block is BYTE-IDENTICAL to the first attempt — and the batch writer's retry
   * path re-queues rows at the head of a lane that has kept filling, so the
   * retry is a different block and the engine stores both. With the token, the
   * engine deduplicates on the token alone: a retry of the same batch is a
   * no-op regardless of row order or of what else shares the block, on plain
   * MergeTree (non_replicated_deduplication_window, set in the DDL) and on
   * ReplicatedMergeTree alike. Verified live on the synchronous insert path
   * (tools/verify-clickhouse.ts); the async-insert path carries the token per
   * entry (async_insert_deduplicate is already on), which is by reading.
   */
  async insertLogs(logs: CHSecurityLog[], opts?: { dedupToken?: string }): Promise<void> {
    if (!this.client || !logs.length) return;
    try {
      await this.client.insert({
        table: "security_logs",
        ...(opts?.dedupToken ? { clickhouse_settings: { insert_deduplication_token: opts.dedupToken } as any } : {}),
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
          custom_fields:      l.custom_fields || {},
          normalized_payload: l.normalized_payload || "",
        })),
        format: "JSONEachRow",
      });
    } catch (err: any) {
      chLog.error(`ClickHouse insert failed: ${err?.message ?? String(err)}`, { stack: err?.stack });
      throw err;
    }
  }

  async queryLogs(opts: CHQueryOptions): Promise<{ rows: any[]; total: number; totalIsLowerBound: boolean }> {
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
    // dest_ip, category, action, protocol, user, port — the row path used to
    // push only level/source/sourceIp/search and re-apply everything else in
    // Node after the transfer, so `action:denied last 60d` fetched an UNFILTERED
    // newest-N page and dropped the non-matches in memory: any denied event
    // older than that page silently did not exist, and the merge layer had to
    // over-fetch to compensate. Every one of these is a real, indexed column.
    applyEntityPushdowns(conditions, params, opts);
    const cfPredicates = applyCustomFieldConditions(conditions, params, opts.customFields);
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
      const mc = messageContainsPredicate(opts.search);
      conditions.push(mc.sql);
      params.search = mc.param;
    }
    (opts.keywords ?? []).forEach((term, i) => {
      const kp = keywordRowPredicate(term, `kw${i}`);
      if (kp) { conditions.push(kp.sql); params[`kw${i}`] = kp.param; }
    });

    const where = conditions.join(" AND ");
    const limit = Math.min(opts.limit || 100, 10_000);
    const offset = opts.offset || 0;
    const SAFE_COLS = new Set(["timestamp", "ai_threat_score", "level", "source", "source_ip"]);
    const orderBy = SAFE_COLS.has(opts.orderBy ?? "") ? opts.orderBy! : "timestamp";
    const orderDir = opts.orderDir === "ASC" ? "ASC" : "DESC";
    const idDir = opts.idDir === "ASC" || opts.idDir === "DESC" ? opts.idDir : orderDir;

    // The count is opt-out (see CHQueryOptions.withTotal). When the caller has
    // residual filters this client cannot express, it recomputes the total from
    // the materialized rows anyway and discards `total` — so issuing the scan is
    // work with no consumer. `total: -1` marks "not computed" so a future caller
    // can't mistake a skipped count for a genuine zero.
    const wantTotal = opts.withTotal !== false;
    // Bounded mode: a match cap ("cap+") inside the subquery and a read budget
    // on the scan. The verdict (exact vs lower bound) is resolved from what the
    // engine reports having read — see resolveBoundedCount.
    const bounded = wantTotal && opts.countMode === "bounded";
    const budget: CHCountBudget = {
      maxRowsToRead: Math.max(1, Math.floor(opts.countBudget?.maxRowsToRead ?? 10_000_000)),
      matchCap: opts.countBudget?.matchCap != null ? Math.max(1, Math.floor(opts.countBudget.matchCap)) : 100_000,
    };
    const [rowsResult, countResult] = await Promise.all([
      this.read({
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
                 ai_mitre_technique, ai_confidence, ai_action${cfPredicates > 0 || opts.withCustomFields ? ", custom_fields" : ""}${opts.withNormalized ? ", normalized_payload" : ""}${opts.withRaw ? ", raw_line" : ""}
          FROM security_logs
          WHERE ${where}
          ORDER BY ${orderBy} ${orderDir}, id ${idDir}
          LIMIT {limit:UInt32} OFFSET {offset:UInt32}
        `,
        query_params: { ...params, limit, offset },
        format: "JSONEachRow",
      }),
      // main's wantTotal gate (skip the count entirely when the caller discards
      // it) AND the read guard wrapper: the cheapest count is the one never
      // issued, and the ones still issued must not be able to outlive the
      // client that asked for them.
      wantTotal
        ? (bounded
            ? this.read({
                // Match cap inside the subquery (stops at cap+1 matches), read
                // budget on the whole statement (stops the scan at ~N rows).
                query: `SELECT count() AS total FROM (SELECT 1 FROM security_logs WHERE ${where} LIMIT ${budget.matchCap! + 1}) ${boundedCountSettingsClause(budget.maxRowsToRead)}`,
                query_params: params,
                format: "JSONEachRow",
                // Buffer the (one-row) result so X-ClickHouse-Summary is final.
                clickhouse_settings: { wait_end_of_query: 1 } as any,
              })
            : this.read({
                query: `SELECT count() AS total FROM security_logs WHERE ${where}`,
                query_params: params,
                format: "JSONEachRow",
              }))
        : Promise.resolve(null),    ]);

    const rawRows = (await rowsResult.json<any>()) as any[];
    // Materialize the epoch-ms column back into an ISO-8601 UTC `timestamp` so
    // callers (ExQL merge, UI) keep the field name/shape they've always had.
    const rows = rawRows.map((r: any) => {
      const { timestamp_ms, ...rest } = r;
      return { ...rest, timestamp: new Date(Number(timestamp_ms)).toISOString() };
    });
    let total = -1;
    let totalIsLowerBound = false;
    if (countResult) {
      const countRows = await countResult.json<{ total: string }>();
      const matched = parseInt((countRows as any)[0]?.total || "0");
      if (bounded) {
        const verdict = resolveBoundedCount(matched, budget, readRowsFromSummary((countResult as any).response_headers));
        total = verdict.total;
        totalIsLowerBound = verdict.isLowerBound;
      } else {
        total = matched;
      }
    }

    return { rows, total, totalIsLowerBound };
  }

  async getTimeSeries(tenantId: string, since: Date, until: Date): Promise<CHTimeSeriesPoint[]> {
    if (!this.client) throw new Error("ClickHouse not enabled");
    // Bounds go over the wire as full ISO-8601 UTC strings parsed with
    // parseDateTimeBestEffort, and `minute` comes back as epoch seconds — the
    // previous naive "YYYY-MM-DD hh:mm" strings (both directions) were
    // interpreted in the SERVER's timezone on the way in and the NODE
    // process's timezone on the way out (`new Date("2026-07-22 04:00:00")`),
    // skewing the whole series unless every host ran UTC.
    const result = await this.read({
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
    const result = await this.read({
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

  /**
   * Events per second for the trailing window, served from the eps_counters
   * rollup (roadmap item 2) — the SummingMergeTree already holds exactly this
   * number, pre-aggregated per minute, and reading it touches a handful of rows
   * where the base-table count touched every row of the trailing minute.
   *
   * The rollup is per-MINUTE, so the trailing window is widened to the start of
   * the minute containing now-60s (between 60 and 119 s of data) and the count
   * is divided by the seconds actually covered — an honest average over the
   * window read, never a count divided by a window it did not cover.
   *
   * Falls back to the base table when the rollup is not maintained
   * (CH_ROLLUP_MVS=off drops the view, so the table is stale) or the read
   * fails (table missing on an install that predates it). `now()` keeps this
   * query out of the query cache on purpose — see dashboardQueryCacheClause.
   */
  async getEPS(tenantId: string): Promise<number> {
    return (await this.getEPSDetailed(tenantId)).eps;
  }

  async getEPSDetailed(tenantId: string): Promise<{ eps: number; servedFrom: "rollup:eps_counters" | "base_table" }> {
    if (!this.client) throw new Error("ClickHouse not enabled");
    if (_CH_ROLLUP_MVS) {
      try {
        const result = await this.read({
          query: `
            SELECT sum(count) AS n,
                   toUnixTimestamp(now()) - toUnixTimestamp(toStartOfMinute(now() - INTERVAL 60 SECOND)) AS secs
            FROM eps_counters
            WHERE tenant_id = {tenantId:String}
              AND minute >= toStartOfMinute(now() - INTERVAL 60 SECOND)
          `,
          query_params: { tenantId },
          format: "JSONEachRow",
        });
        const rows = (await result.json<any>()) as any[];
        const n = Number(rows[0]?.n ?? 0);
        const secs = Math.max(1, Number(rows[0]?.secs ?? 60));
        return { eps: n / secs, servedFrom: "rollup:eps_counters" };
      } catch (err: any) {
        chLog.warn(`getEPS: eps_counters read failed, falling back to the base table: ${err?.message ?? String(err)}`);
      }
    }
    const result = await this.read({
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
    return { eps: parseFloat(rows[0]?.eps || "0"), servedFrom: "base_table" };
  }

  /**
   * Dashboard aggregate — "top sources", "volume by level", "events over time"
   * — served from the rollups when they can answer it (roadmap item 2), with
   * the query cache on the rollup read (item 9).
   *
   * Which store answers is decided by planDashboardAggregate (pure, tested):
   *   • the rollups are not maintained (CH_ROLLUP_MVS=off)  → base table
   *   • the window is shorter than an hour                    → base table
   *     (hour buckets cannot resolve it; a sub-hour tile is a live view, not a
   *     rollup question)
   *   • groupBy category                                      → base table
   *     (no rollup carries category)
   *   • source → source_hourly; level / hour → eps_counters
   *
   * threat_hourly is deliberately NOT read: its view is dropped because AI
   * enrichment lands by mutation after insert and mutations do not fire
   * materialized views, so the table can only ever hold unenriched rows. Threat
   * summaries stay on the base table (getThreatSummary).
   *
   * Window bounds are floored to the minute so the dashboard's every-60-s
   * refresh — from every open tab and every metric card — shares one cache
   * entry, keyed per tenant by the substituted parameter. A rollup read that
   * fails (missing table on an old install, a server that rejects the cache
   * setting) falls back to the plain base-table query rather than erroring.
   */
  async getDashboardAggregate(opts: {
    tenantId: string;
    groupBy: "source" | "level" | "hour" | "category";
    since: Date;
    until?: Date;
    limit?: number;
  }): Promise<CHDashboardAggregate> {
    if (!this.client) throw new Error("ClickHouse not enabled");
    const until = opts.until ?? new Date();
    // Floor to the minute for cache sharing (see above).
    const sinceIso = new Date(Math.floor(opts.since.getTime() / 60_000) * 60_000).toISOString();
    const untilIso = new Date(Math.floor(until.getTime() / 60_000) * 60_000).toISOString();
    const lim = Math.min(Math.max(opts.limit ?? 50, 1), 500);
    const plan = planDashboardAggregate(opts.groupBy, opts.since, until, _CH_ROLLUP_MVS);
    const params = { tenantId: opts.tenantId, since: sinceIso, until: untilIso };
    const orderBy = opts.groupBy === "hour" ? "bucket ASC" : "n DESC";

    if (plan.store !== "base_table") {
      const cache = dashboardQueryCacheClause();
      try {
        const r = await this.read({
          query: `
            SELECT ${plan.bucketExpr} AS bucket, sum(count) AS n
            FROM ${plan.store}
            WHERE tenant_id = {tenantId:String}
              AND ${plan.timeCol} >= parseDateTimeBestEffort({since:String})
              AND ${plan.timeCol} < parseDateTimeBestEffort({until:String})
            GROUP BY bucket
            ORDER BY ${orderBy}
            LIMIT ${lim}
            ${cache}
          `,
          query_params: params,
          format: "JSONEachRow",
        });
        const rows = (await r.json<any>()) as any[];
        return {
          rows: rows.map((x) => ({ bucket: formatDashboardBucket(opts.groupBy, x.bucket), n: Number(x.n ?? 0) })),
          servedFrom: `rollup:${plan.store}` as CHDashboardAggregate["servedFrom"],
          queryCache: cache.length > 0,
          window: { since: sinceIso, until: untilIso },
        };
      } catch (err: any) {
        chLog.warn(`dashboard aggregate: ${plan.store} read failed, falling back to the base table: ${err?.message ?? String(err)}`);
      }
    }

    const baseBucket = opts.groupBy === "hour" ? "toUnixTimestamp(toStartOfHour(timestamp))" : opts.groupBy;
    const r = await this.read({
      query: `
        SELECT ${baseBucket} AS bucket, count() AS n
        FROM security_logs
        WHERE tenant_id = {tenantId:String}
          AND timestamp >= parseDateTime64BestEffort({since:String}, 3)
          AND timestamp < parseDateTime64BestEffort({until:String}, 3)
        GROUP BY bucket
        ORDER BY ${orderBy}
        LIMIT ${lim}
      `,
      query_params: params,
      format: "JSONEachRow",
    });
    const rows = (await r.json<any>()) as any[];
    return {
      rows: rows.map((x) => ({ bucket: formatDashboardBucket(opts.groupBy, x.bucket), n: Number(x.n ?? 0) })),
      servedFrom: "base_table",
      queryCache: false,
      window: { since: sinceIso, until: untilIso },
    };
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
    // dest_ip / category / action / protocol / user / port — the same set the
    // row path pushes, so a count and the rows it accompanies filter identically.
    applyEntityPushdowns(conditions, params, opts);
    if (opts.search)   { const mc = messageContainsPredicate(opts.search); conditions.push(mc.sql); params.search = mc.param; }
    applyCustomFieldConditions(conditions, params, opts.customFields);
    return { where: conditions.join(" AND "), params };
  }

  /**
   * Run a count-shaped read with the summary header finalized, returning the
   * parsed rows and how many rows the engine reports having read (null when it
   * did not say — the verdict then stays a lower bound, see resolveBoundedCount).
   */
  private async boundedRead(query: string, params: Record<string, any>): Promise<{ rows: any[]; rowsRead: number | null }> {
    const r = await this.read({
      query, query_params: params, format: "JSONEachRow",
      clickhouse_settings: { wait_end_of_query: 1 } as any,
    });
    const rows = (await r.json<any>()) as any[];
    return { rows, rowsRead: readRowsFromSummary((r as any).response_headers) };
  }

  /**
   * Bounded total over the tier (roadmap item 1). `countTotal` above stays the
   * exact, unbounded scan for the callers that are load-bearing on exactness
   * — exports, reports, the ingest soak's integrity accounting. Everything
   * interactive goes through here and gets "N+" with the flag to say so.
   */
  async countTotalBounded(opts: CHCountOptions, budget: CHCountBudget): Promise<CHBoundedCount> {
    if (!this.client) throw new Error("ClickHouse not enabled");
    const { where, params } = this.buildCountWhere(opts);
    const cap = budget.matchCap != null && budget.matchCap > 0 ? Math.floor(budget.matchCap) : null;
    const inner = cap != null ? `(SELECT 1 FROM security_logs WHERE ${where} LIMIT ${cap + 1})` : `security_logs WHERE ${where}`;
    const { rows, rowsRead } = await this.boundedRead(
      `SELECT count() AS cnt FROM ${inner} ${boundedCountSettingsClause(budget.maxRowsToRead)}`, params,
    );
    return resolveBoundedCount(Number(rows[0]?.cnt ?? 0), budget, rowsRead);
  }

  /**
   * Bounded per-group counts. When the read budget breaks the scan, EVERY
   * group's count is a floor and groups below the cut may be missing entirely
   * — `isLowerBound` covers both, and the caller must say so rather than strip
   * its coverage warning. Same allowlisted group columns as countBy.
   */
  async countByBounded(
    opts: CHCountOptions & { groupColumn: string; limit?: number },
    budget: CHCountBudget,
  ): Promise<{ rows: Array<{ grp: string; cnt: number }>; isLowerBound: boolean; rowsRead: number | null }> {
    if (!this.client) throw new Error("ClickHouse not enabled");
    if (!CH_GROUP_COLS.has(opts.groupColumn)) throw new Error(`bad group column: ${opts.groupColumn}`);
    const { where, params } = this.buildCountWhere(opts);
    const lim = Math.min(Math.max(opts.limit ?? 1000, 1), 100_000);
    const { rows, rowsRead } = await this.boundedRead(
      `SELECT ${opts.groupColumn} AS grp, count() AS cnt FROM security_logs WHERE ${where} GROUP BY grp ORDER BY cnt DESC LIMIT ${lim} ${boundedCountSettingsClause(budget.maxRowsToRead)}`,
      params,
    );
    const verdict = resolveBoundedCount(0, { maxRowsToRead: budget.maxRowsToRead }, rowsRead);
    return { rows: rows.map((x) => ({ grp: String(x.grp ?? ""), cnt: Number(x.cnt) })), isLowerBound: verdict.isLowerBound, rowsRead };
  }

  /** Total row count over the tier for a filtered range. */
  async countTotal(opts: CHCountOptions): Promise<number> {
    if (!this.client) throw new Error("ClickHouse not enabled");
    const { where, params } = this.buildCountWhere(opts);
    const r = await this.read({
      query: `SELECT count() AS cnt FROM security_logs WHERE ${where}`,
      query_params: params, format: "JSONEachRow",
    });
    const rows = (await r.json<any>()) as any[];
    return Number(rows[0]?.cnt ?? 0);
  }

  /**
   * Exact distinct-id count over the tier. Exists for integrity accounting
   * (the ingest soak's duplicate check): `count()` alone cannot distinguish a
   * run that lost one event and duplicated another from a clean one.
   */
  async countDistinctIds(opts: CHCountOptions): Promise<number> {
    if (!this.client) throw new Error("ClickHouse not enabled");
    const { where, params } = this.buildCountWhere(opts);
    const r = await this.read({
      query: `SELECT uniqExact(id) AS d FROM security_logs WHERE ${where}`,
      query_params: params, format: "JSONEachRow",
    });
    const rows = (await r.json<any>()) as any[];
    return Number(rows[0]?.d ?? 0);
  }

  /** Per-group counts over the tier. `groupColumn` MUST be an allowlisted CH column. */
  async countBy(opts: CHCountOptions & { groupColumn: string; limit?: number }): Promise<Array<{ grp: string; cnt: number }>> {
    if (!this.client) throw new Error("ClickHouse not enabled");
    if (!CH_GROUP_COLS.has(opts.groupColumn)) throw new Error(`bad group column: ${opts.groupColumn}`);
    const { where, params } = this.buildCountWhere(opts);
    const lim = Math.min(Math.max(opts.limit ?? 1000, 1), 100_000);
    const r = await this.read({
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
    const result = await this.read({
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

  /**
   * Queue an AI enrichment instead of mutating immediately.
   *
   * WHY THIS EXISTS. `updateAIEnrichment` is an `ALTER TABLE … UPDATE`, which in
   * ClickHouse is a MUTATION, not an UPDATE: it rewrites every part that could
   * contain a matching row. `id` is not in the sort key, so no part can be
   * pruned — each call rewrites the WHOLE TABLE in the background, and mutations
   * for one table execute serially through a queue.
   *
   * The classifier called it with a ONE-ELEMENT array per classified event
   * (aiStreamClassifier, gated at threatScore >= 0.5). So every interesting
   * event scheduled a full-table rewrite. That is survivable on a demo table and
   * fatal at SIEM volume: the mutation queue grows without bound, merges starve
   * behind it, disk I/O saturates, and ingest backs up — and the rate of
   * "interesting" events peaks during an incident, which is exactly when the
   * SIEM must not fall over.
   *
   * Coalescing turns N mutations into ONE per flush window. At 200 classified
   * events/second that is 1000 full-table rewrites per 5s window before, and 1
   * after. The mutation is still not free, which is why the window is
   * configurable and the batch is capped.
   *
   * A LATENT RACE IS FIXED TOO. Keying pending work by id means a re-classified
   * event (provisional then authoritative) collapses to its LAST value before
   * being written. Previously those were two independent mutations whose
   * completion order ClickHouse does not guarantee, so a stale provisional score
   * could land after the authoritative correction and stick.
   */
  private pendingEnrichment = new Map<string, { tenantId?: string; e: AIEnrichment }>();
  private enrichmentTimer: NodeJS.Timeout | null = null;
  /** Consecutive failed flushes. Bounds the re-queue retry so a PERMANENT
   *  failure cannot spin forever on the same batch. */
  private enrichConsecutiveFailures = 0;
  /** Verdicts abandoned after the retry budget, and verdicts dropped by the
   *  queue cap. Both are real losses and must be countable, not just logged. */
  private enrichLostVerdicts = 0;
  private enrichSubmitted = 0;

  /** Enrichment queue health, for the metrics endpoint and for tests. */
  get enrichmentStats(): { pending: number; submitted: number; lost: number; consecutiveFailures: number } {
    return {
      pending: this.pendingEnrichment.size,
      submitted: this.enrichSubmitted,
      lost: this.enrichLostVerdicts,
      consecutiveFailures: this.enrichConsecutiveFailures,
    };
  }

  queueAIEnrichment(id: string, enrichment: AIEnrichment, tenantId?: string): void {
    if (!this.client || !id) return;
    // Bounded: a classifier storm must cost memory in a way that is capped and
    // observable, never unbounded. Dropping the OLDEST keeps the freshest
    // verdicts, which are the ones an analyst is about to look at.
    if (this.pendingEnrichment.size >= CH_ENRICH_MAX_PENDING && !this.pendingEnrichment.has(id)) {
      const oldest = this.pendingEnrichment.keys().next();
      if (!oldest.done) this.pendingEnrichment.delete(oldest.value);
      this.enrichLostVerdicts++;
      chLog.warn(`AI enrichment queue full (${CH_ENRICH_MAX_PENDING}) — dropped the oldest pending verdict`);
    }
    this.pendingEnrichment.set(id, { tenantId, e: enrichment });

    if (this.pendingEnrichment.size >= CH_ENRICH_BATCH) { void this.flushEnrichment(); return; }
    if (!this.enrichmentTimer) {
      this.enrichmentTimer = setTimeout(() => { void this.flushEnrichment(); }, CH_ENRICH_INTERVAL_MS);
      this.enrichmentTimer.unref?.();
    }
  }

  /**
   * Apply every queued enrichment in ONE mutation per tenant.
   *
   * Per-tenant because the WHERE carries `tenant_id`, which keeps the
   * defense-in-depth scoping the single-row path had: a mutation must never be
   * able to touch another tenant's row even if an id somehow collided.
   *
   * Each column is written with a multiIf over the batch's ids, falling back to
   * the column's CURRENT value so a row that is in the id list but somehow not
   * in this batch's map is left untouched rather than blanked.
   */
  async flushEnrichment(): Promise<number> {
    if (this.enrichmentTimer) { clearTimeout(this.enrichmentTimer); this.enrichmentTimer = null; }
    if (!this.client || this.pendingEnrichment.size === 0) return 0;

    const batch = [...this.pendingEnrichment.entries()];
    this.pendingEnrichment.clear();

    const byTenant = new Map<string, Array<[string, { tenantId?: string; e: AIEnrichment }]>>();
    for (const entry of batch) {
      const key = entry[1].tenantId ?? "";
      const list = byTenant.get(key) ?? [];
      list.push(entry);
      byTenant.set(key, list);
    }

    let submitted = 0;
    let anySucceeded = false;
    const failedEntries: Array<[string, { tenantId?: string; e: AIEnrichment }]> = [];
    for (const [tenantId, entries] of byTenant) {
      const valid = entries.filter(([id]) => UUID_RE.test(id));
      if (!valid.length) continue;
      const ids = valid.map(([id]) => id);
      const params: Record<string, any> = { ids };
      // multiIf(id = {i0:String}, {v0:…}, id = {i1:String}, {v1:…}, …, <column>)
      const branch = (col: string, pick: (e: AIEnrichment) => string | number, type: string) => {
        const parts: string[] = [];
        valid.forEach(([id, { e }], i) => {
          params[`i${i}`] = id;
          params[`${col}${i}`] = pick(e);
          parts.push(`id = {i${i}:String}, {${col}${i}:${type}}`);
        });
        return `multiIf(${parts.join(", ")}, ${col})`;
      };
      const setClause = [
        `ai_threat_score    = ${branch("ai_threat_score", (e) => e.ai_threat_score, "Float32")}`,
        `ai_category        = ${branch("ai_category", (e) => e.ai_category, "String")}`,
        `ai_mitre_technique = ${branch("ai_mitre_technique", (e) => e.ai_mitre_technique, "String")}`,
        `ai_confidence      = ${branch("ai_confidence", (e) => e.ai_confidence, "Float32")}`,
        `ai_action          = ${branch("ai_action", (e) => e.ai_action, "String")}`,
      ].join(",\n          ");

      const tenantPredicate = tenantId ? " AND tenant_id = {tenantId:String}" : "";
      if (tenantId) params.tenantId = tenantId;
      try {
        await this.client.command({
          query: `ALTER TABLE security_logs UPDATE\n          ${setClause}\n        WHERE id IN {ids:Array(String)}${tenantPredicate}`,
          query_params: params,
        });
        // SUBMITTED, not applied. ALTER … UPDATE is a ClickHouse mutation and
        // command() returns on acceptance; whether it RAN is answered by
        // getMutationHealth(), which the retention cycle already reads. The
        // previous name claimed more than the call establishes.
        submitted += ids.length;
        anySucceeded = true;
      } catch (err: any) {
        failedEntries.push(...valid);
        chLog.error(`AI enrichment batch failed for ${ids.length} rows: ${err?.message ?? String(err)}`);
      }
    }

    // Put failures back rather than dropping them.
    //
    // The queue was cleared at the top of this method, so a throw used to
    // DESTROY the classifier's verdicts: no retry, no counter, and the affected
    // rows keep ai_category='' forever — which also means getThreatSummary,
    // which aggregates the base table, silently under-reports threats from then
    // on. Everywhere else in this codebase a transient write failure is retried
    // or spooled; this path alone discarded the data.
    //
    // Re-queueing is bounded on both axes: the queue cap still applies (oldest
    // out, counted), and a batch that fails CH_ENRICH_MAX_RETRIES times in a row
    // is abandoned LOUDLY rather than spun on forever — a malformed query would
    // otherwise retry every interval for the life of the process.
    if (failedEntries.length > 0) {
      this.enrichConsecutiveFailures = anySucceeded ? 0 : this.enrichConsecutiveFailures + 1;
      if (this.enrichConsecutiveFailures >= CH_ENRICH_MAX_RETRIES) {
        this.enrichLostVerdicts += failedEntries.length;
        chLog.error(
          `AI enrichment: ABANDONING ${failedEntries.length} verdict(s) after ${this.enrichConsecutiveFailures} ` +
          `consecutive failed flushes. Those rows keep ai_category='' and will be under-counted by every ` +
          `threat summary. This is data loss, not a delay.`,
        );
        this.enrichConsecutiveFailures = 0;
      } else {
        for (const [id, v] of failedEntries) {
          if (this.pendingEnrichment.size >= CH_ENRICH_MAX_PENDING && !this.pendingEnrichment.has(id)) {
            this.enrichLostVerdicts++;
            continue;
          }
          // Do not clobber a NEWER verdict that arrived while this flush ran.
          if (!this.pendingEnrichment.has(id)) this.pendingEnrichment.set(id, v);
        }
        if (this.pendingEnrichment.size > 0 && !this.enrichmentTimer) {
          this.enrichmentTimer = setTimeout(() => { void this.flushEnrichment(); }, CH_ENRICH_INTERVAL_MS);
          this.enrichmentTimer.unref?.();
        }
      }
    } else {
      this.enrichConsecutiveFailures = 0;
    }

    this.enrichSubmitted += submitted;
    return submitted;
  }

  /**
   * Raise the raw-log horizon and push the new TTL to the live table.
   *
   * Raise-only: a request to SHORTEN is refused, because this TTL is the safety
   * net beneath per-tenant deletion and shortening it destroys rows that the
   * tenant's own policy (or a legal hold) says to keep. Lowering the horizon
   * stays an explicit operator act through CH_RAW_TTL_DAYS.
   */
  async setRawRetentionDays(days: number): Promise<boolean> {
    const want = Math.floor(Number(days));
    if (!Number.isFinite(want) || want <= 0) return false;
    if (want <= _chEffectiveTtlDays) return false;
    _chEffectiveTtlDays = want;
    if (!this.client) return true;
    try {
      await this.client.command({
        query: `ALTER TABLE security_logs MODIFY ${_chTtlClause()} SETTINGS materialize_ttl_after_modify = 0`,
      });
      chLog.info(`security_logs raw horizon raised to ${want} days`);
      return true;
    } catch (err: any) {
      chLog.error(`raw horizon MODIFY TTL failed (${want}d): ${err?.message ?? String(err)}`);
      return false;
    }
  }

  /**
   * Exempt held tenants from raw-log TTL deletion (OPS-22) and push the TTL to
   * the live table. Returns false when the table could not be altered — the
   * caller must then treat held evidence as still at risk.
   */
  async setRawRetentionHolds(tenants: readonly string[]): Promise<boolean> {
    const next = [...new Set(tenants.map(String))].sort();
    const changed = next.join("\u0000") !== _chHeldTenants.join("\u0000");
    _chHeldTenants = next;
    if (!this.client) return true;
    if (!changed && !_chHoldsPushFailed) return true;
    try {
      await this.client.command({
        query: `ALTER TABLE security_logs MODIFY ${_chTtlClause()} SETTINGS materialize_ttl_after_modify = 0`,
      });
      _chHoldsPushFailed = false;
      chLog.info(next.length ? `security_logs raw TTL now exempts ${next.length} held tenant(s)` : "security_logs raw TTL holds cleared");
      return true;
    } catch (err: any) {
      _chHoldsPushFailed = true;
      chLog.error(`raw TTL hold exemption failed: ${err?.message ?? String(err)}`);
      return false;
    }
  }

  /** Pending-queue depth, for the health endpoint. */
  enrichmentQueueDepth(): number { return this.pendingEnrichment.size; }

  // ── Historical reparse support ─────────────────────────────────────────────
  // Read a bounded batch of rows (id + raw text + current extracted fields) for
  // reparsing. tenant-scoped; time-bounded via best_effort (see queryLogs).
  async selectForReparse(opts: {
    tenantId: string; since?: Date; until?: Date; limit: number;
  }): Promise<Array<{
    id: string; source: string; level: string; message: string; raw_line: string;
    source_ip: string; dest_ip: string; port: number; protocol: string;
    action: string; user: string; category: string; parser_used: string;
  }>> {
    if (!this.client) throw new Error("ClickHouse not enabled");
    const conds = ["tenant_id = {tenantId:String}"];
    const params: Record<string, any> = { tenantId: opts.tenantId, lim: Math.max(1, Math.min(opts.limit, 100_000)) };
    if (opts.since) { conds.push("timestamp >= parseDateTime64BestEffort({since:String}, 3)"); params.since = opts.since.toISOString(); }
    if (opts.until) { conds.push("timestamp <= parseDateTime64BestEffort({until:String}, 3)"); params.until = opts.until.toISOString(); }
    const r = await this.read({
      // `level` is selected because the reparse can now repair it on this tier
      // too, and repairing a column means diffing against what is stored. Absent
      // here it would read as undefined, so the scorer would count a level
      // change on every row whose parse yields one — including the rows already
      // holding that exact value — and the dry-run `changed` count an operator
      // reads before committing to a mutation would be inflated by all of them.
      query: `SELECT id, source, level, message, raw_line, source_ip, dest_ip, port, protocol, action, user, category, parser_used
              FROM security_logs WHERE ${conds.join(" AND ")} ORDER BY timestamp DESC LIMIT {lim:UInt32}`,
      query_params: params, format: "JSONEachRow",
    });
    return (await r.json<any>()) as any[];
  }

  // Apply a reparse to ONE row (a distinct field-tuple per row, so unlike the
  // AI-enrichment batch this is per-id). CH mutations are heavy — the reparse
  // engine caps how many it will apply. Tenant-scoped defense-in-depth.
  //
  // `level` and `message` are here because they are ordinary, mutable columns of
  // this table (see initSchema: `level LowCardinality(String)`, `message String`)
  // and the Postgres reparse repairs both. While this signature omitted them, the
  // same fixed parser produced two different outcomes depending on which tier a
  // tenant's history lived in: a PG-tier reparse re-classified a row to
  // level=warn, a CH-tier reparse left it on the buggy parser's level=info, so a
  // rule or dashboard keyed on level could not see the corrected event at all on
  // the at-scale store — which is where the bulk of history actually is.
  //
  // `timestamp` is NOT accepted, and that is a property of the table rather than
  // of this function: it is the partition key (PARTITION BY toYYYYMM(timestamp))
  // and part of the sort key (ORDER BY (tenant_id, timestamp, source)), so
  // `ALTER TABLE security_logs UPDATE timestamp = …` is rejected by the server
  // with "Code: 420 … Cannot UPDATE key column `timestamp`
  // (CANNOT_UPDATE_COLUMN)". Moving event time on this tier needs a
  // delete-and-reinsert, which is a heavier operation than the reparse engine
  // performs; the PG tier keeps its event-time repair.
  async applyReparseRow(id: string, tenantId: string, fields: {
    source_ip?: string; dest_ip?: string; port?: number; protocol?: string;
    action?: string; user?: string; category?: string;
    level?: string; message?: string; parser_used: string;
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
    put("level", "lvl", "String", fields.level);
    put("message", "msg", "String", fields.message);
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
      const r = await this.read({
        // `table = 'security_logs'` alone matches that table in EVERY database on
        // the server. A shared ClickHouse — dev beside prod, or two ExSIEM
        // installs — therefore summed all of their parts into one operator-facing
        // storage figure. Scope to the database this client is actually connected
        // to, which is also the one every other query in this file addresses.
        query: `SELECT disk_name AS disk, sum(bytes_on_disk) AS bytes, count() AS parts, sum(rows) AS rows
                FROM system.parts WHERE database = currentDatabase() AND table = 'security_logs' AND active
                GROUP BY disk_name ORDER BY bytes DESC`,
        format: "JSONEachRow",
      });
      const rows = (await r.json<any>()) as any[];
      return rows.map((x) => ({ disk: String(x.disk ?? ""), bytes: Number(x.bytes ?? 0), parts: Number(x.parts ?? 0), rows: Number(x.rows ?? 0) }));
    } catch (err: any) {
      // Returning [] made a FAILED probe indistinguishable from "no parts on any
      // disk". The operator saw an empty storage-tier panel and read it as "no
      // data has aged onto S3", which is a conclusion about the data drawn from a
      // fact about the connection. Throw so the caller can say which it was.
      chLog.warn(`getStorageTierBreakdown failed: ${err?.message ?? String(err)}`);
      throw err;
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
    const r = await this.read({
      // Same missing database filter, with a sharper consequence: the MOVE
      // PARTITION below is unqualified and therefore hits the CURRENT database,
      // so a partition list contaminated by another database's security_logs
      // drove moves here.
      query: `SELECT DISTINCT partition FROM system.parts
              WHERE database = currentDatabase() AND table = 'security_logs' AND active AND disk_name = 'default'
                AND toInt32(partition) < {cutoff:Int32}`,
      query_params: { cutoff: cutoffPart }, format: "JSONEachRow",
    });
    const parts = ((await r.json<any>()) as any[]).map((x) => String(x.partition));
    const moved: string[] = [];
    for (const p of parts) {
      if (!/^\d{6}$/.test(p)) { chLog.warn(`skipping partition with unexpected name: ${p}`); continue; }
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

  /**
   * Report ClickHouse mutations on security_logs that have NOT completed, and
   * those that have FAILED.
   *
   * `ALTER TABLE … DELETE` is a mutation. `command()` returns once it has been
   * SUBMITTED, not once it has run — the default `mutations_sync = 0` does not
   * wait. So `deleteLogsOlderThan` resolving proves only that ClickHouse accepted
   * the request. A mutation that then fails (a bad expression, a merge conflict,
   * a disk-full part) records `latest_fail_reason` in `system.mutations` and is
   * visible NOWHERE else: the retention engine had already logged the deletion
   * as done, and the rows were still queryable.
   *
   * That is the same class of defect as a purge attesting to erasure it did not
   * perform, so the check is separate from the submit rather than folded into it:
   * blocking the retention cycle on `mutations_sync` could stall it for hours on
   * a large table, while a cheap after-the-fact read turns a silent failure into
   * a loud one. Returns zeros (never throws) when disabled — this is a
   * diagnostic, and it must not be the thing that breaks the caller.
   */
  async getMutationHealth(): Promise<{ pending: number; failed: number; failures: Array<{ command: string; reason: string }> }> {
    const empty = { pending: 0, failed: 0, failures: [] as Array<{ command: string; reason: string }> };
    if (!this.client) return empty;
    try {
      const r = await this.read({
        // database filter for the same reason as system.parts above: `table =`
        // alone spans every database on the server.
        query: `SELECT command, latest_fail_reason AS reason, is_done
                FROM system.mutations
                WHERE database = currentDatabase() AND table = 'security_logs' AND is_done = 0
                ORDER BY create_time DESC LIMIT 100`,
        format: "JSONEachRow",
      });
      const rows = (await r.json<any>()) as any[];
      const failures = rows
        .filter((x) => String(x.reason ?? "").length > 0)
        .map((x) => ({ command: String(x.command ?? ""), reason: String(x.reason ?? "") }));
      return { pending: rows.length, failed: failures.length, failures };
    } catch (err: any) {
      chLog.warn(`mutation health check failed: ${err?.message ?? String(err)}`);
      return empty;
    }
  }

  async ping(): Promise<boolean> {
    if (!this.client) return false;
    try {
      const result = await this.read({ query: "SELECT 1", format: "JSONEachRow" });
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
            -- Custom parser fields (parser-defined names → values). Keys are
            -- LowCardinality: a tenant's parsers define a small fixed key set,
            -- repeated across millions of rows.
            custom_fields Map(LowCardinality(String), String) DEFAULT map() CODEC(ZSTD(1)),
            -- The normalized document (the ExNorm ECS tree) as JSON text; ''
            -- when the row has none. Read on demand (CHQueryOptions.
            -- withNormalized) so a document predicate holds on this tier.
            normalized_payload String DEFAULT '' CODEC(ZSTD(3)),
            INDEX idx_source source TYPE bloom_filter(0.01) GRANULARITY 1,
            -- ngrambf_v1 on the SAME expression the search predicate uses
            -- (lowerUTF8(message)), or the planner cannot match them and the
            -- index is dead weight. n=3 so short but high-signal needles
            -- ("ssh", "ftp", "dns", "404") are still index-eligible; a needle
            -- shorter than n falls back to a scan, which is correct, just not
            -- accelerated. This REPLACES a tokenbf_v1 that no predicate in this
            -- codebase could ever use.
            INDEX idx_message_lower lowerUTF8(message) TYPE ngrambf_v1(3, 32768, 3, 0) GRANULARITY 1,
            INDEX idx_source_ip source_ip TYPE bloom_filter(0.01) GRANULARITY 1,
            -- dest_ip gets the SAME treatment as source_ip. It had neither an
            -- index nor a predicate, yet "who talked to this C2 address?" is as
            -- routine a hunt as "what did this host do?" — and the sort key is
            -- (tenant_id, timestamp, source), so an equality on dest_ip prunes
            -- nothing without one.
            INDEX idx_dest_ip dest_ip TYPE bloom_filter(0.01) GRANULARITY 1,
            -- user is as common a pivot as source_ip ("everything this account
            -- did over 90 days"), and now that the row and count paths push
            -- 'user = X' down (see applyEntityPushdowns) the predicate reaches
            -- the engine — without a skip index it is still a granule-by-granule
            -- read of the whole time range. bloom_filter works on the
            -- LowCardinality(String) column as declared.
            INDEX idx_user user TYPE bloom_filter(0.01) GRANULARITY 1
          ) ENGINE = ${_CH_ENGINE}
          PARTITION BY toYYYYMM(timestamp)
          ORDER BY (tenant_id, timestamp, source)
          ${_chTtlClause()}
          SETTINGS index_granularity = 8192${_chDedupSetting}${_chTtlDropParts}${_chStorageSetting}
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
        } catch (projErr) {
          chLog.warn(`pivot projections skipped: ${(projErr as any)?.message ?? String(projErr)}`);
        }
      }

      // Shed proj_by_user from already-populated tables.
      //
      // It was declared for the "everything from user Y" pivot, but NO code path
      // in this repo ever filters ClickHouse on `user`: CHQueryOptions and
      // CHCountOptions have no user field, and the ExQL fan-out pushes down only
      // level, source, sourceIp and search. So it was never once chosen by the
      // planner, while every part write and every merge materialised a second
      // sorted copy of 20 of the 22 columns (everything but raw_line) — storage
      // and merge CPU spent on a query shape that cannot occur.
      //
      // Deliberately OUTSIDE the _CH_PIVOT_PROJECTIONS gate above: with the
      // default (projections ON) a gated drop would never execute, and the
      // deployments carrying the cost are exactly the ones running the default.
      // DROP PROJECTION is metadata plus an unlink of the projection files — it
      // does not rewrite base data, though ClickHouse does surface it as a
      // mutation. Best-effort: never block init.
      try {
        await this.client.command({ query: `ALTER TABLE security_logs DROP PROJECTION IF EXISTS proj_by_user` });
      } catch (projDropErr) {
        chLog.warn(`proj_by_user drop skipped: ${(projDropErr as any)?.message ?? String(projDropErr)}`);
      }

      // Reconcile the dedup window onto an ALREADY-existing table. Without this
      // every deployment created before this change keeps a 0 window — i.e. no
      // dedup log — and the retry-duplicates-a-batch hazard stays live there
      // forever while looking fixed in the code. MODIFY SETTING is a metadata
      // update. Best-effort: never block init.
      if (_chDedupSetting) {
        try {
          await this.client.command({
            query: `ALTER TABLE security_logs MODIFY SETTING non_replicated_deduplication_window = ${_CH_DEDUP_WINDOW}`,
          });
        } catch (dedupErr) {
          chLog.warn(`security_logs dedup window reconcile skipped: ${(dedupErr as any)?.message ?? String(dedupErr)}`);
        }
      }

      // Reconcile the message search index on an ALREADY-existing table. The
      // old tokenbf_v1 could not serve this codebase's only message predicate,
      // so it was pure write amplification; the ngrambf_v1 is declared on the
      // exact expression the predicate uses. DROP is safe and instant (index
      // metadata + per-part files); ADD applies to NEW parts immediately, while
      // existing parts gain it on their next merge unless an operator runs
      //   ALTER TABLE security_logs MATERIALIZE INDEX idx_message_lower
      // which is an expensive full rewrite and therefore deliberately NOT done
      // here. Until then searches over old parts are correct but unaccelerated.
      // Best-effort like the other reconciles: never block init.
      try {
        await this.client.command({ query: `ALTER TABLE security_logs DROP INDEX IF EXISTS idx_message` });
        await this.client.command({
          query: `ALTER TABLE security_logs ADD INDEX IF NOT EXISTS idx_message_lower lowerUTF8(message) TYPE ngrambf_v1(3, 32768, 3, 0) GRANULARITY 1`,
        });
      } catch (idxErr) {
        chLog.warn(`security_logs message index reconcile skipped: ${(idxErr as any)?.message ?? String(idxErr)}`);
      }

      // Reconcile the custom_fields column onto an ALREADY-existing table
      // (CREATE TABLE IF NOT EXISTS never adds columns). ADD COLUMN is a
      // metadata change — existing rows read as the DEFAULT map() without a
      // rewrite. Best-effort: never block init.
      try {
        await this.client.command({
          query: `ALTER TABLE security_logs ADD COLUMN IF NOT EXISTS custom_fields Map(LowCardinality(String), String) DEFAULT map() CODEC(ZSTD(1))`,
        });
      } catch (cfErr) {
        chLog.warn(`security_logs custom_fields column reconcile skipped: ${(cfErr as any)?.message ?? String(cfErr)}`);
      }

      // Same reconcile for the normalized document column. Rows written before
      // it existed read as '' — no document — and a long-range document
      // predicate refuses them and says so in the plan, rather than passing
      // them unevaluated.
      try {
        await this.client.command({
          query: `ALTER TABLE security_logs ADD COLUMN IF NOT EXISTS normalized_payload String DEFAULT '' CODEC(ZSTD(3))`,
        });
      } catch (npErr) {
        chLog.warn(`security_logs normalized_payload column reconcile skipped: ${(npErr as any)?.message ?? String(npErr)}`);
      }

      // Same reconcile for the dest_ip skip index on an ALREADY-existing table:
      // CREATE TABLE IF NOT EXISTS above is a no-op there, so every deployment
      // that predates this release would keep full-scanning dest_ip equalities.
      // As above, ADD applies to NEW parts immediately and existing parts gain it
      // on their next merge; MATERIALIZE INDEX is a full rewrite and stays an
      // explicit operator action. Best-effort: never block init.
      try {
        await this.client.command({
          query: `ALTER TABLE security_logs ADD INDEX IF NOT EXISTS idx_dest_ip dest_ip TYPE bloom_filter(0.01) GRANULARITY 1`,
        });
      } catch (destIdxErr) {
        chLog.warn(`security_logs dest_ip index reconcile skipped: ${(destIdxErr as any)?.message ?? String(destIdxErr)}`);
      }

      // And the user skip index (roadmap item 4), same upgrade-path reasoning:
      // the DDL only reaches fresh installs, so without this every existing
      // deployment would keep scanning for `user = X` after the push-down that
      // makes the predicate reach the engine. New parts get it immediately;
      // existing parts on their next merge (MATERIALIZE INDEX stays an explicit
      // operator action — it rewrites every part). Best-effort: never blocks init.
      try {
        await this.client.command({
          query: `ALTER TABLE security_logs ADD INDEX IF NOT EXISTS idx_user user TYPE bloom_filter(0.01) GRANULARITY 1`,
        });
      } catch (userIdxErr) {
        chLog.warn(`security_logs user index reconcile skipped: ${(userIdxErr as any)?.message ?? String(userIdxErr)}`);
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
        // raw_line was declared with CODEC(ZSTD(3)) in the DDL but was MISSING
        // from this reconcile, so only fresh installs ever got it. On every
        // upgraded deployment the single LARGEST column in the table — the whole
        // raw log line, which is also the most repetitive and therefore the most
        // compressible — stayed on the default LZ4. The reconcile covered the two
        // smaller columns and skipped the one where the $/PB actually is.
        await this.client.command({
          query: `ALTER TABLE security_logs MODIFY COLUMN raw_line String DEFAULT '' CODEC(ZSTD(3))`,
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

      if (!_CH_ROLLUP_MVS) {
        // Shed the per-insert cost on request. The rollup TABLES are kept — they
        // are TTL'd and may hold history an out-of-repo consumer reads; only the
        // views that write to them on every block go.
        for (const mv of ["eps_counters_mv", "source_hourly_mv"]) {
          try { await this.client.command({ query: `DROP VIEW IF EXISTS ${mv}` }); }
          catch (e) { chLog.warn(`${mv} drop skipped: ${(e as any)?.message ?? String(e)}`); }
        }
        chLog.info("CH_ROLLUP_MVS=off — eps_counters_mv / source_hourly_mv are not maintained (nothing in this repo reads them)");
      }

      if (_CH_ROLLUP_MVS) await this.client.command({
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

      if (_CH_ROLLUP_MVS) await this.client.command({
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

      // threat_hourly_mv is NOT created, and is dropped where it exists.
      //
      // It cannot ever hold correct data, and this file already knew that:
      // getThreatSummary carries a comment explaining that AI category/technique/
      // score are applied POST-insert via `updateAIEnrichment` (an ALTER … UPDATE
      // mutation), and ClickHouse mutations do NOT fire materialized views. So
      // every row reached this view with ai_category = '' and was removed by its
      // own WHERE clause. The view was permanently empty by construction.
      //
      // getThreatSummary was rewritten to aggregate the base table instead — but
      // the view was left in place, so it kept running its SELECT and its GROUP BY
      // on every inserted block, forever, to produce nothing. That is pure ingest
      // overhead for a query shape that cannot be served. The DROP is
      // unconditional (not behind CH_ROLLUP_MVS): the other two views are merely
      // unread, while this one is incapable of being right.
      //
      // The threat_hourly TABLE is kept — it is TTL'd, holds whatever it holds,
      // and dropping an operator's table is a different decision from dropping a
      // view that writes garbage into it.
      try {
        await this.client.command({ query: `DROP VIEW IF EXISTS threat_hourly_mv` });
      } catch (mvErr) {
        chLog.warn(`threat_hourly_mv drop skipped: ${(mvErr as any)?.message ?? String(mvErr)}`);
      }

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
