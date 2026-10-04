/**
 * ExQL — ExSIEM Query Language v3.0
 *
 * Security-optimized query language that compiles to SQL.
 * Every major SIEM has one (Splunk=SPL, QRadar=AQL, Sentinel=KQL,
 * Palo Alto=XQL, Elastic=EQL). This is ours — and it's free.
 *
 * SYNTAX:
 *   source=firewall level=error | where sourceIp = "10.0.0.1" | top 10 category
 *   auth failures last 24h | where user != "system" | count by sourceIp
 *   mitre:T1059 | where severity >= high | timeline
 *   blade:anomalies entity="admin" | sort severity desc
 *   ip:10.0.0.1 | enrich | ioclookup sourceIp | timeline
 *   cve:CVE-2024-1234 last 7d | count by sourceIp
 *   assets | where criticality = high | sort lastSeen desc
 *   rules | where outputSeverity = critical | sort triggerCount desc
 *   dns last 1h | where message contains txt | streamstats count by sourceIp
 *   firewall | where action = block | eventstats avg(port) as avg_port
 *   endpoint last 7d | rex "(?P<proc>[A-Za-z0-9_]+\.exe)" from message as process_name
 *
 * SOURCES:
 *   logs (default)  alerts  offenses  iocs
 *   blade:anomalies  blade:profiles
 *   assets / network  rules / correlations
 *   users  playbooks  agents
 *   auth  firewall  web / proxy  dns  endpoint / edr
 *   cloud  email_logs / email  vpn  database / db
 *   malware  intrusion / ids  phishing
 *   waf  dlp  vuln / scanner  container / k8s / docker
 *   winlog / windows  sysmon  linux / syslog  network_flow / netflow
 *   application / app_logs  iam  audit  cdn  api  osquery
 *
 * SHORTCUTS:
 *   ip:X.X.X.X       user:name         hostname:name     port:N
 *   hash:MD5/SHA256  mitre:TXXXX       cve:CVE-XXXX-N    proto:tcp
 *   severity:high    category:malware  action:block      net:10.0.0.0/24
 *   app:nginx        domain:evil.com   email:user@x.com  process:cmd.exe
 *   asn:AS15169      tag:critical      rule:rule-name    country:US
 *   org:finance      os:windows        actor:APT28       ttp:T1078
 *   sig:sigma-id     score:>80         A OR B  A AND B
 *
 * PIPES:
 *   where <field> <op> <value>    top N <field>         rare N <field>
 *   count by <field>              stats <fn> by <field> sort <field> [asc|desc]
 *   head N / tail N / limit N    timeline               dedup <field>
 *   table <f1,f2,...>             fields - f1 f2         eval newField=expr
 *   rename old as new             search "keyword"       enrich
 *   sample N                      fillnull value=X       extract "regex" from field as name
 *   timechart span=1h count       format json|csv        ioclookup <field>
 *   streamstats <fn>(<field>) as <name> [by <field>]    eventstats <fn>(<field>) as <name> [by <field>]
 *   rex "(?P<name>pattern)" from field                  mvexpand <field>
 *   delta <field> [as <name>]     accum <field> [as <name>]
 *   addtotals [col=name]          transpose [header_field=<f>]
 *   bin <field> span=N [as name]  replace field pattern=r with=s
 *   coalesce f1 f2 as result      concatv f1 f2 as res [sep=,]
 *   split field [delim=,]         urldecode field [as name]
 *   base64decode field [as name]  len field [as name]
 *   risk f1=w1 f2=w2 as score     lookup iocs on field [as prefix]
 *
 * WHERE OPERATORS:
 *   =  !=  >  <  >=  <=  contains  not_contains  regex  not_regex
 *   in  between N and M  is_null  is_not_null  starts_with  ends_with
 *
 * STATS FUNCTIONS:
 *   count  avg/mean  sum  min  max  distinct/dc  first  last
 *   p50/median  p90  p95  p99  stddev  variance  range
 *   values  list  mode  sumsq
 *
 * TIME RANGES:
 *   last 1m / 30m / 1h / 24h / 7d / 30d / 90d / 180d
 *   today / yesterday / this week / this month / this year
 *   last week / last month / last quarter / last year
 *   after YYYY-MM-DD / before YYYY-MM-DD
 *   between YYYY-MM-DD and YYYY-MM-DD
 *
 * #StumpIndustriesLLC;)
 */

import { regexTest, regexMayMatch } from "./lib/regexPrefilter";
import { db } from "./db";
import { createHash } from "crypto";
import {
  securityLogs, alerts, offenses, uebaAnomalies, uebaUserProfiles, iocEntries,
  networkAssets, correlationRules, users, soarPlaybooks, agents, tenants,
  referencesets, referenceSetEntries,
} from "@shared/schema";
import { backfillJoinSourceIp } from "./exqlJoinEvidence";
import { applyUrldecode, applyBase64decode, applyLen, applySplit, applyCoalesce, applyConcatv, applyReplace } from "./exqlRowTransforms";
import { pipelineComputedFieldNames } from "./exqlComputedFields";
import { REFERENCE_SET_LIMITS } from "@shared/referenceSets";
import { eq, and, or, desc, asc, sql, gte, lte, ne, ilike, not, inArray } from "drizzle-orm";
import { createChildLogger } from "./logger";
import { escapeLike } from "./storage";
import { isSafeRegex } from "./customParserEngine";
import { clickhouse, CH_RAW_TTL_DAYS } from "./clickhouseClient";
import { canonicalIpVariants } from "./threatIntelHub";
import { ECS_DOTTED_FIELD_FAMILIES, DOTLESS_NON_SCALAR_CATALOG_FIELDS } from "./dataFieldCatalog";
import { EXNORM_FIELDS, resolveExNormField, isExNormCanonical } from "@shared/exnorm";

const CH_FANOUT_DAYS = parseInt(process.env.CH_FANOUT_DAYS ?? "30", 10);

// EXQL_CH_PRIMARY=on flips ClickHouse from "long-range fallback tier" to the
// DEFAULT event source: every time-bounded row query fans out to CH and merges
// (PG wins id overlaps). This is the petabyte-scale read posture — at high
// volume PG holds only a small hot buffer while CH is the complete raw store.
// Off by default: single-node deployments without CLICKHOUSE_URL are unaffected,
// and even with CH enabled the extra per-query CH round-trip is opt-in.
const _CH_PRIMARY_ON = /^(1|on|true)$/i.test(process.env.EXQL_CH_PRIMARY ?? "");

// Bounded counts on the ClickHouse tier (docs/CLICKHOUSE.md roadmap item 1).
//
// EXQL_CH_COUNT_MAX_ROWS — rows a count's scan may read before it stops and
// reports a lower bound (SETTINGS max_rows_to_read + read_overflow_mode =
// 'break'). 0 = exact counts everywhere (the pre-roadmap behaviour: an
// unbounded scan of the whole filtered range on every search).
// EXQL_CH_TOTAL_CAP — matches after which a search's total reads "N+"
// ("at least 100,000 results"). A pager needs "more pages exist", not a ledger.
//
// Both apply to INTERACTIVE queries. A caller that is load-bearing on
// exactness — an export, a report — passes { exactCounts: true } to
// executeExQL and gets the unbounded scan it needs.
const EXQL_CH_COUNT_MAX_ROWS = Math.max(0, parseInt(process.env.EXQL_CH_COUNT_MAX_ROWS ?? "10000000", 10) || 0);
const EXQL_CH_TOTAL_CAP = Math.max(1, parseInt(process.env.EXQL_CH_TOTAL_CAP ?? "100000", 10) || 100000);

/** Execution options a caller may pass to executeExQL. */
export interface ExQLExecuteOptions {
  /**
   * Compute exact counts on the ClickHouse tier (unbounded scans). Default
   * false: interactive searches get bounded counts labelled as lower bounds.
   * Exports and reports set this — a "10,000+" in a compliance report is not
   * a number anyone can sign.
   */
  exactCounts?: boolean;
}

/** The count budget for this execution, or null when exact counts are wanted. */
export function exqlCountBudget(opts?: ExQLExecuteOptions): { maxRowsToRead: number; matchCap: number } | null {
  if (opts?.exactCounts || EXQL_CH_COUNT_MAX_ROWS <= 0) return null;
  return { maxRowsToRead: EXQL_CH_COUNT_MAX_ROWS, matchCap: EXQL_CH_TOTAL_CAP };
}

const log = createChildLogger("exql");

// ReDoS protection: reject patterns that are too long or catastrophic.
const MAX_REGEX_LEN = 500;
// Cap the output length of per-row string builders (repeat/padleft/padright) in the
// EXQL eval engine. The count/width comes from request-controlled query text and the
// builder runs across up to 10k fetched rows; without a ceiling an uncapped repeat/pad
// multiplies into tens of GB and OOM-crashes the worker. 1 MB per produced value is far
// beyond any legitimate derived field yet keeps total bounded.
const EXQL_MAX_EVAL_STR = 1_000_000;
// Cap the number of rows a single row-multiplying pipe may produce. `split` turns a
// request-controlled string into an array and `mvexpand` cartesian-expands it into one
// row per element — `makeresults count=1000 | eval x=repeat("a,",500000) | split … | mvexpand …`
// otherwise pushes ~5e8 objects and OOM-crashes the worker (uncatchable). Bounding the
// split array AND the mvexpand output to this ceiling keeps the whole pipeline in memory.
const EXQL_MAX_MV_ROWS = 100_000;
function safeRegex(pattern: string, flags = ""): RegExp | null {
  if (!pattern || pattern.length > MAX_REGEX_LEN) return null;
  // The old adjacent-quantifier heuristic (`(\+|\*|\{..\})\s*(\+|\*|\?)`) missed
  // the canonical ReDoS shape — a quantifier applied to a GROUP that already
  // contains a quantifier/alternation, e.g. `(a+)+$`, `(a|a)*$`, `(.*a)+$` — the
  // `)` between the two quantifiers defeated the `\s*`. isSafeRegex walks paren
  // nesting and rejects nested UNBOUNDED quantifiers while allowing bounded
  // `{n}`/`{n,m}` repetition. These patterns otherwise reach both an in-memory
  // `.test()` over the fetch pool (single-thread stall for ALL tenants) and
  // Postgres `~*`.
  if (!isSafeRegex(pattern)) return null;
  try { return new RegExp(pattern, flags); } catch { return null; }
}

// ── Types ────────────────────────────────────────────────────────────────────

/**
 * A query the executor understood well enough to REFUSE (V76-SEARCH-001).
 *
 * The IOC source rejects a field it cannot filter on, which is right — the
 * alternative is the v74 defect where an unsupported predicate was dropped and
 * the whole 15,748-row corpus came back looking like a match. But a refusal has
 * to reach the analyst. `executeExQL` catches every throw and returns
 * `{ success: false, error }`, and a caller that does not check `success` turns
 * a rejected query into "0 results" — which reads as *the indicator does not
 * exist* rather than *your predicate was invalid*. A threat hunter stops
 * hunting on the first and fixes their query on the second.
 *
 * Carrying the source and its supported fields as DATA (not prose inside a
 * message) is what lets the route answer with a machine-readable 400 the UI can
 * act on.
 */
export class ExQLUnsupportedFieldError extends Error {
  readonly code = "EXQL_UNSUPPORTED_FIELD";
  constructor(message: string, readonly exqlSource: string, readonly supportedFields: string[]) {
    super(message);
    this.name = "ExQLUnsupportedFieldError";
  }
}

export interface ExQLResult {
  success: boolean;
  query: string;
  compiledSQL?: string;
  rows: any[];
  totalCount: number;
  executionMs: number;
  columns: string[];
  aggregation?: { groupBy: string; values: Record<string, number> };
  timechart?: { buckets: Array<{ _bucket: string | null; count: number; [key: string]: any }> };
  format?: "table" | "json" | "csv";
  error?: string;
  /**
   * Set alongside `error` when the failure is a typed refusal rather than an
   * unexpected fault, so a caller can map it to a client error with real detail
   * instead of pattern-matching the message.
   */
  errorCode?: string;
  errorSource?: string;
  supportedFields?: string[];
  /**
   * Non-fatal validation warnings — e.g. an unknown pipe command or an
   * unrecognized field in a `where` clause that ExQL ignored (it degrades
   * gracefully rather than erroring). Surfacing these lets the UI tell an
   * analyst their typo'd term did nothing, instead of silently returning
   * unfiltered results. Empty/undefined means the query was fully understood.
   */
  warnings?: string[];
  /**
   * V75-EXQL-003: bounded analytical aggregate captured BEFORE a display
   * projection (`table` / `fields`) discarded level/source/category/threatScore.
   * Counts only — never the unprojected records — so a caller who deliberately
   * narrowed the projection never gets the hidden fields back, while risk and
   * summary builders still reason from the real evidence.
   */
  analysis?: ExQLAnalysisBasis;
  /** True when a lossy display projection ran; `analysis` is then authoritative. */
  projectionApplied?: boolean;
  fanout?: { enabled: boolean; pgRows: number; chRows: number };
  /**
   * True when an aggregate's numbers (a `stats count`, a `count by`) include a
   * ClickHouse count that stopped at its read budget — every such number is a
   * LOWER BOUND, and `warnings` says so in words. Never set alongside a
   * stripped coverage warning: a bounded answer is not a complete one.
   */
  countIsLowerBound?: boolean;
  /**
   * Cross-tier query plan — surfaces which tiers were inspected, why,
   * and how many rows came back from each. Powers a "this query hit
   * hot+warm+cold (file-pruned 12/15)" badge in the search UI and lets
   * operators understand cost.
   */
  plan?: {
    tiers: ("hot_warm" | "clickhouse" | "cold_parquet")[];
    reason: string;
    perTier: Array<{ tier: string; rows: number; ms?: number; filesScanned?: number; filesPruned?: number; bytesRead?: number }>;
    /**
     * A tier that was SUPPOSED to answer and errored. Present only when the
     * result is therefore incomplete.
     *
     * This exists because the failure mode is silent and severe. PG physically
     * retains ~7 days; ClickHouse is the 90-day raw store. If the ClickHouse
     * fan-out throws on a 95-day search, the old code logged a warning, listed
     * `clickhouse` in `tiers` anyway with rows: 0, and returned PG's handful of
     * recent rows — a query covering three months answered from one week, and
     * presented as complete. An analyst concluding "nothing else happened" from
     * that is the worst outcome a SIEM search can produce.
     */
    degraded?: Array<{ tier: string; error: string }>;
    /** True when any tier that should have contributed did not. The caller must
     *  not present these rows as an exhaustive answer. */
    incomplete?: boolean;
    /**
     * True when `totalCount` is a LOWER BOUND, not the count.
     *
     * The cross-tier fan-out fetches a bounded page from ClickHouse
     * (min(need, 5000) rows) and then re-applies in memory the filters
     * ClickHouse could not evaluate — `action:`, `port:`, `| where` pipes. When
     * residuals are present the total is therefore `pgTotal + matches WITHIN
     * that page`, which is capped by the page rather than by the data: an
     * `action:denied last 60d` with half a million matches reported a few
     * thousand. ClickHouse's own `count()` cannot be used instead, because it
     * only saw the pushed-down predicates and would count the UNFILTERED window
     * — over-reporting just as badly in the other direction.
     *
     * Neither number is the answer, so the honest move is to label which one
     * this is rather than pick a direction to be wrong in.
     */
    totalCountIsLowerBound?: boolean;
  };
}

type ExQLSource =
  | "logs" | "alerts" | "offenses" | "anomalies" | "profiles" | "iocs"
  | "assets" | "rules" | "users" | "playbooks" | "agents" | "tenants";

interface ParsedQuery {
  source: ExQLSource;
  filters: Filter[];
  pipes: Pipe[];
  timeRange?: { start?: Date; end?: Date };
  limit: number;
}

interface Filter {
  field: string;
  rawField?: string; // Pre-normalization field name — used to detect user-defined rex/extract field names
  operator: "=" | "!=" | ">" | "<" | ">=" | "<=" | "contains" | "not_contains" | "in" | "not_in" | "in_numeric" | "not_in_numeric" | "regex"
          | "not_regex" | "between" | "not_between" | "is_null" | "is_not_null" | "starts_with" | "ends_with"
          | "startswith" | "endswith" | "not_startswith" | "not_endswith" | "or_contains" | "not_or_contains" | "ilike" | "not_ilike" | "like" | "not_like"
          | "in_referenceset" | "not_in_referenceset";
  value: string;
  value2?: string; // used by "between"
  /**
   * Reference-set membership (`in_referenceset` / `not_in_referenceset`): the
   * tenant the set was resolved in and its lower-cased members, attached by
   * withReferenceSetsResolved() at execution time onto a per-execution CLONE of
   * the parsed filter — never onto the cached parse, which is shared across
   * tenants. Absent (unresolved) → both operators fail closed (match nothing).
   */
  _refSet?: ExqlRefSetResolution;
  // Lazily compiled at first use, cached on the Filter so subsequent rows
  // in a multi-million-row scan don't rebuild the regex on every row.
  _ilikeRegex?: RegExp;
  // Same idea for the `regex` / `not_regex` operators. Set to null when
  // the pattern fails ReDoS / length validation so we know not to retry.
  _userRegex?: RegExp | null;
}

// ── ExQL shortcut registry (V89-001) ─────────────────────────────────────────
//
// Every `alias:value` shortcut used to be its own imperative parse branch that
// called `filters.push({ operator: "=" | "contains", … })` directly. Polarity was
// therefore a per-branch decision, and only the seven branches a previous
// validation round happened to exercise (user, port, proto, action, severity,
// category, level) ever looked at a leading NOT. A measured ledger over the
// remaining families found 18 of 25 emitting a POSITIVE operator under `NOT`:
//
//   logs NOT app:nginx last 1h   →   source CONTAINS 'nginx'
//
// which returns exactly the rows the analyst asked to exclude and drops the ones
// they wanted. Silent inversion of an exact search, not a no-op (V89-001).
//
// The shape of the bug is the fix: as long as each alias is free to construct its
// own predicate, the next alias added will omit polarity again. So an alias now
// DECLARES its target, comparison mode and value transform here, and the parser's
// single `applyShortcut` entry point is the only thing that builds a filter from
// it — reading the token's polarity from the query text and flipping the operator
// through EXQL_NEGATED_OP. There is no positive-only path left to forget.
//
// An alias whose operator has no entry in that table, or that is declared
// `negatable: false`, REFUSES the NOT form with a typed error. Refusing is the
// point: converting it to a positive predicate is the defect.

type FilterOp = Filter["operator"];

/**
 * Operator negation table. A shortcut's NOT form is its positive filter with the
 * operator inverted and nothing else changed. An operator missing here has no
 * safe inversion, and the alias carrying it is refused rather than silently
 * emitted positive. Exported so a gate can assert the table is total over the
 * operators the registry can actually produce.
 */
export const EXQL_NEGATED_OP: Readonly<Partial<Record<FilterOp, FilterOp>>> = Object.freeze({
  "=": "!=", "!=": "=",
  ">": "<=", "<=": ">", "<": ">=", ">=": "<",
  contains: "not_contains", not_contains: "contains",
  in: "not_in", not_in: "in",
  in_numeric: "not_in_numeric", not_in_numeric: "in_numeric",
  in_referenceset: "not_in_referenceset", not_in_referenceset: "in_referenceset",
  or_contains: "not_or_contains", not_or_contains: "or_contains",
  between: "not_between", not_between: "between",
  ilike: "not_ilike", not_ilike: "ilike",
  like: "not_like", not_like: "like",
  starts_with: "not_startswith", startswith: "not_startswith", not_startswith: "startswith",
  ends_with: "not_endswith", endswith: "not_endswith", not_endswith: "endswith",
  is_null: "is_not_null", is_not_null: "is_null",
  regex: "not_regex", not_regex: "regex",
} as Partial<Record<FilterOp, FilterOp>>);

/**
 * True when a filter carries a NEGATED operator.
 *
 * The multi-target shortcuts (`domain:`, `host:`, `email:`, `process:`, `rule:`,
 * `org:`, and `ip:X/N`) expand to an OR over two storage paths, and their
 * executor branches used to build that OR while IGNORING the operator — so a
 * negated form would have been answered as its own positive (V89-001). Negating
 * an OR is De Morgan, so the whole group is wrapped rather than each side
 * flipped independently.
 */
export function isNegatedFilterOperator(op: string): boolean {
  return op === "!=" || op === "is_null" || op.startsWith("not_");
}

/** How a single value compares, and how several values of the same polarity merge. */
export type ExqlShortcutMode = "equals" | "equals_numeric" | "contains";

const EXQL_SHORTCUT_MODE_OPS: Record<ExqlShortcutMode, { one: FilterOp; notOne: FilterOp; many: FilterOp; notMany: FilterOp }> = {
  equals:         { one: "=",        notOne: "!=",           many: "in",         notMany: "not_in" },
  equals_numeric: { one: "=",        notOne: "!=",           many: "in_numeric", notMany: "not_in_numeric" },
  contains:       { one: "contains", notOne: "not_contains", many: "or_contains", notMany: "not_or_contains" },
};

export interface ExqlShortcutSpec {
  /** Stable key the parser routes by. */
  id: string;
  /** Alias spellings, as documented in the SHORTCUTS header block. */
  names: string[];
  /** Value extractor. Group 1 unless `capture` says otherwise; `g` is added if absent. */
  pattern: RegExp;
  /** Normalized target column / np path. A function selects per value (sha256 full vs truncated). */
  field: string | ((value: string) => string);
  /** Comparison mode; a function selects per value alongside `field`. */
  mode: ExqlShortcutMode | ((value: string) => ExqlShortcutMode);
  /** Pull the raw value out of a match when it isn't group 1 (quoted alternatives, flag aliases). */
  capture?: (m: RegExpMatchArray) => string;
  /** One raw token → several values (comma lists). */
  expand?: (raw: string) => string[];
  /** Normalize a value (case folding, canonical spelling). */
  transform?: (value: string) => string;
  /**
   * False when the alias has no semantically safe negation — its executor selects
   * a SOURCE rather than comparing a value, so an inverted operator would be
   * inert. `NOT <alias>:` is refused, never quietly emitted positive.
   */
  negatable?: boolean;
}

/**
 * The declarative alias registry. Order here is documentation only; the parser
 * applies each entry at its historical position so filter ordering (which the
 * `ip:` source/destination pair detection reads) is unchanged.
 */
export const EXQL_SHORTCUT_SPECS: readonly ExqlShortcutSpec[] = Object.freeze([
  // Identity / infrastructure
  { id: "host",        names: ["host", "hostname"],                    pattern: /\b(?:hostname?|host):([^\s()]+)/gi,                 field: "_hostname", mode: "contains" },
  { id: "app",         names: ["app"],                                 pattern: /\bapp:([^\s()]+)/gi,                                field: "source",    mode: "contains" },
  { id: "domain",      names: ["domain"],                              pattern: /\bdomain:([\w.\-]+)/gi,                             field: "_domain",   mode: "equals" },
  { id: "email",       names: ["email"],                               pattern: /\bemail:([\w.+@\-]+)/gi,                            field: "_email",    mode: "equals" },
  { id: "process",     names: ["process"],                             pattern: /\bprocess:([\w.\-]+)/gi,                            field: "_process",  mode: "contains" },
  { id: "org",         names: ["org", "dept"],                         pattern: /\b(?:org|dept):([^\s()]+)/gi,                       field: "_org",      mode: "equals" },
  { id: "rule",        names: ["rule"],                                pattern: /\brule:([^\s()]+)/gi,                               field: "_rule",     mode: "equals" },
  { id: "agent",       names: ["agent"],                               pattern: /\bagent:([^\s()]+)/gi,                              field: "source",    mode: "contains" },
  { id: "sensor",      names: ["sensor"],                              pattern: /\bsensor:([^\s()]+)/gi,                             field: "source",    mode: "contains" },
  { id: "source",      names: ["source"],                              pattern: /\bsource:(?:"([^"]+)"|'([^']+)'|([\w.\-]+))/gi,     field: "source",    mode: "contains", capture: (m) => m[1] || m[2] || m[3] },
  { id: "message",     names: ["message", "msg", "log", "logtext"],    pattern: /\b(?:message|msg|log(?:text)?):(?:"([^"]+)"|'([^']+)'|([\w.\-]+))/gi, field: "message", mode: "contains", capture: (m) => m[1] || m[2] || m[3] },

  // Network
  { id: "net",         names: ["net", "cidr"],                         pattern: /\b(?:net|cidr):(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\/\d{1,2})/g, field: "_cidr", mode: "equals" },
  { id: "src",         names: ["src", "src_ip", "srcip", "sourceIp", "source_ip"], pattern: /\b(?:src|src_ip|srcip|sourceIp|source_ip):([\d.\/]+)/gi, field: "sourceIp", mode: "equals" },
  { id: "dst",         names: ["dst", "dest", "destination", "dst_ip", "dstip", "destIp", "destinationIp", "destination_ip"], pattern: /\b(?:dst|dest(?:ination)?|dst_ip|dstip|destIp|destinationIp|destination_ip):([\d.\/]+)/gi, field: "destinationIp", mode: "equals" },

  // Threat intelligence
  // `mitre:T1059` used to fire BOTH this branch and the message branch below,
  // ANDing "technique contains T1059" with "message contains T1059" — an
  // expansion no caller asked for and one whose negation has no single correct
  // form. Each mitre token now resolves to exactly one predicate: a technique
  // (T…) against the technique column, a tactic (TA…) against the message.
  { id: "mitre",       names: ["mitre"],                               pattern: /mitre:(T\d{4}(?:\.\d{3})?)/gi,                     field: "mitreTechnique", mode: "contains" },
  { id: "mitre_tactic", names: ["mitre"],                              pattern: /\bmitre:(TA\d{4})\b/gi,                             field: "message",   mode: "contains", transform: (v) => v.toUpperCase() },
  { id: "ttp",         names: ["ttp"],                                 pattern: /\bttp:(T\d{4}(?:\.\d{3})?)/gi,                      field: "mitreTechnique", mode: "contains", transform: (v) => v.toUpperCase() },
  { id: "tactic",      names: ["tactic"],                              pattern: /\btactic:(TA\d{4})\b/gi,                            field: "message",   mode: "contains", transform: (v) => v.toUpperCase() },
  { id: "technique",   names: ["technique"],                           pattern: /\btechnique:(T\d{4}(?:\.\d{3})?)\b/gi,              field: "message",   mode: "contains", transform: (v) => v.toUpperCase() },
  { id: "hash",        names: ["hash"],                                pattern: /\bhash:([a-fA-F0-9]{32,64})/gi,                     field: "message",   mode: "contains" },
  { id: "cve",         names: ["cve"],                                 pattern: /\bcve:(CVE-[\d-]+|\S+)/gi,                          field: "message",   mode: "contains", transform: (v) => v.toUpperCase() },
  { id: "actor",       names: ["actor"],                               pattern: /\bactor:([^\s()]+)/gi,                              field: "message",   mode: "contains" },
  { id: "sig",         names: ["sig"],                                 pattern: /\bsig:([^\s()]+)/gi,                                field: "message",   mode: "contains" },
  { id: "family",      names: ["family"],                              pattern: /\bfamily:([^\s()]+)/gi,                             field: "message",   mode: "contains" },
  { id: "verdict",     names: ["verdict"],                             pattern: /\bverdict:(malicious|benign|suspicious|clean|unknown)\b/gi, field: "message", mode: "contains", transform: (v) => v.toLowerCase() },
  { id: "asn",         names: ["asn"],                                 pattern: /\basn:(AS\d+)/gi,                                   field: "message",   mode: "contains", transform: (v) => v.toUpperCase() },
  { id: "os",          names: ["os"],                                  pattern: /\bos:(windows|linux|macos|mac|unix|android|ios|solaris|freebsd)\b/gi, field: "message", mode: "contains" },
  { id: "country",     names: ["country"],                             pattern: /\bcountry:([\w .\-]+?)(?=\s|$|\|)/gi,               field: "message",   mode: "contains" },

  // Windows / endpoint normalized payload
  { id: "eventid",     names: ["eventid", "eid"],                      pattern: /\b(?:eventid|eid):(\d+)/gi,                         field: "np.winlog.event_id",   mode: "equals" },
  { id: "logontype",   names: ["logontype"],                           pattern: /\blogontype:(\d+)/gi,                               field: "np.winlog.logon_type", mode: "equals" },
  { id: "cmdline",     names: ["cmdline"],                             pattern: /\bcmdline:([\S]+)/gi,                               field: "np.process.command_line", mode: "contains" },
  { id: "regkey",      names: ["regkey"],                              pattern: /\bregkey:([\S]+)/gi,                                field: "np.registry.key",      mode: "contains" },
  { id: "filepath",    names: ["filepath"],                            pattern: /\bfilepath:([\S]+)/gi,                              field: "np.file.path",         mode: "contains" },
  // A full-length digest is an exact JSONB match; a truncated one falls back to a
  // message substring search — so field AND mode are per-value here.
  { id: "sha256",      names: ["sha256"],                              pattern: /\bsha256:([a-fA-F0-9]+)/gi, transform: (v) => v.toLowerCase(), field: (v) => v.length === 64 ? "np.process.hash.sha256" : "message", mode: (v) => v.length === 64 ? "equals" : "contains" },
  { id: "sha1",        names: ["sha1"],                                pattern: /\bsha1:([a-fA-F0-9]+)/gi,   transform: (v) => v.toLowerCase(), field: (v) => v.length === 40 ? "np.process.hash.sha1"   : "message", mode: (v) => v.length === 40 ? "equals" : "contains" },
  { id: "md5",         names: ["md5"],                                 pattern: /\bmd5:([a-fA-F0-9]+)/gi,    transform: (v) => v.toLowerCase(), field: (v) => v.length === 32 ? "np.process.hash.md5"    : "message", mode: (v) => v.length === 32 ? "equals" : "contains" },

  // Web / files / misc message probes
  { id: "file",        names: ["file"],                                pattern: /\bfile:([\w.\-\/\\]+)/gi,                           field: "message",   mode: "contains" },
  { id: "cmd",         names: ["cmd"],                                 pattern: /\bcmd:([\w.\-\/\\]+)/gi,                            field: "message",   mode: "contains" },
  { id: "url",         names: ["url"],                                 pattern: /\burl:([^\s()]+)/gi,                                field: "message",   mode: "contains" },
  { id: "status",      names: ["status"],                              pattern: /\bstatus:(\d+|[1-5]xx)\b/gi,                        field: "status",    mode: "contains" },
  { id: "method",      names: ["method"],                              pattern: /\bmethod:(GET|POST|PUT|DELETE|PATCH|OPTIONS|HEAD)\b/gi, field: "message", mode: "contains", transform: (v) => v.toUpperCase() },
  { id: "bytes",       names: ["bytes"],                               pattern: /\bbytes:([><=!]{0,2})(\d+)/gi,                      field: "message",   mode: "contains", capture: (m) => m[2] },
  { id: "alert",       names: ["alert"],                               pattern: /\balert:([^\s()]+)/gi,                              field: "message",   mode: "contains" },
  { id: "offense",     names: ["offense"],                             pattern: /\boffense:(\d+)/gi,                                 field: "message",   mode: "contains" },
  { id: "id",          names: ["id"],                                  pattern: /\bid:([^\s()]+)/gi,                                 field: "message",   mode: "contains" },

  // Storage / classification
  { id: "storageTier", names: ["storageTier"],                         pattern: /\bstorageTier:(hot|warm|cold)\b/gi,                 field: "storageTier", mode: "equals", transform: (v) => v.toLowerCase() },
  { id: "tag",         names: ["tag"],                                 pattern: /\btag:([^\s()]+)/gi,                                field: "category",  mode: "contains" },

  // Bare severity/level and action flags (`high:`, `blocked:` …) — the value is
  // the alias itself, so `capture` supplies it.
  { id: "flag_high",     names: ["high"],            pattern: /\bhigh:\b/gi,                    field: "level",  mode: "equals", capture: () => "high" },
  { id: "flag_medium",   names: ["med", "medium"],   pattern: /\bmed(?:ium)?:\b/gi,             field: "level",  mode: "equals", capture: () => "medium" },
  { id: "flag_low",      names: ["low"],             pattern: /\blow:\b/gi,                     field: "level",  mode: "equals", capture: () => "low" },
  { id: "flag_critical", names: ["crit", "critical"], pattern: /\bcrit(?:ical)?:\b/gi,          field: "level",  mode: "equals", capture: () => "critical" },
  { id: "flag_warn",     names: ["warn", "warning"], pattern: /\bwarn(?:ing)?:\b/gi,            field: "level",  mode: "equals", capture: () => "warn" },
  { id: "flag_info",     names: ["info", "informational"], pattern: /\binfo(?:rmational)?:\b/gi, field: "level", mode: "equals", capture: () => "info" },
  { id: "flag_error",    names: ["err", "error", "errors"], pattern: /\b(?:err(?:or)?|errors?):\b/gi, field: "level", mode: "equals", capture: () => "error" },
  { id: "flag_allowed",  names: ["allow", "allowed"], pattern: /\ballowed?:\b/gi,               field: "action", mode: "equals", capture: () => "allow" },
  { id: "flag_blocked",  names: ["block", "blocked"], pattern: /\bblocked?:\b/gi,               field: "action", mode: "equals", capture: () => "block" },
  { id: "flag_denied",   names: ["deny", "denied"],   pattern: /\bdenied?:\b/gi,                field: "action", mode: "equals", capture: () => "deny" },
  { id: "flag_failed",   names: ["fail", "failed"],   pattern: /\bfailed?:\b/gi,                field: "action", mode: "equals", capture: () => "fail" },
  { id: "flag_success",  names: ["success", "successful"], pattern: /\bsuccess(?:ful)?:\b/gi,   field: "action", mode: "equals", capture: () => "success" },

  // `tenant:` picks the tenants SOURCE; its executor never compares an operator,
  // so an inverted one would be inert. Refuse the NOT form instead.
  { id: "tenant",      names: ["tenant"],                              pattern: /\btenant:([\w.\- ]+?)(?=\s|$|\|)/gi,                field: "_tenant_name", mode: "equals", transform: (v) => v.trim(), negatable: false },
]);

const EXQL_SHORTCUT_BY_ID: ReadonlyMap<string, ExqlShortcutSpec> =
  new Map(EXQL_SHORTCUT_SPECS.map((s) => [s.id, s]));

/**
 * Remove every DECLARED shortcut token from a query string.
 *
 * What is left of a query after the shortcuts are parsed becomes a free-text
 * `message contains` search, and the residue used to be cleaned by a
 * hand-maintained list of `.replace(/\balias:\S+/)` calls — the same per-alias
 * bookkeeping the parser itself carried, and just as incomplete. `filepath:`,
 * `regkey:` and `cmdline:` were never added to it, so `NOT filepath:/etc/passwd`
 * emitted the correct exclusion AND a positive `message contains
 * "filepath:/etc/passwd"` beside it. Aliases whose name doubles as a
 * source-routing word (`rule`, `agent`, `blocked`) fared worse: the word-level
 * strip ran first, removed the word, and left `:value` behind as free text.
 *
 * Sweeping the registry retires the bookkeeping — an alias the parser can read
 * is an alias the keyword pass can strip, including any added later.
 */
export function stripDeclaredShortcuts(text: string): string {
  let out = text;
  for (const spec of EXQL_SHORTCUT_SPECS) {
    const flags = spec.pattern.flags.includes("g") ? spec.pattern.flags : spec.pattern.flags + "g";
    out = out.replace(new RegExp(spec.pattern.source, flags), " ");
  }
  return out;
}

/**
 * A `NOT <alias>:` form the parser cannot express. Thrown rather than degraded so
 * the analyst is told their exclusion was not applied — silently answering the
 * positive query is the V89-001 defect this replaces.
 */
export class ExQLUnsupportedNegationError extends Error {
  readonly code = "EXQL_UNSUPPORTED_NEGATION";
  constructor(readonly shortcut: string, readonly exqlSource: string = "logs") {
    super(`The "${shortcut}:" shortcut has no negated form — it selects a data source rather than comparing a value. Remove NOT, or exclude with an explicit "| where <field> != …" clause.`);
    this.name = "ExQLUnsupportedNegationError";
  }
}

// ── Reference-set membership (`in_referenceset` / `not_in_referenceset`) ─────
//
// The correlation engine has tested rule conditions against a tenant's named
// reference sets for a long time (realtimePipeline's referenceSetHas); ExQL had
// no way to ask the same question, so an analyst tuning a rule against a set
// could not first SEE which events the set would catch. The operator form
// mirrors `in` / `not_in` — `<field> in_referenceset "Set name"` in the base
// segment or a `| where` clause — and compiles, per tier:
//
//   hot/warm (Postgres)      a tenant-scoped, parameterised subquery over
//                            reference_set_entries — the set name and tenant are
//                            bind parameters, never interpolated;
//   ClickHouse / cold Parquet a RESIDUAL filter: those tiers get no push-down
//                            for it, so the page they return is re-filtered in
//                            Node by filterTierRows → applyInMemoryFilter against
//                            the members loaded below (the same residual path
//                            `action:`/`port:` already take — see the plan's
//                            "re-applied in memory" reason);
//   computed / eval fields   the same in-memory test.
//
// Membership is exact and case-insensitive, matching the engine's cache: a
// CIDR entry is a literal string, not a prefix (the engine's lookupCidr serves
// the IOC cache, not reference sets). The set is read LIVE from the database on
// every query, so — unlike the engine's 120 s cache — ExQL sees an edit at once.
//
// An unknown set name is a typed REFUSAL, not an empty result: "0 rows" would
// read as "nothing in that list is here", which is the v76 silent-zero defect
// exactly. The refusal names the tenant's sets so the analyst can fix the query.
export interface ExqlRefSetResolution {
  tenantId: string;
  nameLower: string;
  /** Lower-cased members for the in-memory paths; bounded by REFERENCE_SET_LIMITS.entriesPerSet. */
  members: Set<string>;
}

export class ExQLReferenceSetError extends Error {
  readonly code = "EXQL_REFERENCE_SET";
  constructor(message: string, readonly exqlSource: string, readonly availableSets: string[]) {
    super(message);
    this.name = "ExQLReferenceSetError";
  }
}

const REFERENCE_SET_OPS: ReadonlySet<string> = new Set(["in_referenceset", "not_in_referenceset"]);
export function isReferenceSetFilter(f: { operator?: string } | null | undefined): boolean {
  return !!f && REFERENCE_SET_OPS.has(String(f.operator));
}

/** Every Filter a parsed query carries — base filters, `where` pipes and the legs of `where_or` groups. */
function collectQueryFilters(parsed: ParsedQuery): Filter[] {
  const out: Filter[] = [...parsed.filters];
  for (const p of parsed.pipes) {
    if (p.type === "where") out.push(p.args as unknown as Filter);
    else if (p.type === "where_or") for (const g of ((p.args as any).orGroups as Filter[][]) ?? []) out.push(...g);
  }
  return out;
}

/** The set name as the analyst wrote it, lower-cased and unquoted — the key the engine's cache uses too. */
function referenceSetNameKey(value: unknown): string {
  return String(value ?? "").trim().replace(/^["']|["']$/g, "").trim().toLowerCase();
}

async function listReferenceSetNames(tenantId: string): Promise<string[]> {
  const rows: Array<{ name: string }> = await db.select({ name: referencesets.name }).from(referencesets)
    .where(eq(referencesets.tenantId, tenantId)).orderBy(asc(referencesets.name)).limit(200);
  return [...new Set(rows.map((r: { name: string }) => String(r.name)))];
}

/**
 * Members of every set in `tenantId` named `nameLower` (case-insensitive — the
 * name is not unique per tenant in the schema, and the engine's cache folds
 * same-named sets together, so this does the same). `undefined` when no such
 * set exists, which the caller turns into a refusal.
 */
async function loadReferenceSetMembers(tenantId: string, nameLower: string): Promise<Set<string> | undefined> {
  const [exists] = await db.select({ n: sql<number>`count(*)::int` }).from(referencesets)
    .where(and(eq(referencesets.tenantId, tenantId), sql`lower(${referencesets.name}) = ${nameLower}`));
  if (!Number(exists?.n ?? 0)) return undefined;
  const rows: Array<{ v: string }> = await db.select({ v: sql<string>`lower(${referenceSetEntries.value})` })
    .from(referenceSetEntries)
    .innerJoin(referencesets, eq(referencesets.id, referenceSetEntries.referenceSetId))
    .where(and(
      eq(referenceSetEntries.tenantId, tenantId),
      eq(referencesets.tenantId, tenantId),
      sql`lower(${referencesets.name}) = ${nameLower}`,
    ))
    .limit(REFERENCE_SET_LIMITS.entriesPerSet);
  return new Set(rows.map((r: { v: string }) => String(r.v)));
}

/**
 * Resolve every reference-set filter in a parsed query for `tenantId`, on a
 * per-execution clone. The clone is not optional: parseExQL() caches
 * ParsedQuery objects by query text across tenants, so a resolution written
 * onto a cached Filter would be served, members and all, to the next tenant
 * that types the same query. Returns the input untouched when the query has no
 * reference-set filter (the common case pays one array scan).
 */
export async function withReferenceSetsResolved(parsed: ParsedQuery, tenantId: string | null): Promise<ParsedQuery> {
  if (!collectQueryFilters(parsed).some(isReferenceSetFilter)) return parsed;
  const cloneF = (f: Filter): Filter => ({ ...f });
  const clone: ParsedQuery = {
    ...parsed,
    filters: parsed.filters.map(cloneF),
    pipes: parsed.pipes.map((p) =>
      p.type === "where" ? { ...p, args: cloneF(p.args as unknown as Filter) as unknown as Record<string, any> }
      : p.type === "where_or" ? { ...p, args: { ...p.args, orGroups: (((p.args as any).orGroups as Filter[][]) ?? []).map((g) => g.map(cloneF)) } }
      : p),
  };
  if (clone.source !== "logs") {
    throw new ExQLReferenceSetError(
      `in_referenceset / not_in_referenceset apply to the logs source only (this query reads "${clone.source}")`,
      clone.source, []);
  }
  if (!tenantId) {
    throw new ExQLReferenceSetError(
      "in_referenceset / not_in_referenceset need a tenant context — a reference set is resolved by name inside one tenant, so a cross-tenant query cannot use them",
      clone.source, []);
  }
  const loaded = new Map<string, Set<string> | undefined>();
  for (const f of collectQueryFilters(clone)) {
    if (!isReferenceSetFilter(f)) continue;
    const nameLower = referenceSetNameKey(f.value);
    if (!nameLower) {
      throw new ExQLReferenceSetError(
        `${f.operator} needs a reference-set name, e.g. ${f.field} ${f.operator} "Known scanners"`,
        clone.source, await listReferenceSetNames(tenantId));
    }
    if (!loaded.has(nameLower)) loaded.set(nameLower, await loadReferenceSetMembers(tenantId, nameLower));
    const members = loaded.get(nameLower);
    if (!members) {
      const available = await listReferenceSetNames(tenantId);
      throw new ExQLReferenceSetError(
        `No reference set named "${String(f.value).trim()}" in this tenant${available.length ? ` — sets available: ${available.map((n) => `"${n}"`).join(", ")}` : " — none exist yet; create one on the Reference Sets page"}`,
        clone.source, available);
    }
    f._refSet = { tenantId, nameLower, members };
  }
  return clone;
}

/**
 * `(SELECT lower(value) …)` for a resolved filter: tenant-scoped on BOTH tables
 * and matched by the lower-cased set name, with every value a bind parameter.
 */
function referenceSetMembersSubquery(r: ExqlRefSetResolution): any {
  return sql`(SELECT lower(e.value) FROM reference_set_entries e INNER JOIN referencesets s ON s.id = e.reference_set_id WHERE s.tenant_id = ${r.tenantId} AND e.tenant_id = ${r.tenantId} AND lower(s.name) = ${r.nameLower})`;
}

/**
 * SQL for `<column> in_referenceset / not_in_referenceset` on a plain column.
 * Exported so the gate can render it and assert the set name never appears in
 * the SQL text (only in the parameter list). Unresolved → `1=0` in BOTH
 * directions: a negation that cannot see its set must not pass every row.
 * The negation is NULL-inclusive, like every other not_* operator here.
 */
export function referenceSetMembershipSql(colExpr: any, filter: Filter): any {
  const r = filter._refSet;
  if (!r || !r.tenantId || !r.nameLower) return sql`1=0`;
  const members = referenceSetMembersSubquery(r);
  const lowered = sql`lower((${colExpr})::text)`;
  if (filter.operator === "not_in_referenceset") return sql`(${colExpr} IS NULL OR NOT (${lowered} IN ${members}))`;
  return sql`${lowered} IN ${members}`;
}

/** The same test for a normalized_payload node that may be an array (member-wise) or a scalar. */
function referenceSetMembershipJsonSql(jsonNode: any, jsonExpr: any, filter: Filter): any {
  const r = filter._refSet;
  if (!r || !r.tenantId || !r.nameLower) return sql`1=0`;
  const members = referenceSetMembersSubquery(r);
  const any = sql`(CASE WHEN jsonb_typeof(${jsonNode}) = 'array'
    THEN EXISTS (SELECT 1 FROM jsonb_array_elements_text(${jsonNode}) AS _m(v) WHERE lower(_m.v) IN ${members})
    ELSE lower(${jsonExpr}) IN ${members} END)`;
  if (filter.operator === "not_in_referenceset") return sql`(${jsonExpr} IS NULL OR NOT ${any})`;
  return any;
}

/** In-memory membership for residual (historical-tier) and computed-field rows. */
function referenceSetMembershipInMemory(rowStr: string, f: Filter): boolean {
  const m = f._refSet?.members;
  if (!m) return false; // unresolved → fail closed, both directions
  const present = rowStr !== "" && m.has(rowStr.toLowerCase());
  return f.operator === "not_in_referenceset" ? !present : present;
}

type PipeType =
  | "where" | "where_or" | "top" | "rare" | "count" | "sort" | "head" | "tail" | "timeline"
  | "stats" | "enrich" | "dedup" | "table" | "eval" | "search" | "rename"
  | "sample" | "fillnull" | "fields" | "extract" | "timechart" | "format"
  | "streamstats" | "eventstats" | "mvexpand" | "rex" | "delta" | "accum"
  | "addtotals" | "transpose" | "ioclookup" | "bin" | "replace" | "coalesce"
  | "concatv" | "split" | "urldecode" | "base64decode" | "len" | "risk" | "lookup"
  | "transaction" | "sequence" | "makeresults" | "multisort" | "multistats" | "join";

interface Pipe {
  type: PipeType;
  args: Record<string, any>;
}

// ── Time Parsing ─────────────────────────────────────────────────────────────

/**
 * Mask every quoted span (double- or single-quoted, backslash-escape aware,
 * same scan the pipe-splitter below already uses) to spaces, preserving the
 * string's length and its quote characters. A caller matches a regex against
 * the masked copy and then removes the SAME span from the real string by
 * position (`match.index`/`match[0].length`) — never by `.replace(text, "")`,
 * which would target the first textual occurrence even when that occurrence
 * sits inside a quote the regex was never meant to see.
 *
 * M-102-01 (Differential Hotfix Assessment, 2026-10-01): parseTimeRange()
 * used to match straight against the raw query, so `message:"last 1h"` had
 * its quoted literal read as a real relative-time window — the quoted text
 * vanished from the filter and an unrelated 1-hour clock window got injected
 * in its place.
 */
export function maskQuotedLiterals(s: string): string {
  let out = "";
  let inQ: string | null = null;
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (!inQ && (c === '"' || c === "'")) { inQ = c; out += c; }
    else if (inQ && c === inQ && s[i - 1] !== "\\") { inQ = null; out += c; }
    else if (inQ) out += " ";
    else out += c;
  }
  return out;
}

/** Remove a regex match found against a MASKED copy from the real string, by position. */
function stripMatchByPosition(real: string, m: RegExpMatchArray): string {
  const idx = m.index ?? real.indexOf(m[0]);
  return (real.slice(0, idx) + real.slice(idx + m[0].length)).trim();
}

export function parseTimeRange(query: string): { start?: Date; end?: Date; cleaned: string } {
  let start: Date | undefined;
  let end: Date | undefined;
  let cleaned = query;

  // Named ranges: today, yesterday, this week, this month, this year, last week, last month, last quarter, last year
  const namedMatch = maskQuotedLiterals(cleaned).match(/\b(today|yesterday|this\s+week|this\s+month|this\s+year|last\s+week|last\s+month|last\s+quarter|last\s+year)\b/i);
  if (namedMatch) {
    const now = new Date();
    const name = namedMatch[1].toLowerCase().replace(/\s+/g, " ");
    if (name === "today") {
      start = new Date(now.getFullYear(), now.getMonth(), now.getDate());
      end = now;
    } else if (name === "yesterday") {
      // Use the calendar constructor (like the other named ranges), not a fixed
      // 86,400,000 ms subtraction: on a DST-transition day the previous day isn't
      // exactly 24h, so ms-subtraction dropped the 00:00–01:00 slice of yesterday.
      start = new Date(now.getFullYear(), now.getMonth(), now.getDate() - 1);
      end = new Date(now.getFullYear(), now.getMonth(), now.getDate());
    } else if (name === "this week") {
      const day = now.getDay();
      const offset = day === 0 ? 6 : day - 1;
      start = new Date(now.getFullYear(), now.getMonth(), now.getDate() - offset);
      end = now;
    } else if (name === "this month") {
      start = new Date(now.getFullYear(), now.getMonth(), 1);
      end = now;
    } else if (name === "this year") {
      start = new Date(now.getFullYear(), 0, 1);
      end = now;
    } else if (name === "last week") {
      const day = now.getDay();
      const offset = day === 0 ? 6 : day - 1;
      const thisMonday = new Date(now.getFullYear(), now.getMonth(), now.getDate() - offset);
      // Calendar-day arithmetic (a DST change inside the week makes it != 168h).
      start = new Date(now.getFullYear(), now.getMonth(), now.getDate() - offset - 7);
      end = thisMonday;
    } else if (name === "last month") {
      const d = new Date(now.getFullYear(), now.getMonth(), 1);
      start = new Date(d.getFullYear(), d.getMonth() - 1, 1);
      end = d;
    } else if (name === "last quarter") {
      const q = Math.floor(now.getMonth() / 3);
      if (q === 0) {
        start = new Date(now.getFullYear() - 1, 9, 1);
        end = new Date(now.getFullYear(), 0, 1);
      } else {
        start = new Date(now.getFullYear(), (q - 1) * 3, 1);
        end = new Date(now.getFullYear(), q * 3, 1);
      }
    } else if (name === "last year") {
      start = new Date(now.getFullYear() - 1, 0, 1);
      end = new Date(now.getFullYear(), 0, 1);
    }
    cleaned = stripMatchByPosition(cleaned, namedMatch);
  }

  // "last Nh" / "last Nd" / "last Nm" / "last Nw"
  if (!start) {
    const lastMatch = maskQuotedLiterals(cleaned).match(/\blast\s+(\d+)\s*(h|hr|hour|hours|d|day|days|m|min|minute|minutes|w|week|weeks)\b/i);
    if (lastMatch) {
      const n = parseInt(lastMatch[1]);
      if (n <= 0 || n > 10000) throw new Error(`Invalid time range value: ${n}. Must be between 1 and 10000.`);
      const unit = lastMatch[2].charAt(0).toLowerCase();
      const ms = unit === "h" ? n * 3600000 : unit === "d" ? n * 86400000 : unit === "w" ? n * 604800000 : n * 60000;
      start = new Date(Date.now() - ms);
      end = new Date();   // implicit upper bound: exclude future-dated records
      cleaned = stripMatchByPosition(cleaned, lastMatch);
    }
  }

  // "from YYYY-MM-DD to YYYY-MM-DD" / "from YYYY-MM-DD"
  if (!start) {
    const fromToMatch = maskQuotedLiterals(cleaned).match(/\bfrom\s+(\d{4}-\d{2}-\d{2}(?:[T ][\d:]+(?:Z|[+-]\d{2}:?\d{2})?)?)\s+to\s+(\d{4}-\d{2}-\d{2}(?:[T ][\d:]+(?:Z|[+-]\d{2}:?\d{2})?)?)/i);
    if (fromToMatch) {
      const ds = new Date(fromToMatch[1].replace(" ", "T"));
      const de = new Date(fromToMatch[2].replace(" ", "T") + (fromToMatch[2].length === 10 ? "T23:59:59Z" : ""));
      if (!isNaN(ds.getTime())) start = ds;
      if (!isNaN(de.getTime())) end = de;
      cleaned = stripMatchByPosition(cleaned, fromToMatch);
    } else {
      const fromMatch = maskQuotedLiterals(cleaned).match(/\bfrom\s+(\d{4}-\d{2}-\d{2}(?:[T ][\d:]+(?:Z|[+-]\d{2}:?\d{2})?)?)/i);
      if (fromMatch) {
        const d = new Date(fromMatch[1].replace(" ", "T"));
        if (!isNaN(d.getTime())) start = d;
        cleaned = stripMatchByPosition(cleaned, fromMatch);
      }
    }
  }

  // "since YYYY-MM-DD[T...]"
  if (!start) {
    const sinceMatch = maskQuotedLiterals(cleaned).match(/\bsince\s+(\d{4}-\d{2}-\d{2}(?:[T ][\d:]+(?:Z|[+-]\d{2}:?\d{2})?)?)/i);
    if (sinceMatch) {
      const d = new Date(sinceMatch[1].replace(" ", "T"));
      if (!isNaN(d.getTime())) start = d;
      cleaned = stripMatchByPosition(cleaned, sinceMatch);
    }
  }

  // "after YYYY-MM-DD[[ T]HH:MM[:SS][Z|±HH:MM]]"
  const afterMatch = maskQuotedLiterals(cleaned).match(/\bafter\s+(\d{4}-\d{2}-\d{2}(?:[T ][\d:]+(?:Z|[+-]\d{2}:?\d{2})?)?)/i);
  if (afterMatch) {
    const d = new Date(afterMatch[1].replace(" ", "T"));
    if (!isNaN(d.getTime())) start = d;
    cleaned = stripMatchByPosition(cleaned, afterMatch);
  }

  // "before YYYY-MM-DD[[ T]HH:MM[:SS][Z|±HH:MM]]"
  const beforeMatch = maskQuotedLiterals(cleaned).match(/\bbefore\s+(\d{4}-\d{2}-\d{2}(?:[T ][\d:]+(?:Z|[+-]\d{2}:?\d{2})?)?)/i);
  if (beforeMatch) {
    const d = new Date(beforeMatch[1].replace(" ", "T"));
    if (!isNaN(d.getTime())) end = d;
    cleaned = stripMatchByPosition(cleaned, beforeMatch);
  }

  // "between YYYY-MM-DD[T...] and YYYY-MM-DD[T...]"
  const betweenMatch = maskQuotedLiterals(cleaned).match(/\bbetween\s+(\d{4}-\d{2}-\d{2}(?:[T ][\d:]+(?:Z|[+-]\d{2}:?\d{2})?)?)\s+and\s+(\d{4}-\d{2}-\d{2}(?:[T ][\d:]+(?:Z|[+-]\d{2}:?\d{2})?)?)/i);
  if (betweenMatch) {
    const ds = new Date(betweenMatch[1].replace(" ", "T"));
    // Extend a bare end date to end-of-day so the range is INCLUSIVE (end is
    // applied with lte). Without this `between 2024-01-01 and 2024-01-10` parsed
    // the end as Jan-10 00:00 and excluded all of Jan 10 — while the sibling
    // `from … to …` clause (which does append end-of-day) included it.
    const de = new Date(betweenMatch[2].replace(" ", "T") + (betweenMatch[2].length === 10 ? "T23:59:59Z" : ""));
    if (!isNaN(ds.getTime())) start = ds;
    if (!isNaN(de.getTime())) end = de;
    cleaned = stripMatchByPosition(cleaned, betweenMatch);
  }

  return { start, end, cleaned };
}

/**
 * True when the query already carries SOMETHING the engine will turn into a
 * real time bound — everything parseTimeRange() recognizes (named range,
 * "last Nh/d/w/m", from/since/after/before/between) PLUS the colon shortcuts
 * `since:YYYY-MM-DD` / `before:YYYY-MM-DD` that are layered on afterward,
 * inside the base-segment scan, not inside parseTimeRange() itself — asked
 * the same way the engine itself would answer it (parseExQLQuery's own
 * resolved timeRange), not by re-guessing a shorter, separately-maintained
 * list of patterns.
 *
 * M-102-02 (Differential Hotfix Assessment, 2026-10-01): the route-level
 * guard deciding whether to inject the Time Range dropdown onto a typed ExQL
 * query recognized only a bare `after`/`before` and a numeric `last Nh/d/w/m`
 * — not `since:YYYY-MM-DD` (the colon shortcut) or a named range
 * (`today`, `last week`, …) — and tested the raw string, so a token sitting
 * inside a quoted literal (`message:"last 1h"`) could also be misread as the
 * query's own real time bound. Delegating to the full parser removes every
 * one of those gaps at once and can never drift from what the engine
 * actually resolves. A refused query (parseExQLQuery throws) still counts as
 * "has its own token" — it will fail validation on its own merits, and the
 * guard's only job is to not layer a second, unrelated bound on it.
 */
export function queryHasExplicitTimeToken(query: string): boolean {
  try {
    const { timeRange } = parseExQLQuery(query);
    return !!(timeRange?.start || timeRange?.end);
  } catch {
    return true;
  }
}

// ── Query Parser ─────────────────────────────────────────────────────────────

const _PARSE_CACHE_MAX = 512;
const _parseCache = new Map<string, ParsedQuery>();

const _MAX_QUERY_LENGTH = 8_000;

// ── Opaque observable protection (B52-EXQL-001) ─────────────────────────────
// Keyword extraction strips routing words with dozens of \b-anchored global
// replacements. In JavaScript `-`, `.`, `/`, `\` and `@` are all word
// boundaries, so `\baudit\b` matches the middle of an observable an analyst
// copied straight out of a log: `B52-AUDIT-TENANT-B-1787186623648` came back
// out as `B52--TENANT-B-1787186623648`, a keyword that matches nothing, and
// the search reported zero rows for an event sitting in the tenant.
//
// Underscore-joined identifiers were never exposed — `_` is a \w character, so
// `\b` does not split on it. That is exactly why the routing-word lists can go
// on spelling their multi-word entries `brute_force` and `network_flow`
// untouched by this: only the separators that really are word boundaries need
// cover, so protecting them costs the routing vocabulary nothing.
//
// maskObservables() swaps each such token for a placeholder no strip rule can
// match and hands back a restore(); the caller unmasks once the strips have
// run. A value belonging to a `field:value` / `field=value` shortcut is left
// alone deliberately — those must still be removed by the explicit shortcut
// rules — so a match never starts immediately after a `:` or `=`.
const _OBSERVABLE_RX = new RegExp(
  "(?<![:=])(?:" + [
    String.raw`[A-Za-z]:[\\/][^\s|"']*`,                            // C:\Windows\System32
    String.raw`[A-Za-z0-9_.-]+[\\/][^\s|"']*`,                      // /var/log/auth.log, UNC, URL tail
    String.raw`[\\/][A-Za-z0-9_.-][^\s|"']*`,                       // leading-slash path
    String.raw`\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}`,   // email / UPN
    String.raw`\bCVE-\d{4}-\d{4,7}\b`,                              // CVE id
    String.raw`\b(?:[A-Fa-f0-9]{32}|[A-Fa-f0-9]{40}|[A-Fa-f0-9]{64})\b`, // md5 / sha1 / sha256
    String.raw`\b(?:[A-Za-z0-9_]+-)+[A-Za-z0-9_]+\b`,               // hyphenated identifier
    String.raw`\b(?:[A-Za-z0-9_-]+\.)+[A-Za-z]{2,}\b`,              // FQDN / domain / file.ext
  ].join("|") + ")", "g");

const _OBS_OPEN = "\uE000";
const _OBS_CLOSE = "\uE001";

// A bare IPv4 or CIDR belongs to the ip:/cidr: filters, which strip it from the
// keyword text themselves. Masking it would hide it from those rules and leave
// it behind as a literal keyword, so it stays visible.
const _BARE_IP_RX = /^\d{1,3}(?:\.\d{1,3}){3}(?:\/\d{1,2})?$/;

function maskObservables(s: string): { masked: string; restore: (t: string) => string } {
  const kept: string[] = [];
  const masked = s.replace(_OBSERVABLE_RX, (tok) =>
    _BARE_IP_RX.test(tok) ? tok : `${_OBS_OPEN}${kept.push(tok) - 1}${_OBS_CLOSE}`);
  if (!kept.length) return { masked: s, restore: (t) => t };
  const rx = new RegExp(`${_OBS_OPEN}(\\d+)${_OBS_CLOSE}`, "g");
  return { masked, restore: (t: string) => t.replace(rx, (_m, i) => kept[Number(i)] ?? "") };
}

// A leading token that reads as a copied identifier rather than a source name
// (hyphen-joined AND carrying a digit, e.g. `AUDIT-B52-TENANT-B-17871866`).
// Without this, the `^audit\b`-style source-prefix rules below claim the first
// segment of such an identifier and route the whole search to a virtual source
// the analyst never asked for. Digit-free compounds like `dns-tunnel` keep
// their existing routing.
function startsWithOpaqueIdentifier(baseSegment: string): boolean {
  const lead = baseSegment.trim().match(/^(?:[A-Za-z0-9_]+-)+[A-Za-z0-9_]+/)?.[0];
  return !!lead && /\d/.test(lead);
}

function parseExQL(rawQuery: string): ParsedQuery {
  // Hard cap — reject absurdly long inputs (ReDoS / memory exhaustion)
  if (rawQuery.length > _MAX_QUERY_LENGTH) {
    return { source: "logs", filters: [], pipes: [], limit: 1000, timeRange: undefined };
  }
  const cached = _parseCache.get(rawQuery);
  if (cached) {
    // LRU: move to end by delete+re-insert
    _parseCache.delete(rawQuery);
    _parseCache.set(rawQuery, cached);
    return cached;
  }
  const result = _parseExQLRaw(rawQuery);
  if (_parseCache.size >= _PARSE_CACHE_MAX) {
    _parseCache.delete(_parseCache.keys().next().value!);  // evict LRU (oldest = first in Map)
  }
  _parseCache.set(rawQuery, result);
  return result;
}

function _parseExQLRaw(rawQuery: string): ParsedQuery {
  // If query starts with a bare aggregation/pipe command (no base query), prepend implicit base
  let rawQueryFixed = rawQuery.trim();

  // ── SQL-style ExQL → pipe form ─────────────────────────────────────────────
  // SELECT <cols> FROM <source> [WHERE …] [GROUP BY f] [ORDER BY f [dir]]
  // [LIMIT n] [OFFSET n] is documented ExQL surface syntax, but the pipe
  // parser below had no notion of it: the SELECT/FROM/GROUP BY tokens survived
  // into the keyword extractor as literal search terms, silently poisoning the
  // filter (v2.1002 audit DEF-002 follow-through — the classifier fix routes
  // these queries here, so the engine must genuinely parse them). Rewrite to
  // the equivalent pipe query and let the existing parser do the rest.
  {
    const sqlM = rawQueryFixed.match(
      /^select\s+(.+?)\s+from\s+(\w+)(?:\s+where\s+(.+?))?(?:\s+group\s+by\s+([\w.]+))?(?:\s+order\s+by\s+([\w.]+)(?:\s+(asc|desc))?)?(?:\s+limit\s+(\d+))?(?:\s+offset\s+\d+)?\s*;?\s*$/is,
    );
    if (sqlM) {
      const [, colsRaw, src, whereRaw, groupField, orderField, orderDir, limitRaw] = sqlM;
      const cols = colsRaw.trim();
      let base = src.toLowerCase();
      if (whereRaw) base += ` ${whereRaw.trim()}`;
      const pipes: string[] = [];
      const isCountStar = (s: string) => /^count\s*\(\s*\*?\s*\)$/i.test(s.trim());
      if (groupField) {
        // SELECT f, COUNT(*) … GROUP BY f → count by f
        pipes.push(`count by ${groupField.trim()}`);
      } else if (isCountStar(cols)) {
        pipes.push("stats count");
      } else if (cols !== "*" && !/[()]/.test(cols)) {
        pipes.push(`table ${cols}`);
      }
      if (orderField) pipes.push(`sort ${orderField} ${(orderDir ?? "desc").toLowerCase()}`);
      if (limitRaw) pipes.push(`head ${Math.max(1, parseInt(limitRaw, 10) || 1)}`);
      // OFFSET is pagination — handled by the executeExQL offset parameter,
      // not the query text; dropped from the rewrite.
      rawQueryFixed = pipes.length ? `${base} | ${pipes.join(" | ")}` : base;
    }
  }
  if (/^(count\s+by|top\s+\d+|rare\s+\d+|stats\s+|timechart\s+|sort\s+|table\s+|dedup\s+|head\s+\d+|tail\s+\d+|regex\s+|where\s+|eval\s+|ioclookup\s+|risk\b|streamstats\s+|eventstats\s+|delta\s+|accum\s+|transaction\s+|extract\s+|multistats\s+)/i.test(rawQueryFixed)) {
    rawQueryFixed = "last 24h | " + rawQueryFixed;
  }
  // makeresults as standalone query — treat it as a pipe after a dummy base
  if (/^makeresults\b/i.test(rawQueryFixed)) {
    rawQueryFixed = "last 1h | " + rawQueryFixed;
  }
  const { start: parsedStart, end: parsedEnd, cleaned } = parseTimeRange(rawQueryFixed);
  let start = parsedStart;
  let end = parsedEnd;

  const normalised = cleaned.startsWith("|") ? cleaned.slice(1).trim() : cleaned;
  // Split on | but not inside quoted strings ("..." or '...')
  const segments: string[] = [];
  let seg = "", inQ: string | null = null;
  for (let i = 0; i < normalised.length; i++) {
    const c = normalised[i];
    if (!inQ && (c === '"' || c === "'")) { inQ = c; seg += c; }
    else if (inQ && c === inQ && normalised[i - 1] !== "\\") { inQ = null; seg += c; }
    else if (!inQ && c === "|") { const t = seg.trim(); if (t) segments.push(t); seg = ""; }
    else { seg += c; }
  }
  const tail = seg.trim(); if (tail) segments.push(tail);

  if (segments.length === 0) {
    return { source: "logs", filters: [], pipes: [], timeRange: (start || end) ? { start, end } : undefined, limit: 1000 };
  }

  const baseSegment = cleaned.startsWith("|") ? "" : segments[0];
  const pipeSegments = cleaned.startsWith("|") ? segments : segments.slice(1);

  const filters: Filter[] = [];

  // ── Determine source table ──
  let source: ExQLSource = "logs";

  // Pre-check: handle OR chains of pure virtual-source keywords (e.g. "blocked OR failed",
  // "auth OR firewall", "scanning OR lateral"). When ALL OR terms are recognized virtual source
  // keywords, add ALL matching _virtual_* filters now so the execution phase can OR them together.
  // Without this, only the FIRST term matches (via the ^-anchored routing below) and the rest
  // are silently dropped, causing wrong result counts.
  if (/\bOR\b/i.test(baseSegment) && !/source:/i.test(baseSegment)) {
    const _orTerms = baseSegment.split(/\s+OR\s+/i).map(t => t.trim());
    const _virtualPatterns: { re: RegExp; field: string; value: string }[] = [
      { re: /^(?:blocked|denied|denials?|drop(?:ped|s)?)\b/i, field: "_virtual_blocked",   value: "blocked" },
      { re: /^(?:fail(?:ed|ures?)|errors?)\b/i,               field: "_virtual_failed",    value: "failed" },
      { re: /^auth\b/i,                                        field: "_virtual_auth",      value: "auth" },
      { re: /^firewall\b/i,                                    field: "_virtual_firewall",  value: "firewall" },
      { re: /^(?:web|proxy)\b/i,                               field: "_virtual_web",       value: "web" },
      { re: /^dns\b/i,                                         field: "_virtual_dns",       value: "dns" },
      { re: /^(?:endpoint|edr)\b/i,                            field: "_virtual_endpoint",  value: "endpoint" },
      { re: /^cloud\b/i,                                       field: "_virtual_cloud",     value: "cloud" },
      { re: /^(?:email_logs?|email)\b/i,                       field: "_virtual_email",     value: "email" },
      { re: /^vpn\b/i,                                         field: "_virtual_vpn",       value: "vpn" },
      { re: /^(?:database|db)\b/i,                             field: "_virtual_database",  value: "database" },
      { re: /^malware\b/i,                                     field: "_virtual_malware",   value: "malware" },
      { re: /^(?:intrusion|ids|ips)\b/i,                       field: "_virtual_intrusion", value: "intrusion" },
      { re: /^phishing\b/i,                                    field: "_virtual_phishing",  value: "phishing" },
      { re: /^waf\b/i,                                         field: "_virtual_waf",       value: "waf" },
      { re: /^dlp\b/i,                                         field: "_virtual_dlp",       value: "dlp" },
      { re: /^(?:vuln|vulnerability|scanner)\b/i,              field: "_virtual_vuln",      value: "vuln" },
      { re: /^(?:container|k8s|kubernetes|docker)\b/i,         field: "_virtual_container", value: "container" },
      { re: /^(?:winlog|windows|winevent)\b/i,                 field: "_virtual_winlog",    value: "winlog" },
      { re: /^sysmon\b/i,                                      field: "_virtual_sysmon",    value: "sysmon" },
      { re: /^(?:linux|syslog)\b/i,                            field: "_virtual_linux",     value: "linux" },
      { re: /^(?:network_flow|netflow|flow)\b/i,               field: "_virtual_netflow",   value: "netflow" },
      { re: /^iam\b/i,                                         field: "_virtual_iam",       value: "iam" },
      { re: /^audit\b/i,                                       field: "_virtual_audit",     value: "audit" },
      { re: /^(?:ssh|sftp)\b/i,                                field: "_virtual_ssh",       value: "ssh" },
      { re: /^rdp\b/i,                                         field: "_virtual_rdp",       value: "rdp" },
      { re: /^smb\b/i,                                         field: "_virtual_smb",       value: "smb" },
      { re: /^(?:ldap|activedirectory|ad_logs?)\b/i,           field: "_virtual_ldap",      value: "ldap" },
      { re: /^kerberos\b/i,                                    field: "_virtual_kerberos",  value: "kerberos" },
      { re: /^(?:aws|cloudtrail)\b/i,                          field: "_virtual_aws",       value: "aws" },
      { re: /^(?:azure|azuread|entra)\b/i,                     field: "_virtual_azure",     value: "azure" },
      { re: /^(?:gcp|googlecloud|bigquery)\b/i,                field: "_virtual_gcp",       value: "gcp" },
      { re: /^ransomware\b/i,                                   field: "_virtual_ransomware",value: "ransomware" },
      { re: /^(?:exploit(?:ation)?|shellcode)\b/i,              field: "_virtual_exploit",   value: "exploit" },
      { re: /^(?:c2|c2traffic|beacon(?:ing)?|command_control)\b/i, field: "_virtual_c2",    value: "c2" },
      { re: /^(?:scanning?|recon(?:naissance)?|nmap)\b/i,      field: "_virtual_scanning",  value: "scanning" },
      { re: /^(?:bruteforce|brute_force|spray)\b/i,             field: "_virtual_bruteforce",value: "bruteforce" },
      { re: /^(?:lateral|lateral_movement|pivot(?:ing)?)\b/i,  field: "_virtual_lateral",   value: "lateral" },
      { re: /^(?:exfil(?:tration)?|data_theft)\b/i,            field: "_virtual_exfil",     value: "exfil" },
      { re: /^(?:honeypot|canary|deception)\b/i,               field: "_virtual_honeypot",  value: "honeypot" },
      { re: /^(?:threats?|high_threat)\b/i,                    field: "_virtual_threats",   value: "threats" },
      { re: /^(?:anomal(?:y|ies)|ueba)\b/i,                    field: "_virtual_anomalies", value: "anomalies" },
      { re: /^(?:privileged|elevated|sudo)\b/i,                field: "_virtual_privileged",value: "privileged" },
      { re: /^(?:admin(?:istrator)?)\b/i,                      field: "_virtual_admin",     value: "admin" },
      { re: /^(?:insider|insider_threat)\b/i,                  field: "_virtual_insider",   value: "insider" },
      { re: /^(?:supply_chain|thirdparty|third_party|vendor)\b/i, field: "_virtual_supply_chain", value: "supply_chain" },
      { re: /^(?:backup|restore|snapshot|dr)\b/i,              field: "_virtual_backup",    value: "backup" },
      { re: /^spam\b/i,                                         field: "_virtual_spam",      value: "spam" },
    ];
    const _matchedVirtuals: { field: string; value: string }[] = [];
    let _allVirtual = true;
    for (const term of _orTerms) {
      let _termMatched = false;
      for (const vp of _virtualPatterns) {
        if (vp.re.test(term)) { _matchedVirtuals.push({ field: vp.field, value: vp.value }); _termMatched = true; break; }
      }
      if (!_termMatched) { _allVirtual = false; break; }
    }
    if (_allVirtual && _matchedVirtuals.length > 1) {
      // Deduplicate (same virtual source named twice)
      const _seen = new Set<string>();
      source = "logs";
      for (const mv of _matchedVirtuals) {
        if (!_seen.has(mv.field)) { _seen.add(mv.field); filters.push({ field: mv.field, operator: "=", value: mv.value }); }
      }
    }
  }
  const _skipSingleVirtualRouting = filters.some(f => f.field.startsWith("_virtual_"));

  if (_skipSingleVirtualRouting) { /* OR-chain of virtual sources already handled above */ }
  else if (startsWithOpaqueIdentifier(baseSegment)) { /* copied identifier, not a source name (B52-EXQL-001) */ }
  else if (/^logs?\b/i.test(baseSegment))                { source = "logs"; /* explicit "logs" keyword — already default */ }
  else if (/^alerts?\b/i.test(baseSegment))         { source = "alerts"; }
  else if (/^offenses?\b/i.test(baseSegment))        { source = "offenses"; }
  else if (/^blade:anomal/i.test(baseSegment))       { source = "anomalies"; }
  else if (/^blade:profile/i.test(baseSegment))      { source = "profiles"; }
  else if (/^blade:ioc/i.test(baseSegment))          { source = "iocs"; }
  else if (/^blade:asset/i.test(baseSegment))        { source = "assets"; }
  else if (/^blade:rule/i.test(baseSegment))         { source = "rules"; }
  else if (/^blade:user/i.test(baseSegment))         { source = "users"; }
  else if (/^blade:playbook/i.test(baseSegment))     { source = "playbooks"; }
  else if (/^blade:agent/i.test(baseSegment))        { source = "agents"; }
  // blade:X security-product shortcuts → virtual log filters
  else if (/^blade:firewall/i.test(baseSegment))     { source = "logs"; filters.push({ field: "_virtual_firewall",  operator: "=", value: "firewall" }); }
  else if (/^blade:(?:ids|ips|intrusion)/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_intrusion", operator: "=", value: "intrusion" }); }
  else if (/^blade:waf/i.test(baseSegment))          { source = "logs"; filters.push({ field: "_virtual_waf",       operator: "=", value: "waf" }); }
  else if (/^blade:dlp/i.test(baseSegment))          { source = "logs"; filters.push({ field: "_virtual_dlp",       operator: "=", value: "dlp" }); }
  else if (/^blade:auth/i.test(baseSegment))         { source = "logs"; filters.push({ field: "_virtual_auth",      operator: "=", value: "auth" }); }
  else if (/^blade:dns/i.test(baseSegment))          { source = "logs"; filters.push({ field: "_virtual_dns",       operator: "=", value: "dns" }); }
  else if (/^blade:(?:endpoint|edr)/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_endpoint", operator: "=", value: "endpoint" }); }
  else if (/^blade:cloud/i.test(baseSegment))        { source = "logs"; filters.push({ field: "_virtual_cloud",     operator: "=", value: "cloud" }); }
  else if (/^blade:(?:web|proxy)/i.test(baseSegment)){ source = "logs"; filters.push({ field: "_virtual_web",       operator: "=", value: "web" }); }
  else if (/^blade:vpn/i.test(baseSegment))          { source = "logs"; filters.push({ field: "_virtual_vpn",       operator: "=", value: "vpn" }); }
  else if (/^blade:(?:db|database)/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_database", operator: "=", value: "database" }); }
  else if (/^blade:(?:email|mail)/i.test(baseSegment)){ source = "logs"; filters.push({ field: "_virtual_email",    operator: "=", value: "email" }); }
  else if (/^blade:malware/i.test(baseSegment))      { source = "logs"; filters.push({ field: "_virtual_malware",   operator: "=", value: "malware" }); }
  else if (/^blade:phishing/i.test(baseSegment))     { source = "logs"; filters.push({ field: "_virtual_phishing",  operator: "=", value: "phishing" }); }
  else if (/^blade:logs?/i.test(baseSegment))        { source = "logs"; }
  // blade:vendor catch-all — filter logs by source name containing the vendor keyword
  else if (/^blade:(\w[\w.-]*)/i.test(baseSegment)) {
    const vendorM = baseSegment.match(/^blade:(\w[\w.-]*)/i);
    if (vendorM) { source = "logs"; filters.push({ field: "source", operator: "contains", value: vendorM[1] }); }
  }
  else if (/^iocs?\b(?!\s*[=!><])/i.test(baseSegment))            { source = "iocs"; }
  else if (/^(?:assets?\b|^network\b)(?!\s*[=!><])/i.test(baseSegment)) { source = "assets"; }
  else if (/^(?:rules?\b|correlations?\b)(?!\s*[=!><])/i.test(baseSegment)) { source = "rules"; }
  else if (/^users?\b(?!:|\s*[=!><])/i.test(baseSegment))      { source = "users"; }
  else if (/^playbooks?\b(?!\s*[=!><])/i.test(baseSegment))     { source = "playbooks"; }
  else if (/^agents?\b(?!\s*[=!><])/i.test(baseSegment))        { source = "agents"; }
  else if (/^tenants?\b(?!\s*[=!><])/i.test(baseSegment))       { source = "tenants"; }
  // Virtual sources — all map to securityLogs with category/source OR conditions
  else if (/^auth\b/i.test(baseSegment))            { source = "logs"; filters.push({ field: "_virtual_auth",      operator: "=", value: "auth" }); }
  else if (/^firewall\b/i.test(baseSegment))        { source = "logs"; filters.push({ field: "_virtual_firewall",  operator: "=", value: "firewall" }); }
  else if (/^(?:web|proxy)\b/i.test(baseSegment))   { source = "logs"; filters.push({ field: "_virtual_web",       operator: "=", value: "web" }); }
  else if (/^dns\b/i.test(baseSegment))             { source = "logs"; filters.push({ field: "_virtual_dns",       operator: "=", value: "dns" }); }
  else if (/^(?:endpoint|edr)\b/i.test(baseSegment)){ source = "logs"; filters.push({ field: "_virtual_endpoint",  operator: "=", value: "endpoint" }); }
  else if (/^cloud\b/i.test(baseSegment))           { source = "logs"; filters.push({ field: "_virtual_cloud",     operator: "=", value: "cloud" }); }
  else if (/^(?:email_logs?|email)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_email", operator: "=", value: "email" }); }
  else if (/^vpn\b/i.test(baseSegment))             { source = "logs"; filters.push({ field: "_virtual_vpn",       operator: "=", value: "vpn" }); }
  else if (/^(?:database|db)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_database",  operator: "=", value: "database" }); }
  else if (/^malware\b/i.test(baseSegment))         { source = "logs"; filters.push({ field: "_virtual_malware",   operator: "=", value: "malware" }); }
  else if (/^(?:intrusion|ids|ips)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_intrusion", operator: "=", value: "intrusion" }); }
  else if (/^phishing\b/i.test(baseSegment))        { source = "logs"; filters.push({ field: "_virtual_phishing",   operator: "=", value: "phishing" }); }
  else if (/^waf\b/i.test(baseSegment))             { source = "logs"; filters.push({ field: "_virtual_waf",        operator: "=", value: "waf" }); }
  else if (/^dlp\b/i.test(baseSegment))             { source = "logs"; filters.push({ field: "_virtual_dlp",        operator: "=", value: "dlp" }); }
  else if (/^(?:vuln|vulnerability|scanner)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_vuln", operator: "=", value: "vuln" }); }
  else if (/^(?:container|k8s|kubernetes|docker)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_container", operator: "=", value: "container" }); }
  else if (/^(?:winlog|windows|winevent)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_winlog", operator: "=", value: "winlog" }); }
  else if (/^sysmon\b/i.test(baseSegment))          { source = "logs"; filters.push({ field: "_virtual_sysmon",     operator: "=", value: "sysmon" }); }
  else if (/^(?:linux|syslog)\b/i.test(baseSegment)){ source = "logs"; filters.push({ field: "_virtual_linux",      operator: "=", value: "linux" }); }
  else if (/^(?:network_flow|netflow|flow)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_netflow", operator: "=", value: "netflow" }); }
  else if (/^(?:application|app_logs?)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_application", operator: "=", value: "application" }); }
  else if (/^iam\b/i.test(baseSegment))             { source = "logs"; filters.push({ field: "_virtual_iam",        operator: "=", value: "iam" }); }
  else if (/^audit\b/i.test(baseSegment))           { source = "logs"; filters.push({ field: "_virtual_audit",      operator: "=", value: "audit" }); }
  else if (/^cdn\b/i.test(baseSegment))             { source = "logs"; filters.push({ field: "_virtual_cdn",        operator: "=", value: "cdn" }); }
  else if (/^(?:api|api_gateway)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_api",   operator: "=", value: "api" }); }
  else if (/^osquery\b/i.test(baseSegment))         { source = "logs"; filters.push({ field: "_virtual_osquery",    operator: "=", value: "osquery" }); }
  else if (/^(?:ssh|sftp)\b/i.test(baseSegment))    { source = "logs"; filters.push({ field: "_virtual_ssh",        operator: "=", value: "ssh" }); }
  else if (/^rdp\b/i.test(baseSegment))             { source = "logs"; filters.push({ field: "_virtual_rdp",        operator: "=", value: "rdp" }); }
  else if (/^smb\b/i.test(baseSegment))             { source = "logs"; filters.push({ field: "_virtual_smb",        operator: "=", value: "smb" }); }
  else if (/^ftp\b/i.test(baseSegment))             { source = "logs"; filters.push({ field: "_virtual_ftp",        operator: "=", value: "ftp" }); }
  else if (/^telnet\b/i.test(baseSegment))          { source = "logs"; filters.push({ field: "_virtual_telnet",     operator: "=", value: "telnet" }); }
  else if (/^(?:ldap|activedirectory|ad_logs?)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_ldap", operator: "=", value: "ldap" }); }
  else if (/^kerberos\b/i.test(baseSegment))        { source = "logs"; filters.push({ field: "_virtual_kerberos",   operator: "=", value: "kerberos" }); }
  else if (/^(?:saml|sso)\b/i.test(baseSegment))   { source = "logs"; filters.push({ field: "_virtual_saml",       operator: "=", value: "saml" }); }
  else if (/^(?:oauth|oidc)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_oauth",      operator: "=", value: "oauth" }); }
  else if (/^(?:aws|cloudtrail)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_aws",    operator: "=", value: "aws" }); }
  else if (/^(?:azure|azuread|entra)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_azure", operator: "=", value: "azure" }); }
  else if (/^(?:gcp|googlecloud|bigquery)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_gcp", operator: "=", value: "gcp" }); }
  else if (/^(?:o365|office365|microsoft365|m365)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_o365", operator: "=", value: "o365" }); }
  else if (/^(?:gsuite|google_workspace|workspace)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_gsuite", operator: "=", value: "gsuite" }); }
  else if (/^(?:powershell|ps1)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_powershell", operator: "=", value: "powershell" }); }
  else if (/^(?:registry|regedit)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_registry", operator: "=", value: "registry" }); }
  else if (/^wmi\b/i.test(baseSegment))             { source = "logs"; filters.push({ field: "_virtual_wmi",        operator: "=", value: "wmi" }); }
  else if (/^(?:scheduled_tasks?|cron|scheduler)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_scheduler", operator: "=", value: "scheduler" }); }
  else if (/^dhcp\b/i.test(baseSegment))            { source = "logs"; filters.push({ field: "_virtual_dhcp",       operator: "=", value: "dhcp" }); }
  else if (/^ntp\b/i.test(baseSegment))             { source = "logs"; filters.push({ field: "_virtual_ntp",        operator: "=", value: "ntp" }); }
  else if (/^(?:tor|tor_exit|onion)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_tor", operator: "=", value: "tor" }); }
  else if (/^(?:honeypot|canary|deception)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_honeypot", operator: "=", value: "honeypot" }); }
  else if (/^(?:threats?|high_threat)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_threats", operator: "=", value: "threats" }); }
  else if (/^(?:anomal(?:y|ies)|ueba)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_anomalies", operator: "=", value: "anomalies" }); }
  else if (/^(?:blocked|denied|denials?|drop(?:ped|s)?)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_blocked", operator: "=", value: "blocked" }); }
  else if (/^(?:fail(?:ed|ures?)|errors?)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_failed", operator: "=", value: "failed" }); }
  else if (/^(?:privileged|elevated|sudo)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_privileged", operator: "=", value: "privileged" }); }
  else if (/^(?:admin(?:istrator)?)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_admin", operator: "=", value: "admin" }); }
  else if (/^(?:scanning?|recon(?:naissance)?|nmap)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_scanning", operator: "=", value: "scanning" }); }
  else if (/^(?:bruteforce|brute_force|spray)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_bruteforce", operator: "=", value: "bruteforce" }); }
  else if (/^(?:lateral|lateral_movement|pivot(?:ing)?)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_lateral", operator: "=", value: "lateral" }); }
  else if (/^(?:exfil(?:tration)?|data_theft)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_exfil", operator: "=", value: "exfil" }); }
  else if (/^(?:c2|c2traffic|beacon(?:ing)?|command_control)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_c2", operator: "=", value: "c2" }); }
  else if (/^ransomware\b/i.test(baseSegment))      { source = "logs"; filters.push({ field: "_virtual_ransomware", operator: "=", value: "ransomware" }); }
  else if (/^(?:exploit(?:ation)?|shellcode)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_exploit", operator: "=", value: "exploit" }); }
  else if (/^(?:zeroday|zero_day|0day)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_zeroday", operator: "=", value: "zeroday" }); }
  else if (/^spam\b/i.test(baseSegment))            { source = "logs"; filters.push({ field: "_virtual_spam",       operator: "=", value: "spam" }); }
  else if (/^(?:cryptominer|miner|mining)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_miner", operator: "=", value: "miner" }); }
  else if (/^(?:backdoor|rat|trojan_rat)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_backdoor", operator: "=", value: "backdoor" }); }
  else if (/^(?:pentest|red_team|offensive)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_pentest", operator: "=", value: "pentest" }); }
  else if (/^(?:insider|insider_threat)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_insider", operator: "=", value: "insider" }); }
  else if (/^(?:supply_chain|thirdparty|third_party|vendor)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_supply_chain", operator: "=", value: "supply_chain" }); }
  else if (/^(?:cloud_storage|s3|blob|gcs|storage)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_storage", operator: "=", value: "storage" }); }
  else if (/^(?:serverless|lambda|function|faas)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_serverless", operator: "=", value: "serverless" }); }
  else if (/^(?:secret[s]?|vault|secret_manager|hsm)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_secrets", operator: "=", value: "secrets" }); }
  else if (/^(?:compliance|pci|hipaa|sox|gdpr|iso27001)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_compliance", operator: "=", value: "compliance" }); }
  else if (/^(?:mobile|mdm|byod|android|ios_logs?)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_mobile", operator: "=", value: "mobile" }); }
  else if (/^(?:printer|print_server|cups)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_printer", operator: "=", value: "printer" }); }
  else if (/^(?:ot|scada|ics|modbus|dnp3|profinet)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_ot", operator: "=", value: "ot" }); }
  else if (/^(?:helpdesk|ticketing|jira|servicenow)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_helpdesk", operator: "=", value: "helpdesk" }); }
  else if (/^(?:git|github|gitlab|bitbucket|cicd|jenkins|devops)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_devops", operator: "=", value: "devops" }); }
  else if (/^(?:chat|slack|teams|discord|collab)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_chat", operator: "=", value: "chat" }); }
  else if (/^(?:backup|restore|snapshot|dr)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_backup", operator: "=", value: "backup" }); }
  // Vendor-specific aliases — EDR/endpoint products
  else if (/^(?:crowdstrike|falcon_edr|cs_falcon|falcon)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_endpoint", operator: "=", value: "endpoint" }); }
  else if (/^(?:sentinelone|sentinel_one|s1_edr)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_endpoint", operator: "=", value: "endpoint" }); }
  else if (/^(?:carbonblack|carbon_black|cb_defense|cbr)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_endpoint", operator: "=", value: "endpoint" }); }
  else if (/^(?:cylance|cybereason|harfanglab|trellix|edr)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_endpoint", operator: "=", value: "endpoint" }); }
  else if (/^(?:defender_atp|mde|ms_defender|microsoft_defender)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_endpoint", operator: "=", value: "endpoint" }); }
  // Vendor-specific aliases — IAM/auth products
  else if (/^(?:okta)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_iam", operator: "=", value: "iam" }); }
  else if (/^(?:duo|duo_security|duosec)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_auth", operator: "=", value: "auth" }); }
  else if (/^(?:cyberark|cyberark_pam|beyondtrust|privilegedaccess)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_privileged", operator: "=", value: "privileged" }); }
  else if (/^(?:sailpoint|saviynt|oneidentity|idm)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_iam", operator: "=", value: "iam" }); }
  // Vendor-specific aliases — email security products
  else if (/^(?:proofpoint|pps|tapproofpoint)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_email", operator: "=", value: "email" }); }
  else if (/^(?:mimecast|abnormal|defender_email|mdo)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_email", operator: "=", value: "email" }); }
  else if (/^(?:barracuda_email|ironport|symantec_email|mes)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_email", operator: "=", value: "email" }); }
  // Vendor-specific aliases — network/firewall products
  else if (/^(?:palo_alto|paloalto|panos|panorama|ngfw)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_firewall", operator: "=", value: "firewall" }); }
  else if (/^(?:fortinet|fortigate|fortios|fortianalyzer)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_firewall", operator: "=", value: "firewall" }); }
  else if (/^(?:cisco_asa|cisco_fw|asa|firepower|ftd|ciscofw)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_firewall", operator: "=", value: "firewall" }); }
  else if (/^(?:checkpoint|cp_fw|harmony|check_point)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_firewall", operator: "=", value: "firewall" }); }
  else if (/^(?:juniper|junos|srx|mx_series)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_firewall", operator: "=", value: "firewall" }); }
  else if (/^(?:sophos_fw|sophos_xg|utm|xg_firewall)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_firewall", operator: "=", value: "firewall" }); }
  // Vendor-specific aliases — IDS/IPS products
  else if (/^(?:snort|suricata|zeek|bro)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_intrusion", operator: "=", value: "intrusion" }); }
  else if (/^(?:cisco_ids|sourcefire|stealthwatch|securex)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_intrusion", operator: "=", value: "intrusion" }); }
  else if (/^(?:darktrace|vectra|extrahop|corelight)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_intrusion", operator: "=", value: "intrusion" }); }
  // Vendor-specific aliases — web/proxy/cdn products
  else if (/^(?:zscaler|zpa|zia|zscaler_proxy)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_web", operator: "=", value: "web" }); }
  else if (/^(?:bluecoat|symantec_proxy|broadcom_proxy|sg_proxy)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_web", operator: "=", value: "web" }); }
  else if (/^(?:cloudflare|cf_logs|cf_waf)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_cdn", operator: "=", value: "cdn" }); }
  else if (/^(?:akamai|fastly|cloudfront)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_cdn", operator: "=", value: "cdn" }); }
  // Vendor-specific aliases — vulnerability management
  else if (/^(?:tenable|nessus|tenableio)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_vuln", operator: "=", value: "vuln" }); }
  else if (/^(?:qualys|rapid7|nexpose|insightvm)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_vuln", operator: "=", value: "vuln" }); }
  else if (/^(?:openvas|nmap_vuln|nikto|nuclei)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_vuln", operator: "=", value: "vuln" }); }
  // Vendor-specific aliases — SIEM/aggregator products (fall through to general logs)
  else if (/^(?:splunk|qradar|ibm_qradar|arcsight|exabeam|logrhythm)\b/i.test(baseSegment)) { source = "logs"; /* forwarded SIEM logs stay in general pool */ }
  else if (/^(?:elastic_siem|elastic|elasticsearch|opensearch|sumo_logic)\b/i.test(baseSegment)) { source = "logs"; }
  // Vendor-specific aliases — container/cloud-native platforms
  else if (/^(?:eks|gke|aks|openshift|rancher)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_container", operator: "=", value: "container" }); }
  else if (/^(?:istio|envoy|linkerd|cilium)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_container", operator: "=", value: "container" }); }
  else if (/^(?:datadog|new_relic|dynatrace|appdynamics)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_application", operator: "=", value: "application" }); }
  // Vendor-specific aliases — threat intelligence platforms
  else if (/^(?:misp|opencti|taxii|stix|threatconnect|anomali)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_threats", operator: "=", value: "threats" }); }
  else if (/^(?:recorded_future|virustotal|vt|shodan|greynoise)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_threats", operator: "=", value: "threats" }); }
  // Vendor-specific aliases — cloud provider native security
  else if (/^(?:aws_guardduty|guardduty|gd_findings)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_cloud", operator: "=", value: "cloud" }); }
  else if (/^(?:aws_cloudtrail|cloudtrail|aws_ct)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_cloud", operator: "=", value: "cloud" }); }
  else if (/^(?:aws_vpc_flow|vpc_flow|aws_flow)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_network", operator: "=", value: "network" }); }
  else if (/^(?:aws_waf|aws_config|aws_inspector|securityhub|aws_sh)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_cloud", operator: "=", value: "cloud" }); }
  else if (/^(?:azure_sentinel|sentinel_siem|microsoft_sentinel)\b/i.test(baseSegment)) { source = "logs"; }
  else if (/^(?:azure_ad|aad|entra|entra_id|azure_iam)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_iam", operator: "=", value: "iam" }); }
  else if (/^(?:azure_activity|azure_monitor|azure_logs|azure_firewall)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_cloud", operator: "=", value: "cloud" }); }
  else if (/^(?:gcp_audit|google_cloud_audit|gcp_logging)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_cloud", operator: "=", value: "cloud" }); }
  else if (/^(?:gcp_vpc|gcp_flow|google_vpc_flow)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_network", operator: "=", value: "network" }); }
  else if (/^(?:google_workspace|gsuite|google_admin)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_iam", operator: "=", value: "iam" }); }
  // Vendor-specific aliases — CASB/cloud access security
  else if (/^(?:netskope|mcafee_mvision|mvision_cloud|bitglass)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_web", operator: "=", value: "web" }); }
  else if (/^(?:microsoft_defender_cloud|defender_for_cloud|azure_security_center|asc)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_cloud", operator: "=", value: "cloud" }); }
  else if (/^(?:prisma_cloud|prisma_access|cortex_xsoar|xsoar)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_cloud", operator: "=", value: "cloud" }); }
  else if (/^(?:wiz|orca|lacework|aqua|twistlock)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_cloud", operator: "=", value: "cloud" }); }
  // Vendor-specific aliases — WAF products
  else if (/^(?:f5_waf|f5_asm|f5_awaf|bigip_waf)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_web", operator: "=", value: "web" }); }
  else if (/^(?:barracuda_waf|modsecurity|owasp_crs|imperva_waf|incapsula)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_web", operator: "=", value: "web" }); }
  else if (/^(?:aws_elb|aws_alb|nginx_waf|haproxy)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_web", operator: "=", value: "web" }); }
  // Vendor-specific aliases — DLP products
  else if (/^(?:symantec_dlp|forcepoint_dlp|digital_guardian|dlp)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_data_protection", operator: "=", value: "data_protection" }); }
  else if (/^(?:microsoft_purview|purview|compliance_center|o365_dlp)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_data_protection", operator: "=", value: "data_protection" }); }
  else if (/^(?:varonis|nextdlp|tessian|nightfall)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_data_protection", operator: "=", value: "data_protection" }); }
  // Vendor-specific aliases — SD-WAN/network management
  else if (/^(?:cisco_meraki|meraki|meraki_mx|meraki_ms)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_network", operator: "=", value: "network" }); }
  else if (/^(?:velocloud|vmware_sdwan|silver_peak|aruba)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_network", operator: "=", value: "network" }); }
  else if (/^(?:aruba_clearpass|clearpass|hpe_aruba)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_network", operator: "=", value: "network" }); }
  else if (/^(?:extreme_networks|extreme|exos|voss)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_network", operator: "=", value: "network" }); }
  else if (/^(?:cisco_catalyst|cisco_ios|cisco_nx|cisco_router)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_network", operator: "=", value: "network" }); }
  else if (/^(?:palo_prisma|prisma_sdwan|cloudgenix)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_network", operator: "=", value: "network" }); }
  // Vendor-specific aliases — OT/ICS/SCADA
  else if (/^(?:claroty|dragos|nozomi|armis_ot|ot_ics)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_ot", operator: "=", value: "ot" }); }
  else if (/^(?:scada|ics|plc|hmi|dcs|modbus|dnp3|profinet)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_ot", operator: "=", value: "ot" }); }
  else if (/^(?:schneider|siemens_s7|rockwell|ge_scada|honeywell_ot)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_ot", operator: "=", value: "ot" }); }
  // Vendor-specific aliases — identity/SSO
  else if (/^(?:ping_identity|pingfederate|ping|forgerock|auth0)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_iam", operator: "=", value: "iam" }); }
  else if (/^(?:keycloak|shibboleth|adfs|active_directory_fs|ldap)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_iam", operator: "=", value: "iam" }); }
  else if (/^(?:jumpcloud|hashicorp_vault|vault_iam|aws_iam)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_iam", operator: "=", value: "iam" }); }
  // Vendor-specific aliases — DevSecOps/code security
  else if (/^(?:github|github_audit|github_security|ghes)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_devsecops", operator: "=", value: "devsecops" }); }
  else if (/^(?:gitlab|gitlab_audit|gitlab_ci)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_devsecops", operator: "=", value: "devsecops" }); }
  else if (/^(?:jira|confluence|bitbucket|atlassian)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_devsecops", operator: "=", value: "devsecops" }); }
  else if (/^(?:jenkins|circleci|github_actions|azure_devops|ado)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_devsecops", operator: "=", value: "devsecops" }); }
  else if (/^(?:snyk|veracode|checkmarx|sonarqube|semgrep)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_devsecops", operator: "=", value: "devsecops" }); }
  // Vendor-specific aliases — HR/ITSM/business apps
  else if (/^(?:servicenow|snow_itsm|servicenow_audit)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_business", operator: "=", value: "business" }); }
  else if (/^(?:workday|sap|oracle_hrms|successfactors)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_business", operator: "=", value: "business" }); }
  else if (/^(?:salesforce|sfdc|dynamics365|m365)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_business", operator: "=", value: "business" }); }
  else if (/^(?:o365|office365|microsoft_365|exchange_online)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_email", operator: "=", value: "email" }); }
  // Vendor-specific aliases — database security
  else if (/^(?:imperva_dba|guardium|db_activity|dbam|dba)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_database", operator: "=", value: "database" }); }
  else if (/^(?:oracle_db|mssql_audit|mysql_audit|postgres_audit|db_logs)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_database", operator: "=", value: "database" }); }
  // Vendor-specific aliases — physical security / badge access
  else if (/^(?:lenel|genetec|ccure|physical_access|badge|pacs)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_physical", operator: "=", value: "physical" }); }
  // Vendor-specific aliases — mobile device management
  else if (/^(?:jamf|intune|mdm|mobile_iron|workspace_one)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_endpoint", operator: "=", value: "endpoint" }); }
  // Vendor-specific aliases — backup/storage security
  else if (/^(?:veeam|commvault|rubrik|cohesity|backup)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_storage", operator: "=", value: "storage" }); }
  else if (/^(?:netapp|pure_storage|dell_emc|emc_isilon)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_storage", operator: "=", value: "storage" }); }
  // Vendor-specific aliases — deception/honeypot
  else if (/^(?:attivo|illusive|canarytokens|honeypot|deception)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_deception", operator: "=", value: "deception" }); }
  // Vendor-specific aliases — additional monitoring/observability
  else if (/^(?:grafana|prometheus|splunk_o11y|kibana|graylog)\b/i.test(baseSegment)) { source = "logs"; }
  else if (/^(?:solarwinds|nagios|zabbix|prtg|logicmonitor)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_network", operator: "=", value: "network" }); }
  // Vendor-specific aliases — email/collaboration
  else if (/^(?:teams|slack|zoom|webex|skype)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_email", operator: "=", value: "email" }); }
  // Vendor-specific aliases — more IAM/MFA
  else if (/^(?:rsa_securid|rsa_mfa|thales_safenet|entrust)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_auth", operator: "=", value: "auth" }); }
  else if (/^(?:microsoft_mfa|azure_mfa|totp|fido2)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_auth", operator: "=", value: "auth" }); }

  // ── Shortcuts ──
  //
  // Polarity first: every shortcut below reads it from the TOKEN, not from a
  // per-field boolean, and every one that emits a filter does so through
  // `applyShortcut` / `pushWithPolarity`. See EXQL_SHORTCUT_SPECS for why (V89-001).

  // ── Shortcut polarity ────────────────────────────────────────────────────
  //
  // Every shortcut family used to derive ONE boolean for the whole field —
  // `/\bNOT\s+user:/i.test(baseSegment)` — and then merge every value it found
  // into a single list. A query mixing polarities therefore collapsed:
  //
  //   user:alice NOT user:bob   →   user NOT IN (alice, bob)   →   0 rows
  //
  // The analyst asked for alice-but-not-bob and got neither, silently. Measured
  // on all four families the validation exercised (user, port, proto, action):
  // one matching record expected, zero returned, every time (V88-002).
  //
  // Polarity belongs to the TOKEN, not to the field. This splits the matches by
  // each one's own polarity so a mixed query emits two filters — which the
  // caller ANDs — preserving OR within a group and AND between groups.
  const tokenNegated = (m: RegExpMatchArray): boolean => {
    // Two regex shapes are in use: some capture an optional leading NOT, others
    // match the bare `field:` and leave it in the preceding text. Check both, or
    // half the families would read as positive.
    if (/^\s*NOT\s+/i.test(m[0] ?? "")) return true;
    const at = m.index ?? 0;
    return /\bNOT\s+$/i.test(baseSegment.slice(Math.max(0, at - 8), at));
  };
  /** Partition shortcut matches into positive and negative value groups. */
  const byPolarity = (
    matches: RegExpMatchArray[],
    expand: (raw: string) => string[] = (raw) => [raw],
  ): { pos: string[]; neg: string[] } => {
    const pos: string[] = [], neg: string[] = [];
    for (const m of matches) (tokenNegated(m) ? neg : pos).push(...expand(m[1] ?? ""));
    return { pos: [...new Set(pos)], neg: [...new Set(neg)] };
  };
  const commaList = (raw: string) => raw.split(",").map((v) => v.trim()).filter(Boolean);
  /** Emit at most one positive and one negative filter for a value field. */
  const pushPolarised = (
    field: string, pos: string[], neg: string[],
    ops: { one: FilterOp; notOne: FilterOp; many: FilterOp; notMany: FilterOp },
  ): void => {
    if (pos.length === 1) filters.push({ field, operator: ops.one, value: pos[0] });
    else if (pos.length > 1) filters.push({ field, operator: ops.many, value: pos.join(",") });
    if (neg.length === 1) filters.push({ field, operator: ops.notOne, value: neg[0] });
    else if (neg.length > 1) filters.push({ field, operator: ops.notMany, value: neg.join(",") });
  };

  /**
   * Push explicit filters under one token's polarity. Every operator is inverted
   * through EXQL_NEGATED_OP; an operator with no inversion refuses the query
   * rather than emitting the positive predicate the analyst asked to exclude.
   * Used by the shortcuts whose expansion is bespoke (`ip:` emits a pair,
   * `score:` carries its own comparison operator).
   */
  const pushWithPolarity = (negated: boolean, shortcut: string, ...fs: Filter[]): void => {
    if (!negated) { filters.push(...fs); return; }
    const flipped: Filter[] = [];
    for (const f of fs) {
      const inv = EXQL_NEGATED_OP[f.operator];
      if (!inv) throw new ExQLUnsupportedNegationError(shortcut);
      flipped.push({ ...f, operator: inv });
    }
    filters.push(...flipped);
  };

  /**
   * CC-02 / M-101-01 (Hotfix Bug Assessment, 2026-10-01): every shortcut scan
   * below used to run against the raw `baseSegment`, with no concept of a span
   * already claimed by another field's quoted value. `message:"source:evil"`
   * therefore asked for ONE predicate (message contains "source:evil") and
   * got a SECOND, uninvited one (source = evil), because the source: shortcut
   * rescanned the literal text sitting inside message's own quotes. The same
   * collision reaches ip:, level:, user:, category:, action: and every other
   * colon-keyed shortcut below — whichever one isn't the value's own key.
   *
   * Every `key:"value"` (or `key:'value'`) token in the raw query is located
   * once, up front. A shortcut scanning for `ownKeys` gets a copy of
   * `baseSegment` with every OTHER key's quoted content blanked to spaces —
   * same length, so match offsets (which `tokenNegated` reads back against
   * the real `baseSegment` to look for a preceding "NOT ") stay valid. A
   * shortcut's OWN quoted values are left untouched, so `source:"Windows
   * Security"` still resolves exactly as before.
   */
  type QuotedKV = { key: string; contentStart: number; contentEnd: number };
  const baseSegmentQuotedSpans: QuotedKV[] = (() => {
    const spans: QuotedKV[] = [];
    const re = /\b([\w.\-]+):(?:"([^"]*)"|'([^']*)')/g;
    let m: RegExpExecArray | null;
    while ((m = re.exec(baseSegment))) {
      const dq = m[2] !== undefined;
      const content = (dq ? m[2] : m[3]) ?? "";
      const quoteChar = dq ? '"' : "'";
      const quoteIdx = m[0].indexOf(quoteChar);
      const contentStart = m.index + quoteIdx + 1;
      spans.push({ key: m[1].toLowerCase(), contentStart, contentEnd: contentStart + content.length });
    }
    return spans;
  })();
  const maskForeignQuotedSpans = (ownKeys: readonly string[]): string => {
    if (baseSegmentQuotedSpans.length === 0) return baseSegment;
    const own = new Set(ownKeys.map((k) => k.toLowerCase()));
    let masked: string | null = null;
    for (const span of baseSegmentQuotedSpans) {
      if (own.has(span.key)) continue;
      masked ??= baseSegment;
      masked = masked.slice(0, span.contentStart) + " ".repeat(span.contentEnd - span.contentStart) + masked.slice(span.contentEnd);
    }
    return masked ?? baseSegment;
  };

  /**
   * The single entry point that turns a declared shortcut into filters. Scans
   * every occurrence of the alias (not just the first), groups the values by
   * resolved target and polarity, and emits at most one positive and one
   * negative filter per target. There is no positive-only path left: an alias
   * that cannot be negated refuses instead.
   */
  const applyShortcut = (id: string): void => {
    const spec = EXQL_SHORTCUT_BY_ID.get(id);
    if (!spec) throw new Error(`ExQL shortcut "${id}" is not declared in EXQL_SHORTCUT_SPECS`);
    // A fresh RegExp per call: the declared one is module-scope and a `g` regex
    // carries lastIndex between uses.
    const flags = spec.pattern.flags.includes("g") ? spec.pattern.flags : spec.pattern.flags + "g";
    const matches = [...maskForeignQuotedSpans(spec.names).matchAll(new RegExp(spec.pattern.source, flags))];
    if (matches.length === 0) return;
    if (spec.negatable === false && matches.some(tokenNegated)) {
      throw new ExQLUnsupportedNegationError(spec.names[0]);
    }
    // Target AND comparison mode can both vary per value (a full-length digest is
    // an exact JSONB match, a truncated one a message substring), so group by the
    // pair before merging same-polarity values.
    const groups = new Map<string, { field: string; mode: ExqlShortcutMode; pos: string[]; neg: string[] }>();
    for (const m of matches) {
      const raw = spec.capture ? spec.capture(m) : (m[1] ?? "");
      if (!raw) continue;
      const negated = tokenNegated(m);
      for (const v0 of (spec.expand ? spec.expand(raw) : [raw])) {
        const value = spec.transform ? spec.transform(v0) : v0;
        if (!value) continue;
        const field = typeof spec.field === "function" ? spec.field(value) : spec.field;
        const mode = typeof spec.mode === "function" ? spec.mode(value) : spec.mode;
        const key = `${field} ${mode}`;
        let g = groups.get(key);
        if (!g) groups.set(key, g = { field, mode, pos: [], neg: [] });
        (negated ? g.neg : g.pos).push(value);
      }
    }
    for (const g of groups.values()) {
      pushPolarised(g.field, [...new Set(g.pos)], [...new Set(g.neg)], EXQL_SHORTCUT_MODE_OPS[g.mode]);
    }
  };

  // mitre:TXXXX — technique against the technique column (mitre:TA…, a tactic,
  // is handled by its own spec further down against the message).
  applyShortcut("mitre");

  // ip:X.X.X.X or ip:X.X.X.X/N (source or destination OR; CIDR if /N present)
  // Also handles IPv6: ip:2001:db8::1 or ip:fe80::1
  const ipShortcut = maskForeignQuotedSpans(["ip"]).match(/\bip:(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}(?:\/\d{1,2})?|[0-9a-fA-F]{0,4}(?::[0-9a-fA-F]{0,4}){1,7}(?:\/\d{1,3})?)/);
  if (ipShortcut) {
    const ipNegated = tokenNegated(ipShortcut);
    if (ipShortcut[1].includes("/")) {
      // CIDR notation — route to CIDR filter (works for both IPv4 and IPv6 via PostgreSQL INET)
      pushWithPolarity(ipNegated, "ip", { field: "_cidr", operator: "=", value: ipShortcut[1] });
    } else {
      // `ip:X` means "X as source OR destination": an equal-valued PAIR that the
      // executor (and the historical-tier residual pass) detect and OR together.
      // Its negation is De Morgan — NOT(src=X OR dst=X) is src!=X AND dst!=X —
      // and the filter list is ANDed, so flipping both operators is exactly that.
      // Both OR-pairing detectors key on `operator === "="`, so the negated pair
      // correctly stops being OR-joined instead of becoming "src!=X OR dst!=X",
      // which every row satisfies.
      pushWithPolarity(ipNegated, "ip",
        { field: "sourceIp", operator: "=", value: ipShortcut[1] },
        { field: "destinationIp", operator: "=", value: ipShortcut[1] });
    }
  }

  // net:10.0.0.0/24 or cidr:10.0.0.0/24 — CIDR match on source or destination IP
  const netShortcut = maskForeignQuotedSpans(["net", "cidr"]).match(/\b(?:net|cidr):(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\/\d{1,2})/);
  if (netShortcut) applyShortcut("net");

  // Bare CIDR notation: 10.0.0.0/8 or 192.168.0.0/24 (no prefix required).
  // Anchored to the whole segment, so there is no NOT form to carry.
  if (!ipShortcut && !netShortcut) {
    const bareCidr = baseSegment.match(/^(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\/\d{1,2})\s*$/);
    if (bareCidr) {
      filters.push({ field: "_cidr", operator: "=", value: bareCidr[1] });
    }
  }

  // user:name — supports multiple via OR: user:root OR user:admin → in filter
  // user:* matches any non-null user; user:adm* supports trailing wildcards
  const userShortcutAll = [...maskForeignQuotedSpans(["user"]).matchAll(/\buser:([^\s()]+)/g)];
  // `NOT user:svc` must EXCLUDE that user (like every sibling shortcut — port/proto/
  // sev/category/level all detect the NOT prefix and flip to a negated operator).
  // Without this the block pushed a POSITIVE filter and the trailing NOT token was
  // stripped un-applied, so `NOT user:svc` returned ONLY svc's rows — a full
  // inversion / detection-evasion gap, not a no-op.
  if (userShortcutAll.length >= 1) {
    const { pos, neg } = byPolarity(userShortcutAll, commaList);
    // `user:*` and wildcards keep their own operators, per polarity group.
    const emitUser = (vals: string[], negated: boolean) => {
      if (vals.length === 0) return;
      const star = vals.filter((v) => v === "*");
      const wild = vals.filter((v) => v !== "*" && (v.includes("*") || v.includes("%") || v.includes("?")));
      const plain = vals.filter((v) => v !== "*" && !wild.includes(v));
      if (star.length) filters.push({ field: "user", operator: negated ? "is_null" : "is_not_null", value: "" });
      for (const w of wild) {
        filters.push({ field: "user", operator: negated ? "not_ilike" : "ilike", value: w.replace(/\*/g, "%").replace(/\?/g, "_") });
      }
      if (plain.length === 1) filters.push({ field: "user", operator: negated ? "!=" : "=", value: plain[0] });
      else if (plain.length > 1) filters.push({ field: "user", operator: negated ? "not_in" : "in", value: plain.join(",") });
    };
    emitUser(pos, false);
    emitUser(neg, true);
  }

  // hostname:name / host:name — search source OR message (security_logs has no hostname column)
  applyShortcut("host");

  // port:N or port:N-M (range) or port:N,M,P (comma list); multiple port:N OR port:M → IN list
  // Multiple port: shortcuts (including a mix of range and single) are all collected and merged.
  const isValidPort = (s: string) => { const n = parseInt(s, 10); return n >= 1 && n <= 65535; };
  const portRangeMatches = [...maskForeignQuotedSpans(["port"]).matchAll(/\bport:(\d+)-(\d+)/gi)];
  // (?![\d-]) prevents backtracking: ensures no partial digit match before a hyphen or another digit
  const portSingleMatches = [...maskForeignQuotedSpans(["port"]).matchAll(/\bport:([\d,]+)(?![\d-])/gi)];

  /**
   * Emit the port filters for ONE polarity group.
   *
   * The merge rules (single range → BETWEEN, singles → IN, a mix → expand short
   * ranges and fall back to BETWEEN for large ones) are unchanged; what changed
   * is that they now run once for the positive tokens and once for the negative
   * ones, instead of once over both with a field-wide NOT. `port:80 NOT port:443`
   * used to become `port NOT IN (80,443)` and return nothing (V88-002).
   */
  const emitPortGroup = (
    ranges: RegExpMatchArray[], singles: RegExpMatchArray[], negated: boolean,
  ): void => {
    if (ranges.length === 1 && singles.length === 0) {
      const [, lo, hi] = ranges[0];
      if (isValidPort(lo) && isValidPort(hi)) {
        filters.push({ field: "port", operator: negated ? "not_between" : "between", value: lo, value2: hi });
      }
      return;
    }
    if (ranges.length === 0) {
      const allPorts = [...new Set(
        singles.flatMap(m => m[1].split(",").map(p => p.trim()).filter(p => /^\d+$/.test(p) && isValidPort(p)))
      )];
      if (allPorts.length > 1) {
        filters.push({ field: "port", operator: negated ? "not_in_numeric" : "in_numeric", value: allPorts.join(",") });
      } else if (allPorts.length === 1) {
        filters.push({ field: "port", operator: negated ? "!=" : "=", value: allPorts[0] });
      }
      return;
    }
    // Mix of range(s) and individual ports: expand short ranges, keep large ones
    // as their own BETWEEN. Negating a mix is De Morgan — "not (range OR singles)"
    // = "not range AND not singles" — and the filters array is ANDed, so pushing
    // both negative filters is exactly that.
    const individualPorts = [...new Set(
      singles.flatMap(m => m[1].split(",").map(p => p.trim()).filter(p => /^\d+$/.test(p) && isValidPort(p)))
    )];
    const rangeFilters = ranges
      .filter(m => isValidPort(m[1]) && isValidPort(m[2]))
      .map(m => ({ lo: parseInt(m[1], 10), hi: parseInt(m[2], 10) }));
    const expandedPorts = new Set<number>(individualPorts.map(Number));
    let hasLargeRange = false;
    for (const { lo, hi } of rangeFilters) {
      if (hi - lo <= 100) {
        for (let p = lo; p <= hi; p++) expandedPorts.add(p);
      } else {
        hasLargeRange = true;
        filters.push({ field: "port", operator: negated ? "not_between" : "between", value: String(lo), value2: String(hi) });
      }
    }
    const allExpanded = [...expandedPorts].map(String);
    if (allExpanded.length > 1) {
      filters.push({ field: "port", operator: negated ? "not_in_numeric" : "in_numeric", value: allExpanded.join(",") });
    } else if (allExpanded.length === 1 && !hasLargeRange) {
      filters.push({ field: "port", operator: negated ? "!=" : "=", value: allExpanded[0] });
    }
  };

  {
    const posRanges = portRangeMatches.filter((m) => !tokenNegated(m));
    const negRanges = portRangeMatches.filter((m) => tokenNegated(m));
    // A range token also matches the singles regex prefix, so drop any "single"
    // that is really the head of a range at the same offset.
    const rangeOffsets = new Set(portRangeMatches.map((m) => m.index));
    const singles = portSingleMatches.filter((m) => !rangeOffsets.has(m.index));
    const posSingles = singles.filter((m) => !tokenNegated(m));
    const negSingles = singles.filter((m) => tokenNegated(m));
    if (posRanges.length || posSingles.length) emitPortGroup(posRanges, posSingles, false);
    if (negRanges.length || negSingles.length) emitPortGroup(negRanges, negSingles, true);
  }

  // hash:MD5orSHA256
  applyShortcut("hash");

  // cve:CVE-YYYY-N (also handles partial like cve:CVE-2024 or cve:log4j)
  applyShortcut("cve");

  // proto:tcp/udp/http/dns — supports proto:tcp,udp (comma list) or multiple proto: entries
  const protoShortcutAll = [...maskForeignQuotedSpans(["proto", "protocol"]).matchAll(/(?:\bNOT\s+)?\bproto(?:col)?:([^\s()]+)/gi)];
  if (protoShortcutAll.length >= 1) {
    const { pos, neg } = byPolarity(protoShortcutAll, (raw) => commaList(raw).map((v) => v.toLowerCase()));
    pushPolarised("protocol", pos, neg, { one: "=", notOne: "!=", many: "in", notMany: "not_in" });
  }

  // severity:critical/high/medium/low (NOT sev:X negates)
  const sevShortcutAll = [...maskForeignQuotedSpans(["sev", "severity"]).matchAll(/(?:\bNOT\s+)?\bsev(?:erity)?:(critical|high|medium|low|informational|info)\b/gi)];
  if (sevShortcutAll.length >= 1) {
    const { pos, neg } = byPolarity(sevShortcutAll, (raw) => [raw.toLowerCase()]);
    pushPolarised("severity", pos, neg, { one: "=", notOne: "!=", many: "in", notMany: "not_in" });
  } else {
    // Fallback: sev:X with unrecognized value still adds a filter (returns 0 rows rather than wildcard)
    const unknownSev = maskForeignQuotedSpans(["sev", "severity"]).match(/\bsev(?:erity)?:(\S+)/i);
    if (unknownSev) {
      pushWithPolarity(tokenNegated(unknownSev), "severity",
        { field: "severity", operator: "=", value: unknownSev[1].toLowerCase() });
    }
  }

  // category:malware/intrusion/... (NOT category:X negates)
  const catShortcutAll = [...maskForeignQuotedSpans(["cat", "category"]).matchAll(/(?:\bNOT\s+)?\bcat(?:egory)?:([^\s()]+)/gi)];
  if (catShortcutAll.length >= 1) {
    // Category keeps partial-match semantics (cat:auth matches "authentication"),
    // so its operators are contains / or_contains rather than = / in.
    const { pos, neg } = byPolarity(catShortcutAll, (raw) => [raw.toLowerCase()]);
    pushPolarised("category", pos, neg,
      { one: "contains", notOne: "not_contains", many: "or_contains", notMany: "not_or_contains" });
  }

  // action:value — broad set of action values used in real security logs
  const _actionNorm: Record<string, string> = {
    blocked: "block", allowed: "allow", denied: "deny", permitted: "permit",
    dropped: "drop", passed: "pass", rejected: "reject", accepted: "accept",
    connected: "connect", disconnected: "disconnect", created: "create",
    deleted: "delete", executed: "execute", quarantined: "quarantine",
    failed: "fail", succeeded: "success", successful: "success",
    logon_failed: "login_failed",
  };
  const actionShortcutAll = [...maskForeignQuotedSpans(["action"]).matchAll(/\baction:(block(?:ed)?|allow(?:ed)?|deny|denied|permit(?:ted)?|drop(?:ped)?|pass(?:ed)?|reject(?:ed)?|login(?:_failed)?|logon(?:_failed)?|logoff|connect(?:ed)?|disconnect(?:ed)?|accept(?:ed)?|create(?:d)?|delete(?:d)?|modify|read|write|execute(?:d)?|scan|probe|quarantine(?:d)?|fail(?:ed)?|success(?:ful)?)\b/gi)];
  // `NOT action:allow` must EXCLUDE the allowed traffic (return the blocks/denies) —
  // same negation-omission bug as the user: shortcut above. Without this it pushed a
  // positive filter and returned ONLY the allowed rows.
  if (actionShortcutAll.length >= 1) {
    const normAct = (raw: string) => { const v = raw.toLowerCase(); return [_actionNorm[v] ?? v]; };
    const { pos, neg } = byPolarity(actionShortcutAll, normAct);
    pushPolarised("action", pos, neg, { one: "=", notOne: "!=", many: "in", notMany: "not_in" });
  }

  // app:nginx/apache/sshd — matches source field
  applyShortcut("app");

  // domain:evil.com — source or message contains domain
  applyShortcut("domain");

  // email:user@example.com — message or user contains email
  applyShortcut("email");

  // process:cmd.exe — query normalized_payload.process.name (JSONB) with message fallback
  applyShortcut("process");

  // eventid:4625 or eid:4625 — query normalized_payload.winlog.event_id (JSONB)
  applyShortcut("eventid");

  // sha256:HASH or sha1:HASH or md5:HASH — query process.hash JSONB
  // Full-length hash → exact JSONB match; partial/truncated hash → message ILIKE fallback
  applyShortcut("sha256");
  applyShortcut("sha1");
  applyShortcut("md5");

  // cmdline:value — query normalized_payload.process.command_line
  applyShortcut("cmdline");

  // regkey:HKLM — query normalized_payload.registry.key
  applyShortcut("regkey");

  // filepath:value — query normalized_payload.file.path
  applyShortcut("filepath");

  // logontype:3 — query normalized_payload.winlog.logon_type
  applyShortcut("logontype");

  // asn:AS15169 — message contains ASN
  applyShortcut("asn");

  // storageTier:hot/warm/cold — direct field filter on storage_tier column
  applyShortcut("storageTier");

  // tag:value — category or message contains tag
  applyShortcut("tag");

  // rule:name — message or source contains rule name
  applyShortcut("rule");

  // country:US / country:China — message contains country
  applyShortcut("country");

  // org:finance / dept:hr — user department or category filter
  applyShortcut("org");

  // os:windows / os:linux — operating system in message
  applyShortcut("os");

  // actor:APT28 — threat actor name in message
  applyShortcut("actor");

  // ttp:T1078 — alias for mitre:
  applyShortcut("ttp");

  // sig:sigma-rule-id — Sigma rule ID in message
  applyShortcut("sig");

  // score:N or score:>N or threat_score>N or threat_score:N or score>N — risk/threat score filter
  const scoreScanSegment = maskForeignQuotedSpans(["score", "threat_score", "threatscore"]);
  const scoreShortcut = scoreScanSegment.match(/\bscore:([><=!]{0,2})(\d+)/i)
    ?? scoreScanSegment.match(/\bthreat_?score\s*([><=!]{1,2})\s*(\d+)/i)
    ?? scoreScanSegment.match(/\bthreat_?score:([><=!]{0,2})(\d+)/i)
    ?? scoreScanSegment.match(/\bscore\s*([><=!]{1,2})\s*(\d+)/i);
  if (scoreShortcut) {
    const op = (scoreShortcut[1] || ">=") as FilterOp;
    // `NOT score:>80` inverts the COMPARISON (>80 becomes <=80), not the field.
    pushWithPolarity(tokenNegated(scoreShortcut), "score",
      { field: "threatScore", operator: op, value: scoreShortcut[2] });
  }

  // host: is handled by the hostname?:/host: registry entry above; no duplicate needed

  // source:name or source:"Windows Security" or source:'Palo Alto FW' — match on the source/log-source name field
  applyShortcut("source");

  // message:"text" or msg:"text" or message:word — search in the message/log body field
  applyShortcut("message");

  // level:error/warn/info/debug/critical/notice/emergency/alert — direct match on the level field
  // NOT level:X negates the filter (level != X)
  const levelShortcutAll = [...maskForeignQuotedSpans(["level"]).matchAll(/(?:\bNOT\s+)?\blevel:(err(?:or)?|warn(?:ing)?|info(?:rmational)?|debug|critical|high|medium|low|notice|emergency|alert)\b/gi)];
  const normalizeLevel = (raw: string) => raw === "warning" ? "warn" : raw === "informational" ? "info" : raw === "err" ? "error" :
    raw === "high" ? "error" : raw === "medium" ? "warn" : raw === "low" ? "info" : raw;
  if (levelShortcutAll.length >= 1) {
    const { pos, neg } = byPolarity(levelShortcutAll, (raw) => [normalizeLevel(raw.toLowerCase())]);
    pushPolarised("level", pos, neg, { one: "=", notOne: "!=", many: "in", notMany: "not_in" });
  } else {
    // Fallback: level:X with an unrecognized value — still add an equality filter so unknown
    // level values return 0 rows instead of silently becoming a wildcard "*" query.
    const unknownLevel = maskForeignQuotedSpans(["level"]).match(/\blevel:(\S+)/i);
    if (unknownLevel) {
      pushWithPolarity(tokenNegated(unknownLevel), "level",
        { field: "level", operator: "=", value: unknownLevel[1].toLowerCase() });
    }
  }

  // src:IP / src_ip:IP / srcip:IP / sourceIp:IP / source_ip:IP — source IP (alias for ip:)
  applyShortcut("src");

  // dst:IP / dest:IP / dst_ip:IP / destIp:IP / destinationIp:IP — destination IP filter
  applyShortcut("dst");

  // file:name.exe — filename in message
  applyShortcut("file");

  // cmd:command — command line in message
  applyShortcut("cmd");

  // url:path — URL or path in message
  applyShortcut("url");

  // status:200 / status:4xx — HTTP response status
  applyShortcut("status");

  // method:POST/GET/PUT — HTTP method
  applyShortcut("method");

  // family:mirai — malware family in message
  applyShortcut("family");

  // verdict:malicious/benign/suspicious — classification verdict in message
  applyShortcut("verdict");

  // agent:name — agent/collector name in source
  applyShortcut("agent");

  // sensor:name — sensor/log source name
  applyShortcut("sensor");

  // high: / med: / medium: / low: / warn: / info: / error: — severity/level quick filters
  applyShortcut("flag_high");
  applyShortcut("flag_medium");
  applyShortcut("flag_low");
  applyShortcut("flag_critical");
  applyShortcut("flag_warn");
  applyShortcut("flag_info");
  applyShortcut("flag_error");

  // allowed: / blocked: / denied: / failed: / success: — action quick filters
  applyShortcut("flag_allowed");
  applyShortcut("flag_blocked");
  applyShortcut("flag_denied");
  applyShortcut("flag_failed");
  applyShortcut("flag_success");

  // tactic:TA0001 — MITRE tactic ID in message
  applyShortcut("tactic");

  // technique:T1059 — MITRE technique alias for ttp:
  applyShortcut("technique");

  // mitre:TA0001 — MITRE tactic ID in message (mitre:T… is the technique branch above)
  applyShortcut("mitre_tactic");

  // bytes:>N — bytes transferred filter (message contains or threshold)
  applyShortcut("bytes");

  // since:YYYY-MM-DD — override time range start
  const sinceShortcut = maskForeignQuotedSpans(["since"]).match(/\bsince:(\d{4}-\d{2}-\d{2}(?:T[\d:]+Z?)?)/i);
  if (sinceShortcut && !start) { const sd = new Date(sinceShortcut[1]); if (!isNaN(sd.getTime())) start = sd; }

  // before:YYYY-MM-DD — override time range end
  const beforeShortcut = maskForeignQuotedSpans(["before"]).match(/\bbefore:(\d{4}-\d{2}-\d{2}(?:T[\d:]+Z?)?)/i);
  if (beforeShortcut && !end) { const ed = new Date(beforeShortcut[1]); if (!isNaN(ed.getTime())) end = ed; }

  // alert:name — alert name in message
  applyShortcut("alert");

  // offense:ID — offense ID reference
  applyShortcut("offense");

  // id:value — specific log/event ID
  applyShortcut("id");

  // tenant:name — switch to tenants source and filter by name (superadmin only).
  // Declared non-negatable: it picks the SOURCE, so an inverted operator would be
  // inert. `NOT tenant:x` is refused rather than answered as `tenant:x`.
  const tenantShortcut = maskForeignQuotedSpans(["tenant"]).match(/\btenant:([\w.\- ]+?)(?=\s|$|\|)/i);
  if (tenantShortcut) {
    source = "tenants";
    applyShortcut("tenant");
  }
  // ── key=value filters ──
  const KV_ALLOWED_FIELDS = new Set([
    "source", "level", "category", "sourceip", "destinationip", "user", "action",
    "protocol", "hostname", "severity", "status", "entity", "port", "type",
    "criticality", "risklevel", "assignedto", "ruletype",
    "threatscore", "threat_score", "riskscore", "confidence", "message",
    "issecurityrelevant", "is_security_relevant", "storagetier",
    // snake_case / alias variants for IP fields (= form maps to DB sourceIp/destinationIp columns)
    "src_ip", "srcip", "src", "dst_ip", "dstip", "dst", "dest", "destination",
    "source_ip", "destination_ip",
    // Port aliases mapping to DB port column
    "src_port", "srcport", "dst_port", "dstport",
    // Source field aliases
    "appname", "proc", "vendor", "product",
    // User field aliases
    "username", "account", "uname",
  ]);

  // Helper to extract kv value from regex groups (double-quoted, single-quoted, unquoted)
  const kvVal = (m: RegExpMatchArray, offset: number) => m[offset] ?? m[offset + 1] ?? m[offset + 2] ?? "";
  // A spelling ExNorm knows is a real field here too, so `ip_src=10.0.0.5` or
  // `dest_port=3389` filter the column rather than searching the message text.
  const kvKnown = (field: string): boolean => KV_ALLOWED_FIELDS.has(field) || resolveExNormField(field) !== undefined;

  // M-102-01 (Differential Hotfix Assessment, 2026-10-01): every scan below —
  // the OR-branch split, the `field op value` comparison scan, the
  // `field contains value` text-operator scan, and the unrecognized-field
  // `field=value` fallback — used to read straight from `baseSegment`, so a
  // quoted literal like `message:"level = error"` or
  // `message:"user contains admin"` had its OWN quoted text re-parsed as a
  // second, uninvited filter (`level = error`, `user contains admin`) on top
  // of the real `message contains "..."` one. None of these are a specific
  // shortcut's OWN value (there is no "own key" here — any quoted span could
  // collide), so every quoted `key:"..."` span in baseSegment is masked,
  // exactly like `maskForeignQuotedSpans` already does for the colon
  // shortcuts above.
  const _kvScanSegment = maskForeignQuotedSpans([]);

  // If the base segment contains top-level OR, process each OR branch and collect OR filters for same field.
  // e.g. "level = error OR level = warn" → {field:"level", operator:"in", value:"error,warn"}
  const orKvMap = new Map<string, string[]>(); // normalizedField → [value, ...]
  if (/\bOR\b/i.test(_kvScanSegment)) {
    const orParts = _kvScanSegment.split(/\s+OR\s+/i);
    const kvRx = /^(\w+)\s*(=|!=|>=|<=|>|<)\s*(?:"([^"]+)"|'([^']+)'|([^'"\s|]+))$/;
    for (const part of orParts) {
      const pm = part.trim().match(kvRx);
      if (pm && kvKnown(pm[1].toLowerCase())) {
        const nf = normalizeField(pm[1]);
        if (!orKvMap.has(nf)) orKvMap.set(nf, []);
        orKvMap.get(nf)!.push(pm[3] ?? pm[4] ?? pm[5] ?? "");
      }
    }
  }
  for (const [field, vals] of orKvMap) {
    if (vals.length === 1) filters.push({ field, operator: "=", value: vals[0] });
    else filters.push({ field, operator: "in", value: vals.join(",") });
  }

  // Comparison operators: field = value, field >= value, etc. (only when no OR detected for that field)
  const kvMatches = orKvMap.size === 0
    ? _kvScanSegment.matchAll(/(\w+)\s*(=|!=|>=|<=|>|<)\s*(?:"([^"]+)"|'([^']+)'|([^'"\s|]+))/g)
    : ([] as RegExpMatchArray[]).values() as ReturnType<typeof baseSegment.matchAll>;
  for (const m of kvMatches) {
    const field = m[1].toLowerCase();
    if (kvKnown(field)) {
      const value = m[3] ?? m[4] ?? m[5] ?? "";
      // v12 QA Bug #7: 'source=logs' is the default placeholder shown in the
      // ExQL UI, meant as "data-source selector → security_logs table". We
      // only have one data source, so the selector is implicit. Adding
      // `WHERE source = 'logs'` as a column filter eliminates every row
      // (real values are 'Windows Security', 'Palo Alto Firewall', etc.),
      // making the entire feature look broken. Drop the filter when the
      // source value is the literal selector word.
      if (field === "source" && value.toLowerCase() === "logs" && m[2] === "=") continue;
      filters.push({ field: normalizeField(m[1]), operator: m[2] as any, value });
    }
  }
  // Text operators: field contains value, field starts_with value, etc.
  //
  // `regex` / `not_regex` MUST be in this alternation. buildCondition fully
  // implements both (including the ReDoS shape gate), and the `search` pipe at
  // the bottom of this file accepts `regex` — but this, the main filter parser,
  // omitted them. A query like `message regex "administrator"` therefore matched
  // no operator here, produced NO filter at all, and fell through to an
  // unfiltered scan: the query returned every row in the tenant. Measured on a
  // 22-row tenant where 20 rows matched: `message contains "administrator"` → 20
  // (correct), `message regex "administrator"` → 22, and — the dangerous case —
  // `message regex "zzz-no-match-zzz"` → 22 rather than 0. A filter that
  // silently does not filter is worse than one that errors: an analyst narrowing
  // to a suspicious pattern gets back the whole haystack with no signal that
  // their expression was ignored.
  // `in_referenceset` / `not_in_referenceset` sit ahead of `in` / `not_in` so
  // the alternation cannot stop at the shorter spelling.
  const kvTextMatches = _kvScanSegment.matchAll(/(\w+)\s+(in_referenceset|not_in_referenceset|contains|not_contains|starts_with|startswith|ends_with|endswith|not_regex|regex|in|not_in)\s+(?:"([^"]+)"|'([^']+)'|([^'"\s|]+))/gi);
  for (const m of kvTextMatches) {
    const field = m[1].toLowerCase();
    if (kvKnown(field)) {
      const value = m[3] ?? m[4] ?? m[5] ?? "";
      filters.push({ field: normalizeField(m[1]), operator: m[2].toLowerCase().replace(/\s+/g, "_") as any, value });
    }
  }

  // Unrecognized field=value patterns → message:contains the literal "field=value" string.
  // This handles Windows EventID=4625, key=value syslog pairs, CEF field=value, etc.
  // Only fires when the field is NOT in KV_ALLOWED_FIELDS (already handled above).
  if (orKvMap.size === 0) {
    const unkKvRx = /\b([A-Za-z]\w+)\s*=\s*(?:"([^"]+)"|'([^']+)'|([^'"\s|]+))/g;
    for (const m of _kvScanSegment.matchAll(unkKvRx)) {
      const field = m[1].toLowerCase();
      if (!kvKnown(field)) {
        const val = m[2] ?? m[3] ?? m[4] ?? "";
        // Reconstruct the raw token (e.g. "EventID=4625") for message keyword search
        filters.push({ field: "message", operator: "contains", value: `${m[1]}=${val}` });
      }
    }
  }

  // ── Keyword search (OR / AND) ──
  // Quoted phrases: if the entire base segment is a quoted phrase (e.g. "failed login"),
  // extract it directly as a message:contains filter — bypassing word-list security-term strips.
  const fullQuoteMatch = baseSegment.trim().match(/^["'](.+?)["']$/);
  if (fullQuoteMatch && !filters.some(f => f.field === "message")) {
    filters.push({ field: "message", operator: "contains", value: fullQuoteMatch[1] });
  }

  // Pre-check: if baseSegment has a bare OR/AND expression with no colon shortcuts (e.g. "error OR warn",
  // "failed AND login"), build the message filter BEFORE the aggressive stopword stripping kicks in.
  // The stripping removes common security words ("error", "failed", "denied") as stopwords, which would
  // silently drop OR/AND terms and leave the expression incomplete.
  if (!fullQuoteMatch && !filters.some(f => f.field.startsWith("_virtual_")) && /\s+(?:OR|AND)\s+/i.test(baseSegment)) {
    // Remove all colon-shortcuts, field=value patterns, and source routing keywords from each OR/AND term.
    // Source routing keywords (logs, auth, firewall, etc.) must be stripped here too — otherwise a query
    // like "logs level:error OR level:warn" leaves "logs" as the sole surviving term and incorrectly
    // generates a spurious message ILIKE '%logs%' filter.
    const stripShortcuts = (s: string) => {
      const original = s.trim();
      const structural = original
        .replace(/\w+:[^\s]+/g, "")
        .replace(/\w+\s*[=!><]+\s*(?:"[^"]*"|'[^']*'|[^"\s]+)/g, "")
        .replace(/\blast\s+\d+\s*\w+/gi, "")
        .replace(/\b(today|yesterday|this\s+week|this\s+month)\b/gi, "")
        .replace(/\b(AND|OR|NOT)\b/gi, "")
        .replace(/[()]/g, "")
        .trim();
      // A term carrying no colon-shortcut or field=value filter is pure free
      // text — keep it verbatim even when the word doubles as a routing keyword
      // ("powershell", "windows", "ssh"). Stripping those silently dropped a leg
      // of a keyword OR/AND search (e.g. "mimikatz OR powershell" lost powershell).
      if (!/\w+:[^\s]+|\w+\s*[=!><]+/.test(original)) return structural;
      // Otherwise a surviving routing word is a routing prefix that accompanied
      // the shortcut (e.g. "logs level:error") and should be removed. Opaque
      // observables are masked across the word-list strips so a routing word
      // embedded in a copied identifier survives intact (B52-EXQL-001).
      const _obs = maskObservables(structural);
      return _obs.restore(_obs.masked
      // Strip source-routing keywords (same set as keywordPart below)
      .replace(/\b(logs?|alerts?|offenses?|blade:\w+|iocs?|assets?|network|rules?|correlations?|users?|playbooks?|agents?|tenants?)\b/gi, "")
      .replace(/\b(auth|firewall|web|proxy|dns|endpoint|edr|cloud|email_logs?|email|vpn|database|db|malware|intrusion|ids|ips|phishing)\b/gi, "")
      .replace(/\b(waf|dlp|vuln|vulnerability|scanner|container|k8s|kubernetes|docker|winlog|windows|winevent|sysmon|linux|syslog|network_flow|netflow|flow|application|app_logs?|iam|audit|cdn|api|osquery)\b/gi, "")
      .replace(/\b(ssh|sftp|rdp|smb|ftp|telnet|ldap|activedirectory|ad_logs?|kerberos|saml|sso|oauth|oidc|aws|cloudtrail|azure|azuread|entra|gcp|googlecloud|bigquery)\b/gi, "")
      .replace(/\b(o365|office365|microsoft365|m365|gsuite|google_workspace|workspace|powershell|ps1|registry|regedit|wmi|scheduled_tasks?|cron|scheduler|dhcp|ntp)\b/gi, "")
      .replace(/\b(tor|tor_exit|onion|honeypot|canary|deception|threats?|high_threat|anomal(?:y|ies)|ueba|blocked|denied|denials?|drop(?:ped|s)?|fail(?:ed|ures?)|errors?)\b/gi, "")
      .replace(/\b(privileged|elevated|sudo|admin(?:istrator)?|scanning?|recon(?:naissance)?|nmap|bruteforce|brute_force|spray|lateral|lateral_movement|pivot(?:ing)?)\b/gi, "")
      .replace(/\b(exfil(?:tration)?|data_theft|c2|c2traffic|beacon(?:ing)?|command_control|ransomware|exploit(?:ation)?|shellcode|zeroday|zero_day|0day|spam)\b/gi, "")
      .replace(/\b(cryptominer|miner|mining|backdoor|rat|trojan_rat|pentest|red_team|offensive|insider(?:_threat)?|supply_chain|thirdparty|third_party|vendor)\b/gi, "")
      .replace(/\b(cloud_storage|s3|blob|gcs|storage|serverless|lambda|function|faas|secrets?|vault|secret_manager|hsm|compliance|pci|hipaa|sox|gdpr|iso27001)\b/gi, "")
      .replace(/\b(mobile|mdm|byod|printer|print_server|cups|ot|scada|ics|modbus|dnp3|profinet|helpdesk|ticketing|jira|servicenow)\b/gi, "")
      .replace(/\b(git|github|gitlab|bitbucket|cicd|jenkins|devops|chat|slack|teams|discord|collab|backup|restore|snapshot|dr)\b/gi, "")
      .replace(/\b(palo_alto|paloalto|panos|panorama|ngfw|fortinet|fortigate|fortios|fortianalyzer|cisco_asa|cisco_fw|asa|firepower|ftd|ciscofw|checkpoint|cp_fw|harmony|check_point|juniper|junos|srx|mx_series|sophos_fw|sophos_xg|utm|xg_firewall)\b/gi, "")
      .replace(/\b(snort|suricata|zeek|bro|cisco_ids|sourcefire|stealthwatch|securex|darktrace|vectra|extrahop|corelight)\b/gi, "")
      .replace(/\b(zscaler|zpa|zia|zscaler_proxy|bluecoat|symantec_proxy|broadcom_proxy|sg_proxy|cloudflare|cf_logs|cf_waf|akamai|fastly|cloudfront)\b/gi, "")
      .replace(/\b(tenable|nessus|tenableio|qualys|rapid7|nexpose|insightvm|openvas|nmap_vuln|nikto|nuclei)\b/gi, "")
      .replace(/\b(splunk|qradar|ibm_qradar|arcsight|exabeam|logrhythm|elastic_siem|elasticsearch|opensearch|sumo_logic)\b/gi, "")
      .replace(/\b(aws_guardduty|guardduty|gd_findings|aws_cloudtrail|aws_ct|aws_vpc_flow|vpc_flow|aws_flow|aws_waf|aws_config|aws_inspector|securityhub|aws_sh)\b/gi, "")
      .replace(/\b(azure_sentinel|sentinel_siem|microsoft_sentinel|azure_ad|aad|entra_id|azure_iam|azure_activity|azure_monitor|azure_logs|azure_firewall)\b/gi, "")
      .replace(/\b(gcp_audit|google_cloud_audit|gcp_logging|gcp_vpc|gcp_flow|google_vpc_flow|google_admin|prisma_cloud|prisma_access|cortex_xsoar|xsoar)\b/gi, "")
      .replace(/\b(wiz|orca|lacework|aqua|twistlock|netskope|mcafee_mvision|mvision_cloud|bitglass)\b/gi, "")
      .replace(/\b(symantec_dlp|forcepoint_dlp|digital_guardian|microsoft_purview|compliance_center|o365_dlp|varonis|nextdlp|tessian|nightfall)\b/gi, "")
      .replace(/\b(cisco_meraki|meraki|meraki_mx|meraki_ms|velocloud|vmware_sdwan|silver_peak|aruba_clearpass|clearpass|hpe_aruba|extreme_networks|exos|voss)\b/gi, "")
      .replace(/\b(cisco_catalyst|cisco_ios|cisco_nx|cisco_router|palo_prisma|prisma_sdwan|cloudgenix|claroty|dragos|nozomi|armis_ot|ot_ics|plc|hmi|dcs|schneider|siemens_s7|rockwell|ge_scada|honeywell_ot)\b/gi, "")
      .replace(/\b(ping_identity|pingfederate|forgerock|auth0|keycloak|shibboleth|adfs|active_directory_fs|jumpcloud|hashicorp_vault|vault_iam|aws_iam|rsa_securid|rsa_mfa|thales_safenet|entrust)\b/gi, "")
      .replace(/\b(microsoft_mfa|azure_mfa|fido2|github_audit|github_security|ghes|gitlab_audit|gitlab_ci|atlassian|circleci|github_actions|azure_devops|ado)\b/gi, "")
      .replace(/\b(snyk|veracode|checkmarx|sonarqube|semgrep|snow_itsm|servicenow_audit|workday|oracle_hrms|successfactors|salesforce|sfdc|dynamics365)\b/gi, "")
      .replace(/\b(microsoft_365|exchange_online|imperva_dba|guardium|db_activity|dbam|oracle_db|mssql_audit|mysql_audit|postgres_audit|db_logs)\b/gi, "")
      .replace(/\b(eks|gke|aks|openshift|rancher|istio|envoy|linkerd|cilium|datadog|new_relic|dynatrace|appdynamics|grafana|prometheus|kibana|graylog|solarwinds|nagios|zabbix|prtg|logicmonitor)\b/gi, "")
      .replace(/\b(misp|opencti|taxii|stix|threatconnect|anomali|recorded_future|virustotal|shodan|greynoise)\b/gi, "")
      .replace(/\b(crowdstrike|falcon|sentinelone|sentinel_one|carbon_black|cylance|cybereason|trellix|cbr|cortex_xdr|jamf|intune|mobile_iron|workspace_one|lenel|genetec|ccure|physical_access|pacs)\b/gi, "")
      .replace(/\b(veeam|commvault|rubrik|cohesity|netapp|pure_storage|dell_emc|emc_isilon|attivo|illusive|canarytokens|zoom|webex|skype)\b/gi, "")
      .trim());
    };
    if (/\s+OR\s+/i.test(baseSegment)) {
      const rawTerms = baseSegment.split(/\s+OR\s+/i).map(t => stripShortcuts(t)).filter(t => t.length > 0);
      if (rawTerms.length > 1 && !filters.some(f => f.field === "message")) {
        filters.push({ field: "message", operator: "in", value: rawTerms.join("|") });
      } else if (rawTerms.length === 1 && rawTerms[0].length > 0 && !filters.some(f => f.field === "message")) {
        // Only one term survived stripping — treat as simple contains
        filters.push({ field: "message", operator: "contains", value: rawTerms[0] });
      }
    } else if (/\s+AND\s+/i.test(baseSegment)) {
      const rawTerms = baseSegment.split(/\s+AND\s+/i).map(t => stripShortcuts(t)).filter(t => t.length > 0);
      if (rawTerms.length > 0 && !filters.some(f => f.field === "message")) {
        for (const term of rawTerms) filters.push({ field: "message", operator: "contains", value: term });
      }
    }
  }
  const _kwStructural = stripDeclaredShortcuts(baseSegment)
    // strip field=value / field op value patterns first — before word-level strips eat the value token
    .replace(/\w+\s*[=!><]+\s*(?:"[^"]*"|'[^']*'|[^"\s|]+)/g, "")
    .replace(/\w+\s+(?:in_referenceset|not_in_referenceset|contains|not_contains|in|regex|starts_with|ends_with)\s+(?:"[^"]*"|'[^']*'|[^"\s|]+)/gi, "")
    // strip ALL colon-shortcut patterns first (BEFORE word-level strips eat the prefix word)
    .replace(/\buser:\S+/g, "")
    .replace(/\bip:\S+/g, "")
    .replace(/\b(?:net|cidr):\S+/g, "")
    .replace(/\bhostname?:\S+/gi, "")
    .replace(/\bhost:\S+/gi, "")
    .replace(/\b(?:src|src_ip|srcip|sourceIp|source_ip|sourceip):\S+/gi, "")
    .replace(/\b(?:dst|dest(?:ination)?|dst_ip|dstip|destIp|destinationIp|destination_ip|destip):\S+/gi, "")
    .replace(/\bsource:(?:"[^"]*"|'[^']*'|\S+)/gi, "")
    .replace(/\b(?:message|msg|log(?:text)?):(?:"[^"]*"|'[^']*'|\S+)/gi, "")
    .replace(/\blevel:\S*/gi, "")
    .replace(/\bcat(?:egory)?:\S+/gi, "")
    .replace(/\bproto(?:col)?:\S+/gi, "")
    .replace(/\bsev(?:erity)?:\S+/gi, "")
    .replace(/\baction:\S+/gi, "")
    .replace(/\bapp:\S+/gi, "")
    .replace(/\bdomain:\S+/gi, "")
    .replace(/\bemail:\S+/gi, "")
    .replace(/\bprocess:\S+/gi, "")
    .replace(/\bport:[\d,]+-[\d,]+/g, "").replace(/\bport:[\d,]+/g, "")
    .replace(/\bcve:CVE-[\d-]+/gi, "")
    .replace(/\bsha256:[a-fA-F0-9]+/gi, "")
    .replace(/\bsha1:[a-fA-F0-9]+/gi, "")
    .replace(/\bmd5:[a-fA-F0-9]+/gi, "")
    .replace(/\bmitre:[A-Z0-9.]+/gi, "");

  // Every shortcut prefix and field=value pair is gone; what is left is the free
  // text. Mask the opaque observables in it before the routing-word strips run,
  // so `\baudit\b` can no longer bite a chunk out of a copied identifier like
  // `B52-AUDIT-TENANT-B-1787186623648` (B52-EXQL-001).
  const _kwObs = maskObservables(_kwStructural);
  const keywordPart = _kwObs.restore(_kwObs.masked
    // strip virtual source keywords (now safe since colon-shortcut prefixes already removed)
    .replace(/\b(logs?|alerts?|offenses?|blade:\w+|iocs?|assets?|network|rules?|correlations?|users?|playbooks?|agents?|tenants?)\b/gi, "")
    .replace(/\btenant:[\w.\- ]+/gi, "")
    .replace(/\b(auth|firewall|web|proxy|dns|endpoint|edr|cloud|email_logs?|email|vpn|database|db|malware|intrusion|ids|ips|phishing)\b/gi, "")
    .replace(/\b(waf|dlp|vuln|vulnerability|scanner|container|k8s|kubernetes|docker|winlog|windows|winevent|sysmon|linux|syslog|network_flow|netflow|flow|application|app_logs?|iam|audit|cdn|api|osquery)\b/gi, "")
    .replace(/\b(ssh|sftp|rdp|smb|ftp|telnet|ldap|activedirectory|ad_logs?|kerberos|saml|sso|oauth|oidc|aws|cloudtrail|azure|azuread|entra|gcp|googlecloud|bigquery)\b/gi, "")
    .replace(/\b(o365|office365|microsoft365|m365|gsuite|google_workspace|workspace|powershell|ps1|registry|regedit|wmi|scheduled_tasks?|cron|scheduler|dhcp|ntp)\b/gi, "")
    .replace(/\b(tor|tor_exit|onion|honeypot|canary|deception|threats?|high_threat|anomal(?:y|ies)|ueba|blocked|denied|denials?|drop(?:ped|s)?|fail(?:ed|ures?)|errors?)\b/gi, "")
    .replace(/\b(privileged|elevated|sudo|admin(?:istrator)?|scanning?|recon(?:naissance)?|nmap|bruteforce|brute_force|spray|lateral|lateral_movement|pivot(?:ing)?)\b/gi, "")
    .replace(/\b(exfil(?:tration)?|data_theft|c2|c2traffic|beacon(?:ing)?|command_control|ransomware|exploit(?:ation)?|shellcode|zeroday|zero_day|0day|spam)\b/gi, "")
    .replace(/\b(cryptominer|miner|mining|backdoor|rat|trojan_rat|pentest|red_team|offensive|insider(?:_threat)?|supply_chain|thirdparty|third_party|vendor)\b/gi, "")
    .replace(/\b(cloud_storage|s3|blob|gcs|storage|serverless|lambda|function|faas|secrets?|vault|secret_manager|hsm|compliance|pci|hipaa|sox|gdpr|iso27001)\b/gi, "")
    .replace(/\b(mobile|mdm|byod|printer|print_server|cups|ot|scada|ics|modbus|dnp3|profinet|helpdesk|ticketing|jira|servicenow)\b/gi, "")
    .replace(/\b(git|github|gitlab|bitbucket|cicd|jenkins|devops|chat|slack|teams|discord|collab|backup|restore|snapshot|dr)\b/gi, "")
    // strip vendor-specific source keywords (firewall vendors)
    .replace(/\b(palo_alto|paloalto|panos|panorama|ngfw|fortinet|fortigate|fortios|fortianalyzer)\b/gi, "")
    .replace(/\b(cisco_asa|cisco_fw|asa|firepower|ftd|ciscofw|checkpoint|cp_fw|harmony|check_point)\b/gi, "")
    .replace(/\b(juniper|junos|srx|mx_series|sophos_fw|sophos_xg|utm|xg_firewall)\b/gi, "")
    // strip vendor-specific source keywords (IDS/IPS/NDR)
    .replace(/\b(snort|suricata|zeek|bro|cisco_ids|sourcefire|stealthwatch|securex)\b/gi, "")
    .replace(/\b(darktrace|vectra|extrahop|corelight)\b/gi, "")
    // strip vendor-specific source keywords (web/proxy/CDN/WAF)
    .replace(/\b(zscaler|zpa|zia|zscaler_proxy|bluecoat|symantec_proxy|broadcom_proxy|sg_proxy)\b/gi, "")
    .replace(/\b(cloudflare|cf_logs|cf_waf|akamai|fastly|cloudfront)\b/gi, "")
    .replace(/\b(f5_waf|f5_asm|f5_awaf|bigip_waf|barracuda_waf|modsecurity|owasp_crs|imperva_waf|incapsula)\b/gi, "")
    .replace(/\b(aws_elb|aws_alb|nginx_waf|haproxy)\b/gi, "")
    // strip vendor-specific source keywords (vulnerability management)
    .replace(/\b(tenable|nessus|tenableio|qualys|rapid7|nexpose|insightvm|openvas|nmap_vuln|nikto|nuclei)\b/gi, "")
    // strip vendor-specific source keywords (SIEM/aggregator)
    .replace(/\b(splunk|qradar|ibm_qradar|arcsight|exabeam|logrhythm|elastic_siem|elasticsearch|opensearch|sumo_logic)\b/gi, "")
    // strip vendor-specific source keywords (cloud native security)
    .replace(/\b(aws_guardduty|guardduty|gd_findings|aws_cloudtrail|aws_ct|aws_vpc_flow|vpc_flow|aws_flow)\b/gi, "")
    .replace(/\b(aws_waf|aws_config|aws_inspector|securityhub|aws_sh|azure_sentinel|sentinel_siem|microsoft_sentinel)\b/gi, "")
    .replace(/\b(azure_ad|aad|entra_id|azure_iam|azure_activity|azure_monitor|azure_logs|azure_firewall)\b/gi, "")
    .replace(/\b(gcp_audit|google_cloud_audit|gcp_logging|gcp_vpc|gcp_flow|google_vpc_flow|google_admin)\b/gi, "")
    .replace(/\b(microsoft_defender_cloud|defender_for_cloud|azure_security_center|prisma_cloud|prisma_access|cortex_xsoar|xsoar)\b/gi, "")
    .replace(/\b(wiz|orca|lacework|aqua|twistlock|netskope|mcafee_mvision|mvision_cloud|bitglass)\b/gi, "")
    // strip vendor-specific source keywords (DLP)
    .replace(/\b(symantec_dlp|forcepoint_dlp|digital_guardian|microsoft_purview|compliance_center|o365_dlp|varonis|nextdlp|tessian|nightfall)\b/gi, "")
    // strip vendor-specific source keywords (network/SD-WAN)
    .replace(/\b(cisco_meraki|meraki|meraki_mx|meraki_ms|velocloud|vmware_sdwan|silver_peak)\b/gi, "")
    .replace(/\b(aruba_clearpass|clearpass|hpe_aruba|extreme_networks|exos|voss)\b/gi, "")
    .replace(/\b(cisco_catalyst|cisco_ios|cisco_nx|cisco_router|palo_prisma|prisma_sdwan|cloudgenix)\b/gi, "")
    // strip vendor-specific source keywords (OT/ICS)
    .replace(/\b(claroty|dragos|nozomi|armis_ot|ot_ics|plc|hmi|dcs|schneider|siemens_s7|rockwell|ge_scada|honeywell_ot)\b/gi, "")
    // strip vendor-specific source keywords (IAM/SSO/MFA)
    .replace(/\b(ping_identity|pingfederate|forgerock|auth0|keycloak|shibboleth|adfs|active_directory_fs)\b/gi, "")
    .replace(/\b(jumpcloud|hashicorp_vault|vault_iam|aws_iam|rsa_securid|rsa_mfa|thales_safenet|entrust)\b/gi, "")
    .replace(/\b(microsoft_mfa|azure_mfa|fido2)\b/gi, "")
    // strip vendor-specific source keywords (DevSecOps/CI)
    .replace(/\b(github_audit|github_security|ghes|gitlab_audit|gitlab_ci|atlassian|circleci|github_actions|azure_devops|ado)\b/gi, "")
    .replace(/\b(snyk|veracode|checkmarx|sonarqube|semgrep)\b/gi, "")
    // strip vendor-specific source keywords (business/ITSM)
    .replace(/\b(snow_itsm|servicenow_audit|workday|oracle_hrms|successfactors|salesforce|sfdc|dynamics365)\b/gi, "")
    .replace(/\b(microsoft_365|exchange_online)\b/gi, "")
    // strip vendor-specific source keywords (database security)
    .replace(/\b(imperva_dba|guardium|db_activity|dbam|oracle_db|mssql_audit|mysql_audit|postgres_audit|db_logs)\b/gi, "")
    // strip vendor-specific source keywords (container/k8s platforms)
    .replace(/\b(eks|gke|aks|openshift|rancher|istio|envoy|linkerd|cilium)\b/gi, "")
    // strip vendor-specific source keywords (APM/monitoring)
    .replace(/\b(datadog|new_relic|dynatrace|appdynamics|grafana|prometheus|kibana|graylog|solarwinds|nagios|zabbix|prtg|logicmonitor)\b/gi, "")
    // strip vendor-specific source keywords (threat intelligence)
    .replace(/\b(misp|opencti|taxii|stix|threatconnect|anomali|recorded_future|virustotal|shodan|greynoise)\b/gi, "")
    // strip vendor-specific source keywords (endpoint/MDM/physical)
    .replace(/\b(crowdstrike|falcon|sentinelone|sentinel_one|carbon_black|cylance|cybereason|trellix|cbr|cortex_xdr)\b/gi, "")
    .replace(/\b(jamf|intune|mobile_iron|workspace_one|lenel|genetec|ccure|physical_access|pacs)\b/gi, "")
    // strip vendor-specific source keywords (backup/storage)
    .replace(/\b(veeam|commvault|rubrik|cohesity|netapp|pure_storage|dell_emc|emc_isilon)\b/gi, "")
    // strip vendor-specific source keywords (deception/collaboration)
    .replace(/\b(attivo|illusive|canarytokens|zoom|webex|skype)\b/gi, "")
    // strip shortcuts with colons
    .replace(/\bip:\S+/g, "")
    .replace(/\b(?:net|cidr):\S+/g, "")
    .replace(/\buser:\S+/g, "")
    .replace(/\bhostname?:\S+/gi, "")
    .replace(/\bhost:\S+/gi, "")
    .replace(/\b(?:src|src_ip|srcip|sourceIp|source_ip|sourceip):\S+/gi, "")
    .replace(/\b(?:dst|dest(?:ination)?|dst_ip|dstip|destIp|destinationIp|destination_ip|destip):\S+/gi, "")
    .replace(/\bsource:(?:"[^"]*"|'[^']*'|\S+)/gi, "")
    .replace(/\b(?:message|msg|log(?:text)?):(?:"[^"]*"|'[^']*'|\S+)/gi, "")
    .replace(/\blevel:\S*/gi, "")
    .replace(/\b(?:dst|dest(?:ination)?|dst_ip|dstip):\S+/gi, "")
    .replace(/\bport:[\d,]+-[\d,]+/g, "").replace(/\bport:[\d,]+/g, "")
    .replace(/\bhash:[a-fA-F0-9]+/gi, "")
    .replace(/\bfile:\S+/gi, "")
    .replace(/\bcmd:\S+/gi, "")
    .replace(/\burl:\S+/gi, "")
    .replace(/\bstatus:\S+/gi, "")
    .replace(/\bmethod:\S+/gi, "")
    .replace(/\bcve:CVE-[\d-]+/gi, "")
    .replace(/\bfamily:\S+/gi, "")
    .replace(/\bverdict:\S+/gi, "")
    .replace(/\bagent:\S+/gi, "")
    .replace(/\bsensor:\S+/gi, "")
    .replace(/\bproto(?:col)?:\S+/gi, "")
    .replace(/\bsev(?:erity)?:\S+/gi, "")
    .replace(/\bcat(?:egory)?:\S+/gi, "")
    .replace(/\baction:\S+/gi, "")
    .replace(/\bapp:\S+/gi, "")
    .replace(/\bdomain:\S+/gi, "")
    .replace(/\bemail:\S+/gi, "")
    .replace(/\bprocess:\S+/gi, "")
    .replace(/\beventid:\d+/gi, "")
    .replace(/\beid:\d+/gi, "")
    .replace(/\bsha256:[a-fA-F0-9]+/gi, "")
    .replace(/\bsha1:[a-fA-F0-9]+/gi, "")
    .replace(/\bmd5:[a-fA-F0-9]+/gi, "")
    .replace(/\bcmdline:\S+/gi, "")
    .replace(/\bregkey:\S+/gi, "")
    .replace(/\bfilepath:\S+/gi, "")
    .replace(/\blogontype:\d+/gi, "")
    .replace(/\basn:AS\d+/gi, "")
    .replace(/\bstorageTier:\S+/gi, "")
    .replace(/\btag:\S+/gi, "")
    .replace(/\brule:\S+/gi, "")
    .replace(/\bcountry:\S+/gi, "")
    .replace(/\b(?:org|dept):\S+/gi, "")
    .replace(/\bos:\S+/gi, "")
    .replace(/\bactor:\S+/gi, "")
    .replace(/\bttp:T\d+/gi, "")
    .replace(/\bsig:\S+/gi, "")
    .replace(/\bscore:[><=!]*\d+/gi, "")
    .replace(/\bthreat_?score:[><=!]*\d+/gi, "")
    .replace(/\bthreat_?score\s*[><=!]+\s*\d+/gi, "")
    .replace(/\btactic:TA\d+/gi, "")
    .replace(/\btechnique:T\d+/gi, "")
    .replace(/\bmitre:\S+/gi, "")
    .replace(/\bbytes:[><=!]*\d+/gi, "")
    .replace(/\bsince:\S+/gi, "")
    .replace(/\bbefore:\S+/gi, "")
    .replace(/\balert:\S+/gi, "")
    .replace(/\boffense:\d+/gi, "")
    .replace(/\bid:\S+/gi, "")
    // strip standalone colon-suffixed severity/action keywords
    .replace(/\b(?:high|med(?:ium)?|low|crit(?:ical)?|warn(?:ing)?|info(?:rmational)?|err(?:or)?|errors?|allowed?|blocked?|denied?|failed?|success(?:ful)?):/gi, "")
    // strip time expressions
    .replace(/\b(today|yesterday|this\s+week|this\s+month|this\s+year|last\s+week|last\s+month|last\s+quarter|last\s+year)\b/gi, "")
    .replace(/\blast\s+\d+\s*\w+/g, "")
    // Strip bare AND/OR connectors left after all shortcut removal.
    //
    // NOT is deliberately NOT stripped here. It used to be, and the consequence
    // was the V89-001 defect in the one place that repair did not reach: with the
    // operator gone, `logs NOT nginx last 1h` produced `message contains "nginx"`
    // — byte-identical to `logs nginx last 1h`, the exact rows the analyst asked
    // to exclude. Field shortcuts negate correctly (`NOT app:nginx` →
    // `source not_contains`); bare free text did not. It is read as polarity in
    // the keyword pass below instead.
    .replace(/\b(AND|OR)\b/gi, "")
    // strip bare CIDR notation (e.g. 192.168.1.0/24) — handled by the CIDR filter, not keyword search
    .replace(/\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\/\d{1,2}\b/g, "")
    // strip bare IPv4 addresses (e.g. 10.0.0.1) — handled by ip: filter
    .replace(/\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b/g, "")
    // strip leftover parentheses (from paren-grouped shortcuts like (level:error OR level:warn))
    .replace(/[()]/g, "")
    .trim());

  // Strip surrounding quotes from keyword part (quoted phrase search → contains exact phrase)
  const stripKwQuotes = (s: string) => s.replace(/^["'](.+?)["']$/, "$1").trim();
  // Strip any leftover bare quote characters (e.g. "" after word-list stripped content from "failed")
  const cleanKw = keywordPart.replace(/^["']+|["']+$/g, "").trim();
  // Skip keyword filter if fullQuoteMatch already handled a quoted phrase filter,
  // or if the bare OR/AND pre-check above already built a message filter — adding
  // a second `message contains` here would AND with it and silently narrow an OR
  // search (e.g. "mimikatz OR powershell" → message IN(...) AND contains mimikatz).
  // Split the residue on NOT: everything before the first NOT is searched for,
  // every NOT-introduced tail is excluded. `failed NOT nginx` means both at once,
  // so the negatives are additive rather than an either/or with the positive.
  //
  // A NOT whose operand was a shortcut leaves the bare word "NOT" behind here
  // (the shortcut pass already emitted the correct exclusion), which yields an
  // empty term and is dropped — `NOT app:nginx` must not gain a second, spurious
  // message filter on top of its `source not_contains`.
  const kwNotParts = cleanKw.split(/\bNOT\b/i);
  const positiveKw = kwNotParts[0].trim();
  const negatedKw = kwNotParts.slice(1)
    // The whole-string quote strip above sees only the OUTER quotes of the
    // residue, so `NOT "nginx"` arrives here with its opening quote still
    // attached and its closing one already gone — an unbalanced pair that
    // stripKwQuotes cannot match. Clear any stray quote characters per term, or
    // the exclusion searches for a literal `"nginx` that no message contains.
    .map(t => stripKwQuotes(t.trim()).replace(/^["']+|["']+$/g, "").trim())
    .filter(t => t.length > 1);

  if (positiveKw.length > 1 && !fullQuoteMatch && !filters.some(f => f.field === "message")) {
    if (/\bOR\b/i.test(positiveKw)) {
      const terms = positiveKw.split(/\s+OR\s+/i).map(t => stripKwQuotes(t.trim())).filter(Boolean);
      filters.push({ field: "message", operator: "in", value: terms.join("|") });
    } else if (/\bAND\b/i.test(positiveKw)) {
      const terms = positiveKw.split(/\s+AND\s+/i).map(t => stripKwQuotes(t.trim())).filter(Boolean);
      for (const term of terms) filters.push({ field: "message", operator: "contains", value: term });
    } else {
      filters.push({ field: "message", operator: "contains", value: stripKwQuotes(positiveKw) });
    }
  }
  // Exclusions apply whatever the positive side did — including when the OR
  // pre-check already built a message filter, because narrowing an OR search by
  // an explicit exclusion is what the analyst asked for. `not_contains` on a
  // free-text column is NULL-inclusive downstream, so a row with no message at
  // all stays in an exclusion it plainly satisfies.
  for (const term of negatedKw) {
    filters.push({ field: "message", operator: "not_contains", value: term });
  }

  // ── Parse pipes ──
  const pipes: Pipe[] = [];
  for (const seg of pipeSegments) {
    const parts = seg.trim().split(/\s+/);
    const cmd = parts[0].toLowerCase();

    switch (cmd) {
      case "where": {
        // Parse a single where sub-clause → Filter | null
        const parseWhereClause = (clause: string): Filter | null => {
          // Strip surrounding parens
          clause = clause.trim();
          while (clause.startsWith("(") && clause.endsWith(")")) clause = clause.slice(1, -1).trim();
          // Handle "NOT field op value" prefix form — negate the inner filter
          const notPrefix = /^NOT\s+/i.test(clause);
          if (notPrefix) {
            const inner = parseWhereClause(clause.replace(/^NOT\s+/i, ""));
            if (!inner) return null;
            // Negate the operator
            const negated: Record<string, Filter["operator"]> = {
              "=": "!=", "!=": "=", ">": "<=", "<": ">=", ">=": "<", "<=": ">",
              "contains": "not_contains", "not_contains": "contains",
              "ilike": "not_ilike", "not_ilike": "ilike",
              "in": "not_in", "not_in": "in",
              "in_referenceset": "not_in_referenceset", "not_in_referenceset": "in_referenceset",
              "regex": "not_regex", "not_regex": "regex",
              "is_null": "is_not_null", "is_not_null": "is_null",
              // Pattern operators had no negated entry, so `NOT x startswith "y"`
              // fell through to `: inner` below and returned the POSITIVE filter —
              // silently inverting the analyst's intent. Map them to dedicated
              // not_* operators (exact NULL-inclusive complements in every
              // execution path) rather than to not_ilike, whose in-memory
              // wildcard handling ('_'→'.', '%'→'.*') would mis-negate values
              // containing '_' (common in usernames/hostnames).
              "starts_with": "not_startswith", "startswith": "not_startswith",
              "ends_with": "not_endswith", "endswith": "not_endswith",
              // `between` had no entry, so `NOT (port between 80 and 443)` fell
              // through to `: inner` and returned the POSITIVE range filter —
              // silently matching rows INSIDE the range (the exact opposite of the
              // analyst's exclusion, a detection-evasion hazard). Map both ways.
              "between": "not_between", "not_between": "between",
            };
            const negOp = negated[inner.operator];
            return negOp ? { ...inner, operator: negOp } : inner;
          }
          const bMatch = clause.match(/^([\w.]+)\s+between\s+(['"]?)([^'"]+?)\2\s+and\s+(['"]?)([^'"]+?)\4$/i);
          if (bMatch) { const nf = normalizeField(bMatch[1]); return { field: nf, rawField: bMatch[1] !== nf ? bMatch[1] : undefined, operator: "between", value: bMatch[3].trim(), value2: bMatch[5].trim() }; }
          const nMatch = clause.match(/^([\w.]+)\s+(is_null|is_not_null|is\s+null|is\s+not\s+null)\s*$/i);
          if (nMatch) { const nf = normalizeField(nMatch[1]); return { field: nf, rawField: nMatch[1] !== nf ? nMatch[1] : undefined, operator: nMatch[2].toLowerCase().replace(/\s+/g, "_") as "is_null" | "is_not_null", value: "" }; }
          const wMatch = clause.match(/^([\w.]+)\s*(=~|!~|==|!=|>=|<=|>|<|=|not\s+ilike|not\s+like|ilike|like|contains|not_contains|not_regex|regex|starts_with|startswith|ends_with|endswith|not_in_referenceset|in_referenceset|not_in|in)\s*(['"]?)(.+?)\3\s*$/i);
          if (wMatch) {
            const nf = normalizeField(wMatch[1]);
            const rawOp = wMatch[2].toLowerCase().replace(/\s+/g, "_");
            // Map SQL-style operators to internal operator names
            // =~ → regex (SPL-style), !~ → not_regex, == → =, like → ilike, not_like → not_ilike
            const op = (
              rawOp === "=~" ? "regex" :
              rawOp === "!~" ? "not_regex" :
              rawOp === "==" ? "=" :
              rawOp === "like" ? "ilike" :
              rawOp === "not_like" ? "not_ilike" : rawOp
            ) as Filter["operator"];
            return { field: nf, rawField: wMatch[1] !== nf ? wMatch[1] : undefined, operator: op, value: wMatch[4].trim() };
          }
          // field:value shortcut INSIDE a where clause (V72-AI-001). The AI
          // generator — and any analyst copying base-filter syntax — writes
          // `where src:198.51.100.44 AND port:22`. These leaves parsed to null
          // and were SILENTLY DROPPED by the AND/OR assembly below: dropping
          // an AND leaf WIDENS the filter (rows the analyst excluded come
          // back), and in the V72 reproduction the dropped source-IP leaf left
          // an aggregate query that matched nothing — reported as a
          // confident "No results found" on live brute-force telemetry.
          // Accept the colon form with the same alias map as everything else
          // (src → sourceIp); numeric/IP-shaped values compare exact, text
          // values match contains — the base-filter semantics.
          const cMatch = clause.match(/^([\w.]+):(?:(['"])(.+?)\2|(\S+))$/);
          if (cMatch) {
            const nf = normalizeField(cMatch[1]);
            const val = (cMatch[3] ?? cMatch[4]).trim();
            const exactish = /^[0-9.:a-fA-F]+$/.test(val) && /\d/.test(val);
            return { field: nf, rawField: cMatch[1] !== nf ? cMatch[1] : undefined, operator: exactish ? "=" : "contains", value: val };
          }
          return null;
        };

        // Paren-aware split: split string by a top-level keyword (AND or OR), respecting nested parens
        const parenAwareSplit = (s: string, keyword: string): string[] => {
          const upper = keyword.toUpperCase();
          const parts: string[] = [];
          let depth = 0, start = 0, i = 0, quote = "";
          while (i < s.length) {
            const ch = s[i];
            // Skip everything inside a quoted string — a boolean keyword that
            // appears inside a quoted filter value (`contains "failed AND blocked"`)
            // must not be treated as a top-level connective, which shredded the
            // value and dropped the rest of the clause.
            if (quote) { if (ch === quote) quote = ""; i++; continue; }
            if (ch === '"' || ch === "'") { quote = ch; i++; continue; }
            if (ch === "(") { depth++; i++; continue; }
            if (ch === ")") { depth--; i++; continue; }
            if (depth === 0) {
              // Check if s[i..] starts with a word-boundary-delimited keyword
              const ahead = s.slice(i);
              const kLen = upper.length;
              if (
                ahead.slice(0, kLen).toUpperCase() === upper &&
                (i === 0 || !/\w/.test(s[i - 1])) &&
                (i + kLen >= s.length || !/\w/.test(s[i + kLen]))
              ) {
                parts.push(s.slice(start, i));
                start = i + kLen;
                i = start;
                continue;
              }
            }
            i++;
          }
          parts.push(s.slice(start));
          return parts.map(p => p.trim()).filter(Boolean);
        };

        let body = seg.replace(/^where\s+/i, "");

        // De Morgan: parseWhereClause only parses a single leaf, so `NOT (A AND B)` /
        // `NOT (A OR B)` was handed whole to it and mis-parsed into a match-all `!=`
        // (value = "A AND B") — silently including the very rows the analyst meant to
        // EXCLUDE (detection-evasion). Distribute the negation over the top-level group:
        //   NOT (A AND B) === (NOT A) OR  (NOT B)
        //   NOT (A OR  B) === (NOT A) AND (NOT B)
        // so the OR/AND splitters below handle it and parseWhereClause negates each leaf.
        {
          const ng = body.trim().match(/^NOT\s*\((.+)\)$/i);
          if (ng) {
            const innerBody = ng[1].trim();
            const orP = parenAwareSplit(innerBody, "OR");
            const andP = parenAwareSplit(innerBody, "AND");
            const parts = orP.length > 1 ? orP : (andP.length > 1 ? andP : null);
            const joiner = orP.length > 1 ? " AND " : " OR ";   // De Morgan flips the connective
            if (parts) {
              const leaves = parts.map(p => p.trim().replace(/^\(|\)$/g, "").trim());
              // Only rewrite when every part is a single leaf, so a bare `NOT <leaf>` per
              // part is unambiguous (the OR/AND splitters strip a lone outer paren, which
              // would unbalance a wrapped `NOT (leaf)`). Nested groups fall through to the
              // existing path unchanged rather than risk a mis-grouping.
              const allLeaves = leaves.every(l => parenAwareSplit(l, "OR").length === 1 && parenAwareSplit(l, "AND").length === 1);
              if (allLeaves) body = leaves.map(l => `NOT ${l}`).join(joiner);
            }
          }
        }

        // Single between clause — must be checked BEFORE compound AND split because
        // "between N and M" contains the word "and" which would be misidentified as a compound AND
        const betweenMatch = seg.match(/where\s+([\w.]+)\s+between\s+"?([^"]+?)"?\s+and\s+"?([^"]+?)"?$/i);
        if (betweenMatch) {
          pipes.push({ type: "where", args: { field: normalizeField(betweenMatch[1]), operator: "between", value: betweenMatch[2].trim(), value2: betweenMatch[3].trim() } });
          break;
        }

        // Split OR first (lower precedence) so "A AND B OR C" parses as "(A AND B) OR C"
        // Each OR-part may itself be an AND group (e.g. "(A AND B) OR C" or "A AND B OR C")
        const topOrParts = parenAwareSplit(body, "OR");
        if (topOrParts.length > 1) {
          const orGroups: Filter[][] = [];
          for (const orPart of topOrParts) {
            const inner = orPart.trim().replace(/^\(|\)$/g, "").trim();
            // A parenthesized OR-part carries its own OR (e.g. "(A OR B) OR C"): the outer
            // split yielded "(A OR B)" and stripping the parens left "A OR B", which — with
            // no top-level AND — was handed whole to parseWhereClause and parsed as ONE
            // filter (value "A OR B"), matching nothing. Re-split each part on OR so every
            // alternative becomes its own OR group; a plain part (no inner OR) yields a
            // single sub and behaves exactly as before.
            for (const sub of parenAwareSplit(inner, "OR")) {
              const subInner = sub.trim().replace(/^\(|\)$/g, "").trim();
              const andSubParts = parenAwareSplit(subInner, "AND");
              if (andSubParts.length > 1) {
                const andFilters = andSubParts.map(p => parseWhereClause(p.trim())).filter(Boolean) as Filter[];
                if (andFilters.length > 0) orGroups.push(andFilters);
              } else {
                const f = parseWhereClause(subInner);
                if (f) orGroups.push([f]);
              }
            }
          }
          if (orGroups.length > 0) { pipes.push({ type: "where_or", args: { orGroups } }); break; }
        }

        // No top-level OR — split on AND (all AND semantics, each becomes a separate where pipe)
        const andParts = parenAwareSplit(body, "AND");
        if (andParts.length > 1) {
          for (const part of andParts) {
            const inner = part.trim().replace(/^\(|\)$/g, "").trim();
            // This AND part may itself contain an OR group (e.g. "(A OR B) AND C")
            const innerOrParts = parenAwareSplit(inner, "OR");
            if (innerOrParts.length > 1) {
              const orGroup: Filter[][] = [];
              for (const orPart of innerOrParts) {
                const f2 = parseWhereClause(orPart.trim().replace(/^\(|\)$/g, "").trim());
                if (f2) orGroup.push([f2]);
              }
              if (orGroup.length > 0) pipes.push({ type: "where_or", args: { orGroups: orGroup } });
            } else {
              const f = parseWhereClause(inner);
              if (f) pipes.push({ type: "where", args: f });
            }
          }
          break;
        }

        // Single clause
        const nullMatch = seg.match(/where\s+([\w.]+)\s+(is_null|is_not_null|is\s+null|is\s+not\s+null)\s*$/i);
        if (nullMatch) {
          const op = nullMatch[2].toLowerCase().replace(/\s+/g, "_") as "is_null" | "is_not_null";
          const nf = normalizeField(nullMatch[1]);
          pipes.push({ type: "where", args: { field: nf, rawField: nullMatch[1] !== nf ? nullMatch[1] : undefined, operator: op, value: "" } });
          break;
        }
        // Delegate to parseWhereClause so all operators (ilike, like, not_ilike, etc.) are handled uniformly
        const wcf = parseWhereClause(body);
        if (wcf) pipes.push({ type: "where", args: wcf });
        break;
      }
      case "top": {
        const n = Math.min(Math.max(1, parseInt(parts[1]) || 10), 1000);
        const rawField = parts[2] || "source";
        const field = normalizeField(rawField);
        pipes.push({ type: "top", args: { n, field, rawField: rawField !== field ? rawField : undefined } });
        break;
      }
      case "rare": {
        const n = Math.min(Math.max(1, parseInt(parts[1]) || 10), 1000);
        const rawField = parts[2] || "source";
        const field = normalizeField(rawField);
        pipes.push({ type: "rare", args: { n, field, rawField: rawField !== field ? rawField : undefined } });
        break;
      }
      case "count": {
        // | count as alias → total count with alias (e.g. | count as total_events)
        if (parts[1] === "as" && parts[2]) {
          pipes.push({ type: "count", args: { field: null, totalOnly: true, fnAlias: parts[2] } });
          break;
        }
        const rawCountField = parts[1] === "by" ? parts[2] : parts[1];
        if (!rawCountField) {
          // | count with no field → total count (no grouping)
          pipes.push({ type: "count", args: { field: null, totalOnly: true } });
        } else {
          const byIdx = parts.indexOf("by");
          const asIdx = parts.indexOf("as");
          const alias = asIdx >= 0 ? parts[asIdx + 1] : undefined;
          // Support multi-field: | count by field1, field2 (same as stats count by field1, field2)
          if (byIdx >= 0) {
            const asLimitIdx = asIdx > byIdx ? asIdx : parts.length;
            const rawByFields = parts.slice(byIdx + 1, asLimitIdx).join("").split(",").map(f => f.trim()).filter(Boolean);
            const byFields = rawByFields.map(normalizeField);
            const field = byFields[0] || normalizeField(rawCountField);
            if (byFields.length > 1) {
              // Multi-field count by → delegate to stats pipe so GROUP BY works correctly
              pipes.push({ type: "stats", args: { fn: "count", field, byFields, rawByFields, fnAlias: alias } });
            } else {
              pipes.push({ type: "count", args: { field, fnAlias: alias } });
            }
          } else {
            pipes.push({ type: "count", args: { field: normalizeField(rawCountField), fnAlias: alias } });
          }
        }
        break;
      }
      case "sort": {
        const rawSortArg = parts[1] || "timestamp";
        // +field or plain field → asc; -field → desc; explicit "asc"/"desc" keyword overrides
        const direction = rawSortArg.startsWith("-") ? "desc"
          : rawSortArg.startsWith("+") ? "asc"
          : (parts[2] || "asc").toLowerCase();
        const field = normalizeField(rawSortArg.replace(/^[+-]/, ""));
        pipes.push({ type: "sort", args: { field, direction } });
        break;
      }
      case "head":   { const hn = parseInt(parts[1]); pipes.push({ type: "head",   args: { n: Math.max(0, isNaN(hn) ? 10 : hn) } }); break; }
      case "tail":   { const tn = parseInt(parts[1]); pipes.push({ type: "tail",   args: { n: Math.max(0, isNaN(tn) ? 10 : tn) } }); break; }
      case "limit":  { const ln = parseInt(parts[1]); pipes.push({ type: "head",   args: { n: Math.max(0, isNaN(ln) ? 10 : ln) } }); break; }
      case "sample": { const sn = parseInt(parts[1]); pipes.push({ type: "sample", args: { n: Math.max(0, isNaN(sn) ? 100 : sn) } }); break; }
      case "timeline": pipes.push({ type: "timeline", args: {} }); break;
      case "enrich":   pipes.push({ type: "enrich",   args: {} }); break;
      case "dedup": {
        // Support comma-separated multi-field dedup: | dedup source, level
        const dedupFields = parts.slice(1).join(" ").split(",").map(f => normalizeField(f.trim())).filter(Boolean);
        if (dedupFields.length === 0) dedupFields.push("message");
        pipes.push({ type: "dedup", args: { field: dedupFields[0], fields: dedupFields } });
        break;
      }
      case "table":    pipes.push({ type: "table",    args: { fields: parts.slice(1).join(",").split(",").map(f => f.trim().replace(/[\[\]]/g, "")).filter(Boolean) } }); break;
      case "stats": {
        const byIdx = parts.indexOf("by");
        const rawFnPart = parts.slice(1, byIdx > 0 ? byIdx : undefined).join(" ") || "count";
        const rawByFields = byIdx > 0
          ? parts.slice(byIdx + 1).join("").split(",").map(f => f.trim()).filter(Boolean)
          : [];
        const byFields = rawByFields.map(normalizeField);
        // Detect multiple aggregate functions and route to multistats. Functions
        // may be separated by commas (documented) OR whitespace (Splunk style,
        // e.g. "stats count avg(x) max(x)"). Previously only comma-separation was
        // recognized, so a space-separated list silently collapsed to a lone
        // count — dropping the user's other aggregations with no error. Tokenize
        // on the known function keywords so a bare `stats count by field` (one
        // function) still falls through to the single-aggregation path below.
        const STAT_FN_RE = /\b(count|sum|avg|mean|min|max|median|mode|stddev|std|variance|range|values|list|first|last|sumsq|dc|distinct|p\d{1,3})\b(?:\s*\(\s*(\w+)\s*\))?(?:\s+as\s+(\w+))?/gi;
        const fns: Array<{ fn: string; field?: string; as: string }> = [];
        let fnTok: RegExpExecArray | null;
        while ((fnTok = STAT_FN_RE.exec(rawFnPart)) !== null) {
          fns.push({
            fn: fnTok[1].toLowerCase(),
            field: fnTok[2] ? normalizeField(fnTok[2]) : undefined,
            as: fnTok[3] || (fnTok[2] ? `${fnTok[1]}_${fnTok[2]}` : fnTok[1]),
          });
        }
        if (fns.length > 1) {
          pipes.push({ type: "multistats", args: { fns, byFields, rawByFields } });
          break;
        }
        // Single aggregation function
        // Strip trailing " as alias" so "avg(score) as a" parses as fn=avg fnField=score
        const fnPart = rawFnPart.replace(/\s+as\s+\w+$/i, "").trim();
        const fnAlias = rawFnPart.match(/\bas\s+(\w+)$/i)?.[1];
        const fnMatch = fnPart.match(/^(\w+)(?:\((\w+)\))?$/);
        const fn = fnMatch?.[1] || "count";
        const fnField = fnMatch?.[2] ? normalizeField(fnMatch[2]) : undefined;
        if (byIdx < 0) {
          // stats without by → single-row aggregate across all matched rows
          const field = fnField || "source";
          pipes.push({ type: "stats", args: { fn, field, fnField, fnAlias, totalOnly: true } });
        } else {
          // Support multi-field GROUP BY: "stats count by category, level"
          const field = byFields[0] || "source";
          pipes.push({ type: "stats", args: { fn, field, byFields, rawByFields, fnField, fnAlias } });
        }
        break;
      }
      case "eval": {
        // Support multi-assignment: | eval a = expr1, b = expr2, c = expr3
        // Split on ", word =" boundaries (outside parentheses) to find each assignment.
        const evalBody = seg.replace(/^eval\s+/i, "");
        // Paren-aware split on ", identifier =" boundaries
        const evalAssignments: string[] = [];
        let depth = 0, start = 0;
        for (let i = 0; i < evalBody.length; i++) {
          if (evalBody[i] === "(") { depth++; continue; }
          if (evalBody[i] === ")") { depth--; continue; }
          if (depth === 0 && evalBody[i] === "," && i > 0) {
            // Peek ahead: is the next non-space a word followed by " ="?
            const ahead = evalBody.slice(i + 1).trimStart();
            if (/^\w+\s*=/.test(ahead)) {
              evalAssignments.push(evalBody.slice(start, i).trim());
              start = i + 1;
            }
          }
        }
        evalAssignments.push(evalBody.slice(start).trim());
        for (const assignment of evalAssignments) {
          const m = assignment.match(/^(\w+)\s*=\s*(.+)/i);
          if (m) pipes.push({ type: "eval", args: { name: m[1], expression: m[2].trim() } });
        }
        break;
      }
      case "search": {
        const searchBody = seg.replace(/^search\s+/i, "").trim();
        // Support "search field op value" (field comparison) — e.g. search level=error, search message contains "foo"
        const fieldOp = searchBody.match(/^([\w.]+)\s*(==|!=|>=|<=|>|<|=|contains|not_contains|starts_with|ends_with|regex|in)\s*['"]?(.+?)['"]?\s*$/i);
        if (fieldOp) {
          const nf = normalizeField(fieldOp[1]);
          const rawOp2 = fieldOp[2].toLowerCase();
          const op2 = (rawOp2 === "==" ? "=" : rawOp2) as Filter["operator"];
          pipes.push({ type: "where", args: { field: nf, rawField: fieldOp[1] !== nf ? fieldOp[1] : undefined, operator: op2, value: fieldOp[3].trim() } });
        } else {
          const searchTerm = searchBody.replace(/^["']|["']$/g, "");
          if (searchTerm) pipes.push({ type: "where", args: { field: "message", operator: "contains", value: searchTerm } });
        }
        break;
      }
      case "rename": {
        // rename f1 as a, f2 as b, ...  (comma-separated pairs)
        const renamePart = seg.replace(/^rename\s+/i, "");
        const renamePairs = renamePart.split(/\s*,\s*/);
        for (const pair of renamePairs) {
          const m = pair.match(/^(\w+)\s+as\s+(\w+)$/i);
          // Normalize the SOURCE field to its DB key like every other command
          // (fields/where/sort/stats/eval all do). Without this, `rename
          // threat_score as risk` read r["threat_score"] — but rows are keyed
          // camelCase (threatScore), so risk came back undefined and the source
          // column was never removed. The target alias (m[2]) stays as authored.
          if (m) pipes.push({ type: "eval", args: { name: m[2], expression: normalizeField(m[1]), rename: true } });
        }
        break;
      }
      case "fillnull": {
        // fillnull value=X             → fill all null fields with X
        // fillnull field1 field2 value=X → fill only those fields with X
        // fillnull 0                   → fill all null fields with 0
        const valEqMatch = seg.match(/\bvalue=([^\s]+)/i);
        const fillValue = valEqMatch
          ? valEqMatch[1].replace(/^["']|["']$/g, "")
          : seg.replace(/^fillnull\s+/i, "").trim().replace(/^["']|["']$/g, "");
        const fieldsPart = valEqMatch
          ? seg.replace(/^fillnull\s+/i, "").replace(/\bvalue=[^\s]+/i, "").trim()
          : "";
        // normalizeField, same as dedup/rename/extract/coalesce above: without it,
        // `fillnull source_ip value=unknown` kept the alias spelling verbatim, and
        // the executor's `out[key]` check read a key ("source_ip") that never
        // exists on a row (the real property is "sourceIp") — always undefined,
        // so it ALWAYS fired, bolting a bogus `source_ip` column onto every row
        // while the real `sourceIp` field, null or not, was never touched.
        const specificFields = fieldsPart ? fieldsPart.split(/\s+/).filter(Boolean).map(normalizeField) : [];
        pipes.push({ type: "fillnull", args: { value: fillValue, fields: specificFields } });
        break;
      }
      case "fields": {
        // fields f1,f2  OR  fields - f1,f2  OR  fields -f1 -f2  (exclude)
        const isExclude = parts[1] === "-" || parts.slice(1).every(p => p.startsWith("-"));
        let fieldList: string[];
        if (parts[1] === "-") {
          // "fields - f1, f2" form
          fieldList = parts.slice(2).join(",").split(",").map(f => f.trim()).filter(Boolean);
        } else if (isExclude) {
          // "fields -f1 -f2" or "fields -f1,-f2" form
          fieldList = parts.slice(1).join(",").split(",").map(f => f.trim().replace(/^-/, "")).filter(Boolean);
        } else {
          fieldList = parts.slice(1).join(",").split(",").map(f => f.trim()).filter(Boolean);
        }
        pipes.push({ type: "fields", args: { fields: fieldList, exclude: isExclude } });
        break;
      }
      case "extract": {
        // extract "regex" from field as newField   (canonical)
        // extract field=fieldname "regex"          (SPL-style)
        // extract field=fieldname pattern='regex'  (pattern= variant)
        // extract "regex"                          (bare — applies to message, uses named groups)
        // extract pattern from field as name       (unquoted pattern)
        const fromSyntax = seg.match(/extract\s+["']([^"']+)["']\s+from\s+(\w+)(?:\s+as\s+(\w+))?/i);
        const fieldSyntax = seg.match(/extract\s+field=["']?(\w+)["']?\s+(?:pattern=)?["']([^"']+)["'](?:\s+as\s+(\w+))?/i);
        const bareSyntax = seg.match(/^extract\s+["']([^"']+)["']\s*$/i);
        // Unquoted fallback: extract PATTERN from FIELD [as NAME]  or  extract field=FIELD PATTERN [as NAME]
        const unquotedFromSyntax = !fromSyntax && !fieldSyntax && !bareSyntax
          ? seg.match(/extract\s+(\S+)\s+from\s+(\w+)(?:\s+as\s+(\w+))?/i) : null;
        const unquotedFieldSyntax = !fromSyntax && !fieldSyntax && !bareSyntax && !unquotedFromSyntax
          ? seg.match(/extract\s+field=(\w+)\s+(\S+)(?:\s+as\s+(\w+))?/i) : null;
        if (fromSyntax) {
          pipes.push({ type: "extract", args: { pattern: fromSyntax[1], field: normalizeField(fromSyntax[2]), as: fromSyntax[3] || "extracted" } });
        } else if (fieldSyntax) {
          pipes.push({ type: "extract", args: { pattern: fieldSyntax[2], field: normalizeField(fieldSyntax[1]), as: fieldSyntax[3] || "extracted" } });
        } else if (bareSyntax) {
          pipes.push({ type: "extract", args: { pattern: bareSyntax[1], field: "message", as: "extracted" } });
        } else if (unquotedFromSyntax) {
          pipes.push({ type: "extract", args: { pattern: unquotedFromSyntax[1], field: normalizeField(unquotedFromSyntax[2]), as: unquotedFromSyntax[3] || "extracted" } });
        } else if (unquotedFieldSyntax) {
          pipes.push({ type: "extract", args: { pattern: unquotedFieldSyntax[2], field: normalizeField(unquotedFieldSyntax[1]), as: unquotedFieldSyntax[3] || "extracted" } });
        }
        break;
      }
      case "timechart": {
        // timechart span=1h count  OR  timechart span=15m count by source
        const spanMatch = seg.match(/span=(\d+)(w|d|h|m|s)/i);
        const byIdx = parts.indexOf("by");
        const fn = parts.find(p => ["count", "avg", "sum", "min", "max"].includes(p.toLowerCase())) || "count";
        const byField = byIdx > 0 ? normalizeField(parts[byIdx + 1]) : undefined;
        let spanMinutesRaw = spanMatch
          ? (spanMatch[2].toLowerCase() === "w" ? parseInt(spanMatch[1]) * 10080
           : spanMatch[2].toLowerCase() === "d" ? parseInt(spanMatch[1]) * 1440
           : spanMatch[2].toLowerCase() === "h" ? parseInt(spanMatch[1]) * 60
           : spanMatch[2].toLowerCase() === "s" ? Math.max(1, Math.ceil(parseInt(spanMatch[1]) / 60))
           : parseInt(spanMatch[1]))
          : 60;
        // Cap: 1 min minimum, 52 weeks (525,600 min) maximum
        const spanMinutes = Math.min(Math.max(1, spanMinutesRaw), 525_600);
        pipes.push({ type: "timechart", args: { spanMinutes, fn, byField } });
        break;
      }
      case "format": {
        const fmt = (parts[1] || "table").toLowerCase() as "table" | "json" | "csv";
        pipes.push({ type: "format", args: { fmt } });
        break;
      }
      // streamstats count(field) as alias by groupField
      case "streamstats": {
        const ssMatch = seg.match(/streamstats\s+(\w+)\((\w+)\)\s+as\s+(\w+)(?:\s+by\s+(\w+))?/i);
        if (ssMatch) {
          pipes.push({ type: "streamstats", args: {
            fn: ssMatch[1].toLowerCase(), fnField: normalizeField(ssMatch[2]),
            as: ssMatch[3], byField: ssMatch[4] ? normalizeField(ssMatch[4]) : undefined,
          }});
        } else {
          // streamstats count as alias by field  (no parens)
          const ss2 = seg.match(/streamstats\s+(\w+)\s+as\s+(\w+)(?:\s+by\s+(\w+))?/i);
          if (ss2) {
            pipes.push({ type: "streamstats", args: {
              fn: ss2[1].toLowerCase(), fnField: undefined,
              as: ss2[2], byField: ss2[3] ? normalizeField(ss2[3]) : undefined,
            }});
          } else {
            // streamstats count [by field] — no 'as' alias, default to 'running_count'
            const ss3 = seg.match(/streamstats\s+(\w+)(?:\s+by\s+(\w+))?$/i);
            if (ss3) {
              pipes.push({ type: "streamstats", args: {
                fn: ss3[1].toLowerCase(), fnField: undefined,
                as: "running_count", byField: ss3[2] ? normalizeField(ss3[2]) : undefined,
              }});
            }
          }
        }
        break;
      }
      // eventstats avg(field) as alias by groupField — like streamstats but appended to ALL rows
      case "eventstats": {
        // eventstats fn(field) as name [by field]
        const esMatch = seg.match(/eventstats\s+(\w+)\((\w+)\)\s+as\s+(\w+)(?:\s+by\s+(\w+))?/i);
        if (esMatch) {
          pipes.push({ type: "eventstats", args: {
            fn: esMatch[1].toLowerCase(), fnField: normalizeField(esMatch[2]),
            as: esMatch[3], byField: esMatch[4] ? normalizeField(esMatch[4]) : undefined,
          }});
          break;
        }
        // eventstats count as name [by field] — count without field argument
        const esCountMatch = seg.match(/eventstats\s+count\s+as\s+(\w+)(?:\s+by\s+(\w+))?/i);
        if (esCountMatch) {
          pipes.push({ type: "eventstats", args: {
            fn: "count", fnField: undefined,
            as: esCountMatch[1], byField: esCountMatch[2] ? normalizeField(esCountMatch[2]) : undefined,
          }});
        }
        break;
      }
      // mvexpand field — expand multi-value field (JSON array) into one row each
      case "mvexpand": {
        const field = normalizeField(parts[1] || "message");
        pipes.push({ type: "mvexpand", args: { field } });
        break;
      }
      // rex "(?P<name>pattern)" from field as name
      // OR: rex field="fieldname" "pattern"
      case "rex": {
        // Support single and double quotes; also field= syntax; mode=sed
        const modeMatch = seg.match(/mode=sed/i);
        const rexMatch = seg.match(/rex\s+(?:mode=sed\s+)?(?:field=["']?(\w+)["']?\s+)?["']([^"']+)["']/i)
          || seg.match(/rex\s+["']([^"']+)["'](?:\s+from\s+(\w+))?/i);
        // Fallback: unquoted pattern — rex field=F pattern  or  rex pattern from F
        const rexUnquoted = !rexMatch
          ? (seg.match(/rex\s+field=(\w+)\s+(.+)/i) || seg.match(/rex\s+(.+?)(?:\s+from\s+(\w+))?$/i))
          : null;
        if (rexMatch) {
          let field = "message", pattern = "";
          // Detect: field= prefix form vs bare-pattern form
          if (seg.match(/rex\s+(?:mode=sed\s+)?field=/i)) {
            const m = seg.match(/rex\s+(?:mode=sed\s+)?field=["']?(\w+)["']?\s+["']([^"']+)["']/i);
            field = m ? normalizeField(m[1]) : "message";
            pattern = m ? m[2] : rexMatch[2] || rexMatch[1];
          } else {
            // rexMatch from first regex: group1=field(undef), group2=pattern
            // rexMatch from second regex (||): group1=pattern
            pattern = rexMatch[2] || rexMatch[1];
            const fromM = seg.match(/\bfrom\s+(\w+)/i);
            if (fromM) field = normalizeField(fromM[1]);
          }
          pipes.push({ type: "rex", args: { pattern, field, sedMode: !!modeMatch } });
        } else if (rexUnquoted) {
          // Unquoted: rex field=message pattern  or  rex pattern from field
          const hasFieldEq = seg.match(/rex\s+field=/i);
          const field = hasFieldEq
            ? normalizeField(rexUnquoted[1])
            : (rexUnquoted[2] ? normalizeField(rexUnquoted[2]) : "message");
          const pattern = hasFieldEq ? rexUnquoted[2] : rexUnquoted[1];
          if (pattern) pipes.push({ type: "rex", args: { pattern: pattern.trim(), field, sedMode: !!modeMatch } });
        }
        break;
      }
      // delta field [as newField] — compute difference between consecutive rows
      case "delta": {
        const deltaMatch = seg.match(/delta\s+(\w+)(?:\s+as\s+(\w+))?/i);
        if (deltaMatch) {
          pipes.push({ type: "delta", args: { field: normalizeField(deltaMatch[1]), as: deltaMatch[2] || `delta_${deltaMatch[1]}` }});
        }
        break;
      }
      // accum field [as newField] — running total across rows
      case "accum": {
        const accumMatch = seg.match(/accum\s+(\w+)(?:\s+as\s+(\w+))?/i);
        if (accumMatch) {
          pipes.push({ type: "accum", args: { field: normalizeField(accumMatch[1]), as: accumMatch[2] || `accum_${accumMatch[1]}` }});
        }
        break;
      }
      // addtotals [col=totalName] — add a totals row at bottom
      case "addtotals": {
        const colMatch = seg.match(/col=(\w+)/i);
        pipes.push({ type: "addtotals", args: { col: colMatch?.[1] || "_totals" } });
        break;
      }
      // transpose [header_field=field] — pivot rows to columns
      case "transpose": {
        const hfMatch = seg.match(/header_field=(\w+)/i);
        pipes.push({ type: "transpose", args: { headerField: hfMatch?.[1] } });
        break;
      }
      // ioclookup field — enrich a field value against IOC database
      case "ioclookup": {
        const lookupField = normalizeField(parts[1] || "sourceIp");
        pipes.push({ type: "ioclookup", args: { field: lookupField } });
        break;
      }
      // bin field span=10 [as bucket_name] — bucket numeric field into equal-width bins
      case "bin":
      case "bucket": {
        const binField = normalizeField(parts[1] || "threatScore");
        const spanMatch2 = seg.match(/span=(\d+(?:\.\d+)?)([smhdwMy]?)/i);
        const asMatch = seg.match(/\bas\s+(\w+)/i);
        // Parse span with optional time unit → milliseconds for timestamp fields
        const spanNum = parseFloat(spanMatch2?.[1] || "10");
        // Unit case is significant: 'M' = month, 'm' = minute. The regex matches
        // case-insensitively, so lowercase every OTHER unit (H/D/W/S/Y) to resolve
        // them, but preserve 'M' — blanket .toLowerCase() turned span=1M (month)
        // into a 1-minute bin and left the M map entry dead, and span=1y (year)
        // fell through to a raw numeric bin.
        const spanUnitRaw = spanMatch2?.[2] || "";
        const spanUnit = spanUnitRaw === "M" ? "M" : spanUnitRaw.toLowerCase();
        const spanMs: Record<string, number> = { s: 1000, m: 60000, h: 3600000, d: 86400000, w: 604800000, M: 2592000000, y: 31536000000 };
        // `span=0` (or a negative span, from a typo like span=-10) parses fine —
        // the regex only requires digits, with no minimum — and then both bin
        // executors divide by it: `Math.floor(val / span) * span`. At span=0 that's
        // `Infinity * 0 = NaN`, silently labeling every row's bucket "NaN-NaN"; for
        // a timestamp field (spanUnit set) it's worse — `new Date(NaN).toISOString()`
        // THROWS a RangeError, taking the whole request down instead of just mislabeling
        // one field. A non-positive span can't bucket anything meaningfully anyway
        // (and a negative one inverts the "lo-hi" label), so fall back to the same
        // default (10) used when span= is omitted entirely.
        const safeSpanNum = spanNum > 0 ? spanNum : 10;
        const span = spanUnit && spanMs[spanUnit] ? safeSpanNum * spanMs[spanUnit] : safeSpanNum;
        pipes.push({ type: "bin", args: { field: binField, span, spanUnit, as: asMatch?.[1] || `${binField}_bin` } });
        break;
      }
      // replace field pattern=regex replacement=str [as name]
      // OR: replace "old" with "new" in field
      // OR: replace field s/pattern/replacement/[flags]  (sed-style)
      case "replace": {
        const sedMatch = seg.match(/replace\s+(\w+)\s+s\/([^\/]+)\/([^\/]*)\/([gi]*)?/i);
        // Arrow syntax: replace field val1->val2 [val3->val4] ...
        const arrowMatch = !sedMatch && seg.match(/replace\s+(\w+)\s+([\w.*]+->[^,\s]+(?:\s*,\s*[\w.*]+->[^,\s]+)*)/i);
        const replaceMatch = !sedMatch && !arrowMatch && (
          seg.match(/replace\s+(\w+)\s+pattern="?([^"]+)"?\s+with="?([^"]+)"?/i)
          || seg.match(/replace\s+"([^"]+)"\s+with\s+"([^"]+)"\s+in\s+(\w+)/i)
        );
        if (sedMatch) {
          pipes.push({ type: "replace", args: {
            field: normalizeField(sedMatch[1]),
            pattern: sedMatch[2],
            replacement: sedMatch[3],
            as: seg.match(/\bas\s+(\w+)/i)?.[1],
          }});
        } else if (arrowMatch) {
          // Parse all A->B pairs and build alternation regex
          const field = normalizeField(arrowMatch[1]);
          const pairs = arrowMatch[2].split(/\s*,\s*/).map(p => p.trim());
          for (const pair of pairs) {
            const [from, to] = pair.split(/->(.*)/).map(s => s?.trim());
            if (from && to !== undefined) {
              pipes.push({ type: "replace", args: { field, pattern: `^${from}$`, replacement: to } });
            }
          }
        } else if (replaceMatch) {
          const fieldIdx = seg.includes(" in ") ? 2 : 0;
          const patIdx = fieldIdx === 2 ? 0 : 1;
          const repIdx = fieldIdx === 2 ? 1 : 2;
          pipes.push({ type: "replace", args: {
            field: normalizeField(replaceMatch[fieldIdx + 1]),
            pattern: replaceMatch[patIdx + 1],
            replacement: replaceMatch[repIdx + 1],
            as: seg.match(/\bas\s+(\w+)/i)?.[1],
          }});
        }
        break;
      }
      // coalesce f1 f2 [f3] as result — first non-null/non-empty value
      case "coalesce": {
        const asM = seg.match(/\bas\s+(\w+)/i);
        const asName2 = asM?.[1] || "coalesced";
        const fieldList2 = parts.slice(1)
          .filter(p => !p.match(/^as$/i) && p !== asName2)
          .map(f => normalizeField(f));
        if (fieldList2.length > 0) {
          pipes.push({ type: "coalesce", args: { fields: fieldList2, as: asName2 } });
        }
        break;
      }
      // concatv f1 f2 [f3] as result [sep=","] — concatenate field values
      case "concatv":
      case "concat": {
        const asM2 = seg.match(/\bas\s+(\w+)/i);
        const sepM = seg.match(/sep="?([^"]+)"?/i);
        const asName3 = asM2?.[1] || "concat_result";
        const sep = sepM?.[1] ?? " ";
        // Accept BOTH `concat f1 f2 as x` (space-separated) and `concat f1,f2 as x`
        // (comma-separated, like table/fields). The comma form used to survive as a
        // single field name "f1,f2", which matched no column, so the output was
        // always "" (EXQL-003 concat empty-output bug).
        const fieldList3 = parts.slice(1)
          .filter(p => !p.match(/^as$/i) && p !== asName3 && !p.match(/^sep=/i))
          .flatMap(p => p.split(","))
          .map(f => f.trim())
          .filter(Boolean)
          .map(f => normalizeField(f));
        if (fieldList3.length > 0) {
          pipes.push({ type: "concatv", args: { fields: fieldList3, as: asName3, sep } });
        }
        break;
      }
      // split field [delim=","] [as name] — split string into array
      case "split": {
        const splitField = normalizeField(parts[1] || "message");
        const delimM = seg.match(/delim="?([^"]+)"?/i);
        const splitAs = seg.match(/\bas\s+(\w+)/i)?.[1] || `${splitField}_parts`;
        pipes.push({ type: "split", args: { field: splitField, delim: delimM?.[1] ?? ",", as: splitAs } });
        break;
      }
      // urldecode field [as name] — URL-decode field value
      case "urldecode": {
        const udField = normalizeField(parts[1] || "message");
        const udAs = seg.match(/\bas\s+(\w+)/i)?.[1] || `${udField}_decoded`;
        pipes.push({ type: "urldecode", args: { field: udField, as: udAs } });
        break;
      }
      // base64decode field [as name] — base64-decode field value
      case "base64decode":
      case "b64decode": {
        const b64Field = normalizeField(parts[1] || "message");
        const b64As = seg.match(/\bas\s+(\w+)/i)?.[1] || `${b64Field}_decoded`;
        pipes.push({ type: "base64decode", args: { field: b64Field, as: b64As } });
        break;
      }
      // len field [as name] — length of string field
      case "len":
      case "length": {
        const lenField = normalizeField(parts[1] || "message");
        const lenAs = seg.match(/\bas\s+(\w+)/i)?.[1] || `${lenField}_len`;
        pipes.push({ type: "len", args: { field: lenField, as: lenAs } });
        break;
      }
      // risk field=weight [field2=weight2] as score — compute weighted risk score
      case "risk": {
        const asM3 = seg.match(/\bas\s+(\w+)/i);
        const riskAs = asM3?.[1] || "riskScore";
        const weights: Record<string, number> = {};
        for (const m of seg.matchAll(/(\w+)=([\d.]+)/g)) {
          if (m[1].toLowerCase() !== "as") weights[normalizeField(m[1])] = parseFloat(m[2]);
        }
        pipes.push({ type: "risk", args: { weights, as: riskAs } });
        break;
      }
      // lookup <source> on <field> [as prefix] — enrich from another SIEM source
      case "lookup": {
        const lookupMatch = seg.match(/lookup\s+(\w+)\s+on\s+(\w+)(?:\s+as\s+(\w+))?/i);
        if (lookupMatch) {
          pipes.push({ type: "lookup", args: {
            source: lookupMatch[1].toLowerCase(),
            field: normalizeField(lookupMatch[2]),
            prefix: lookupMatch[3] || lookupMatch[1] + "_",
          }});
        }
        break;
      }
      // transaction [by] <field> [maxspan=5m] [maxevents=100]
      case "transaction": {
        // Accept both "transaction by source" and "transaction source" (without by)
        const byM = seg.match(/\bby\s+(\w+)/i) || seg.match(/^transaction\s+(\w+)(?:\s|$)/i);
        const spanM = seg.match(/maxspan=(\d+)(s|m|h|d)/i);
        const evM = seg.match(/maxevents=(\d+)/i);
        const swM = seg.match(/\bstartswith\s*=\s*"([^"]+)"/i) || seg.match(/\bstartswith\s*=\s*'([^']+)'/i) || seg.match(/\bstartswith\s*=\s*(\S+)/i);
        const ewM = seg.match(/\bendswith\s*=\s*"([^"]+)"/i) || seg.match(/\bendswith\s*=\s*'([^']+)'/i) || seg.match(/\bendswith\s*=\s*(\S+)/i);
        const spanMs = spanM
          ? parseInt(spanM[1]) * ({ s: 1000, m: 60000, h: 3600000, d: 86400000 }[spanM[2]] ?? 60000)
          : undefined;
        pipes.push({ type: "transaction", args: {
          byField: byM ? normalizeField(byM[1]) : undefined,
          maxSpanMs: spanMs,
          maxEvents: evM ? parseInt(evM[1]) : undefined,
          startswith: swM ? swM[1] : undefined,
          endswith: ewM ? ewM[1] : undefined,
        }});
        break;
      }
      // makeresults count=N or makeresults N — generate synthetic test rows
      case "makeresults": {
        const cntM = seg.match(/count=(\d+)/i) || seg.match(/makeresults\s+(\d+)/i);
        pipes.push({ type: "makeresults", args: { count: cntM ? parseInt(cntM[1]) : 5 } });
        break;
      }
      // multisort field1 [asc|desc], field2 [asc|desc]
      case "multisort": {
        const fields: Array<{ field: string; dir: 1 | -1 }> = [];
        for (const m of seg.matchAll(/(\w+)\s*(desc|asc)?/gi)) {
          if (m[1].toLowerCase() === "multisort") continue;
          fields.push({ field: normalizeField(m[1]), dir: (m[2]?.toLowerCase() === "desc" ? -1 : 1) });
        }
        if (fields.length > 0) pipes.push({ type: "multisort", args: { fields } });
        break;
      }
      // multistats count, avg(field) by f1, f2
      case "multistats": {
        const byIdx2 = parts.indexOf("by");
        const fnStr = parts.slice(1, byIdx2 > 0 ? byIdx2 : undefined).join(" ") || "count";
        const byFields = byIdx2 > 0
          ? parts.slice(byIdx2 + 1).join("").split(",").map(f => normalizeField(f.trim())).filter(Boolean)
          : [];
        const fns: Array<{ fn: string; field?: string; as: string }> = [];
        for (const f of fnStr.split(",")) {
          const m = f.trim().match(/^(\w+)(?:\((\w+)\))?(?:\s+as\s+(\w+))?$/i);
          if (m) fns.push({ fn: m[1].toLowerCase(), field: m[2] ? normalizeField(m[2]) : undefined, as: m[3] || (m[2] ? `${m[1]}_${m[2]}` : m[1]) });
        }
        if (fns.length > 0) pipes.push({ type: "multistats", args: { fns, byFields } });
        break;
      }
      // join source=<src> on <field> [keep f1,f2] — enriches left rows with matching right-source rows
      // Example: logs | join source=alerts on sourceIp keep severity,message
      case "join": {
        const onM = seg.match(/on\s+(\w+)/i);
        const keepM = seg.match(/keep\s+([\w,\s]+)/i);
        const srcM = seg.match(/source\s*=\s*(\w+)/i);
        if (onM) {
          const keepFields = keepM ? keepM[1].split(",").map(f => normalizeField(f.trim())).filter(Boolean) : [];
          const rightSource = srcM ? srcM[1].toLowerCase() : undefined;
          pipes.push({ type: "join", args: { onField: normalizeField(onM[1]), keepFields, rightRows: [], rightSource } });
        }
        break;
      }
      // regex field="pattern" — filter rows where field matches regex pattern
      case "regex": {
        const rxM = seg.match(/regex\s+(\w+)\s*=\s*"([^"]+)"/i)
          || seg.match(/regex\s+(\w+)\s*=\s*'([^']+)'/i)
          || seg.match(/regex\s+(\w+)\s+"([^"]+)"/i)
          || seg.match(/regex\s+(\w+)\s+'([^']+)'/i)
          || seg.match(/regex\s+"([^"]+)"/i)
          || seg.match(/regex\s+'([^']+)'/i);
        if (rxM) {
          const hasField = rxM.length >= 3 && rxM[2] !== undefined;
          const field = hasField ? normalizeField(rxM[1]) : "message";
          const pattern = hasField ? rxM[2] : rxM[1];
          pipes.push({ type: "where", args: { field, operator: "regex", value: pattern } });
        }
        break;
      }
      // level:X / severity:X shorthand as a pipe (e.g. | level:error | or | severity:high |)
      default: {
        const levelPipeM = cmd.match(/^(?:level|severity|lvl|sev):(err(?:or)?|warn(?:ing)?|info(?:rmational)?|debug|critical|high|medium|low)$/i);
        if (levelPipeM) {
          // Map severity shorthand values to level values (security_logs uses 'level' not 'severity')
          const rawVal = levelPipeM[1].toLowerCase().replace("warning", "warn").replace("informational", "info").replace(/^err$/, "error");
          const val = rawVal === "high" ? "error" : rawVal === "medium" ? "warn" : rawVal === "low" ? "info" : rawVal;
          pipes.push({ type: "where", args: { field: "level", operator: "=", value: val } });
          break;
        }
        // category:X shorthand as a pipe
        const catPipeM = cmd.match(/^category:(\S+)$/i);
        if (catPipeM) {
          pipes.push({ type: "where", args: { field: "category", operator: "=", value: catPipeM[1] } });
          break;
        }
        break;
      }
      // sequence [field=value] ... — find events matching ordered steps
      case "sequence": {
        const steps: Array<Record<string, string>> = [];
        for (const m of seg.matchAll(/\[([^\]]+)\]/g)) {
          const step: Record<string, string> = {};
          for (const kv of m[1].matchAll(/(\w+)="?([^"\s]+)"?/g)) {
            step[normalizeField(kv[1])] = kv[2];
          }
          if (Object.keys(step).length > 0) steps.push(step);
        }
        if (steps.length > 0) pipes.push({ type: "sequence", args: { steps } });
        break;
      }
    }
  }

  return {
    source,
    filters,
    pipes,
    timeRange: (start || end) ? { start, end } : undefined,
    limit: 1000,
  };
}

// ── Field normalization ───────────────────────────────────────────────────────

function normalizeField(field: string): string {
  // Pass np.* and rp.* JSONB paths through unchanged
  if (field.startsWith("np.") || field.startsWith("rp.")) return field;
  const map: Record<string, string> = {
    sourceip: "sourceIp", src: "sourceIp", src_ip: "sourceIp", srcip: "sourceIp",
    destinationip: "destinationIp", dst: "destinationIp", dst_ip: "destinationIp",
    dest: "destinationIp", dstip: "destinationIp", destip: "destinationIp",
    severity: "severity", level: "level", sev: "severity",
    source: "source", src_host: "source",
    category: "category", cat: "category",
    user: "user", username: "user", account: "user", uname: "user",
    action: "action", act: "action",
    hostname: "hostname", host: "hostname", fqdn: "hostname",
    message: "message", msg: "message", log: "message", description: "message",
    timestamp: "timestamp", time: "timestamp", ts: "timestamp", datetime: "timestamp",
    status: "status", state: "status",
    // `entity` resolves to the real `user` column (mirrors username/account/uname).
    // It previously mapped to "username", which is NOT a column on security_logs —
    // so `logs entity="admin"` emitted `WHERE "username" = 'admin'` and the query
    // FAILED with `column "username" does not exist`. The UEBA blade:profiles/
    // anomalies branches match f.field === "user" too, so they keep resolving to
    // ueba_user_profiles.username correctly.
    entity: "user",
    protocol: "protocol", proto: "protocol",
    port: "port",
    riskscore: "riskScore", threatscore: "threatScore",
    isactive: "isActive",
    confidence: "confidence",
    type: "type",
    criticality: "criticality",
    department: "department",
    owner: "owner",
    assignedto: "assignedTo",
    name: "name",
    ip: "sourceIp",
    ipaddress: "ipAddress",
    ostype: "operatingSystem",
    os: "operatingSystem",
    // snake_case → camelCase for DB columns
    is_security_relevant: "isSecurityRelevant",
    issecurityrelevant: "isSecurityRelevant",
    threat_score: "threatScore",
    storage_tier: "storageTier",
    ai_priority_score: "aiPriorityScore",
    source_ip: "sourceIp",
    destination_ip: "destinationIp",
    dest_ip: "destinationIp",
    // Syslog / CEF destination-port aliases → port DB column. `src_port` and
    // `srcport` used to land here too, so a source-port filter read the
    // DESTINATION port (the column is dst ?? src); ExNorm routes them to
    // np.source.port, the value they name.
    dst_port: "port", dstport: "port", ipport: "port",
    // Syslog source field aliases
    appname: "source", proc: "source", vendor: "source", product: "source",
  };
  const lower = field.toLowerCase();
  if (map[lower]) return map[lower];
  // Catalogued non-scalars with no dot (`tags`, `labels`) live at the root of the
  // normalized tree, so the dotted-family rule below could never reach them and
  // both were reported "unknown field" by a validator reading the same catalogue
  // that advertised them (V87-002). Routed here to the JSONB column they are
  // actually stored in, which makes them real filters rather than valid-looking
  // ones: `tags` matches by array membership, `labels` by child path.
  if (DOTLESS_NON_SCALAR_CATALOG_FIELDS.has(lower)) return "np." + lower;
  // Any other dotted path in a catalog-known ECS family (source.geo.city_name,
  // cloud.provider, tls.client.ja3, …) routes to the normalized_payload JSONB
  // column. This is what makes the built-in field catalog
  // (server/dataFieldCatalog.ts) queryable without a per-field alias entry.
  if (lower.includes(".") && JSONB_PATH_RE.test(lower)) {
    const family = lower.slice(0, lower.indexOf("."));
    if (ECS_DOTTED_FIELD_FAMILIES.has(family)) return "np." + lower;
  }
  // ExNorm (shared/exnorm.ts): any spelling the model knows — `ip_src`,
  // `SourceAddress`, `dest_port`, `cmdline`, `EventID` — resolves to the field's
  // typed column when it has one, else to its path in the normalized document.
  // Consulted last, so every spelling the map above already defines keeps its
  // meaning; tests/exnorm-model.test.ts proves the two agree.
  const en = resolveExNormField(field);
  if (en && !isExNormCanonical(en, field)) return en.column ?? "np." + en.name;
  return field;
}

// ── Allowed fields whitelist ──────────────────────────────────────────────────

const ALLOWED_EXQL_FIELDS = new Set([
  // log fields
  "id", "timestamp", "source", "level", "message", "sourceIp", "destinationIp",
  "port", "protocol", "action", "user", "category", "threatScore", "tenantId",
  "storageTier", "aiPriorityScore", "isSecurityRelevant", "createdAt",
  "iocs", "objectKey", "encryptionKeyId", "compressionFormat",
  "aiTriageModel", "aiTriagedAt", "sourceAgentType", "sourceAgentId",
  "ingestBatchId", "rawPayload", "normalizedPayload",
  "username", "severity", "hostname", "status",
  // offense / alert fields
  "title", "riskScore", "assignedTo", "description",
  // UEBA / BLADE profile + anomaly fields (engine handles `where riskLevel=...`,
  // and these are groupable via `count by` against the anomalies/profiles tables)
  "riskLevel", "anomalyType", "anomalyCategory", "anomalyCount",
  // IOC / alert fields
  "type", "threatLevel", "value", "confidence", "isActive",
  // asset fields
  "name", "assetType", "ipAddress", "macAddress", "operatingSystem", "criticality",
  "department", "owner", "lastSeen", "discoveredAt",
  // rule fields
  "ruleType", "outputSeverity", "isEnabled", "triggerCount", "lastTriggered",
  // user fields
  "email", "firstName", "lastName", "role", "mfaEnabled", "lastLoginAt", "loginAttempts",
  // playbook fields
  "category", "triggerType", "priority", "executionCount", "successCount", "failureCount",
  // agent fields
  "agentVersion",
]);

// EXQL-BLADE-001: per-source `where`-field allowlists for the non-`logs`
// BLADE sources. Each source's executor (executeExQL's switch, below) builds
// its SQL conditions from a narrow if-else chain rather than the generic
// ExNorm-aware buildCondition the `logs` source uses — a field this chain
// doesn't recognize is otherwise silently dropped from the filter instead of
// erroring, so the query executes as if the `where` clause wasn't there and
// returns the full unfiltered table. These sets are the single source of
// truth for both the executor (which throws ExQLUnsupportedFieldError for
// anything outside them, mirroring the pre-existing `iocs` fix,
// FOCUSED-SEARCH-007) and validateExQL (which flags them as unknown fields
// up front) — declared once here so the two can never drift apart.
const ANOMALIES_WHERE_FIELDS = new Set(["severity", "sourceIp", "status", "username", "entity", "user", "message", "type", "anomalyType"]);
const PROFILES_WHERE_FIELDS = new Set(["username", "user", "entity", "message", "severity", "riskLevel", "department", "riskScore"]);
const IOC_WHERE_FIELDS = new Set(["message", "value", "type", "severity", "threatLevel", "source", "isActive", "confidence"]);
const ASSETS_WHERE_FIELDS = new Set(["message", "name", "hostname", "sourceIp", "ipAddress", "status", "type", "assetType", "criticality", "department", "owner", "operatingSystem", "os", "macAddress"]);
const RULES_WHERE_FIELDS = new Set(["message", "name", "title", "severity", "outputSeverity", "status", "isEnabled", "type", "ruleType", "category", "triggerCount", "lastTriggered"]);
const USERS_WHERE_FIELDS = new Set(["user", "username", "message", "role", "level", "status", "mfaEnabled", "email"]);
const PLAYBOOKS_WHERE_FIELDS = new Set(["message", "name", "title", "category", "status", "isEnabled", "type", "triggerType", "priority", "failureCount"]);
const AGENTS_WHERE_FIELDS = new Set(["message", "name", "hostname", "sourceIp", "ipAddress", "status", "type", "lastSeen", "agentVersion"]);
// Maps a BLADE source name to its where-field allowlist, for validateExQL's
// per-source check. `iocs` is intentionally excluded: its executor already
// throws ExQLUnsupportedFieldError at execution time (a harder guarantee
// than a static warning), so re-validating it here would be redundant.
const BLADE_SOURCE_WHERE_FIELDS: Record<string, ReadonlySet<string>> = {
  anomalies: ANOMALIES_WHERE_FIELDS,
  profiles: PROFILES_WHERE_FIELDS,
  assets: ASSETS_WHERE_FIELDS,
  rules: RULES_WHERE_FIELDS,
  users: USERS_WHERE_FIELDS,
  playbooks: PLAYBOOKS_WHERE_FIELDS,
  agents: AGENTS_WHERE_FIELDS,
};

// Actual columns that exist on the security_logs table — used to distinguish computed pipe
// outputs (riskScore from risk pipe, running_count from streamstats, etc.) from real DB columns.
const SECURITY_LOG_DB_FIELDS = new Set([
  "id", "timestamp", "source", "level", "message", "sourceIp", "destinationIp",
  "port", "protocol", "action", "user", "category", "threatScore", "tenantId",
  "storageTier", "aiPriorityScore", "isSecurityRelevant", "createdAt",
  "iocs", "objectKey", "encryptionKeyId", "compressionFormat",
  "aiTriageModel", "aiTriagedAt", "sourceAgentType", "sourceAgentId",
  "ingestBatchId", "rawPayload", "normalizedPayload",
]);

const FIELD_TO_DB_COL: Record<string, string> = {
  sourceIp:           "source_ip",
  destinationIp:      "destination_ip",
  threatScore:        "threat_score",
  aiPriorityScore:    "ai_priority_score",
  isSecurityRelevant: "is_security_relevant",
  storageTier:        "storage_tier",
  tenantId:           "tenant_id",
  createdAt:          "created_at",
  aiTriageModel:      "ai_triage_model",
  aiTriagedAt:        "ai_triaged_at",
  compressionFormat:  "compression_format",
  encryptionKeyId:    "encryption_key_id",
  ingestBatchId:      "ingest_batch_id",
  normalizedPayload:  "normalized_payload",
  objectKey:          "object_key",
  rawPayload:         "raw_payload",
  sourceAgentId:      "source_agent_id",
  sourceAgentType:    "source_agent_type",
  riskScore:          "risk_score",
  riskLevel:          "risk_level",
  anomalyType:        "anomaly_type",
  anomalyCategory:    "anomaly_category",
  anomalyCount:       "anomaly_count",
  assignedTo:         "assigned_to",
  threatLevel:        "threat_level",
  isActive:           "is_active",
  isEnabled:          "is_enabled",
  ruleType:           "rule_type",
  outputSeverity:     "output_severity",
  triggerCount:       "trigger_count",
  lastTriggered:      "last_triggered",
  assetType:          "asset_type",
  ipAddress:          "ip_address",
  macAddress:         "mac_address",
  operatingSystem:    "operating_system",
  lastSeen:           "last_seen",
  discoveredAt:       "discovered_at",
  firstName:          "first_name",
  lastName:           "last_name",
  mfaEnabled:         "mfa_enabled",
  lastLoginAt:        "last_login_at",
  loginAttempts:      "login_attempts",
  triggerType:        "trigger_type",
  executionCount:     "execution_count",
  successCount:       "success_count",
  failureCount:       "failure_count",
  lastExecutedAt:     "last_executed_at",
  agentVersion:       "agent_version",
};

const JSONB_PATH_RE = /^[a-zA-Z_][a-zA-Z0-9_.]{0,200}$/;

/**
 * Decide if a "contains" value is safe to route to the tsvector index.
 *
 * Safe: a single alphanumeric token (incl. underscore), length 2-64.
 * Unsafe (fall back to trigram ILIKE): hyphens, dots, spaces, special
 * chars, wildcards. Those would be split or mishandled by tsvector's
 * 'simple' tokeniser, leading to false negatives (e.g. user types
 * "CVE-2021-44228" but tsvector only sees three numeric tokens).
 *
 * Conservative on purpose — anything not clearly a single word stays
 * on the trigram path so users never get surprising "no results".
 */
function isSingleTsvectorToken(v: string | null | undefined): boolean {
  if (!v || typeof v !== "string") return false;
  if (v.length < 2 || v.length > 64) return false;
  return /^[A-Za-z0-9_]+$/.test(v);
}

function safeField(field: string, fallback = "timestamp"): string {
  if (field.startsWith("np.") || field.startsWith("rp.")) {
    const path = field.slice(3);
    return JSONB_PATH_RE.test(path) ? field : fallback;
  }
  if (!ALLOWED_EXQL_FIELDS.has(field)) {
    log.warn(`ExQL: unknown field '${field}', falling back to '${fallback}'`);
  }
  return ALLOWED_EXQL_FIELDS.has(field) ? field : fallback;
}

function dbColName(field: string): string {
  return FIELD_TO_DB_COL[field] ?? field;
}

// ── Query Result Cache ───────────────────────────────────────────────────────
// Short-lived (10 s) result cache for identical queries from polling dashboards.
// Key: `${tenantId}:${offset}:${query}` — isolated per tenant and page.
// Evicted after TTL so live data is never more than 10 s stale.
// NOT used for write-path sources (logs=live; only config/reference sources cached).

const _RESULT_CACHE_TTL_MS = parseInt(process.env.EXQL_CACHE_TTL_MS ?? "10000", 10);
const _RESULT_CACHE_MAX = 512;
interface _ResultCacheEntry { result: ExQLResult; expiresAt: number; }
const _resultCache = new Map<string, _ResultCacheEntry>();

function _resultCacheKey(query: string, tenantId: string | null, offset: number): string {
  return `${tenantId ?? ""}:${offset}:${query}`;
}

function _getResultCache(key: string): ExQLResult | null {
  const entry = _resultCache.get(key);
  if (!entry) return null;
  if (Date.now() > entry.expiresAt) { _resultCache.delete(key); return null; }
  return entry.result;
}

function _setResultCache(key: string, result: ExQLResult): void {
  if (_resultCache.size >= _RESULT_CACHE_MAX) {
    // Evict oldest entry (first in Map insertion order)
    _resultCache.delete(_resultCache.keys().next().value!);
  }
  _resultCache.set(key, { result, expiresAt: Date.now() + _RESULT_CACHE_TTL_MS });
}

// Sources where caching is safe (data changes infrequently relative to 10 s TTL)
const _CACHEABLE_SOURCES = new Set(["alerts", "offenses", "anomalies", "iocs", "assets", "rules", "users", "playbooks"]);

// ── Query Executor ───────────────────────────────────────────────────────────

/**
 * A failed Drizzle query throws `Failed query: <compiled SQL>\nparams: <values>`.
 * That went to the browser verbatim, so any input Postgres rejected (`port > abc`,
 * an out-of-range offset) disclosed the full statement, table and column names
 * and every bound value. Keep the database's own reason (the `cause`), drop the
 * statement.
 */
function clientSafeExqlError(err: unknown): string {
  const msg = err instanceof Error ? err.message : String(err);
  if (!/^Failed query/i.test(msg)) return msg;
  const cause = (err as any)?.cause;
  const reason = cause instanceof Error ? cause.message : (typeof cause === "string" ? cause : "");
  return reason ? `Query failed: ${reason.split("\n")[0].slice(0, 300)}` : "Query failed";
}

export async function executeExQL(query: string, tenantId: string | null, offset = 0, execOpts?: ExQLExecuteOptions): Promise<ExQLResult> {
  const res = await _executeExQLCore(query, tenantId, offset, execOpts);
  // Surface non-fatal validation warnings (unknown command / where-field that
  // the engine ignored) on every successful result, regardless of which source
  // path built it.
  if (res.success) {
    const v = validateExQL(query);
    if (v.warnings.length) res.warnings = v.warnings;
  }
  return res;
}

async function _executeExQLCore(query: string, tenantId: string | null, offset = 0, execOpts?: ExQLExecuteOptions): Promise<ExQLResult> {
  // V75-EXQL-003: capture the pre-projection analysis basis AT the call, not off
  // the returned array — downstream tier merges and paging re-slice `rows` into
  // new arrays, which would drop a property riding along with them.
  let _analysisBasis: ExQLAnalysisBasis | undefined;
  const _applyPP = (r: any[], pipes: Pipe[], lateWheres?: Filter[]): any[] => {
    const out = applyPostProcessing(r, pipes, lateWheres);
    const b = readAnalysisBasis(out);
    if (b) _analysisBasis = b;
    return out;
  };

  const t0 = Date.now();

  if (!query || query.trim().length === 0 || query.length > 4000) {
    return { success: false, query, rows: [], totalCount: 0, executionMs: 0, columns: [], error: "Query too long or empty" };
  }

  // Short-circuit on cached result for non-live sources. Parsing can throw on
  // invalid user input (e.g. a bad `last N` time range), and this pre-cache
  // parse sits outside the main try/catch below — an escaped throw here became
  // a 500. Swallow it and fall through: the main path re-parses inside the
  // try/catch and returns a graceful { success:false, error } result, matching
  // how the empty/too-long-query case is handled.
  try {
    const parsed0 = parseExQL(query);
    if (_CACHEABLE_SOURCES.has(parsed0.source)) {
      const cacheKey = _resultCacheKey(query, tenantId, offset);
      const cached = _getResultCache(cacheKey);
      if (cached) return { ...cached, executionMs: Date.now() - t0 };
    }
  } catch { /* fall through to the guarded parse+execute below */ }

  try {
    // Reference-set filters are resolved here, for THIS tenant, on a clone of
    // the (cross-tenant, cached) parse — see withReferenceSetsResolved.
    const parsed = await withReferenceSetsResolved(parseExQL(query), tenantId);
    let rows: any[] = [];
    let totalCount = 0;
    let fanoutMeta: { enabled: boolean; pgRows: number; chRows: number } | undefined;
    let queryPlan: ExQLResult["plan"] | undefined;

    switch (parsed.source) {

      // ── LOGS ──────────────────────────────────────────────────────────────
      case "logs": {
        const conditions: any[] = tenantId ? [eq(securityLogs.tenantId, tenantId)] : [];
        // Exclude sentinel test timestamps (year >= 9000 means 9999-12-31
        // chaos-test values). Direct comparison instead of EXTRACT(YEAR ...)
        // so the planner can use the (tenant_id, timestamp) composite index
        // — see storage.ts:getSecurityLogs for the same fix rationale.
        conditions.push(sql`${securityLogs.timestamp} < '9000-01-01'::timestamp`);
        if (parsed.timeRange?.start) conditions.push(gte(securityLogs.timestamp, parsed.timeRange.start));
        if (parsed.timeRange?.end)   conditions.push(lte(securityLogs.timestamp, parsed.timeRange.end));

        // ip: shortcut uses OR between sourceIp and destinationIp
        const ipFilters = parsed.filters.filter(f => f.field === "sourceIp" || f.field === "destinationIp");
        const cidrFilter = parsed.filters.find(f => f.field === "_cidr");
        const virtualFilters = parsed.filters.filter(f => f.field.startsWith("_virtual_"));
        const domainFilters = parsed.filters.filter(f => f.field === "_domain");
        const hostnameFilters = parsed.filters.filter(f => f.field === "_hostname");
        const emailFilters = parsed.filters.filter(f => f.field === "_email");
        const ruleFilters = parsed.filters.filter(f => f.field === "_rule");
        const orgFilters = parsed.filters.filter(f => f.field === "_org");
        const processFilters = parsed.filters.filter(f => f.field === "_process");
        const specialFields = new Set(["_cidr", "_domain", "_hostname", "_email", "_rule", "_org", "_process", ...virtualFilters.map(f => f.field)]);
        /**
         * One multi-target shortcut as SQL: "value appears in ANY of these
         * columns", negated as a whole when the token carried NOT.
         *
         * NULL-safe on purpose. `NOT (source ILIKE … OR message ILIKE …)` is NULL
         * — not TRUE — when both columns are NULL, so a row carrying neither
         * would be dropped from an exclusion it plainly satisfies. COALESCE to
         * empty string first and the complement is total.
         */
        const shortcutSpan = (f: Filter, cols: any[]) => {
          const pat = `%${escapeLike(f.value)}%`;
          const any = or(...cols.map((c) => sql`COALESCE(${c}, '') ILIKE ${pat}`))!;
          return isNegatedFilterOperator(f.operator) ? not(any) : any;
        };
        const regularFilters = parsed.filters.filter(f => !specialFields.has(f.field) && f.field !== "sourceIp" && f.field !== "destinationIp");

        // Virtual source category matching
        // When multiple _virtual_* filters exist (OR chain of virtual source keywords),
        // combine their SQL conditions with OR. Single filters use AND as before.
        const _virtualSqlConds: any[] = [];
        const _pushVCond = (c: any) => { _virtualSqlConds.push(c); };
        for (const vf of virtualFilters) {
          switch (vf.field) {
            case "_virtual_auth":
              _pushVCond(or(
                ilike(securityLogs.source, "%auth%"), ilike(securityLogs.category, "%auth%"),
                ilike(securityLogs.source, "%login%"), ilike(securityLogs.source, "%ldap%"),
                ilike(securityLogs.source, "%sso%"), ilike(securityLogs.source, "%kerberos%"),
                ilike(securityLogs.category, "%authentication%"), ilike(securityLogs.source, "%pam%"),
              )); break;
            case "_virtual_firewall":
              _pushVCond(or(
                ilike(securityLogs.source, "%firewall%"), ilike(securityLogs.category, "%firewall%"),
                ilike(securityLogs.source, "%iptables%"), ilike(securityLogs.source, "%pf%"),
                ilike(securityLogs.source, "%nftables%"), ilike(securityLogs.source, "%fortinet%"),
                ilike(securityLogs.source, "%palo%"), ilike(securityLogs.source, "%cisco%"),
              )); break;
            case "_virtual_web":
              _pushVCond(or(
                ilike(securityLogs.source, "%proxy%"), ilike(securityLogs.category, "%web%"),
                ilike(securityLogs.source, "%nginx%"), ilike(securityLogs.source, "%apache%"),
                ilike(securityLogs.source, "%squid%"), ilike(securityLogs.source, "%bluecoat%"),
                ilike(securityLogs.protocol, "%http%"), ilike(securityLogs.category, "%proxy%"),
              )); break;
            case "_virtual_dns":
              _pushVCond(or(
                eq(securityLogs.protocol, "dns"), ilike(securityLogs.source, "%dns%"),
                ilike(securityLogs.category, "%dns%"), ilike(securityLogs.source, "%bind%"),
                ilike(securityLogs.source, "%named%"), ilike(securityLogs.source, "%dnsmasq%"),
              )); break;
            case "_virtual_endpoint":
              _pushVCond(or(
                ilike(securityLogs.source, "%endpoint%"), ilike(securityLogs.category, "%endpoint%"),
                ilike(securityLogs.source, "%edr%"), ilike(securityLogs.source, "%crowdstrike%"),
                ilike(securityLogs.source, "%defender%"), ilike(securityLogs.source, "%carbon%"),
                ilike(securityLogs.source, "%sysmon%"), ilike(securityLogs.category, "%host%"),
                ilike(securityLogs.source, "%sentinelone%"), ilike(securityLogs.source, "%sentinel_one%"),
                ilike(securityLogs.source, "%s1_edr%"), ilike(securityLogs.source, "%falcon%"),
                ilike(securityLogs.source, "%cylance%"), ilike(securityLogs.source, "%cybereason%"),
                ilike(securityLogs.source, "%trellix%"), ilike(securityLogs.source, "%cbr%"),
              )); break;
            case "_virtual_cloud":
              _pushVCond(or(
                ilike(securityLogs.source, "%cloud%"), ilike(securityLogs.category, "%cloud%"),
                ilike(securityLogs.source, "%aws%"), ilike(securityLogs.source, "%azure%"),
                ilike(securityLogs.source, "%gcp%"), ilike(securityLogs.source, "%cloudtrail%"),
                ilike(securityLogs.source, "%o365%"), ilike(securityLogs.source, "%okta%"),
              )); break;
            case "_virtual_email":
              _pushVCond(or(
                ilike(securityLogs.source, "%mail%"), ilike(securityLogs.category, "%email%"),
                ilike(securityLogs.source, "%smtp%"), ilike(securityLogs.source, "%exchange%"),
                ilike(securityLogs.source, "%postfix%"), ilike(securityLogs.source, "%sendmail%"),
                ilike(securityLogs.category, "%mail%"), ilike(securityLogs.protocol, "smtp"),
                ilike(securityLogs.source, "%proofpoint%"), ilike(securityLogs.source, "%mimecast%"),
                ilike(securityLogs.source, "%abnormal%"), ilike(securityLogs.source, "%barracuda%"),
                ilike(securityLogs.source, "%ironport%"), ilike(securityLogs.source, "%mdo%"),
              )); break;
            case "_virtual_vpn":
              _pushVCond(or(
                ilike(securityLogs.source, "%vpn%"), ilike(securityLogs.category, "%vpn%"),
                ilike(securityLogs.source, "%openvpn%"), ilike(securityLogs.source, "%wireguard%"),
                ilike(securityLogs.source, "%anyconnect%"), ilike(securityLogs.protocol, "ipsec"),
              )); break;
            case "_virtual_database":
              _pushVCond(or(
                ilike(securityLogs.source, "%database%"), ilike(securityLogs.category, "%database%"),
                ilike(securityLogs.source, "%mysql%"), ilike(securityLogs.source, "%postgres%"),
                ilike(securityLogs.source, "%oracle%"), ilike(securityLogs.source, "%mssql%"),
                ilike(securityLogs.source, "%mongodb%"), ilike(securityLogs.category, "%sql%"),
              )); break;
            case "_virtual_malware":
              _pushVCond(or(
                ilike(securityLogs.category, "%malware%"), ilike(securityLogs.category, "%virus%"),
                ilike(securityLogs.category, "%ransomware%"), ilike(securityLogs.category, "%trojan%"),
                ilike(securityLogs.source, "%antivirus%"), ilike(securityLogs.source, "%av%"),
                ilike(securityLogs.category, "%threat%"), ilike(securityLogs.category, "%infection%"),
              )); break;
            case "_virtual_intrusion":
              _pushVCond(or(
                ilike(securityLogs.source, "%ids%"), ilike(securityLogs.source, "%ips%"),
                ilike(securityLogs.category, "%intrusion%"), ilike(securityLogs.source, "%snort%"),
                ilike(securityLogs.source, "%suricata%"), ilike(securityLogs.source, "%zeek%"),
                ilike(securityLogs.category, "%exploit%"), ilike(securityLogs.category, "%attack%"),
                ilike(securityLogs.source, "%darktrace%"), ilike(securityLogs.source, "%vectra%"),
                ilike(securityLogs.source, "%extrahop%"), ilike(securityLogs.source, "%corelight%"),
                ilike(securityLogs.source, "%sourcefire%"), ilike(securityLogs.source, "%stealthwatch%"),
              )); break;
            case "_virtual_phishing":
              _pushVCond(or(
                ilike(securityLogs.category, "%phishing%"), ilike(securityLogs.category, "%phish%"),
                ilike(securityLogs.message, "%phishing%"), ilike(securityLogs.source, "%proofpoint%"),
                ilike(securityLogs.category, "%spear%"), ilike(securityLogs.category, "%social%"),
              )); break;
            case "_virtual_waf":
              _pushVCond(or(
                ilike(securityLogs.source, "%waf%"), ilike(securityLogs.category, "%waf%"),
                ilike(securityLogs.source, "%modsecurity%"), ilike(securityLogs.source, "%cloudflare%"),
                ilike(securityLogs.source, "%imperva%"), ilike(securityLogs.source, "%f5%"),
                ilike(securityLogs.category, "%web.application%"), ilike(securityLogs.source, "%akamai%"),
              )); break;
            case "_virtual_dlp":
              _pushVCond(or(
                ilike(securityLogs.source, "%dlp%"), ilike(securityLogs.category, "%dlp%"),
                ilike(securityLogs.category, "%data.loss%"), ilike(securityLogs.source, "%symantec%"),
                ilike(securityLogs.category, "%data.leak%"), ilike(securityLogs.source, "%forcepoint%"),
              )); break;
            case "_virtual_vuln":
              _pushVCond(or(
                ilike(securityLogs.source, "%nessus%"), ilike(securityLogs.source, "%qualys%"),
                ilike(securityLogs.source, "%openvas%"), ilike(securityLogs.source, "%rapid7%"),
                ilike(securityLogs.category, "%vulnerability%"), ilike(securityLogs.source, "%tenable%"),
                ilike(securityLogs.category, "%vuln%"), ilike(securityLogs.source, "%nexpose%"),
              )); break;
            case "_virtual_container":
              _pushVCond(or(
                ilike(securityLogs.source, "%docker%"), ilike(securityLogs.source, "%kubernetes%"),
                ilike(securityLogs.source, "%k8s%"), ilike(securityLogs.source, "%container%"),
                ilike(securityLogs.category, "%container%"), ilike(securityLogs.source, "%kubelet%"),
                ilike(securityLogs.source, "%podman%"), ilike(securityLogs.source, "%containerd%"),
                ilike(securityLogs.source, "%eks%"), ilike(securityLogs.source, "%gke%"),
                ilike(securityLogs.source, "%aks%"), ilike(securityLogs.source, "%openshift%"),
                ilike(securityLogs.source, "%rancher%"), ilike(securityLogs.source, "%istio%"),
                ilike(securityLogs.source, "%envoy%"), ilike(securityLogs.source, "%cilium%"),
              )); break;
            case "_virtual_winlog":
              _pushVCond(or(
                ilike(securityLogs.source, "%windows%"), ilike(securityLogs.source, "%winlog%"),
                ilike(securityLogs.source, "%eventlog%"), ilike(securityLogs.source, "%winevent%"),
                ilike(securityLogs.source, "%Security%"), ilike(securityLogs.source, "%System%"),
                ilike(securityLogs.source, "%Application%"), ilike(securityLogs.source, "%powershell%"),
              )); break;
            case "_virtual_sysmon":
              _pushVCond(or(
                ilike(securityLogs.source, "%sysmon%"), ilike(securityLogs.source, "%Microsoft-Windows-Sysmon%"),
                ilike(securityLogs.category, "%sysmon%"), ilike(securityLogs.message, "%ProcessCreate%"),
              )); break;
            case "_virtual_linux":
              _pushVCond(or(
                ilike(securityLogs.source, "%syslog%"), ilike(securityLogs.source, "%linux%"),
                ilike(securityLogs.source, "%journald%"), ilike(securityLogs.source, "%rsyslog%"),
                ilike(securityLogs.source, "%auditd%"), ilike(securityLogs.source, "%kern%"),
                ilike(securityLogs.source, "%systemd%"), ilike(securityLogs.source, "%dmesg%"),
              )); break;
            case "_virtual_netflow":
              _pushVCond(or(
                ilike(securityLogs.source, "%netflow%"), ilike(securityLogs.category, "%netflow%"),
                ilike(securityLogs.source, "%ipfix%"), ilike(securityLogs.source, "%sflow%"),
                ilike(securityLogs.category, "%flow%"), ilike(securityLogs.source, "%flow%"),
                eq(securityLogs.protocol, "netflow"),
              )); break;
            case "_virtual_application":
              _pushVCond(or(
                ilike(securityLogs.source, "%application%"), ilike(securityLogs.category, "%application%"),
                ilike(securityLogs.source, "%app%"), ilike(securityLogs.source, "%tomcat%"),
                ilike(securityLogs.source, "%jboss%"), ilike(securityLogs.source, "%iis%"),
              )); break;
            case "_virtual_iam":
              _pushVCond(or(
                ilike(securityLogs.source, "%iam%"), ilike(securityLogs.category, "%iam%"),
                ilike(securityLogs.source, "%identity%"), ilike(securityLogs.source, "%activedirectory%"),
                ilike(securityLogs.source, "%azuread%"), ilike(securityLogs.category, "%privilege%"),
                ilike(securityLogs.source, "%group.policy%"), ilike(securityLogs.source, "%okta%"),
              )); break;
            case "_virtual_audit":
              _pushVCond(or(
                ilike(securityLogs.source, "%audit%"), ilike(securityLogs.category, "%audit%"),
                ilike(securityLogs.source, "%auditd%"), ilike(securityLogs.category, "%compliance%"),
                ilike(securityLogs.source, "%compliance%"), ilike(securityLogs.category, "%change%"),
              )); break;
            case "_virtual_cdn":
              _pushVCond(or(
                ilike(securityLogs.source, "%cdn%"), ilike(securityLogs.category, "%cdn%"),
                ilike(securityLogs.source, "%cloudfront%"), ilike(securityLogs.source, "%fastly%"),
                ilike(securityLogs.source, "%akamai%"), ilike(securityLogs.source, "%cloudflare%"),
              )); break;
            case "_virtual_api":
              _pushVCond(or(
                ilike(securityLogs.source, "%api%"), ilike(securityLogs.category, "%api%"),
                ilike(securityLogs.source, "%api.gateway%"), ilike(securityLogs.source, "%kong%"),
                ilike(securityLogs.source, "%apigee%"), ilike(securityLogs.source, "%aws.api%"),
              )); break;
            case "_virtual_osquery":
              _pushVCond(or(
                ilike(securityLogs.source, "%osquery%"), ilike(securityLogs.category, "%osquery%"),
                ilike(securityLogs.source, "%kolide%"), ilike(securityLogs.source, "%fleet%"),
              )); break;
            case "_virtual_ssh":
              _pushVCond(or(
                eq(securityLogs.protocol, "ssh"), ilike(securityLogs.source, "%ssh%"),
                ilike(securityLogs.source, "%sftp%"), ilike(securityLogs.source, "%openssh%"),
                ilike(securityLogs.category, "%ssh%"), ilike(securityLogs.message, "%ssh%"),
              )); break;
            case "_virtual_rdp":
              _pushVCond(or(
                eq(securityLogs.protocol, "rdp"), ilike(securityLogs.source, "%rdp%"),
                ilike(securityLogs.source, "%remote%desktop%"), ilike(securityLogs.category, "%rdp%"),
                ilike(securityLogs.message, "%rdp%"), ilike(securityLogs.source, "%termserv%"),
              )); break;
            case "_virtual_smb":
              _pushVCond(or(
                eq(securityLogs.protocol, "smb"), ilike(securityLogs.source, "%smb%"),
                ilike(securityLogs.source, "%cifs%"), ilike(securityLogs.category, "%smb%"),
                ilike(securityLogs.message, "%smb%"), ilike(securityLogs.source, "%samba%"),
              )); break;
            case "_virtual_ftp":
              _pushVCond(or(
                eq(securityLogs.protocol, "ftp"), ilike(securityLogs.source, "%ftp%"),
                ilike(securityLogs.source, "%vsftpd%"), ilike(securityLogs.category, "%ftp%"),
                ilike(securityLogs.message, "%ftp%"), ilike(securityLogs.source, "%proftpd%"),
              )); break;
            case "_virtual_telnet":
              _pushVCond(or(
                eq(securityLogs.protocol, "telnet"), ilike(securityLogs.source, "%telnet%"),
                ilike(securityLogs.category, "%telnet%"), ilike(securityLogs.message, "%telnet%"),
              )); break;
            case "_virtual_ldap":
              _pushVCond(or(
                eq(securityLogs.protocol, "ldap"), ilike(securityLogs.source, "%ldap%"),
                ilike(securityLogs.source, "%activedirectory%"), ilike(securityLogs.source, "%ad.%"),
                ilike(securityLogs.category, "%ldap%"), ilike(securityLogs.category, "%directory%"),
                ilike(securityLogs.source, "%dc.%"), ilike(securityLogs.message, "%ldap%"),
              )); break;
            case "_virtual_kerberos":
              _pushVCond(or(
                eq(securityLogs.protocol, "kerberos"), ilike(securityLogs.source, "%kerberos%"),
                ilike(securityLogs.category, "%kerberos%"), ilike(securityLogs.message, "%kerberos%"),
                ilike(securityLogs.message, "%ticket%"), ilike(securityLogs.message, "%krb5%"),
              )); break;
            case "_virtual_saml":
              _pushVCond(or(
                ilike(securityLogs.source, "%saml%"), ilike(securityLogs.category, "%saml%"),
                ilike(securityLogs.source, "%sso%"), ilike(securityLogs.category, "%sso%"),
                ilike(securityLogs.source, "%adfs%"), ilike(securityLogs.message, "%saml%"),
                ilike(securityLogs.source, "%shibboleth%"), ilike(securityLogs.source, "%onelogin%"),
              )); break;
            case "_virtual_oauth":
              _pushVCond(or(
                ilike(securityLogs.source, "%oauth%"), ilike(securityLogs.category, "%oauth%"),
                ilike(securityLogs.source, "%oidc%"), ilike(securityLogs.message, "%oauth%"),
                ilike(securityLogs.message, "%access_token%"), ilike(securityLogs.message, "%refresh_token%"),
              )); break;
            case "_virtual_aws":
              _pushVCond(or(
                ilike(securityLogs.source, "%aws%"), ilike(securityLogs.source, "%cloudtrail%"),
                ilike(securityLogs.category, "%aws%"), ilike(securityLogs.source, "%amazon%"),
                ilike(securityLogs.source, "%s3%"), ilike(securityLogs.source, "%ec2%"),
                ilike(securityLogs.source, "%iam%aws%"), ilike(securityLogs.message, "%amazonaws%"),
              )); break;
            case "_virtual_azure":
              _pushVCond(or(
                ilike(securityLogs.source, "%azure%"), ilike(securityLogs.source, "%azuread%"),
                ilike(securityLogs.category, "%azure%"), ilike(securityLogs.source, "%microsoft%"),
                ilike(securityLogs.source, "%entra%"), ilike(securityLogs.source, "%defender%"),
                ilike(securityLogs.message, "%azure%"), ilike(securityLogs.source, "%sentinel%"),
              )); break;
            case "_virtual_gcp":
              _pushVCond(or(
                ilike(securityLogs.source, "%gcp%"), ilike(securityLogs.source, "%googlecloud%"),
                ilike(securityLogs.category, "%gcp%"), ilike(securityLogs.source, "%bigquery%"),
                ilike(securityLogs.message, "%googleapis%"), ilike(securityLogs.source, "%gke%"),
              )); break;
            case "_virtual_o365":
              _pushVCond(or(
                ilike(securityLogs.source, "%o365%"), ilike(securityLogs.source, "%office365%"),
                ilike(securityLogs.source, "%microsoft365%"), ilike(securityLogs.category, "%o365%"),
                ilike(securityLogs.source, "%exchange%"), ilike(securityLogs.source, "%sharepoint%"),
                ilike(securityLogs.source, "%teams%"), ilike(securityLogs.message, "%office365%"),
              )); break;
            case "_virtual_gsuite":
              _pushVCond(or(
                ilike(securityLogs.source, "%gsuite%"), ilike(securityLogs.source, "%google_workspace%"),
                ilike(securityLogs.source, "%workspace%"), ilike(securityLogs.category, "%gsuite%"),
                ilike(securityLogs.message, "%google.com%"), ilike(securityLogs.source, "%gmail%"),
              )); break;
            case "_virtual_powershell":
              _pushVCond(or(
                ilike(securityLogs.source, "%powershell%"), ilike(securityLogs.category, "%powershell%"),
                ilike(securityLogs.source, "%pwsh%"), ilike(securityLogs.message, "%powershell%"),
                ilike(securityLogs.message, "%ps1%"), ilike(securityLogs.message, "%ScriptBlock%"),
              )); break;
            case "_virtual_registry":
              _pushVCond(or(
                ilike(securityLogs.source, "%registry%"), ilike(securityLogs.category, "%registry%"),
                ilike(securityLogs.message, "%registry%"), ilike(securityLogs.message, "%HKEY%"),
                ilike(securityLogs.message, "%HKLM%"), ilike(securityLogs.message, "%HKCU%"),
                ilike(securityLogs.source, "%regedit%"),
              )); break;
            case "_virtual_wmi":
              _pushVCond(or(
                ilike(securityLogs.source, "%wmi%"), ilike(securityLogs.category, "%wmi%"),
                ilike(securityLogs.message, "%wmi%"), ilike(securityLogs.message, "%WMI%"),
                ilike(securityLogs.message, "%CIMSession%"), ilike(securityLogs.source, "%winmgmt%"),
              )); break;
            case "_virtual_scheduler":
              _pushVCond(or(
                ilike(securityLogs.source, "%scheduler%"), ilike(securityLogs.category, "%scheduled%"),
                ilike(securityLogs.source, "%task%"), ilike(securityLogs.message, "%schtasks%"),
                ilike(securityLogs.source, "%cron%"), ilike(securityLogs.message, "%crontab%"),
                ilike(securityLogs.message, "%Task Scheduler%"),
              )); break;
            case "_virtual_dhcp":
              _pushVCond(or(
                eq(securityLogs.protocol, "dhcp"), ilike(securityLogs.source, "%dhcp%"),
                ilike(securityLogs.category, "%dhcp%"), ilike(securityLogs.message, "%dhcp%"),
                ilike(securityLogs.message, "%DHCPACK%"), ilike(securityLogs.message, "%DHCPREQUEST%"),
              )); break;
            case "_virtual_ntp":
              _pushVCond(or(
                eq(securityLogs.protocol, "ntp"), ilike(securityLogs.source, "%ntp%"),
                ilike(securityLogs.category, "%ntp%"), ilike(securityLogs.message, "%ntp%"),
              )); break;
            case "_virtual_tor":
              _pushVCond(or(
                ilike(securityLogs.source, "%tor%"), ilike(securityLogs.category, "%tor%"),
                ilike(securityLogs.message, "%tor%"), ilike(securityLogs.message, "%onion%"),
                ilike(securityLogs.message, "%exit.node%"), ilike(securityLogs.category, "%anonymous%"),
              )); break;
            case "_virtual_honeypot":
              _pushVCond(or(
                ilike(securityLogs.source, "%honeypot%"), ilike(securityLogs.category, "%honeypot%"),
                ilike(securityLogs.source, "%canary%"), ilike(securityLogs.source, "%deception%"),
                ilike(securityLogs.source, "%canarytokens%"), ilike(securityLogs.source, "%thinkst%"),
                ilike(securityLogs.message, "%honeypot%"),
              )); break;
            case "_virtual_threats":
              _pushVCond(or(
                ilike(securityLogs.category, "%threat%"), ilike(securityLogs.level, "critical"),
                ilike(securityLogs.level, "high"),
                ilike(securityLogs.source, "%misp%"), ilike(securityLogs.source, "%opencti%"),
                ilike(securityLogs.source, "%threatconnect%"), ilike(securityLogs.source, "%anomali%"),
                ilike(securityLogs.source, "%recorded_future%"), ilike(securityLogs.source, "%virustotal%"),
                ilike(securityLogs.source, "%greynoise%"), ilike(securityLogs.source, "%shodan%"),
                ilike(securityLogs.category, "%threat_intel%"), ilike(securityLogs.category, "%ioc%"),
              )); break;
            case "_virtual_anomalies":
              _pushVCond(or(
                ilike(securityLogs.source, "%ueba%"), ilike(securityLogs.category, "%anomal%"),
                ilike(securityLogs.source, "%anomal%"), ilike(securityLogs.category, "%behavioral%"),
                ilike(securityLogs.source, "%behavioral%"), ilike(securityLogs.category, "%ueba%"),
              )); break;
            case "_virtual_blocked":
              _pushVCond(or(
                eq(securityLogs.action, "block"), eq(securityLogs.action, "deny"),
                eq(securityLogs.action, "drop"), eq(securityLogs.action, "reject"),
                ilike(securityLogs.message, "%blocked%"), ilike(securityLogs.message, "%denied%"),
              )); break;
            case "_virtual_failed":
              _pushVCond(or(
                eq(securityLogs.action, "fail"), eq(securityLogs.level, "error"),
                ilike(securityLogs.message, "%failed%"), ilike(securityLogs.message, "%failure%"),
                ilike(securityLogs.message, "%error%"), eq(securityLogs.action, "reject"),
              )); break;
            case "_virtual_privileged":
              _pushVCond(or(
                ilike(securityLogs.message, "%sudo%"), ilike(securityLogs.message, "%privilege%"),
                ilike(securityLogs.message, "%elevated%"), ilike(securityLogs.message, "%runas%"),
                ilike(securityLogs.category, "%privilege%"), ilike(securityLogs.message, "%UAC%"),
                ilike(securityLogs.source, "%cyberark%"), ilike(securityLogs.source, "%beyondtrust%"),
                ilike(securityLogs.source, "%privileged%"), ilike(securityLogs.source, "%pam%"),
              )); break;
            case "_virtual_admin":
              _pushVCond(or(
                ilike(securityLogs.user, "%admin%"), ilike(securityLogs.user, "%administrator%"),
                ilike(securityLogs.message, "%admin%"), ilike(securityLogs.category, "%admin%"),
                ilike(securityLogs.user, "%root%"), ilike(securityLogs.user, "%superuser%"),
              )); break;
            case "_virtual_scanning":
              _pushVCond(or(
                ilike(securityLogs.category, "%scan%"), ilike(securityLogs.category, "%recon%"),
                ilike(securityLogs.message, "%nmap%"), ilike(securityLogs.message, "%scan%"),
                ilike(securityLogs.source, "%nmap%"), ilike(securityLogs.category, "%discovery%"),
                ilike(securityLogs.message, "%masscan%"), ilike(securityLogs.message, "%zmap%"),
              )); break;
            case "_virtual_bruteforce":
              _pushVCond(or(
                ilike(securityLogs.category, "%brute%"), ilike(securityLogs.message, "%brute%"),
                ilike(securityLogs.message, "%spray%"), ilike(securityLogs.category, "%spray%"),
                ilike(securityLogs.message, "%multiple.*fail%"), ilike(securityLogs.category, "%bruteforce%"),
              )); break;
            case "_virtual_lateral":
              _pushVCond(or(
                ilike(securityLogs.category, "%lateral%"), ilike(securityLogs.message, "%lateral%"),
                ilike(securityLogs.category, "%pivot%"), ilike(securityLogs.message, "%pass.the%"),
                ilike(securityLogs.message, "%pth%"), ilike(securityLogs.category, "%movement%"),
              )); break;
            case "_virtual_exfil":
              _pushVCond(or(
                ilike(securityLogs.category, "%exfil%"), ilike(securityLogs.message, "%exfil%"),
                ilike(securityLogs.category, "%data.loss%"), ilike(securityLogs.category, "%egress%"),
                ilike(securityLogs.message, "%exfiltrat%"), ilike(securityLogs.category, "%theft%"),
              )); break;
            case "_virtual_c2":
              _pushVCond(or(
                ilike(securityLogs.category, "%c2%"), ilike(securityLogs.category, "%beacon%"),
                ilike(securityLogs.message, "%beacon%"), ilike(securityLogs.category, "%command.control%"),
                ilike(securityLogs.message, "%c2%"), ilike(securityLogs.category, "%cobalt%"),
              )); break;
            case "_virtual_ransomware":
              _pushVCond(or(
                ilike(securityLogs.category, "%ransomware%"), ilike(securityLogs.message, "%ransomware%"),
                ilike(securityLogs.message, "%encrypt%"), ilike(securityLogs.category, "%ransom%"),
                ilike(securityLogs.message, "%bitcoin%"), ilike(securityLogs.message, "%decrypt%"),
              )); break;
            case "_virtual_exploit":
              _pushVCond(or(
                ilike(securityLogs.category, "%exploit%"), ilike(securityLogs.message, "%exploit%"),
                ilike(securityLogs.category, "%shellcode%"), ilike(securityLogs.message, "%shellcode%"),
                ilike(securityLogs.category, "%overflow%"), ilike(securityLogs.message, "%overflow%"),
              )); break;
            case "_virtual_zeroday":
              _pushVCond(or(
                ilike(securityLogs.category, "%zeroday%"), ilike(securityLogs.message, "%zero.day%"),
                ilike(securityLogs.category, "%0day%"), ilike(securityLogs.message, "%unknown.vuln%"),
                ilike(securityLogs.category, "%unpatched%"),
              )); break;
            case "_virtual_spam":
              _pushVCond(or(
                ilike(securityLogs.category, "%spam%"), ilike(securityLogs.message, "%spam%"),
                ilike(securityLogs.source, "%spam%"), ilike(securityLogs.category, "%bulk%"),
              )); break;
            case "_virtual_miner":
              _pushVCond(or(
                ilike(securityLogs.category, "%miner%"), ilike(securityLogs.message, "%miner%"),
                ilike(securityLogs.message, "%cryptominer%"), ilike(securityLogs.message, "%monero%"),
                ilike(securityLogs.message, "%stratum%"), ilike(securityLogs.category, "%cryptojack%"),
              )); break;
            case "_virtual_backdoor":
              _pushVCond(or(
                ilike(securityLogs.category, "%backdoor%"), ilike(securityLogs.message, "%backdoor%"),
                ilike(securityLogs.category, "%rat%"), ilike(securityLogs.message, "%remote.access%"),
                ilike(securityLogs.category, "%trojan%"), ilike(securityLogs.message, "%implant%"),
              )); break;
            case "_virtual_pentest":
              _pushVCond(or(
                ilike(securityLogs.source, "%pentest%"), ilike(securityLogs.category, "%pentest%"),
                ilike(securityLogs.message, "%red.team%"), ilike(securityLogs.source, "%metasploit%"),
                ilike(securityLogs.message, "%cobalt.strike%"),
              )); break;
            case "_virtual_insider":
              _pushVCond(or(
                ilike(securityLogs.category, "%insider%"), ilike(securityLogs.message, "%insider%"),
                ilike(securityLogs.category, "%insider.threat%"), ilike(securityLogs.category, "%disgruntled%"),
              )); break;
            case "_virtual_supply_chain":
              _pushVCond(or(
                ilike(securityLogs.category, "%supply.chain%"), ilike(securityLogs.message, "%supply.chain%"),
                ilike(securityLogs.category, "%third.party%"), ilike(securityLogs.category, "%vendor%"),
                ilike(securityLogs.message, "%vendor%"),
              )); break;
            case "_virtual_storage":
              _pushVCond(or(
                ilike(securityLogs.source, "%s3%"), ilike(securityLogs.source, "%blob%"),
                ilike(securityLogs.source, "%gcs%"), ilike(securityLogs.category, "%storage%"),
                ilike(securityLogs.source, "%storage%"), ilike(securityLogs.message, "%bucket%"),
              )); break;
            case "_virtual_serverless":
              _pushVCond(or(
                ilike(securityLogs.source, "%lambda%"), ilike(securityLogs.source, "%function%"),
                ilike(securityLogs.category, "%serverless%"), ilike(securityLogs.source, "%faas%"),
                ilike(securityLogs.message, "%lambda%"), ilike(securityLogs.source, "%cloud.function%"),
              )); break;
            case "_virtual_secrets":
              _pushVCond(or(
                ilike(securityLogs.source, "%vault%"), ilike(securityLogs.category, "%secret%"),
                ilike(securityLogs.source, "%secret%"), ilike(securityLogs.message, "%secrets%"),
                ilike(securityLogs.source, "%hsm%"), ilike(securityLogs.category, "%key.management%"),
              )); break;
            case "_virtual_compliance":
              _pushVCond(or(
                ilike(securityLogs.category, "%compliance%"), ilike(securityLogs.source, "%compliance%"),
                ilike(securityLogs.category, "%pci%"), ilike(securityLogs.category, "%hipaa%"),
                ilike(securityLogs.category, "%gdpr%"), ilike(securityLogs.category, "%sox%"),
              )); break;
            case "_virtual_mobile":
              _pushVCond(or(
                ilike(securityLogs.source, "%mdm%"), ilike(securityLogs.category, "%mobile%"),
                ilike(securityLogs.source, "%mobile%"), ilike(securityLogs.category, "%byod%"),
                ilike(securityLogs.source, "%jamf%"), ilike(securityLogs.source, "%intune%"),
              )); break;
            case "_virtual_printer":
              _pushVCond(or(
                ilike(securityLogs.source, "%print%"), ilike(securityLogs.category, "%print%"),
                ilike(securityLogs.source, "%cups%"), ilike(securityLogs.message, "%printer%"),
                ilike(securityLogs.source, "%spoolsv%"),
              )); break;
            case "_virtual_ot":
              _pushVCond(or(
                ilike(securityLogs.source, "%scada%"), ilike(securityLogs.category, "%ot%"),
                ilike(securityLogs.source, "%ics%"), ilike(securityLogs.category, "%scada%"),
                ilike(securityLogs.source, "%modbus%"), ilike(securityLogs.source, "%profinet%"),
                ilike(securityLogs.category, "%industrial%"),
              )); break;
            case "_virtual_helpdesk":
              _pushVCond(or(
                ilike(securityLogs.source, "%helpdesk%"), ilike(securityLogs.source, "%servicenow%"),
                ilike(securityLogs.source, "%jira%"), ilike(securityLogs.category, "%ticket%"),
                ilike(securityLogs.source, "%zendesk%"), ilike(securityLogs.source, "%freshservice%"),
              )); break;
            case "_virtual_devops":
              _pushVCond(or(
                ilike(securityLogs.source, "%github%"), ilike(securityLogs.source, "%gitlab%"),
                ilike(securityLogs.source, "%jenkins%"), ilike(securityLogs.source, "%cicd%"),
                ilike(securityLogs.category, "%devops%"), ilike(securityLogs.source, "%bitbucket%"),
                ilike(securityLogs.source, "%pipeline%"),
              )); break;
            case "_virtual_chat":
              _pushVCond(or(
                ilike(securityLogs.source, "%slack%"), ilike(securityLogs.source, "%teams%"),
                ilike(securityLogs.source, "%discord%"), ilike(securityLogs.category, "%chat%"),
                ilike(securityLogs.source, "%mattermost%"), ilike(securityLogs.source, "%webex%"),
              )); break;
            case "_virtual_backup":
              _pushVCond(or(
                ilike(securityLogs.source, "%backup%"), ilike(securityLogs.category, "%backup%"),
                ilike(securityLogs.source, "%veeam%"), ilike(securityLogs.source, "%commvault%"),
                ilike(securityLogs.message, "%snapshot%"), ilike(securityLogs.source, "%restore%"),
              )); break;
            case "_virtual_devsecops":
              _pushVCond(or(
                ilike(securityLogs.source, "%github%"), ilike(securityLogs.source, "%gitlab%"),
                ilike(securityLogs.source, "%jenkins%"), ilike(securityLogs.source, "%circleci%"),
                ilike(securityLogs.source, "%azure_devops%"), ilike(securityLogs.source, "%bitbucket%"),
                ilike(securityLogs.category, "%devsecops%"), ilike(securityLogs.category, "%cicd%"),
                ilike(securityLogs.source, "%sonarqube%"), ilike(securityLogs.source, "%snyk%"),
                ilike(securityLogs.message, "%pipeline%"), ilike(securityLogs.message, "%commit%"),
                ilike(securityLogs.source, "%jfrog%"), ilike(securityLogs.source, "%artifactory%"),
              )); break;
            case "_virtual_business":
              _pushVCond(or(
                ilike(securityLogs.source, "%servicenow%"), ilike(securityLogs.source, "%workday%"),
                ilike(securityLogs.source, "%salesforce%"), ilike(securityLogs.source, "%sap%"),
                ilike(securityLogs.source, "%dynamics%"), ilike(securityLogs.source, "%oracle_hrms%"),
                ilike(securityLogs.category, "%itsm%"), ilike(securityLogs.category, "%hrms%"),
              )); break;
            case "_virtual_data_protection":
              _pushVCond(or(
                ilike(securityLogs.source, "%dlp%"), ilike(securityLogs.source, "%varonis%"),
                ilike(securityLogs.source, "%symantec_dlp%"), ilike(securityLogs.source, "%forcepoint%"),
                ilike(securityLogs.source, "%purview%"), ilike(securityLogs.source, "%digital_guardian%"),
                ilike(securityLogs.category, "%dlp%"), ilike(securityLogs.category, "%data_protection%"),
                ilike(securityLogs.message, "%data_loss%"), ilike(securityLogs.message, "%exfiltration%"),
              )); break;
            case "_virtual_deception":
              _pushVCond(or(
                ilike(securityLogs.source, "%honeypot%"), ilike(securityLogs.source, "%honeytoken%"),
                ilike(securityLogs.source, "%attivo%"), ilike(securityLogs.source, "%illusive%"),
                ilike(securityLogs.source, "%canary%"), ilike(securityLogs.category, "%deception%"),
                ilike(securityLogs.message, "%honeypot%"), ilike(securityLogs.message, "%decoy%"),
              )); break;
            case "_virtual_physical":
              _pushVCond(or(
                ilike(securityLogs.source, "%lenel%"), ilike(securityLogs.source, "%genetec%"),
                ilike(securityLogs.source, "%ccure%"), ilike(securityLogs.source, "%badge%"),
                ilike(securityLogs.source, "%pacs%"), ilike(securityLogs.category, "%physical%"),
                ilike(securityLogs.message, "%badge_access%"), ilike(securityLogs.message, "%door_access%"),
              )); break;
            case "_virtual_network":
              _pushVCond(or(
                ilike(securityLogs.source, "%router%"), ilike(securityLogs.source, "%switch%"),
                ilike(securityLogs.source, "%meraki%"), ilike(securityLogs.source, "%catalyst%"),
                ilike(securityLogs.source, "%aruba%"), ilike(securityLogs.category, "%network%"),
                ilike(securityLogs.source, "%extreme%"), ilike(securityLogs.source, "%juniper%"),
                ilike(securityLogs.source, "%cisco_ios%"), ilike(securityLogs.source, "%velocloud%"),
              )); break;
          }
        }
        // Combine virtual conditions: single → AND with rest; multiple → OR them together
        if (_virtualSqlConds.length === 1) {
          conditions.push(_virtualSqlConds[0]);
        } else if (_virtualSqlConds.length > 1) {
          conditions.push(or(..._virtualSqlConds)!);
        }

        // domain: shortcut — source or message
        for (const df of domainFilters) conditions.push(shortcutSpan(df, [securityLogs.source, securityLogs.message]));

        // hostname:/host: shortcut — source or message (security_logs has no hostname column)
        for (const hf of hostnameFilters) conditions.push(shortcutSpan(hf, [securityLogs.source, securityLogs.message]));

        // email: shortcut — user or message
        for (const ef of emailFilters) conditions.push(shortcutSpan(ef, [securityLogs.user, securityLogs.message]));

        // rule: shortcut — source or message contains rule name
        for (const rf of ruleFilters) conditions.push(shortcutSpan(rf, [securityLogs.source, securityLogs.message]));

        // org/dept: shortcut — category or user contains org name
        for (const of_ of orgFilters) conditions.push(shortcutSpan(of_, [securityLogs.category, securityLogs.user]));

        // process: shortcut — np.process.name JSONB OR message ILIKE fallback
        for (const pf of processFilters) {
          conditions.push(shortcutSpan(pf, [sql.raw(`normalized_payload #>> '{process,name}'`), securityLogs.message]));
        }

        // Only the POSITIVE pair is OR-joined. `NOT ip:X` emits src!=X AND dst!=X
        // (De Morgan); OR-joining those would match every row (V89-001).
        if (ipFilters.length >= 2 && ipFilters[0].value === ipFilters[1].value
            && ipFilters[0].operator === "=" && ipFilters[1].operator === "=") {
          conditions.push(or(
            eq(securityLogs.sourceIp, ipFilters[0].value),
            sql`${securityLogs.destinationIp} = ${ipFilters[0].value}`
          ));
        } else if (ipFilters.length > 0) {
          for (const f of ipFilters) conditions.push(buildCondition(securityLogs, f));
        }

        // Severity→level mapping for security_logs (no 'severity' column, uses 'level')
        // critical and high both map to "error" (our top-level bucket in the 4-tier schema)
        const SEV_TO_LEVEL: Record<string, string> = {
          critical: "error", high: "error", medium: "warn", low: "info",
          informational: "info", info: "info", debug: "debug",
          error: "error", warn: "warn", warning: "warn",
        };
        // Fields that store lowercase enum values in the DB — normalize to lowercase on equality ops
        const LOWERCASE_ENUM_FIELDS = new Set(["protocol", "action", "level", "category", "severity"]);
        const normalizeSecLogFilter = (f: Filter): Filter => {
          if (f.field === "severity") {
            if (f.operator === "in") {
              const mapped = f.value.split(",").map(v => SEV_TO_LEVEL[v.trim().toLowerCase()] ?? v.trim()).join(",");
              return { ...f, field: "level", value: mapped };
            }
            return { ...f, field: "level", value: SEV_TO_LEVEL[f.value.toLowerCase()] ?? f.value };
          }
          // Normalize level values too: warning→warn, informational→info, high→error, etc.
          if (f.field === "level") {
            if (f.operator === "in") {
              const mapped = f.value.split(",").map(v => SEV_TO_LEVEL[v.trim().toLowerCase()] ?? v.trim()).join(",");
              return { ...f, value: mapped };
            }
            const normalized = SEV_TO_LEVEL[f.value.toLowerCase()];
            if (normalized) return { ...f, value: normalized };
          }
          // Lowercase enum values for protocol/action/category on equality comparisons
          if (LOWERCASE_ENUM_FIELDS.has(f.field) && (f.operator === "=" || f.operator === "!=" || f.operator === "in")) {
            if (f.operator === "in") {
              return { ...f, value: f.value.split(",").map(v => v.trim().toLowerCase()).join(",") };
            }
            return { ...f, value: f.value.toLowerCase() };
          }
          return f;
        };

        for (const f of regularFilters) {
          conditions.push(buildCondition(securityLogs, normalizeSecLogFilter(f)));
        }

        // CIDR filter using PostgreSQL inet operators — guard against non-IP strings in source_ip/destination_ip
        if (cidrFilter) {
          const raw = String(cidrFilter.value);
          // `NOT net:10.0.0.0/24` excludes the subnet on EITHER side: NOT(src in
          // net OR dst in net). Each side is already NULL-safe (guarded by
          // IS NOT NULL AND …, so it is FALSE rather than NULL for a missing
          // address), which makes the complement total.
          const cidrNegated = isNegatedFilterOperator(cidrFilter.operator);
          const pushCidr = (c: any) => conditions.push(cidrNegated ? not(c) : c);
          const v4m = raw.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\/(\d{1,2})$/);
          const validV4 = !!v4m && [v4m[1],v4m[2],v4m[3],v4m[4]].every(o => parseInt(o) <= 255) && parseInt(v4m[5]) <= 32;
          // IPv6 CIDR: hex/colon address + prefix ≤128. The parser routes IPv6 CIDRs
          // here too (`ip:2001:db8::/48`), but the old IPv4-only validator silently
          // dropped them — emitting NO predicate, so the subnet restriction vanished
          // and the query returned EVERY row as if it matched the subnet.
          const v6m = raw.match(/^([0-9a-fA-F:]+)\/(\d{1,3})$/);
          const validV6 = !!v6m && v6m[1].includes(":") && parseInt(v6m[2]) <= 128;
          if (validV4) {
            const ipRe = "^[0-9]{1,3}\\.[0-9]{1,3}\\.[0-9]{1,3}\\.[0-9]{1,3}$";
            // <<= (contained-by-OR-EQUALS), not << (strict): a host cast to inet has
            // masklen /32, so `host::inet << host/32::inet` is FALSE (equal networks
            // aren't strictly contained) — an exact-host CIDR (203.0.113.5/32, a
            // standard single-host feed representation) matched nothing. <<= fixes it.
            pushCidr(sql`(
              (${securityLogs.sourceIp} IS NOT NULL AND ${securityLogs.sourceIp} ~ ${ipRe} AND ${securityLogs.sourceIp}::inet <<= ${raw}::inet)
              OR
              (${securityLogs.destinationIp} IS NOT NULL AND ${securityLogs.destinationIp} ~ ${ipRe} AND ${securityLogs.destinationIp}::inet <<= ${raw}::inet)
            )`);
          } else if (validV6) {
            // IPv6 field guard: hex + at least one colon. A v4 field carries a '.', so
            // it's excluded here (a v4 address is never inside a v6 subnet), which also
            // avoids a cross-family ::inet cast.
            const ip6Re = "^[0-9A-Fa-f:]*:[0-9A-Fa-f:]*$";
            pushCidr(sql`(
              (${securityLogs.sourceIp} IS NOT NULL AND ${securityLogs.sourceIp} ~ ${ip6Re} AND ${securityLogs.sourceIp}::inet <<= ${raw}::inet)
              OR
              (${securityLogs.destinationIp} IS NOT NULL AND ${securityLogs.destinationIp} ~ ${ip6Re} AND ${securityLogs.destinationIp}::inet <<= ${raw}::inet)
            )`);
          } else {
            // A CIDR filter validating as neither v4 nor v6 must NOT silently vanish
            // (that returned every row, presenting unrelated data as a subnet hit).
            // Fail closed: a malformed subnet restriction matches nothing.
            conditions.push(sql`1=0`);
          }
        }

        // Pipe where conditions:
        // - IOC virtual fields (ioc_match, ioc_threat_level, etc.) → applied after ioclookup enrichment
        // - computed fields (streamstats/eval/delta/accum output, not native DB columns) → applied in-memory
        // - everything else → SQL WHERE
        const iocVirtualWheres: Filter[] = [];
        const computedWheres: Filter[] = [];

        // Collect all field names produced by computed pipes (eventstats/eval/streamstats/delta/accum/bin/risk)
        // so that | where fieldA > computedField can be classified as in-memory (not SQL)
        const computedFieldNames = new Set<string>();
        for (const pipe of parsed.pipes) {
          if (pipe.type === "eventstats" || pipe.type === "streamstats") {
            // eventstats uses pipe.args.as; streamstats may use fnAlias
            if (pipe.args.as) computedFieldNames.add(pipe.args.as);
            if (pipe.args.fnAlias) computedFieldNames.add(pipe.args.fnAlias);
            const fnField = pipe.args.fnField;
            if (!fnField) computedFieldNames.add("count");
            else computedFieldNames.add(`${pipe.args.fn || "count"}_${fnField}`);
          } else if (pipe.type === "eval" || pipe.type === "delta" || pipe.type === "accum" || pipe.type === "bin" || pipe.type === "risk") {
            if (pipe.args.name) computedFieldNames.add(pipe.args.name);
            if (pipe.args.as) computedFieldNames.add(pipe.args.as);
          } else if (pipe.type === "rex" || pipe.type === "extract") {
            // Named groups from rex/extract become computed fields — must use in-memory stats
            const jsPattern = String(pipe.args.pattern || "").replace(/\(\?P</g, "(?<");
            for (const m of jsPattern.matchAll(/\(\?<(\w+)>/g)) computedFieldNames.add(m[1]);
            if (pipe.args.as) computedFieldNames.add(pipe.args.as);
          }
        }

        for (const pipe of parsed.pipes) {
          if (pipe.type === "where") {
            const f = normalizeSecLogFilter(pipe.args as Filter);
            if (IOC_VIRTUAL_FIELDS.has(f.field)) {
              iocVirtualWheres.push(f);
            } else if (!SECURITY_LOG_DB_FIELDS.has(f.field) && !f.field.startsWith("np.") && !f.field.startsWith("rp.")) {
              computedWheres.push(f);
            } else if (computedFieldNames.has(f.value)) {
              // Value references a computed field (e.g. threatScore > avg_threat) → must be in-memory
              computedWheres.push(f);
            } else if (f.rawField && computedFieldNames.has(f.rawField)) {
              // Raw (pre-normalization) field name is a computed field (e.g. rex-extracted 'proto' normalized to 'protocol')
              // Route to in-memory filter using rawField
              computedWheres.push({ ...f, field: f.rawField });
            } else {
              conditions.push(buildCondition(securityLogs, f));
            }
          } else if (pipe.type === "where_or") {
            const orGroups = (pipe.args.orGroups as Filter[][]);
            const ors = orGroups.map(group => {
              const andConds = group.map(normalizeSecLogFilter)
                .filter(f => !IOC_VIRTUAL_FIELDS.has(f.field) && (SECURITY_LOG_DB_FIELDS.has(f.field) || f.field.startsWith("np.") || f.field.startsWith("rp.")))
                .map(f => buildCondition(securityLogs, f));
              return andConds.length === 1 ? andConds[0] : andConds.length > 1 ? and(...andConds) : undefined;
            }).filter(Boolean);
            if (ors.length > 0) conditions.push(ors.length === 1 ? ors[0] : or(...ors));
          }
        }

        const where = conditions.length > 1 ? and(...conditions) : conditions[0];

        // iocPipeAhead / dedupPipeAhead must be declared before the aggPipe block since needsInMemAgg uses them
        const iocPipeAhead = parsed.pipes.find(p => p.type === "ioclookup");
        const dedupPipeAheadEarly = parsed.pipes.find(p => p.type === "dedup");
        // skipDbAgg is set when in-memory aggregation is needed (ioclookup+stats, non-DB group fields, makeresults)
        let skipDbAgg = false;
        const makeresultsPipeAheadAgg = parsed.pipes.find(p => (p.type as string) === "makeresults");

        // Aggregation pipes
        const aggPipe = parsed.pipes.find(p => p.type === "count" || p.type === "top" || p.type === "rare" || p.type === "stats");
        if (aggPipe) {
          // Check if any GROUP BY field is a computed (non-DB) field (e.g. from | bin or | eval).
          // If so, we must fetch rows first, apply pre-processing, then aggregate in-memory.
          const byFields: string[] = Array.isArray(aggPipe.args.byFields) && aggPipe.args.byFields.length > 0
            ? aggPipe.args.byFields : [aggPipe.args.field].filter(Boolean);
          const rawByFieldsAgg: string[] = Array.isArray(aggPipe.args.rawByFields) ? aggPipe.args.rawByFields : [];
          // Also check the single rawField (from top/rare) if present
          const singleRawField: string | undefined = aggPipe.args.rawField;
          const hasNonDbByField = byFields.some((f, i) =>
            (f && !SECURITY_LOG_DB_FIELDS.has(f) && !f.startsWith("np.") && !f.startsWith("rp."))
            // Also check if the raw (un-normalized) field name is a computed field (e.g. rex-extracted 'proto')
            || (rawByFieldsAgg[i] && computedFieldNames.has(rawByFieldsAgg[i]))
          ) || !!(singleRawField && computedFieldNames.has(singleRawField));
          const fnField = aggPipe.args.fnField;
          const hasNonDbFnField = fnField && !SECURITY_LOG_DB_FIELDS.has(fnField) && !fnField.startsWith("np.") && !fnField.startsWith("rp.");
          const needsInMemAgg = hasNonDbByField || hasNonDbFnField || computedWheres.length > 0
            || !!(iocPipeAhead && iocVirtualWheres.length > 0)
            || !!makeresultsPipeAheadAgg
            || !!dedupPipeAheadEarly;
          skipDbAgg = needsInMemAgg;
          if (!needsInMemAgg) {
            // security_logs has no 'severity' column — map to 'level' for GROUP BY
            const normAggPipe = aggPipe.args.field === "severity"
              ? { ...aggPipe, args: { ...aggPipe.args, field: "level" } }
              : aggPipe;
            // Honest coverage: SQL aggregations run on PG (hot/warm) only, so a
            // range starting before the warm-retention boundary undercounts the
            // historical tier. Warn (mirrors the row path's fan-out boundary).
            let aggCoverageWarning: string | null = null;
            let aggWarmDays = CH_FANOUT_DAYS;
            const aggSince = parsed.timeRange?.start;
            if (aggSince != null && tenantId) {
              let boundaryDays = CH_FANOUT_DAYS;
              try {
                const { getWarmRetentionDays } = await import("./storageTieringEngine");
                aggWarmDays = await getWarmRetentionDays(tenantId);
                boundaryDays = Math.min(CH_FANOUT_DAYS, aggWarmDays);
              } catch { /* keep CH_FANOUT_DAYS on error */ }
              aggCoverageWarning = longRangeCoverageWarning(aggSince.getTime(), Date.now(), boundaryDays);
            }
            const aggResult = await executeAggregation(query, tenantId, securityLogs, where, normAggPipe, t0, parsed.pipes, aggCoverageWarning);
            // Long-range `count` is mergeable — fan out to ClickHouse and complete
            // the number when possible; otherwise the honest partial label stands.
            if (aggCoverageWarning && tenantId && aggSince != null && clickhouse.isEnabled) {
              return await fanoutCountAggregation(aggResult, { parsed, tenantId, aggPipe: normAggPipe, sinceMs: aggSince.getTime(), warmRetentionDays: aggWarmDays, coverageWarning: aggCoverageWarning, execOpts });
            }
            return aggResult;
          }
          // Has non-DB by fields (computed): fetch all matching rows with a cap, then in-memory agg
          // (falls through to regular row fetch path below, where applyPostProcessing handles in-memory stats)
        }
        // multistats + ioclookup virtual-where: aggregation must happen after enrichment
        const preMultistatsPipeAhead = parsed.pipes.find(p => (p.type as string) === "multistats");
        if (!aggPipe && preMultistatsPipeAhead && iocPipeAhead && iocVirtualWheres.length > 0) {
          skipDbAgg = true;
        }

        // Timechart pipe (skip DB path when makeresults generates synthetic data)
        const tcPipe = parsed.pipes.find(p => p.type === "timechart");
        if (tcPipe && !makeresultsPipeAheadAgg) return await executeTimechart(query, securityLogs, where, tcPipe, t0, parsed.pipes);

        // Sort — computed before queries so count+data can run in parallel
        const sortPipe = parsed.pipes.find(p => p.type === "sort" || p.type === "timeline");
        const rawSortField = sortPipe?.args.field;
        const sortFieldIsDB = rawSortField && SECURITY_LOG_DB_FIELDS.has(rawSortField);
        const sortField = sortFieldIsDB ? rawSortField : "timestamp";
        // NULLS LAST on BOTH directions: a nullable DB field (threatScore/port/…)
        // sorted `desc` gets Postgres' default NULLS FIRST, so `sort threatScore
        // desc | head N` filled the page with null-threat rows and pushed the
        // genuinely-highest-threat events off it — a silent triage-hiding wrong
        // result. The in-memory sorts this path merges with (sortMergedTierRows,
        // the computed-field sort, and the aggregation re-sort) all put nulls last;
        // make the SQL fetch agree so the RIGHT rows are fetched in the first place
        // (an in-memory re-sort can't recover rows SQL never returned). asc already
        // defaults to NULLS LAST — spell it out for symmetry.
        const orderCol = sortPipe?.type === "timeline" ? desc(securityLogs.timestamp) :
          (sortPipe && sortFieldIsDB) ? sql.raw(`"${dbColName(sortField)}" ${sortPipe.args.direction === "asc" ? "asc" : "desc"} nulls last`) :
          desc(securityLogs.timestamp);
        // Direction of the effective tier sort (timeline forces newest-first).
        const tierSortAsc = sortPipe?.type !== "timeline" && sortPipe?.args?.direction === "asc";
        // Re-sort the PG + historical-tier merge by the requested order before the
        // final slice. The tiers are fetched independently (PG by orderCol, CH/cold
        // by timestamp), so a plain concat interleaves them wrong: e.g. `sort
        // threatScore desc` put a score-5 PG row ahead of a score-100 cold row, and
        // `sort timestamp asc` cut the genuinely-oldest rows at the slice boundary.
        // Only for DB sort fields — a computed-field sort was already applied before
        // fan-out and the tier rows don't carry the field. Default (no sort) re-sorts
        // to timestamp desc, which is already the merged order, so it's a no-op.
        const sortMergedTierRows = (arr: any[]): any[] => {
          if (sortPipe && !sortFieldIsDB && rawSortField) return arr;
          const col = sortField; // a SECURITY_LOG_DB_FIELDS name, or "timestamp"
          arr.sort((a, b) => {
            const av = a[col], bv = b[col];
            if (av == null && bv == null) return 0;
            if (av == null) return 1;
            if (bv == null) return -1;
            let diff: number;
            if (col === "timestamp") {
              diff = new Date(av).getTime() - new Date(bv).getTime();
            } else if (typeof av === "number" && typeof bv === "number") {
              diff = av - bv;
            } else {
              const an = Number(av), bn = Number(bv);
              diff = (!Number.isNaN(an) && !Number.isNaN(bn)) ? an - bn : String(av).localeCompare(String(bv));
            }
            return tierSortAsc ? diff : -diff;
          });
          return arr;
        };

        // Limit — expand fetch pool when post-query filtering (dedup, ioclookup, computed where) is active
        const headPipe = parsed.pipes.find(p => p.type === "head" || p.type === "tail");
        const requestedLimit = (headPipe != null ? headPipe.args.n : null) ?? parsed.limit;
        const dedupPipeAhead = parsed.pipes.find(p => p.type === "dedup");
        const txPipeAhead = parsed.pipes.find(p => (p.type as string) === "transaction");
        const multistatsPipeAhead = parsed.pipes.find(p => (p.type as string) === "multistats");
        const inMemStatsPipeAhead = (aggPipe && (
          (aggPipe.args.fnField && !SECURITY_LOG_DB_FIELDS.has(aggPipe.args.fnField)) ||
          (Array.isArray(aggPipe.args.byFields) && aggPipe.args.byFields.some((f: string) => !SECURITY_LOG_DB_FIELDS.has(f))) ||
          computedWheres.length > 0 ||
          !!(iocPipeAhead && iocVirtualWheres.length > 0)
        )) || !!(preMultistatsPipeAhead && iocPipeAhead && iocVirtualWheres.length > 0);
        const needsPool = (iocPipeAhead && iocVirtualWheres.length > 0) || dedupPipeAhead || computedWheres.length > 0 || txPipeAhead || multistatsPipeAhead || inMemStatsPipeAhead;
        const dedupIsComputedField = dedupPipeAhead && !SECURITY_LOG_DB_FIELDS.has(dedupPipeAhead.args.field);
        const statsWithComputedWherePool = !!aggPipe && computedWheres.length > 0;
        const eventstatsWherePool = parsed.pipes.some(p => p.type === "eventstats");
        const statsPoolBase = Math.max(requestedLimit, parsed.limit);
        const computedWheresNoStats = computedWheres.length > 0 && !aggPipe;
        const fetchLimit = multistatsPipeAhead
          ? Math.min(50000, Math.max(statsPoolBase * 100, 5000))
          : statsWithComputedWherePool || eventstatsWherePool || computedWheresNoStats
            // 50k matches the sibling stats-pool caps below; the prior flat 200k could
            // materialize hundreds of MB of security_logs rows (incl. rawPayload) per
            // request and amplify under concurrency (memory-pressure DoS surface).
            ? 50000
          : inMemStatsPipeAhead || dedupIsComputedField
            ? Math.min(50000, Math.max(statsPoolBase * 50, 10000))
          : skipDbAgg
            ? Math.min(2000, Math.max(requestedLimit * 20, 500))
          : needsPool
            ? Math.min(2000, Math.max(requestedLimit * 20, 500))
            : Math.min(requestedLimit, 10000);

        const dbFetchOffset = needsPool ? 0 : Math.max(0, offset);

        const dedupField = dedupPipeAhead?.args.field;
        const dedupIsDbField = dedupField && SECURITY_LOG_DB_FIELDS.has(dedupField);
        const dedupPipeIdx = dedupPipeAhead ? parsed.pipes.indexOf(dedupPipeAhead) : -1;
        const eventstatsBeforeDedup = dedupPipeAhead && parsed.pipes.some((p, i) =>
          (p.type as string) === "eventstats" && i < dedupPipeIdx
        );
        const useDistinctOnDedup = dedupPipeAhead && dedupIsDbField && !eventstatsBeforeDedup;
        const dedupCol = useDistinctOnDedup ? (securityLogs as any)[dedupField!] : null;

        // ── `tail N` end-selection ───────────────────────────────────────────────
        // A plain `... | tail N` (no head, not pooled, not aggregated) must return the
        // OLDEST N rows — the opposite end from `head N`. The fetch below limits to N in
        // the natural newest-first order, so the later `slice(-N)` (line ~3840) is a
        // no-op on an N-length array and `tail N` silently returned the SAME newest N as
        // `head N`. Reverse the DB fetch order so it returns the oldest N directly
        // (bounded at N — no full-table scan); rows are restored to newest-first in
        // memory after post-processing so output ordering matches head / the pooled-tail
        // path (line ~3741).
        //
        // This also holds across the ClickHouse / cold-Parquet FAN-OUT: each tier is
        // fetched from the tail-side end (CH `orderDir` flipped, cold scanned
        // oldest-partition-first) and the merges take the tail-side N — see
        // `sliceTierSelection` below. Generalizing it matters most exactly there: the
        // fan-out window is the historical data a `tail N` is usually asking for, and
        // the head-oriented merge returned the N NEWEST rows for a query that asked
        // for the oldest.
        // Allow a `tail` optionally FOLLOWED by head/tail pipes (e.g. `tail N | head M`).
        // Only a `head` BEFORE the tail forces the display-order path: that case
        // (`head M | tail N`) already fetches the correct newest-M pool. Without this,
        // `tail N | head M` fell through to the display path, whose fetch caps at the
        // tail's N *newest* rows (`requestedLimit` = the first head/tail pipe's n) — so
        // the query returned the M globally-newest rows instead of the newest-M of the
        // oldest-N region that `tail N` selects.
        const firstTailIdx = parsed.pipes.findIndex(p => p.type === "tail");
        const headBeforeTail = firstTailIdx >= 0 &&
          parsed.pipes.some((p, i) => p.type === "head" && i < firstTailIdx);
        const tailOnlyPlain = !needsPool && !aggPipe && !skipDbAgg
          && firstTailIdx >= 0
          && !headBeforeTail;

        const sliceTierSelection = (arr: any[], n: number): any[] => sliceTierEnd(arr, n, tailOnlyPlain);
        // Historical tiers must be READ from the tail-side end too, or the merge can
        // only ever choose among rows from the wrong end of the range.
        const tierFetchOldestFirst = tierReadsOldestFirst(tailOnlyPlain, tierSortAsc);
        // Same predicate as the ClickHouse orderDir below (tierFetchOldestFirst AND
        // the effective sort is time): tier pools are always SELECTED by time, so for
        // a non-timestamp DB-field sort neither time-end is "correct" — but CH and
        // cold must at least read the SAME end, or the merged pool mixes opposite
        // time-windows of the range.
        const coldFetchOrder: "newest" | "oldest" =
          (tierFetchOldestFirst && sortField === "timestamp") ? "oldest" : "newest";
        // The tail fetch reads the REVERSE of the display order (then reverses in
        // memory). Display order is "value dir NULLS LAST" (see orderCol), so its
        // exact reverse is "value (opposite dir) NULLS FIRST" — without the NULLS
        // FIRST the null-valued rows that belong at the tail end of a `desc` display
        // were fetched at the wrong end and `tail N` dropped them.
        const plainOrderCol = !tailOnlyPlain ? orderCol
          : sortPipe?.type === "timeline" ? asc(securityLogs.timestamp)
          : (sortPipe && sortFieldIsDB)
              ? sql.raw(`"${dbColName(sortField)}" ${sortPipe.args.direction === "asc" ? "desc" : "asc"} nulls first`)
          : asc(securityLogs.timestamp);
        const plainTiebreak = tailOnlyPlain ? asc(securityLogs.id) : desc(securityLogs.id);

        // Count + data run in parallel — eliminates one full DB round-trip per query
        const dataQuery = dedupCol
          // Cap the DISTINCT ON scan: without this a `logs | dedup <field>` with no
          // time range streams the tenant's entire security_logs table into the Node
          // process before the downstream slice — a trivial multi-tenant OOM/DoS. The
          // sibling non-dedupCol branch already caps at 50k; match it here (this branch
          // is the one actually taken whenever the dedup field is a real DB column).
          ? db.selectDistinctOn([dedupCol]).from(securityLogs).where(where).orderBy(dedupCol, desc(securityLogs.timestamp)).limit(50000)
          : useDistinctOnDedup
            ? db.select().from(securityLogs).where(where).orderBy(orderCol, desc(securityLogs.id)).limit(50000).offset(0)
            // Append a unique tiebreaker so paginated (limit/offset) reads are stable:
            // security logs routinely share a timestamp (same ms / bulk ingest) and
            // Postgres does not guarantee a deterministic order among equal sort keys,
            // so without this, page N and N+1 could skip or duplicate rows.
            : db.select().from(securityLogs).where(where).orderBy(plainOrderCol, plainTiebreak).limit(fetchLimit).offset(dbFetchOffset);

        const [cntRows, fetchedRows] = await Promise.all([
          db.select({ count: sql<number>`count(*)::int` }).from(securityLogs).where(where),
          dataQuery,
        ]);
        totalCount = cntRows[0]?.count || 0;
        rows = fetchedRows as any[];
        // Add computed 'severity' field (security_logs stores level not severity)
        const LEVEL_TO_SEV: Record<string, string> = { critical: "critical", error: "high", warn: "medium", info: "low", debug: "informational" };
        rows = rows.map(r => ({ ...r, severity: LEVEL_TO_SEV[r.level?.toLowerCase()] ?? r.level ?? null }));
        // Skip dedup pipe in applyPostProcessing when SQL-level DISTINCT ON already handled it.
        // Also skip stats/multistats when ioclookup+skipDbAgg: aggregation runs after ioclookup enrichment.
        const pipesForProcessing = useDistinctOnDedup
          ? parsed.pipes.filter(p => p !== dedupPipeAhead && !(iocPipeAhead && skipDbAgg && (p === aggPipe || (p.type as string) === "multistats")))
          : (iocPipeAhead && skipDbAgg)
            ? parsed.pipes.filter(p => p !== aggPipe && (p.type as string) !== "multistats")
            : parsed.pipes;
        // Pre-populate rightRows for join pipes that specify a source= sub-query
        for (const pipe of parsed.pipes) {
          if ((pipe.type as string) === "join" && pipe.args.rightSource && pipe.args.rightRows.length === 0) {
            try {
              const subResult = await executeExQL(pipe.args.rightSource, tenantId);
              if (subResult.success) pipe.args.rightRows = subResult.rows;
            } catch { /* leave rightRows empty on sub-query failure */ }
            // EXQL-002: resolve alerts/offenses sourceIp from log evidence — see backfillJoinSourceIp.
            if (pipe.args.onField === "sourceIp" && pipe.args.rightRows.length > 0 && tenantId) {
              try {
                const rightSourceName = parseExQL(pipe.args.rightSource).source;
                await backfillJoinSourceIp(pipe.args.rightRows, rightSourceName, tenantId);
              } catch { /* leave rightRows as fetched on backfill failure */ }
            }
          }
        }
        // Split computed wheres: late ones reference eventstats-computed fields and must run after eventstats
        const lateComputedWheres = computedWheres.filter(f => computedFieldNames.has(f.value));
        const earlyComputedWheres = computedWheres.filter(f => !computedFieldNames.has(f.value));
        rows = _applyPP(rows, pipesForProcessing, lateComputedWheres.length > 0 ? lateComputedWheres : undefined);
        // If makeresults replaced the rows, update totalCount to reflect synthetic row count
        const makeResultsPipeAhead = parsed.pipes.find(p => (p.type as string) === "makeresults");
        if (makeResultsPipeAhead) totalCount = rows.length;
        // After dedup/transaction/multistats/in-memory-stats, totalCount reflects post-processing row count
        if (dedupPipeAhead || txPipeAhead || multistatsPipeAhead || inMemStatsPipeAhead || lateComputedWheres.length > 0) totalCount = rows.length;
        // Apply early computed-field where filters (eval/streamstats outputs not from eventstats) in-memory.
        // Skip when in-memory stats was involved: applyPostProcessing already applied the where
        // filters before aggregation, and the aggregated rows no longer carry the filter field.
        const statsHandledComputedWhere = !!aggPipe && inMemStatsPipeAhead;
        if (earlyComputedWheres.length > 0 && !statsHandledComputedWhere) {
          rows = rows.filter(r => earlyComputedWheres.every(f => applyInMemoryFilter(r, f)));
          if (earlyComputedWheres.length > 0) totalCount = rows.length;
        }
        // Apply in-memory sort for computed/non-DB fields (e.g. riskScore from risk pipe)
        if (sortPipe && !sortFieldIsDB && rawSortField) {
          const sf = rawSortField, asc2 = sortPipe.args.direction === "asc";
          rows.sort((a, b) => {
            const av = a[sf], bv = b[sf];
            if (av === null || av === undefined) return 1;
            if (bv === null || bv === undefined) return -1;
            const diff = typeof av === "number" && typeof bv === "number" ? av - bv : String(av).localeCompare(String(bv));
            return asc2 ? diff : -diff;
          });
        }
        // After post-processing (dedup/transaction/computed-where/stats), trim to requested head/tail limit.
        // Skip trim when skipDbAgg (ioclookup+stats): all rows are needed for post-ioclookup aggregation.
        // When both head AND tail pipes are present, the sequential head/tail loop below handles both;
        // only use tail-from-end here when tail is the ONLY slice pipe.
        // Pooled queries fetch from row 0 (dbFetchOffset forced to 0 above), so
        // the caller's page cursor must be re-applied HERE — otherwise page 2
        // (offset>0) of a `dedup`/computed/stats query returned the same rows as
        // page 1. offset only applies to pooled results (non-pool paths already
        // offset at the DB); tail slicing keeps its from-the-end semantics.
        const poolOffset = needsPool ? Math.max(0, offset) : 0;
        if (!skipDbAgg && (dedupPipeAhead || txPipeAhead || computedWheres.length > 0 || multistatsPipeAhead || inMemStatsPipeAhead) && (rows.length > requestedLimit || poolOffset > 0)) {
          const hasHeadPipe = parsed.pipes.some(p => p.type === "head");
          const hasTailPipe = parsed.pipes.some(p => p.type === "tail");
          if (hasTailPipe && !hasHeadPipe) {
            rows = rows.slice(Math.max(0, rows.length - requestedLimit));
          } else {
            rows = rows.slice(poolOffset, poolOffset + requestedLimit);
          }
        }
        // ioclookup enrichment (async, after main query)
        if (iocPipeAhead) {
          rows = await applyIOCLookup(rows, iocPipeAhead.args.field, tenantId);
          // Apply post-enrichment where filters on virtual IOC fields
          if (iocVirtualWheres.length > 0) {
            rows = rows.filter(r => iocVirtualWheres.every(f => applyInMemoryFilter(r, f)));
            totalCount = rows.length;
          }
          // If aggregation was deferred (skipDbAgg), apply in-memory after enrichment
          const postIocMultistats = preMultistatsPipeAhead && skipDbAgg ? preMultistatsPipeAhead : null;
          if (skipDbAgg && (aggPipe || postIocMultistats)) {
            if (postIocMultistats) {
              // multistats: multiple aggregate functions (e.g. count, avg(X)) by field(s)
              rows = _applyPP(rows, [postIocMultistats]);
            } else {
              // single agg: count/top/rare/stats by field
              const fn: string = (aggPipe!.args.fn || "count").toLowerCase();
              const fnField: string | undefined = aggPipe!.args.fnField;
              const byField = aggPipe!.args.field || (Array.isArray(aggPipe!.args.byFields) ? aggPipe!.args.byFields[0] : null);
              const aggLabel = fnField ? `${fn}_${fnField}` : "count";
              if (byField) {
                const groups = new Map<string, any[]>();
                for (const r of rows) {
                  const key = String(r[byField] ?? "__null__");
                  const arr = groups.get(key) ?? [];
                  arr.push(r);
                  groups.set(key, arr);
                }
                rows = [...groups.entries()].map(([k, g]) => {
                  // Route through the shared aggregator so dc/median/stddev/variance/pN/
                  // values/list/… compute the real statistic — the old inline switch fell
                  // through to `g.length` (a row count masquerading as the requested agg).
                  const aggVal = computeStatValue(fn, fnField ? g.map(r => r[fnField]) : g);
                  return { [byField]: k === "__null__" ? null : k, [aggLabel]: aggVal };
                }).sort((a, b) => (typeof b[aggLabel] === "number" && typeof a[aggLabel] === "number") ? (b[aggLabel] as number) - (a[aggLabel] as number) : 0);
              } else {
                const aggVal = computeStatValue(fn, fnField ? rows.map(r => r[fnField]) : rows);
                rows = [{ [aggLabel]: aggVal }];
              }
            }
            totalCount = rows.length;
            rows = rows.slice(0, requestedLimit);
          } else {
            // Re-apply the caller's page cursor. A query that pools ONLY because of
            // ioclookup + a virtual-IOC `where` (e.g. `… | ioclookup sourceIp |
            // where ioc_match = true`) isn't covered by the offset-slice guard
            // above (its condition omits the ioc-where case), and pooled queries
            // fetch from row 0 — so slicing [0, limit) here returned page 1 again
            // for every page. poolOffset is 0 on the non-pooled path (DB already
            // offset), so this is a no-op there; totalCount was set pre-slice above.
            rows = rows.slice(poolOffset, poolOffset + requestedLimit);
          }
        }
        // In-memory aggregation for skipDbAgg without ioclookup (e.g. bin+top, bin+stats)
        // applyPostProcessing handles "stats" in-memory, but not top/count/rare.
        // When skipDbAgg=true and aggPipe is top/count/rare, aggregate here.
        if (skipDbAgg && aggPipe && !iocPipeAhead && (aggPipe.type === "top" || aggPipe.type === "count" || aggPipe.type === "rare")) {
          const fn: string = (aggPipe.args.fn || "count").toLowerCase();
          const fnField: string | undefined = aggPipe.args.fnField;
          const normalizedByField = aggPipe.args.field || (Array.isArray(aggPipe.args.byFields) ? aggPipe.args.byFields[0] : null);
          // Use rawField if present (e.g. "cat" normalized to "category") so we read the computed value
          const byField = (aggPipe.args.rawField && rows.length > 0 && aggPipe.args.rawField in rows[0])
            ? aggPipe.args.rawField : normalizedByField;
          const aggLabel = fnField ? `${fn}_${fnField}` : "count";
          if (byField) {
            const groups = new Map<string, any[]>();
            for (const r of rows) {
              const key = String(r[byField] ?? "__null__");
              const arr = groups.get(key) ?? [];
              arr.push(r);
              groups.set(key, arr);
            }
            const isRareSort = aggPipe.type === "rare";
            rows = [...groups.entries()].map(([k, g]) => {
              const vals = fnField ? g.map(r => Number(r[fnField])).filter(Number.isFinite) : [];
              let aggVal: number;
              switch (fn) {
                case "avg": aggVal = vals.length ? vals.reduce((a, b) => a + b, 0) / vals.length : 0; break;
                case "sum": aggVal = vals.reduce((a, b) => a + b, 0); break;
                // Avoid Math.min/max(...vals) spread — stack-overflows at ~100 k.
                case "min": aggVal = vals.length ? vals.reduce((a, b) => a < b ? a : b) : 0; break;
                case "max": aggVal = vals.length ? vals.reduce((a, b) => a > b ? a : b) : 0; break;
                default: aggVal = g.length; break;
              }
              return { [byField]: k === "__null__" ? null : k, [aggLabel]: aggVal };
            }).sort((a, b) => isRareSort ? a[aggLabel] - b[aggLabel] : b[aggLabel] - a[aggLabel]);
          } else {
            rows = [{ [aggLabel]: rows.length }];
          }
          totalCount = rows.length;
          rows = rows.slice(0, aggPipe.args.n || requestedLimit);
        }
        // The tailOnlyPlain fetch selected the oldest N by fetching oldest-first;
        // restore newest-first (display) order BEFORE applying head/tail so the pipes
        // operate on the same ordering as the default path. This is what makes
        // `tail N | head M` return the newest-M of the oldest-N region (not the M
        // globally-newest rows), while leaving plain `tail N` byte-identical (reversing
        // an N-row array before vs after a `tail N` no-op yields the same result).
        // Applies to the fan-out path too: the tier merges below re-sort into display
        // order and take the tail-side N (sliceTierSelection), so PG's contribution has
        // to enter that merge in display order like every other tier's.
        // EXCEPT when an in-memory computed-field sort (above) already re-ordered the
        // rows into the REQUESTED order: reversing then would flip e.g.
        // `| risk | sort riskScore desc | tail 5` into ascending order and hand the
        // tail pipe the wrong end.
        if (tailOnlyPlain && !(sortPipe && !sortFieldIsDB && rawSortField)) rows.reverse();
        // NOTE: the head/tail pipe chain is applied AFTER the fan-out block below,
        // not here. Applying it before the tier merge trimmed PG's contribution
        // prematurely (e.g. `tail 50 | head 10` cut PG to 10 rows before tier rows
        // could compete) and the merge's own slice-to-N then overrode the chain —
        // a long-range `tail 50 | head 10` returned up to 50 rows, not 10.

        // ── ClickHouse fan-out: query cold data for long-range queries ──────
        // Fan-out only applies to plain log row queries (not aggregations/timecharts,
        // which have already returned above via executeAggregation/executeTimechart).
        {
          const since = parsed.timeRange?.start;
          // Fan-out is ONLY sound while `rows` still holds RAW log rows. The
          // header comment above ("aggregations have already returned") is true
          // for the SQL-agg and timechart paths, but the skipDbAgg in-memory
          // aggregations, pooled dedup/transaction/multistats, makeresults, and
          // ioclookup enrichment all REPLACE or transform `rows` and then fall
          // through to here — concatenating raw CH/cold rows onto aggregate
          // buckets (or un-deduped/un-enriched rows onto a deduped/enriched
          // result) corrupts the result. Those query shapes stay hot/warm-only
          // and the plan says so honestly below.
          const rowsAreRawLogRows = !aggPipe && !preMultistatsPipeAhead && !dedupPipeAhead &&
            !txPipeAhead && !multistatsPipeAhead && !inMemStatsPipeAhead &&
            !makeResultsPipeAhead && !iocPipeAhead && computedWheres.length === 0;
          // Fan-out boundary: PG physically retains only ~warmRetentionDays of logs
          // (warm→cold DELETEs older rows), so a query starting older than that MUST
          // consult the cold/ClickHouse tier or it silently misses the
          // [warmRetention, CH_FANOUT_DAYS] window (~23 days with the defaults:
          // warm=7d, fan-out const=30d — a HIGH data-loss hole). Trigger on the
          // SMALLER of the operator fan-out constant and the tenant's warm-retention
          // boundary so the hole closes regardless of config; fanning out earlier
          // than strictly necessary is harmless (id-dedup drops the PG overlap).
          let fanoutBoundaryDays = CH_FANOUT_DAYS;
          if (since != null && tenantId) {
            try {
              const { getWarmRetentionDays } = await import("./storageTieringEngine");
              fanoutBoundaryDays = Math.min(CH_FANOUT_DAYS, await getWarmRetentionDays(tenantId));
            } catch { /* keep CH_FANOUT_DAYS on error */ }
          }
          const isLongRange = since != null && (Date.now() - since.getTime()) > fanoutBoundaryDays * 86_400_000;
          // CH-primary mode (EXQL_CH_PRIMARY=on): consult ClickHouse for EVERY
          // row query with a time bound, not only past the warm boundary. This
          // is the petabyte-scale posture — CH is the complete raw store (the
          // dual-write nulls PG rawPayload once CH holds the row), so at high
          // volume PG can be tuned down to a small hot buffer and search still
          // sees everything. Merge semantics are unchanged: PG rows win on id
          // overlap, residual filters re-apply, so turning this on can only ADD
          // rows PG no longer retains — never change or drop a PG-served row.
          const _fanoutWanted = rowsAreRawLogRows && (isLongRange || (_CH_PRIMARY_ON && since != null)) && clickhouse.isEnabled;
          // The fan-out needs a tenant id, and used to run without one.
          //
          // queryLogs ALWAYS carries `tenant_id = {tenantId:String}` in its WHERE,
          // and the call site below passes `tenantId ?? ""`. A cross-tenant query
          // (tenantId === null, which the route permits only for superadmins) was
          // therefore asking ClickHouse for `tenant_id = ''` — a value no row can
          // hold, since every insert writes a real tenant id. The tier returned
          // ZERO rows, and the plan still listed `clickhouse` among the tiers that
          // answered, with no `degraded` entry. A superadmin's 90-day search came
          // back with Postgres's ~7 days and read as complete.
          //
          // Skipping is the fail-closed choice and it is deliberate: making this a
          // real cross-tenant read means dropping the tenant predicate, and
          // `executeExQL` is reachable with a null tenantId from more than one
          // caller. Auditing every one of them is a separate change; returning a
          // wrong answer quietly is not an acceptable stand-in for it. What this
          // fixes is the silence — the plan now says the tier was not consulted.
          const _fanoutNeedsTenant = _fanoutWanted && !tenantId;
          const useFanout = _fanoutWanted && !!tenantId;
          // ── Global cross-tier offset paging (audit F-004) ─────────────────────
          // PG pushes `offset` down to SQL, but CH is fetched from offset 0 and the
          // cold tier has no offset at all — so page ≥2 of a multi-tier query merged
          // PG's [offset, offset+limit) window against each historical tier's TOP-N
          // and re-served tier rows already shown on page 1 while omitting the PG
          // rows they displace. Correct global paging needs every tier's [0,
          // offset+limit) window merged FIRST, with the page sliced from the merged
          // result. tail-mode (`tail N` + offset) keeps PG-local paging — the UI
          // pages head-mode — and the plan says so honestly below.
          const pageOffset = (!needsPool && !tailOnlyPlain) ? Math.max(0, offset) : 0;
          const TIER_PAGE_CAP = 10000;
          const tierPageNeed = Math.min(requestedLimit + pageOffset, TIER_PAGE_CAP);
          const willConsultCold = rowsAreRawLogRows && isLongRange && tenantId != null;
          let tierGlobalPageActive = false;
          if (pageOffset > 0 && (useFanout || willConsultCold)) {
            // The PG rows in hand are the [offset, offset+limit) window. Re-fetch
            // [0, offset+limit) (bounded) so historical-tier rows can be positioned
            // against everything earlier pages already showed. On re-fetch failure
            // the merge falls back to the old page-local behavior rather than erroring.
            try {
              const pageRows = await db.select().from(securityLogs).where(where)
                .orderBy(plainOrderCol, plainTiebreak).limit(tierPageNeed).offset(0);
              let pr = (pageRows as any[]).map(r => ({ ...r, severity: LEVEL_TO_SEV[r.level?.toLowerCase()] ?? r.level ?? null }));
              // Re-apply row-shaping pipes but NOT head/tail slicing — the global
              // page is sliced after the tier merge.
              pr = _applyPP(pr, pipesForProcessing.filter(p => p.type !== "head" && p.type !== "tail"), undefined);
              rows = pr;
              tierGlobalPageActive = true;
            } catch (pageErr) {
              log.warn(`cross-tier page window re-fetch failed (falling back to page-local merge): ${String(pageErr)}`);
            }
          }
          // Tier fetch/merge budget: the full page window when global paging is
          // active, the plain requested limit otherwise.
          const tierMergeNeed = tierGlobalPageActive ? tierPageNeed : requestedLimit;
          // Residual filters re-applied to historical-tier rows in memory. The
          // fan-out pushes only a few equality fields down to CH/cold, so without
          // this a long-range query's `action:`/`port:`/etc. base filters AND its
          // `| where` DB-field pipes were dropped for the historical window,
          // returning over-inclusive rows. `| where` pipes live in parsed.pipes
          // (never parsed.filters), so merge them in here. Only AND-semantics
          // `where` pipes are added — `where_or` (OR) can't be expressed through
          // filterTierRows' all-must-match pass and stays unhandled (conservative:
          // it over-includes rather than wrongly excludes). filterTierRows itself
          // restricts to SAFE_TIER_FILTER_FIELDS, so virtual-source/computed
          // predicates the tier rows don't carry are still skipped.
          const tierResidualFilters = [
            ...parsed.filters,
            ...parsed.pipes.filter(p => p.type === "where").map(p => p.args as unknown as Filter),
          ];
          // `ip:X` (single address) pushes an equal-valued sourceIp/destinationIp
          // PAIR meaning "X as source OR destination". The historical tiers accept
          // only a single source_ip push-down, so forwarding sourceIp=X there would
          // fetch ONLY source-side matches and permanently miss dest-side matches
          // (source≠X, dest=X). Detect the pair and suppress the source_ip push-down
          // for it — filterTierRows re-applies the OR in memory over the broader set.
          const _srcIpEq = parsed.filters.find(f => f.field === "sourceIp" && f.operator === "=");
          const _dstIpEq = parsed.filters.find(f => f.field === "destinationIp" && f.operator === "=");
          const _ipEitherPair = !!_srcIpEq && !!_dstIpEq && _srcIpEq.value === _dstIpEq.value;
          // How many rows to ask the cold tier for. `requestedLimit - rows.length` is a
          // fill-the-page test: it assumes the already-merged rows win, so a full page
          // needs no cold read. That holds whenever the selection end is the NEW end
          // (PG/CH hold the newest) but INVERTS whenever it's the OLD end — which is
          // `tierFetchOldestFirst` (tail XOR `sort asc`), not tail alone: a
          // `sort timestamp asc | head N` selects the OLDEST N too, and the fill-page
          // shortcut let PG's 7-day warm window "fill the page" while 80+ days of
          // genuinely older cold rows were never consulted. In old-end mode always
          // consult cold for the full N (cold rows can displace every merged row).
          const coldOnlyWanted = tierFetchOldestFirst ? requestedLimit : Math.max(0, tierMergeNeed - rows.length);
          if (useFanout) {
            // Extract simple filter values that ClickHouse understands
            const _levelPipe = parsed.pipes.find(p => p.type === "where" && (p.args as any).field === "level" && (p.args as any).operator === "=");
            const levelFilter = parsed.filters.find(f => f.field === "level" && f.operator === "=")?.value
              ?? (_levelPipe ? (_levelPipe.args as any)?.value : undefined);
            const sourceFilter = parsed.filters.find(f => f.field === "source" && f.operator === "=")?.value;
            const sourceIpFilter = _ipEitherPair ? undefined : parsed.filters.find(f => f.field === "sourceIp" && f.operator === "=")?.value;
            // dest_ip is pushable now. Without it a `dst:X` query asked ClickHouse
            // for an UNFILTERED newest-N page of the range and dropped the
            // non-matching rows in memory (filterTierRows) — so any dest-side hit
            // older than that page silently did not exist, and "who talked to this
            // C2 address?" over 90 days returned only what fell inside the newest
            // few thousand rows. Suppressed under the ip:X pair for the same reason
            // sourceIp is: ANDing both halves asks for source AND dest when the
            // pair means source OR dest.
            const destIpFilter = _ipEitherPair ? undefined : parsed.filters.find(f => f.field === "destinationIp" && f.operator === "=")?.value;
            const searchFilter = parsed.filters.find(f => f.field === "message" && f.operator === "contains")?.value
              ?? parsed.pipes.find(p => p.type === "search")?.args?.term as string | undefined;
            // action / port / protocol / user / category (roadmap item 3): exact
            // `=` from a base filter or an AND-semantics `| where` pipe, pushed
            // to ClickHouse so the page it returns is already filtered. Before
            // this they were residual-only: CH handed back an UNFILTERED newest-N
            // page and filterTierRows dropped the non-matches in memory, so any
            // match older than that page did not exist and the total was a
            // floor on every such query. The residual pass below still runs —
            // it is what applies the operators that are NOT pushed (!=, >, in,
            // contains …) and it is harmless on the ones that are.
            const _eqPush = (field: string): string | undefined => {
              const base = parsed.filters.find(x => x.field === field && x.operator === "=");
              const pipe = parsed.pipes.find(p => p.type === "where" && (p.args as any)?.field === field && (p.args as any)?.operator === "=");
              const v = base?.value ?? (pipe ? (pipe.args as any)?.value : undefined);
              return v != null && String(v) !== "" ? String(v) : undefined;
            };
            const actionFilter = _eqPush("action");
            const protocolFilter = _eqPush("protocol");
            const userFilter = _eqPush("user");
            const categoryFilter = _eqPush("category");
            const _portRaw = _eqPush("port");
            const portFilter = _portRaw != null && /^\d{1,5}$/.test(_portRaw.trim()) && Number(_portRaw) <= 65535 ? Number(_portRaw) : undefined;
            // Bounded vs exact count for this execution (roadmap item 1).
            const _countBudget = exqlCountBudget(execOpts);
            // Custom-field equality predicates (np.labels.<name> = value) push
            // down to the custom_fields Map column. Without this, a long-range
            // `where np.labels.sessionId = "x"` fetched an UNFILTERED newest-N
            // CH page and the residual pass decided in memory — any match older
            // than that page silently did not exist. Equality only: other
            // operators stay residual (filterTierRows applies them against the
            // returned custom_fields map).
            const customFieldPush: Record<string, string> = {};
            for (const f of tierResidualFilters) {
              if (f.operator === "=" && typeof f.field === "string" && f.field.startsWith("np.labels.") && f.field.length > 10) {
                customFieldPush[f.field.slice(10)] = String(f.value);
              }
            }
            const queryLimit = requestedLimit;

            const pgRowCount = rows.length;
            const pgTotal = totalCount;

            const chResult = await Promise.allSettled([
              clickhouse.queryLogs({
                tenantId: tenantId ?? "",
                since,
                // Query CH over the FULL requested range — NOT capped at the 30d
                // fan-out boundary. PG only physically retains ~warmRetentionDays
                // (default 7d; warm→cold DELETEs older rows from PG), so a 30d cap
                // left the [warmRetention, 30d] window — ~23 days by default —
                // served by NEITHER tier and silently missing. CH is the complete
                // 90d raw store, so it can serve the whole range; the recent
                // overlap with PG is removed by id-dedup at merge time below.
                until: parsed.timeRange?.end ?? undefined,
                level: levelFilter,
                source: sourceFilter,
                sourceIp: sourceIpFilter,
                destIp: destIpFilter as string | undefined,
                action: actionFilter,
                protocol: protocolFilter,
                user: userFilter,
                category: categoryFilter,
                port: portFilter,
                search: searchFilter,
                customFields: Object.keys(customFieldPush).length > 0 ? customFieldPush : undefined,
                // Full page window under global offset paging (F-004); the CH
                // fetch cap still applies — a deeper page than the cap can serve
                // is reported in the plan below rather than silently wrong.
                limit: Math.min(tierMergeNeed, 5000),
                offset: 0,
                orderBy: "timestamp",
                // Fetch oldest-first when the effective sort is `timestamp asc`, so
                // the genuinely-oldest cold rows are retrieved (not the newest N that
                // a fixed DESC would return and the asc re-sort could never recover).
                // A `tail N` selects from the OPPOSITE end of the display order, so it
                // flips this: without the flip CH hands back its N newest rows and the
                // merge below can only choose the newest — `tail` returning `head`.
                orderDir: (tierFetchOldestFirst && sortField === "timestamp") ? "ASC" : "DESC",
                // Only pay for CH's exact count when we will actually USE it.
                // With residual filters present the total below is recomputed as
                // pgTotal + chFiltered.length and chTotal is discarded — but the
                // count is an unbounded scan of the whole range (the entire message
                // column when `search` is set), far costlier than the LIMITed rows
                // fetch, so issuing it was a full scan whose answer was thrown away
                // on exactly the common SOC shapes (`action:denied last 60d`).
                withTotal: tierResidualFilters.length === 0,
                // …and when we do use it, bound it unless the caller is
                // load-bearing on exactness (exports/reports). A bounded
                // total comes back flagged and is surfaced as "at least N".
                countMode: _countBudget ? "bounded" : "exact",
                countBudget: _countBudget ?? undefined,
              }),
            ]);

            const chSettled = chResult[0];
            const chRows = chSettled.status === "fulfilled" ? chSettled.value.rows : [];
            const chTotal = chSettled.status === "fulfilled" ? chSettled.value.total : 0;
            // A bounded count says so (queryLogs countMode:"bounded"); an exact
            // one never sets it. Carried into the plan below, never dropped.
            const chTotalIsLowerBound = chSettled.status === "fulfilled" && chSettled.value.totalIsLowerBound === true;

            // A rejected fan-out means the tier that holds most of the range did
            // not answer. Recorded, not just logged — see `degraded` on the plan
            // type for why a warning alone is dangerous here.
            const chError = chSettled.status === "rejected"
              ? String((chSettled as PromiseRejectedResult).reason).slice(0, 300)
              : null;
            if (chError) {
              log.warn(`ClickHouse fan-out failed: ${chError}`);
            }

            // Merge: PG rows first (newest, the hot/warm authority), then the CH
            // rows PG doesn't already hold. Because CH now spans the full range it
            // overlaps PG's recent window, so dedup by id (PG wins) to avoid
            // double-listing; CH rows without an id are kept. Use concat instead
            // of `[...rows, ...chRows]` to dodge the V8 spread stack-overflow once
            // either side is in the ~100 k range — high-limit ExQL queries can be.
            const seenIds = new Set(rows.map((r: any) => r.id).filter((v: any) => v != null));
            // ClickHouse hands back snake_case columns (source_ip, dest_ip,
            // ai_threat_score, tenant_id); PG rows are Drizzle camelCase. Normalize
            // the CH rows to the same shape the cold-Parquet branch produces, or the
            // UI's sourceIp/destinationIp/threatScore/storageTier render blank for
            // every row served from the ClickHouse tier.
            const chFresh = chRows
              .filter((r: any) => r.id == null || !seenIds.has(r.id))
              .map((r: any) => ({
                id: r.id,
                timestamp: r.timestamp,
                tenantId: r.tenant_id ?? r.tenantId,
                source: r.source,
                level: r.level,
                category: r.category,
                sourceIp: r.source_ip ?? r.sourceIp,
                destinationIp: r.dest_ip ?? r.destination_ip ?? r.destinationIp,
                user: r.user,
                action: r.action,
                protocol: r.protocol,
                port: r.port,
                threatScore: r.ai_threat_score ?? r.threat_score ?? r.threatScore,
                message: r.message,
                hostname: r.hostname,
                application: r.application,
                // Rows served by this branch came from ClickHouse — label them
                // so (falling back to "warm" made every CH-tier row
                // indistinguishable from a PG hot/warm row in the UI, hiding
                // which storage tier actually answered the query).
                storageTier: r.storage_tier ?? r.storageTier ?? "clickhouse",
                // Present only when the query filtered on custom fields (the
                // column is selected on demand). Carried so filterTierRows can
                // apply residual np.labels.* operators and the UI can render
                // the fields the query asked about.
                ...(r.custom_fields ? { customFields: r.custom_fields } : {}),
              }));
            // Re-apply the query's non-pushed-down filters (action/port/user/protocol/…)
            // in memory — CH only received level/source/sourceIp/search, so without this
            // a long-range `action:denied` returned every historical row unfiltered.
            const chFiltered = filterTierRows(chFresh, tierResidualFilters);
            rows = sliceTierSelection(sortMergedTierRows(rows.concat(chFiltered)), tierMergeNeed);
            // CH's count() only applied the pushed-down predicates (level/source/
            // sourceIp/search), so when residual filters are present (action/port/
            // user/protocol/`| where`) chTotal counts the UNFILTERED window — grossly
            // over-reporting (e.g. `action:denied last 60d` → every log in 60d).
            // Mirror the cold branch: when residuals exist, use pgTotal + the
            // residual-filtered CH contribution (chFresh already excludes PG ids, so
            // no double count). With no residuals, chTotal is exact — keep max().
            // chTotal is -1 when the count was skipped (withTotal:false above) —
            // which is exactly the residual-filter branch that doesn't read it.
            // Guard the max() anyway so the two conditions can never drift apart
            // and let a "not computed" sentinel surface as a total.
            const _residualTotal = tierResidualFilters.length > 0 || chTotal < 0;
            totalCount = _residualTotal
              ? pgTotal + chFiltered.length
              : Math.max(pgTotal, chTotal);
            // …and say so when that sum is a floor rather than a count.
            //
            // In the residual branch chFiltered.length counts matches WITHIN the
            // fetched page, not within the range. The fetch is capped at
            // min(tierMergeNeed, 5000); when it comes back FULL, ClickHouse had
            // more rows to give and the true total is unknown and larger. Under
            // the cap the page held the whole window and the sum is exact.
            //
            // Reporting the floor is the right call — the alternative, CH's
            // count() over the pushed-down predicates only, over-reports the
            // unfiltered window far more grossly. Reporting it WITHOUT saying so
            // is not: "1,247 results" for a query with half a million matches is
            // the kind of number an analyst closes an investigation on.
            const _chFetchCap = Math.min(tierMergeNeed, 5000);
            // Two ways the total is a floor: the residual page filled (the rows
            // are then incomplete too), or the no-residual count was BOUNDED
            // (the rows are the full page; only the number is a floor).
            const _pageFloor = _residualTotal && chRows.length >= _chFetchCap;
            const _boundedFloor = !_residualTotal && chTotalIsLowerBound;
            const _totalIsFloor = _pageFloor || _boundedFloor;
            fanoutMeta = { enabled: true, pgRows: pgRowCount, chRows: chFiltered.length };
            queryPlan = {
              // A tier that ERRORED is not a tier that answered. Listing it kept
              // the badge reading "hot+warm+clickhouse" on a result ClickHouse
              // contributed nothing to.
              tiers: chError ? ["hot_warm"] : ["hot_warm", "clickhouse"],
              reason: (isLongRange
                ? `time range crosses the ${fanoutBoundaryDays}d warm-retention boundary; ClickHouse enabled — using as long-range tier`
                : `EXQL_CH_PRIMARY=on — ClickHouse consulted as the primary event tier for all time-bounded queries`)
                + (chError ? " — BUT the ClickHouse tier FAILED; these results cover only what Postgres still retains" : ""),
              perTier: chError
                ? [{ tier: "hot_warm", rows: pgRowCount }]
                : [
                    { tier: "hot_warm", rows: pgRowCount },
                    { tier: "clickhouse", rows: chFiltered.length },
                  ],
              ...(chError ? { degraded: [{ tier: "clickhouse", error: chError }], incomplete: true } : {}),
              // `incomplete` means the ROWS are not exhaustive — true of the
              // page floor, not of a bounded count (its page is whole).
              ...(_totalIsFloor ? { totalCountIsLowerBound: true, ...(_pageFloor ? { incomplete: true } : {}) } : {}),
            };
            if (_pageFloor) {
              queryPlan.reason += `; the ClickHouse read filled its ${_chFetchCap}-row page, and ${tierResidualFilters.length > 0 ? "filters ClickHouse cannot evaluate were re-applied in memory" : "no exact count was requested"} — totalCount is a LOWER BOUND, not the number of matches`;
            } else if (_boundedFloor) {
              queryPlan.reason += `; the ClickHouse count was bounded (EXQL_CH_COUNT_MAX_ROWS read budget / EXQL_CH_TOTAL_CAP match cap) — totalCount is a LOWER BOUND, not the number of matches; an export computes it exactly`;
            }

            // Cold-tier gap-fill: CH's raw store is TTL'd at CH_RAW_TTL_DAYS, but the
            // cold tier (Parquet/NDJSON) holds up to coldRetentionDays (default 180d).
            // A query reaching past the CH horizon would otherwise lose the
            // (CH_RAW_TTL_DAYS, coldRetentionDays] window — served by NEITHER tier.
            // Only fires when `since` actually reaches past the CH horizon and the
            // page isn't already full. The cold window is CAPPED at the CH horizon so
            // CH (≤ horizon) and cold (> horizon) never overlap — no double count —
            // and id-dedup against the already-merged rows is belt-and-suspenders.
            const chHorizon = new Date(Date.now() - CH_RAW_TTL_DAYS * 86_400_000);
            // Same fill-the-page vs. tail-mode reasoning as coldOnlyWanted above, but
            // recomputed here because the CH merge has since changed rows.length.
            // Same old-end inversion as coldOnlyWanted above: `sort asc | head` selects
            // from the old end just like `tail`, so the fill-the-page shortcut must not
            // skip the beyond-CH-TTL gap window for it.
            const coldGapWanted = tierFetchOldestFirst ? requestedLimit : Math.max(0, tierMergeNeed - rows.length);
            if (tenantId && since != null && since < chHorizon && coldGapWanted > 0) {
              try {
                const { searchColdTier } = await import("./coldTierQuery");
                const qEnd = parsed.timeRange?.end ?? null;
                // Cap the cold read at the CH horizon (never query the window CH covers).
                const coldEnd = qEnd && qEnd < chHorizon ? qEnd : chHorizon;
                const gLevel = parsed.filters.find(f => f.field === "level" && f.operator === "=")?.value;
                const gSource = parsed.filters.find(f => f.field === "source" && f.operator === "=")?.value;
                const gSourceIp = _ipEitherPair ? undefined : parsed.filters.find(f => f.field === "sourceIp" && f.operator === "=")?.value;
                // The Parquet reader has accepted a destination_ip exact filter all
                // along (ColdQuery.filters); this call site just never passed one, so
                // a `dst:X` gap-fill decoded whole objects and threw the non-matches
                // away — the same silent truncation as the ClickHouse side, one tier
                // down. Suppressed under the ip:X pair (source OR dest, not AND).
                const gDestIp = _ipEitherPair ? undefined : parsed.filters.find(f => f.field === "destinationIp" && f.operator === "=")?.value;
                const gCategory = parsed.filters.find(f => f.field === "category" && f.operator === "=")?.value;
                const gSearch = parsed.filters.find(f => f.field === "message" && f.operator === "contains")?.value
                  ?? parsed.pipes.find(p => p.type === "search")?.args?.term as string | undefined;
                const gapCold = await searchColdTier({
                  tenantId,
                  startTime: since,
                  endTime: coldEnd,
                  limit: coldGapWanted,
                  order: coldFetchOrder,
                  textContains: gSearch as string | undefined,
                  filters: {
                    level: gLevel as string | undefined,
                    source: gSource as string | undefined,
                    source_ip: gSourceIp as string | undefined,
                    destination_ip: gDestIp as string | undefined,
                    category: gCategory as string | undefined,
                  },
                });
                const mergedIds = new Set(rows.map((r: any) => r.id).filter((v: any) => v != null));
                const gapNorm = gapCold.rows
                  .filter((r: any) => r.id == null || !mergedIds.has(r.id))
                  .map((r: any) => ({
                    id: r.id,
                    timestamp: r.timestamp,
                    tenantId: r.tenant_id ?? r.tenantId,
                    source: r.source,
                    level: r.level,
                    category: r.category,
                    sourceIp: r.source_ip ?? r.sourceIp,
                    destinationIp: r.destination_ip ?? r.destinationIp,
                    user: r.user,
                    action: r.action,
                    protocol: r.protocol,
                    port: r.port,
                    threatScore: r.threat_score ?? r.threatScore,
                    message: r.message,
                    iocs: r.iocs,
                    storageTier: r.storage_tier ?? r.storageTier ?? "cold",
                  }));
                const gapFiltered = filterTierRows(gapNorm, tierResidualFilters);
                if (gapFiltered.length > 0) {
                  rows = sliceTierSelection(sortMergedTierRows(rows.concat(gapFiltered)), tierMergeNeed);
                  totalCount += gapFiltered.length;
                  (fanoutMeta as any) = {
                    ...(fanoutMeta as any),
                    coldRows: gapFiltered.length,
                    coldFilesScanned: gapCold.filesScanned,
                    coldBytesRead: gapCold.bytesRead,
                    coldMs: gapCold.ms,
                  };
                  // Same rule as above: a tier that errored did not contribute,
                  // and the cold gap-fill must not quietly re-add it to the list.
                  queryPlan.tiers = chError
                    ? ["hot_warm", "cold_parquet"]
                    : ["hot_warm", "clickhouse", "cold_parquet"];
                  queryPlan.perTier.push({ tier: "cold_parquet", rows: gapFiltered.length,
                    ...(gapCold.remoteFilesFetched ? { remoteFilesFetched: gapCold.remoteFilesFetched } : {}),
                    ...(gapCold.remoteFilesFailed ? { remoteFilesFailed: gapCold.remoteFilesFailed } : {}),
                    ...(gapCold.filesFailed ? { filesFailed: gapCold.filesFailed } : {}),
                    ...(gapCold.filesTruncated ? { filesTruncated: true, filesTruncatedCount: gapCold.filesTruncatedCount ?? 0 } : {}) });
                  queryPlan.reason += `; +cold tier for the (${CH_RAW_TTL_DAYS}d, retention] window CH's TTL no longer covers`;
                }
                // A failed/truncated cold read means the cold contribution may be
                // INCOMPLETE — say so in the plan instead of presenting a partial
                // answer as a complete one (runs outside the rows>0 gate: a fully
                // failed/dropped read yields zero rows and still must be surfaced).
                // Same causes, same phrasing as the CH-off cold-only path below.
                queryPlan.reason += buildColdWarnings(gapCold);
              } catch (gapErr) {
                log.warn(`cold-tier gap-fill after CH fan-out failed: ${String(gapErr)}`);
              }
            }
          } else if (_fanoutNeedsTenant) {
            queryPlan = {
              tiers: ["hot_warm"],
              reason: (isLongRange
                ? `time range crosses the ${fanoutBoundaryDays}d warm-retention boundary`
                : `EXQL_CH_PRIMARY=on`)
                + `, but this is a CROSS-TENANT query and the ClickHouse fan-out requires a tenant id`
                + ` — these results cover only what Postgres still retains. Re-run scoped to a tenant for the full range.`,
              perTier: [{ tier: "hot_warm", rows: rows.length }],
              degraded: [{ tier: "clickhouse", error: "cross-tenant query (no tenant id): the ClickHouse fan-out is tenant-scoped and was skipped" }],
              incomplete: true,
            };
          } else if (rowsAreRawLogRows && isLongRange && tenantId && coldOnlyWanted > 0) {
            // Cold-tier (Parquet / gzip-NDJSON) fan-out for long-range queries
            // when ClickHouse isn't available. Skipped when PG already filled the
            // page (remaining ≤ 0): searchColdTier floors a 0 limit up to 1, so the
            // old code did a needless cold scan that returned 1 row (dropped by the
            // slice) yet still bumped totalCount by 1. (In `tail` mode the page-full
            // test doesn't apply — the cold tier holds the OLDEST rows, the ones a
            // tail selects — so it asks for the full N; see coldGapWanted above.)
            // Reads from log_object_references
            // with file-level skipping by tenant + time-range, then streams
            // each file through the format-appropriate decoder.
            try {
              const { searchColdTier } = await import("./coldTierQuery");
              const levelFilter = parsed.filters.find(f => f.field === "level" && f.operator === "=")?.value;
              const sourceFilter = parsed.filters.find(f => f.field === "source" && f.operator === "=")?.value;
              const sourceIpFilter = _ipEitherPair ? undefined : parsed.filters.find(f => f.field === "sourceIp" && f.operator === "=")?.value;
              // Same missing push-down as the gap-fill above; same suppression rule.
              const destIpFilter = _ipEitherPair ? undefined : parsed.filters.find(f => f.field === "destinationIp" && f.operator === "=")?.value;
              const categoryFilter = parsed.filters.find(f => f.field === "category" && f.operator === "=")?.value;
              const searchFilter = parsed.filters.find(f => f.field === "message" && f.operator === "contains")?.value
                ?? parsed.pipes.find(p => p.type === "search")?.args?.term as string | undefined;

              const cold = await searchColdTier({
                tenantId,
                startTime: since,
                endTime: parsed.timeRange?.end ?? null,
                limit: coldOnlyWanted,
                order: coldFetchOrder,
                textContains: searchFilter as string | undefined,
                filters: {
                  level: levelFilter as string | undefined,
                  source: sourceFilter as string | undefined,
                  source_ip: sourceIpFilter as string | undefined,
                  destination_ip: destIpFilter as string | undefined,
                  category: categoryFilter as string | undefined,
                },
              });

              // Normalize snake_case → camelCase so the front-end sees a
              // uniform row shape regardless of which decoder served the row.
              const normalized = cold.rows.map((r: any) => ({
                id: r.id,
                timestamp: r.timestamp,
                tenantId: r.tenant_id ?? r.tenantId,
                source: r.source,
                level: r.level,
                category: r.category,
                sourceIp: r.source_ip ?? r.sourceIp,
                destinationIp: r.destination_ip ?? r.destinationIp,
                user: r.user,
                action: r.action,
                protocol: r.protocol,
                port: r.port,
                threatScore: r.threat_score ?? r.threatScore,
                message: r.message,
                iocs: r.iocs,
                storageTier: r.storage_tier ?? r.storageTier ?? "cold",
              }));
              // Re-apply non-pushed-down filters (action/port/user/protocol/…) in
              // memory — the cold reader only received level/source/source_ip/category/
              // search, so without this a long-range `action:denied` merged in every
              // cold row regardless of the filter and inflated totalCount.
              const coldFiltered = filterTierRows(normalized, tierResidualFilters);
              // Dedup cold rows against the PG (hot/warm) rows already in `rows`.
              // searchColdTier scans ALL tiers in log_object_references, so during/
              // after a warm→cold transition a row can exist in BOTH Postgres (still
              // hot/warm) and a cold object whose [min,max] window overlaps the PG
              // window — concatenating without dedup returned the same event twice
              // and inflated totalCount. Mirror the ClickHouse branch's mergedIds guard.
              const pgIds = new Set(rows.map((r: any) => r.id).filter((v: any) => v != null));
              const coldDeduped = coldFiltered.filter((r: any) => r.id == null || !pgIds.has(r.id));
              // concat instead of spread — see fanout merge above for rationale.
              rows = sliceTierSelection(sortMergedTierRows(rows.concat(coldDeduped)), tierMergeNeed);
              totalCount += coldDeduped.length;
              // Per-tier counts must reflect what SURVIVED the merge slice, not the
              // pre-merge fetch sizes: computing "pg = rows.length - coldDeduped.length"
              // after `rows` was replaced by the sliced pool went negative/wrong
              // whenever the slice dropped cold rows (e.g. tail mode with a full pool).
              const coldKept = rows.reduce((n: number, r: any) => n + ((r.id == null || !pgIds.has(r.id)) ? 1 : 0), 0);
              const pgKept = rows.length - coldKept;
              fanoutMeta = {
                enabled: true,
                pgRows: pgKept,
                chRows: coldKept, // surfaces under the same UI counter
                coldRows: coldKept,
                coldFilesScanned: cold.filesScanned,
                coldBytesRead: cold.bytesRead,
                coldMs: cold.ms,
              } as any;
              const filesPruned = Math.max(0, cold.filesEligible - cold.filesScanned);
              const remoteWarn = buildColdWarnings(cold);
              queryPlan = {
                tiers: ["hot_warm", "cold_parquet"],
                reason: `time range crosses the ${fanoutBoundaryDays}d warm-retention boundary; ClickHouse off — using Parquet cold tier${filesPruned ? ` (${filesPruned} files pruned via column_stats/bloom)` : ""}${remoteWarn}`,
                perTier: [
                  { tier: "hot_warm", rows: pgKept },
                  { tier: "cold_parquet", rows: coldKept, ms: cold.ms, filesScanned: cold.filesScanned, filesPruned, bytesRead: cold.bytesRead,
                    ...(cold.remoteFilesFetched ? { remoteFilesFetched: cold.remoteFilesFetched } : {}),
                    ...(cold.remoteFilesFailed ? { remoteFilesFailed: cold.remoteFilesFailed } : {}),
                    ...(cold.filesFailed ? { filesFailed: cold.filesFailed } : {}),
                    ...(cold.filesTruncated ? { filesTruncated: true, filesTruncatedCount: cold.filesTruncatedCount ?? 0 } : {}) },
                ],
              };
            } catch (err: any) {
              log.warn(`cold-tier fan-out failed: ${err?.message ?? String(err)}`);
            }
          }

          // ── Global page slice (audit F-004) ──────────────────────────────────
          // When the page-window re-fetch ran, `rows` holds the merged
          // [0, offset+limit) window across every consulted tier in display order —
          // slice the requested page out of it HERE, before the head/tail chain
          // below (a `head N` slice(0,N) would otherwise reselect page 1). This
          // runs regardless of how many tiers contributed: the re-fetch replaced
          // the PG offset window, so the slice is what restores the caller's page.
          if (tierGlobalPageActive) {
            rows = rows.slice(pageOffset, pageOffset + requestedLimit);
            if (queryPlan) {
              queryPlan.reason += `; global page window [${pageOffset}, ${pageOffset + requestedLimit}) merged across tiers before slicing`;
              if (requestedLimit + pageOffset > TIER_PAGE_CAP) {
                queryPlan.reason += `; WARNING: page depth exceeds the ${TIER_PAGE_CAP}-row cross-tier paging cap — rows beyond it are not reachable by offset; narrow the time range instead`;
              }
            }
          } else if (offset > 0 && tailOnlyPlain && (useFanout || willConsultCold) && queryPlan) {
            // tail-mode offset paging stays PG-local (the UI pages head-mode);
            // say so instead of implying tier-global correctness.
            queryPlan.reason += `; NOTE: offset paging combined with tail is applied per-tier (PG-local), not globally across tiers`;
          }

          // Apply the head/tail pipe chain in pipe order (supports chaining:
          // `| head 50 | tail 20`), AFTER any tier merge so the chain operates on
          // the merged, display-ordered pool. The merge slices bounded the pool to
          // the FIRST pipe's N from the correct end (head-side or tail-side), so
          // re-applying that first pipe here is a no-op and the remaining pipes
          // select within the correct region. Single-pipe head/tail results are
          // byte-identical to the pre-move behavior on both the fan-out and
          // no-fanout paths (nothing between the old and new site mutates rows).
          for (const pipe of parsed.pipes) {
            if (pipe.type === "head") rows = rows.slice(0, pipe.args.n);
            else if (pipe.type === "tail") rows = pipe.args.n > 0 ? rows.slice(-pipe.args.n) : [];
          }

          // A long-range query whose rows were transformed (aggregated, deduped,
          // enriched, …) got NO historical-tier read — the plan must say so, or
          // a 60-day `stats` result quietly covers only the warm week.
          if (!queryPlan && !rowsAreRawLogRows && isLongRange) {
            queryPlan = {
              tiers: ["hot_warm"],
              reason: `time range crosses the ${fanoutBoundaryDays}d warm-retention boundary, but post-processing pipes (stats/dedup/transaction/ioclookup/eval-where/…) limit this query to the hot/warm tier — historical-tier rows cannot be merged into a transformed result; results may be incomplete for the older window`,
              perTier: [{ tier: "hot_warm", rows: rows.length }],
            };
          }

          // No-fanout case: only hot/warm Postgres was queried. Still
          // useful to surface so the UI can show "hot_warm only — no
          // historical tier inspected" instead of an empty plan.
          if (!queryPlan) {
            queryPlan = {
              tiers: ["hot_warm"],
              reason: since
                ? `time range within the ${fanoutBoundaryDays}d warm-retention boundary — no long-range fanout needed`
                : "no time range — defaulted to hot/warm only",
              perTier: [{ tier: "hot_warm", rows: rows.length }],
            };
          }
        }
        break;
      }

      // ── ALERTS ───────────────────────────────────────────────────────────
      case "alerts": {
        const conditions: any[] = tenantId ? [eq(alerts.tenantId, tenantId)] : [];
        if (parsed.timeRange?.start) conditions.push(gte(alerts.createdAt, parsed.timeRange.start));
        if (parsed.timeRange?.end)   conditions.push(lte(alerts.createdAt, parsed.timeRange.end));
        // The `ip:X` shortcut pushes sourceIp=X AND destinationIp=X with the SAME
        // value, meaning "X is source OR destination". Mirror the securityLogs
        // handling: OR the pair. AND'ing them would require an alert whose source
        // AND destination both equal X — essentially never true.
        {
          const ipF = parsed.filters.filter(f => f.field === "sourceIp" || f.field === "destinationIp");
          const rest = parsed.filters.filter(f => f.field !== "sourceIp" && f.field !== "destinationIp");
          if (ipF.length >= 2 && ipF[0].value === ipF[1].value) {
            conditions.push(or(buildAlertCondition(ipF[0]), buildAlertCondition(ipF[1])));
          } else {
            for (const f of ipF) conditions.push(buildAlertCondition(f));
          }
          for (const f of rest) conditions.push(buildAlertCondition(f));
        }
        for (const p of parsed.pipes) {
          if (p.type === "where") conditions.push(buildAlertCondition(p.args as Filter));
          else if (p.type === "where_or") {
            const orGroups = (p.args.orGroups as Filter[][]);
            const ors = orGroups.map(group => {
              const andConds = group.map(f => buildAlertCondition(f));
              return andConds.length === 1 ? andConds[0] : and(...andConds);
            });
            if (ors.length > 0) conditions.push(ors.length === 1 ? ors[0] : or(...ors));
          }
        }
        const where = and(...conditions);
        const aggPipe = parsed.pipes.find(p => p.type === "count" || p.type === "top" || p.type === "rare" || p.type === "stats");
        if (aggPipe) return await executeAggregation(query, tenantId, alerts, where, aggPipe, t0, parsed.pipes);
        const sortPipe = parsed.pipes.find(p => p.type === "sort" || p.type === "timeline");
        const headPipe = parsed.pipes.find(p => p.type === "head" || p.type === "tail");
        // Honor the sort FIELD, not just its direction. Previously the column was
        // hard-wired to createdAt, so `alerts | sort severity desc` returned the
        // NEWEST alerts, not the most severe — wrong subset AND wrong order.
        // Mirror OFFENSE_SORT; unknown fields fall back to createdAt.
        const ALERT_SORT: Record<string, any> = {
          severity: alerts.severity, status: alerts.status, category: alerts.category,
          threatScore: alerts.threatScore, confidenceScore: alerts.confidenceScore,
          duplicateCount: alerts.duplicateCount, createdAt: alerts.createdAt, updatedAt: alerts.updatedAt,
        };
        const alertSortCol = (sortPipe?.args.field && ALERT_SORT[sortPipe.args.field]) || alerts.createdAt;
        const orderCol = sortPipe?.args?.direction === "asc" ? asc(alertSortCol) : desc(alertSortCol);
        const [alertsCnt, alertsRows] = await Promise.all([
          db.select({ count: sql<number>`count(*)::int` }).from(alerts).where(where),
          // Stable tiebreaker (id) + offset: `offset` was ignored on this source,
          // so page 2 (offset=200) re-returned the same first 200 rows as page 1.
          db.select().from(alerts).where(where).orderBy(orderCol, desc(alerts.id)).limit(Math.min(headPipe?.args.n || 200, 500)).offset(Math.max(0, offset)),
        ]);
        totalCount = alertsCnt[0]?.count || 0;
        rows = alertsRows;
        rows = _applyPP(rows, parsed.pipes);
        break;
      }

      // ── OFFENSES ─────────────────────────────────────────────────────────
      case "offenses": {
        const conditions: any[] = tenantId ? [eq(offenses.tenantId, tenantId)] : [];
        if (parsed.timeRange?.start) conditions.push(gte(offenses.createdAt, parsed.timeRange.start));
        if (parsed.timeRange?.end)   conditions.push(lte(offenses.createdAt, parsed.timeRange.end));

        // The offenses table has NO inline source_ip/destination_ip column (its
        // IPs live in the joined offense_artifacts). The generic buildCondition()
        // would emit `"sourceIp" = …` → Postgres "column does not exist" → 500 for
        // the OR form, while the manual loop below simply dropped them (silently
        // unfiltered → every offense returned). Best-effort: match the IP against
        // the offense description/title text (where detectors record it) rather
        // than crashing or ignoring the filter.
        const buildOffenseFieldCond = (f: Filter): any => {
          if (f.field === "sourceIp" || f.field === "destinationIp") {
            return isNegLike(f.operator)
              ? and(sourceLike(offenses.title, f.value, f.operator), sourceLike(offenses.description, f.value, f.operator))
              : or(sourceLike(offenses.title, f.value, "contains"), sourceLike(offenses.description, f.value, "contains"));
          }
          return buildCondition(offenses, f);
        };

        for (const p of parsed.pipes) {
          if (p.type === "where_or") {
            const orGroups = (p.args.orGroups as Filter[][]);
            const ors = orGroups.map(group => {
              const andConds = group.map(f => buildOffenseFieldCond(f));
              return andConds.length === 1 ? andConds[0] : and(...andConds);
            });
            if (ors.length > 0) conditions.push(ors.length === 1 ? ors[0] : or(...ors));
          }
        }

        const allFilters = [
          ...parsed.filters,
          ...parsed.pipes.filter(p => p.type === "where").map(p => p.args as Filter),
        ];
        // `ip:X` pushes sourceIp=X AND destinationIp=X (same value → "source OR
        // dest"); OR the pair rather than AND (mirrors the alerts/securityLogs path).
        const offIpF = allFilters.filter(f => f.field === "sourceIp" || f.field === "destinationIp");
        const offRest = allFilters.filter(f => f.field !== "sourceIp" && f.field !== "destinationIp");
        if (offIpF.length >= 2 && offIpF[0].value === offIpF[1].value) {
          conditions.push(or(buildOffenseFieldCond(offIpF[0]), buildOffenseFieldCond(offIpF[1])));
        } else {
          for (const f of offIpF) conditions.push(buildOffenseFieldCond(f));
        }
        for (const f of offRest) {
          const op = f.operator;
          if (f.field === "severity") {
            // Ordered severity comparison ranks within the offense severity domain;
            // otherwise honor in/not_in and NULL-inclusive `!=` (was a bare eq()
            // that returned only the exact value and ignored negation entirely).
            const toks = ORDERED_OPS.has(op)
              ? severityTokensFor(op, f.value, ["informational", "low", "medium", "high", "critical"])
              : null;
            if (toks) conditions.push(toks.length ? sourceInList(offenses.severity, toks, "in") : sql`1=0`);
            else if (op === "in" || op === "not_in") conditions.push(sourceInList(offenses.severity, f.value.split(","), op));
            else conditions.push(sourceEq(offenses.severity, f.value, op));
          }
          else if (f.field === "status") {
            if (op === "in" || op === "not_in") conditions.push(sourceInList(offenses.status, f.value.split(","), op));
            else conditions.push(sourceEq(offenses.status, f.value, op));
          }
          else if (f.field === "source") conditions.push(sourceLike(offenses.source, f.value, op));
          else if (f.field === "category") conditions.push(sourceLike(offenses.category, f.value, op));
          else if (f.field === "title")  conditions.push(sourceLike(offenses.title, f.value, op));
          else if (f.field === "assignedTo") conditions.push(sourceLike(offenses.assignedTo, f.value, op));
          else if (f.field === "message") conditions.push(isNegLike(op)
            ? and(sourceLike(offenses.title, f.value, op), sourceLike(offenses.description, f.value, op))
            : or(sourceLike(offenses.title, f.value, "contains"), sourceLike(offenses.description, f.value, "contains")));
          else if (f.field === "riskScore") {
            const val = parseFloat(f.value);
            if (!isNaN(val)) {
              if (f.operator === ">")  conditions.push(sql`${offenses.riskScore} > ${val}`);
              else if (f.operator === "<")  conditions.push(sql`${offenses.riskScore} < ${val}`);
              else if (f.operator === ">=") conditions.push(sql`${offenses.riskScore} >= ${val}`);
              else if (f.operator === "<=") conditions.push(sql`${offenses.riskScore} <= ${val}`);
              else conditions.push(eq(offenses.riskScore, val));
            }
          }
        }

        const where = and(...conditions);
        const aggPipe = parsed.pipes.find(p => p.type === "count" || p.type === "top" || p.type === "rare" || p.type === "stats");
        if (aggPipe) return await executeAggregation(query, tenantId, offenses, where, aggPipe, t0, parsed.pipes);

        const OFFENSE_SORT: Record<string, any> = {
          severity: offenses.severity, status: offenses.status, source: offenses.source,
          category: offenses.category, title: offenses.title,
          riskScore: offenses.riskScore, createdAt: offenses.createdAt,
        };
        const sortPipe = parsed.pipes.find(p => p.type === "sort" || p.type === "timeline");
        const sortColRef = (sortPipe?.args.field && OFFENSE_SORT[sortPipe.args.field]) || offenses.createdAt;
        const orderCol = sortPipe?.type === "timeline" ? desc(offenses.createdAt) :
          sortPipe?.args.direction === "asc" ? asc(sortColRef) : desc(sortColRef);
        const headPipe = parsed.pipes.find(p => p.type === "head" || p.type === "tail");
        const [offensesCnt, offensesRows] = await Promise.all([
          db.select({ count: sql<number>`count(*)::int` }).from(offenses).where(where),
          db.select().from(offenses).where(where).orderBy(orderCol, desc(offenses.id)).limit(Math.min(headPipe?.args.n || 200, 500)).offset(Math.max(0, offset)),
        ]);
        totalCount = offensesCnt[0]?.count || 0;
        rows = offensesRows;
        rows = _applyPP(rows, parsed.pipes);
        break;
      }

      // ── UEBA ANOMALIES ────────────────────────────────────────────────────
      case "anomalies": {
        const conditions: any[] = tenantId ? [eq(uebaAnomalies.tenantId, tenantId)] : [];
        if (parsed.timeRange?.start) conditions.push(gte(uebaAnomalies.detectedAt, parsed.timeRange.start));
        if (parsed.timeRange?.end)   conditions.push(lte(uebaAnomalies.detectedAt, parsed.timeRange.end));
        // EXQL-BLADE-001: a field this executor cannot compile must be a
        // structured error, never silently dropped — mirrors the `iocs`
        // allowlist (FOCUSED-SEARCH-007). The engine's own documented example
        // `blade:anomalies | where anomalyType contains login` used to return
        // every anomaly: the parser emits field "anomalyType", but this loop
        // only ever checked "type".
        for (const f of collectQueryFilters(parsed)) {
          if (!ANOMALIES_WHERE_FIELDS.has(f.field)) {
            const supported = ["severity", "sourceIp", "status", "username", "message", "type", "anomalyType"];
            throw new ExQLUnsupportedFieldError(
              `Unsupported field "${f.field}" for the anomalies source. Supported fields: ${supported.join(", ")}.`,
              "anomalies", supported);
          }
        }
        const compileAnomaliesFilter = (f: Filter): any => {
          if (f.field === "severity") return eq(uebaAnomalies.severity, f.value);
          if (f.field === "sourceIp") return eq(uebaAnomalies.sourceIp, f.value);
          if (f.field === "status")   return eq(uebaAnomalies.status, f.value as any);
          if (f.field === "username" || f.field === "entity" || f.field === "user") {
            return sql`EXISTS (SELECT 1 FROM ueba_user_profiles p WHERE p.id = ${uebaAnomalies.userProfileId} AND p.username ILIKE ${"%" + escapeLike(f.value) + "%"})`;
          }
          if (f.field === "message") return ilike(uebaAnomalies.description, `%${escapeLike(f.value)}%`);
          return ilike(uebaAnomalies.anomalyType, `%${escapeLike(f.value)}%`); // type | anomalyType
        };
        for (const f of [...parsed.filters, ...parsed.pipes.filter(p => p.type === "where").map(p => p.args as Filter)]) {
          conditions.push(compileAnomaliesFilter(f));
        }
        applyWhereOrWith(parsed.pipes, compileAnomaliesFilter, conditions);
        const where = and(...conditions);
        const aggPipe = parsed.pipes.find(p => p.type === "count" || p.type === "top" || p.type === "rare" || p.type === "stats");
        if (aggPipe) return await executeAggregation(query, tenantId, uebaAnomalies, where, aggPipe, t0, parsed.pipes);
        const headPipe = parsed.pipes.find(p => p.type === "head" || p.type === "tail");
        const [anomaliesCnt, anomaliesRows] = await Promise.all([
          db.select({ count: sql<number>`count(*)::int` }).from(uebaAnomalies).where(where),
          db.select().from(uebaAnomalies).where(where).orderBy(desc(uebaAnomalies.detectedAt), desc(uebaAnomalies.id)).limit(Math.min(headPipe?.args.n || 200, 500)).offset(Math.max(0, offset)),
        ]);
        totalCount = anomaliesCnt[0]?.count || 0;
        rows = anomaliesRows;
        rows = _applyPP(rows, parsed.pipes);
        break;
      }

      // ── UEBA PROFILES ─────────────────────────────────────────────────────
      case "profiles": {
        const conditions: any[] = tenantId ? [eq(uebaUserProfiles.tenantId, tenantId)] : [];
        // EXQL-BLADE-001: fail closed on a field this executor cannot
        // compile, same as `iocs`/`anomalies` — a silently-dropped filter
        // reads as "everything matched" to an analyst.
        for (const f of collectQueryFilters(parsed)) {
          if (!PROFILES_WHERE_FIELDS.has(f.field)) {
            const supported = ["username", "message", "riskLevel", "department", "riskScore"];
            throw new ExQLUnsupportedFieldError(
              `Unsupported field "${f.field}" for the profiles source. Supported fields: ${supported.join(", ")}.`,
              "profiles", supported);
          }
        }
        const compileProfilesFilter = (f: Filter): any => {
          if (f.field === "username" || f.field === "user" || f.field === "entity" || f.field === "message") {
            return ilike(uebaUserProfiles.username, `%${escapeLike(f.value)}%`);
          }
          if (f.field === "severity" || f.field === "riskLevel") return eq(uebaUserProfiles.riskLevel, f.value);
          if (f.field === "department") return ilike(uebaUserProfiles.department, `%${escapeLike(f.value)}%`);
          if (f.field === "riskScore") {
            const val = parseFloat(f.value);
            if (isNaN(val)) return undefined;
            if (f.operator === ">")  return sql`${uebaUserProfiles.riskScore} > ${val}`;
            if (f.operator === ">=") return sql`${uebaUserProfiles.riskScore} >= ${val}`;
            if (f.operator === "<")  return sql`${uebaUserProfiles.riskScore} < ${val}`;
            if (f.operator === "<=") return sql`${uebaUserProfiles.riskScore} <= ${val}`;
            return eq(uebaUserProfiles.riskScore, val);
          }
          return undefined;
        };
        for (const f of [...parsed.filters, ...parsed.pipes.filter(p => p.type === "where").map(p => p.args as Filter)]) {
          const c = compileProfilesFilter(f);
          if (c) conditions.push(c);
        }
        applyWhereOrWith(parsed.pipes, compileProfilesFilter, conditions);
        const sortPipe = parsed.pipes.find(p => p.type === "sort" || p.type === "timeline");
        const headPipe = parsed.pipes.find(p => p.type === "head" || p.type === "tail");
        const orderCol = sortPipe?.args?.direction === "asc" ? asc(uebaUserProfiles.riskScore) : desc(uebaUserProfiles.riskScore);
        const profilesWhere = and(...conditions);
        // Real count(*) for the total — was `rows.length` (post-LIMIT), so any
        // tenant with more than a page of profiles reported a truncated total,
        // breaking pagination. Mirrors the anomalies/offenses/iocs branches.
        const [profilesCnt, profilesRows] = await Promise.all([
          db.select({ count: sql<number>`count(*)::int` }).from(uebaUserProfiles).where(profilesWhere),
          db.select().from(uebaUserProfiles).where(profilesWhere).orderBy(orderCol, desc(uebaUserProfiles.id)).limit(Math.min(headPipe?.args.n || 200, 500)).offset(Math.max(0, offset)),
        ]);
        totalCount = profilesCnt[0]?.count || 0;
        rows = profilesRows;
        rows = _applyPP(rows, parsed.pipes);
        break;
      }

      // ── IOCs ──────────────────────────────────────────────────────────────
      case "iocs": {
        const conditions: any[] = tenantId ? [eq(iocEntries.tenantId, tenantId)] : [];
        // FOCUSED-SEARCH-007 (v74 external validation): a filter this executor
        // cannot compile must be a structured error, never silently dropped.
        // `iocs tag:NO-SUCH-TAG | head 50` used to fall through every branch
        // below, execute with the tenant condition alone, and hand the analyst
        // the ENTIRE tenant IOC corpus (15,748 rows in the reproduction) with
        // a low-risk summary — a hunt for a missing indicator reads as
        // "everything matched". The allowlist mirrors exactly the branches in
        // the loop below; extending IOC filtering means adding to both.
        for (const f of collectQueryFilters(parsed)) {
          if (!IOC_WHERE_FIELDS.has(f.field)) {
            // The parser's tag:/cat: shortcuts resolve to `category`, which
            // IOC entries do not carry — name the shortcut so the analyst
            // recognizes what they typed.
            const typedAs = f.field === "category" ? `"tag"/"category"` : `"${f.field}"`;
            const supported = ["value", "type", "severity", "source", "isActive", "confidence"];
            throw new ExQLUnsupportedFieldError(
              `Unsupported field ${typedAs} for the iocs source. Supported fields: ${supported.join(", ")}.`,
              "iocs", supported);
          }
        }
        const compileIocFilter = (f: Filter): any => {
          if (f.field === "message" || f.field === "value") return ilike(iocEntries.value, `%${escapeLike(f.value)}%`);
          if (f.field === "type")   return eq(iocEntries.type, f.value as any);
          if (f.field === "severity" || f.field === "threatLevel") return eq(iocEntries.threatLevel, f.value as any);
          if (f.field === "source") return ilike(iocEntries.source, `%${escapeLike(f.value)}%`);
          if (f.field === "isActive") return eq(iocEntries.isActive, f.value === "true" || f.value === "1");
          if (f.field === "confidence") {
            const val = parseInt(f.value);
            if (isNaN(val)) return undefined;
            if (f.operator === ">")  return sql`${iocEntries.confidence} > ${val}`;
            if (f.operator === ">=") return sql`${iocEntries.confidence} >= ${val}`;
            if (f.operator === "<")  return sql`${iocEntries.confidence} < ${val}`;
            if (f.operator === "<=") return sql`${iocEntries.confidence} <= ${val}`;
            return eq(iocEntries.confidence, val);
          }
          return undefined;
        };
        for (const f of [...parsed.filters, ...parsed.pipes.filter(p => p.type === "where").map(p => p.args as Filter)]) {
          const c = compileIocFilter(f);
          if (c) conditions.push(c);
        }
        applyWhereOrWith(parsed.pipes, compileIocFilter, conditions);
        const where = and(...conditions);
        const aggPipe = parsed.pipes.find(p => p.type === "count" || p.type === "top" || p.type === "rare" || p.type === "stats");
        if (aggPipe) return await executeAggregation(query, tenantId, iocEntries, where, aggPipe, t0, parsed.pipes);
        const headPipe = parsed.pipes.find(p => p.type === "head" || p.type === "tail");
        const sortPipe = parsed.pipes.find(p => p.type === "sort");
        const orderCol = sortPipe?.args?.direction === "asc" ? asc(iocEntries.createdAt) : desc(iocEntries.createdAt);
        const [iocsCnt, iocsRows] = await Promise.all([
          db.select({ count: sql<number>`count(*)::int` }).from(iocEntries).where(where),
          db.select().from(iocEntries).where(where).orderBy(orderCol, desc(iocEntries.id)).limit(Math.min(headPipe?.args.n || 200, 500)).offset(Math.max(0, offset)),
        ]);
        totalCount = iocsCnt[0]?.count || 0;
        rows = iocsRows;
        rows = _applyPP(rows, parsed.pipes);
        break;
      }

      // ── ASSETS ────────────────────────────────────────────────────────────
      case "assets": {
        const conditions: any[] = tenantId ? [eq(networkAssets.tenantId, tenantId)] : [];
        // EXQL-BLADE-001: fail closed on an unmapped field, same as `iocs`.
        // `macAddress` is a declared ExQL field (ALLOWED_EXQL_FIELDS) that
        // this loop never checked — `assets | where macAddress = "..."` used
        // to silently return the full asset list.
        for (const f of collectQueryFilters(parsed)) {
          if (!ASSETS_WHERE_FIELDS.has(f.field)) {
            const supported = ["name", "hostname", "ipAddress", "macAddress", "status", "assetType", "criticality", "department", "owner", "operatingSystem"];
            throw new ExQLUnsupportedFieldError(
              `Unsupported field "${f.field}" for the assets source. Supported fields: ${supported.join(", ")}.`,
              "assets", supported);
          }
        }
        const compileAssetsFilter = (f: Filter): any => {
          if (f.field === "message" || f.field === "name")   return ilike(networkAssets.name, `%${escapeLike(f.value)}%`);
          if (f.field === "hostname")   return ilike(networkAssets.hostname, `%${escapeLike(f.value)}%`);
          if (f.field === "sourceIp" || f.field === "ipAddress") return eq(networkAssets.ipAddress, f.value);
          if (f.field === "status")     return eq(networkAssets.status, f.value);
          if (f.field === "type" || f.field === "assetType") return eq(networkAssets.assetType, f.value);
          if (f.field === "criticality") return eq(networkAssets.criticality, f.value);
          if (f.field === "department")  return ilike(networkAssets.department, `%${escapeLike(f.value)}%`);
          if (f.field === "owner")       return ilike(networkAssets.owner, `%${escapeLike(f.value)}%`);
          if (f.field === "operatingSystem" || f.field === "os") return ilike(networkAssets.operatingSystem, `%${escapeLike(f.value)}%`);
          return ilike(networkAssets.macAddress, `%${escapeLike(f.value)}%`); // macAddress
        };
        for (const f of [...parsed.filters, ...parsed.pipes.filter(p => p.type === "where").map(p => p.args as Filter)]) {
          conditions.push(compileAssetsFilter(f));
        }
        applyWhereOrWith(parsed.pipes, compileAssetsFilter, conditions);
        const where = and(...conditions);
        const aggPipe = parsed.pipes.find(p => p.type === "count" || p.type === "top" || p.type === "rare" || p.type === "stats");
        if (aggPipe) return await executeAggregation(query, tenantId, networkAssets, where, aggPipe, t0, parsed.pipes);
        const sortPipe = parsed.pipes.find(p => p.type === "sort" || p.type === "timeline");
        const headPipe = parsed.pipes.find(p => p.type === "head" || p.type === "tail");
        const ASSET_SORT: Record<string, any> = {
          name: networkAssets.name, status: networkAssets.status,
          criticality: networkAssets.criticality, lastSeen: networkAssets.lastSeen,
        };
        const sortColRef = (sortPipe?.args.field && ASSET_SORT[sortPipe.args.field]) || networkAssets.lastSeen;
        const orderCol = sortPipe?.args?.direction === "asc" ? asc(sortColRef) : desc(sortColRef);
        const assetsDataQuery = db.select({
          id: networkAssets.id, name: networkAssets.name, assetType: networkAssets.assetType,
          ipAddress: networkAssets.ipAddress, hostname: networkAssets.hostname,
          operatingSystem: networkAssets.operatingSystem, criticality: networkAssets.criticality,
          status: networkAssets.status, department: networkAssets.department,
          owner: networkAssets.owner, lastSeen: networkAssets.lastSeen,
          discoveredAt: networkAssets.discoveredAt,
        }).from(networkAssets).where(where).orderBy(orderCol, desc(networkAssets.id)).limit(Math.min(headPipe?.args.n || 200, 500)).offset(Math.max(0, offset));
        const [assetsCnt, assetsRows] = await Promise.all([
          db.select({ count: sql<number>`count(*)::int` }).from(networkAssets).where(where),
          assetsDataQuery,
        ]);
        totalCount = assetsCnt[0]?.count || 0;
        rows = assetsRows;
        rows = _applyPP(rows, parsed.pipes);
        break;
      }

      // ── CORRELATION RULES ─────────────────────────────────────────────────
      case "rules": {
        const conditions: any[] = tenantId ? [eq(correlationRules.tenantId, tenantId)] : [];
        // EXQL-BLADE-001: fail closed on an unmapped field, same as `iocs`.
        // `lastTriggered` is used in `table`/`sort` and in this engine's own
        // documented example `rules | where outputSeverity = critical | table
        // name,ruleType,triggerCount,lastTriggered`, but as a `where` field
        // it used to be silently dropped.
        for (const f of collectQueryFilters(parsed)) {
          if (!RULES_WHERE_FIELDS.has(f.field)) {
            const supported = ["name", "outputSeverity", "isEnabled", "ruleType", "category", "triggerCount", "lastTriggered"];
            throw new ExQLUnsupportedFieldError(
              `Unsupported field "${f.field}" for the rules source. Supported fields: ${supported.join(", ")}.`,
              "rules", supported);
          }
        }
        const compileRulesFilter = (f: Filter): any => {
          if (f.field === "message" || f.field === "name" || f.field === "title") return ilike(correlationRules.name, `%${escapeLike(f.value)}%`);
          if (f.field === "severity" || f.field === "outputSeverity") return eq(correlationRules.outputSeverity, f.value as any);
          if (f.field === "status" || f.field === "isEnabled") {
            return eq(correlationRules.isEnabled, f.value === "true" || f.value === "enabled" || f.value === "1");
          }
          if (f.field === "type" || f.field === "ruleType") return eq(correlationRules.ruleType, f.value as any);
          if (f.field === "category") return ilike(correlationRules.outputCategory, `%${escapeLike(f.value)}%`);
          if (f.field === "triggerCount") {
            const val = parseInt(f.value);
            if (isNaN(val)) return undefined;
            if (f.operator === ">")  return sql`${correlationRules.triggerCount} > ${val}`;
            if (f.operator === ">=") return sql`${correlationRules.triggerCount} >= ${val}`;
            return eq(correlationRules.triggerCount, val);
          }
          if (f.field === "lastTriggered") {
            if (f.operator === "is_null") return sql`${correlationRules.lastTriggered} IS NULL`;
            if (f.operator === "is_not_null") return sql`${correlationRules.lastTriggered} IS NOT NULL`;
            return undefined;
          }
          return undefined;
        };
        for (const f of [...parsed.filters, ...parsed.pipes.filter(p => p.type === "where").map(p => p.args as Filter)]) {
          const c = compileRulesFilter(f);
          if (c) conditions.push(c);
        }
        applyWhereOrWith(parsed.pipes, compileRulesFilter, conditions);
        const where = and(...conditions);
        const sortPipe = parsed.pipes.find(p => p.type === "sort" || p.type === "timeline");
        const headPipe = parsed.pipes.find(p => p.type === "head" || p.type === "tail");
        const inMemAggPipe = parsed.pipes.find(p => p.type === "stats" || p.type === "count" || p.type === "top" || p.type === "rare");
        const RULE_SORT: Record<string, any> = {
          triggerCount: correlationRules.triggerCount, name: correlationRules.name,
          outputSeverity: correlationRules.outputSeverity, lastTriggered: correlationRules.lastTriggered,
          createdAt: correlationRules.createdAt,
        };
        const sortColRef = (sortPipe?.args.field && RULE_SORT[sortPipe.args.field]) || correlationRules.triggerCount;
        const orderCol = sortPipe?.args?.direction === "asc" ? asc(sortColRef) : desc(sortColRef);
        const fetchLimit = inMemAggPipe ? 10000 : Math.min(headPipe?.args.n || 200, 500);
        const rulesDataQuery = db.select({
          id: correlationRules.id, name: correlationRules.name, ruleType: correlationRules.ruleType,
          outputSeverity: correlationRules.outputSeverity, isEnabled: correlationRules.isEnabled,
          triggerCount: correlationRules.triggerCount, lastTriggered: correlationRules.lastTriggered,
          falsePositiveCount: correlationRules.falsePositiveCount, createdAt: correlationRules.createdAt,
          outputCategory: correlationRules.outputCategory,
          category: correlationRules.outputCategory,
          severity: correlationRules.outputSeverity,
          type: correlationRules.ruleType,
        }).from(correlationRules).where(where).orderBy(orderCol, desc(correlationRules.id)).limit(fetchLimit).offset(inMemAggPipe ? 0 : Math.max(0, offset));
        const [rulesCnt, rulesRows] = await Promise.all([
          db.select({ count: sql<number>`count(*)::int` }).from(correlationRules).where(where),
          rulesDataQuery,
        ]);
        totalCount = rulesCnt[0]?.count || 0;
        rows = rulesRows;
        rows = _applyPP(rows, parsed.pipes);
        break;
      }

      // ── USERS (never expose credentials) ─────────────────────────────────
      case "users": {
        const conditions: any[] = tenantId ? [eq(users.tenantId, tenantId)] : [];
        // EXQL-BLADE-001: fail closed on an unmapped field, same as `iocs`.
        // `email` is a declared ExQL field (and a `table` column in this
        // engine's own documented user-inventory examples) that this loop
        // never checked as a `where` field — only the generic user/username/
        // message alias touched it — so `users | where email contains ...`
        // used to silently return every user.
        for (const f of collectQueryFilters(parsed)) {
          if (!USERS_WHERE_FIELDS.has(f.field)) {
            const supported = ["username", "email", "role", "status", "mfaEnabled"];
            throw new ExQLUnsupportedFieldError(
              `Unsupported field "${f.field}" for the users source. Supported fields: ${supported.join(", ")}.`,
              "users", supported);
          }
        }
        const compileUsersFilter = (f: Filter): any => {
          if (f.field === "user" || f.field === "username" || f.field === "message") {
            return or(
              ilike(users.email, `%${escapeLike(f.value)}%`),
              ilike(users.firstName, `%${escapeLike(f.value)}%`),
              ilike(users.lastName, `%${escapeLike(f.value)}%`),
            );
          }
          if (f.field === "email") return ilike(users.email, `%${escapeLike(f.value)}%`);
          if (f.field === "role" || f.field === "level") return eq(users.role, f.value);
          if (f.field === "status") {
            if (f.value === "locked") return sql`${users.lockedUntil} > now()`;
            if (f.value === "active") return sql`(${users.lockedUntil} IS NULL OR ${users.lockedUntil} <= now())`;
            return undefined;
          }
          if (f.field === "mfaEnabled") return eq(users.mfaEnabled, f.value === "true" || f.value === "1");
          return undefined;
        };
        for (const f of [...parsed.filters, ...parsed.pipes.filter(p => p.type === "where").map(p => p.args as Filter)]) {
          const c = compileUsersFilter(f);
          if (c) conditions.push(c);
        }
        applyWhereOrWith(parsed.pipes, compileUsersFilter, conditions);
        const headPipe = parsed.pipes.find(p => p.type === "head" || p.type === "tail");
        const sortPipe = parsed.pipes.find(p => p.type === "sort" || p.type === "timeline");
        const orderCol = sortPipe?.args?.direction === "asc" ? asc(users.lastLoginAt) : desc(users.lastLoginAt);
        const usersWhere = and(...conditions);
        // SECURITY: never return passwordHash, mfaSecret, backupCodes
        const [usersCnt, usersRows] = await Promise.all([
          db.select({ count: sql<number>`count(*)::int` }).from(users).where(usersWhere),
          db.select({
            id: users.id, email: users.email, firstName: users.firstName, lastName: users.lastName,
            role: users.role, mfaEnabled: users.mfaEnabled, lastLoginAt: users.lastLoginAt,
            loginAttempts: users.loginAttempts, createdAt: users.createdAt,
          }).from(users).where(usersWhere).orderBy(orderCol, desc(users.id)).limit(Math.min(headPipe?.args.n || 200, 500)).offset(Math.max(0, offset)),
        ]);
        totalCount = usersCnt[0]?.count || 0;
        rows = usersRows;
        rows = _applyPP(rows, parsed.pipes);
        break;
      }

      // ── SOAR PLAYBOOKS ────────────────────────────────────────────────────
      case "playbooks": {
        const conditions: any[] = tenantId ? [eq(soarPlaybooks.tenantId, tenantId)] : [];
        // EXQL-BLADE-001: fail closed on an unmapped field, same as `iocs`.
        // `failureCount` is this engine's own documented example —
        // `playbooks | where failureCount >= 5 | table
        // name,executionCount,successCount,failureCount` — and used to
        // silently return every playbook because this loop never checked it.
        for (const f of collectQueryFilters(parsed)) {
          if (!PLAYBOOKS_WHERE_FIELDS.has(f.field)) {
            const supported = ["name", "category", "isEnabled", "triggerType", "priority", "failureCount"];
            throw new ExQLUnsupportedFieldError(
              `Unsupported field "${f.field}" for the playbooks source. Supported fields: ${supported.join(", ")}.`,
              "playbooks", supported);
          }
        }
        const compilePlaybooksFilter = (f: Filter): any => {
          if (f.field === "message" || f.field === "name" || f.field === "title") return ilike(soarPlaybooks.name, `%${escapeLike(f.value)}%`);
          if (f.field === "category") return ilike(soarPlaybooks.category, `%${escapeLike(f.value)}%`);
          if (f.field === "status" || f.field === "isEnabled") {
            return eq(soarPlaybooks.isEnabled, f.value === "true" || f.value === "enabled" || f.value === "1");
          }
          if (f.field === "type" || f.field === "triggerType") return eq(soarPlaybooks.triggerType, f.value as any);
          if (f.field === "priority") {
            const val = parseInt(f.value);
            if (isNaN(val)) return undefined;
            if (f.operator === ">=") return sql`${soarPlaybooks.priority} >= ${val}`;
            if (f.operator === "<=") return sql`${soarPlaybooks.priority} <= ${val}`;
            return eq(soarPlaybooks.priority, val);
          }
          if (f.field === "failureCount") {
            const val = parseInt(f.value);
            if (isNaN(val)) return undefined;
            if (f.operator === ">")  return sql`${soarPlaybooks.failureCount} > ${val}`;
            if (f.operator === ">=") return sql`${soarPlaybooks.failureCount} >= ${val}`;
            if (f.operator === "<")  return sql`${soarPlaybooks.failureCount} < ${val}`;
            if (f.operator === "<=") return sql`${soarPlaybooks.failureCount} <= ${val}`;
            return eq(soarPlaybooks.failureCount, val);
          }
          return undefined;
        };
        for (const f of [...parsed.filters, ...parsed.pipes.filter(p => p.type === "where").map(p => p.args as Filter)]) {
          const c = compilePlaybooksFilter(f);
          if (c) conditions.push(c);
        }
        applyWhereOrWith(parsed.pipes, compilePlaybooksFilter, conditions);
        const [cnt] = await db.select({ count: sql<number>`count(*)::int` }).from(soarPlaybooks).where(and(...conditions));
        totalCount = cnt?.count || 0;
        const headPipe = parsed.pipes.find(p => p.type === "head" || p.type === "tail");
        const sortPipe = parsed.pipes.find(p => p.type === "sort" || p.type === "timeline");
        const PB_SORT: Record<string, any> = {
          name: soarPlaybooks.name, priority: soarPlaybooks.priority,
          executionCount: soarPlaybooks.executionCount, updatedAt: soarPlaybooks.updatedAt,
        };
        const sortColRef = (sortPipe?.args.field && PB_SORT[sortPipe.args.field]) || soarPlaybooks.updatedAt;
        const orderCol = sortPipe?.args?.direction === "asc" ? asc(sortColRef) : desc(sortColRef);
        rows = await db.select({
          id: soarPlaybooks.id, name: soarPlaybooks.name, category: soarPlaybooks.category,
          triggerType: soarPlaybooks.triggerType, isEnabled: soarPlaybooks.isEnabled,
          priority: soarPlaybooks.priority, executionCount: soarPlaybooks.executionCount,
          successCount: soarPlaybooks.successCount, failureCount: soarPlaybooks.failureCount,
          lastExecutedAt: soarPlaybooks.lastExecutedAt, updatedAt: soarPlaybooks.updatedAt,
        }).from(soarPlaybooks).where(and(...conditions)).orderBy(orderCol, desc(soarPlaybooks.id)).limit(Math.min(headPipe?.args.n || 200, 500)).offset(Math.max(0, offset));
        rows = _applyPP(rows, parsed.pipes);
        break;
      }

      // ── AGENTS ────────────────────────────────────────────────────────────
      case "agents": {
        const conditions: any[] = tenantId ? [eq(agents.tenantId, tenantId)] : [];
        // EXQL-BLADE-001: fail closed on an unmapped field, same as `iocs`.
        // `lastSeen` is this engine's own documented example — `agents |
        // where lastSeen is_null | table name,hostname,status` — and
        // `agentVersion` is a declared field selected by another documented
        // example; this loop used to silently drop both, returning every
        // agent instead of filtering.
        for (const f of collectQueryFilters(parsed)) {
          if (!AGENTS_WHERE_FIELDS.has(f.field)) {
            const supported = ["name", "hostname", "ipAddress", "status", "type", "lastSeen", "agentVersion"];
            throw new ExQLUnsupportedFieldError(
              `Unsupported field "${f.field}" for the agents source. Supported fields: ${supported.join(", ")}.`,
              "agents", supported);
          }
        }
        const compileAgentsFilter = (f: Filter): any => {
          if (f.field === "message" || f.field === "name") return ilike(agents.name, `%${escapeLike(f.value)}%`);
          if (f.field === "hostname")   return ilike(agents.hostname, `%${escapeLike(f.value)}%`);
          if (f.field === "sourceIp" || f.field === "ipAddress") return eq(agents.ipAddress, f.value);
          if (f.field === "status")     return eq(agents.status, f.value);
          if (f.field === "type")       return eq(agents.type, f.value);
          if (f.field === "lastSeen") {
            if (f.operator === "is_null") return sql`${agents.lastSeen} IS NULL`;
            if (f.operator === "is_not_null") return sql`${agents.lastSeen} IS NOT NULL`;
            return undefined;
          }
          if (f.field === "agentVersion") return ilike(agents.agentVersion, `%${escapeLike(f.value)}%`);
          return undefined;
        };
        for (const f of [...parsed.filters, ...parsed.pipes.filter(p => p.type === "where").map(p => p.args as Filter)]) {
          const c = compileAgentsFilter(f);
          if (c) conditions.push(c);
        }
        applyWhereOrWith(parsed.pipes, compileAgentsFilter, conditions);
        const [cnt] = await db.select({ count: sql<number>`count(*)::int` }).from(agents).where(and(...conditions));
        totalCount = cnt?.count || 0;
        const headPipe = parsed.pipes.find(p => p.type === "head" || p.type === "tail");
        const sortPipe = parsed.pipes.find(p => p.type === "sort" || p.type === "timeline");
        const orderCol = sortPipe?.args?.direction === "asc" ? asc(agents.lastSeen) : desc(agents.lastSeen);
        // SECURITY: never expose apiKey or apiKeyHash
        rows = await db.select({
          id: agents.id, name: agents.name, type: agents.type, description: agents.description,
          hostname: agents.hostname, ipAddress: agents.ipAddress, operatingSystem: agents.operatingSystem,
          agentVersion: agents.agentVersion, status: agents.status,
          lastSeen: agents.lastSeen, lastIpAddress: agents.lastIpAddress, createdAt: agents.createdAt,
        }).from(agents).where(and(...conditions)).orderBy(orderCol, desc(agents.id)).limit(Math.min(headPipe?.args.n || 200, 500)).offset(Math.max(0, offset));
        rows = _applyPP(rows, parsed.pipes);
        break;
      }

      case "tenants": {
        // Tenant query — scoped to the caller's own tenant unless _tenant_name filter present.
        // Analysts can query their own tenant; superadmins can search across all tenants.
        const conditions: any[] = [];
        // Tenant-id scope is UNCONDITIONAL for non-superadmins: a caller bound to a
        // tenant may only ever see their own tenant record. A _tenant_name filter is
        // additive (further narrows within scope) — it must never widen scope, or a
        // `tenant:<name>` ExQL shortcut becomes cross-tenant enumeration. Superadmins
        // (tenantId === null) are unscoped and may search across all tenants by name.
        if (tenantId) {
          conditions.push(eq(tenants.id, tenantId));
        }
        const tenantNameFilter = parsed.filters.find(f => f.field === "_tenant_name");
        if (tenantNameFilter) {
          conditions.push(ilike(tenants.name, `%${escapeLike(tenantNameFilter.value)}%`));
        }
        for (const f of parsed.filters.filter(f => f.field !== "_tenant_name")) {
          if (f.field === "name" || f.field === "message") conditions.push(ilike(tenants.name, `%${escapeLike(f.value)}%`));
          else if (f.field === "contactEmail" || f.field === "email") conditions.push(ilike(tenants.contactEmail, `%${escapeLike(f.value)}%`));
          else if (f.field === "alertThreshold") conditions.push(eq(tenants.alertThreshold, f.value));
        }
        const where = conditions.length > 0 ? and(...conditions) : undefined;
        const [cnt] = await db.select({ count: sql<number>`count(*)::int` }).from(tenants).where(where);
        totalCount = cnt?.count || 0;
        const headPipe = parsed.pipes.find(p => p.type === "head" || p.type === "tail");
        const sortPipe = parsed.pipes.find(p => p.type === "sort" || p.type === "timeline");
        const orderCol = sortPipe?.args?.direction === "asc" ? asc(tenants.createdAt) : desc(tenants.createdAt);
        rows = await db.select({
          id: tenants.id, name: tenants.name, contactEmail: tenants.contactEmail,
          alertThreshold: tenants.alertThreshold, emailEnabled: tenants.emailEnabled,
          autoOffenseThreshold: tenants.autoOffenseThreshold, createdAt: tenants.createdAt,
        }).from(tenants).where(where).orderBy(orderCol, desc(tenants.id)).limit(Math.min(headPipe?.args.n || 200, 500)).offset(Math.max(0, offset));
        rows = _applyPP(rows, parsed.pipes);
        break;
      }
    }

    const formatPipe = parsed.pipes.find(p => p.type === "format");
    // When the query touched custom fields (np.labels.*), surface a uniform
    // `customFields` column: ClickHouse-tier rows already carry the map (the
    // fan-out selects it on demand), but hot-tier PG rows hold the same data
    // nested in normalizedPayload.labels — so the column existed for some rows
    // of one result set and not others, and the fields the analyst filtered on
    // were invisible on the very rows the hot tier served. Projection only, no
    // filtering: the tiers have already applied the predicates.
    if (rows.length > 0 && [
      ...parsed.filters,
      ...parsed.pipes.filter(p => p.type === "where" || p.type === "where_or").map(p => p.args as any),
    ].some(f => typeof f?.field === "string" && f.field.startsWith("np.labels."))) {
      rows = rows.map((r: any) => (r && r.customFields == null && r.normalizedPayload?.labels && typeof r.normalizedPayload.labels === "object")
        ? { ...r, customFields: r.normalizedPayload.labels }
        : r);
    }
    // Union keys from first 50 rows to capture fields added by extract/rex/eval on non-matching rows
    const columns = rows.length > 0
      ? Array.from(new Set(rows.slice(0, 50).flatMap(r => Object.keys(r))))
      : [];
    const executionMs = Date.now() - t0;

    log.info("ExQL executed", {
      query: query.substring(0, 200), source: parsed.source,
      rows: rows.length, total: totalCount, ms: executionMs,
    });

    // V75-EXQL-003: a lossy display projection hid analytical fields — carry the
    // pre-projection aggregate so the caller's risk/summary never reads a
    // stripped row as an absence of severity.
    const _analysis = _analysisBasis ?? readAnalysisBasis(rows);

    const result: ExQLResult = {
      success: true, query, rows, totalCount, executionMs, columns,
      format: (formatPipe?.args.fmt ?? "table") as any,
      ...(_analysis ? { analysis: _analysis, projectionApplied: true } : {}),
      ...(fanoutMeta ? { fanout: fanoutMeta } : {}),
      ...(queryPlan ? { plan: queryPlan } : {}),
    };

    // Store in result cache for non-live sources (alerts, offenses, iocs, assets, rules, users)
    if (_CACHEABLE_SOURCES.has(parsed.source)) {
      _setResultCache(_resultCacheKey(query, tenantId, offset), result);
    }

    return result;

  } catch (err: any) {
    log.error(`ExQL error: ${err instanceof Error ? err.message : String(err)} | query=${query.substring(0, 200)}`, { stack: err instanceof Error ? err.stack : undefined });
    return {
      success: false, query, rows: [], totalCount: 0,
      executionMs: Date.now() - t0, columns: [],
      error: clientSafeExqlError(err),
      // A typed refusal keeps its detail so the caller can answer with a
      // machine-readable client error rather than re-parsing the message.
      ...(err instanceof ExQLUnsupportedFieldError
        ? { errorCode: err.code, errorSource: err.exqlSource, supportedFields: err.supportedFields }
        : {}),
      // A NOT form the grammar cannot express is a refusal too — answering it as
      // the positive query is the defect (V89-001), and a bare 500 would hide it.
      ...(err instanceof ExQLUnsupportedNegationError
        ? { errorCode: err.code, errorSource: err.exqlSource }
        : {}),
      // A reference set the tenant does not have (or no tenant to look in) is a
      // refusal that carries the sets that DO exist, on the same wire field the
      // unsupported-field refusal uses for its alternatives.
      ...(err instanceof ExQLReferenceSetError
        ? { errorCode: err.code, errorSource: err.exqlSource, supportedFields: err.availableSets }
        : {}),
    };
  }
}

// ── Post-processing pipes ─────────────────────────────────────────────────────

// ── Analysis basis (V75-EXQL-003) ────────────────────────────────────────────
// `table` and `fields` are DISPLAY projections: they legitimately reduce each
// row to what the analyst asked to see. The v75 external validation found the
// caller then derived its RISK NARRATIVE from those projected rows, so
//   auth last 24h | where level = error | table timestamp, user, src, message
// selected twelve error-level SSH failures and reported them as LOW risk with
// no suspicious activity — `level`, `source` and `category` had already been
// stripped. The projection is not the defect; deriving facts from its output is.
//
// So before any lossy projection runs we capture a BOUNDED aggregate: counts
// only, never the unprojected records themselves (a caller who deliberately
// narrowed the projection must not get the hidden fields back), exposed as
// `result.analysis` for the summary/risk builders to reason from.
const ANALYSIS_SAMPLE_CAP = 500;

export interface ExQLAnalysisBasis {
  /** Rows inspected (capped) — the basis for every count below. */
  rowsAnalyzed: number;
  levelCounts: Record<string, number>;
  sourceCounts: Record<string, number>;
  categoryCounts: Record<string, number>;
  severityCounts: Record<string, number>;
  maxThreatScore: number | null;
  /**
   * Severity BUCKETS, counted with the same mutually-exclusive precedence the
   * consumers apply per row (a row is an error OR a warning, never both).
   * Deriving these from the raw counts above cannot work — a single row is
   * routinely `level: error` AND `severity: high`, so adding the two families
   * reports it twice. Bucketing here, where the rows are still whole, keeps the
   * numbers exact instead of approximate.
   *   summary* — level/severity only (matches buildSearchSummary)
   *   risk*    — level/severity plus threatScore bands (matches buildThreatAnalysis)
   */
  summaryErrors: number;
  summaryWarnings: number;
  riskErrors: number;
  riskWarnings: number;
}

function captureAnalysisBasis(rows: any[]): ExQLAnalysisBasis {
  const levelCounts: Record<string, number> = {};
  const sourceCounts: Record<string, number> = {};
  const categoryCounts: Record<string, number> = {};
  const severityCounts: Record<string, number> = {};
  let maxThreatScore: number | null = null;
  const bump = (m: Record<string, number>, v: any) => {
    if (v === null || v === undefined || v === "") return;
    const k = String(v).slice(0, 64);
    m[k] = (m[k] ?? 0) + 1;
  };
  let summaryErrors = 0, summaryWarnings = 0, riskErrors = 0, riskWarnings = 0;
  const n = Math.min(rows.length, ANALYSIS_SAMPLE_CAP);
  for (let i = 0; i < n; i++) {
    const r = rows[i] ?? {};
    bump(levelCounts, r.level);
    bump(sourceCounts, r.source);
    bump(categoryCounts, r.category);
    bump(severityCounts, r.severity);
    const ts = Number(r.threatScore);
    if (Number.isFinite(ts)) maxThreatScore = maxThreatScore === null ? ts : Math.max(maxThreatScore, ts);
    // Same predicates, same precedence, as the consumers — see the interface.
    if (r.level === "error" || r.severity === "critical") summaryErrors++;
    else if (r.level === "warn" || r.severity === "high") summaryWarnings++;
    if (r.level === "error" || r.severity === "critical" || (r.threatScore && r.threatScore >= 7)) riskErrors++;
    else if (r.level === "warn" || r.severity === "high" || (r.threatScore && r.threatScore >= 5)) riskWarnings++;
  }
  return { rowsAnalyzed: n, levelCounts, sourceCounts, categoryCounts, severityCounts, maxThreatScore,
           summaryErrors, summaryWarnings, riskErrors, riskWarnings };
}

/** Non-enumerable carrier so the basis rides the returned array without ever serializing onto a row. */
const ANALYSIS_PROP = "__exqlAnalysisBasis";
export function readAnalysisBasis(rows: any[]): ExQLAnalysisBasis | undefined {
  return (rows as any)?.[ANALYSIS_PROP];
}

function applyPostProcessing(rows: any[], pipes: Pipe[], lateWheres?: Filter[]): any[] {
  // Normalize a `count` pipe into the equivalent `stats count` so the in-memory
  // aggregation machinery below handles it. The DB-aggregation sources
  // (logs/alerts/offenses/iocs/assets) strip the agg pipe before calling this, so
  // a `count` pipe only reaches here for the metadata sources
  // (rules/users/playbooks/agents) and the deferred-agg ioclookup path — both of
  // which otherwise silently dropped `count` / `count by X` and returned raw rows.
  pipes = pipes.map(p => {
    if (p.type !== "count") return p;
    if (p.args.field && !p.args.totalOnly) {
      return { type: "stats", args: { fn: "count", field: p.args.field, byFields: [p.args.field], rawByFields: [p.args.field], fnAlias: p.args.fnAlias } } as Pipe;
    }
    // Total count (`| count` or `| count as alias`) → single-row aggregate.
    return { type: "stats", args: { fn: "count", field: "source", fnAlias: p.args.fnAlias, totalOnly: true } } as Pipe;
  });

  // `top`/`rare N field` = group-by-count, order by count desc (top) / asc (rare),
  // take N. The DB-agg sources handle this in SQL, but the metadata sources
  // (rules/users/playbooks/agents) route through here and previously ignored
  // top/rare entirely, returning raw rows. Handle them explicitly so grouping,
  // ordering, and the N limit are all applied.
  const topRarePipe = pipes.find(p => p.type === "top" || p.type === "rare");
  if (topRarePipe && topRarePipe.args.field) {
    const field = topRarePipe.args.field as string;
    const counts = new Map<string, { key: any; count: number }>();
    for (const r of rows) {
      const raw = r[field] ?? r[normalizeField(field)];
      const k = String(raw ?? "");
      const cur = counts.get(k) ?? { key: raw, count: 0 };
      cur.count++;
      counts.set(k, cur);
    }
    const ordered = [...counts.values()].sort((a, b) =>
      topRarePipe.type === "top" ? b.count - a.count : a.count - b.count);
    const n = Math.max(1, (topRarePipe.args.n as number) ?? 10);
    return ordered.slice(0, n).map(({ key, count }) => ({ [field]: key, count }));
  }
  let result = rows;
  // Capture the original row fields at entry so post-eval where only applies to eval-added fields
  const originalRowFields = rows.length > 0 ? new Set(Object.keys(rows[0])) : new Set<string>();
  // Build a set of fields referenced by lateWheres so post-eval where doesn't double-apply them
  const lateWhereFields = lateWheres ? new Set(lateWheres.map(f => f.field)) : new Set<string>();

  // dedup — only run here if the dedup field already exists in rows (i.e. not computed by eval later)
  const dedupPipe = pipes.find(p => p.type === "dedup");
  const applyDedup = (rows: any[]) => {
    const seen = new Set<string>();
    const dedupFields: string[] = (dedupPipe!.args.fields as string[] | undefined) || [dedupPipe!.args.field];
    return rows.filter(r => {
      const key = dedupFields.map(f => String(r[f] ?? "")).join("|");
      if (seen.has(key)) return false;
      seen.add(key);
      return true;
    });
  };
  // If an eventstats pipe appears BEFORE dedup in the pipeline, defer dedup until after eventstats runs.
  const dedupIdx = dedupPipe ? pipes.indexOf(dedupPipe) : -1;
  const eventstatsBeforeDedup = dedupPipe && pipes.some((p, i) => (p.type as string) === "eventstats" && i < dedupIdx);
  const dedupFieldExistsNow = dedupPipe && !eventstatsBeforeDedup && (result.length === 0 || dedupPipe.args.field in result[0]);
  if (dedupPipe && dedupFieldExistsNow) {
    result = applyDedup(result);
  }

  // If a stats pipe will aggregate in-memory, pre-apply eval+bin so computed fields exist for grouping.
  // Only pre-apply eval pipes whose expression references fields that exist in raw rows
  // (skip eval pipes that reference stats-produced fields like 'count' which don't exist yet).
  // Track which pipes were pre-applied to skip them in the later eval/bin sections.
  const preAppliedPipes = new Set<Pipe>();
  const hasInMemStats = pipes.some(p => p.type === "stats");

  // Hoisted so both the pre-stats block and the mid-pipeline (post-eventstats) block can access them.
  // evalDeferFields: ALL fields produced by downstream pipes — defer eval at pre-stats stage if referenced.
  // statsOnlyDeferFields: only stats/multistats output fields — defer at mid-pipeline stage if referenced.
  const evalDeferFields = new Set<string>();
  const statsOnlyDeferFields = new Set<string>();
  for (const p of pipes) {
    if (p.type === "stats") {
      const fn = p.args.fn || "count";
      const fnField = p.args.fnField as string | undefined;
      const label = p.args.fnAlias || (fnField ? `${fn}_${fnField}` : "count");
      evalDeferFields.add(label); evalDeferFields.add("count");
      statsOnlyDeferFields.add(label); statsOnlyDeferFields.add("count");
    }
    if ((p.type as string) === "multistats") {
      const fns = (p.args.fns as Array<{fn: string; field?: string; alias?: string}>) || [];
      for (const f of fns) {
        const label = f.alias || (f.field ? `${f.fn}_${f.field}` : f.fn);
        evalDeferFields.add(label); statsOnlyDeferFields.add(label);
      }
    }
    // Only in evalDeferFields (produced before stats but after pre-apply eval loop):
    if ((p.type as string) === "eventstats" || (p.type as string) === "streamstats") {
      if (p.args.as) evalDeferFields.add(p.args.as as string);
    }
    if ((p.type as string) === "accum" || (p.type as string) === "delta") {
      if (p.args.as) evalDeferFields.add(p.args.as as string);
      if (p.args.field) evalDeferFields.add(`delta_${p.args.field}`);
    }
    if ((p.type as string) === "risk") {
      evalDeferFields.add(p.args.as || "riskScore");
    }
  }
  const evalKnownFns = new Set(["if", "case", "len", "lower", "upper", "trim", "substr", "split",
    "concat", "concatv", "replace_str", "round", "abs", "pow", "floor", "ceil", "log",
    "sqrt", "now", "coalesce", "mvcount", "tonumber", "tostring", "strftime", "toepoch",
    "fromepoch", "to_epoch", "from_epoch", "epoch", "age_hours", "age_days", "true", "false",
    "null", "and", "or", "not", "in",
    "isnull", "is_null", "isnotnull", "is_not_null", "isnum", "isstr", "isbool", "isnumber",
    "cidrmatch", "cidr_match",
    "urlencode", "urldecode", "base64encode", "base64decode", "md5", "sha1", "sha256",
    "mod", "min", "max", "random", "log2", "exp", "trunc", "sign",
    "dateadd", "datediff", "strptime", "date",
    "mvexpand", "mvindex", "mvjoin", "mvsort", "mvfilter", "mvfind",
    "typeof", "typeof_str", "match", "like", "exact", "true_fn", "false_fn"]);

  if (hasInMemStats) {
    // rawFields tracks DB fields + fields added by previously pre-applied evals; updated after each eval.
    const rawFields = result.length > 0 ? new Set(Object.keys(result[0])) : new Set<string>();
    for (const pipe of pipes) {
      if (pipe.type === "eval") {
        // Only defer eval if it references a field PRODUCED BY stats (doesn't exist until after aggregation).
        // Unquoted identifiers used as string literals in if() branches (e.g. if(x>5, High, Low)) are
        // passed through evalExpression correctly — do NOT treat them as missing fields.
        const exprTokens = String(pipe.args.expression).match(/\b[a-zA-Z_][a-zA-Z0-9_]*\b/g) || [];
        const referencesStatsOutput = exprTokens.some(t => !evalKnownFns.has(t) && evalDeferFields.has(t));
        if (referencesStatsOutput) continue; // defer to mid-pipeline or post-stats eval section
        preAppliedPipes.add(pipe);
        if (pipe.args.rename) {
          result = result.map(r => {
            const out = { ...r, [pipe.args.name]: r[pipe.args.expression] };
            delete out[pipe.args.expression];
            return out;
          });
        } else {
          result = result.map(r => ({
            ...r,
            [pipe.args.name]: evalExpression(pipe.args.expression, r),
          }));
        }
        // Update rawFields so subsequent chained evals see the newly computed field.
        rawFields.add(pipe.args.name as string);
      }
      if ((pipe.type as string) === "bin") {
        preAppliedPipes.add(pipe);
        const { field, span, spanUnit, as: asName } = pipe.args;
        result = result.map(r => {
          const raw = r[field];
          if (raw instanceof Date || (typeof raw === "string" && field === "timestamp")) {
            const epoch = new Date(raw).getTime();
            if (!isNaN(epoch) && spanUnit) {
              const bucketMs = Math.floor(epoch / span) * span;
              return { ...r, [asName]: new Date(bucketMs).toISOString() };
            }
          }
          const val = Number(raw ?? 0);
          if (!isNaN(val)) {
            const bin = Math.floor(val / span) * span;
            return { ...r, [asName]: `${bin}-${bin + span}` };
          }
          return { ...r, [asName]: String(raw ?? "") };
        });
      }
      // risk pipe — pre-apply so riskScore exists as a group/agg field and for pre-stats where filters
      if ((pipe.type as string) === "risk") {
        preAppliedPipes.add(pipe);
        const { weights: rawWeights, as: asName } = pipe.args;
        let weights = (rawWeights && Object.keys(rawWeights).length > 0)
          ? rawWeights as Record<string, number>
          : { threatScore: 0.7, aiPriorityScore: 0.3 };
        result = result.map(r => {
          let score = 0, totalWeight = 0;
          for (const [f, w] of Object.entries(weights)) {
            const val = Number(r[f] ?? 0);
            if (!isNaN(val)) { score += val * w; totalWeight += w; }
          }
          const normalized = totalWeight > 0 ? Math.min(100, Math.round(score / totalWeight)) : 0;
          return { ...r, [asName]: normalized };
        });
      }
      // Pre-apply extract so extracted fields are available for pre-stats where and stats grouping
      if (pipe.type === "extract") {
        preAppliedPipes.add(pipe);
        const jsPattern = pipe.args.pattern.replace(/\(\?P</g, "(?<");
        const regex = safeRegex(jsPattern);
        if (regex) {
          const namedGroups = [...jsPattern.matchAll(/\(\?<(\w+)>/g)].map(m => m[1]);
          const defaults: Record<string, null> = Object.fromEntries(namedGroups.map(n => [n, null]));
          result = result.map(r => {
            const fieldVal = String(r[pipe.args.field] ?? "");
            const match = regexMayMatch(regex, fieldVal.slice(0, 4096)) ? fieldVal.slice(0, 4096).match(regex) : null;
            if (!match) return namedGroups.length > 0 ? { ...r, ...defaults } : { ...r, [pipe.args.as]: null };
            if (match.groups && Object.keys(match.groups).length > 0) return { ...r, ...defaults, ...match.groups };
            return { ...r, [pipe.args.as]: match[1] ?? null };
          });
        }
      }
      // Pre-apply rex so extracted fields are available for pre-stats where and stats grouping
      if (pipe.type === "rex" && !pipe.args.sedMode) {
        preAppliedPipes.add(pipe);
        const jsPattern = pipe.args.pattern.replace(/\(\?P</g, "(?<");
        const regex = safeRegex(jsPattern);
        if (regex) {
          const namedGroups = [...jsPattern.matchAll(/\(\?<(\w+)>/g)].map(m => m[1]);
          const defaults: Record<string, null> = Object.fromEntries(namedGroups.map(n => [n, null]));
          result = result.map(r => {
            const fieldVal = String(r[pipe.args.field] ?? "");
            const match = regexMayMatch(regex, fieldVal.slice(0, 4096)) ? fieldVal.slice(0, 4096).match(regex) : null;
            if (!match) return namedGroups.length > 0 ? { ...r, ...defaults } : r;
            if (match.groups && Object.keys(match.groups).length > 0) return { ...r, ...defaults, ...match.groups };
            const extras: any = {};
            for (let i = 1; i < match.length; i++) extras[`_extracted_${i}`] = match[i] ?? null;
            return { ...r, ...extras };
          });
        }
      }
      // EXQL-004: pre-apply these too (same as eval/bin/risk/extract/rex above) —
      // safe pre-aggregation since each reads an existing field, not a stats output.
      if ((pipe.type as string) === "urldecode") { preAppliedPipes.add(pipe); result = applyUrldecode(result, pipe.args.field, pipe.args.as); }
      if ((pipe.type as string) === "base64decode") { preAppliedPipes.add(pipe); result = applyBase64decode(result, pipe.args.field, pipe.args.as); }
      if ((pipe.type as string) === "len") { preAppliedPipes.add(pipe); result = applyLen(result, pipe.args.field, pipe.args.as); }
      if ((pipe.type as string) === "split") { preAppliedPipes.add(pipe); result = applySplit(result, pipe.args.field, pipe.args.delim, pipe.args.as, EXQL_MAX_MV_ROWS); }
      if ((pipe.type as string) === "coalesce") { preAppliedPipes.add(pipe); result = applyCoalesce(result, pipe.args.fields, pipe.args.as); }
      if ((pipe.type as string) === "concatv") { preAppliedPipes.add(pipe); result = applyConcatv(result, pipe.args.fields, pipe.args.as, pipe.args.sep); }
      if ((pipe.type as string) === "replace") {
        preAppliedPipes.add(pipe);
        const { field, pattern, replacement, as: asName } = pipe.args;
        const re = safeRegex(pattern, "gi");
        if (re) result = applyReplace(result, field, re, replacement, asName || field);
      }
    }
  }

  // Apply where pipes that reference eval-computed fields (non-DB fields) BEFORE stats aggregation.
  // Track applied pipes so we don't double-apply them in the post-eval where section.
  const preAppliedWherePipes = new Set<Pipe>();
  // Build a set of late-where Filter objects to skip — they reference eventstats-produced fields
  // and must run AFTER eventstats appends computed fields to each row.
  const lateWhereFilterSet = new Set<Filter>(lateWheres || []);
  if (hasInMemStats) {
    for (const pipe of pipes) {
      if (pipe.type === "where") {
        const f = pipe.args as Filter;
        // Skip if this filter is a lateWhere (its value references a not-yet-computed field)
        if (lateWhereFilterSet.has(f)) continue;
        // Use rawField if it exists in rows (for rex/extract-extracted fields with normalized names)
        const effectiveField = (f.rawField && result.length > 0 && f.rawField in result[0]) ? f.rawField : f.field;
        // Only apply here if the field exists in the current result rows
        if (result.length > 0 && effectiveField in result[0]) {
          result = result.filter(r => applyInMemoryFilter(r, f));
          preAppliedWherePipes.add(pipe);
        }
      }
    }
  }

  // Apply eventstats before in-memory stats and lateWheres so computed fields are available for filtering
  for (const pipe of pipes) {
    if ((pipe.type as string) === "eventstats" && !preAppliedPipes.has(pipe)) {
      preAppliedPipes.add(pipe);
      const { fn, fnField, as: asName, byField } = pipe.args;
      // Group key → RAW field values. Route through the shared computeStatValue so
      // dc/median/stddev/variance/pN/values/list/mode compute the REAL statistic.
      // The old switch implemented only sum/avg/min/max and fell through `default`
      // to the group ROW COUNT (a `dc`/median silently masquerading as a count),
      // and it collected only numeric values, so `dc(sourceIp)` over a string field
      // saw an empty vals array and returned the row count too. Mirrors the
      // in-memory `stats` path exactly.
      const groups = new Map<string, any[]>();
      for (const r of result) {
        const key = byField ? String(r[byField] ?? "_") : "_all";
        const grp = groups.get(key) ?? [];
        grp.push(fnField !== undefined ? r[fnField] : r);
        groups.set(key, grp);
      }
      const aggByKey = new Map<string, number | string | null>();
      for (const [key, vals] of groups) {
        const v = computeStatValue(fn || "count", vals);
        aggByKey.set(key, typeof v === "number" ? parseFloat(v.toFixed(4)) : v);
      }
      result = result.map(r => {
        const key = byField ? String(r[byField] ?? "_") : "_all";
        return { ...r, [asName]: aggByKey.get(key) ?? 0 };
      });
    }
  }
  // Apply lateWheres (which reference eventstats-computed fields) BEFORE in-memory stats
  if (lateWheres && lateWheres.length > 0) {
    result = result.filter(r => lateWheres!.every(f => applyInMemoryFilter(r, f)));
  }

  // Mid-pipeline eval: apply evals deferred from the pre-stats block that can now run because
  // eventstats has added its output fields (global_avg etc.) to all rows. Runs BEFORE in-memory
  // stats so that `eval above = if(x > global_avg, yes, no)` creates `above` for stats to group by.
  if (hasInMemStats && result.length > 0) {
    for (const pipe of pipes) {
      if (pipe.type === "eval" && !preAppliedPipes.has(pipe)) {
        const exprTokens = String(pipe.args.expression).match(/\b[a-zA-Z_][a-zA-Z0-9_]*\b/g) || [];
        // Still defer if the expression references a stats-output field (count, avg_X, etc.).
        // At this point eventstats output fields ARE in rows, so they're no longer in statsOnlyDeferFields.
        const stillRefersToStats = exprTokens.some(t => !evalKnownFns.has(t) && statsOnlyDeferFields.has(t));
        if (stillRefersToStats) continue; // defer to post-stats eval section
        preAppliedPipes.add(pipe);
        if (pipe.args.rename) {
          result = result.map(r => {
            const out = { ...r, [pipe.args.name]: r[pipe.args.expression] };
            delete out[pipe.args.expression];
            return out;
          });
        } else {
          result = result.map(r => ({ ...r, [pipe.args.name]: evalExpression(pipe.args.expression, r) }));
        }
      }
    }
  }

  // in-memory stats grouping (for non-SQL sources like users, playbooks, blade:*)
  const inMemStatsPipe = pipes.find(p => p.type === "stats");
  if (inMemStatsPipe) {
    const { fn = "count", fnField, byFields, rawByFields, fnAlias, totalOnly } = inMemStatsPipe.args;
    const aggLabel = fnAlias || (fnField ? `${fn}_${fnField}` : "count");
    // Route through the shared aggregator so median/stddev/variance/pN/values/list/…
    // compute the real statistic — the old switch fell through to `rows.length` (a
    // row count masquerading as the requested agg) and its `dc` counted null as a
    // distinct value (off-by-one vs SQL count(distinct) / multistats).
    const computeAgg = (rows: any[]): number | string | null =>
      computeStatValue(fn, fnField ? rows.map(r => r[fnField]) : rows);
    // A numeric aggregate is rounded to 4dp for display parity; string/null results
    // (values/list/first/last/mode) pass through unchanged.
    const fmtAgg = (v: number | string | null): number | string | null =>
      typeof v === "number" ? parseFloat(v.toFixed(4)) : v;
    if (totalOnly || !byFields?.length) {
      result = [{ [aggLabel]: fmtAgg(computeAgg(result)) }];
    } else {
      // Resolve effective field names: prefer rawByField when it exists in rows (for rex/extract-added fields)
      const effectiveByFields = byFields.map((f: string, i: number) => {
        const raw = rawByFields?.[i];
        return (raw && raw !== f && result.length > 0 && raw in result[0]) ? raw : f;
      });
      const groups = new Map<string, any[]>();
      for (const r of result) {
        const key = effectiveByFields.map((f: string) => String(r[f] ?? "\x00null\x00")).join("\x01");
        const arr = groups.get(key) ?? [];
        arr.push(r);
        groups.set(key, arr);
      }
      const grouped: any[] = [];
      for (const [key, gRows] of groups) {
        const keyParts = key.split("\x01");
        const row: any = {};
        for (let i = 0; i < effectiveByFields.length; i++) {
          row[effectiveByFields[i]] = keyParts[i] === "\x00null\x00" ? null : keyParts[i];
        }
        row[aggLabel] = fmtAgg(computeAgg(gRows));
        grouped.push(row);
      }
      grouped.sort((a, b) => (b[aggLabel] ?? 0) - (a[aggLabel] ?? 0));
      result = grouped;
    }
  }

  // sample — random subset
  const samplePipe = pipes.find(p => p.type === "sample");
  if (samplePipe) {
    result = [...result].sort(() => Math.random() - 0.5).slice(0, samplePipe.args.n);
  }

  // eval / rename — uses full expression evaluator (if()/case()/math/string ops all work)
  // Skip pipes already applied in the pre-stats section
  for (const pipe of pipes) {
    if (pipe.type === "eval" && !preAppliedPipes.has(pipe)) {
      if (pipe.args.rename) {
        result = result.map(r => {
          const out = { ...r, [pipe.args.name]: r[pipe.args.expression] };
          delete out[pipe.args.expression];
          return out;
        });
      } else {
        result = result.map(r => ({
          ...r,
          [pipe.args.name]: evalExpression(pipe.args.expression, r),
        }));
      }
    }
  }

  // Post-eval where: apply where/where_or pipes for fields added by post-stats eval (not applied pre-stats).
  // Only for fields NOT in the original rows (i.e. fields added by eval after stats).
  // Skip fields handled by lateWheres (those reference eventstats-produced fields).
  // Example: | stats count by level | eval pct = count * 100 | where pct > 0
  for (const pipe of pipes) {
    if (pipe.type === "where" && !preAppliedWherePipes.has(pipe)) {
      const f = pipe.args as Filter;
      // Use rawField if set and exists in result (handles rex-extracted fields whose name was normalized)
      const effectiveField = (f.rawField && result.length > 0 && f.rawField in result[0]) ? f.rawField : f.field;
      // Skip if this field exists in original rows (handled as DB condition or lateWhere)
      if (originalRowFields.has(effectiveField) || lateWhereFields.has(effectiveField)) continue;
      if (result.length > 0 && effectiveField in result[0]) {
        result = result.filter(r => applyInMemoryFilter(r, f));
      }
    } else if (pipe.type === "where_or") {
      const orGroups = (pipe.args.orGroups as Filter[][]);
      // Only apply in-memory if any group references a non-original, non-lateWhere field
      const hasComputedField = orGroups.some(group => group.some(f => {
        const ef = (f.rawField && result.length > 0 && f.rawField in result[0]) ? f.rawField : f.field;
        return !originalRowFields.has(ef) && !lateWhereFields.has(ef);
      }));
      if (hasComputedField && result.length > 0) {
        result = result.filter(r => orGroups.some(group =>
          group.every(f => applyInMemoryFilter(r, f))
        ));
      }
    }
  }

  // fillnull
  const fillnullPipe = pipes.find(p => p.type === "fillnull");
  if (fillnullPipe) {
    result = result.map(r => {
      const out = { ...r };
      const targetFields = fillnullPipe.args.fields?.length > 0
        ? fillnullPipe.args.fields
        : Object.keys(out);
      for (const key of targetFields) {
        if (out[key] === null || out[key] === undefined || out[key] === "") {
          out[key] = fillnullPipe.args.value;
        }
      }
      return out;
    });
  }

  // extract — regex capture group → new field
  for (const pipe of pipes) {
    if (pipe.type === "extract" && !preAppliedPipes.has(pipe)) {
      // Convert Python-style named groups (?P<name>...) to JS-style (?<name>...)
      const jsPattern = pipe.args.pattern.replace(/\(\?P</g, "(?<");
      const regex = safeRegex(jsPattern);
      if (regex) {
        const namedGroups = [...jsPattern.matchAll(/\(\?<(\w+)>/g)].map(m => m[1]);
        const defaults: Record<string, null> = Object.fromEntries(namedGroups.map(n => [n, null]));
        result = result.map(r => {
          const fieldVal = String(r[pipe.args.field] ?? "");
          const match = regexMayMatch(regex, fieldVal.slice(0, 4096)) ? fieldVal.slice(0, 4096).match(regex) : null;
          if (!match) return namedGroups.length > 0 ? { ...r, ...defaults } : { ...r, [pipe.args.as]: null };
          if (match.groups && Object.keys(match.groups).length > 0) return { ...r, ...defaults, ...match.groups };
          return { ...r, [pipe.args.as]: match[1] ?? null };
        });
      }
    }
  }

  // rex — named capture group extraction or sed substitution
  // Pre-applied in the pre-stats section if stats is present; only run here if not pre-applied.
  for (const pipe of pipes) {
    if (pipe.type === "rex" && !preAppliedPipes.has(pipe)) {
      if (pipe.args.sedMode) {
        // mode=sed: s/pattern/replacement/flags
        const sedM = String(pipe.args.pattern).match(/^s\/(.+?)\/(.*)\/([gimsuy]*)$/);
        if (sedM) {
          const [, pat, repl, flags] = sedM;
          const re = safeRegex(pat, flags || 'g');
          if (re) result = result.map(r => ({ ...r, [pipe.args.field]: String(r[pipe.args.field] ?? "").replace(re, repl) }));
        }
      } else {
        // Support (?P<name>pattern) named groups → convert to JS (?<name>pattern)
        const jsPattern = pipe.args.pattern.replace(/\(\?P</g, "(?<");
        const regex = safeRegex(jsPattern);
        if (regex) {
          // Pre-compute named group names to always initialize them (even on non-match)
          const namedGroups = [...jsPattern.matchAll(/\(\?<(\w+)>/g)].map(m => m[1]);
          const defaults: Record<string, null> = Object.fromEntries(namedGroups.map(n => [n, null]));
          result = result.map(r => {
            const fieldVal = String(r[pipe.args.field] ?? "");
            const match = regexMayMatch(regex, fieldVal.slice(0, 4096)) ? fieldVal.slice(0, 4096).match(regex) : null;
            if (!match) return namedGroups.length > 0 ? { ...r, ...defaults } : r;
            if (match.groups && Object.keys(match.groups).length > 0) return { ...r, ...defaults, ...match.groups };
            // Unnamed capture groups: add as _extracted_1, _extracted_2, ...
            const extras: any = {};
            for (let i = 1; i < match.length; i++) extras[`_extracted_${i}`] = match[i] ?? null;
            return { ...r, ...extras };
          });
        }
      }
    }
  }

  // Deferred dedup — for a dedup FIELD that didn't exist on the raw DB rows and is
  // only created by eval / extract / rex. This MUST run AFTER those transform loops
  // above: running it earlier (the old position, before extract/rex) computed the
  // key as "" for every row because the field wasn't populated yet, collapsing the
  // whole result to a single row (e.g. `rex "(?<sess>…)" | dedup sess` returned 1
  // row instead of one per session).
  if (dedupPipe && !dedupFieldExistsNow) {
    result = applyDedup(result);
  }

  // EXQL-003: `fields`/`table` moved to after "Post-transform where" below —
  // see that block's comment; it used to run here and strip fields later pipes hadn't produced yet.

  // timechart (bucket rows by time)
  const tcPipe = pipes.find(p => p.type === "timechart");
  if (tcPipe) {
    const spanMs = tcPipe.args.spanMinutes * 60000;
    result = result.map(r => {
      const ts = r.timestamp || r.createdAt || r.detectedAt || r.lastSeen;
      const bucket = ts ? new Date(Math.floor(new Date(ts).getTime() / spanMs) * spanMs).toISOString() : null;
      return { ...r, _timeBucket: bucket };
    });
  }

  // streamstats — running statistic per group, added to each row. Delegated to the
  // O(n) incremental computeStreamStats (was an O(n²)/O(n² log n) per-row rescan — an
  // authenticated event-loop-stall DoS; see computeStreamStats for the full rationale).
  for (const pipe of pipes) {
    if ((pipe.type as string) === "streamstats") {
      const { fn, fnField, as: asName, byField } = pipe.args;
      result = computeStreamStats(result, { fn, fnField, as: asName, byField });
    }
  }

  // delta — difference between consecutive rows for a numeric field
  for (const pipe of pipes) {
    if ((pipe.type as string) === "delta") {
      const { field, as: asName } = pipe.args;
      let prev: number | null = null;
      result = result.map(r => {
        // `r[field] ?? 0` only guards null/undefined — a non-numeric STRING value
        // (a field with mixed types across rows, or a parser miss) sails through
        // to Number(), which returns NaN. Treat a non-numeric value as 0 (the same
        // "missing data contributes nothing" contract `?? 0` already intends for
        // null/undefined) rather than letting it poison this row's delta AND the
        // next row's (delta subtracts from `prev`, so one bad value corrupts two
        // consecutive outputs before self-healing on the row after that).
        const rawCur = Number(r[field]);
        const cur = Number.isFinite(rawCur) ? rawCur : 0;
        const delta = prev === null ? 0 : cur - prev;
        prev = cur;
        return { ...r, [asName]: parseFloat(delta.toFixed(4)) };
      });
    }
  }

  // accum — running total across rows
  for (const pipe of pipes) {
    if ((pipe.type as string) === "accum") {
      const { field, as: asName } = pipe.args;
      let total = 0;
      result = result.map(r => {
        // Same non-numeric-value gap as `delta` above, but far more damaging here:
        // `total` is a single running accumulator carried across EVERY row, so one
        // NaN contribution (`total += NaN`) poisons it permanently — every
        // subsequent row's running total is NaN for the rest of the result set,
        // not just the next one or two. Treat a non-numeric value as contributing 0.
        const rawVal = Number(r[field]);
        total += Number.isFinite(rawVal) ? rawVal : 0;
        return { ...r, [asName]: parseFloat(total.toFixed(4)) };
      });
    }
  }

  // addtotals — append a totals row summing all numeric columns
  const addTotalsPipe = pipes.find(p => (p.type as string) === "addtotals");
  if (addTotalsPipe && result.length > 0) {
    const totals: any = { [addTotalsPipe.args.col]: "TOTAL" };
    const keys = Object.keys(result[0]);
    for (const k of keys) {
      if (k === addTotalsPipe.args.col) continue;
      const allNumeric = result.every(r => r[k] === null || r[k] === undefined || !isNaN(Number(r[k])));
      if (allNumeric) {
        totals[k] = parseFloat(result.reduce((s, r) => s + (Number(r[k]) || 0), 0).toFixed(4));
      } else {
        totals[k] = null;
      }
    }
    result = [...result, totals];
  }

  // bin/bucket — bucket numeric field into equal-width bins (skip if pre-applied before stats)
  for (const pipe of pipes) {
    if ((pipe.type as string) === "bin" && !preAppliedPipes.has(pipe)) {
      const { field, span, spanUnit, as: asName } = pipe.args;
      result = result.map(r => {
        const raw = r[field];
        // Timestamp fields: bucket into time intervals, return ISO string bucket start
        if (raw instanceof Date || (typeof raw === "string" && field === "timestamp")) {
          const epoch = new Date(raw).getTime();
          if (!isNaN(epoch) && spanUnit) {
            const bucketMs = Math.floor(epoch / span) * span;
            return { ...r, [asName]: new Date(bucketMs).toISOString() };
          }
        }
        // Numeric fields: bucket into numeric ranges
        const val = Number(raw ?? 0);
        if (!isNaN(val)) {
          const bin = Math.floor(val / span) * span;
          return { ...r, [asName]: `${bin}-${bin + span}` };
        }
        return { ...r, [asName]: String(raw ?? "") };
      });
    }
  }

  // replace — regex replacement in a string field
  for (const pipe of pipes) {
    if ((pipe.type as string) === "replace" && !preAppliedPipes.has(pipe)) {
      const { field, pattern, replacement, as: asName } = pipe.args;
      const re = safeRegex(pattern, "gi");
      if (re) result = applyReplace(result, field, re, replacement, asName || field);
    }
  }

  // coalesce — first non-null/non-empty value across fields
  for (const pipe of pipes) {
    if ((pipe.type as string) === "coalesce" && !preAppliedPipes.has(pipe)) {
      result = applyCoalesce(result, pipe.args.fields, pipe.args.as);
    }
  }

  // concatv — concatenate multiple field values into one
  for (const pipe of pipes) {
    if ((pipe.type as string) === "concatv" && !preAppliedPipes.has(pipe)) {
      result = applyConcatv(result, pipe.args.fields, pipe.args.as, pipe.args.sep);
    }
  }

  // split — split string field into an array (stored as comma-joined string).
  // Cap the array length so one huge string can't later cartesian-explode in mvexpand.
  for (const pipe of pipes) {
    if ((pipe.type as string) === "split" && !preAppliedPipes.has(pipe)) {
      result = applySplit(result, pipe.args.field, pipe.args.delim, pipe.args.as, EXQL_MAX_MV_ROWS);
    }
  }

  // urldecode — URL-decode a field
  for (const pipe of pipes) {
    if ((pipe.type as string) === "urldecode" && !preAppliedPipes.has(pipe)) {
      result = applyUrldecode(result, pipe.args.field, pipe.args.as);
    }
  }

  // base64decode — base64-decode a field
  for (const pipe of pipes) {
    if ((pipe.type as string) === "base64decode" && !preAppliedPipes.has(pipe)) {
      result = applyBase64decode(result, pipe.args.field, pipe.args.as);
    }
  }

  // len — string length of a field
  for (const pipe of pipes) {
    if ((pipe.type as string) === "len" && !preAppliedPipes.has(pipe)) {
      result = applyLen(result, pipe.args.field, pipe.args.as);
    }
  }

  // risk — compute weighted risk score from multiple numeric fields (skip if pre-applied)
  for (const pipe of pipes) {
    if ((pipe.type as string) === "risk" && !preAppliedPipes.has(pipe)) {
      const { weights: rawWeights, as: asName } = pipe.args;
      let weights = rawWeights as Record<string, number>;
      // Default weights when none specified: use available numeric security fields
      if (Object.keys(weights).length === 0) {
        weights = { threatScore: 0.7, aiPriorityScore: 0.3 };
      }
      result = result.map(r => {
        let score = 0;
        let totalWeight = 0;
        for (const [f, w] of Object.entries(weights)) {
          const val = Number(r[f] ?? 0);
          if (!isNaN(val)) { score += val * w; totalWeight += w; }
        }
        const normalized = totalWeight > 0 ? Math.min(100, Math.round(score / totalWeight)) : 0;
        return { ...r, [asName]: normalized };
      });
    }
  }

  // mvexpand — expand a JSON array field into one row per element
  for (const pipe of pipes) {
    if ((pipe.type as string) === "mvexpand") {
      const { field } = pipe.args;
      const expanded: any[] = [];
      outer:
      for (const r of result) {
        const val = r[field];
        let arr: any[];
        if (Array.isArray(val)) {
          arr = val;
        } else if (typeof val === "string" && val.startsWith("[")) {
          try { arr = JSON.parse(val); } catch { arr = [val]; }
        } else {
          arr = [val];
        }
        for (const item of arr) {
          // Hard row ceiling: mvexpand multiplies rows × array size, both request-controlled.
          // Stop at EXQL_MAX_MV_ROWS so a crafted query can't OOM the worker.
          if (expanded.length >= EXQL_MAX_MV_ROWS) break outer;
          expanded.push({ ...r, [field]: item });
        }
      }
      result = expanded;
    }
  }

  // transpose — pivot first non-key column to headers, rows become columns
  const transposePipe = pipes.find(p => (p.type as string) === "transpose");
  if (transposePipe && result.length > 0) {
    const keys = Object.keys(result[0]);
    const headerField = transposePipe.args.headerField || keys[0];
    const valueFields = keys.filter(k => k !== headerField);
    const transposed: any = { [headerField]: "metric" };
    for (const r of result) {
      const label = String(r[headerField] ?? "");
      transposed[label] = undefined;
    }
    const out: any[] = [];
    for (const vf of valueFields) {
      const row: any = { [headerField]: vf };
      for (const r of result) {
        const label = String(r[headerField] ?? "");
        row[label] = r[vf];
      }
      out.push(row);
    }
    result = out;
  }

  // transaction — group consecutive events sharing a field value into a single summary row
  // Syntax: transaction by <field> [maxspan=5m] [maxevents=100]
  for (const pipe of pipes) {
    if ((pipe.type as string) === "transaction") {
      const { byField, maxSpanMs, maxEvents, startswith, endswith } = pipe.args;
      const groups = new Map<string, { rows: any[]; start: number; end: number; open: boolean }>();
      const flushedRows: any[] = [];
      // Sessionization is inherently chronological, but the default result order
      // is newest-first (orderCol defaults to desc(timestamp)). Feeding that in
      // descending order made every later (older) event's ts < grp.start, so the
      // maxspan check `(ts - grp.start) <= maxSpanMs` compared a negative number
      // and was ALWAYS true (maxspan never split a session) and `end` never moved
      // past `start` (every _tx_duration_ms was 0 — the `where _tx_duration_s > N`
      // sample queries returned nothing). Sort ascending so start/end and the
      // startswith/endswith boundaries track real time order.
      const inputRows = result.slice().sort((a, b) =>
        (a.timestamp ? new Date(a.timestamp).getTime() : 0) - (b.timestamp ? new Date(b.timestamp).getTime() : 0)
      );
      for (const r of inputRows) {
        const key = byField ? String(r[byField] ?? "_") : "_all";
        const ts = r.timestamp ? new Date(r.timestamp).getTime() : Date.now();
        const msgLower = String(r.message ?? "").toLowerCase();
        const isStart = startswith ? msgLower.includes(startswith.toLowerCase()) : false;
        const isEnd = endswith ? msgLower.includes(endswith.toLowerCase()) : false;
        const grp = groups.get(key);
        if (!grp) {
          // Only start a new group if no startswith defined, or this row matches startswith
          if (!startswith || isStart) {
            groups.set(key, { rows: [r], start: ts, end: ts, open: true });
          }
        } else {
          const spanOk = maxSpanMs ? (ts - grp.start) <= maxSpanMs : true;
          const countOk = maxEvents ? grp.rows.length < maxEvents : true;
          if (spanOk && countOk && grp.open) {
            // A startswith match BEGINS a new transaction: close the currently-open
            // one and start fresh rather than merging the next session into it. The
            // old code appended it, so `login,action,login,action` yielded ONE
            // transaction of 4 events instead of two.
            if (startswith && isStart) {
              flushedRows.push(buildTransactionRow(grp, byField, key));
              groups.set(key, { rows: [r], start: ts, end: ts, open: true });
            } else {
              grp.rows.push(r);
              grp.end = Math.max(grp.end, ts);
              // Close group if endswith matched
              if (endswith && isEnd) {
                flushedRows.push(buildTransactionRow(grp, byField, key));
                groups.delete(key);
              }
            }
          } else {
            // flush current group and start new
            flushedRows.push(buildTransactionRow(grp, byField, key));
            if (!startswith || isStart) {
              groups.set(key, { rows: [r], start: ts, end: ts, open: true });
            } else {
              groups.delete(key);
            }
          }
        }
      }
      for (const [key, grp] of groups) {
        flushedRows.push(buildTransactionRow(grp, byField, key));
      }
      result = flushedRows.filter(r => r !== null);
    }
  }

  // makeresults — generate N synthetic test rows (useful for testing pipes)
  // Syntax: makeresults count=10
  const makeResultsPipe = pipes.find(p => (p.type as string) === "makeresults");
  if (makeResultsPipe) {
    const n = Math.min(Math.max(0, makeResultsPipe.args.count ?? 5), 1000);
    result = Array.from({ length: n }, (_, i) => {
      const ts = new Date(Date.now() - i * 60000).toISOString();
      return {
        id: `makeresults-${i + 1}`,
        _row: i + 1,
        _time: ts,
        timestamp: ts,
        source: "makeresults",
        level: "info",
        message: `Synthetic row ${i + 1}`,
      };
    });
    // Apply all downstream pipes on synthetic rows
    const syntheticPipes = pipes.filter(p => (p.type as string) !== "makeresults");
    if (syntheticPipes.length > 0) result = applyPostProcessing(result, syntheticPipes);
  }

  // multisort — sort by multiple fields
  // Syntax: multisort <field1> [asc|desc], <field2> [asc|desc]
  const multisortPipe = pipes.find(p => (p.type as string) === "multisort");
  if (multisortPipe) {
    const fields: Array<{ field: string; dir: 1 | -1 }> = multisortPipe.args.fields ?? [];
    result = [...result].sort((a, b) => {
      for (const { field, dir } of fields) {
        const av = a[field], bv = b[field];
        if (av == null && bv == null) continue;
        if (av == null) return dir;
        if (bv == null) return -dir;
        const cmp = typeof av === "number" && typeof bv === "number"
          ? av - bv
          : String(av).localeCompare(String(bv));
        if (cmp !== 0) return cmp * dir;
      }
      return 0;
    });
  }

  // multistats — compute multiple stat functions, one per group key combo
  // Syntax: multistats count, avg(threatScore) by source, category
  const multistatsPipe = pipes.find(p => (p.type as string) === "multistats");
  if (multistatsPipe) {
    const fns: Array<{ fn: string; field?: string; as: string }> = multistatsPipe.args.fns ?? [];
    const byFields: string[] = multistatsPipe.args.byFields ?? [];
    const groupMap = new Map<string, { keys: Record<string, any>; vals: Record<string, any[]> }>();
    for (const r of result) {
      const key = (byFields ?? []).map(f => String(r[f] ?? "")).join("|");
      if (!groupMap.has(key)) {
        const keys: Record<string, any> = {};
        for (const f of (byFields ?? [])) keys[f] = r[f];
        groupMap.set(key, { keys, vals: {} });
      }
      const grp = groupMap.get(key)!;
      for (const { field, as: alias } of fns) {
        if (!grp.vals[alias]) grp.vals[alias] = [];
        // Store the RAW value (not Number-coerced). String aggregations
        // (values/list/first/last/mode) and distinct need the original value;
        // numeric functions coerce per-fn below. Previously every value was
        // forced through Number() here, so distinct(sourceIp) collapsed all IPs
        // to 0 and first/last/values/list silently returned a count.
        grp.vals[alias].push(field ? r[field] : 1);
      }
    }
    result = [];
    for (const { keys, vals } of groupMap.values()) {
      const row: any = { ...keys };
      for (const { fn, field, as: alias } of fns) {
        const arr = vals[alias] ?? [];
        // Numeric view drops null/non-numeric values instead of coercing them to 0.
        // The old `Number(v) || 0` counted a null threatScore as a real 0, so a group
        // with [50, 80, null] gave avg 43.33 / min 0 / a spurious median 0 — while the
        // single-agg (computeAgg), eventstats, streamstats and SQL avg()/percentile_cont
        // paths all exclude nulls. Filtering to finite values makes multistats agree.
        const nums = arr
          .filter((v: any) => v !== null && v !== undefined && String(v).trim() !== "" && Number.isFinite(Number(v)))
          .map((v: any) => Number(v));
        const sorted = fn.startsWith("p") || fn === "median" ? [...nums].sort((a, b) => a - b) : nums;
        switch (fn) {
          case "count":   row[alias] = arr.length; break;
          case "sum":     row[alias] = nums.reduce((a: number, b: number) => a + b, 0); break;
          case "sumsq":   row[alias] = nums.reduce((a: number, b: number) => a + b * b, 0); break;
          case "avg": case "mean": row[alias] = nums.length ? parseFloat((nums.reduce((a: number, b: number) => a + b, 0) / nums.length).toFixed(4)) : 0; break;
          case "min":     row[alias] = nums.length ? nums.reduce((a: number, b: number) => a < b ? a : b, Infinity) : 0; break;
          case "max":     row[alias] = nums.length ? nums.reduce((a: number, b: number) => a > b ? a : b, -Infinity) : 0; break;
          case "median": row[alias] = percentileCont(sorted, 0.50); break;
          case "dc": case "distinct": row[alias] = new Set(arr.filter((v: any) => v != null).map((v: any) => String(v))).size; break;
          case "stddev": case "std": {
            if (!nums.length) { row[alias] = 0; break; }
            const mean = nums.reduce((a: number, b: number) => a + b, 0) / nums.length;
            row[alias] = parseFloat(Math.sqrt(nums.reduce((a: number, b: number) => a + (b - mean) ** 2, 0) / nums.length).toFixed(4));
            break;
          }
          case "variance": {
            if (!nums.length) { row[alias] = 0; break; }
            const mean2 = nums.reduce((a: number, b: number) => a + b, 0) / nums.length;
            row[alias] = parseFloat((nums.reduce((a: number, b: number) => a + (b - mean2) ** 2, 0) / nums.length).toFixed(4));
            break;
          }
          case "range":   row[alias] = nums.length ? nums.reduce((a: number, b: number) => a > b ? a : b, -Infinity) - nums.reduce((a: number, b: number) => a < b ? a : b, Infinity) : 0; break;
          case "values":  row[alias] = [...new Set(arr.filter((v: any) => v != null).map((v: any) => String(v)))].join(", "); break;
          case "list":    row[alias] = arr.filter((v: any) => v != null).map((v: any) => String(v)).join(", "); break;
          case "first":   row[alias] = arr.length ? arr[0] : null; break;
          case "last":    row[alias] = arr.length ? arr[arr.length - 1] : null; break;
          case "mode": {
            const freq = new Map<string, number>();
            let best: any = null, bestN = -1;
            for (const v of arr) {
              if (v == null) continue;
              const k = String(v);
              const n = (freq.get(k) ?? 0) + 1;
              freq.set(k, n);
              if (n > bestN) { bestN = n; best = v; }
            }
            row[alias] = best;
            break;
          }
          default: {
            // Arbitrary percentile p<N> (p25/p75/p80/…). `sorted` is already prepared for
            // any fn starting with "p" (line above), so compute the fraction generically
            // instead of falling through to a row count. Non-percentile unknowns keep count.
            const pm = /^p(\d{1,3})$/.exec(fn);
            row[alias] = pm ? percentileCont(sorted, Math.min(1, Math.max(0, Number(pm[1]) / 100))) : arr.length;
            break;
          }
        }
      }
      result.push(row);
    }
  }

  // join — enrich current rows with fields from another result set matching on a key
  // (In post-processing we join result rows with themselves; real cross-source join needs executor support)
  // Syntax: join on <field> [keep <field1>,<field2>]
  for (const pipe of pipes) {
    if ((pipe.type as string) === "join") {
      const { onField, keepFields, rightRows } = pipe.args;
      if (Array.isArray(rightRows) && rightRows.length > 0) {
        const rightIndex = new Map<string, any>();
        for (const rr of rightRows) {
          rightIndex.set(String(rr[onField] ?? ""), rr);
        }
        result = result.map(r => {
          const match = rightIndex.get(String(r[onField] ?? ""));
          if (!match) return r;
          const enrichment: any = {};
          const fields: string[] = keepFields?.length ? keepFields : Object.keys(match);
          for (const f of fields) {
            if (f !== onField) enrichment[`join_${f}`] = match[f];
          }
          return { ...r, ...enrichment };
        });
      }
    }
  }

  // sequence — find rows that follow a defined pattern in order
  // Syntax: sequence [field=value] [field2=value2] ...
  for (const pipe of pipes) {
    if ((pipe.type as string) === "sequence") {
      const steps: Array<Record<string, string>> = pipe.args.steps ?? [];
      if (steps.length === 0) continue;
      const matched: any[] = [];
      let stepIdx = 0;
      for (const r of result) {
        const step = steps[stepIdx];
        const fits = Object.entries(step).every(([f, v]) => String(r[f] ?? "").toLowerCase().includes(v.toLowerCase()));
        if (fits) {
          matched.push({ ...r, _seq_step: stepIdx + 1, _seq_match: true });
          stepIdx++;
          if (stepIdx >= steps.length) {
            stepIdx = 0; // reset for next sequence
          }
        }
      }
      result = matched;
    }
  }

  // Post-transform where: apply any where/where_or pipes for fields added by rex/extract/streamstats/join
  // that were not applied in the pre-stats or post-eval-where sections.
  // Runs last to catch fields created by transforms that execute after the post-eval-where section.
  if (result.length > 0) {
    const transformedFields = new Set(Object.keys(result[0]));
    for (const pipe of pipes) {
      if (pipe.type === "where" && !preAppliedWherePipes.has(pipe)) {
        const f = pipe.args as Filter;
        // Use rawField if set and exists in result (handles rex-extracted fields whose name was normalized)
        const effectiveField = (f.rawField && transformedFields.has(f.rawField)) ? f.rawField : f.field;
        // Only apply here if field is NOT in originalRowFields (not a DB field)
        // AND NOT already handled by lateWheres
        // AND the effective field EXISTS in the transformed result
        if (!originalRowFields.has(effectiveField) && !lateWhereFields.has(effectiveField) && transformedFields.has(effectiveField)) {
          result = result.filter(r => applyInMemoryFilter(r, f));
        }
      } else if (pipe.type === "where_or") {
        const orGroups = (pipe.args.orGroups as Filter[][]);
        const hasTransformedField = orGroups.some(group => group.some(f => {
          const ef = (f.rawField && transformedFields.has(f.rawField)) ? f.rawField : f.field;
          return !originalRowFields.has(ef) && !lateWhereFields.has(ef) && transformedFields.has(ef);
        }));
        if (hasTransformedField) {
          result = result.filter(r => orGroups.some(group =>
            group.every(f => applyInMemoryFilter(r, f))
          ));
        }
      }
    }
  }

  // EXQL-003 fix: `fields`/`table` are display-only, so they run LAST — after every
  // field-producing pipe (urldecode, transaction, join, ...) and every `where`.
  //
  // V75-EXQL-003: capture the analysis basis first — it discards level/source/
  // category/threatScore below. Bounded, armed only when a projection is present.
  let _analysisBasis: ExQLAnalysisBasis | undefined;
  if (pipes.some(p => p.type === "fields" || (p.type === "table" && p.args?.fields?.length > 0))) {
    _analysisBasis = captureAnalysisBasis(result);
  }

  // fields (include or exclude)
  for (const pipe of pipes) {
    if (pipe.type === "fields") {
      // Resolve each requested field against the row via normalizeField so a
      // user-friendly / snake_case name (e.g. threat_score, src_ip) matches the
      // camelCase DB key (threatScore, sourceIp). Without this, `fields
      // threat_score` selected an always-undefined column.
      if (pipe.args.exclude) {
        result = result.map(r => {
          const out = { ...r };
          for (const f of pipe.args.fields) { delete out[f]; delete out[normalizeField(f)]; }
          return out;
        });
      } else {
        result = result.map(r => {
          const out: any = {};
          for (const f of pipe.args.fields) {
            const nf = normalizeField(f);
            out[f] = r[f] !== undefined ? r[f] : r[nf];
          }
          return out;
        });
      }
    }
  }

  // table (field selection)
  const tablePipe = pipes.find(p => p.type === "table");
  if (tablePipe && tablePipe.args.fields?.length > 0) {
    result = result.map(r => {
      const out: any = {};
      // Resolve via normalizeField so `table threat_score` (snake_case) maps to
      // the camelCase DB key threatScore instead of projecting an empty column.
      for (const f of tablePipe.args.fields) {
        const nf = normalizeField(f);
        out[f] = r[f] !== undefined ? r[f] : r[nf];
      }
      return out;
    });
  }

  // Ride the basis out on the returned array (non-enumerable: it must never
  // appear on a row or in serialized output). executeExQL promotes it.
  if (_analysisBasis) {
    try {
      Object.defineProperty(result, ANALYSIS_PROP, { value: _analysisBasis, enumerable: false, configurable: true });
    } catch { /* frozen array — the basis is an optimization, never a hard dependency */ }
  }
  return result;
}

function buildTransactionRow(grp: { rows: any[]; start: number; end: number }, byField: string | undefined, key: string): any {
  if (!grp.rows.length) return null;
  const first = grp.rows[0];
  const durationMs = grp.end - grp.start;
  return {
    ...first,
    ...(byField ? { [byField]: key } : {}),
    _tx_count: grp.rows.length,
    _tx_duration_ms: durationMs,
    _tx_duration_s: parseFloat((durationMs / 1000).toFixed(2)),
    _tx_start: new Date(grp.start).toISOString(),
    _tx_end: new Date(grp.end).toISOString(),
  };
}

// ── Expression Evaluator (SPL/KQL-style full expression language) ─────────────
//
// Supports:
//   Literals:   42  3.14  "string"  true  false  null
//   Fields:     sourceIp  threatScore  user
//   Arithmetic: +  -  *  /  %
//   String cat: . (dot operator, like SPL)
//   Comparison: =  ==  !=  <  >  <=  >=  like  matches  in
//   Boolean:    AND  OR  NOT  &&  ||  !
//   Functions:  if()  case()  coalesce()  upper()  lower()  len()  substr()
//               replace()  split()  concat()  tonumber()  tostring()  typeof()
//               abs()  round()  floor()  ceil()  sqrt()  pow()  log()  exp()
//               min()  max()  mod()  sign()  random()
//               isnull()  isnotnull()  isnum()  isstr()  isbool()
//               match()  like()  cidrmatch()  ip_to_int()
//               urldecode()  base64decode()  urlencode()  md5()  sha256()
//               now()  age()  age_minutes()  age_hours()  age_days()
//               mvcount()  mvindex()  mvjoin()  mvappend()  mvdedup()  mvsort()
//               trim()  ltrim()  rtrim()  strftime()  strptime()
//
// Example:
//   eval risk = case(threatScore > 90, "critical", threatScore > 70, "high", true(), "low")
//   eval combined = (threatScore * 0.7) + (riskScore * 0.3)
//   eval is_internal = cidrmatch("10.0.0.0/8", sourceIp) OR cidrmatch("192.168.0.0/16", sourceIp)
//   eval label = upper(user) . " [" . source . "]"
//   eval age_h = age_hours(timestamp)
//   where (severity = "critical" OR severity = "high") AND NOT cidrmatch("127.0.0.0/8", sourceIp)

function tokenizeExpr(expr: string): string[] {
  const tokens: string[] = [];
  let i = 0;
  while (i < expr.length) {
    if (/\s/.test(expr[i])) { i++; continue; }

    // String literals
    if (expr[i] === '"' || expr[i] === "'") {
      const q = expr[i];
      let j = i + 1;
      while (j < expr.length) {
        if (expr[j] === '\\') { j += 2; continue; }
        if (expr[j] === q) break;
        j++;
      }
      tokens.push(expr.slice(i, j + 1));
      i = j + 1;
      continue;
    }

    // Numbers (including leading minus only when not preceded by identifier/rparen)
    const lastTok = tokens[tokens.length - 1];
    const canBeNeg = expr[i] === '-' && /\d/.test(expr[i + 1] || '')
      && (!lastTok || lastTok === '(' || lastTok === ',' || ['+','-','*','/','%'].includes(lastTok));
    if (/\d/.test(expr[i]) || canBeNeg) {
      let j = i;
      if (expr[j] === '-') j++;
      while (j < expr.length && /[\d.]/.test(expr[j])) j++;
      tokens.push(expr.slice(i, j));
      i = j;
      continue;
    }

    // Two-char operators
    if (i + 1 < expr.length) {
      const two = expr.slice(i, i + 2);
      if (['==','!=','<=','>=','&&','||','<>'].includes(two)) {
        tokens.push(two === '<>' ? '!=' : two);
        i += 2;
        continue;
      }
    }

    // Single-char tokens
    if ('=<>+-*/%.,!()[]'.includes(expr[i])) {
      tokens.push(expr[i]);
      i++;
      continue;
    }

    // Identifiers and keywords
    if (/[a-zA-Z_]/.test(expr[i])) {
      let j = i;
      while (j < expr.length && /[\w]/.test(expr[j])) j++;
      tokens.push(expr.slice(i, j));
      i = j;
      continue;
    }
    i++;
  }
  return tokens;
}

class ExprParser {
  private tok: string[];
  private pos = 0;

  constructor(tokens: string[]) { this.tok = tokens; }

  parse(row: Record<string, any>): any { return this.parseOr(row); }

  private peek() { return this.tok[this.pos]; }
  private consume() { return this.tok[this.pos++]; }
  private peekLower() { return this.peek()?.toLowerCase(); }

  private parseOr(row: Record<string, any>): any {
    let left = this.parseAnd(row);
    while (this.peekLower() === 'or' || this.peek() === '||') {
      this.consume();
      const right = this.parseAnd(row);
      left = Boolean(left) || Boolean(right);
    }
    return left;
  }

  private parseAnd(row: Record<string, any>): any {
    let left = this.parseNot(row);
    while (this.peekLower() === 'and' || this.peek() === '&&') {
      this.consume();
      const right = this.parseNot(row);
      left = Boolean(left) && Boolean(right);
    }
    return left;
  }

  private parseNot(row: Record<string, any>): any {
    if (this.peekLower() === 'not' || this.peek() === '!') {
      this.consume();
      return !Boolean(this.parseNot(row));
    }
    return this.parseComparison(row);
  }

  private parseComparison(row: Record<string, any>): any {
    let left = this.parseConcat(row);
    const op = this.peek();
    const opL = op?.toLowerCase();
    if (op && ['=','==','!=','<','>','<=','>=','like','matches','in',
               'contains','not_contains','startswith','endswith','not_in'].includes(opL ?? op)) {
      this.consume();
      const right = this.parseConcat(row);
      const l = String(left ?? '').toLowerCase();
      const r = String(right ?? '').toLowerCase();
      switch (opL ?? op) {
        case '=': case '==': return String(left ?? '') === String(right ?? '') || left == right;
        case '!=': return String(left ?? '') !== String(right ?? '') && left != right;
        case '<':  return Number(left) < Number(right);
        case '>':  return Number(left) > Number(right);
        case '<=': return Number(left) <= Number(right);
        case '>=': return Number(left) >= Number(right);
        case 'like': {
          const pattern = '^' + String(right).replace(/%/g, '.*').replace(/_/g, '.') + '$';
          return safeRegex(pattern, 'i')?.test(String(left ?? '')) ?? false;
        }
        case 'matches': {
          return safeRegex(String(right), 'i')?.test(String(left ?? '')) ?? false;
        }
        case 'in': {
          if (Array.isArray(right)) return right.some(rv => String(rv) === String(left ?? ''));
          return false;
        }
        case 'not_in': {
          if (Array.isArray(right)) return !right.some(rv => String(rv) === String(left ?? ''));
          return true;
        }
        case 'contains':     return l.includes(r);
        case 'not_contains': return !l.includes(r);
        case 'startswith':   return l.startsWith(r);
        case 'endswith':     return l.endsWith(r);
        default: return left == right;
      }
    }
    return left;
  }

  // String concatenation with dot operator (like SPL)
  private parseConcat(row: Record<string, any>): any {
    let left = this.parseAddSub(row);
    while (this.peek() === '.') {
      this.consume();
      const right = this.parseAddSub(row);
      left = String(left ?? '') + String(right ?? '');
    }
    return left;
  }

  private parseAddSub(row: Record<string, any>): any {
    let left = this.parseMulDiv(row);
    while (this.peek() === '+' || this.peek() === '-') {
      const op = this.consume()!;
      const right = this.parseMulDiv(row);
      // If both are numeric (or numeric strings), use arithmetic; + on strings concatenates
      const lNum = Number(left), rNum = Number(right);
      const bothNumeric = !isNaN(lNum) && left !== '' && left !== null
                       && !isNaN(rNum) && right !== '' && right !== null;
      if (bothNumeric) {
        left = op === '+' ? lNum + rNum : lNum - rNum;
      } else if (op === '+') {
        left = String(left ?? '') + String(right ?? '');
      } else {
        // subtraction from non-numeric string: attempt numeric coercion
        left = (Number(left) || 0) - (Number(right) || 0);
      }
    }
    return left;
  }

  private parseMulDiv(row: Record<string, any>): any {
    let left = this.parseUnary(row);
    while (this.peek() === '*' || this.peek() === '/' || this.peek() === '%') {
      const op = this.consume()!;
      const right = this.parseUnary(row);
      const l = Number(left) || 0, r = Number(right) || 0;
      // Guard `%` against a zero divisor exactly like `/` — `l % 0` is NaN, which
      // would otherwise leak into the output row (e.g. `eval x = bytes % 0`).
      left = op === '*' ? l * r : op === '/' ? (r !== 0 ? l / r : null) : (r !== 0 ? l % r : null);
    }
    return left;
  }

  private parseUnary(row: Record<string, any>): any {
    if (this.peek() === '-') { this.consume(); return -(Number(this.parseAtom(row)) || 0); }
    return this.parseAtom(row);
  }

  private parseAtom(row: Record<string, any>): any {
    const t = this.peek();
    if (t === undefined) return null;

    // Parenthesized expression
    if (t === '(') {
      this.consume();
      const val = this.parseOr(row);
      if (this.peek() === ')') this.consume();
      return val;
    }

    // Array literal [a, b, c] — used with 'in' operator
    if (t === '[') {
      this.consume();
      const arr: any[] = [];
      while (this.peek() !== ']' && this.peek() !== undefined) {
        arr.push(this.parseOr(row));
        if (this.peek() === ',') this.consume();
      }
      if (this.peek() === ']') this.consume();
      return arr;
    }

    // Function call: name(...)
    if (/^\w+$/.test(t) && this.tok[this.pos + 1] === '(') {
      const fnName = this.consume()!.toLowerCase();
      this.consume(); // (
      const args: any[] = [];
      while (this.peek() !== ')' && this.peek() !== undefined) {
        args.push(this.parseOr(row));
        if (this.peek() === ',') this.consume();
      }
      if (this.peek() === ')') this.consume();
      return exprFunction(fnName, args, row);
    }

    // String literal
    if (t.startsWith('"') || t.startsWith("'")) {
      this.consume();
      return t.slice(1, -1).replace(/\\n/g, '\n').replace(/\\t/g, '\t');
    }

    // Numeric literal
    if (!isNaN(Number(t)) && t !== '') { this.consume(); return Number(t); }

    // Boolean / null literals
    const tl = t.toLowerCase();
    if (tl === 'true')  { this.consume(); return true; }
    if (tl === 'false') { this.consume(); return false; }
    if (tl === 'null')  { this.consume(); return null; }

    // Field reference — if field doesn't exist in row, treat identifier as string literal
    // (SPL-like behavior: unquoted values in comparisons work without quotes)
    this.consume();
    const normalized = normalizeField(t);
    if (row[normalized] !== undefined) return row[normalized];
    if (row[t] !== undefined) return row[t];
    // Identifier not found as field — return as string literal (e.g. level=error)
    return t;
  }
}

function evalExpression(expr: string, row: Record<string, any>): any {
  try {
    const tokens = tokenizeExpr(expr.trim());
    if (tokens.length === 0) return null;
    return new ExprParser(tokens).parse(row);
  } catch {
    return null;
  }
}

function exprFunction(name: string, args: any[], row: Record<string, any>): any {
  const s0 = () => String(args[0] ?? '');
  const n0 = () => Number(args[0]) || 0;
  switch (name) {
    // ── Conditional ──────────────────────────────────────────────────────────
    case 'if':      return args[0] ? args[1] : (args[2] ?? null);
    case 'iff':     return args[0] ? args[1] : (args[2] ?? null);
    case 'iif':     return args[0] ? args[1] : (args[2] ?? null);
    case 'case': {
      for (let i = 0; i < args.length - 1; i += 2) {
        if (args[i] === true || args[i] === 1 || args[i] > 0) return args[i + 1];
      }
      return args.length % 2 === 1 ? args[args.length - 1] : null;
    }
    case 'coalesce': return args.find(a => a !== null && a !== undefined && a !== '') ?? null;
    case 'null':    return null;
    case 'nullif':  return String(args[0]) === String(args[1]) ? null : args[0];
    case 'true':    return true;
    case 'false':   return false;

    // ── Type predicates ───────────────────────────────────────────────────────
    case 'isnull':    case 'is_null':     return args[0] === null || args[0] === undefined;
    case 'isnotnull': case 'is_not_null': return args[0] !== null && args[0] !== undefined;
    case 'isnum':     return args[0] !== null && args[0] !== '' && !isNaN(Number(args[0]));
    case 'isstr':     return typeof args[0] === 'string';
    case 'isbool':    return typeof args[0] === 'boolean';
    case 'typeof': {
      const v = args[0];
      if (v === null || v === undefined) return 'null';
      if (typeof v === 'boolean') return 'boolean';
      if (!isNaN(Number(v)) && v !== '') return 'number';
      if (Array.isArray(v)) return 'array';
      return 'string';
    }
    case 'tonumber': case 'toint': case 'tofloat': {
      const n = Number(args[0]);
      return isNaN(n) ? null : n;
    }
    case 'tostring': return args[0] === null || args[0] === undefined ? null : String(args[0]);
    case 'tobool':   return Boolean(args[0]);

    // ── String functions ──────────────────────────────────────────────────────
    case 'upper':     return s0().toUpperCase();
    case 'lower':     return s0().toLowerCase();
    case 'trim':      return s0().trim();
    case 'ltrim':     return s0().trimStart();
    case 'rtrim':     return s0().trimEnd();
    case 'len': case 'length': return s0().length;
    case 'substr': case 'substring': {
      const str = s0();
      const start = Number(args[1]) || 0;
      const len   = args[2] !== undefined ? Number(args[2]) : undefined;
      return len !== undefined ? str.substr(start, len) : str.substr(start);
    }
    case 'left':   return s0().slice(0, Number(args[1]) || 0);
    case 'right':  { const k = Number(args[1]) || 0; return k > 0 ? s0().slice(-k) : ''; }
    case 'replace': {
      const re = safeRegex(String(args[1] ?? ''), 'gi');
      return re ? s0().replace(re, String(args[2] ?? '')) : s0();
    }
    case 'split':  return s0().split(String(args[1] ?? ','));
    case 'concat': return args.map(a => String(a ?? '')).join('');
    case 'join':   return (Array.isArray(args[0]) ? args[0] : [args[0]]).join(String(args[1] ?? ','));
    // repeat/padleft/padright: cap the OUTPUT length. These run per-row across up to
    // 10k fetched rows, and the count/length comes straight from request-controlled
    // query text — an uncapped `repeat("A", 5000000)` (or pad to a huge width) stays
    // under JS's per-string RangeError yet multiplies across rows into tens of GB,
    // OOM-crashing the worker (uncatchable, so the eval try/catch doesn't help). Cap
    // each produced string to MAX_EVAL_STR — generous for any real derived field.
    case 'repeat': {
      const base = s0();
      if (!base.length) return '';
      const want = Math.max(0, Number(args[1]) || 0);
      const n = Math.min(want, Math.floor(EXQL_MAX_EVAL_STR / base.length));
      return base.repeat(n);
    }
    case 'reverse': return s0().split('').reverse().join('');
    case 'padleft':  return s0().padStart(Math.min(Math.max(0, Number(args[1]) || 0), EXQL_MAX_EVAL_STR), String(args[2] ?? ' '));
    case 'padright': return s0().padEnd(Math.min(Math.max(0, Number(args[1]) || 0), EXQL_MAX_EVAL_STR), String(args[2] ?? ' '));
    case 'contains': return s0().toLowerCase().includes(String(args[1] ?? '').toLowerCase());
    case 'startswith': return s0().toLowerCase().startsWith(String(args[1] ?? '').toLowerCase());
    case 'endswith':   return s0().toLowerCase().endsWith(String(args[1] ?? '').toLowerCase());
    case 'indexof':    return s0().indexOf(String(args[1] ?? ''));
    case 'count_substr': {
      const hay = s0(), needle = String(args[1] ?? '');
      if (!needle) return 0;
      let c = 0, p = 0;
      while ((p = hay.indexOf(needle, p)) !== -1) { c++; p += needle.length; }
      return c;
    }
    case 'urldecode': {
      try { return decodeURIComponent(s0().replace(/\+/g, ' ')); } catch { return args[0]; }
    }
    case 'urlencode': {
      try { return encodeURIComponent(s0()); } catch { return args[0]; }
    }
    case 'base64decode': {
      try { return Buffer.from(s0(), 'base64').toString('utf8'); } catch { return null; }
    }
    case 'base64encode': {
      return Buffer.from(s0()).toString('base64');
    }
    case 'htmlencode': return s0().replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
    case 'md5':    return createHash('md5').update(s0()).digest('hex');
    case 'sha1':   return createHash('sha1').update(s0()).digest('hex');
    case 'sha256': return createHash('sha256').update(s0()).digest('hex');
    case 'match': case 'regex_match': {
      return safeRegex(String(args[1] ?? ''), 'i')?.test(s0()) ?? false;
    }
    case 'like': {
      const pattern = '^' + String(args[1] ?? '').replace(/%/g, '.*').replace(/_/g, '.') + '$';
      return safeRegex(pattern, 'i')?.test(s0()) ?? false;
    }
    case 'extract': {
      try {
        const jsPattern = String(args[1] ?? '').replace(/\(\?P</g, '(?<');
        const m = s0().match(safeRegex(jsPattern, 'i') ?? /(?:)/);
        const groupName = String(args[2] ?? '');
        return groupName && m?.groups ? (m.groups[groupName] ?? null) : (m?.[1] ?? null);
      } catch { return null; }
    }
    case 'printf': case 'format_str': {
      // Simple sprintf: %s %d %f
      let out = String(args[0] ?? '');
      let ai = 1;
      out = out.replace(/%([sdf])/g, (_, spec) => {
        const val = args[ai++];
        if (spec === 'd') return String(Math.round(Number(val) || 0));
        if (spec === 'f') return (Number(val) || 0).toFixed(2);
        return String(val ?? '');
      });
      return out;
    }

    // ── Math functions ────────────────────────────────────────────────────────
    case 'abs':     return Math.abs(n0());
    case 'round':   return parseFloat((n0()).toFixed(Number(args[1]) || 0));
    case 'floor':   return Math.floor(n0());
    case 'ceil': case 'ceiling': return Math.ceil(n0());
    case 'sqrt':    return Math.sqrt(n0());
    case 'pow':     return Math.pow(n0(), Number(args[1]) || 0);
    case 'log':     return n0() > 0 ? Math.log(n0()) : null;
    case 'log2':    return n0() > 0 ? Math.log2(n0()) : null;
    case 'log10':   return n0() > 0 ? Math.log10(n0()) : null;
    case 'exp':     return Math.exp(n0());
    case 'sign':    return Math.sign(n0());
    case 'mod':     { const d = Number(args[1]) || 1; return n0() % d; }
    case 'min':     return Math.min(...args.map(a => Number(a) || 0));
    case 'max':     return Math.max(...args.map(a => Number(a) || 0));
    case 'clamp':   return Math.min(Math.max(n0(), Number(args[1]) || 0), Number(args[2]) || Infinity);
    case 'random':  return Math.random();
    case 'pi':      return Math.PI;
    case 'e':       return Math.E;
    case 'infinity': return Infinity;
    case 'sigfig': {
      const digits = Number(args[1]) || 3;
      return parseFloat(n0().toPrecision(digits));
    }
    case 'exact':   return args[0];

    // ── IP / Network functions ────────────────────────────────────────────────
    case 'cidrmatch': {
      const cidr = String(args[0] ?? ''), ip = String(args[1] ?? '');
      try {
        const [network, bits] = cidr.split('/');
        const bitsN = parseInt(bits, 10);
        if (!bits || isNaN(bitsN) || bitsN < 0 || bitsN > 32) return false;
        // /0 must match everything (mask 0). `1 << 32` wraps to `1 << 0 = 1` in
        // JS, so the general formula produced 0xFFFFFFFF (match nothing) for /0.
        const mask = bitsN === 0 ? 0 : bitsN === 32 ? 0xFFFFFFFF : (~((1 << (32 - bitsN)) - 1)) >>> 0;
        const netInt = ipv4ToInt(network);
        const ipInt  = ipv4ToInt(ip);
        // A malformed/IPv6 value must not be treated as 0.0.0.0 (which would
        // false-match any 0.0.0.0/N CIDR); ipv4ToInt returns null on invalid input.
        if (netInt === null || ipInt === null) return false;
        return (netInt & mask) === (ipInt & mask);
      } catch { return false; }
    }
    case 'ip_to_int': case 'iptoint': return ipv4ToInt(s0());
    case 'int_to_ip': case 'intoip': {
      const n = Number(args[0]) >>> 0;
      return [(n >>> 24), (n >>> 16) & 0xFF, (n >>> 8) & 0xFF, n & 0xFF].join('.');
    }
    case 'ip_version': {
      if (/^\d{1,3}(\.\d{1,3}){3}$/.test(s0())) return 4;
      if (/:[0-9a-f:/]+/i.test(s0())) return 6;
      return null;
    }
    case 'is_private_ip': {
      const ip = s0();
      return exprFunction('cidrmatch', ['10.0.0.0/8', ip], row)
          || exprFunction('cidrmatch', ['172.16.0.0/12', ip], row)
          || exprFunction('cidrmatch', ['192.168.0.0/16', ip], row);
    }

    // ── Time functions ────────────────────────────────────────────────────────
    case 'now':           return new Date().toISOString();
    case 'now_epoch':     return Math.floor(Date.now() / 1000);
    case 'toepoch': case 'to_epoch': case 'epoch': {
      const d = new Date(args[0]);
      return isNaN(d.getTime()) ? null : Math.floor(d.getTime() / 1000);
    }
    case 'fromepoch': case 'from_epoch': case 'from_unix': {
      const d = new Date((Number(args[0]) || 0) * 1000);
      return isNaN(d.getTime()) ? null : d.toISOString();
    }
    case 'age': case 'age_seconds': {
      const ts = new Date(args[0]);
      return isNaN(ts.getTime()) ? null : Math.round((Date.now() - ts.getTime()) / 1000);
    }
    case 'age_minutes': {
      const ts = new Date(args[0]);
      return isNaN(ts.getTime()) ? null : Math.round((Date.now() - ts.getTime()) / 60000);
    }
    case 'age_hours': {
      const ts = new Date(args[0]);
      return isNaN(ts.getTime()) ? null : Math.round((Date.now() - ts.getTime()) / 3600000);
    }
    case 'age_days': {
      const ts = new Date(args[0]);
      return isNaN(ts.getTime()) ? null : Math.round((Date.now() - ts.getTime()) / 86400000);
    }
    case 'strftime': {
      // Convention: strftime(timestamp_field, format_string)
      // args[0] = date value, args[1] = format string (e.g. "%Y-%m-%d")
      const d = args[0] ? new Date(args[0]) : new Date();
      if (isNaN(d.getTime())) return null;
      const fmt = args[1] != null ? String(args[1]) : '%Y-%m-%d';
      // Simple subset of strftime
      return fmt
        .replace('%Y', String(d.getUTCFullYear()))
        .replace('%y', String(d.getUTCFullYear()).slice(-2))
        .replace('%m', String(d.getUTCMonth() + 1).padStart(2, '0'))
        .replace('%d', String(d.getUTCDate()).padStart(2, '0'))
        .replace('%H', String(d.getUTCHours()).padStart(2, '0'))
        .replace('%M', String(d.getUTCMinutes()).padStart(2, '0'))
        .replace('%S', String(d.getUTCSeconds()).padStart(2, '0'))
        .replace('%w', String(d.getUTCDay()))
        .replace('%W', String(Math.floor((d.getUTCDate() + new Date(d.getUTCFullYear(), d.getUTCMonth(), 1).getUTCDay()) / 7)))
        .replace('%j', String(Math.ceil((d.getTime() - new Date(d.getUTCFullYear(), 0, 0).getTime()) / 86400000)))
        .replace('%s', String(Math.floor(d.getTime() / 1000)));
    }
    case 'dateadd': {
      const ts = new Date(args[2] ?? Date.now());
      const n = Number(args[1]) || 0;
      // Unit case is significant (mirrors the bin/bucket span parser): 'M' = month,
      // 'm' = minute. The old `String(unit).toLowerCase()` + `unit[0]` collapsed
      // 'M'/"month" onto 'm' → a 1-MINUTE add, and had no month/year entry at all
      // ('y'/"year" fell through to a silent no-op). Resolve month/year calendar-aware
      // (honoring month lengths + year boundaries via Date normalization); the rest
      // stay fixed spans.
      const rawUnit = String(args[0] ?? "");
      const lu = rawUnit.toLowerCase();
      if (rawUnit === "M" || lu === "month" || lu === "months") {
        const d = new Date(ts.getTime()); d.setUTCMonth(d.getUTCMonth() + n); return d.toISOString();
      }
      if (lu === "y" || lu === "year" || lu === "years") {
        const d = new Date(ts.getTime()); d.setUTCFullYear(d.getUTCFullYear() + n); return d.toISOString();
      }
      const ms: Record<string, number> = { s: 1000, m: 60000, h: 3600000, d: 86400000, w: 604800000 };
      return new Date(ts.getTime() + (ms[lu[0]] ?? 0) * n).toISOString();
    }
    case 'datediff': {
      const d1 = new Date(args[2] ?? Date.now()), d2 = new Date(args[1]);
      // Same 'M'=month / 'm'=minute case-sensitivity as dateadd. Month/year diffs are
      // month-boundary-crossing counts (T-SQL DATEDIFF semantics), not ms/60/…; the
      // old code returned `datediff("month", …)` in MINUTES.
      const rawUnit = String(args[0] ?? "");
      const lu = rawUnit.toLowerCase();
      if (rawUnit === "M" || lu === "month" || lu === "months") {
        return (d1.getUTCFullYear() * 12 + d1.getUTCMonth()) - (d2.getUTCFullYear() * 12 + d2.getUTCMonth());
      }
      if (lu === "y" || lu === "year" || lu === "years") {
        return d1.getUTCFullYear() - d2.getUTCFullYear();
      }
      const diff = (d1.getTime() - d2.getTime()) / 1000;
      const divs: Record<string, number> = { s: 1, m: 60, h: 3600, d: 86400, w: 604800 };
      return Math.round(diff / (divs[lu[0]] ?? 1));
    }
    case 'startofday': {
      const d = new Date(args[0] ?? Date.now());
      return new Date(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate()).toISOString();
    }
    case 'startofweek': {
      const d = new Date(args[0] ?? Date.now());
      const day = d.getUTCDay();
      return new Date(d.getTime() - day * 86400000).toISOString();
    }
    case 'startofmonth': {
      const d = new Date(args[0] ?? Date.now());
      return new Date(d.getUTCFullYear(), d.getUTCMonth(), 1).toISOString();
    }

    // ── Multi-value field functions ───────────────────────────────────────────
    case 'mvcount':  return Array.isArray(args[0]) ? args[0].length : (args[0] !== null && args[0] !== undefined ? 1 : 0);
    case 'mvindex':  return Array.isArray(args[0]) ? args[0][Number(args[1]) || 0] : args[0];
    case 'mvjoin':   return (Array.isArray(args[0]) ? args[0] : [args[0]]).join(String(args[1] ?? ','));
    case 'mvappend': return [...(Array.isArray(args[0]) ? args[0] : [args[0]]), ...args.slice(1)];
    case 'mvdedup':  { const arr = Array.isArray(args[0]) ? args[0] : [args[0]]; return [...new Set(arr)]; }
    case 'mvsort':   { const arr = [...(Array.isArray(args[0]) ? args[0] : [args[0]])]; return arr.sort(); }
    case 'mvzip': {
      const a = Array.isArray(args[0]) ? args[0] : [args[0]];
      const b = Array.isArray(args[1]) ? args[1] : [args[1]];
      const d = String(args[2] ?? ',');
      return a.map((v, i) => `${v}${d}${b[i] ?? ''}`);
    }
    case 'mvmap': {
      // mvmap(field, "upper") — apply a named function to each element
      const arr = Array.isArray(args[0]) ? args[0] : [args[0]];
      const fn  = String(args[1] ?? 'tostring').toLowerCase();
      return arr.map(v => exprFunction(fn, [v], row));
    }
    case 'mvfilter': {
      const arr = Array.isArray(args[0]) ? args[0] : [args[0]];
      const re = safeRegex(String(args[1] ?? ''), 'i');
      return re ? arr.filter(v => re.test(String(v))) : arr;
    }

    // ── Stat-like scalar functions ────────────────────────────────────────────
    case 'arr_sum':  return (Array.isArray(args[0]) ? args[0] : [args[0]]).reduce((s, v) => s + (Number(v) || 0), 0);
    case 'arr_avg': {
      const arr2 = Array.isArray(args[0]) ? args[0] : [args[0]];
      return arr2.length ? arr2.reduce((s, v) => s + (Number(v) || 0), 0) / arr2.length : null;
    }
    // Manual reduce instead of Math.min/max(...arr) — the spread
    // stack-overflows once the array is in the ~100 k range, which an ExQL
    // arr_min / arr_max over a large IOC list or grouped-array column
    // will hit.
    case 'arr_min': {
      const a = Array.isArray(args[0]) ? args[0] : [args[0]];
      if (a.length === 0) return null;
      let m = Number(a[0]) || 0;
      for (let i = 1; i < a.length; i++) { const v = Number(a[i]) || 0; if (v < m) m = v; }
      return m;
    }
    case 'arr_max': {
      const a = Array.isArray(args[0]) ? args[0] : [args[0]];
      if (a.length === 0) return null;
      let m = Number(a[0]) || 0;
      for (let i = 1; i < a.length; i++) { const v = Number(a[i]) || 0; if (v > m) m = v; }
      return m;
    }

    default: return null;
  }
}

function ipv4ToInt(ip: string): number | null {
  const parts = ip.split('.').map(Number);
  // Return null (not 0) on invalid input so callers can distinguish a malformed/
  // IPv6 value from the real address 0.0.0.0.
  if (parts.length !== 4 || parts.some(p => isNaN(p) || p < 0 || p > 255)) return null;
  return ((parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]) >>> 0;
}

// ── IOC Lookup Enrichment ─────────────────────────────────────────────────────

// Fields synthesized by ioclookup enrichment — never exist as DB columns
const IOC_VIRTUAL_FIELDS = new Set(["ioc_match", "ioc_threat_level", "ioc_type", "ioc_confidence", "ioc_source"]);

// Linear-time SQL ILIKE matcher (`%` = any run, `_` = one char), case-insensitive.
// Replaces the previous `%`→`.*`, `_`→`.` regex translation, which — even with
// metacharacters escaped — produced patterns like `^.*a.*a.*a…$` whose regex
// engine backtracks super-linearly against a non-matching subject. A ~50-char
// `%a%a%a…` ilike on a computed field stalled the single event loop for the
// whole process. This greedy two-pointer algorithm is O(n·m) worst case with no
// catastrophic backtracking. Caller passes already-lowercased pattern + text.
function ilikeMatch(pattern: string, text: string): boolean {
  let p = 0, t = 0, star = -1, mark = 0;
  const pn = pattern.length, tn = text.length;
  while (t < tn) {
    if (p < pn && (pattern[p] === "_" || pattern[p] === text[t])) { p++; t++; }
    else if (p < pn && pattern[p] === "%") { star = p; mark = t; p++; }
    else if (star !== -1) { p = star + 1; mark++; t = mark; }
    else return false;
  }
  while (p < pn && pattern[p] === "%") p++;
  return p === pn;
}

// Severity/level are TEXT enums, not numbers. An ordered comparison
// (`where severity >= high`, an advertised feature) must rank them by severity,
// not lexicographically (Postgres text order is 'critical' < 'high' < 'low' <
// 'medium', which both admits low/medium AND drops critical) and not with
// Number() (NaN in memory, dropping every row). This unified rank spans both the
// security_logs `level` domain and the alerts/offenses `severity` domain — the
// pairs that collapse together in LEVEL_TO_SEV share a rank (error/high=3,
// warn/medium=2, info/low=1, debug/informational=0).
const SEVERITY_RANK: Record<string, number> = {
  debug: 0, informational: 0, trace: 0,
  info: 1, low: 1, notice: 1,
  warn: 2, warning: 2, medium: 2,
  error: 3, err: 3, high: 3,
  critical: 4, crit: 4, fatal: 4,
  emergency: 5, alert: 5,
};
const SEVERITY_LEVEL_FIELDS = new Set(["severity", "level", "outputSeverity", "output_severity", "outputseverity"]);
const ORDERED_OPS = new Set([">", "<", ">=", "<="]);
function severityRankSatisfies(op: string, rank: number, target: number): boolean {
  return op === ">" ? rank > target : op === "<" ? rank < target : op === ">=" ? rank >= target : rank <= target;
}
// Stored severity/level tokens (of the given domain) that satisfy `token op value`
// by rank. Returns null when the value isn't a known severity token (caller falls
// back to its numeric/text path).
function severityTokensFor(op: string, value: string, domain: string[]): string[] | null {
  const target = SEVERITY_RANK[String(value ?? "").toLowerCase()];
  if (target === undefined) return null;
  return domain.filter(tok => severityRankSatisfies(op, SEVERITY_RANK[tok], target));
}

// Linear-interpolated percentile matching Postgres percentile_cont, rounded to
// 2 decimals to match the SQL path's numeric(10,2). The in-memory multi-function
// stats path used Math.floor(n*p) nearest-rank — biased one position high and
// never interpolating (p50 of 1..10 gave 6; SQL percentile_cont gives 5.5) — so
// `stats p50(x) as m by u` (in-memory) and `stats p50(x) by u` (SQL) disagreed.
function percentileCont(sorted: number[], p: number): number {
  if (sorted.length === 0) return 0;
  if (sorted.length === 1) return sorted[0];
  const idx = p * (sorted.length - 1);
  const lo = Math.floor(idx), hi = Math.ceil(idx);
  const val = lo === hi ? sorted[lo] : sorted[lo] + (sorted[hi] - sorted[lo]) * (idx - lo);
  return Math.round(val * 100) / 100;
}

// Single-function statistical aggregator — the ONE correct implementation shared by
// multistats, the deferred-ioclookup aggregator, and the in-memory single-stats path,
// so all three agree with the SQL aggregator. `arr` is the group's RAW field values
// (nulls included); numeric fns null-exclude, `dc`/`values`/`list`/`mode` skip nulls.
// Previously the deferred + in-memory paths only implemented count/avg/sum/min/max and
// let every other fn (dc/distinct/median/stddev/variance/range/sumsq/values/list/first/
// last/mode/pN) fall through to a GROUP ROW COUNT — a median silently masquerading as a
// count. Mirrors the multistats switch exactly. Returns number | string | null.
export function computeStatValue(fn: string, arr: any[]): number | string | null {
  const nums = arr
    .filter((v: any) => v !== null && v !== undefined && String(v).trim() !== "" && Number.isFinite(Number(v)))
    .map((v: any) => Number(v));
  const sorted = fn.startsWith("p") || fn === "median" ? [...nums].sort((a, b) => a - b) : nums;
  switch (fn) {
    case "count":   return arr.length;
    case "sum":     return nums.reduce((a, b) => a + b, 0);
    case "sumsq":   return nums.reduce((a, b) => a + b * b, 0);
    case "avg": case "mean": return nums.length ? parseFloat((nums.reduce((a, b) => a + b, 0) / nums.length).toFixed(4)) : 0;
    case "min":     return nums.length ? nums.reduce((a, b) => a < b ? a : b, Infinity) : 0;
    case "max":     return nums.length ? nums.reduce((a, b) => a > b ? a : b, -Infinity) : 0;
    case "median":  return percentileCont(sorted, 0.50);
    case "dc": case "distinct": return new Set(arr.filter((v: any) => v != null).map((v: any) => String(v))).size;
    case "stddev": case "std": {
      if (!nums.length) return 0;
      const mean = nums.reduce((a, b) => a + b, 0) / nums.length;
      return parseFloat(Math.sqrt(nums.reduce((a, b) => a + (b - mean) ** 2, 0) / nums.length).toFixed(4));
    }
    case "variance": {
      if (!nums.length) return 0;
      const mean2 = nums.reduce((a, b) => a + b, 0) / nums.length;
      return parseFloat((nums.reduce((a, b) => a + (b - mean2) ** 2, 0) / nums.length).toFixed(4));
    }
    case "range":   return nums.length ? nums.reduce((a, b) => a > b ? a : b, -Infinity) - nums.reduce((a, b) => a < b ? a : b, Infinity) : 0;
    case "values":  return [...new Set(arr.filter((v: any) => v != null).map((v: any) => String(v)))].join(", ");
    case "list":    return arr.filter((v: any) => v != null).map((v: any) => String(v)).join(", ");
    case "first":   return arr.length ? arr[0] : null;
    case "last":    return arr.length ? arr[arr.length - 1] : null;
    case "mode": {
      const freq = new Map<string, number>();
      let best: any = null, bestN = -1;
      for (const v of arr) {
        if (v == null) continue;
        const k = String(v);
        const n = (freq.get(k) ?? 0) + 1;
        freq.set(k, n);
        if (n > bestN) { bestN = n; best = v; }
      }
      return best;
    }
    default: {
      const pm = /^p(\d{1,3})$/.exec(fn);
      return pm ? percentileCont(sorted, Math.min(1, Math.max(0, Number(pm[1]) / 100))) : arr.length;
    }
  }
}

// ── streamstats: O(n) running statistic per group ────────────────────────────
// The old streamstats re-ran computeStatValue over the GROWING per-group window on
// EVERY row — O(n²), and O(n² log n) for median/percentiles (a fresh sort each row).
// With no `by` field all rows fall in one window, so an authenticated analyst could
// freeze the single Node worker for 10s+ with a saved hunt like
// `logs | eventstats count as c | streamstats median(x) as m` over a ~50k-row window
// (eventstats raises the fetch cap to 50k). This computes each running value
// INCREMENTALLY: O(1) exact/cumulative accumulators for the streaming-friendly
// functions (count/sum/sumsq/avg/min/max/range/stddev/variance/dc/mode/first/last),
// and a bounded SLIDING window for the order-statistic / string functions
// (median, pN, values, list) that genuinely need the window — so total cost is
// O(n) (plus O(n·W) for those four), never O(n²). stddev/variance use Welford's online
// algorithm (population variance, matching computeStatValue to 4 decimals). Only
// median/pN/values/list change semantics — from cumulative to a most-recent-W window;
// every other function stays cumulative and bit-for-bit identical to the old output.
export const STREAMSTATS_WINDOW = 256;
const STREAMSTATS_STRING_FNS = new Set(["values", "list"]);
function round4(n: number): number { return parseFloat(n.toFixed(4)); }
// Same numeric predicate computeStatValue uses to build `nums`.
function streamIsNum(v: any): boolean {
  return v !== null && v !== undefined && String(v).trim() !== "" && Number.isFinite(Number(v));
}
// Insert into / remove from an ascending array, keeping it sorted (binary search).
function sortedInsert(arr: number[], x: number): void {
  let lo = 0, hi = arr.length;
  while (lo < hi) { const mid = (lo + hi) >>> 1; if (arr[mid] < x) lo = mid + 1; else hi = mid; }
  arr.splice(lo, 0, x);
}
function sortedRemove(arr: number[], x: number): void {
  let lo = 0, hi = arr.length;
  while (lo < hi) { const mid = (lo + hi) >>> 1; if (arr[mid] < x) lo = mid + 1; else hi = mid; }
  if (arr[lo] === x) arr.splice(lo, 1);
}
export function computeStreamStats(
  rows: any[],
  opts: { fn?: string; fnField?: string; as: string; byField?: string },
): any[] {
  const { fn = "count", fnField, as: asName, byField } = opts;
  const pMatch = /^p(\d{1,3})$/.exec(fn);
  const isOrderStat = fn === "median" || pMatch !== null;      // needs sorted window
  const isStringFn = STREAMSTATS_STRING_FNS.has(fn);           // needs raw window
  const pFrac = fn === "median" ? 0.5 : pMatch ? Math.min(1, Math.max(0, Number(pMatch[1]) / 100)) : 0;
  interface Acc {
    n: number; numCount: number; sum: number; sumSq: number; min: number; max: number;
    mean: number; m2: number; distinct: Set<string>; freq: Map<string, number>;
    modeVal: any; modeN: number; firstVal: any; hasFirst: boolean; lastVal: any;
    rawWindow: any[]; sortedNums: number[];
  }
  const groups = new Map<string, Acc>();
  return rows.map((r) => {
    const key = byField ? String(r[byField] ?? "_") : "_all";
    let a = groups.get(key);
    if (!a) { a = { n: 0, numCount: 0, sum: 0, sumSq: 0, min: Infinity, max: -Infinity, mean: 0, m2: 0, distinct: new Set(), freq: new Map(), modeVal: null, modeN: -1, firstVal: null, hasFirst: false, lastVal: null, rawWindow: [], sortedNums: [] }; groups.set(key, a); }
    const raw = fnField !== undefined ? r[fnField] : r;
    a.n++;
    if (!a.hasFirst) { a.firstVal = raw; a.hasFirst = true; }
    a.lastVal = raw;
    // O(1) cumulative numeric accumulators (same predicate as computeStatValue).
    if (streamIsNum(raw)) {
      const x = Number(raw);
      a.numCount++; a.sum += x; a.sumSq += x * x;
      if (x < a.min) a.min = x;
      if (x > a.max) a.max = x;
      const delta = x - a.mean; a.mean += delta / a.numCount; a.m2 += delta * (x - a.mean); // Welford
    }
    if (raw != null) {
      const k = String(raw);
      a.distinct.add(k);
      const f = (a.freq.get(k) ?? 0) + 1; a.freq.set(k, f);
      if (f > a.modeN) { a.modeN = f; a.modeVal = raw; }
    }
    // Bounded sliding window for the functions that genuinely need one. median/pN keep
    // a sorted array of the window's numerics (O(W) insert/evict, no per-row re-sort);
    // values/list keep the raw window. Both cap at STREAMSTATS_WINDOW so cost is O(n·W).
    if (isOrderStat || isStringFn) {
      a.rawWindow.push(raw);
      if (isOrderStat && streamIsNum(raw)) sortedInsert(a.sortedNums, Number(raw));
      if (a.rawWindow.length > STREAMSTATS_WINDOW) {
        const evicted = a.rawWindow.shift();
        if (isOrderStat && streamIsNum(evicted)) sortedRemove(a.sortedNums, Number(evicted));
      }
    }

    let v: number | string | null;
    switch (fn) {
      case "count": v = a.n; break;
      case "sum": v = a.sum; break;
      case "sumsq": v = a.sumSq; break;
      case "avg": case "mean": v = a.numCount ? round4(a.sum / a.numCount) : 0; break;
      case "min": v = a.numCount ? a.min : 0; break;
      case "max": v = a.numCount ? a.max : 0; break;
      case "range": v = a.numCount ? a.max - a.min : 0; break;
      case "stddev": case "std": v = a.numCount ? round4(Math.sqrt(a.m2 / a.numCount)) : 0; break;
      case "variance": v = a.numCount ? round4(a.m2 / a.numCount) : 0; break;
      case "dc": case "distinct": v = a.distinct.size; break;
      case "mode": v = a.modeVal; break;
      case "first": v = a.n ? a.firstVal : null; break;
      case "last": v = a.n ? a.lastVal : null; break;
      case "values": case "list": v = computeStatValue(fn, a.rawWindow); break;
      default:
        // median / pN over the sorted window; any unknown fn → row count (matches
        // computeStatValue's default for non-percentile names).
        v = isOrderStat ? percentileCont(a.sortedNums, pFrac) : a.n;
        break;
    }
    return { ...r, [asName]: typeof v === "number" ? round4(v) : v };
  });
}

// Apply a single Filter condition against an in-memory row (post-enrichment filtering)
function applyInMemoryFilter(row: any, f: Filter): boolean {
  // Prefer rawField when it exists in row (handles rex/extract-extracted fields whose name was normalized)
  const effectiveField = (f.rawField && f.rawField in row) ? f.rawField : f.field;
  const rawVal = row[effectiveField];
  const rowStr = rawVal === null || rawVal === undefined ? "" : String(rawVal);
  // If the value is a field name that exists in the row, use that row value (field-vs-field comparison)
  const resolvedValue = (f.value in row) ? row[f.value] : f.value;
  const cmpStr = String(resolvedValue ?? f.value ?? "");
  switch (f.operator) {
    case "=": {
      // Null comparison: field = null → rawVal is null/undefined
      if (f.value === null || cmpStr.toLowerCase() === "null") return rawVal === null || rawVal === undefined;
      // Handle boolean comparison: ioc_match = true/false
      if (cmpStr.toLowerCase() === "true")  return rawVal === true || rawVal === "true" || rawVal === 1;
      if (cmpStr.toLowerCase() === "false") return rawVal === false || rawVal === "false" || rawVal === 0;
      return rowStr.toLowerCase() === cmpStr.toLowerCase();
    }
    case "!=": {
      // Null comparison: field != null → rawVal is not null/undefined
      if (f.value === null || cmpStr.toLowerCase() === "null") return rawVal !== null && rawVal !== undefined;
      if (cmpStr.toLowerCase() === "true")  return rawVal !== true && rawVal !== "true" && rawVal !== 1;
      if (cmpStr.toLowerCase() === "false") return rawVal === true || rawVal === "true" || rawVal === 1;
      return rowStr.toLowerCase() !== cmpStr.toLowerCase();
    }
    case ">":
    case "<":
    case ">=":
    case "<=": {
      // Severity/level fields rank by severity, not Number() — Number('high') is
      // NaN, so `where severity >= high` on enriched rows dropped every row.
      if (SEVERITY_LEVEL_FIELDS.has(effectiveField) || SEVERITY_LEVEL_FIELDS.has(f.field)) {
        const rowRank = SEVERITY_RANK[rowStr.toLowerCase()];
        const valRank = SEVERITY_RANK[cmpStr.toLowerCase()];
        if (rowRank === undefined || valRank === undefined) return false;
        return severityRankSatisfies(f.operator, rowRank, valRank);
      }
      const a = Number(rawVal), b = Number(resolvedValue);
      return f.operator === ">" ? a > b : f.operator === "<" ? a < b : f.operator === ">=" ? a >= b : a <= b;
    }
    case "contains":     return rowStr.toLowerCase().includes(cmpStr.toLowerCase());
    case "not_contains": return !rowStr.toLowerCase().includes(cmpStr.toLowerCase());
    case "ilike":
      // SQL ILIKE with % and _ wildcards, case-insensitive, matched in linear
      // time (see ilikeMatch — no ReDoS). Works for both literal and
      // field-vs-field right-hand sides since cmpStr is resolved per-row.
      return ilikeMatch(cmpStr.toLowerCase(), rowStr.toLowerCase());
    case "not_ilike":
      return !ilikeMatch(cmpStr.toLowerCase(), rowStr.toLowerCase());
    case "starts_with":
    case "startswith":   return rowStr.toLowerCase().startsWith(cmpStr.toLowerCase());
    case "ends_with":
    case "endswith":     return rowStr.toLowerCase().endsWith(cmpStr.toLowerCase());
    // NULL-inclusive complements of starts_with/ends_with (a null/absent value
    // does not start/end with the term, so it belongs in the NOT result).
    case "not_startswith": return !rowStr.toLowerCase().startsWith(cmpStr.toLowerCase());
    case "not_endswith":   return !rowStr.toLowerCase().endsWith(cmpStr.toLowerCase());
    case "is_null":      return rawVal === null || rawVal === undefined;
    case "is_not_null":  return rawVal !== null && rawVal !== undefined;
    case "between": {
      const n = Number(rawVal), lo = Number(f.value), hi = Number(f.value2 ?? f.value);
      return !isNaN(n) && !isNaN(lo) && !isNaN(hi) && n >= lo && n <= hi;
    }
    case "not_between": {
      // NULL-inclusive complement of `between` (matches the SQL path and the
      // other not_* operators). Without this case, `not_between` — produced by
      // the negation map and the `NOT port:80-443` shortcut — fell through to
      // `default: return true`, so the exclusion silently passed every row.
      const n = Number(rawVal), lo = Number(f.value), hi = Number(f.value2 ?? f.value);
      if (rawVal === null || rawVal === undefined || isNaN(n)) return true;
      return isNaN(lo) || isNaN(hi) || !(n >= lo && n <= hi);
    }
    case "in": {
      const raw3 = cmpStr.replace(/^[\[(]|[\])]$/g, "");
      const inVals = raw3.split(",").map(s => s.trim().replace(/^["']|["']$/g, "").toLowerCase());
      return inVals.includes(rowStr.toLowerCase());
    }
    case "not_in": {
      const raw4 = cmpStr.replace(/^[\[(]|[\])]$/g, "");
      const notInVals = raw4.split(",").map(s => s.trim().replace(/^["']|["']$/g, "").toLowerCase());
      return !notInVals.includes(rowStr.toLowerCase());
    }
    case "in_numeric": {
      // Multi-value numeric filter (e.g. `port:22,3389`, `port:443 port:80-100`).
      // Without this case it fell to `default: return true`, so a multi-port
      // filter on cold/CH-tier rows matched EVERY historical row and inflated
      // totalCount (the SQL hot-tier path handles in_numeric correctly).
      const n = Number(rawVal);
      if (isNaN(n)) return false;
      const nums = cmpStr.split(",").map(s => Number(s.trim())).filter(v => !isNaN(v));
      return nums.includes(n);
    }
    case "not_in_numeric": {
      // NULL-inclusive complement (matches the SQL path and the other not_*
      // operators): a null/non-numeric value is NOT one of the excluded ports,
      // so it belongs in the result. Without this, `NOT port:22,3389` passed
      // every historical row — a detection-evasion gap.
      if (rawVal === null || rawVal === undefined) return true;
      const n = Number(rawVal);
      if (isNaN(n)) return true;
      const nums = cmpStr.split(",").map(s => Number(s.trim())).filter(v => !isNaN(v));
      return !nums.includes(n);
    }
    case "regex": {
      if (f._userRegex === undefined) f._userRegex = safeRegex(f.value, "i");
      return f._userRegex ? regexTest(f._userRegex, rowStr.slice(0, 4096)) : false;
    }
    case "not_regex": {
      // Mirror the SQL path (which fails closed to 1=0 on an unsafe/invalid
      // pattern). Without this case, not_regex fell through to `default: return
      // true`, so a not_regex exclusion on a computed/eval field silently passed
      // every row — a detection-evasion gap in the same class as NULL-inclusive
      // negation.
      if (f._userRegex === undefined) f._userRegex = safeRegex(f.value, "i");
      return f._userRegex ? !regexTest(f._userRegex, rowStr.slice(0, 4096)) : false;
    }
    case "or_contains": {
      // Residual (cold/CH-tier) evaluation of the multi-value `category:` shortcut:
      // match if the row contains ANY term. Previously fell through to default:true,
      // silently passing every cold-tier row for a multi-category filter.
      const ocLc = rowStr.toLowerCase();
      return f.value.split(",").map(t => t.trim().toLowerCase()).filter(Boolean).some(t => ocLc.includes(t));
    }
    case "not_or_contains": {
      // NULL-inclusive complement: exclude the row if it contains ANY term. Without this
      // case a negated multi-category exclusion silently passed every cold-tier row
      // (detection-evasion class, same as not_regex/not_between).
      const nocLc = rowStr.toLowerCase();
      return !f.value.split(",").map(t => t.trim().toLowerCase()).filter(Boolean).some(t => nocLc.includes(t));
    }
    // Reference-set membership on a historical-tier or computed-field row: the
    // members were loaded for this tenant at execution time; without them both
    // directions fail closed rather than passing every row.
    case "in_referenceset":
    case "not_in_referenceset": return referenceSetMembershipInMemory(rowStr, f);
    default:             return true; // unknown operator — pass through
  }
}

// Content fields present verbatim in the normalized cold/ClickHouse tier row shape
// (see the fan-out branches). Residual filtering is restricted to these so we never
// over-filter on aliased/computed fields the tier rows don't carry (e.g. `_hostname`,
// the PG-only computed `severity`), which would drop valid historical rows.
const SAFE_TIER_FILTER_FIELDS = new Set([
  "level", "source", "sourceIp", "destinationIp", "category", "action",
  "protocol", "port", "user", "message", "threatScore", "hostname", "application",
]);

// In-memory CIDR containment mirroring the hot/warm SQL `<<=` (contained-by-or-
// equal). Returns true iff `ip` is inside `cidr`. IPv4 via a uint32 mask, IPv6 via
// a BigInt mask on the expanded 128-bit address. Cross-family (v4 ip vs v6 cidr, or
// vice-versa) is never contained. Used to re-apply net:/cidr:/ip:X/N shortcuts to
// historical-tier rows — the fan-out can't push a CIDR predicate down to CH/cold.
function ipv4ToUint32(ip: string): number | null {
  const m = ip.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (!m) return null;
  const o = [m[1], m[2], m[3], m[4]].map(Number);
  if (o.some(x => x > 255)) return null;
  return ((o[0] * 0x1000000) + (o[1] << 16) + (o[2] << 8) + o[3]) >>> 0;
}
function ipv6ToBigInt(ip: string): bigint | null {
  if (!ip.includes(":")) return null;
  const halves = ip.split("::");
  if (halves.length > 2) return null; // at most one "::"
  const head = halves[0] ? halves[0].split(":") : [];
  const tail = halves.length === 2 && halves[1] ? halves[1].split(":") : [];
  let groups: string[];
  if (halves.length === 2) {
    const missing = 8 - (head.length + tail.length);
    if (missing < 1) return null; // "::" must stand for ≥1 zero group
    groups = [...head, ...Array(missing).fill("0"), ...tail];
  } else {
    groups = head;
  }
  if (groups.length !== 8) return null;
  let v = 0n;
  for (const g of groups) {
    if (!/^[0-9a-fA-F]{1,4}$/.test(g)) return null;
    v = (v << 16n) | BigInt(parseInt(g, 16));
  }
  return v;
}
function ipInCidr(ip: string, cidr: string): boolean {
  const slash = cidr.lastIndexOf("/");
  if (slash < 0) return false;
  const net = cidr.slice(0, slash);
  const prefix = parseInt(cidr.slice(slash + 1), 10);
  if (!Number.isFinite(prefix) || prefix < 0) return false;
  if (ip.includes(":") || net.includes(":")) {
    // IPv6: both sides must be v6 (a v4 address is never inside a v6 subnet).
    if (prefix > 128 || ip.includes(":") !== net.includes(":")) return false;
    const a = ipv6ToBigInt(ip), n = ipv6ToBigInt(net);
    if (a === null || n === null) return false;
    if (prefix === 0) return true;
    const mask = (~0n << BigInt(128 - prefix)) & ((1n << 128n) - 1n);
    return (a & mask) === (n & mask);
  }
  if (prefix > 32) return false;
  const a = ipv4ToUint32(ip), n = ipv4ToUint32(net);
  if (a === null || n === null) return false;
  if (prefix === 0) return true;
  const mask = (0xffffffff << (32 - prefix)) >>> 0;
  return ((a & mask) >>> 0) === ((n & mask) >>> 0);
}

// Re-apply the query's filters to cold/CH tier rows in memory. The fan-out only
// pushes a handful of equality fields (level/source/sourceIp/category/search) down
// to the historical tier, so without this a long-range query like
// `logs last 90d action:denied` (or port:/user:/protocol:) returned EVERY historical
// row regardless of the filter — over-inclusive, wrong results, inflated totals.
// Exported for tests (tests/exql-custom-field-fanout.test.ts).
export function filterTierRows(rows: any[], filters: Filter[]): any[] {
  // `_cidr` (net:/cidr:/ip:X/N) isn't a verbatim row field — applied below as an
  // in-memory subnet containment over either IP. Without this a long-range
  // `net:10.0.0.0/24` returned every historical row regardless of subnet.
  const cidrFilters = filters.filter(f => f.field === "_cidr");
  const safe = filters.filter(f => SAFE_TIER_FILTER_FIELDS.has(f.field));
  // Custom-field predicates (np.labels.<name>). Applied against the row's
  // customFields map — present on CH rows when the query filtered on custom
  // fields (the column is selected on demand). Rows WITHOUT the map pass
  // through unfiltered: cold-tier rows and pre-column CH rows don't carry it,
  // and this pass follows the file's standing rule of over-including rather
  // than wrongly excluding when a tier can't answer a predicate.
  const labelFilters = filters.filter(f =>
    typeof f.field === "string" && f.field.startsWith("np.labels.") && f.field.length > 10);
  if (safe.length === 0 && cidrFilters.length === 0 && labelFilters.length === 0) return rows;

  // The `ip:X` shortcut pushes an equal-valued sourceIp/destinationIp PAIR meaning
  // "X as source OR destination" — the hot/warm SQL path OR-joins it. Applied as a
  // residual AND it would drop every historical row where X is only one side (a
  // silent false-negative), so detect the pair and OR it in memory instead.
  const srcIdx = safe.findIndex(f => f.field === "sourceIp" && f.operator === "=");
  const dstIdx = safe.findIndex(f => f.field === "destinationIp" && f.operator === "=");
  let ipEither: string | null = null;
  let andFilters = safe;
  if (srcIdx !== -1 && dstIdx !== -1 && safe[srcIdx].value === safe[dstIdx].value) {
    ipEither = String(safe[srcIdx].value).toLowerCase();
    andFilters = safe.filter((_, i) => i !== srcIdx && i !== dstIdx);
  }

  return rows.filter(r => {
    if (!andFilters.every(f => applyInMemoryFilter(r, f))) return false;
    if (ipEither !== null &&
        String(r.sourceIp ?? "").toLowerCase() !== ipEither &&
        String(r.destinationIp ?? "").toLowerCase() !== ipEither) return false;
    // Each _cidr filter must contain the source OR destination IP (mirrors the
    // hot/warm SQL `<<=` OR); multiple CIDR filters AND together. A NEGATED
    // subnet (`NOT net:…`) excludes a row matching on EITHER side — the same
    // De Morgan complement the SQL path applies (V89-001).
    for (const cf of cidrFilters) {
      const cidr = String(cf.value);
      const s = r.sourceIp != null && ipInCidr(String(r.sourceIp), cidr);
      const d = r.destinationIp != null && ipInCidr(String(r.destinationIp), cidr);
      if (isNegatedFilterOperator(cf.operator) ? (s || d) : (!s && !d)) return false;
    }
    // Custom-field predicates: resolve the value from the row's customFields
    // map under the label filter's key and reuse the standard operator
    // semantics via applyInMemoryFilter on a synthetic one-field row.
    if (labelFilters.length > 0 && r.customFields && typeof r.customFields === "object") {
      for (const lf of labelFilters) {
        const key = lf.field.slice(10);
        if (!applyInMemoryFilter({ [lf.field]: (r.customFields as Record<string, unknown>)[key] }, lf)) return false;
      }
    }
    return true;
  });
}

// Lookup keys for one IOC-comparable value, mirroring the LIVE matcher's
// normalization (realtimePipeline refreshIocCache/processFlushBatch): everything is
// compared LOWERCASED (domains, emails, hex hashes — the live cache lowercases every
// entry regardless of type, including URLs, so URLs get the same treatment here; no
// extra URL-specific canonicalization is invented), and IP values additionally match
// under every canonical textual spelling (canonicalIpVariants — IPv6 has many
// equal-value forms; invalid/non-IP input passes through unchanged, so this is a
// cheap no-op for non-IP values).
function iocLookupKeys(v: string): string[] {
  const keys = new Set<string>([v.toLowerCase()]);
  for (const k of canonicalIpVariants(v)) keys.add(k.toLowerCase());
  return [...keys];
}

// Exported for tests (tests/exql-ioclookup-case.test.ts).
export async function applyIOCLookup(rows: any[], field: string, tenantId: string | null): Promise<any[]> {
  const values = [...new Set(rows.map(r => r[field]).filter(Boolean).map(String))].slice(0, 500);
  if (values.length === 0) {
    return rows.map(r => ({ ...r, ioc_match: false, ioc_threat_level: null, ioc_type: null, ioc_confidence: null, ioc_source: null }));
  }
  try {
    // Case-insensitive candidate fetch (audit F-007): the live matcher lowercases
    // BOTH sides before comparing, but this lookup was byte-exact on the SQL
    // inArray AND the Map keys — so an IOC stored as `EvilDomain.COM` (or a row
    // value differing only in case / IPv6 spelling) fired in real-time detection
    // yet silently missed in ExQL hunting: false negatives during investigations.
    // Compare lower(value) against the lowercased row values plus their canonical
    // IP variants. Bounded: ≤500 row values, ≤4 variants each; ioc_entries is
    // tenant-scoped and moderate in size, so the lower() comparison is fine.
    const queryKeys = [...new Set(values.flatMap(iocLookupKeys))];
    const valueLower = sql<string>`lower(${iocEntries.value})`;
    const iocWhere = tenantId
      ? and(eq(iocEntries.tenantId, tenantId), eq(iocEntries.isActive, true), inArray(valueLower, queryKeys))
      : and(eq(iocEntries.isActive, true), inArray(valueLower, queryKeys));
    const matches: Array<{ value: string; threatLevel: string | null; type: string | null; confidence: number | null; source: string | null }> = await db.select({
      value: iocEntries.value,
      threatLevel: iocEntries.threatLevel,
      type: iocEntries.type,
      confidence: iocEntries.confidence,
      source: iocEntries.source,
    }).from(iocEntries).where(iocWhere);
    // Index each matched IOC under every canonical lowercased spelling of ITS
    // stored value — same shape as the live cache, which indexes IP IOCs under all
    // canonicalIpVariants and everything else under its single lowercased key.
    const iocMap = new Map<string, (typeof matches)[number]>();
    for (const m of matches) {
      for (const k of iocLookupKeys(String(m.value))) if (!iocMap.has(k)) iocMap.set(k, m);
    }
    return rows.map(r => {
      const val = String(r[field] ?? "");
      let ioc = val ? iocMap.get(val.toLowerCase()) : undefined;
      if (!ioc && val) {
        // IPv6 row value spelled differently from every indexed variant of the
        // stored IOC (e.g. row expanded, IOC compressed): try the row's own
        // canonical variants — mirrors the live matcher where variant expansion
        // guarantees the two sides meet on the compressed RFC 5952 form.
        for (const k of iocLookupKeys(val)) { ioc = iocMap.get(k); if (ioc) break; }
      }
      return {
        ...r,
        ioc_match: !!ioc,
        ioc_threat_level: ioc?.threatLevel ?? null,
        ioc_type: ioc?.type ?? null,
        ioc_confidence: ioc?.confidence ?? null,
        ioc_source: ioc?.source ?? null,
      };
    });
  } catch {
    return rows;
  }
}

// ── Helpers ──────────────────────────────────────────────────────────────────

// Apply where_or pipes to conditions, compiling each leg with `compile`.
// EXQL-BLADE-002: the BLADE/iocs/asset/rule/user/playbook/agent sources' AND
// where-loops understand field ALIASES (`severity` → threatLevel on iocs,
// `type` → assetType on assets, …) and non-column cases (an EXISTS subquery,
// a computed expression from lockedUntil) that the generic buildCondition()
// has no knowledge of — it only resolves a field that is a literal Drizzle
// property name on the table (previously used here via a thin `applyWhereOr`
// wrapper, now removed as dead code once every one of these 8 sources moved
// to its own `compile` function). Passing each source's own per-filter
// compiler here gives an OR-group leg EXACTLY the same field resolution as a
// plain `where` filter on that source, instead of silently matching nothing
// — or, before the EXQL-BLADE-002 fix to buildCondition's fallback, crashing
// the whole query with a raw "column does not exist" error — for an aliased
// field used inside `where … OR …`.
function applyWhereOrWith(pipes: Pipe[], compile: (f: Filter) => any, conditions: any[]): void {
  for (const p of pipes) {
    if (p.type === "where_or") {
      const orGroups = (p.args.orGroups as Filter[][]);
      const ors = orGroups.map(group => {
        // A source's AND where-loop silently SKIPS a filter its compiler
        // can't turn into a condition (e.g. a non-numeric riskScore literal)
        // — fine there, since the surrounding AND just has one fewer
        // restriction. Inside an OR leg there is no "skip": the leg must
        // resolve to something, so an uncompilable one fails closed rather
        // than silently vanishing from the alternation (which would widen
        // the OR instead of narrowing it).
        const andConds = group.map(f => compile(f) ?? sql`1=0`);
        return andConds.length === 1 ? andConds[0] : and(...andConds);
      });
      if (ors.length > 0) conditions.push(ors.length === 1 ? ors[0] : or(...ors));
    }
  }
}

// Numeric comparison against a text/JSONB expression whose value may be
// non-numeric. A bare `expr::numeric` throws a Postgres cast error the instant
// any matched row holds non-numeric text (common in heterogeneous JSONB
// payloads), aborting the whole query → the hunt silently returns nothing. This
// guards the cast: rows whose value isn't a plain number yield NULL (unmatched),
// and a non-numeric literal makes the comparison impossible → match nothing.
function numericCompare(expr: any, op: ">" | "<" | ">=" | "<=", value: any): any {
  const num = Number(value);
  if (value === "" || value === null || value === undefined || !Number.isFinite(num)) return sql`1=0`;
  const guarded = sql`(CASE WHEN (${expr}) ~ '^-?[0-9]+(\\.[0-9]+)?$' THEN (${expr})::numeric END)`;
  switch (op) {
    case ">":  return sql`${guarded} > ${num}`;
    case "<":  return sql`${guarded} < ${num}`;
    case ">=": return sql`${guarded} >= ${num}`;
    case "<=": return sql`${guarded} <= ${num}`;
  }
  return sql`1=0`;
}

function buildCondition(table: any, filter: Filter): any {
  // mitreTechnique is not a DB column — search in message field.
  //
  // The operator used to be discarded here: `NOT mitre:T1059` compiled to the
  // same positive ILIKE as `mitre:T1059`, so the exclusion returned exactly the
  // technique it excluded (V89-001). The comparison is NULL-safe before it is
  // complemented, so a row with no message stays in an exclusion it satisfies.
  if (filter.field === "mitreTechnique") {
    const vals = (filter.operator === "or_contains" || filter.operator === "not_or_contains")
      ? String(filter.value).split(",").map((v) => v.trim()).filter(Boolean)
      : [String(filter.value)];
    const any = or(...vals.map((v) => sql`COALESCE(${table.message}, '') ILIKE ${`%${escapeLike(v)}%`}`))!;
    return isNegatedFilterOperator(filter.operator) ? not(any) : any;
  }

  const validField = safeField(filter.field);

  // JSONB normalized_payload path: np.process.name → normalized_payload #>> '{process,name}'
  if (validField.startsWith("np.")) {
    const rawPath = validField.slice(3).replace(/\./g, ",");
    // Defense-in-depth: safeField() already validated, but confirm only safe chars before sql.raw
    if (!/^[a-zA-Z0-9_,]+$/.test(rawPath)) return sql`1=0`;
    const jsonExpr = sql.raw(`normalized_payload #>> '{${rawPath}}'`);
    // The same path as a jsonb NODE rather than as text, so an array can be
    // matched by MEMBER. `#>>` renders an array as its JSON text — `["a","b"]` —
    // and comparing against that is wrong in both directions: `= "a"` never
    // matches a list containing exactly "a", while `contains ","` matches every
    // list. 41 catalogued fields are arrays, so this was not an edge case; it is
    // the same defect as V87-001 on the search side. A non-array node falls to
    // the ELSE branch and behaves exactly as it always did.
    const jsonNode = sql.raw(`normalized_payload #> '{${rawPath}}'`);
    const anyMember = (pattern: string) => sql`(CASE WHEN jsonb_typeof(${jsonNode}) = 'array'
      THEN EXISTS (SELECT 1 FROM jsonb_array_elements_text(${jsonNode}) AS _m(v) WHERE _m.v ILIKE ${pattern})
      ELSE ${jsonExpr} ILIKE ${pattern} END)`;
    // Negation is "no member matches", not "the text does not match". NULL is
    // preserved as a match exactly as before — a missing field satisfies a
    // negation rather than being dropped from the result.
    const noMember = (pattern: string) => sql`(${jsonExpr} IS NULL OR NOT ${anyMember(pattern)})`;
    switch (filter.operator) {
      case "=":
        if (filter.value === null || filter.value === "null") return sql`${jsonExpr} IS NULL`;
        return anyMember(escapeLike(filter.value));
      case "!=":
        if (filter.value === null || filter.value === "null") return sql`${jsonExpr} IS NOT NULL`;
        return noMember(escapeLike(filter.value));
      case "contains":    return anyMember("%" + escapeLike(filter.value) + "%");
      case "not_contains":return noMember("%" + escapeLike(filter.value) + "%");
      case "starts_with": return anyMember(escapeLike(filter.value) + "%");
      case "ends_with":   return anyMember("%" + escapeLike(filter.value));
      case "not_startswith": return noMember(escapeLike(filter.value) + "%");
      case "not_endswith":   return noMember("%" + escapeLike(filter.value));
      case ">":           return numericCompare(jsonExpr, ">", filter.value);
      case "<":           return numericCompare(jsonExpr, "<", filter.value);
      case ">=":          return numericCompare(jsonExpr, ">=", filter.value);
      case "<=":          return numericCompare(jsonExpr, "<=", filter.value);
      case "is_null":     return sql`${jsonExpr} IS NULL`;
      case "is_not_null": return sql`${jsonExpr} IS NOT NULL`;
      case "regex": {
        if (!safeRegex(filter.value)) return sql`1=0`;
        return sql`(CASE WHEN jsonb_typeof(${jsonNode}) = 'array'
          THEN EXISTS (SELECT 1 FROM jsonb_array_elements_text(${jsonNode}) AS _m(v) WHERE _m.v ~* ${filter.value})
          ELSE ${jsonExpr} ~* ${filter.value} END)`;
      }
      case "in_referenceset":
      case "not_in_referenceset": return referenceSetMembershipJsonSql(jsonNode, jsonExpr, filter);
      default: return anyMember(escapeLike(filter.value));
    }
  }

  // JSONB raw_payload path: rp.field → raw_payload #>> '{field}'
  if (validField.startsWith("rp.")) {
    const rawPath = validField.slice(3).replace(/\./g, ",");
    // Defense-in-depth: safeField() already validated, but confirm only safe chars before sql.raw
    if (!/^[a-zA-Z0-9_,]+$/.test(rawPath)) return sql`1=0`;
    const jsonExpr = sql.raw(`raw_payload #>> '{${rawPath}}'`);
    switch (filter.operator) {
      case "=":
        if (filter.value === null || filter.value === "null") return sql`${jsonExpr} IS NULL`;
        return sql`${jsonExpr} ILIKE ${escapeLike(filter.value)}`;
      case "!=":
        if (filter.value === null || filter.value === "null") return sql`${jsonExpr} IS NOT NULL`;
        return sql`(${jsonExpr} IS NULL OR ${jsonExpr} NOT ILIKE ${escapeLike(filter.value)})`;
      case "contains":    return sql`${jsonExpr} ILIKE ${"%" + escapeLike(filter.value) + "%"}`;
      case "not_contains":return sql`(${jsonExpr} IS NULL OR ${jsonExpr} NOT ILIKE ${"%" + escapeLike(filter.value) + "%"})`;
      case "starts_with":
      case "startswith":  return sql`${jsonExpr} ILIKE ${escapeLike(filter.value) + "%"}`;
      case "ends_with":
      case "endswith":    return sql`${jsonExpr} ILIKE ${"%" + escapeLike(filter.value)}`;
      case "not_startswith": return sql`(${jsonExpr} IS NULL OR ${jsonExpr} NOT ILIKE ${escapeLike(filter.value) + "%"})`;
      case "not_endswith":   return sql`(${jsonExpr} IS NULL OR ${jsonExpr} NOT ILIKE ${"%" + escapeLike(filter.value)})`;
      case ">":           return numericCompare(jsonExpr, ">", filter.value);
      case "<":           return numericCompare(jsonExpr, "<", filter.value);
      case ">=":          return numericCompare(jsonExpr, ">=", filter.value);
      case "<=":          return numericCompare(jsonExpr, "<=", filter.value);
      case "is_null":     return sql`${jsonExpr} IS NULL`;
      case "is_not_null": return sql`${jsonExpr} IS NOT NULL`;
      case "regex": {
        if (!safeRegex(filter.value)) return sql`1=0`;
        return sql`${jsonExpr} ~* ${filter.value}`;
      }
      case "in_referenceset":
      case "not_in_referenceset": return referenceSetMembershipSql(jsonExpr, filter);
      default: return sql`${jsonExpr} ILIKE ${escapeLike(filter.value)}`;
    }
  }

  // EXQL-BLADE-002: `validField` passed safeField() (it's in the GLOBAL
  // ALLOWED_EXQL_FIELDS set, unioned across every ExQL source), but that says
  // nothing about whether THIS table has a column under that exact name — a
  // field one source's executor treats as an alias for a differently-named
  // column (`severity` → iocEntries.threatLevel, `type` → networkAssets
  // .assetType, …) is not a literal Drizzle property on the table. Every
  // BLADE/iocs/asset/rule/user/playbook/agent OR-group leg now resolves
  // through that source's own per-filter compiler (applyWhereOrWith), which
  // DOES know the alias table, so this fallback should no longer be reached
  // for a field one of those sources actually supports — only for a field
  // genuinely foreign to the table (an OR-group field from a different
  // source entirely, or a future caller that, like the old generic
  // `applyWhereOr`, hands buildCondition a raw field with no alias
  // resolution). The old fallback, `sql.raw(`"${validField}"`)`, embedded
  // that name straight into the query as a bare column reference: Postgres
  // then rejected the WHOLE query with a raw "column does not exist" error
  // (confirmed live: `assets | where macAddress contains AA OR destinationIp
  // = 1.2.3.4` crashed instead of just not matching on the second leg). Fail
  // closed instead, consistent with every other uncompilable filter in this
  // function (e.g. the
  // ReDoS-rejected regex branch) — the OR leg contributes nothing rather
  // than taking the whole query down.
  if (!table[validField]) return sql`1=0`;
  const col = table[validField];
  // Timestamp columns cannot be cast to ::numeric directly — use EXTRACT(EPOCH FROM …) for numeric comparisons
  const TIMESTAMP_FIELDS = new Set(["timestamp", "createdAt", "created_at", "updatedAt", "updated_at", "aiTriagedAt", "ai_triaged_at", "lastLoginAt", "last_login_at", "lockedUntil", "locked_until"]);
  const isTimestampField = TIMESTAMP_FIELDS.has(validField) || TIMESTAMP_FIELDS.has(filter.field);
  // Boolean columns need explicit casting to avoid string comparison against boolean column
  const BOOLEAN_FIELDS = new Set(["isSecurityRelevant", "isActive", "isEnabled"]);
  const isBoolField = BOOLEAN_FIELDS.has(validField);
  // Severity/level ordered comparisons rank by severity, not lexicographically.
  // A raw `${col} >= 'high'` is a TEXT compare in Postgres ('critical' < 'high'),
  // so `severity >= high` both admitted low/medium AND excluded critical. Expand
  // to the set of stored tokens that satisfy the rank comparison.
  const isSeverityField = SEVERITY_LEVEL_FIELDS.has(validField) || SEVERITY_LEVEL_FIELDS.has(filter.field);
  if (isSeverityField && ORDERED_OPS.has(filter.operator)) {
    // Union of both domains' tokens; tokens absent from this column simply never match.
    const toks = severityTokensFor(filter.operator, filter.value, Object.keys(SEVERITY_RANK));
    if (toks) return toks.length ? inArray(sql`LOWER(${col})` as any, toks) : sql`1=0`;
  }
  switch (filter.operator) {
    case "=":
      if (filter.value === null || filter.value === "null") return sql`${col} IS NULL`;
      if (isBoolField) return sql`${col} = ${filter.value.toLowerCase() === "true"}`;
      return eq(col, filter.value);
    case "!=":
      if (filter.value === null || filter.value === "null") return sql`${col} IS NOT NULL`;
      if (isBoolField) return sql`${col} != ${filter.value.toLowerCase() === "true"}`;
      // NULL-inclusive: under SQL 3-valued logic `col <> v` is NULL (excluded)
      // when col IS NULL, so a plain ne() silently drops every row where the
      // field is absent — exactly where sparse/malformed attacker telemetry
      // hides. A security exclusion filter must be exhaustive, so include NULLs.
      return sql`(${col} IS NULL OR ${col} <> ${filter.value})`;
    // For numeric DB columns (threatScore, port, etc.) cast to ::numeric to support decimal literals.
    // For text/varchar columns with non-numeric values, use plain text comparison instead.
    // Timestamp columns use EXTRACT(EPOCH FROM …) for numeric comparisons.
    case ">": {
      if (isTimestampField) {
        // Date string (ISO format) → direct timestamp cast; epoch seconds → epoch extraction
        const isDateStr = /^\d{4}-\d{2}-\d{2}/.test(filter.value);
        return isDateStr ? sql`${col} > ${filter.value}::timestamp` : sql`EXTRACT(EPOCH FROM ${col}) > ${filter.value}::numeric`;
      }
      const isNum = !isNaN(Number(filter.value)) && filter.value !== "";
      return isNum ? sql`${col}::numeric > ${filter.value}::numeric` : sql`${col} > ${filter.value}`;
    }
    case "<": {
      if (isTimestampField) {
        const isDateStr = /^\d{4}-\d{2}-\d{2}/.test(filter.value);
        return isDateStr ? sql`${col} < ${filter.value}::timestamp` : sql`EXTRACT(EPOCH FROM ${col}) < ${filter.value}::numeric`;
      }
      const isNum = !isNaN(Number(filter.value)) && filter.value !== "";
      return isNum ? sql`${col}::numeric < ${filter.value}::numeric` : sql`${col} < ${filter.value}`;
    }
    case ">=": {
      if (isTimestampField) {
        const isDateStr = /^\d{4}-\d{2}-\d{2}/.test(filter.value);
        return isDateStr ? sql`${col} >= ${filter.value}::timestamp` : sql`EXTRACT(EPOCH FROM ${col}) >= ${filter.value}::numeric`;
      }
      const isNum = !isNaN(Number(filter.value)) && filter.value !== "";
      return isNum ? sql`${col}::numeric >= ${filter.value}::numeric` : sql`${col} >= ${filter.value}`;
    }
    case "<=": {
      if (isTimestampField) {
        const isDateStr = /^\d{4}-\d{2}-\d{2}/.test(filter.value);
        return isDateStr ? sql`${col} <= ${filter.value}::timestamp` : sql`EXTRACT(EPOCH FROM ${col}) <= ${filter.value}::numeric`;
      }
      const isNum = !isNaN(Number(filter.value)) && filter.value !== "";
      return isNum ? sql`${col}::numeric <= ${filter.value}::numeric` : sql`${col} <= ${filter.value}`;
    }
    case "contains": {
      // Smart route: single-token alphanumeric keyword on the message
      // column → tsvector GIN index (2-3x faster, 60% smaller index
      // than the trigram path). Anything else (multi-word, hyphens,
      // wildcards, hex strings, IPs, CVE-IDs) → trigram via ILIKE
      // because tsvector tokenises on punctuation and would split them.
      //
      // The two indexes are complementary; PG can use either based on
      // which operator we emit.
      if (validField === "message" && isSingleTsvectorToken(filter.value)) {
        const tok = filter.value.toLowerCase();
        return sql`to_tsvector('simple', ${col}) @@ to_tsquery('simple', ${tok})`;
      }
      return ilike(col, `%${escapeLike(filter.value)}%`);
    }
    case "not_contains": {
      // NULL-inclusive negation (see `!=`): a NULL field is not "containing" the
      // term, so it belongs in the exclusion result.
      if (validField === "message" && isSingleTsvectorToken(filter.value)) {
        const tok = filter.value.toLowerCase();
        return sql`(${col} IS NULL OR NOT (to_tsvector('simple', ${col}) @@ to_tsquery('simple', ${tok})))`;
      }
      return sql`(${col} IS NULL OR ${col} NOT ILIKE ${"%" + escapeLike(filter.value) + "%"})`;
    }
    // ilike/like: user supplies the full pattern (may include % wildcards themselves)
    case "ilike":      return sql`${col} ILIKE ${filter.value}`;
    case "not_ilike":  return sql`(${col} IS NULL OR ${col} NOT ILIKE ${filter.value})`;
    case "or_contains": {
      const ocTerms = filter.value.split(",").map(t => t.trim()).filter(Boolean);
      if (ocTerms.length === 0) return sql`1=1`;
      return ocTerms.length === 1 ? ilike(col, `%${escapeLike(ocTerms[0])}%`) : or(...ocTerms.map(t => ilike(col, `%${escapeLike(t)}%`)));
    }
    case "not_or_contains": {
      // NULL-inclusive complement of or_contains: exclude rows matching ANY term.
      // A NULL/absent value matches no term, so it belongs in the exclusion result.
      const nocTerms = filter.value.split(",").map(t => t.trim()).filter(Boolean);
      if (nocTerms.length === 0) return sql`1=1`;
      return sql`(${col} IS NULL OR NOT (${sql.join(nocTerms.map(t => sql`${col} ILIKE ${"%" + escapeLike(t) + "%"}`), sql` OR `)}))`;
    }
    case "starts_with":
    case "startswith":  return ilike(col, `${escapeLike(filter.value)}%`);
    case "ends_with":
    case "endswith":    return ilike(col, `%${escapeLike(filter.value)}`);
    // NULL-inclusive complements (see not_contains): a NULL row does not start/
    // end with the term, so it belongs in the exclusion set.
    case "not_startswith": return sql`(${col} IS NULL OR ${col} NOT ILIKE ${escapeLike(filter.value) + "%"})`;
    case "not_endswith":   return sql`(${col} IS NULL OR ${col} NOT ILIKE ${"%" + escapeLike(filter.value)})`;
    case "is_null":     return sql`${col} IS NULL`;
    case "is_not_null": return sql`${col} IS NOT NULL`;
    case "between": {
      const v2 = filter.value2 ?? filter.value;
      const n1 = Number(filter.value), n2 = Number(v2);
      // Cast to numeric to handle float comparisons against integer columns
      if (!isNaN(n1) && !isNaN(n2)) return sql`${col}::numeric >= ${n1} AND ${col}::numeric <= ${n2}`;
      return sql`${col}::numeric >= ${filter.value} AND ${col}::numeric <= ${v2}`;
    }
    case "not_between": {
      const nb_v2 = filter.value2 ?? filter.value;
      const nb_n1 = Number(filter.value), nb_n2 = Number(nb_v2);
      // NULL-inclusive negation (see `!=`/`not_in`): a NULL row is "not between"
      // any range, so it must be RETURNED. Without the `IS NULL` disjunct SQL
      // three-valued logic drops NULLs — the detection-evasion class the engine
      // fixes for every other negation operator (and the in-memory not_between).
      if (!isNaN(nb_n1) && !isNaN(nb_n2)) return sql`(${col} IS NULL OR ${col}::numeric < ${nb_n1} OR ${col}::numeric > ${nb_n2})`;
      return sql`(${col} IS NULL OR ${col}::numeric < ${filter.value} OR ${col}::numeric > ${nb_v2})`;
    }
    case "regex": {
      if (!safeRegex(filter.value)) return sql`1=0`;
      return sql`${col} ~* ${filter.value}`;
    }
    case "not_regex": {
      // Fail CLOSED (match nothing), like the positive `regex` case. Failing open
      // (1=1) silently voids an analyst's exclusion filter when the pattern is
      // rejected by the ReDoS guard, returning the full result set.
      if (!safeRegex(filter.value)) return sql`1=0`;
      // NULL-inclusive negation (see `!=`).
      return sql`(${col} IS NULL OR NOT (${col} ~* ${filter.value}))`;
    }
    case "in": {
      // Strip surrounding brackets from [a,b,c] or (a,b,c) syntax
      const raw = filter.value.replace(/^[\[(]|[\])]$/g, "").trim();
      const sep = raw.includes("|") ? "|" : ",";
      const terms = raw.split(sep).map(t => t.trim().replace(/^["']|["']$/g, "")).filter(Boolean);
      if (terms.length === 0) return sql`1=1`;
      // If all terms are numeric, use exact integer IN list (avoids ILIKE on numeric
      // columns) — but NOT for `message`: it holds full log lines, so an integer IN
      // list against it compiles to `message IN ('4624','4625')` (exact string
      // equality on a whole line), which can never hit → a silent 0-row false
      // negative for a realistic hunt like `message in 4624,4625` (Windows Event IDs)
      // or `message in 22,3389` (ports named in raw text). Route `message` to the
      // substring branch below regardless of term shape.
      const nums = terms.map(Number);
      if (validField !== "message" && nums.every(n => !isNaN(n) && isFinite(n))) {
        return inArray(col as any, nums);
      }
      // The free-text `message` column stores full log lines, so an IN list of
      // keywords (e.g. "mimikatz OR powershell" → message IN mimikatz|powershell)
      // must match as substrings — exact equality would never hit. Mirror the
      // `contains` smart-routing: tsvector for single tokens, ILIKE otherwise.
      if (validField === "message") {
        return or(...terms.map(term =>
          isSingleTsvectorToken(term)
            ? sql`to_tsvector('simple', ${col}) @@ to_tsquery('simple', ${term.toLowerCase()})`
            : ilike(col, `%${escapeLike(term)}%`)
        ));
      }
      // String IN: use exact equality OR (safer than ILIKE for enum-like fields)
      return or(...terms.map(term => eq(col, term)));
    }
    case "not_in": {
      const raw2 = filter.value.replace(/^[\[(]|[\])]$/g, "").trim();
      const sep2 = raw2.includes("|") ? "|" : ",";
      const terms2 = raw2.split(sep2).map(t => t.trim().replace(/^["']|["']$/g, "")).filter(Boolean);
      if (terms2.length === 0) return sql`1=1`;
      const nums2 = terms2.map(Number);
      // NULL-inclusive negation (see `!=`): NOT IN / <> both drop NULL rows.
      if (nums2.every(n => !isNaN(n) && isFinite(n))) {
        return sql`(${col} IS NULL OR ${not(inArray(col as any, nums2))})`;
      }
      return sql`(${col} IS NULL OR ${and(...terms2.map(term => ne(col, term)))})`;
    }
    case "in_numeric": {
      // Exact numeric IN list — for port/numeric fields with OR
      const vals = filter.value.split(",").map(t => t.trim()).filter(Boolean);
      if (vals.length === 0) return sql`1=1`;
      const nums = vals.map(v => Number(v)).filter(n => !isNaN(n));
      if (nums.length === 0) return sql`1=1`;
      return inArray(col as any, nums);
    }
    case "not_in_numeric": {
      const ni_vals = filter.value.split(",").map(t => t.trim()).filter(Boolean);
      if (ni_vals.length === 0) return sql`1=1`;
      const ni_nums = ni_vals.map(v => Number(v)).filter(n => !isNaN(n));
      if (ni_nums.length === 0) return sql`1=1`;
      // NULL-inclusive negation (see `not_in`): a bare NOT IN drops NULL rows.
      // `NOT port:22,23` must still return non-network events whose port is NULL.
      return sql`(${col} IS NULL OR ${not(inArray(col as any, ni_nums))})`;
    }
    case "in_referenceset":
    case "not_in_referenceset": return referenceSetMembershipSql(col, filter);
    default: return eq(col, filter.value);
  }
}

// ── Operator-aware helpers for the alerts/offenses source builders ──────────
// The logs path (buildCondition) already handles negation/exclusion operators
// NULL-inclusively; the alerts and offenses builders historically looked at the
// FIELD only and ignored the OPERATOR, so `status != resolved` returned only
// resolved and `message not_contains foo` returned rows that DO contain foo —
// the exact opposite of the request. These helpers restore correct, NULL-
// inclusive negation (a row whose field is NULL is not the excluded value, so an
// exclusion filter must return it — mirrors buildCondition).
function isNegLike(op: string): boolean {
  return op === "not_contains" || op === "not_ilike" || op === "!=";
}
// Exact eq / NULL-inclusive not-equal for enum-ish columns (status, severity, category=).
function sourceEq(col: any, value: string, op: string): any {
  return op === "!=" ? sql`(${col} IS NULL OR ${col} <> ${value})` : eq(col, value as any);
}
// Substring contains / NULL-inclusive NOT-contains for free-text columns.
function sourceLike(col: any, value: string, op: string): any {
  const pat = `%${escapeLike(value)}%`;
  return isNegLike(op) ? sql`(${col} IS NULL OR ${col} NOT ILIKE ${pat})` : ilike(col, pat);
}
// IN / NULL-inclusive NOT IN over a value set.
function sourceInList(col: any, values: string[], op: string): any {
  const uniq = [...new Set(values.map(v => v.trim()).filter(v => v.length))];
  if (!uniq.length) return op === "not_in" ? sql`1=1` : sql`1=0`;
  const list = sql.join(uniq.map(v => sql`${v}`), sql`, `);
  return op === "not_in" ? sql`(${col} IS NULL OR ${col} NOT IN (${list}))` : sql`${col} IN (${list})`;
}

function buildAlertCondition(filter: Filter): any {
  const op = filter.operator;
  // Map security_logs level values to alert severity equivalents so that
  // "alerts level:error" or "alerts sev:high" work naturally across both tables.
  const ALERT_LEVEL_TO_SEV: Record<string, string[]> = {
    error: ["critical", "high"],
    warn:  ["medium"],
    info:  ["low", "informational"],
    debug: ["debug"],
    critical: ["critical"],
    high:  ["high"],
    medium: ["medium"],
    low:   ["low"],
  };
  if (filter.field === "severity" || filter.field === "level") {
    // Ordered comparison (severity >= high) — rank within the alerts.severity
    // domain instead of falling through to an exact eq() that drops everything
    // above/below the given level (e.g. `severity >= high` returned only 'high').
    if (ORDERED_OPS.has(filter.operator)) {
      const domain = ["informational", "low", "medium", "high", "critical"];
      const matches = severityTokensFor(filter.operator, filter.value, domain);
      if (matches) {
        if (matches.length === 0) return sql`1=0`;
        return matches.length === 1 ? eq(alerts.severity, matches[0] as any) : or(...matches.map(v => eq(alerts.severity, v as any)));
      }
    }
    if (op === "in" || op === "not_in") {
      const vals = filter.value.split(",").flatMap(v => ALERT_LEVEL_TO_SEV[v.trim().toLowerCase()] ?? [v.trim()]);
      return sourceInList(alerts.severity, vals, op);
    }
    const sevVals = [...new Set(ALERT_LEVEL_TO_SEV[filter.value.toLowerCase()] ?? [filter.value])];
    // `severity != high` must exclude ALL of high's mapped values, NULL-inclusively.
    if (op === "!=") return sourceInList(alerts.severity, sevVals, "not_in");
    return sevVals.length === 1 ? eq(alerts.severity, sevVals[0] as any) : or(...sevVals.map(v => eq(alerts.severity, v as any)));
  }
  if (filter.field === "status") {
    if (op === "in" || op === "not_in") return sourceInList(alerts.status, filter.value.split(","), op);
    return sourceEq(alerts.status, filter.value, op);
  }
  if (filter.field === "category") {
    if (op === "contains" || op === "ilike" || isNegLike(op)) return sourceLike(alerts.category, filter.value, op);
    return sourceEq(alerts.category, filter.value, op);
  }
  if (filter.field === "message") {
    // NULL-inclusive negation must exclude the term from BOTH title and description.
    return isNegLike(op)
      ? and(sourceLike(alerts.title, filter.value, op), sourceLike(alerts.description, filter.value, op))
      : or(sourceLike(alerts.title, filter.value, "contains"), sourceLike(alerts.description, filter.value, "contains"));
  }
  if (filter.field === "title")      return sourceLike(alerts.title, filter.value, op);
  if (filter.field === "assignedTo") return sourceLike(alerts.assignedTo, filter.value, op);
  if (filter.field === "source")     return sourceLike(alerts.title, filter.value, op);
  if (filter.field === "sourceIp" || filter.field === "destinationIp") {
    // The alerts table has NO source_ip/destination_ip column — the IPs live in
    // metadata JSONB (same predicate the federated IP-pivot in routes.ts uses:
    // `metadata->>'sourceIp'` / `metadata->>'destinationIp'`). Without this case
    // both fields fell through to `1=1`, so `alerts ip:X` silently matched
    // EVERY alert in the tenant instead of the ones tied to that IP.
    const key = filter.field === "sourceIp" ? "sourceIp" : "destinationIp";
    const col = sql`(${alerts.metadata}->>${key})`;
    if (op === "in" || op === "not_in") return sourceInList(col, filter.value.split(","), op);
    return sourceEq(col, filter.value, op);
  }
  return sql`1=1`;
}

// Build a raw SQL fragment for a field that may be a JSONB path (np.* / rp.*)
function fieldSqlExpr(field: string): string {
  if (field.startsWith("np.")) {
    const rawPath = field.slice(3).replace(/\./g, ",");
    if (!/^[a-zA-Z0-9_,]+$/.test(rawPath)) return `"source"`;
    return `normalized_payload #>> '{${rawPath}}'`;
  }
  if (field.startsWith("rp.")) {
    const rawPath = field.slice(3).replace(/\./g, ",");
    if (!/^[a-zA-Z0-9_,]+$/.test(rawPath)) return `"source"`;
    return `raw_payload #>> '{${rawPath}}'`;
  }
  return `"${dbColName(field)}"`;
}

/**
 * Warn when an aggregation's time range starts before the warm-retention
 * boundary. SQL aggregations run on Postgres only (the hot/warm tier); rows
 * already tiered out to the historical store (ClickHouse / cold Parquet) are NOT
 * counted, so a long-range aggregation undercounts. `count` is mergeable and IS
 * completed via fanoutCountAggregation (which strips this warning on success);
 * non-mergeable aggregations (avg/distinct/percentile/…) — and `count` when a
 * filter can't be pushed to CH — keep this honest partial label instead of
 * returning a silently-wrong number. Pure + exported for tests.
 */
export function longRangeCoverageWarning(
  sinceMs: number | null | undefined, nowMs: number, boundaryDays: number,
): string | null {
  if (sinceMs == null) return null;
  if (nowMs - sinceMs <= boundaryDays * 86_400_000) return null;
  return `Aggregation covers only the hot/warm tier (~${boundaryDays}d). The query range ` +
    `starts before the warm-retention boundary, so logs already moved to the historical ` +
    `tier (ClickHouse/cold) are NOT included in these totals — the counts undercount older ` +
    `data. Narrow the time range, or run the equivalent row query (which fans out to the ` +
    `historical tier) for complete results.`;
}

// ── Long-range COUNT fan-out to the historical tier (mergeable partial agg) ───
// SQL aggregations run on Postgres (hot/warm) only. For `count` — which IS
// mergeable (partial counts sum) — we complete the number by adding ClickHouse's
// count for the older, PG-evicted window, so a long-range `stats count` is
// correct rather than merely labeled partial. Only when EVERY filter is
// CH-pushable (else CH would over-count) and, for group-by, a single group field
// that maps to a CH column. Best-effort: any issue leaves the honest partial.

// ExQL field → physical ClickHouse column (fixed allowlist; never caller input).
const AGG_FIELD_TO_CH_COL: Record<string, string> = {
  source: "source", level: "level", category: "category",
  sourceIp: "source_ip", source_ip: "source_ip",
  destinationIp: "dest_ip", destination_ip: "dest_ip",
  user: "user", action: "action", protocol: "protocol",
  port: "port", hostname: "hostname", application: "application",
};

// ── multi-tier `head` / `tail` end-selection (exported for tests) ──────────────
// A merged tier pool is re-sorted into DISPLAY order before it's cut down to N.
// `head N` takes the first N of that order; `tail N` takes the last N. Getting the
// cut right is only half of it — each tier must also be READ from the same end, or
// the pool never contains the rows the cut is supposed to choose from.

/** Take N from the correct end of a display-sorted pool: head = first N, tail = last N. */
export function sliceTierEnd<T>(arr: T[], n: number, tailMode: boolean): T[] {
  if (n <= 0) return [];
  return tailMode ? arr.slice(-n) : arr.slice(0, n);
}

/**
 * Which end each historical tier (ClickHouse / cold Parquet) must be READ from.
 * XOR of "this is a tail" and "display order is ascending": a `tail` on the default
 * newest-first display needs the OLDEST rows, while a `tail` on `sort … asc` needs
 * the newest. Reading the wrong end makes the merge structurally unable to return
 * the right answer — the rows simply aren't in the pool.
 */
export function tierReadsOldestFirst(tailMode: boolean, displayAsc: boolean): boolean {
  return tailMode !== displayAsc;
}

/**
 * Assemble the "results may be incomplete" WARNING suffix for a cold-tier read
 * result, so a PARTIAL cold answer can never be presented in the query plan as a
 * complete one. Each cause is surfaced identically wherever the cold tier is
 * consulted (the CH gap-fill path and the CH-off cold-only path both call this):
 *   - remoteFilesFailed  — remote objects that couldn't be fetched/decoded
 *   - filesFailed        — local objects missing/corrupt/undecryptable
 *   - remoteTruncated    — per-query remote transfer cap (files/bytes) hit
 *   - filesTruncated      — candidate-file SELECTION capped at maxFiles: MORE
 *     eligible cold objects matched than we agreed to open, so the overflow was
 *     never read. This last one was the gap: the cap dropped candidates silently.
 * Returns a "; WARNING: …" string (possibly empty) to append to queryPlan.reason.
 * Exported for tests.
 */
export function buildColdWarnings(cold: {
  remoteFilesFailed?: number;
  filesFailed?: number;
  remoteTruncated?: boolean;
  filesTruncated?: boolean;
  filesTruncatedCount?: number;
}): string {
  return (
    ((cold.remoteFilesFailed ?? 0) > 0 ? `; WARNING: ${cold.remoteFilesFailed} remote cold object(s) could not be read — results may be incomplete` : "") +
    ((cold.filesFailed ?? 0) > 0 ? `; WARNING: ${cold.filesFailed} local cold object(s) could not be read (missing/corrupt/undecryptable) — results may be incomplete` : "") +
    (cold.remoteTruncated ? `; WARNING: remote cold read truncated at a per-query cap (COLD_REMOTE_MAX_FILES / COLD_REMOTE_MAX_TOTAL_BYTES) — results may be incomplete` : "") +
    (cold.filesTruncated ? `; WARNING: ${cold.filesTruncatedCount || "additional"} cold object(s) not scanned — candidate set capped at maxFiles; narrow the time range for complete results` : "")
  );
}

/** Extract CH-pushable equality filters; ok:false if ANY filter can't be represented. Exported for tests. */
export function extractPushableCountFilters(parsed: ParsedQuery): { ok: boolean; level?: string; source?: string; sourceIp?: string; destIp?: string; category?: string; action?: string; protocol?: string; user?: string; port?: number; search?: string; customFields?: Record<string, string> } {
  const out: any = { ok: true };
  if (parsed.pipes.some(p => p.type === "where_or")) return { ok: false }; // OR can't be flattened
  const flat: Array<{ field: string; operator: string; value: any }> = [
    ...parsed.filters,
    ...parsed.pipes.filter(p => p.type === "where").map(p => p.args as any),
  ];

  // `ip:X` desugars to an equal-valued sourceIp + destinationIp PAIR that means
  // "X as source OR destination" (see parseFilters, and the OR the PG path builds
  // for it). Every filter below is ANDed into the ClickHouse WHERE, so pushing
  // both halves of that pair would ask for source_ip = X AND dest_ip = X — a
  // strictly narrower predicate that counts only self-to-self traffic.
  //
  // That is worse than the missing push-down it would replace: the fan-out hands
  // its result to stripIfComplete, which REMOVES the coverage warning, so a
  // near-zero UNDERCOUNT would be presented to the analyst as the exact answer
  // for the one query shape ("show me everything involving this IP") most likely
  // to be run during an incident. CHCountOptions cannot express OR, so refuse and
  // keep the honest hot/warm partial.
  const _srcEq = flat.find(f => (f.field === "sourceIp" || f.field === "source_ip") && f.operator === "=");
  const _dstEq = flat.find(f => (f.field === "destinationIp" || f.field === "destination_ip" || f.field === "dest_ip") && f.operator === "=");
  if (_srcEq && _dstEq && String(_srcEq.value) === String(_dstEq.value)) return { ok: false };

  for (const f of flat) {
    if (f.field === "message" && f.operator === "contains") { out.search = String(f.value); continue; }
    if (f.operator !== "=") return { ok: false };
    // Custom-field equality (np.labels.<name>) maps to the custom_fields Map
    // column: custom_fields['name'] = value. Only `=` reaches here (the guard
    // above already refused every other operator), so the pushed predicate is
    // exact and the count stays honest.
    if (f.field.startsWith("np.labels.") && f.field.length > 10) {
      (out.customFields ??= {})[f.field.slice(10)] = String(f.value);
      continue;
    }
    switch (f.field) {
      case "level":     out.level = String(f.value); break;
      case "source":    out.source = String(f.value); break;
      case "sourceIp":
      case "source_ip": out.sourceIp = String(f.value); break;
      case "destinationIp":
      case "destination_ip":
      case "dest_ip":   out.destIp = String(f.value); break;
      case "category":  out.category = String(f.value); break;
      // action / protocol / user / port (roadmap item 3): real, indexed
      // ClickHouse columns with exact-equality predicates in buildCountWhere.
      // Before this a `stats count by source action:denied last 60d` refused
      // the fan-out and returned the hot/warm partial with a coverage warning.
      case "action":    out.action = String(f.value); break;
      case "protocol":  out.protocol = String(f.value); break;
      case "user":      out.user = String(f.value); break;
      case "port": {
        // Only a UInt16 literal is pushable; anything else would be a
        // predicate ClickHouse cannot apply, which means an over-count.
        const p = String(f.value).trim();
        if (!/^\d{1,5}$/.test(p) || Number(p) > 65535) return { ok: false };
        out.port = Number(p);
        break;
      }
      default: return { ok: false }; // a filter CH can't apply → would over-count
    }
  }
  const sp = parsed.pipes.find(p => p.type === "search");
  if (sp && (sp.args as any)?.term) out.search = String((sp.args as any).term);
  return out;
}

/** Sum PG + CH per-group counts (pure; exported for tests). */
export function mergeGroupCounts(pgRows: any[], groupKey: string, countKey: string, chRows: Array<{ grp: string; cnt: number }>): any[] {
  const map = new Map<string, any>();
  for (const r of pgRows) map.set(String(r[groupKey]), { ...r });
  for (const { grp, cnt } of chRows) {
    const ex = map.get(grp);
    if (ex) ex[countKey] = Number(ex[countKey] || 0) + Number(cnt || 0);
    else map.set(grp, { [groupKey]: grp, [countKey]: Number(cnt || 0) });
  }
  return [...map.values()].sort((a, b) => Number(b[countKey] || 0) - Number(a[countKey] || 0));
}

/**
 * Apply an aggregation query's trailing `sort` + `head`/`tail` pipes to
 * already-computed group rows. Shared by the single-tier SQL agg path
 * (executeAggregation) and the cross-tier COUNT fan-out (fanoutCountAggregation):
 * the fan-out's mergeGroupCounts re-sorts the merged PG+CH groups by total-count
 * DESC and returns the FULL union, so without re-applying these pipes AFTER the
 * merge a long-range `stats count by X | sort X asc` came back in count-desc order
 * (the caller's `sort` silently overridden) and a `| head N` returned every merged
 * group instead of N. Behaviour-identical to the block executeAggregation used to
 * inline. Pure; exported for tests.
 */
export function applyAggTrailingPipes(rows: any[], allPipes?: Pipe[]): any[] {
  if (!allPipes) return rows;
  let out = rows;
  const sortPipeDown = allPipes.find(p => p.type === "sort");
  if (sortPipeDown) {
    const sf = sortPipeDown.args.field, sd = sortPipeDown.args.direction;
    out = [...out].sort((a, b) => {
      const av = a[sf], bv = b[sf];
      if (av === null && bv === null) return 0;
      if (av === null) return 1;
      if (bv === null) return -1;
      const diff = typeof av === "number" && typeof bv === "number" ? av - bv : String(av).localeCompare(String(bv));
      return sd === "asc" ? diff : -diff;
    });
  }
  for (const pipe of allPipes) {
    if (pipe.type === "head") out = out.slice(0, pipe.args.n);
    else if (pipe.type === "tail") out = pipe.args.n > 0 ? out.slice(-pipe.args.n) : [];
  }
  return out;
}

function stripWarning(result: ExQLResult, warning: string): ExQLResult {
  if (!result.warnings) return result;
  const w = result.warnings.filter(x => x !== warning);
  return { ...result, warnings: w.length ? w : undefined };
}

async function fanoutCountAggregation(
  result: ExQLResult,
  ctx: { parsed: ParsedQuery; tenantId: string; aggPipe: Pipe; sinceMs: number; warmRetentionDays: number; coverageWarning: string; execOpts?: ExQLExecuteOptions },
): Promise<ExQLResult> {
  try {
    if ((ctx.aggPipe.args.fn || "count").toLowerCase() !== "count") return result;
    // Bounded vs exact (roadmap item 1). A `stats count` is the analyst's
    // number, so the bound here is the READ budget only — no "N+" match cap —
    // and a bounded answer keeps its coverage warning and gains an explicit
    // one: the sum is a floor, and it is presented as one.
    const countBudget = exqlCountBudget(ctx.execOpts);
    const lowerBoundWarning =
      `The historical tier's count stopped at its read budget (EXQL_CH_COUNT_MAX_ROWS=${countBudget?.maxRowsToRead ?? 0} rows), ` +
      `so every count that includes ClickHouse is a LOWER BOUND, not a total. Narrow the time range, or run the query as an export/report for an exact figure.`;
    const markLowerBound = (res: ExQLResult): ExQLResult => {
      const warnings = [...(res.warnings ?? [])];
      if (!warnings.includes(lowerBoundWarning)) warnings.push(lowerBoundWarning);
      return { ...res, countIsLowerBound: true, warnings };
    };
    // top/rare carry an explicit N and a direction (rare = ascending by count). They
    // have no args.fn, so the count guard above lets them through — but ClickHouse
    // countBy only returns the most-frequent groups (DESC, top 5000), which cannot
    // complete a rare query, and mergeGroupCounts re-sorts DESC with no N cap. That
    // inverted rare ordering and dropped the N limit (returning up to CH's 5000-row
    // slice). Keep the honest hot/warm partial (correct order + N, coverage warning
    // intact) instead of a wrong cross-tier merge. Plain count-by is unaffected.
    if (ctx.aggPipe.type === "top" || ctx.aggPipe.type === "rare") return result;
    const byFields: string[] = Array.isArray(ctx.aggPipe.args.byFields) && ctx.aggPipe.args.byFields.length > 0
      ? ctx.aggPipe.args.byFields : (ctx.aggPipe.args.field ? [ctx.aggPipe.args.field] : []);
    const totalOnly = !!ctx.aggPipe.args.totalOnly || byFields.length === 0;
    if (!totalOnly && byFields.length !== 1) return result; // CH countBy is single-column
    const push = extractPushableCountFilters(ctx.parsed);
    if (!push.ok) return result;

    // CH's raw store is TTL-capped at CH_RAW_TTL_DAYS, so a range whose `since` reaches
    // past that horizon has a (CH_RAW_TTL_DAYS, since] window served by NEITHER PG nor CH
    // — only the cold Parquet tier, which the count fan-out does NOT consult (the row path
    // gap-fills it; a merged count cannot). Stripping the coverage warning there would
    // present an undercount as authoritative, so only strip when the whole range is within
    // CH's TTL horizon; otherwise keep the honest partial label the non-mergeable aggs use.
    const chHorizonMs = Date.now() - CH_RAW_TTL_DAYS * 86_400_000;
    const stripIfComplete = (res: ExQLResult): ExQLResult =>
      ctx.sinceMs >= chHorizonMs ? stripWarning(res, ctx.coverageWarning) : res;

    const since = new Date(ctx.sinceMs);
    const end = ctx.parsed.timeRange?.end ?? undefined;

    // Disjoint partition at PG's ACTUAL data boundary.
    //
    // ClickHouse is the raw store: it holds the WHOLE range, not just the old
    // part. Postgres holds a recent window. So the two are only disjoint if the
    // ClickHouse window stops exactly where Postgres's data starts — and the
    // Postgres count here has no lower bound at all, it covers [since, end].
    //
    // This used to cut at `now - warmRetentionDays`, described as "PG's PHYSICAL
    // retention boundary". It is not physical: warmRetentionDays is the tenant's
    // CONFIGURED policy, read from a cached retention_policies row. Postgres rows
    // are removed only by the warm->cold transition job, whose DELETE rolls back
    // if the cold export fails. Whenever that job is behind, disabled, blocked on
    // its advisory lock, or failing against an unreachable bucket, Postgres still
    // physically holds rows older than the configured boundary — and ClickHouse
    // holds them too, so every one of them was counted TWICE. Three days of a
    // stalled export against a 7-day window inflates a 60-day count by ~5%; a
    // job down for the whole window can approach 2x. The result was then handed
    // to stripIfComplete, which REMOVES the coverage warning, so the inflated
    // number was presented as authoritative.
    //
    // Asking Postgres where its data actually starts costs one indexed MIN() and
    // makes the partition true by construction rather than by assumption.
    const configuredBoundary = new Date(Date.now() - ctx.warmRetentionDays * 86_400_000);
    let chUntil = end && end < configuredBoundary ? end : configuredBoundary;
    try {
      const conds: any[] = [
        eq(securityLogs.tenantId, ctx.tenantId),
        gte(securityLogs.timestamp, since),
      ];
      if (end) conds.push(lte(securityLogs.timestamp, end));
      const [minRow] = await db
        .select({ oldest: sql<Date | null>`min(${securityLogs.timestamp})` })
        .from(securityLogs)
        .where(and(...conds));
      const pgOldest = minRow?.oldest ? new Date(minRow.oldest as any) : null;
      // Only ever moves the cut EARLIER (never later): if Postgres holds more
      // than its policy says, ClickHouse must stop sooner. If Postgres holds
      // less — the transition ran early, or the tenant has no rows — the
      // configured boundary already covers it and ClickHouse keeps the gap.
      if (pgOldest && pgOldest.getTime() < chUntil.getTime()) chUntil = pgOldest;
    } catch (e: any) {
      // A failed probe must not silently restore the double count. Fall back to
      // the configured boundary and keep the coverage warning, so the number is
      // labelled partial rather than presented as exact.
      log.warn(`count fan-out: PG boundary probe failed, using configured warm boundary (count may double-count if the warm->cold job is behind): ${e?.message ?? String(e)}`);
      return result;
    }
    // Whole range is within PG's physical retention → PG count already complete.
    if (chUntil.getTime() <= since.getTime()) return stripIfComplete(result);

    const chOpts = {
      tenantId: ctx.tenantId, since, until: chUntil,
      level: push.level, source: push.source, sourceIp: push.sourceIp, destIp: push.destIp, category: push.category,
      action: push.action, protocol: push.protocol, user: push.user, port: push.port,
      search: push.search, customFields: push.customFields,
    };

    if (totalOnly) {
      let chTotal: number;
      let chIsLowerBound = false;
      if (countBudget) {
        const v = await clickhouse.countTotalBounded(chOpts, { maxRowsToRead: countBudget.maxRowsToRead });
        chTotal = v.total;
        chIsLowerBound = v.isLowerBound;
      } else {
        chTotal = await clickhouse.countTotal(chOpts);
      }
      const alias = ctx.aggPipe.args.fnAlias || "count";
      const cur = Number(result.rows?.[0]?.[alias] ?? 0);
      const rows = [{ ...(result.rows?.[0] ?? {}), [alias]: cur + chTotal }];
      // A floor keeps its coverage warning — a bounded answer is not a complete one.
      return chIsLowerBound ? markLowerBound({ ...result, rows }) : stripIfComplete({ ...result, rows });
    }

    const rawField = byFields[0];
    const groupKey = safeField(rawField, "source");
    const chCol = AGG_FIELD_TO_CH_COL[groupKey] ?? AGG_FIELD_TO_CH_COL[rawField];
    if (!chCol) return result; // group field is not a CH column → keep partial
    const countKey = ctx.aggPipe.args.fnAlias || "count";
    // countBy is `GROUP BY … ORDER BY cnt DESC LIMIT n` — it returns the n
    // MOST FREQUENT groups and drops the rest.
    //
    // The engine already knew this cap breaks `rare` (see the guard above, which
    // refuses the fan-out for top/rare outright). Plain `count by` was left to
    // run into it, and the damage there is quieter but worse than a missing row.
    // A group present in Postgres's recent window whose HISTORICAL ClickHouse
    // contribution falls below the cut is not omitted — it is DISPLAYED, with
    // only its Postgres count. `stats count by user last 90d` on a tenant with
    // 20k users shows `alice: 3` for someone with 400 events. Then
    // stripIfComplete removes the coverage warning and that number is the answer.
    //
    // The cap has to exist — an unbounded GROUP BY over 90 days of raw logs is
    // exactly the query that takes the tier down — so it is raised to something
    // most tenants clear (env-tunable) and, more importantly, its being HIT is
    // now detected and reported instead of silently truncating.
    const CH_GROUP_CAP = Math.min(Math.max(parseInt(process.env.EXQL_CH_GROUP_CAP ?? "5000", 10) || 5000, 1), 100_000);
    let chRows: Array<{ grp: string; cnt: number }>;
    let chIsLowerBound = false;
    if (countBudget) {
      // Bounded: when the read budget breaks the scan, every group's count is
      // a floor AND groups below the cut may be missing — one flag covers both.
      const v = await clickhouse.countByBounded({ ...chOpts, groupColumn: chCol, limit: CH_GROUP_CAP }, { maxRowsToRead: countBudget.maxRowsToRead });
      chRows = v.rows;
      chIsLowerBound = v.isLowerBound;
    } else {
      chRows = await clickhouse.countBy({ ...chOpts, groupColumn: chCol, limit: CH_GROUP_CAP });
    }
    // ClickHouse returned a full page, so there were at least as many distinct
    // groups as we asked for and the ones below the cut are unaccounted for.
    const groupsTruncated = chRows.length >= CH_GROUP_CAP;
    const merged = mergeGroupCounts(result.rows ?? [], groupKey, countKey, chRows);
    // mergeGroupCounts re-sorts the merged pool by total-count DESC and returns the
    // FULL union of groups, so the caller's trailing `sort`/`head`/`tail` pipes —
    // already applied to PG's rows inside executeAggregation — must be RE-APPLIED to
    // the merged pool, or a long-range `stats count by X | sort X asc | head N`
    // comes back count-desc and un-limited.
    const finalRows = applyAggTrailingPipes(merged, ctx.parsed.pipes);
    if (groupsTruncated) {
      // Do NOT strip the coverage warning: the result is not complete. Add an
      // explicit one too, because "partial coverage" and "your least-frequent
      // groups are undercounted" are different things to know.
      const truncWarning =
        `Only the ${CH_GROUP_CAP} most frequent groups were read from the historical tier. ` +
        `Groups below that are missing, and any group shown whose history fell below the cut is ` +
        `counted from the recent window ONLY — its number is a floor, not a total. ` +
        `Narrow the query, or raise EXQL_CH_GROUP_CAP.`;
      const warnings = [...(result.warnings ?? [])];
      if (!warnings.includes(truncWarning)) warnings.push(truncWarning);
      const truncated = { ...result, rows: finalRows, totalCount: finalRows.length, warnings };
      return chIsLowerBound ? markLowerBound(truncated) : truncated;
    }
    // Named apart from the merged ROW pool above — this is the merged RESULT.
    const mergedResult = { ...result, rows: finalRows, totalCount: finalRows.length };
    return chIsLowerBound ? markLowerBound(mergedResult) : stripIfComplete(mergedResult);
  } catch (err: any) {
    log.warn(`count fan-out to ClickHouse failed (keeping partial result): ${err?.message ?? String(err)}`);
    return result;
  }
}

async function executeAggregation(
  query: string, tenantId: string | null, table: any, where: any, pipe: Pipe, t0: number,
  allPipes?: Pipe[], coverageWarning?: string | null,
): Promise<ExQLResult> {
  // stats/count without by field → single-row aggregate across all matched rows
  if (pipe.args.totalOnly) {
    const fn2: string = (pipe.args.fn || "count").toLowerCase();
    // Only use fnField if it's a real DB field — eval-computed fields (e.g. "risk") are not DB columns
    const rawFnField = pipe.args.fnField;
    const isDbField = rawFnField && ALLOWED_EXQL_FIELDS.has(rawFnField) && SECURITY_LOG_DB_FIELDS.has(rawFnField);
    const fld = isDbField ? safeField(rawFnField, "source") : null;
    const fldSql = fld ? fieldSqlExpr(fld) : null;
    const alias = pipe.args.fnAlias || (rawFnField ? `${fn2}_${rawFnField}` : "count");
    let aggExpr2: any;
    // Arbitrary percentile p<N> (p25/p75/p80/…). The tokenizer accepts p\d{1,3} and the
    // in-memory multistats path computes any of them, but this SQL switch only special-cased
    // p50/p90/p95/p99 — every other percentile fell through to `default → count(*)`, silently
    // returning row counts labeled as if they were the requested percentile. Compute the
    // fraction generically so the single-agg SQL path matches the tokenizer/in-memory contract.
    const pMatch2 = /^p(\d{1,3})$/.exec(fn2);
    if (pMatch2) {
      const frac = Math.min(1, Math.max(0, Number(pMatch2[1]) / 100));
      aggExpr2 = fldSql ? sql<number>`percentile_cont(${sql.raw(String(frac))}) within group (order by ${sql.raw(fldSql)}::numeric)::numeric(10,2)` : sql`null`;
    } else
    switch (fn2) {
      case "avg":      aggExpr2 = fldSql ? sql<number>`avg(${sql.raw(fldSql)})::numeric(10,2)` : sql<number>`avg(1)::numeric(10,2)`; break;
      case "sum":      aggExpr2 = fldSql ? sql<number>`sum(${sql.raw(fldSql)})::numeric` : sql<number>`0`; break;
      case "min":      aggExpr2 = fldSql ? sql`min(${sql.raw(fldSql)})` : sql`null`; break;
      case "max":      aggExpr2 = fldSql ? sql`max(${sql.raw(fldSql)})` : sql`null`; break;
      case "dc":
      case "distinct_count":
      case "distinct": aggExpr2 = fldSql ? sql<number>`count(distinct ${sql.raw(fldSql)})::int` : sql<number>`count(*)::int`; break;
      case "p50":
      case "median":   aggExpr2 = fldSql ? sql<number>`percentile_cont(0.5) within group (order by ${sql.raw(fldSql)}::numeric)::numeric(10,2)` : sql`null`; break;
      case "p90":      aggExpr2 = fldSql ? sql<number>`percentile_cont(0.9) within group (order by ${sql.raw(fldSql)}::numeric)::numeric(10,2)` : sql`null`; break;
      case "p95":      aggExpr2 = fldSql ? sql<number>`percentile_cont(0.95) within group (order by ${sql.raw(fldSql)}::numeric)::numeric(10,2)` : sql`null`; break;
      case "p99":      aggExpr2 = fldSql ? sql<number>`percentile_cont(0.99) within group (order by ${sql.raw(fldSql)}::numeric)::numeric(10,2)` : sql`null`; break;
      case "mean":     aggExpr2 = fldSql ? sql<number>`avg(${sql.raw(fldSql)})::numeric(10,2)` : sql<number>`avg(1)::numeric(10,2)`; break;
      case "stddev":   aggExpr2 = fldSql ? sql<number>`stddev_pop(${sql.raw(fldSql)}::numeric)::numeric(10,2)` : sql`null`; break;
      case "variance": aggExpr2 = fldSql ? sql<number>`var_pop(${sql.raw(fldSql)}::numeric)::numeric(10,2)` : sql`null`; break;
      case "range":    aggExpr2 = fldSql ? sql<number>`(max(${sql.raw(fldSql)}::numeric) - min(${sql.raw(fldSql)}::numeric))::numeric(10,2)` : sql`null`; break;
      case "sumsq":    aggExpr2 = fldSql ? sql<number>`sum(${sql.raw(fldSql)}::numeric * ${sql.raw(fldSql)}::numeric)` : sql`null`; break;
      case "mode":     aggExpr2 = fldSql ? sql<string>`mode() within group (order by ${sql.raw(fldSql)})` : sql`null`; break;
      case "values":   aggExpr2 = fldSql ? sql<string>`array_to_string(array_agg(distinct ${sql.raw(fldSql)}), ',')` : sql`null`; break;
      case "list":     aggExpr2 = fldSql ? sql<string>`array_to_string(array_agg(${sql.raw(fldSql)}), ',')` : sql`null`; break;
      case "first":    aggExpr2 = fldSql ? sql<string>`(array_agg(${sql.raw(fldSql)} ORDER BY ctid ASC))[1]` : sql`null`; break;
      case "last":     aggExpr2 = fldSql ? sql<string>`(array_agg(${sql.raw(fldSql)} ORDER BY ctid DESC))[1]` : sql`null`; break;
      default:         aggExpr2 = sql<number>`count(*)::int`; break;
    }
    const [result] = await db.select({ value: aggExpr2 }).from(table).where(where);
    const val = result?.value ?? 0;
    let totalOnlyRows: any[] = [{ [alias]: val }];
    if (allPipes) {
      const postPipes = allPipes.filter(p =>
        ["eval", "rename", "replace", "coalesce", "addtotals", "fillnull", "transpose", "format", "table", "fields"].includes(p.type as string)
      );
      if (postPipes.length > 0) totalOnlyRows = applyPostProcessing(totalOnlyRows, postPipes);
    }
    return { success: true, query, rows: totalOnlyRows, totalCount: totalOnlyRows.length, executionMs: Date.now() - t0, columns: totalOnlyRows.length > 0 ? Object.keys(totalOnlyRows[0]) : [alias], ...(coverageWarning ? { warnings: [coverageWarning] } : {}) };
  }
  // Support multi-field GROUP BY: parse byFields array (from parser) or fall back to single field
  const rawByFields: string[] = Array.isArray(pipe.args.byFields) && pipe.args.byFields.length > 0
    ? pipe.args.byFields
    : [pipe.args.field || "source"];
  const groupFields = rawByFields.map(f => safeField(f, "source"));
  const groupField = groupFields[0];
  const groupSql = groupFields.map(f => fieldSqlExpr(f)).join(", ");
  const aggFn: string = (pipe.args.fn || "count").toLowerCase();
  // Only use fnField if it's a real DB column; eval-computed fields are post-SQL and can't be aggregated in SQL
  const rawAggFnField = pipe.args.fnField;
  const isAggFieldDb = rawAggFnField && ALLOWED_EXQL_FIELDS.has(rawAggFnField) && SECURITY_LOG_DB_FIELDS.has(rawAggFnField);
  const aggField = isAggFieldDb ? safeField(rawAggFnField, groupField) : groupField;
  const aggSql = fieldSqlExpr(aggField);
  const limit = Math.min(Math.max(1, pipe.args.n || 50), 1000);
  const isRare = pipe.type === "rare";

  let aggExpr: any;
  let aggLabel: string;
  // Arbitrary percentile p<N> — see the total-only path above: this group-by switch only
  // special-cased p50/p90/p95/p99, so p25/p75/p80/… silently returned count(*) labeled
  // "count". Compute the fraction generically to match the tokenizer/in-memory contract.
  const pMatch = /^p(\d{1,3})$/.exec(aggFn);
  if (pMatch) {
    const frac = Math.min(1, Math.max(0, Number(pMatch[1]) / 100));
    aggExpr = sql<number>`percentile_cont(${sql.raw(String(frac))}) within group (order by ${sql.raw(aggSql)}::numeric)::numeric(10,2)`;
    aggLabel = `${aggFn}_${aggField}`;
  } else
  switch (aggFn) {
    case "avg":      aggExpr = sql<number>`avg(${sql.raw(aggSql)})::numeric(10,2)`;                            aggLabel = `avg_${aggField}`; break;
    case "sum":      aggExpr = sql<number>`sum(${sql.raw(aggSql)})::numeric`;                                   aggLabel = `sum_${aggField}`; break;
    case "min":      aggExpr = sql<number>`min(${sql.raw(aggSql)})`;                                            aggLabel = `min_${aggField}`; break;
    case "max":      aggExpr = sql<number>`max(${sql.raw(aggSql)})`;                                            aggLabel = `max_${aggField}`; break;
    case "distinct": aggExpr = sql<number>`count(distinct ${sql.raw(aggSql)})::int`;                            aggLabel = `distinct_${aggField}`; break;
    case "dc":       aggExpr = sql<number>`count(distinct ${sql.raw(aggSql)})::int`;                            aggLabel = `dc_${aggField}`; break;
    case "p50":
    case "median":   aggExpr = sql<number>`percentile_cont(0.5) within group (order by ${sql.raw(aggSql)}::numeric)::numeric(10,2)`; aggLabel = `p50_${aggField}`; break;
    case "p90":      aggExpr = sql<number>`percentile_cont(0.9) within group (order by ${sql.raw(aggSql)}::numeric)::numeric(10,2)`; aggLabel = `p90_${aggField}`; break;
    case "p95":      aggExpr = sql<number>`percentile_cont(0.95) within group (order by ${sql.raw(aggSql)}::numeric)::numeric(10,2)`; aggLabel = `p95_${aggField}`; break;
    case "p99":      aggExpr = sql<number>`percentile_cont(0.99) within group (order by ${sql.raw(aggSql)}::numeric)::numeric(10,2)`; aggLabel = `p99_${aggField}`; break;
    case "stddev":   aggExpr = sql<number>`stddev_pop(${sql.raw(aggSql)}::numeric)::numeric(10,2)`;             aggLabel = `stddev_${aggField}`; break;
    case "variance": aggExpr = sql<number>`var_pop(${sql.raw(aggSql)}::numeric)::numeric(10,2)`;                aggLabel = `variance_${aggField}`; break;
    case "range":    aggExpr = sql<number>`(max(${sql.raw(aggSql)}::numeric) - min(${sql.raw(aggSql)}::numeric))::numeric(10,2)`; aggLabel = `range_${aggField}`; break;
    case "values":   aggExpr = sql<string>`array_to_string(array_agg(distinct ${sql.raw(aggSql)}), ',')`;              aggLabel = `values_${aggField}`; break;
    case "list":     aggExpr = sql<string>`array_to_string(array_agg(${sql.raw(aggSql)}), ',')`;                      aggLabel = `list_${aggField}`; break;
    case "first":    aggExpr = sql<string>`(array_agg(${sql.raw(aggSql)} ORDER BY ctid ASC))[1]`;                     aggLabel = `first_${aggField}`; break;
    case "last":     aggExpr = sql<string>`(array_agg(${sql.raw(aggSql)} ORDER BY ctid DESC))[1]`;                    aggLabel = `last_${aggField}`; break;
    case "mean":     aggExpr = sql<number>`avg(${sql.raw(aggSql)})::numeric(10,2)`;                                   aggLabel = `mean_${aggField}`; break;
    case "mode":     aggExpr = sql<string>`mode() within group (order by ${sql.raw(aggSql)})`;                         aggLabel = `mode_${aggField}`; break;
    case "sumsq":    aggExpr = sql<number>`sum(${sql.raw(aggSql)}::numeric * ${sql.raw(aggSql)}::numeric)`;            aggLabel = `sumsq_${aggField}`; break;
    default:         aggExpr = sql<number>`count(*)::int`;                                                                aggLabel = "count"; break;
  }
  // Apply user-specified alias (e.g. "stats sum(port) as total_port")
  if (pipe.args.fnAlias) aggLabel = pipe.args.fnAlias;

  const orderExpr = isRare ? asc(aggExpr) : desc(aggExpr);
  // Build composite select: one column per group field + the aggregate
  const selectFields: Record<string, any> = { value: aggExpr };
  for (let i = 0; i < groupFields.length; i++) {
    selectFields[`key${i}`] = sql.raw(fieldSqlExpr(groupFields[i]));
  }
  let results: any[];
  try {
    results = await db
      .select(selectFields)
      .from(table).where(where)
      .groupBy(sql.raw(groupSql))
      .orderBy(orderExpr)
      .limit(limit);
  } catch (aggErr: any) {
    // Field doesn't exist or type cast fails — fall back to count-only with a warning
    const msg = String(aggErr?.message || aggErr);
    if (msg.includes("does not exist") || msg.includes("Failed query")) {
      try {
        const fallbackSelect: Record<string, any> = { value: sql<number>`count(*)::int` };
        for (let i = 0; i < groupFields.length; i++) {
          fallbackSelect[`key${i}`] = sql.raw(fieldSqlExpr(groupFields[i]));
        }
        const countResults = await db
          .select(fallbackSelect)
          .from(table).where(where)
          .groupBy(sql.raw(groupSql))
          .orderBy(isRare ? asc(sql<number>`count(*)::int`) : desc(sql<number>`count(*)::int`))
          .limit(limit);
        aggLabel = "count";
        results = countResults;
      } catch {
        // Group field also doesn't exist in this table. fieldSqlExpr()/dbColName()
        // have no per-source alias table — a field a source's own where-loop
        // resolves as an alias (`severity` → iocEntries.threatLevel, `type` →
        // networkAssets.assetType, …) is not a literal column for GROUP BY
        // purposes either, so both the grouped query AND the count-only fallback
        // above fail. Returning a bare `{success:true, totalCount:0}` here reads
        // as an honest "no matching rows" when the true cause is "this field
        // can't be grouped by on this source" — confirmed live: `iocs | count by
        // severity` returned totalCount 0 despite matching rows existing with
        // threatLevel values. Name the unresolved field so the caller/UI can
        // distinguish "no data" from "couldn't run this aggregation."
        const unresolvedWarning = `Could not group by "${groupFields.join(", ")}" on this data source — the field could not be resolved to a column, so no aggregated results are shown.`;
        return { success: true, query, rows: [], totalCount: 0, executionMs: Date.now() - t0, columns: [...groupFields, "count"], warnings: [unresolvedWarning, ...(coverageWarning ? [coverageWarning] : [])] };
      }
    } else {
      throw aggErr;
    }
  }

  // Convert values to appropriate type — numeric aggs become Number, string aggs stay as string
  const STRING_AGG_FNS = new Set(["values", "list", "first", "last", "mode"]);
  const isStringAgg = STRING_AGG_FNS.has(aggFn);

  // Key the summary map on the FULL composite group, not just key0 — otherwise
  // `stats count by category, level` collapsed every distinct (category,level)
  // combo sharing a category and dropped all but the last. Guard the numeric
  // coercion too: a string aggregation (values/list/first/…) is not a number, so
  // `Number(...)` produced NaN that leaked into the chart summary.
  const values: Record<string, number> = {};
  for (const r of results) {
    const keyParts: string[] = [];
    for (let i = 0; i < groupFields.length; i++) keyParts.push(String((r as any)[`key${i}`] ?? "null"));
    const compositeKey = keyParts.join(" | ") || "null";
    const num = Number((r as any).value);
    values[compositeKey] = isStringAgg || !Number.isFinite(num) ? 0 : num;
  }
  let rows = results.map((r: any) => {
    const row: Record<string, any> = {};
    for (let i = 0; i < groupFields.length; i++) {
      row[groupFields[i]] = (r as any)[`key${i}`];
    }
    const v = r.value;
    if (v === null || v === undefined) {
      row[aggLabel] = null;
    } else if (isStringAgg) {
      row[aggLabel] = String(v);
    } else {
      row[aggLabel] = Number(v);
    }
    return row;
  });

  // Sort NULLS LAST (PostgreSQL DESC puts NULLs first by default)
  rows.sort((a, b) => {
    const av = a[aggLabel], bv = b[aggLabel];
    if (av === null && bv === null) return 0;
    if (av === null) return 1;   // nulls last
    if (bv === null) return -1;  // nulls last
    return isRare ? av - bv : bv - av;
  });

  // Apply the trailing `sort` + `head`/`tail` pipes (e.g. | stats count by X |
  // sort count desc | head 5). Shared with the cross-tier COUNT fan-out so the
  // same ordering/limit is honoured after a PG+CH merge — see applyAggTrailingPipes.
  rows = applyAggTrailingPipes(rows, allPipes);

  // Apply post-processing pipes that executeAggregation otherwise bypasses
  if (allPipes) {
    const postPipes = allPipes.filter(p =>
      ["transpose", "eval", "rename", "replace", "coalesce", "addtotals", "fillnull",
       "delta", "accum", "eventstats", "streamstats", "sample", "bin", "format"].includes(p.type as string)
    );
    if (postPipes.length > 0) rows = applyPostProcessing(rows, postPipes);
  }

  return {
    success: true, query,
    rows,
    totalCount: rows.length,
    executionMs: Date.now() - t0,
    columns: rows.length > 0 ? Object.keys(rows[0]) : [...groupFields, aggLabel],
    aggregation: { groupBy: groupField, values },
    ...(coverageWarning ? { warnings: [coverageWarning] } : {}),
  };
}

async function executeTimechart(
  query: string, table: any, where: any, pipe: Pipe, t0: number, allPipes?: Pipe[],
): Promise<ExQLResult> {
  const spanMinutes = Math.min(Math.max(1, pipe.args.spanMinutes || 60), 525_600);
  const spanSeconds = spanMinutes * 60;
  const byField = pipe.args.byField ? safeField(pipe.args.byField) : undefined;
  const byFieldSql = byField ? fieldSqlExpr(byField) : undefined;

  // Order buckets DESC and cap so the cap drops the OLDEST buckets, not the
  // newest. The old `orderBy(1) ASC .limit(500)` returned the earliest 500
  // buckets, so a `timechart span=1h count` over `last 30d` (720 buckets) silently
  // lost the most-recent ~9 days — precisely the data a SIEM chart cares about.
  // 10k buckets covers hourly over a year and 1-min over ~7 days; rows are
  // re-sorted ascending below so downstream delta/accum/streamstats stay correct.
  const TIMECHART_MAX_BUCKETS = 10_000;
  let results: any[];
  if (byField && byFieldSql) {
    results = await db
      .select({
        bucket: sql<string>`to_timestamp(floor(extract(epoch from timestamp) / ${spanSeconds}) * ${spanSeconds})`,
        groupValue: sql.raw(byFieldSql),
        count: sql<number>`count(*)::int`,
      })
      .from(table).where(where)
      .groupBy(sql`1`, sql.raw(byFieldSql))
      .orderBy(sql`1 desc`).limit(TIMECHART_MAX_BUCKETS);
  } else {
    results = await db
      .select({
        bucket: sql<string>`to_timestamp(floor(extract(epoch from timestamp) / ${spanSeconds}) * ${spanSeconds})`,
        count: sql<number>`count(*)::int`,
      })
      .from(table).where(where)
      .groupBy(sql`1`)
      .orderBy(sql`1 desc`).limit(TIMECHART_MAX_BUCKETS);
  }

  let rows: any[] = results.map((r: any) => ({
    _bucket: r.bucket ? new Date(r.bucket).toISOString() : null,
    ...(byField ? { [byField]: r.groupValue } : {}),
    count: r.count,
  }));

  // Re-sort ascending by bucket (ISO strings sort chronologically). The query
  // fetched newest-first to make the cap keep recent buckets; chart consumers and
  // the delta/accum/streamstats post-pipes need chronological order.
  rows.sort((a, b) => (a._bucket ?? "") < (b._bucket ?? "") ? -1 : (a._bucket ?? "") > (b._bucket ?? "") ? 1 : 0);

  // Apply downstream post-processing pipes (delta, accum, eval, rename, etc.)
  if (allPipes) {
    const postPipes = allPipes.filter(p =>
      ["delta", "accum", "eventstats", "streamstats", "eval", "rename", "replace",
       "fillnull", "addtotals", "sample", "transpose", "coalesce"].includes(p.type as string)
    );
    if (postPipes.length > 0) rows = applyPostProcessing(rows, postPipes);
    for (const pipe of allPipes) {
      if (pipe.type === "head") rows = rows.slice(0, pipe.args.n);
      else if (pipe.type === "tail") rows = pipe.args.n > 0 ? rows.slice(-pipe.args.n) : [];
    }
  }

  return {
    success: true, query, rows,
    totalCount: rows.length,
    executionMs: Date.now() - t0,
    columns: rows.length > 0 ? Object.keys(rows[0]) : ["_bucket", ...(byField ? [byField] : []), "count"],
    timechart: { buckets: rows },
  };
}

// ── Validation ───────────────────────────────────────────────────────────────

// Every pipe command the engine actually dispatches (the `case "…":` labels of
// the pipe switch in _parseExQLRaw — PipeType names AND parser aliases such as
// bucket→bin, concat→concatv, b64decode→base64decode, length→len, regex→where).
// A command not in this set is silently ignored at execution time — validateExQL
// surfaces that as an unknown command. This set MUST stay identical to the
// parser's dispatch: tests/exql-validator-parser-parity.test.ts extracts the
// case labels from this file and asserts equality in both directions (EXQL-004
// validator/engine parity). Exported for that test.
export const KNOWN_PIPE_COMMANDS = new Set([
  "where", "top", "rare", "count", "sort", "head", "tail", "timeline", "stats",
  "enrich", "dedup", "table", "eval", "search", "rename", "sample", "fillnull",
  "fields", "extract", "timechart", "format", "streamstats", "eventstats",
  "mvexpand", "rex", "delta", "accum", "addtotals", "transpose", "ioclookup",
  "bin", "bucket", "replace", "coalesce", "concatv", "concat", "split",
  "urldecode", "base64decode", "b64decode", "len", "length", "risk", "lookup",
  "transaction", "sequence", "makeresults", "multisort", "multistats", "join",
  "limit", "regex",
]);

// Damerau optimal-string-alignment distance — counts a transposition (e.g.
// "tabel"↔"table") as 1, so suggestions match the likely typo.
function _levenshtein(a: string, b: string): number {
  const m = a.length, n = b.length;
  if (!m) return n; if (!n) return m;
  const d: number[][] = Array.from({ length: m + 1 }, () => new Array(n + 1).fill(0));
  for (let i = 0; i <= m; i++) d[i][0] = i;
  for (let j = 0; j <= n; j++) d[0][j] = j;
  for (let i = 1; i <= m; i++) {
    for (let j = 1; j <= n; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      d[i][j] = Math.min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + cost);
      if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) {
        d[i][j] = Math.min(d[i][j], d[i - 2][j - 2] + 1); // transposition
      }
    }
  }
  return d[m][n];
}

/** Closest candidate within an edit distance of 2 (for "did you mean"). */
/** What "did you mean" may offer: the engine's own fields plus ExNorm's short names. */
const FIELD_SUGGESTION_POOL: ReadonlySet<string> = new Set([...ALLOWED_EXQL_FIELDS, ...EXNORM_FIELDS.map((x) => x.short)]);

/** The column or JSONB path a field spelling is executed against — the engine's own resolution, for the ExNorm API and gate. */
export function resolveExQLField(field: string): string {
  return normalizeField(field);
}

function _closest(word: string, candidates: Iterable<string>): string | null {
  let best: string | null = null, bestD = 3;
  for (const c of candidates) {
    const d = _levenshtein(word.toLowerCase(), c.toLowerCase());
    if (d < bestD) { bestD = d; best = c; }
  }
  return best;
}

function _splitPipesSafe(query: string): string[] {
  const segments: string[] = [];
  let seg = "", inQ: string | null = null;
  for (let i = 0; i < query.length; i++) {
    const c = query[i];
    if (!inQ && (c === '"' || c === "'")) { inQ = c; seg += c; }
    else if (inQ && c === inQ && query[i - 1] !== "\\") { inQ = null; seg += c; }
    else if (!inQ && c === "|") { const t = seg.trim(); if (t) segments.push(t); seg = ""; }
    else seg += c;
  }
  const tail = seg.trim(); if (tail) segments.push(tail);
  return segments;
}

export interface ExQLValidation {
  valid: boolean;
  warnings: string[];
  unknownCommands: string[];
  unknownFields: string[];
  /**
   * Pipe segments whose arguments the parser would silently mis-handle — e.g.
   * `head -1` / `head 0` (clamped to 0: returns no rows while totalCount still
   * reports the full match count) or a non-numeric `top`/`rare` count (EXQL-002).
   */
  argErrors: string[];
  /** unknown command → closest known command ("did you mean"), machine-readable. */
  suggestions: Record<string, string>;
}

// The pipe-position shorthands the parser's `default:` case genuinely executes
// as where-filters (`| level:error`, `| severity:high`, `| category:malware`) —
// they are not unknown commands even though they aren't in KNOWN_PIPE_COMMANDS.
const _SHORTHAND_PIPE_RE = /^(?:(?:level|severity|lvl|sev):(?:err(?:or)?|warn(?:ing)?|info(?:rmational)?|debug|critical|high|medium|low)|category:\S+)$/i;

// Mirror of the parser's implicit-base rule in _parseExQLRaw: a query STARTING
// with one of these pipe commands gets "last 24h | " prepended, so its first
// segment is a pipe segment too and must be validated as one.
const _BARE_PIPE_START_RE = /^(count\s+by|top\s+\d+|rare\s+\d+|stats\s+|timechart\s+|sort\s+|table\s+|dedup\s+|head\s+\d+|tail\s+\d+|regex\s+|where\s+|eval\s+|ioclookup\s+|risk\b|streamstats\s+|eventstats\s+|delta\s+|accum\s+|transaction\s+|extract\s+|multistats\s+|makeresults\b)/i;

/**
 * Statically check an ExQL query for unknown pipe commands and unknown fields
 * in `where` clauses — the things the engine would otherwise silently ignore.
 * Returns warnings with "did you mean …" suggestions. Used to surface typos to
 * analysts and to validate AI-generated ExQL before executing it.
 */
export function validateExQL(query: string): ExQLValidation {
  const warnings: string[] = [];
  const unknownCommands: string[] = [];
  const unknownFields: string[] = [];
  const argErrors: string[] = [];
  const suggestions: Record<string, string> = {};
  if (!query || !query.trim()) return { valid: true, warnings, unknownCommands, unknownFields, argErrors, suggestions };

  const trimmed = query.trim();
  const segments = _splitPipesSafe(trimmed);
  // A query that starts with "|" or with a bare pipe command (which the parser
  // gives an implicit "last 24h" base) is ALL pipe segments; otherwise the first
  // segment is the base query and validation starts at the second.
  const startsWithPipeCmd = trimmed.startsWith("|") || _BARE_PIPE_START_RE.test(trimmed);
  const pipeSegs = startsWithPipeCmd ? segments : segments.slice(1);
  // EXQL-005: a field a pipe earlier in this query computes isn't "unknown".
  const parsedForValidation = parseExQL(query);
  const computedFields = pipelineComputedFieldNames(parsedForValidation.pipes);
  // EXQL-BLADE-001: a BLADE source (anomalies/profiles/assets/rules/users/
  // playbooks/agents) only recognizes a narrow, source-specific set of
  // `where` fields — a field valid for `logs` (e.g. `mitreTactic`, an ExNorm
  // short-name alias of threat.tactic.id) is NOT valid there, but the global
  // ALLOWED_EXQL_FIELDS check below used to accept it anyway, so
  // `blade:anomalies | where mitreTactic = Discovery` was wrongly reported
  // valid even though the executor has no mapping for it on that source.
  const bladeSourceFields = BLADE_SOURCE_WHERE_FIELDS[parsedForValidation.source];
  for (const seg of pipeSegs) {
    const parts = seg.trim().split(/\s+/);
    const cmd = parts[0]?.toLowerCase();
    if (!cmd) continue;
    if (!KNOWN_PIPE_COMMANDS.has(cmd)) {
      // `| level:error` / `| severity:high` / `| category:x` execute as where-filters.
      if (_SHORTHAND_PIPE_RE.test(cmd)) continue;
      unknownCommands.push(cmd);
      const sug = _closest(cmd, KNOWN_PIPE_COMMANDS);
      if (sug) suggestions[cmd] = sug;
      warnings.push(`Unknown command "${cmd}" was ignored${sug ? ` — did you mean "${sug}"?` : ""}.`);
      continue;
    }
    // EXQL-002: head/tail/limit N — a non-positive or non-numeric N is clamped
    // to 0 by the parser (head/tail return NO rows while totalCount still
    // reports the full match count) or silently defaulted. Fail validation
    // instead of letting it execute as a silent empty result.
    if (cmd === "head" || cmd === "tail" || cmd === "limit") {
      const arg = parts[1];
      if (arg !== undefined && (!/^\d+$/.test(arg) || parseInt(arg, 10) <= 0)) {
        argErrors.push(`${cmd} ${arg}`);
        warnings.push(`Invalid ${cmd} argument "${arg}" — ${cmd} requires a positive whole number (e.g. "${cmd} 10"); "${cmd} ${arg}" would silently return no rows.`);
      }
      continue;
    }
    // top/rare N field — same class of silent mis-parse: a non-positive or
    // non-numeric count is clamped/defaulted and the intended field can be
    // silently replaced by "source".
    if (cmd === "top" || cmd === "rare") {
      const arg = parts[1];
      if (arg !== undefined && (!/^\d+$/.test(arg) || parseInt(arg, 10) <= 0)) {
        argErrors.push(`${cmd} ${arg}`);
        warnings.push(`Invalid ${cmd} argument "${arg}" — syntax is "${cmd} N field" with a positive count (e.g. "${cmd} 10 ${parts[2] ?? "source"}").`);
      }
      continue;
    }
    // Validate the field referenced by a `where` clause.
    if (cmd === "where") {
      const m = seg.match(/where\s+([\p{L}_][\p{L}\p{N}_.]*)/iu);
      if (m) {
        const raw = m[1];
        // EXQL-BLADE-001: a BLADE source's executor only ever recognizes its
        // own narrow field set (never ExNorm rp.*/np.* paths or pipeline-
        // computed fields, which are `logs`-only concepts) — check against
        // that allowlist instead of the global one, so a `logs`-only field
        // like `mitreTactic` is correctly flagged as unmapped here.
        if (bladeSourceFields) {
          if (!bladeSourceFields.has(raw)) {
            unknownFields.push(raw);
            const sug = _closest(raw, bladeSourceFields);
            warnings.push(`Unknown field "${raw}" in where for the ${parsedForValidation.source} source — it maps to no known column, so a positive filter matches nothing (fails closed)${sug ? `; did you mean "${sug}"?` : ""}.`);
          }
          continue;
        }
        // rp.* / np.* are computed JSONB paths (rawPayload / normalizedPayload) the
        // engine applies as REAL filters — NOT unknown. Flagging them "unknown /
        // ignored" was both wrong and dangerous (SOC audit F-09).
        const isComputedPath = (raw.startsWith("rp.") || raw.startsWith("np.")) && JSONB_PATH_RE.test(raw.slice(3));
        const norm = normalizeField(raw);
        // Also check the NORMALIZED form — an ECS shorthand like `process.name`
        // maps to an np.* path and is equally known, not "unknown".
        const normIsComputed = (norm.startsWith("rp.") || norm.startsWith("np.")) && JSONB_PATH_RE.test(norm.slice(3));
        // EXQL-005: also known if an earlier pipe in this query computes it.
        const isPipelineComputed = computedFields.has(raw) || computedFields.has(norm);
        if (!isComputedPath && !normIsComputed && !isPipelineComputed && !ALLOWED_EXQL_FIELDS.has(norm) && !ALLOWED_EXQL_FIELDS.has(raw)) {
          unknownFields.push(raw);
          const sug = _closest(raw, FIELD_SUGGESTION_POOL);
          // A genuinely unknown field maps to no column, so the engine's in-memory
          // filter FAILS CLOSED for positive comparisons (=, contains, starts_with, …)
          // — it matches nothing rather than returning unfiltered results. Say so
          // truthfully so the analyst treats the query as failed, not broadly-successful.
          warnings.push(`Unknown field "${raw}" in where — it maps to no known column, so a positive filter matches nothing (fails closed)${sug ? `; did you mean "${sug}"?` : ""}.`);
        }
      }
    }
  }
  return {
    valid: unknownCommands.length === 0 && unknownFields.length === 0 && argErrors.length === 0,
    warnings, unknownCommands, unknownFields, argErrors, suggestions,
  };
}

// ── SQL-source validation (EXQL-005) ─────────────────────────────────────────

/**
 * Sources accepted as the FROM target of SQL-style ExQL (`SELECT … FROM <source>`):
 * the first-class sources plus the common virtual log sources the base-segment
 * router recognizes. Surfaced in the machine-readable error when an unknown
 * source is used.
 */
export const EXQL_SQL_SUPPORTED_SOURCES = [
  // First-class sources
  "logs", "alerts", "offenses", "anomalies", "profiles", "iocs", "assets",
  "rules", "users", "playbooks", "agents", "tenants",
  // Common virtual log sources (routed to security_logs with category/source filters)
  "auth", "firewall", "web", "proxy", "dns", "endpoint", "edr", "cloud",
  "email", "vpn", "database", "malware", "intrusion", "phishing", "waf",
  "dlp", "vuln", "container", "windows", "sysmon", "linux", "netflow",
  "iam", "audit", "api", "osquery", "ssh", "rdp", "smb", "ldap", "kerberos",
  "aws", "azure", "gcp",
];

// Same shape the parser's SQL rewrite in _parseExQLRaw matches.
const _SQL_SHAPE_RE =
  /^select\s+(.+?)\s+from\s+(\w+)(?:\s+where\s+(.+?))?(?:\s+group\s+by\s+([\w.]+))?(?:\s+order\s+by\s+([\w.]+)(?:\s+(asc|desc))?)?(?:\s+limit\s+(\d+))?(?:\s+offset\s+\d+)?\s*;?\s*$/is;

// FROM targets that are really time prose ("select failed logins from yesterday")
// — never treat these as an unknown SQL source; they belong to the NL path.
const _SQL_TIME_WORDS = new Set(["last", "this", "today", "yesterday", "now", "week", "month", "year", "quarter"]);

export interface ExQLUnknownSqlSource {
  unknownSource: string;
  supportedSources: string[];
}

/**
 * EXQL-005: detect a SQL-style `SELECT … FROM <source>` whose FROM target is not
 * a source the engine knows. Such a query used to fall through to the
 * natural-language path and silently execute as a keyword search for the source
 * word. Returns a machine-readable error descriptor, or null when the query is
 * not strictly SQL-shaped (prose like "select all failed logins from last week"
 * must keep flowing to the NL translator) or the source is known.
 */
export function detectUnknownSqlSource(query: string): ExQLUnknownSqlSource | null {
  const q = (query ?? "").trim();
  if (!q || q.length > _MAX_QUERY_LENGTH || !/^select\b/i.test(q)) return null;
  const m = q.match(_SQL_SHAPE_RE);
  if (!m) return null;
  const [, colsRaw, src, , groupField, orderField, , limitRaw] = m;
  const cols = colsRaw.trim();
  const srcLower = src.toLowerCase();
  if (_SQL_TIME_WORDS.has(srcLower)) return null;
  // Require an unambiguous SQL hint (SELECT */COUNT(*), a column list, GROUP BY,
  // ORDER BY, LIMIT or OFFSET) so NL prose that happens to contain
  // "select … from <word>" can never hit this error — it keeps routing to the
  // natural-language translator exactly as before.
  const isCountStar = /^count\s*\(\s*\*?\s*\)$/i.test(cols);
  const hasSqlHint = cols === "*" || isCountStar || cols.includes(",") ||
    !!groupField || !!orderField || !!limitRaw || /\boffset\s+\d+/i.test(q);
  if (!hasSqlHint) return null;
  // Ask the parser itself whether the FROM target is a real source: a known one
  // routes to a first-class source, a _virtual_* filter, or a source filter. An
  // unknown one degrades to a keyword search for the literal word — exactly the
  // silent drift this check turns into a hard validation error.
  let parsed: ParsedQuery;
  try { parsed = _parseExQLRaw(q); } catch { return null; }
  if (parsed.source !== "logs") return null;
  if (parsed.filters.some(f => f.field.startsWith("_virtual_") || f.field === "source")) return null;
  const degradedToKeyword = parsed.filters.some(f =>
    f.field === "message" && f.operator === "contains" && String(f.value).toLowerCase() === srcLower);
  if (!degradedToKeyword) return null;
  return { unknownSource: src, supportedSources: EXQL_SQL_SUPPORTED_SOURCES };
}

/**
 * Strict structured-query preflight for the DIRECT ExQL endpoints — the same
 * fail-fast contract /api/logs/ai-search enforces (EXQL-001/002/005), factored
 * so the two surfaces can never diverge again (B36 audit EXQL-B36-01: these
 * routes executed `logs | tabel source` as a 200 whose warning the ExQL
 * Explorer never rendered, and `SELECT * FROM imaginary_source` fell silently
 * to an empty keyword query with no warning at all — a false-negative hunt
 * that LOOKED like a clean empty result).
 *
 * Everything here is validated: these endpoints accept only structured ExQL
 * (there is no natural-language branch to route to), so no looksLikeExQL gate
 * applies. Rejected with a machine-readable 400:
 *   - SQL-style SELECT … FROM an unknown source (with the supported list);
 *   - unknown pipe commands (with a did-you-mean suggestion);
 *   - invalid pipe arguments (head/tail/limit/top/rare non-positive counts).
 * Deliberately NOT rejected: unknown where-fields — the engine fails those
 * closed and reports a warning, which the ExQL Explorer now renders.
 *
 * Returns null when the query may execute, else the {status, body} to send.
 * Exported for the route-level regression (tests/exql-direct-route-validation).
 */
export function structuredExQLPreflight(query: string): { status: number; body: Record<string, unknown> } | null {
  const sqlSourceError = detectUnknownSqlSource(query);
  if (sqlSourceError) {
    return {
      status: 400,
      body: {
        error: `Unknown ExQL source "${sqlSourceError.unknownSource}" in SELECT … FROM. Supported sources: ${sqlSourceError.supportedSources.join(", ")}.`,
        unknownSource: sqlSourceError.unknownSource,
        supportedSources: sqlSourceError.supportedSources,
      },
    };
  }
  const v = validateExQL(query);
  if (v.unknownCommands.length > 0 || v.argErrors.length > 0) {
    const firstSuggestion = v.unknownCommands.map((c: string) => v.suggestions[c]).find(Boolean);
    return {
      status: 400,
      body: {
        error: v.unknownCommands.length > 0
          ? `Unknown ExQL command${v.unknownCommands.length > 1 ? "s" : ""}: ${v.unknownCommands.join(", ")}`
          : `Invalid ExQL pipe argument${v.argErrors.length > 1 ? "s" : ""}: ${v.argErrors.join("; ")}`,
        unknownCommands: v.unknownCommands,
        argErrors: v.argErrors,
        ...(firstSuggestion ? { suggestion: `Did you mean "${firstSuggestion}"?` } : {}),
        warnings: v.warnings,
      },
    };
  }
  return null;
}

// ── Syntax Help ──────────────────────────────────────────────────────────────

export const EXQL_SYNTAX_HELP = {
  version: "3.2",
  examples: [
    // ── Threat Hunting ──────────────────────────────────────────────────────
    { category: "Threat Hunting", query: "firewall action=block last 1h | count by sourceIp | head 20", description: "Top 20 IPs blocked by firewall in last hour" },
    { category: "Threat Hunting", query: "cve:CVE-2024 last 7d | count by sourceIp | head 10", description: "IPs attempting known CVE exploits this week" },
    { category: "Threat Hunting", query: "ssh OR sftp last 24h | where level = error | count by sourceIp | head 10", description: "Top SSH/SFTP brute-force sources" },
    { category: "Threat Hunting", query: "port:22 last 24h | where level = error | count by sourceIp | head 10", description: "SSH brute-force by source IP" },
    { category: "Threat Hunting", query: "port:3389 last 12h | dedup sourceIp | table sourceIp,user,timestamp,level", description: "Unique RDP connection sources" },
    { category: "Threat Hunting", query: "dns last 1h | where message contains txt | count by sourceIp", description: "Potential DNS TXT record exfiltration" },
    { category: "Threat Hunting", query: "net:10.0.0.0/8 | where level = critical last 4h | timeline", description: "Critical internal network events (CIDR hunt)" },
    { category: "Threat Hunting", query: "hash:e99a18c428cb38d5f260853678922e03 last 30d | timeline", description: "File hash hunt across all logs" },
    { category: "Threat Hunting", query: "hostname:web-server | where message regex \"CVE-[0-9]+\" | timeline", description: "CVE exploit attempts on web servers" },
    { category: "Threat Hunting", query: "web last 24h | where message contains powershell | count by sourceIp", description: "PowerShell download via web/proxy" },
    { category: "Threat Hunting", query: "endpoint last 7d | rex \"(?P<proc>[A-Za-z0-9_]+\\.exe)\" from message | top 20 proc", description: "Top executed processes on endpoints (rex extraction)" },
    { category: "Threat Hunting", query: "auth last 24h | where user starts_with svc_ | count by sourceIp", description: "Service accounts authenticating from unusual IPs" },
    { category: "Threat Hunting", query: "firewall | where message not_contains ESTABLISHED last 1h | count by destinationIp | head 20", description: "New outbound connections (not established)" },
    { category: "Threat Hunting", query: "dns | where message ends_with .onion | timeline", description: "DNS queries for Tor .onion domains" },
    { category: "Threat Hunting", query: "endpoint last 24h | where process:lsass.exe | count by sourceIp", description: "LSASS access events (credential dumping hunt)" },
    { category: "Threat Hunting", query: "asn:AS209 last 6h | where action = allow | count by destinationIp | head 10", description: "Connections from specific ASN" },
    { category: "Threat Hunting", query: "firewall | where port between 4444 and 9999 last 1h | count by sourceIp", description: "Connections to high-port range (C2 beacon hunt)" },
    { category: "Threat Hunting", query: "web | where message regex \"\\.(exe|bat|ps1|vbs|msi)$\" last 6h | count by sourceIp", description: "Executable file downloads via web" },
    { category: "Threat Hunting", query: "dns last 1h | where message contains dga | streamstats count as total_dga by sourceIp | where total_dga > 50", description: "DGA domain flood detection with streamstats" },
    { category: "Threat Hunting", query: "auth last 7d | stats p99(loginAttempts) by user | sort p99_loginAttempts desc | head 10", description: "99th percentile login failure rates (outlier users)" },
    // ── Lateral Movement ────────────────────────────────────────────────────
    { category: "Lateral Movement", query: "auth last 4h | where user != SYSTEM | stats distinct(sourceIp) by user | where distinct_sourceIp > 5", description: "Users authenticating from many IPs (lateral spread)" },
    { category: "Lateral Movement", query: "port:445 last 2h | where action = allow | count by sourceIp | where count > 20", description: "SMB fan-out — potential worm or scanner" },
    { category: "Lateral Movement", query: "auth last 1h | dedup user | stats count by sourceIp | sort count desc | head 10", description: "IPs with most unique user logins (spray/lateral)" },
    { category: "Lateral Movement", query: "mitre:T1021 last 24h | count by user", description: "Remote service usage by user (T1021)" },
    { category: "Lateral Movement", query: "firewall last 4h | where protocol = smb | ioclookup sourceIp | where ioc_match = true", description: "SMB traffic from known-bad IPs (IOC-enriched)" },
    // ── Persistence Detection ────────────────────────────────────────────────
    { category: "Persistence", query: "mitre:T1053 last 24h | count by user", description: "Scheduled task creation (T1053)" },
    { category: "Persistence", query: "mitre:T1078 last 7d | where level = warning | timeline", description: "Valid account abuse (T1078)" },
    { category: "Persistence", query: "endpoint | where message contains startup OR message contains runkey last 24h | count by hostname", description: "Registry run keys or startup folder modifications" },
    { category: "Persistence", query: "endpoint last 48h | where message regex \"(cron|at |schtasks|Task Scheduler)\" | count by user", description: "Scheduled task or cron persistence events" },
    // ── Data Exfiltration ────────────────────────────────────────────────────
    { category: "Exfiltration", query: "firewall last 4h | where action = allow | stats sum(port) as total_bytes by destinationIp | sort total_bytes desc | head 10", description: "High-volume outbound destinations (potential exfil)" },
    { category: "Exfiltration", query: "dns last 24h | where message regex \".{50,}\\.\" | count by sourceIp | head 10", description: "Long DNS names — DNS tunneling detection" },
    { category: "Exfiltration", query: "web last 6h | where action = allow | stats p95(port) as p95_port by sourceIp | sort p95_port desc", description: "P95 destination port by source (proxy exfil analysis)" },
    { category: "Exfiltration", query: "cloud last 1h | where message contains upload OR message contains put | count by user | sort count desc", description: "Cloud storage uploads by user (exfil via cloud)" },
    // ── Credential Attacks ────────────────────────────────────────────────────
    { category: "Credential Attacks", query: "auth | where level = error last 15m | stats count by sourceIp | where count > 50 | ioclookup sourceIp", description: "Brute-force IPs with IOC enrichment" },
    { category: "Credential Attacks", query: "auth last 1h | where message contains kerberos | where level = error | count by user | head 20", description: "Kerberos authentication failures (AS-REP roasting)" },
    { category: "Credential Attacks", query: "auth last 30m | where message contains password spray | count by sourceIp", description: "Password spray attack pattern" },
    { category: "Credential Attacks", query: "auth last 24h | where message contains ntlm | stats distinct(user) by sourceIp | where distinct_user > 10", description: "NTLM relay — one IP targeting many users" },
    // ── Malware & Ransomware ─────────────────────────────────────────────────
    { category: "Malware", query: "malware last 24h | count by category | sort count desc | head 10", description: "Malware detections by category (24h)" },
    { category: "Malware", query: "endpoint last 7d | where message regex \"(ransomware|encrypt|vssadmin|shadow)\" | count by hostname", description: "Ransomware precursor activity by host" },
    { category: "Malware", query: "malware last 1h | ioclookup sourceIp | where ioc_match = true | timeline", description: "Confirmed IOC-matching malware events" },
    { category: "Malware", query: "endpoint | where message contains mimikatz last 24h | table timestamp,sourceIp,user,hostname,message", description: "Mimikatz execution evidence" },
    // ── Incident Response ────────────────────────────────────────────────────
    { category: "Incident Response", query: "offenses status=open | sort riskScore desc | head 20", description: "Top priority open offenses" },
    { category: "Incident Response", query: "offenses severity=critical last 24h | timeline", description: "Today's critical offense timeline" },
    { category: "Incident Response", query: "alerts severity=critical last 1h | where status = new | count by category", description: "Unacknowledged critical alerts by category" },
    { category: "Incident Response", query: "ip:192.168.1.100 last 4h | sort timestamp desc | table timestamp,source,level,message", description: "All activity for a specific IP (IR pivot)" },
    { category: "Incident Response", query: "user:john.doe last 7d | timeline", description: "Full user activity timeline for investigation" },
    { category: "Incident Response", query: "blade:anomalies severity=high last 24h | count by anomalyType", description: "UEBA anomaly type breakdown" },
    { category: "Incident Response", query: "mitre:T1059 last 7d | count by user", description: "Command execution technique usage by user" },
    { category: "Incident Response", query: "mitre:T1566 OR mitre:T1190 last 48h | timeline", description: "Phishing and exploit attempts timeline" },
    { category: "Incident Response", query: "ip:10.0.1.55 | ioclookup sourceIp | where ioc_match = true | table timestamp,message,ioc_threat_level,ioc_type", description: "IOC-confirmed events from suspect IP" },
    // ── Phishing & Email ─────────────────────────────────────────────────────
    { category: "Phishing", query: "phishing last 24h | count by sourceIp | head 20", description: "Phishing event sources (last 24h)" },
    { category: "Phishing", query: "email_logs last 24h | where message contains attachment | count by user | head 20", description: "Users receiving attachments by count" },
    { category: "Phishing", query: "email last 7d | where level = critical | table timestamp,user,sourceIp,message | head 50", description: "Critical email security events" },
    { category: "Phishing", query: "email last 6h | rex \"From: (?P<sender>[\\w.@+-]+)\" from message | top 20 sender", description: "Top email senders extracted from log messages" },
    // ── User Behavior ────────────────────────────────────────────────────────
    { category: "User Behavior", query: "blade:profiles | where riskLevel = critical | sort riskScore desc | head 10", description: "Highest-risk users (UEBA)" },
    { category: "User Behavior", query: "blade:profiles | where riskScore >= 80 | table username,riskScore,riskLevel,anomalyCount", description: "Users with risk score ≥ 80" },
    { category: "User Behavior", query: "blade:anomalies | where anomalyType contains login last 7d | count by sourceIp", description: "Unusual login locations this week" },
    { category: "User Behavior", query: "users | where role = admin | table email,firstName,lastName,mfaEnabled,lastLoginAt", description: "Admin user inventory with MFA status" },
    { category: "User Behavior", query: "users | where status = locked | table email,loginAttempts", description: "Currently locked accounts" },
    { category: "User Behavior", query: "users | where mfaEnabled = false | table email,role,lastLoginAt", description: "Users without MFA enabled" },
    { category: "User Behavior", query: "user:admin | stats distinct(sourceIp) by user", description: "Unique source IPs for admin account" },
    { category: "User Behavior", query: "auth last 7d | stats stddev(loginAttempts) as login_stddev by user | sort login_stddev desc | head 10", description: "Users with most variable login failure patterns" },
    { category: "User Behavior", query: "auth last 24h | eventstats avg(loginAttempts) as avg_attempts | where loginAttempts > avg_attempts | table user,sourceIp,loginAttempts,avg_attempts", description: "Users above average login failures (eventstats)" },
    // ── Network Analysis ─────────────────────────────────────────────────────
    { category: "Network Analysis", query: "assets | where criticality = high | sort lastSeen desc | table name,ipAddress,hostname,status,lastSeen", description: "High-criticality asset inventory" },
    { category: "Network Analysis", query: "assets | where status = inactive | sort lastSeen asc | head 20", description: "Stale/inactive assets (old lastSeen)" },
    { category: "Network Analysis", query: "assets | where os contains windows | count by criticality", description: "Windows asset count by criticality" },
    { category: "Network Analysis", query: "level=error protocol=tcp last 6h | count by destinationIp | head 10", description: "TCP error destinations (scan/DoS detection)" },
    { category: "Network Analysis", query: "firewall | where action = block last 24h | count by source | head 10", description: "Top blocking log sources" },
    { category: "Network Analysis", query: "web last 24h | count by category | head 10", description: "Web proxy traffic by category" },
    { category: "Network Analysis", query: "firewall last 1h | streamstats count as running_count by sourceIp | where running_count > 100 | dedup sourceIp | table sourceIp,running_count", description: "IPs with high connection volume (streamstats scan detection)" },
    { category: "Network Analysis", query: "firewall last 4h | delta port as port_delta | where port_delta > 100 | table timestamp,sourceIp,port,port_delta", description: "Rapid port change events (delta analysis)" },
    // ── Cloud Security ────────────────────────────────────────────────────────
    { category: "Cloud Security", query: "cloud last 24h | where message contains ConsoleLogin | count by user | head 20", description: "AWS/Azure console logins by user" },
    { category: "Cloud Security", query: "cloud last 1h | where message contains CreateUser OR message contains AttachPolicy | table timestamp,user,message", description: "IAM privilege escalation events" },
    { category: "Cloud Security", query: "cloud last 24h | where level = critical | count by source | head 10", description: "Critical cloud security events by service" },
    { category: "Cloud Security", query: "cloud last 7d | where message contains S3 | where message contains public | count by user | head 10", description: "S3 bucket public access changes" },
    // ── VPN & Remote Access ──────────────────────────────────────────────────
    { category: "VPN / Remote", query: "vpn last 24h | where level = error | count by sourceIp | head 20", description: "VPN auth failures by source IP" },
    { category: "VPN / Remote", query: "vpn last 7d | stats distinct(sourceIp) by user | sort distinct_sourceIp desc | head 10", description: "VPN users with many unique source IPs" },
    { category: "VPN / Remote", query: "vpn last 1h | where message contains split-tunnel | table timestamp,user,sourceIp,message", description: "Split-tunnel VPN activity" },
    // ── Database Activity ────────────────────────────────────────────────────
    { category: "Database", query: "database last 24h | where message contains DROP OR message contains DELETE | count by user | head 10", description: "Destructive DB operations by user" },
    { category: "Database", query: "database last 1h | where message contains UNION OR message contains information_schema | count by sourceIp", description: "SQL injection pattern detection" },
    { category: "Database", query: "database last 7d | stats distinct(user) by sourceIp | sort distinct_user desc | head 10", description: "IPs connecting as many different DB users" },
    // ── Detection Engineering ────────────────────────────────────────────────
    { category: "Detection Engineering", query: "rules | where isEnabled = true | sort triggerCount desc | head 20", description: "Most triggered correlation rules" },
    { category: "Detection Engineering", query: "rules | where outputSeverity = critical | table name,ruleType,triggerCount,lastTriggered", description: "Critical-severity rules with trigger history" },
    { category: "Detection Engineering", query: "rules | where triggerCount = 0 | table name,ruleType,outputSeverity", description: "Rules that have never triggered (review)" },
    { category: "Detection Engineering", query: "playbooks | where isEnabled = true | sort priority asc | table name,category,triggerType,priority", description: "Active playbooks by priority" },
    { category: "Detection Engineering", query: "playbooks | where failureCount >= 5 | table name,executionCount,successCount,failureCount", description: "Failing playbooks needing attention" },
    { category: "Detection Engineering", query: "rules | stats values(ruleType) by outputSeverity", description: "All rule types grouped by output severity" },
    { category: "Detection Engineering", query: "rules | where isEnabled = true | addtotals col=total_triggers | table name,triggerCount,total_triggers", description: "Rule trigger counts with running total (addtotals)" },
    // ── IOC / Threat Intel ───────────────────────────────────────────────────
    { category: "IOC / Threat Intel", query: "iocs type=ip threatLevel=critical | where isActive = true | head 50", description: "Active critical IP IOCs" },
    { category: "IOC / Threat Intel", query: "iocs | where confidence >= 90 | sort createdAt desc | head 20", description: "High-confidence IOCs added recently" },
    { category: "IOC / Threat Intel", query: "iocs type=hash | where source contains virustotal | table value,threatLevel,confidence", description: "VirusTotal hash hits" },
    { category: "IOC / Threat Intel", query: "iocs | count by type", description: "IOC count breakdown by type" },
    { category: "IOC / Threat Intel", query: "iocs | where is_not_null source | stats values(type) by source", description: "IOC types available per feed source" },
    { category: "IOC / Threat Intel", query: "logs last 1h | ioclookup sourceIp | where ioc_match = true | table timestamp,sourceIp,message,ioc_threat_level,ioc_type", description: "Live IOC matching on source IPs (last 1h)" },
    // ── Infrastructure ────────────────────────────────────────────────────────
    { category: "Infrastructure", query: "agents | where status = active | table name,type,hostname,lastSeen,agentVersion", description: "Active log agents and versions" },
    { category: "Infrastructure", query: "agents | where status != active | table name,type,hostname,status,lastSeen", description: "Inactive or revoked agents" },
    { category: "Infrastructure", query: "agents | where lastSeen is_null | table name,hostname,status", description: "Agents that have never reported" },
    // ── Compliance / Audit ───────────────────────────────────────────────────
    { category: "Compliance", query: "auth last 24h | where level = error | count by user | head 20", description: "Failed authentication by user (24h)" },
    { category: "Compliance", query: "last 30d | count by level", description: "Log volume by severity level (30 days)" },
    { category: "Compliance", query: "last 7d | stats distinct(sourceIp) by user | sort distinct_sourceIp desc | head 20", description: "Users accessing from many IPs" },
    { category: "Compliance", query: "last 7d | timechart span=1h count", description: "Hourly log volume histogram (last 7 days)" },
    { category: "Compliance", query: "auth last quarter | where level = error | stats count by user | sort count desc | head 50", description: "Failed logins per user last quarter (audit)" },
    { category: "Compliance", query: "users | where role = admin | where mfaEnabled = false | table email,lastLoginAt", description: "Admin accounts without MFA (compliance gap)" },
    { category: "Compliance", query: "last year | timechart span=1d count", description: "Daily log volume for the past year (annual trend)" },
    { category: "Compliance", query: "auth this year | count by user | sort count desc | head 20", description: "Most active user accounts this year" },
    // ── Advanced Analytics ────────────────────────────────────────────────────
    { category: "Advanced Analytics", query: "logs last 24h | timechart span=15m count | delta count as count_delta | where count_delta > 1000", description: "Log volume spike detection (delta between 15m buckets)" },
    { category: "Advanced Analytics", query: "firewall last 7d | stats avg(threatScore) as avg_score, stddev(threatScore) as std_score by sourceIp | sort avg_score desc | head 10", description: "IP threat score mean and standard deviation" },
    { category: "Advanced Analytics", query: "auth last 7d | stats p50(loginAttempts) as median, p95(loginAttempts) as p95, p99(loginAttempts) as p99 by user | sort p99 desc | head 10", description: "Login failure percentile breakdown per user" },
    { category: "Advanced Analytics", query: "firewall last 24h | where level = error | accum threatScore as running_risk | tail 1 | table running_risk", description: "Cumulative risk score across firewall errors today" },
    { category: "Advanced Analytics", query: "logs last 24h | stats count by source | transpose header_field=source", description: "Pivot log source counts into wide format (transpose)" },
    { category: "Advanced Analytics", query: "endpoint last 7d | mvexpand message | where message contains .exe | count by hostname", description: "Expand log messages and count exe references per host" },
    // ── WAF / Web App Firewall ────────────────────────────────────────────────
    { category: "WAF", query: "waf last 1h | count by category | sort count desc | head 10", description: "Top WAF block categories" },
    { category: "WAF", query: "waf last 6h | where action = block | count by sourceIp | head 20", description: "Top IPs blocked by WAF" },
    { category: "WAF", query: "waf last 24h | where message regex \"(sql|union|select|insert|drop)\" | count by sourceIp | head 10", description: "SQL injection attempts via WAF" },
    { category: "WAF", query: "waf | where message contains xss last 1h | count by sourceIp | ioclookup sourceIp", description: "XSS attacks with IOC enrichment" },
    { category: "WAF", query: "waf last 7d | timechart span=1h count by category", description: "WAF block trend by attack category" },
    // ── Container / Kubernetes ────────────────────────────────────────────────
    { category: "Container / K8s", query: "container last 1h | where message contains exec | count by sourceIp | head 20", description: "Container exec events (kubectl exec detection)" },
    { category: "Container / K8s", query: "k8s last 24h | where level = error | count by source | head 10", description: "Kubernetes error events by source" },
    { category: "Container / K8s", query: "container | where message contains privileged last 6h | table timestamp,user,message", description: "Privileged container creation events" },
    { category: "Container / K8s", query: "k8s last 1h | where message contains secret OR message contains configmap | count by user | head 10", description: "Secret/ConfigMap access in K8s" },
    { category: "Container / K8s", query: "container | rex \"(?P<image>[\\w./\\-:]+)\" from message | top 20 image", description: "Top container images in security events" },
    // ── Windows / Sysmon ─────────────────────────────────────────────────────
    { category: "Windows / Sysmon", query: "sysmon last 1h | where message contains EventID=1 | count by user | head 10", description: "Sysmon ProcessCreate events by user (EventID 1)" },
    { category: "Windows / Sysmon", query: "sysmon last 24h | where message contains EventID=3 | count by destinationIp | head 10", description: "Sysmon NetworkConnect events to external IPs" },
    { category: "Windows / Sysmon", query: "winlog last 1h | where message contains EventID=4625 | count by sourceIp | head 10", description: "Windows failed logon (Event 4625) by source IP" },
    { category: "Windows / Sysmon", query: "winlog last 24h | where message contains EventID=4720 | table timestamp,user,message", description: "User account created (Event 4720)" },
    { category: "Windows / Sysmon", query: "sysmon last 24h | where message contains EventID=11 | rex \"(?P<file>[\\w:.\\\\]+)\" from message | top 20 file", description: "File creation events — top paths (EventID 11)" },
    { category: "Windows / Sysmon", query: "winlog last 4h | where message contains EventID=4688 | where message not_contains svchost | count by user", description: "New process creation excluding svchost" },
    { category: "Windows / Sysmon", query: "winlog last 7d | where message contains EventID=7045 | table timestamp,user,message", description: "New service installed (Event 7045)" },
    // ── Linux / Syslog ────────────────────────────────────────────────────────
    { category: "Linux / Syslog", query: "linux last 1h | where message contains sudo | count by user | head 10", description: "Sudo usage by user (privilege escalation tracking)" },
    { category: "Linux / Syslog", query: "linux last 24h | where message contains FAILED | count by sourceIp | head 10", description: "Linux authentication failures by source" },
    { category: "Linux / Syslog", query: "linux last 6h | where message contains crontab OR message contains at | count by user", description: "Cron/at persistence attempts" },
    { category: "Linux / Syslog", query: "linux | where message contains useradd OR message contains passwd last 24h | table timestamp,user,message", description: "User account manipulation on Linux" },
    { category: "Linux / Syslog", query: "linux last 24h | where message contains iptables OR message contains ufw | table timestamp,sourceIp,message", description: "Firewall rule changes on Linux hosts" },
    // ── IAM / Identity ────────────────────────────────────────────────────────
    { category: "IAM / Identity", query: "iam last 24h | where message contains CreateRole OR message contains AttachRolePolicy | count by user | head 10", description: "IAM role escalation events" },
    { category: "IAM / Identity", query: "iam last 1h | where level = critical | table timestamp,user,message", description: "Critical IAM events in last hour" },
    { category: "IAM / Identity", query: "iam last 7d | stats distinct(user) by sourceIp | sort distinct_user desc | head 10", description: "IPs managing many different IAM identities" },
    { category: "IAM / Identity", query: "iam | where message contains MFADelete OR message contains DisableMFA last 24h | timeline", description: "MFA deletion or disabling events" },
    // ── Vulnerability / Scanner ───────────────────────────────────────────────
    { category: "Vulnerability", query: "vuln last 24h | where level = critical | count by hostname | head 20", description: "Critical vulns by host (last 24h)" },
    { category: "Vulnerability", query: "vuln last 7d | stats p99(threatScore) as p99_score by source | sort p99_score desc | head 10", description: "P99 vuln severity by scanner" },
    { category: "Vulnerability", query: "vuln | where message contains CVSS last 30d | rex \"CVSS:(\\d+\\.\\d+)\" from message | stats avg(CVSS) by hostname | sort avg_CVSS desc | head 20", description: "Average CVSS score extracted per host" },
    // ── OSQuery / Fleet ───────────────────────────────────────────────────────
    { category: "OSQuery", query: "osquery last 1h | where message contains processes | count by hostname | head 10", description: "OSQuery process query hits by host" },
    { category: "OSQuery", query: "osquery last 24h | where message contains listening_ports | count by sourceIp | head 10", description: "Hosts with open ports changes (osquery)" },
    { category: "OSQuery", query: "osquery | where message contains users | where level = warn last 1h | table timestamp,hostname,message", description: "Unusual user account activity detected by OSQuery" },
    // ── API Security ──────────────────────────────────────────────────────────
    { category: "API Security", query: "api last 1h | where level = error | count by sourceIp | head 20", description: "API error rate by source IP" },
    { category: "API Security", query: "api last 24h | where message contains 401 OR message contains 403 | count by user | head 10", description: "API authentication/authorization failures" },
    { category: "API Security", query: "api last 6h | stats count by sourceIp | sort count desc | where count > 1000 | head 10", description: "API abuse — IPs making 1000+ requests" },
    { category: "API Security", query: "api last 1h | where message contains injection OR message contains traversal | table timestamp,sourceIp,message", description: "API injection and traversal attempts" },
    // ── DLP / Data Loss Prevention ────────────────────────────────────────────
    { category: "DLP", query: "dlp last 24h | count by user | sort count desc | head 20", description: "DLP policy violations by user" },
    { category: "DLP", query: "dlp last 7d | where level = critical | table timestamp,user,message | head 50", description: "Critical DLP events this week" },
    { category: "DLP", query: "dlp | where message contains credit_card OR message contains ssn last 24h | count by user | head 10", description: "PII/financial data exfiltration events" },
    // ── NetFlow / Traffic Analysis ────────────────────────────────────────────
    { category: "NetFlow", query: "netflow last 1h | stats sum(port) as total_bytes by sourceIp | sort total_bytes desc | head 10", description: "Top talkers by bytes transferred (NetFlow)" },
    { category: "NetFlow", query: "netflow last 4h | where action = allow | count by destinationIp | head 10", description: "Top destination IPs in flow data" },
    { category: "NetFlow", query: "network_flow last 24h | stats distinct(destinationIp) by sourceIp | sort distinct_destinationIp desc | head 10", description: "Hosts connecting to most unique destinations (scanner/recon)" },
    // ── CDN Access ────────────────────────────────────────────────────────────
    { category: "CDN", query: "cdn last 1h | where level = error | count by sourceIp | head 10", description: "CDN edge errors by source IP" },
    { category: "CDN", query: "cdn last 24h | where action = block | count by category | head 10", description: "CDN blocked request categories" },
    // ── Audit / Compliance ────────────────────────────────────────────────────
    { category: "Audit", query: "audit last 7d | where message contains delete OR message contains drop | count by user | head 10", description: "Destructive action audit trail" },
    { category: "Audit", query: "audit last 30d | where user != system | timechart span=1d count", description: "Daily human-initiated change events (30 days)" },
    { category: "Audit", query: "audit this year | where level = critical | count by user | sort count desc | head 20", description: "Critical audit events by user this year" },
    // ── Field Transformation ──────────────────────────────────────────────────
    { category: "Field Transform", query: "logs last 1h | len message as msg_len | stats avg(msg_len) as avg_len by source | sort avg_len desc | head 10", description: "Average log message length by source (len pipe)" },
    { category: "Field Transform", query: "web last 24h | urldecode message as decoded_url | where decoded_url contains select | count by sourceIp", description: "URL-decoded SQL injection detection" },
    { category: "Field Transform", query: "endpoint last 6h | base64decode message as decoded | where decoded contains powershell | table timestamp,sourceIp,decoded", description: "Base64-decoded command execution detection" },
    { category: "Field Transform", query: "logs last 24h | bin threatScore span=10 as score_range | count by score_range | sort score_range asc", description: "Threat score distribution in 10-point buckets (bin)" },
    { category: "Field Transform", query: "logs last 1h | replace message pattern=\"(password|secret|token)\" with=\"[REDACTED]\" | table timestamp,sourceIp,message", description: "Redact sensitive strings from log messages (replace)" },
    { category: "Field Transform", query: "logs last 24h | coalesce user sourceIp hostname as subject | count by subject | head 20", description: "Coalesce identity fields into unified subject" },
    { category: "Field Transform", query: "logs last 1h | concatv sourceIp destinationIp as flow_pair sep=\" -> \" | count by flow_pair | head 20", description: "Build IP flow pairs from source/destination fields" },
    // ── Risk Scoring ──────────────────────────────────────────────────────────
    { category: "Risk Scoring", query: "blade:profiles | risk riskScore=0.6 anomalyCount=0.4 as composite_risk | sort composite_risk desc | head 10", description: "Composite user risk — weighted riskScore + anomalyCount" },
    { category: "Risk Scoring", query: "firewall last 4h | risk threatScore=0.7 port=0.3 as fw_risk | where fw_risk > 50 | count by sourceIp | head 10", description: "Firewall-derived risk score above threshold" },
    // ── Sigma Rule Emulation ──────────────────────────────────────────────────
    { category: "Sigma / ATT&CK", query: "winlog last 24h | where message contains EventID=4103 OR message contains EventID=4104 | where message contains EncodedCommand | count by user", description: "PowerShell encoded command (Sigma: win_powershell_encoded_param)" },
    { category: "Sigma / ATT&CK", query: "sysmon last 24h | where message contains EventID=1 | where message contains wscript OR message contains cscript | count by hostname", description: "WSH script execution (Sigma: win_script_exec)" },
    { category: "Sigma / ATT&CK", query: "ttp:T1003 last 24h | count by user", description: "Credential access technique (T1003) by user" },
    { category: "Sigma / ATT&CK", query: "ttp:T1055 last 7d | timeline", description: "Process injection technique (T1055) timeline" },
    { category: "Sigma / ATT&CK", query: "ttp:T1110 last 1h | count by sourceIp | where count > 10", description: "Brute force (T1110) — sources with 10+ attempts" },
    { category: "Sigma / ATT&CK", query: "ttp:T1071 last 24h | count by protocol | sort count desc", description: "Application layer protocol C2 (T1071) by protocol" },
    // ── Threat Actor / Campaign ───────────────────────────────────────────────
    { category: "Threat Actor", query: "actor:APT28 last 30d | timeline", description: "Events attributed to APT28 in last 30 days" },
    { category: "Threat Actor", query: "actor:Lazarus last 7d | count by category | sort count desc", description: "Lazarus Group TTPs by category" },
    { category: "Threat Actor", query: "actor:Cozy_Bear last 90d | count by sourceIp | head 10", description: "CozyBear IPs seen this quarter" },
    // ── VPN / Remote Advanced ─────────────────────────────────────────────────
    { category: "VPN / Remote", query: "vpn last 24h | stats first(sourceIp) as first_ip, last(sourceIp) as last_ip by user | table user,first_ip,last_ip", description: "VPN user's first and last source IP seen today" },
    { category: "VPN / Remote", query: "vpn last 7d | bin threatScore span=5 as risk_band | count by risk_band | sort risk_band asc", description: "VPN connection risk distribution (5-point bins)" },
    // ── Database Advanced ─────────────────────────────────────────────────────
    { category: "Database", query: "database last 24h | rex \"table=(?P<tbl>\\w+)\" from message | top 10 tbl", description: "Most accessed database tables (rex extraction)" },
    { category: "Database", query: "database last 1h | where message contains SELECT | stats count by user | sort count desc | head 10", description: "Most active SELECT users in database" },
    { category: "Database", query: "database | where message contains GRANT OR message contains REVOKE last 24h | table timestamp,user,message", description: "Database privilege changes (GRANT/REVOKE)" },
    { category: "Database", query: "database last 7d | stats p95(threatScore) as p95_threat by source | sort p95_threat desc", description: "P95 threat score by database source" },
    // ── Application Logs ──────────────────────────────────────────────────────
    { category: "Application", query: "application last 1h | where level = error | count by source | head 10", description: "Application error rate by service" },
    { category: "Application", query: "app_logs last 24h | where message contains exception | rex \"Exception: (?P<exc>[\\w.]+)\" from message | top 10 exc", description: "Top Java/app exceptions (rex extraction)" },
    { category: "Application", query: "application last 6h | stats stddev(threatScore) as variability by source | sort variability desc | head 10", description: "Services with most variable threat scores (anomaly detection)" },
    // ── Session & Sequence Analysis ───────────────────────────────────────────
    { category: "Session Analysis", query: "auth last 24h | transaction by user maxspan=30m | sort _tx_count desc | head 20", description: "User login sessions grouped into 30-min windows with event counts" },
    { category: "Session Analysis", query: "web last 6h | transaction by sourceIp maxspan=5m maxevents=50 | where _tx_count > 20 | table sourceIp,_tx_count,_tx_duration_s", description: "Potential scrapers — IPs with >20 web hits in 5 min" },
    { category: "Session Analysis", query: "vpn last 24h | transaction by user maxspan=1h | where _tx_duration_s > 3600 | sort _tx_duration_ms desc | head 10", description: "Long VPN sessions over 1 hour" },
    { category: "Session Analysis", query: "endpoint last 12h | transaction by hostname maxspan=10m | sort _tx_count desc | head 10", description: "Most active hosts by event burst in 10-min windows" },
    { category: "Session Analysis", query: "auth last 24h | transaction by user startswith=\"login\" endswith=\"logout\" maxspan=8h | table user,_tx_count,_tx_duration_s", description: "Login-to-logout user sessions demarcated by auth events" },
    { category: "Sequence Detection", query: "auth last 24h | sequence [action=fail] [action=fail] [action=success]", description: "Brute-force pattern: two failures followed by success" },
    { category: "Sequence Detection", query: "firewall last 6h | sequence [action=block] [action=allow]", description: "Blocked then allowed — possible firewall bypass" },
    { category: "Sequence Detection", query: "endpoint last 24h | sequence [category=process] [category=network] [category=file]", description: "Process-network-file activity chain (lateral movement indicator)" },
    // ── Multi-Field Analytics ─────────────────────────────────────────────────
    { category: "Multi-Field Analytics", query: "logs last 24h | multistats count, avg(threatScore), max(threatScore) by source, category | sort count desc | head 20", description: "Multi-dimensional stats: count + avg + max threat score by source and category" },
    { category: "Multi-Field Analytics", query: "firewall last 6h | multisort threatScore desc, timestamp asc | head 20", description: "Sort by threat score descending then timestamp ascending" },
    { category: "Multi-Field Analytics", query: "auth last 24h | multistats count, avg(threatScore) by user, action | where count > 5 | sort count desc", description: "User action frequency with avg threat score — spot suspicious combos" },
    { category: "Multi-Field Analytics", query: "web last 12h | multisort sourceIp asc, timestamp asc | transaction by sourceIp maxspan=10m | sort _tx_count desc | head 10", description: "Sort then group web requests into sessions per IP" },
    // ── Expression Evaluation ─────────────────────────────────────────────────
    { category: "Eval Expressions", query: "logs last 1h | eval risk_level = if(threatScore > 80, \"critical\", if(threatScore > 50, \"high\", \"low\")) | count by risk_level", description: "Classify threat score into risk bands using if()" },
    { category: "Eval Expressions", query: "logs last 24h | eval age_mins = age_minutes(timestamp) | where age_mins < 60 | sort age_mins asc | head 20", description: "Events from last hour — age in minutes (age_minutes)" },
    { category: "Eval Expressions", query: "firewall last 6h | eval is_internal = cidrmatch(\"10.0.0.0/8\", sourceIp) | where is_internal = false | count by sourceIp | head 10", description: "External source IPs only using cidrmatch()" },
    { category: "Eval Expressions", query: "auth last 24h | eval label = upper(user) . \" [\" . source . \"]\" | count by label | head 10", description: "Build readable user+source label with string concat" },
    { category: "Eval Expressions", query: "logs last 12h | eval score = case(level = \"critical\", 100, level = \"high\", 75, level = \"medium\", 50, true(), 10) | stats avg(score) by source | sort avg_score desc", description: "Numeric severity score from level strings using case()" },
    { category: "Eval Expressions", query: "makeresults count=5 | eval test_ts = now() | eval age = age_hours(test_ts) | table _row,test_ts,age", description: "Generate test rows and compute field age" },
    // ── Cross-Source Join ─────────────────────────────────────────────────────
    { category: "Cross-Source Join", query: "logs last 1h | join source=alerts on sourceIp keep severity,message | where join_severity = critical | sort timestamp desc | head 20", description: "Enrich firewall logs with matching critical alerts on the same source IP" },
    { category: "Cross-Source Join", query: "logs last 24h | join source=offenses on sourceIp keep status | table timestamp,sourceIp,message,join_status | head 50", description: "Annotate logs with open offense status for the same IP" },
    { category: "Cross-Source Join", query: "alerts last 6h | join source=logs on sourceIp keep category,level | count by join_category | sort count desc | head 10", description: "Alert context: which log categories correlate with recent alerts by IP" },
    // ── Cloud Provider Logs ────────────────────────────────────────────────────
    { category: "Cloud Security", query: "cloudtrail last 24h | where message contains root | count by user | head 10", description: "AWS CloudTrail root account activity" },
    { category: "Cloud Security", query: "aws_guardduty last 7d | where level = critical | table timestamp,user,message,sourceIp", description: "GuardDuty critical findings this week" },
    { category: "Cloud Security", query: "azure_ad last 24h | where message contains ConditionalAccess OR message contains SignIn | where level = error | count by user | head 10", description: "Azure AD conditional access failures" },
    { category: "Cloud Security", query: "gcp_audit last 24h | where message contains setIamPolicy | count by user | head 10", description: "GCP IAM policy changes" },
    { category: "Cloud Security", query: "wiz last 7d | where level = critical | table timestamp,message | head 20", description: "Critical CSPM findings from Wiz" },
    // ── DevSecOps / CI-CD ─────────────────────────────────────────────────────
    { category: "DevSecOps", query: "github last 24h | where message contains push OR message contains force_push | count by user | head 10", description: "GitHub push events by user (force-push detection)" },
    { category: "DevSecOps", query: "gitlab last 24h | where message contains secret OR message contains credential | table timestamp,user,message | head 20", description: "GitLab secret exposure in commits" },
    { category: "DevSecOps", query: "snyk last 7d | where level = critical | table timestamp,message | head 20", description: "Critical Snyk vulnerabilities this week" },
    { category: "DevSecOps", query: "jenkins last 24h | where message contains FAILED | count by user | head 10", description: "Jenkins build failures by user" },
    // ── OT / ICS / SCADA ──────────────────────────────────────────────────────
    { category: "OT / ICS", query: "claroty last 24h | where level = critical | table timestamp,sourceIp,message | head 20", description: "Claroty critical OT events today" },
    { category: "OT / ICS", query: "scada last 1h | where message contains alarm | count by source | head 10", description: "SCADA alarm events by source" },
    { category: "OT / ICS", query: "ot last 24h | where message contains modbus OR message contains dnp3 | count by sourceIp | head 10", description: "Industrial protocol activity (Modbus/DNP3)" },
    { category: "OT / ICS", query: "dragos last 7d | where level = high | timeline", description: "Dragos high-severity OT alerts this week" },
    // ── Data Protection / DLP ─────────────────────────────────────────────────
    { category: "DLP", query: "varonis last 24h | where message contains sensitive OR message contains PII | count by user | head 10", description: "Varonis sensitive data access by user" },
    { category: "DLP", query: "purview last 7d | where level = critical | table timestamp,user,message | head 20", description: "Microsoft Purview critical DLP violations" },
    { category: "DLP", query: "forcepoint_dlp last 24h | count by user | sort count desc | head 10", description: "DLP policy violations by user (Forcepoint)" },
    // ── Threat Intelligence ────────────────────────────────────────────────────
    { category: "IOC / Threat Intel", query: "misp last 24h | count by category | sort count desc | head 10", description: "MISP threat intelligence events by category" },
    { category: "IOC / Threat Intel", query: "recorded_future last 7d | where level = critical | table timestamp,message | head 20", description: "Recorded Future critical intelligence" },
    { category: "IOC / Threat Intel", query: "virustotal last 24h | where message contains malicious | count by sourceIp | head 10", description: "VirusTotal malicious hits by source IP" },
    // ── MDM / Mobile ──────────────────────────────────────────────────────────
    { category: "Infrastructure", query: "jamf last 24h | where message contains jailbreak OR message contains non-compliant | count by hostname | head 10", description: "Jamf non-compliant or jailbroken devices" },
    { category: "Infrastructure", query: "intune last 24h | where level = error | table timestamp,message | head 20", description: "Intune MDM compliance errors" },
    // ── Added examples (validated v3.1) ─────────────────────────────────────
    { category: "Credential Attacks", query: "auth last 24h | where level = error | stats count as fails, distinct(user) as users by sourceIp | where users > 5 | sort fails desc | head 20", description: "Password spray: one source failing against many distinct users" },
    { category: "Credential Attacks", query: "auth last 1h | where message contains kerberos | where user starts_with svc_ | count by user | sort count desc | head 10", description: "Possible Kerberoasting of service accounts" },
    { category: "Credential Attacks", query: "auth last 24h | stats count avg(threatScore) max(threatScore) by user | sort max_threatScore desc | head 15", description: "Users ranked by peak auth threat score (multi-stat)" },
    { category: "Lateral Movement", query: "port:445 last 6h | where action = allow | stats distinct(destinationIp) as targets by sourceIp | where targets > 10 | sort targets desc", description: "SMB fan-out: one host reaching many internal targets" },
    { category: "Lateral Movement", query: "endpoint last 12h | where process:psexec.exe OR process:wmic.exe | count by sourceIp | sort count desc | head 10", description: "Remote-exec tooling (PsExec/WMIC) by source host" },
    { category: "Exfiltration", query: "dns last 6h | eval qlen=len(message) | where qlen > 100 | stats count avg(qlen) by sourceIp | sort avg_qlen desc | head 10", description: "DNS tunneling: abnormally long query names by source" },
    { category: "Exfiltration", query: "web last 24h | where action = allow | stats sum(port) as bytes by destinationIp | sort bytes desc | head 10", description: "Largest outbound web transfers by destination" },
    { category: "Advanced Analytics", query: "last 24h | where action = allow | timechart span=1h count by destinationIp | head 50", description: "Per-hour connection cadence — spot regular C2 beacon intervals" },
    { category: "Advanced Analytics", query: "last 7d | stats stddev(threatScore) as jitter, avg(threatScore) as base by sourceIp | where jitter < 5 | sort base desc | head 20", description: "Low-variance high-score sources (steady automated activity)" },
    { category: "Persistence", query: "endpoint last 24h | where message contains schtasks OR message contains 'New-ScheduledTask' | count by sourceIp | sort count desc", description: "Scheduled-task creation (persistence)" },
    { category: "Persistence", query: "windows last 24h | where message regex 'run(once)?\\\\key' | timeline | head 30", description: "Registry Run-key persistence writes" },
    { category: "User Behavior", query: "auth last 7d | dedup sourceIp | stats distinct(sourceIp) as locations by user | where locations > 8 | sort locations desc | head 15", description: "Users authenticating from an unusually large number of source IPs" },
    { category: "User Behavior", query: "last 24h | where user is_not_null | stats count by user | where count > 500 | sort count desc | head 10", description: "Hyperactive accounts (possible automation/compromise)" },
    { category: "Windows / Sysmon", query: "endpoint last 12h | where process:lsass.exe | where message contains 'access' | stats count distinct(user) as who by sourceIp | sort count desc", description: "LSASS access (credential dumping) with distinct accessing users" },
    { category: "Windows / Sysmon", query: "windows last 6h | where message contains 'powershell' | where message regex '-enc(odedcommand)?' | timeline | head 25", description: "Encoded PowerShell command execution" },
    { category: "Cloud Security", query: "cloud last 24h | where message contains 'CreateAccessKey' | count by user | sort count desc | head 10", description: "New cloud access-key creation events by principal" },
    { category: "Cloud Security", query: "cloud last 7d | where message contains 'ConsoleLogin' | where message contains 'Failure' | stats count by sourceIp | where count > 20 | sort count desc", description: "Cloud console login brute-force by source" },
    { category: "Detection Engineering", query: "last 24h | eval sev=case(level=\"critical\",100,level=\"error\",70,level=\"warn\",40,true(),10) | stats avg(sev) as risk by category | sort risk desc", description: "Weighted severity score per category (case eval)" },
    { category: "Detection Engineering", query: "last 7d | where threatScore > 90 | stats count as hits, values(category) as cats by sourceIp | sort hits desc | head 20", description: "Top high-threat sources with the categories they triggered" },
    { category: "Network Analysis", query: "net:10.0.0.0/8 last 24h | where action in block,deny,drop | stats count by destinationIp | sort count desc | head 20", description: "Most-blocked internal destinations (misconfig or scanning)" },
    { category: "Network Analysis", query: "last 1h | where port between 1 and 1024 | where action = allow | dedup destinationIp | table sourceIp,destinationIp,port,protocol", description: "Allowed privileged-port connections (fresh review)" },
    { category: "Incident Response", query: "last 4h | where threatScore > 80 | sort timestamp desc | table timestamp,sourceIp,destinationIp,user,category,threatScore | head 50", description: "Recent high-severity events triage table" },
    { category: "Incident Response", query: "ip:203.0.113.7 last 7d | timeline | table timestamp,category,action,message | head 100", description: "Full timeline for a single indicator IP (pivot)" },
    { category: "IOC / Threat Intel", query: "last 30d | where message regex 'CVE-[0-9]{4}-[0-9]+' | rex \"(?P<cve>CVE-[0-9]{4}-[0-9]+)\" from message | top 15 cve", description: "Most-referenced CVEs across all logs (rex extraction)" },
    { category: "Session Analysis", query: "auth last 24h | stats first(sourceIp) as first_ip, last(sourceIp) as last_ip, count as events by user | where first_ip != last_ip | head 20", description: "Sessions where the source IP changed mid-day per user" },
    // ── Added examples — advanced pipes & analytics (validated) ─────────────
    { category: "Eval Expressions", query: "last 24h | eval hour = strftime(timestamp, \"%H\") | stats count by hour | sort hour", description: "Event volume by hour of day (strftime eval)" },
    { category: "Eval Expressions", query: "last 7d | eval band = case(threatScore >= 80, \"critical\", threatScore >= 50, \"elevated\", true(), \"normal\") | count by band", description: "Bucket events into threat bands with a case() eval" },
    { category: "Eval Expressions", query: "web last 24h | eval path_len = len(message) | where path_len > 200 | sort path_len desc | head 20", description: "Unusually long request lines (len eval)" },
    { category: "Field Transform", query: "last 24h | rex \"user=(?P<acct>[A-Za-z0-9_.-]+)\" from message | top 20 acct", description: "Extract an account token from raw messages (rex) and rank" },
    { category: "Field Transform", query: "last 24h | rename sourceIp as attacker_ip | table attacker_ip,category,threatScore | head 20", description: "Rename a field for a cleaner triage table" },
    { category: "Advanced Analytics", query: "last 7d | stats count as events, distinct(sourceIp) as ips, avg(threatScore) as avg_score by category | sort events desc", description: "Per-category rollup: volume, unique sources, mean score (multi-stat)" },
    { category: "Advanced Analytics", query: "auth last 24h | eventstats avg(threatScore) as tenant_avg | where threatScore > tenant_avg | sort threatScore desc | head 20", description: "Auth events above the tenant-wide average score (eventstats)" },
    { category: "Advanced Analytics", query: "last 24h | streamstats count as running_total by sourceIp | sort running_total desc | head 20", description: "Running event count per source (streamstats)" },
    { category: "Session Analysis", query: "auth last 24h | transaction user maxspan=30m | where duration > 3600 | head 20", description: "Group auth events into per-user sessions and flag long ones (transaction)" },
    { category: "Session Analysis", query: "vpn last 7d | stats min(timestamp) as first_seen, max(timestamp) as last_seen, count as sessions by user | sort sessions desc", description: "VPN session span and count per user (min/max timestamps)" },
    { category: "Sequence Detection", query: "last 24h | sequence \"failed\" then \"success\" by user | head 20", description: "Failed-then-successful login sequence per user (brute-force success)" },
    { category: "Multi-Field Analytics", query: "firewall last 24h | stats count by sourceIp, destinationIp | sort count desc | head 20", description: "Busiest source→destination pairs (multi-field group by)" },
    { category: "Multi-Field Analytics", query: "last 24h | stats distinct(destinationIp) as fanout by sourceIp | where fanout > 20 | sort fanout desc", description: "Sources touching many distinct destinations (scan/spread)" },
    { category: "Risk Scoring", query: "last 7d | stats sum(threatScore) as risk, count as events by user | sort risk desc | head 15", description: "Cumulative risk per user over the week" },
    { category: "Risk Scoring", query: "last 24h | where threatScore > 0 | stats p95(threatScore) as p95, max(threatScore) as peak by sourceIp | sort peak desc | head 15", description: "Per-source score distribution tail (p95 + peak)" },
    { category: "Windows / Sysmon", query: "windows last 24h | where message contains 4688 | rex \"CommandLine=(?P<cmd>.+)$\" from message | top 20 cmd", description: "New-process command lines from 4688 events (rex)" },
    { category: "Cloud Security", query: "cloud last 24h | where message contains AssumeRole | stats count by user | sort count desc | head 15", description: "STS AssumeRole activity per principal" },
    { category: "Container / K8s", query: "container last 24h | where message contains exec | stats count by hostname | sort count desc | head 15", description: "Exec-into-container events by host (possible hands-on-keyboard)" },
    { category: "DLP", query: "dlp last 7d | where action = block | stats count as blocks, sum(threatScore) as risk by user | sort risk desc | head 15", description: "Users with the most blocked data-exfil attempts (DLP)" },
    { category: "Database", query: "database last 24h | where message contains DROP OR message contains TRUNCATE | timeline | table timestamp,user,message | head 20", description: "Destructive SQL (DROP/TRUNCATE) timeline" },
    { category: "Vulnerability", query: "vuln last 30d | rex \"CVSS:(?P<cvss>[0-9.]+)\" from message | where cvss > 9 | top 20 hostname", description: "Hosts with critical-CVSS findings (rex + numeric filter)" },
    { category: "API Security", query: "api last 6h | where status >= 400 | stats count by status, sourceIp | sort count desc | head 20", description: "API error responses by status and source (multi-field)" },
    { category: "Threat Actor", query: "last 30d | where message regex \"(mimikatz|cobaltstrike|psexec)\" | stats count by hostname, category | sort count desc | head 20", description: "Known offensive-tool signatures by host" },
    { category: "IAM / Identity", query: "iam last 7d | where message contains MFA | where action = deny | stats count by user | sort count desc | head 15", description: "MFA denials per user (possible MFA fatigue / lockout)" },
    { category: "NetFlow", query: "netflow last 1h | stats sum(port) as vol, distinct(destinationIp) as peers by sourceIp | sort vol desc | head 20", description: "Top talkers by volume and distinct peers (netflow)" },
    // ── Added examples — endpoint-agent hunts & category fill (validated) ────
    { category: "Endpoint Agent", query: "category:device last 7d | count by hostname | sort count desc | head 20", description: "Removable-media (USB) device events by host (T1091)" },
    { category: "Endpoint Agent", query: "category:device last 24h | where level = warn | table timestamp,hostname,message | head 30", description: "Newly-attached USB storage warnings (removable media)" },
    { category: "Endpoint Agent", query: "category:kernel last 7d | count by hostname | sort count desc | head 20", description: "Kernel-module / driver-load events by host (T1215, BYOVD)" },
    { category: "Endpoint Agent", query: "category:kernel last 24h | where level = error | timeline | table timestamp,hostname,message | head 30", description: "Suspicious driver loads (possible bring-your-own-vulnerable-driver)" },
    { category: "Endpoint Agent", query: "category:firewall last 24h | where message contains disable OR message contains flush | count by hostname | sort count desc", description: "Host-firewall disable/flush changes (defense evasion)" },
    { category: "Endpoint Agent", query: "category:persistence last 7d | stats count as events, distinct(hostname) as hosts by message | sort events desc | head 20", description: "Most common persistence mechanisms across the fleet" },
    { category: "Endpoint Agent", query: "category:process last 24h | rex \"parent=(?P<parent>[^ ]+)\" from message | top 20 parent", description: "Most common parent processes (process-tree lineage)" },
    { category: "Endpoint Agent", query: "category:file-integrity last 24h | count by hostname | sort count desc | head 20", description: "File-integrity (FIM) change volume by host" },
    { category: "Endpoint Agent", query: "category:file-integrity last 7d | where message contains /etc/ OR message contains \\\\System32\\\\ | table timestamp,hostname,message | head 30", description: "FIM changes to sensitive system paths" },
    { category: "Endpoint Agent", query: "category:compliance-sca last 30d | where message contains fail | count by hostname | sort count desc | head 20", description: "Hosts with the most failed compliance (SCA) checks" },
    { category: "Endpoint Agent", query: "category:asset-inventory last 7d | dedup hostname | table hostname,timestamp,message | head 50", description: "Latest asset-inventory snapshot per host" },
    { category: "Endpoint Agent", query: "category:process last 24h | where message regex \"(xmrig|minerd|coinhive|cryptonight)\" | count by hostname | sort count desc", description: "Cryptominer process indicators by host" },
    { category: "Infrastructure", query: "agents | where status != active | table name,hostname,status,lastSeen | head 30", description: "Agents that are not active (stale/offline fleet health)" },
    { category: "Infrastructure", query: "agents | count by status", description: "Fleet agent status breakdown" },
    { category: "OSQuery", query: "osquery last 24h | where message contains listening | stats count by hostname | sort count desc | head 20", description: "Hosts with the most listening ports (osquery)" },
    { category: "OSQuery", query: "osquery last 7d | where message contains startup_items | table timestamp,hostname,message | head 30", description: "Startup-item changes reported by osquery" },
    { category: "Audit", query: "audit last 7d | where message contains sudo | stats count by user | sort count desc | head 20", description: "Most frequent sudo users (audit trail)" },
    { category: "Audit", query: "audit last 24h | where message contains config OR message contains policy | timeline | table timestamp,user,message | head 30", description: "Configuration / policy change audit timeline" },
    { category: "Application", query: "application last 6h | where level = error | stats count as errors, distinct(source) as services by message | sort errors desc | head 20", description: "Top application error signatures and affected services" },
    { category: "Application", query: "application last 24h | eval sev = case(level=\"error\", 3, level=\"warn\", 2, true(), 1) | stats sum(sev) as weight by source | sort weight desc | head 15", description: "Applications weighted by error severity (case eval)" },
    { category: "Cross-Source Join", query: "alerts last 24h | where severity = critical | table sourceIp,category,severity | head 20", description: "Critical alerts to pivot against logs by source IP" },
    { category: "Cross-Source Join", query: "iocs | where type = ip | table value,type,severity | head 50", description: "IP IOCs to correlate against firewall/DNS traffic" },
    { category: "CDN", query: "cdn last 24h | where status >= 500 | stats count by sourceIp | sort count desc | head 20", description: "CDN origin 5xx errors by client source" },
    { category: "CDN", query: "cdn last 6h | where message contains cache_miss | stats count by hostname | sort count desc | head 20", description: "Highest cache-miss hosts (CDN performance)" },
    { category: "Detection Engineering", query: "rules | where isEnabled = true | count by ruleType | sort count desc", description: "Enabled correlation rules by type (content coverage)" },
    { category: "Detection Engineering", query: "rules | top 15 outputSeverity", description: "Rule count distribution by output severity" },
    { category: "Sigma / ATT&CK", query: "last 7d | where message regex \"T1[0-9]{3}\" | rex \"(?P<tech>T1[0-9]{3}(\\.[0-9]{3})?)\" from message | top 20 tech", description: "Most-referenced ATT&CK techniques across logs (rex)" },
    // ── MITRE ATT&CK technique hunts, by tactic (validated) ──────────────────
    { category: "MITRE ATT&CK", query: "web last 24h | where message regex \"(union\\s+select|/etc/passwd|\\.\\./)\" | count by sourceIp | sort count desc | head 20", description: "T1190 Exploit Public-Facing Application — web exploit patterns by source" },
    { category: "MITRE ATT&CK", query: "email last 24h | where message contains attachment | where message regex \"\\.(exe|scr|js|vbs|lnk)\" | count by user | sort count desc", description: "T1566.001 Phishing — malicious attachment types by recipient" },
    { category: "MITRE ATT&CK", query: "endpoint last 24h | where message regex \"(powershell|cmd\\.exe|wscript|cscript|bash -c)\" | top 20 hostname", description: "T1059 Command and Scripting Interpreter — interpreter execution by host" },
    { category: "MITRE ATT&CK", query: "endpoint last 7d | where message regex \"(schtasks|/create|New-ScheduledTask|cron)\" | count by hostname | sort count desc", description: "T1053 Scheduled Task/Job — task creation by host" },
    { category: "MITRE ATT&CK", query: "category:persistence last 7d | stats count as events, distinct(hostname) as hosts by message | sort events desc | head 20", description: "T1547 Boot or Logon Autostart Execution — autostart mechanisms across fleet" },
    { category: "MITRE ATT&CK", query: "auth last 7d | where message regex \"(net user /add|useradd|New-LocalUser)\" | count by hostname | sort count desc", description: "T1136 Create Account — new local account creation" },
    { category: "MITRE ATT&CK", query: "auth last 24h | where user starts_with svc_ | where level = error | count by sourceIp | sort count desc | head 15", description: "T1078 Valid Accounts — service-account misuse from unusual sources" },
    { category: "MITRE ATT&CK", query: "endpoint last 24h | where message regex \"(wevtutil cl|Clear-EventLog|rm .*\\.log|history -c)\" | count by hostname | sort count desc", description: "T1070 Indicator Removal — log/history clearing by host" },
    { category: "MITRE ATT&CK", query: "category:firewall last 24h | where message regex \"(disable|stop|flush)\" | timeline | table timestamp,hostname,message | head 20", description: "T1562.004 Impair Defenses — host firewall disabled/flushed" },
    { category: "MITRE ATT&CK", query: "endpoint last 24h | where message regex \"(rundll32|regsvr32|mshta|msbuild)\" | top 20 hostname", description: "T1218 System Binary Proxy Execution — LOLBIN abuse by host" },
    { category: "MITRE ATT&CK", query: "endpoint last 24h | where message regex \"(lsass|mimikatz|procdump|comsvcs)\" | count by hostname | sort count desc", description: "T1003 OS Credential Dumping — LSASS access indicators" },
    { category: "MITRE ATT&CK", query: "auth last 1h | where level = error | stats count as fails, distinct(user) as users by sourceIp | where fails > 20 | sort fails desc", description: "T1110 Brute Force — high-volume auth failures by source" },
    { category: "MITRE ATT&CK", query: "auth last 24h | where message regex \"(kerberoast|TGS-REQ|rc4_hmac|asrep)\" | count by user | sort count desc", description: "T1558 Steal or Forge Kerberos Tickets — Kerberoasting/AS-REP indicators" },
    { category: "MITRE ATT&CK", query: "firewall last 6h | where action in block,deny,drop | stats distinct(port) as ports by sourceIp | where ports > 20 | sort ports desc", description: "T1046 Network Service Discovery — port scanning by source" },
    { category: "MITRE ATT&CK", query: "endpoint last 24h | where message regex \"(net group|net user|whoami|Get-ADUser|id )\" | top 20 hostname", description: "T1087 Account Discovery — enumeration commands by host" },
    { category: "MITRE ATT&CK", query: "port:445 last 6h | where action = allow | stats distinct(destinationIp) as targets by sourceIp | where targets > 10 | sort targets desc", description: "T1021.002 Remote Services SMB — SMB fan-out (lateral movement)" },
    { category: "MITRE ATT&CK", query: "auth last 24h | where message regex \"(pass.?the.?hash|overpass|pth|NTLM)\" | count by sourceIp | sort count desc", description: "T1550.002 Use Alternate Auth Material — pass-the-hash indicators" },
    { category: "MITRE ATT&CK", query: "endpoint last 24h | where message regex \"(7z|rar|zip|tar).{0,20}(-p|password|encrypt)\" | count by hostname | sort count desc", description: "T1560 Archive Collected Data — password-protected archiving" },
    { category: "MITRE ATT&CK", query: "dns last 6h | eval qlen = len(message) | where qlen > 100 | stats count avg(qlen) by sourceIp | sort avg_qlen desc | head 15", description: "T1071.004 DNS C2 / T1572 tunneling — abnormally long DNS queries" },
    { category: "MITRE ATT&CK", query: "last 24h | where action = allow | timechart span=1h count by destinationIp | head 50", description: "T1071 Application Layer Protocol — per-hour cadence to spot C2 beacons" },
    { category: "MITRE ATT&CK", query: "web last 24h | where action = allow | stats sum(port) as bytes, count as reqs by destinationIp | sort bytes desc | head 15", description: "T1041 Exfiltration Over C2 Channel — largest outbound destinations" },
    { category: "MITRE ATT&CK", query: "dns last 24h | where message ends_with .onion OR message contains pastebin | timeline | head 20", description: "T1048 Exfiltration Over Alternative Protocol — Tor/paste-site destinations" },
    { category: "MITRE ATT&CK", query: "endpoint last 24h | where message regex \"(vssadmin delete|wbadmin delete|bcdedit|\\.locked|readme.*ransom)\" | count by hostname | sort count desc", description: "T1486/T1490 Data Encrypted for Impact — ransomware & recovery-inhibition markers" },
    { category: "MITRE ATT&CK", query: "firewall last 1h | where action = drop | stats count by destinationIp | where count > 1000 | sort count desc", description: "T1498 Network Denial of Service — high-volume drops to a target" },
    // ── Cloud-provider hunts + compliance pack (validated) ───────────────────
    { category: "AWS", query: "cloud last 24h | where message contains ConsoleLogin | where message contains \"MFAUsed\\\":\\\"No\" | count by user | sort count desc", description: "AWS console logins without MFA (by principal)" },
    { category: "AWS", query: "cloud last 7d | where message regex \"(CreateUser|CreateAccessKey|AttachUserPolicy|PutUserPolicy)\" | count by user | sort count desc | head 20", description: "AWS IAM privilege-granting API calls" },
    { category: "AWS", query: "cloud last 24h | where message regex \"(StopLogging|DeleteTrail|UpdateTrail|DeleteFlowLogs)\" | timeline | table timestamp,user,message | head 20", description: "AWS CloudTrail/VPC-flow tampering (defense evasion)" },
    { category: "AWS", query: "cloud last 24h | where message contains \"errorCode\" | where message regex \"(AccessDenied|UnauthorizedOperation)\" | count by user | sort count desc | head 20", description: "AWS access-denied bursts (recon / priv-esc probing)" },
    { category: "AWS", query: "cloud last 7d | where message regex \"(PutBucketAcl|PutBucketPolicy|PutObjectAcl)\" | where message contains AllUsers | table timestamp,user,message | head 20", description: "AWS S3 buckets made public (data exposure)" },
    { category: "Azure", query: "cloud last 24h | where message contains \"Sign-in\" | where message regex \"(riskLevel.{0,6}high|impossibleTravel)\" | count by user | sort count desc", description: "Azure AD risky sign-ins (high risk / impossible travel)" },
    { category: "Azure", query: "cloud last 7d | where message regex \"(Add member to role|Add app role assignment|Consent to application)\" | table timestamp,user,message | head 20", description: "Azure AD role / app-consent grants (privilege escalation)" },
    { category: "Azure", query: "cloud last 24h | where message contains \"Update conditional access policy\" OR message contains \"Disable Security Defaults\" | timeline | head 20", description: "Azure conditional-access / security-defaults changes" },
    { category: "GCP", query: "cloud last 7d | where message regex \"(SetIamPolicy|CreateServiceAccountKey|iam.serviceAccounts.getAccessToken)\" | count by user | sort count desc | head 20", description: "GCP IAM policy / service-account-key changes" },
    { category: "GCP", query: "cloud last 24h | where message regex \"(storage.setIamPermissions|allUsers|allAuthenticatedUsers)\" | table timestamp,user,message | head 20", description: "GCP storage buckets exposed to allUsers" },
    { category: "Microsoft 365", query: "email last 7d | where message regex \"(New-InboxRule|Set-Mailbox.*ForwardingSMTPAddress|Add-MailboxPermission)\" | count by user | sort count desc", description: "M365 mailbox forwarding / inbox-rule abuse (BEC)" },
    { category: "Microsoft 365", query: "cloud last 24h | where message contains \"Sharepoint\" | where message regex \"(AnonymousLink|SharingSet|CompanyLinkCreated)\" | table timestamp,user,message | head 20", description: "M365 SharePoint/OneDrive anonymous sharing links" },
    { category: "Microsoft 365", query: "auth last 7d | where message contains \"UserLoggedIn\" | stats distinct(sourceIp) as ips by user | where ips > 5 | sort ips desc", description: "M365 accounts signing in from many IPs (token theft / spray)" },
    { category: "Compliance PCI", query: "auth last 7d | where user in root,admin,administrator | table timestamp,user,sourceIp,action | head 50", description: "PCI 8.x — privileged-account access audit trail" },
    { category: "Compliance PCI", query: "last 7d | where message regex \"[0-9]{13,16}\" | where category = dlp OR category = web | count by sourceIp | head 20", description: "PCI 3.x — possible PAN (card number) patterns in traffic" },
    { category: "Compliance PCI", query: "audit last 30d | where message regex \"(log.{0,3}delet|audit.{0,3}disabl|clear.{0,3}log)\" | timeline | head 20", description: "PCI 10.x — audit-log tampering (logging must be protected)" },
    { category: "Compliance HIPAA", query: "database last 7d | where message contains SELECT | where message regex \"(patient|phi|medical|diagnosis)\" | count by user | sort count desc | head 20", description: "HIPAA — PHI database access by user (minimum-necessary review)" },
    { category: "Compliance HIPAA", query: "last 7d | where category = dlp | where message regex \"(ssn|dob|mrn|health)\" | count by user | sort count desc", description: "HIPAA — potential ePHI exfiltration attempts (DLP)" },
    { category: "Compliance SOC2", query: "users | where mfaEnabled = false | table email,role,lastLoginAt | head 50", description: "SOC 2 CC6 — accounts without MFA enabled" },
    { category: "Compliance SOC2", query: "auth last 30d | where message regex \"(disable|delete|deactivate).{0,10}(account|user)\" | timeline | table timestamp,user,message | head 30", description: "SOC 2 CC6 — account deprovisioning / termination trail" },
    { category: "Compliance SOC2", query: "last 30d | where message regex \"(config|setting|policy).{0,10}(change|modif|updat)\" | count by user | sort count desc | head 20", description: "SOC 2 CC8 — change-management activity by user" },
    { category: "Compliance GDPR", query: "database last 30d | where message regex \"(export|dump|SELECT \\*).{0,20}(personal|customer|email|address)\" | count by user | sort count desc", description: "GDPR Art.30 — bulk personal-data reads/exports by user" },
    { category: "Compliance GDPR", query: "last 30d | where message regex \"(erasure|right to be forgotten|data subject|delete.{0,5}personal)\" | timeline | head 20", description: "GDPR Art.17 — data-subject erasure request handling" },
    { category: "IAM / Identity", query: "auth last 7d | stats distinct(sourceIp) as locations, count as logins by user | where locations > 10 | sort locations desc | head 20", description: "Accounts authenticating from an unusually wide set of locations" },
  ],
  pipes: [
    { name: "where",        syntax: "where <field> <op> <value>",                      description: "Filter rows — see operators section for all ops" },
    { name: "top",          syntax: "top N <field>",                                    description: "Top N most frequent values for a field" },
    { name: "rare",         syntax: "rare N <field>",                                   description: "Rarest N values for a field (opposite of top)" },
    { name: "count",        syntax: "count by <field>",                                 description: "Count rows grouped by field" },
    { name: "stats",        syntax: "stats [fn](<field>) by <groupField>",              description: "Aggregate with function per group — see stats functions section" },
    { name: "sort",         syntax: "sort <field> [asc|desc]",                          description: "Order results by field" },
    { name: "head/tail",    syntax: "head N  /  tail N",                               description: "First or last N results" },
    { name: "limit",        syntax: "limit N",                                          description: "Alias for head N" },
    { name: "sample",       syntax: "sample N",                                         description: "Random sample of N rows" },
    { name: "timeline",     syntax: "timeline",                                         description: "Sort chronologically (timestamp desc)" },
    { name: "timechart",    syntax: "timechart span=1h count [by field]",               description: "Time-bucketed histogram — adds _timeBucket column" },
    { name: "dedup",        syntax: "dedup <field>",                                    description: "Remove duplicate rows by field value" },
    { name: "table",        syntax: "table f1,f2,f3",                                   description: "Select only specified fields" },
    { name: "fields",       syntax: "fields f1,f2  /  fields - f1 f2",                 description: "Include or exclude specific fields" },
    { name: "eval",         syntax: "eval newField=if(cond,val1,val2) or expr",          description: "Compute field with full expression support: math, if(), case(), cidrmatch(), string ops" },
    { name: "rename",       syntax: "rename oldField as newField",                      description: "Rename a field in output" },
    { name: "fillnull",     syntax: "fillnull value=X",                                description: "Replace null/undefined values with X" },
    { name: "extract",      syntax: 'extract "regex" from field as newField',           description: "Extract regex capture group into new field" },
    { name: "search",       syntax: 'search "keyword"',                                description: "Global keyword search on message field" },
    { name: "enrich",       syntax: "enrich",                                           description: "Enrich IPs and users via BLADE + IOC DB" },
    { name: "format",       syntax: "format json|csv|table",                            description: "Hint output format (table is default)" },
    { name: "ioclookup",    syntax: "ioclookup <field>",                                description: "Enrich field value against IOC DB — adds ioc_match, ioc_threat_level, ioc_type columns" },
    { name: "streamstats",  syntax: "streamstats count(<f>) as <name> [by <field>]",   description: "Running statistic per row — sum/avg/min/max/count with optional group-by" },
    { name: "eventstats",   syntax: "eventstats avg(<f>) as <name> [by <field>]",      description: "Compute aggregate over all rows, append to each row — like a JOIN on window function" },
    { name: "rex",          syntax: 'rex "(?P<name>pattern)" from field',               description: "Extract named capture groups from field into new columns (supports Python-style (?P<>) groups)" },
    { name: "delta",        syntax: "delta <field> [as <name>]",                        description: "Compute difference between consecutive row values for a numeric field" },
    { name: "accum",        syntax: "accum <field> [as <name>]",                        description: "Compute running total across rows for a numeric field" },
    { name: "addtotals",    syntax: "addtotals [col=name]",                             description: "Append a totals row summing all numeric columns" },
    { name: "transpose",    syntax: "transpose [header_field=<field>]",                 description: "Pivot rows to columns — first field becomes column headers" },
    { name: "mvexpand",     syntax: "mvexpand <field>",                                 description: "Expand a JSON array field into one row per element" },
    { name: "bin / bucket", syntax: "bin <field> span=N [as name]",                    description: "Bucket a numeric field into equal-width ranges" },
    { name: "replace",      syntax: 'replace <field> pattern="regex" with="str"',      description: "Regex-replace substring in field value" },
    { name: "coalesce",     syntax: "coalesce f1 f2 f3 as result",                     description: "Return first non-null/non-empty value across fields" },
    { name: "concatv",      syntax: 'concatv f1 f2 as result [sep=" "]',               description: "Concatenate multiple field values into one string" },
    { name: "split",        syntax: 'split field [delim=","] [as name]',               description: "Split field value on delimiter into array" },
    { name: "urldecode",    syntax: "urldecode field [as name]",                        description: "URL-decode a field (converts %XX and + encoding)" },
    { name: "base64decode", syntax: "base64decode field [as name]",                     description: "Base64-decode a field to reveal obfuscated payloads" },
    { name: "len",          syntax: "len field [as name]",                              description: "Compute string length of a field" },
    { name: "risk",         syntax: "risk field1=weight1 field2=weight2 as score",      description: "Weighted composite risk score from numeric fields" },
    { name: "lookup",       syntax: "lookup iocs|assets on <field> [as prefix]",        description: "Enrich rows by joining field value against iocs or assets" },
    { name: "transaction",  syntax: "transaction by <field> [maxspan=5m] [maxevents=100] [startswith=\"login\"] [endswith=\"logout\"]", description: "Group consecutive events into sessions; startswith/endswith demarcate session boundaries" },
    { name: "makeresults",  syntax: "makeresults count=N",                               description: "Generate N synthetic rows for testing pipes and expressions" },
    { name: "multisort",    syntax: "multisort field1 desc, field2 asc",                 description: "Sort by multiple fields with per-field direction" },
    { name: "multistats",   syntax: "multistats count, avg(threatScore) by source, category", description: "Compute multiple stats at once across multiple group-by keys" },
    { name: "sequence",     syntax: "sequence [field=value] [field2=value2] ...",        description: "Find events matching an ordered step-by-step pattern" },
    { name: "join",         syntax: "join source=<src> on <field> [keep f1,f2]",        description: "Enrich left rows with fields from a second source matched on a common key (e.g. join source=alerts on sourceIp keep severity)" },
  ],
  operators: [
    { op: "=",              description: "Exact match" },
    { op: "!=",             description: "Not equal" },
    { op: "> / < / >= / <=", description: "Numeric or date comparison" },
    { op: "contains",       description: "Case-insensitive substring match" },
    { op: "not_contains",   description: "Does not contain substring" },
    { op: "starts_with",    description: "Value starts with prefix (case-insensitive)" },
    { op: "ends_with",      description: "Value ends with suffix (case-insensitive)" },
    { op: "is_null",        description: "Field is null or missing" },
    { op: "is_not_null",    description: "Field has a non-null value" },
    { op: "between N and M", description: "Value is between N and M (inclusive)" },
    { op: "regex",          description: "PostgreSQL case-insensitive regex (~*)" },
    { op: "not_regex",      description: "Does NOT match regex pattern" },
    { op: "in",             description: "Match any value from comma-separated list" },
    { op: "in_referenceset \"Set name\"",     description: "Field value is a member of the named reference set (this tenant's sets; exact, case-insensitive; read live). Logs source only — e.g. sourceIp in_referenceset \"Known scanners\"" },
    { op: "not_in_referenceset \"Set name\"", description: "Field value is NOT in the named reference set (a missing/empty field counts as not in it)" },
  ],
  statsFunctions: [
    { fn: "count",    description: "Count of rows in group" },
    { fn: "avg",      description: "Average of numeric field" },
    { fn: "sum",      description: "Sum of numeric field" },
    { fn: "min",      description: "Minimum value" },
    { fn: "max",      description: "Maximum value" },
    { fn: "distinct / dc", description: "Count of distinct values" },
    { fn: "p50 / median", description: "50th percentile (median)" },
    { fn: "p90",      description: "90th percentile" },
    { fn: "p95",      description: "95th percentile" },
    { fn: "p99",      description: "99th percentile" },
    { fn: "stddev",   description: "Population standard deviation" },
    { fn: "variance", description: "Population variance" },
    { fn: "range",    description: "Difference between max and min (max-min)" },
    { fn: "values",   description: "Comma-separated list of distinct values" },
    { fn: "list",     description: "Comma-separated list of all values (including duplicates)" },
    { fn: "first",    description: "First value in group by row order" },
    { fn: "last",     description: "Last value in group by row order" },
    { fn: "mean",     description: "Alias for avg — arithmetic mean" },
    { fn: "mode",     description: "Most frequently occurring value in group" },
    { fn: "sumsq",    description: "Sum of squared values (for variance calculation)" },
  ],
  shortcuts: [
    { shortcut: "ip:X.X.X.X",            description: "Filter sourceIp OR destinationIp (any direction)" },
    { shortcut: "net:10.0.0.0/24",       description: "CIDR filter — source or destination in subnet" },
    { shortcut: "user:name",              description: "Filter by user/username field (user:* = any user; user:adm* = wildcard prefix)" },
    { shortcut: "hostname:name",          description: "Filter by hostname (partial match)" },
    { shortcut: "port:N",                 description: "Filter by destination port number; port:80-443 = port range" },
    { shortcut: "proto:tcp",             description: "Filter by protocol (tcp/udp/icmp/http/dns/etc)" },
    { shortcut: "hash:MD5orSHA256",       description: "Search for file hash (also: sha256:HASH, sha1:HASH, md5:HASH)" },
    { shortcut: "cve:CVE-2024-XXXX",      description: "Search for CVE identifier in log messages" },
    { shortcut: "severity:critical",      description: "Filter by severity level" },
    { shortcut: "category:malware",       description: "Filter by event category" },
    { shortcut: "action:block",           description: "Filter by firewall/policy action" },
    { shortcut: "app:nginx",              description: "Filter by application/service name in source" },
    { shortcut: "domain:evil.com",        description: "Filter hostname or message containing domain" },
    { shortcut: "email:user@corp.com",    description: "Filter user or message containing email address" },
    { shortcut: "process:cmd.exe",        description: "Filter log messages containing process name" },
    { shortcut: "asn:AS15169",            description: "Filter messages containing ASN identifier" },
    { shortcut: "tag:value",              description: "Filter by category or tag value" },
    { shortcut: "rule:rule-name",         description: "Filter messages or source containing rule name" },
    { shortcut: "country:US",             description: "Filter messages containing country name or code" },
    { shortcut: "org:finance / dept:hr",  description: "Filter by organization/department in user or category" },
    { shortcut: "os:windows",             description: "Filter messages containing OS type (windows/linux/macos)" },
    { shortcut: "actor:APT28",            description: "Filter messages containing threat actor name" },
    { shortcut: "ttp:T1078",              description: "Alias for mitre: shortcut — MITRE TTP filter" },
    { shortcut: "sig:sigma-rule-id",      description: "Filter messages containing a Sigma rule identifier" },
    { shortcut: "score:>80",              description: "Filter by threat/risk score with operator (>=, >, =)" },
    { shortcut: "mitre:TXXXX",            description: "Filter by MITRE ATT&CK technique ID" },
    { shortcut: "blade:anomalies",        description: "Query BLADE UEBA anomaly table" },
    { shortcut: "blade:profiles",         description: "Query BLADE UEBA user profile table" },
    { shortcut: "alerts",                 description: "Query alerts table" },
    { shortcut: "offenses",              description: "Query offenses table" },
    { shortcut: "assets / network",       description: "Query network asset inventory" },
    { shortcut: "rules / correlations",   description: "Query correlation detection rules" },
    { shortcut: "users",                  description: "Query user accounts (sensitive fields hidden)" },
    { shortcut: "playbooks",              description: "Query SOAR playbook library" },
    { shortcut: "agents",                 description: "Query log collection agents" },
    { shortcut: "iocs",                   description: "Query IOC / threat intelligence entries" },
    { shortcut: "NOT <shortcut>:value",   description: "Exclude instead of select — works on EVERY shortcut above (NOT app:nginx, NOT ip:10.0.0.1, NOT storageTier:cold). Mixing polarities is fine: `app:nginx NOT app:apache`. `NOT tenant:` is refused, since that shortcut picks a data source rather than comparing a value" },
    { shortcut: "A OR B",                 description: "OR keyword search in log messages" },
    { shortcut: "A AND B",                description: "AND keyword search (both terms required)" },
    { shortcut: "last Nh/Nd/Nw/Nm",      description: "Relative time range (hours/days/weeks/minutes)" },
    { shortcut: "today / yesterday",      description: "Named day time range" },
    { shortcut: "this week / this month / this year", description: "Named period time range" },
    { shortcut: "last week / last month / last quarter / last year", description: "Prior period time range" },
    { shortcut: "after / before YYYY-MM-DD", description: "Absolute date boundary" },
    { shortcut: "between DATE and DATE",  description: "Absolute date range" },
    { shortcut: "host:server01",       description: "Filter by hostname or source name" },
    { shortcut: "src:1.2.3.4",         description: "Source IP shortcut (alias for ip:)" },
    { shortcut: "dst:1.2.3.4",         description: "Destination IP filter" },
    { shortcut: "hash:md5/sha256",     description: "File or process hash in message" },
    { shortcut: "file:cmd.exe",        description: "Filename mentioned in event" },
    { shortcut: "cmd:powershell",      description: "Command line string in event" },
    { shortcut: "url:/admin",          description: "URL or path mentioned in event" },
    { shortcut: "status:404",          description: "HTTP response status code" },
    { shortcut: "method:POST",         description: "HTTP request method filter" },
    { shortcut: "cve:CVE-2021-44228", description: "CVE identifier in event message" },
    { shortcut: "family:mirai",        description: "Malware family name in event" },
    { shortcut: "verdict:malicious",   description: "Verdict/classification in event" },
    { shortcut: "agent:agent-name",    description: "Filter by agent or collector name" },
    { shortcut: "sensor:sensor-name",  description: "Filter by sensor or log source" },
    { shortcut: "high:",               description: "Severity = high (standalone filter)" },
    { shortcut: "med:",                description: "Severity = medium" },
    { shortcut: "low:",                description: "Severity = low" },
    { shortcut: "warn:",               description: "Level = warning" },
    { shortcut: "error:",              description: "Level = error" },
    { shortcut: "info:",               description: "Level = informational" },
    { shortcut: "allowed:",            description: "Action = allow/permit" },
    { shortcut: "blocked:",            description: "Action = block/deny" },
    { shortcut: "denied:",             description: "Action = deny" },
    { shortcut: "failed:",             description: "Action = fail" },
    { shortcut: "success:",            description: "Action = success" },
    { shortcut: "tactic:TA0001",       description: "MITRE tactic ID in event" },
    { shortcut: "technique:T1059",     description: "MITRE technique ID (alias for ttp:)" },
    { shortcut: "mitre:T1059",         description: "Any MITRE ID — tactic or technique" },
    { shortcut: "alert:alert-name",    description: "Alert name in event message" },
    { shortcut: "offense:123",         description: "Offense ID reference in event" },
    { shortcut: "bytes:>1000000",      description: "Bytes transferred threshold" },
    { shortcut: "since:2024-01-01",    description: "Events since a specific date" },
    { shortcut: "before:2024-12-31",   description: "Events before a specific date" },
    { shortcut: "tenant:Acme Corp",    description: "Filter/switch to a specific tenant by name (analysts: own tenant only; superadmins: any tenant)" },
  ],
  sources: [
    { source: "logs",            description: "Security log events (default source)" },
    { source: "alerts",          description: "SIEM alert records" },
    { source: "offenses",        description: "Offense/case records" },
    { source: "blade:anomalies", description: "UEBA behavioral anomalies" },
    { source: "blade:profiles",  description: "UEBA user risk profiles" },
    { source: "iocs",            description: "IOC / threat intelligence entries" },
    { source: "assets",          description: "Network asset inventory" },
    { source: "rules",           description: "Correlation detection rules" },
    { source: "users",           description: "User accounts (safe fields only)" },
    { source: "playbooks",       description: "SOAR automation playbooks" },
    { source: "agents",          description: "Log collection agents" },
    { source: "tenants",         description: "Tenant records — analysts see their own, superadmins can search all" },
    { source: "auth",            description: "Authentication events (virtual — maps to logs with auth/login filters)" },
    { source: "firewall",        description: "Firewall events (virtual — maps to logs with firewall category filters)" },
    { source: "web / proxy",     description: "Web/proxy traffic (virtual — maps to logs with http/proxy filters)" },
    { source: "dns",             description: "DNS query/response logs (virtual — maps to logs with dns protocol)" },
    { source: "endpoint / edr",  description: "Endpoint security events (virtual — maps to logs with edr/host filters)" },
    { source: "cloud",           description: "Cloud platform events (virtual — AWS/Azure/GCP/O365)" },
    { source: "email_logs / email", description: "Email security events (virtual — smtp/exchange/mail)" },
    { source: "vpn",             description: "VPN connection events (virtual — openvpn/wireguard/anyconnect)" },
    { source: "database / db",   description: "Database audit events (virtual — mysql/postgres/oracle)" },
    { source: "malware",         description: "Malware/AV detection events (virtual — antivirus/threat category)" },
    { source: "intrusion / ids / ips", description: "IDS/IPS alerts (virtual — snort/suricata/zeek)" },
    { source: "phishing",        description: "Phishing detection events (virtual — proofpoint/social engineering)" },
    { source: "waf",             description: "Web Application Firewall events (virtual — modsecurity/cloudflare/imperva/f5)" },
    { source: "dlp",             description: "Data Loss Prevention events (virtual — symantec/forcepoint)" },
    { source: "vuln / vulnerability / scanner", description: "Vulnerability scanner findings (virtual — nessus/qualys/openvas/rapid7)" },
    { source: "container / k8s / kubernetes / docker", description: "Container & orchestration events (virtual — docker/k8s/kubelet)" },
    { source: "winlog / windows / winevent", description: "Windows Event Log (virtual — Security/System/Application channels)" },
    { source: "sysmon",          description: "Windows Sysmon events (virtual — process/network/file creation events)" },
    { source: "linux / syslog",  description: "Linux system logs (virtual — syslog/journald/auditd/rsyslog)" },
    { source: "network_flow / netflow / flow", description: "Network flow records (virtual — NetFlow/IPFIX/sFlow)" },
    { source: "application / app_logs", description: "Application-level logs (virtual — tomcat/jboss/iis)" },
    { source: "iam",             description: "Identity & Access Management events (virtual — AD/AzureAD/Okta/IAM policy changes)" },
    { source: "audit",           description: "General audit trail events (virtual — auditd/compliance/change management)" },
    { source: "cdn",             description: "CDN access logs (virtual — cloudfront/fastly/akamai/cloudflare)" },
    { source: "api / api_gateway", description: "API gateway logs (virtual — kong/apigee/aws api gateway)" },
    { source: "osquery",         description: "OSQuery endpoint telemetry (virtual — kolide/fleet/osquery)" },
    { name: "ssh",         description: "SSH/SFTP connection logs — remote access and tunneling" },
    { name: "rdp",         description: "Remote Desktop Protocol sessions — lateral movement indicator" },
    { name: "smb",         description: "SMB/CIFS file share events — common lateral movement path" },
    { name: "ftp",         description: "FTP transfer events — potential exfiltration channel" },
    { name: "telnet",      description: "Telnet connections — insecure protocol usage" },
    { name: "ldap",        description: "LDAP/Active Directory queries and authentication" },
    { name: "kerberos",    description: "Kerberos ticket events — pass-the-ticket, golden ticket" },
    { name: "saml",        description: "SAML/SSO authentication events — identity federation" },
    { name: "oauth",       description: "OAuth/OIDC token events — API authorization flows" },
    { name: "aws",         description: "AWS CloudTrail and service events" },
    { name: "azure",       description: "Azure / Azure AD / Entra ID activity logs" },
    { name: "gcp",         description: "Google Cloud Platform audit logs" },
    { name: "o365",        description: "Microsoft 365 / Office 365 / Exchange / Teams events" },
    { name: "gsuite",      description: "Google Workspace / Gmail / Drive events" },
    { name: "powershell",  description: "PowerShell execution and script block logs" },
    { name: "registry",    description: "Windows Registry modification events — persistence" },
    { name: "wmi",         description: "WMI execution logs — living-off-the-land technique" },
    { name: "scheduled_tasks", description: "Task Scheduler / cron job events — persistence" },
    { name: "dhcp",        description: "DHCP lease events — asset tracking, rogue devices" },
    { name: "ntp",         description: "NTP synchronization events — time manipulation" },
    { name: "tor",         description: "Tor exit node traffic — anonymous connection indicators" },
    { name: "honeypot",    description: "Honeypot / canary / deception system alerts" },
    { name: "threats",     description: "High-threat-score events (critical and high severity)" },
    { name: "anomalies",   description: "UEBA behavioral anomaly events" },
    { name: "blocked",     description: "All blocked/denied/dropped events across all sources" },
    { name: "failed",      description: "All failed actions and error-level events" },
    { name: "privileged",  description: "Privileged access events — sudo, runas, UAC" },
    { name: "admin",       description: "Administrator and root account activity" },
    { name: "scanning",    description: "Port scanning and reconnaissance events — nmap, masscan" },
    { name: "bruteforce",  description: "Brute force and password spray events" },
    { name: "lateral",     description: "Lateral movement — pass-the-hash, pivoting events" },
    { name: "exfil",       description: "Data exfiltration events — large transfers, egress anomalies" },
    { name: "c2",          description: "Command & control / beaconing traffic" },
    { name: "ransomware",  description: "Ransomware indicators — encryption, ransom note events" },
    { name: "exploit",     description: "Exploitation attempts — overflow, shellcode events" },
    { name: "zeroday",     description: "Zero-day / unpatched vulnerability exploitation events" },
    { name: "spam",        description: "Spam and bulk email events" },
    { name: "cryptominer", description: "Cryptocurrency miner / cryptojacking events" },
    { name: "backdoor",    description: "Backdoor, RAT, and remote access trojan events" },
    { name: "pentest",     description: "Penetration testing / red team activity events" },
    { name: "insider",     description: "Insider threat behavioral indicators" },
    { name: "supply_chain",description: "Supply chain / third-party vendor security events" },
    { name: "storage",     description: "Cloud storage events — S3, Blob, GCS bucket access" },
    { name: "serverless",  description: "Serverless / Lambda / Cloud Function execution logs" },
    { name: "secrets",     description: "Secrets manager / Vault / HSM access events" },
    { name: "compliance",  description: "Compliance events — PCI, HIPAA, GDPR, SOX controls" },
    { name: "mobile",      description: "MDM / mobile device management events" },
    { name: "ot",          description: "OT / ICS / SCADA industrial control system events" },
    { name: "helpdesk",    description: "Helpdesk / ticketing system events — ServiceNow, Jira" },
    { name: "devops",      description: "DevOps / CI-CD pipeline events — GitHub, Jenkins, GitLab" },
    { name: "chat",        description: "Collaboration chat events — Slack, Teams, Discord" },
    { name: "backup",      description: "Backup and restore events — Veeam, Commvault, snapshots" },
  ],
};

// Exported for unit-testing parser logic without a live DB.
// Not part of the public API — do not use in production request paths.
export function parseExQLQuery(query: string) {
  return _parseExQLRaw(query);
}
