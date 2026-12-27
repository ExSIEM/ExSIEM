/**
 * Ingest-to-search consistency contract (Build 50 audit, B50-UI-002).
 *
 * The audit accepted six tenant events through the production ingest path,
 * verified their rows in PostgreSQL, and then watched ExQL Explorer, AI Log
 * Search and AI Analyst all report ZERO results for the exact fixture marker —
 * a clean-looking "no evidence" answer over data the platform had acknowledged.
 * That false negative can happen whenever the tier a search reads lags the tier
 * that acknowledged the event: ClickHouse-primary reads behind the PG hot
 * store, rows still sitting in the durable ingest_queue (INGEST_QUEUE_MODE=pg)
 * or the security_logs_staging table (SYSLOG_STAGING_TABLE=true)
 * before their drain, or any future search-tier regression.
 *
 * This module makes a zero-result answer HONEST instead of silently clean:
 *
 *  - `zeroResultConsistencyCheck` runs a bounded, strictly tenant-scoped
 *    keyword probe of the relational evidence store (security_logs) for the
 *    query's high-value terms. Matches mean the search tier failed to surface
 *    accepted events — callers can serve them as a marked fallback (AI Log
 *    Search) or attach a prominent warning (ExQL Explorer).
 *  - It also counts rows still in the pending tiers (ingest_queue / staging),
 *    so "accepted but not yet searchable" is reported as indexing lag, never
 *    as an absence of evidence.
 *  - It returns the tenant's event count and latest-event watermark for the
 *    searched window, so a TRUE zero can be qualified ("tenant has N events in
 *    this window; latest at T") rather than left ambiguous.
 *
 * Every query here is tenant-scoped and bounded (row cap + time window), per
 * the audit's requirement that the fallback "preserve strict tenant filtering
 * and query limits".
 */

import { sql } from "drizzle-orm";
import { createChildLogger } from "./logger";
import { VIRTUAL_SOURCE_FAMILIES } from "./exqlVirtualSources";
import { parseTimeRange } from "./exqlTimeWindow";

// The db module is imported lazily inside the probe: it throws at import time
// when DATABASE_URL is unset, and the pure helpers below (term extraction,
// window parsing) must stay usable in tests/tools without a database.
async function getDb() {
  return (await import("./db")).db;
}

const log = createChildLogger("search-consistency");

/** Max fallback rows returned to a caller. */
const FALLBACK_ROW_CAP = 200;
/** Default / maximum probe window. */
const DEFAULT_WINDOW_MS = 24 * 3600_000;
const MAX_WINDOW_MS = 30 * 24 * 3600_000;

const STOPWORDS = new Set([
  "the", "and", "for", "from", "with", "that", "this", "last", "show", "find",
  "search", "logs", "log", "events", "event", "all", "any", "recent", "today",
  "yesterday", "week", "month", "year", "hour", "hours", "days", "sort", "head",
  "tail", "limit", "count", "top", "rare", "where", "timeline", "desc", "asc",
  "timestamp", "level", "source", "category", "user", "list", "give", "what",
  "who", "when", "were", "was", "are", "has", "have", "activity", "security",
  "tell", "about", "into", "please", "everything", "anything", "related",
  "regarding", "happening", "lately", "investigate", "investigation", "incident",
  "incidents", "attack", "attacks", "suspicious", "tenant", "multi", "matching",
]);

/**
 * Pull the terms worth probing for out of a raw query: quoted phrases first,
 * then marker-like tokens (digits/hyphens/dots — AUDIT-B50, CVE ids, event ids,
 * hashes, hostnames), then plain distinctive words. Field/pipe syntax and
 * stopwords are dropped. Bounded to 5 terms.
 */
export function extractHighValueTerms(query: string): string[] {
  const terms: string[] = [];
  const seen = new Set<string>();
  const push = (t: string) => {
    const v = t.trim();
    if (v.length < 3 || v.length > 128) return;
    const k = v.toLowerCase();
    if (seen.has(k) || STOPWORDS.has(k)) return;
    seen.add(k);
    terms.push(v);
  };

  // Quoted phrases are explicit exact intent.
  for (const m of query.matchAll(/"([^"]{3,128})"|'([^']{3,128})'/g)) push(m[1] ?? m[2]);

  // Strip pipes and field:value / field=value syntax before tokenizing.
  const base = query.split("|")[0]
    .replace(/\b[\w.]+\s*[:=]\s*\S+/g, " ")
    .replace(/\blast\s+\d+\s*[hdmws]\b/gi, " ");

  const tokens = base.split(/[\s,;()]+/).filter(Boolean);
  // Marker-like tokens first: they discriminate far better than prose words.
  for (const t of tokens) if (/[\d]/.test(t) || /[-_.]/.test(t)) push(t.replace(/^["']+|["']+$/g, ""));
  for (const t of tokens) push(t.replace(/^["']+|["']+$/g, ""));

  return terms.slice(0, 5);
}

const NON_LOG_SOURCE = /^\s*(?:alerts|offenses|iocs|assets|network|rules|correlations|users|playbooks|agents|tenants|blade:\w+)\b/i;

/**
 * The terms the zero-result probe looks for, read from a query as ExQL.
 *
 * `extractHighValueTerms` reads prose. Given ExQL it also picked up things that
 * are not search terms, and the probe then reported accepted events "matching"
 * them beside a correct zero:
 *
 *   users | where status = locked            → 82 events match "users" (a different table)
 *   auth last 24h | where level = error …    → events match "auth" (the routing word)
 *   logs from 2026-12-10T00:00:00Z to …      → events match "2026-12-" (half a timestamp)
 *   … | rex "CVSS:(?P<cvss>[0-9.]+)" …       → events match the pattern, as literal text
 *
 * A query over another source has no log evidence to probe; the leading word
 * that routes to a log family, an absolute date and a quoted regular expression
 * are not terms.
 */
export function probeTerms(query: string): string[] {
  if (NON_LOG_SOURCE.test(query)) return [];
  const lead = /^\s*([A-Za-z_]\w*)(?=\s|\||$)(?!\s*[:=])/.exec(query)?.[1]?.toLowerCase();
  let q = lead && `_virtual_${lead}` in VIRTUAL_SOURCE_FAMILIES ? query.replace(/^\s*\w+/, " ") : query;
  q = q.replace(/\b\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?)?(?:Z|[+-]\d{2}:?\d{2})?/g, " ")
    .replace(/"[^"]*[()\[\]{}\\|*+?^$][^"]*"|'[^']*[()\[\]{}\\|*+?^$][^']*'/g, " ");
  return extractHighValueTerms(q);
}

/** Parse a `last Nh/Nd/...` window out of an ExQL string; default 24h, capped. */
export function probeWindowMs(exql: string): number {
  const m = exql.match(/\blast\s+(\d+)\s*([hdmws])\b/i);
  if (!m) return DEFAULT_WINDOW_MS;
  const n = parseInt(m[1], 10);
  const unit = m[2].toLowerCase();
  const ms = unit === "s" ? n * 1000
    : unit === "m" ? n * 60_000
    : unit === "h" ? n * 3600_000
    : unit === "w" ? n * 7 * 24 * 3600_000
    : n * 24 * 3600_000;
  return Math.min(Math.max(ms, 60_000), MAX_WINDOW_MS);
}

/**
 * The window the EXECUTED query covered — what a diagnostic about that query
 * must describe.
 *
 * The probe used `last N` from the query text, else the request body's dates,
 * else 24 hours. A query that states absolute dates (`after 2019-02-01… before
 * 2019-02-01…`) therefore had its zero explained with a count of the last 24
 * hours: "the tenant has 72 searchable event(s) in this window" about a window
 * in February 2019 (ExSIEM-ANALYST-005). The query's own dates come first — they
 * are what the engine ran — then the body's, then the relative default.
 */
export function executedWindow(exqlQuery: string, body: { start?: Date; end?: Date } = {}, now: number = Date.now()): { since: Date; until: Date | null } {
  let parsed: { start?: Date; end?: Date } = {};
  try { parsed = parseTimeRange(exqlQuery); } catch { /* an unparseable window: fall through to the body's */ }
  const ok = (d?: Date) => (d instanceof Date && Number.isFinite(d.getTime()) ? d : undefined);
  const since = ok(parsed.start) ?? ok(body.start) ?? new Date(now - probeWindowMs(exqlQuery));
  const until = ok(parsed.end) ?? ok(body.end) ?? null;
  return { since, until };
}

/** The executed window as a response field: ISO bounds, `until: null` for "to now". */
export function searchedWindow(exqlQuery: string, filters: { startDate?: unknown; endDate?: unknown } = {}): { since: string; until: string | null } {
  const d = (v: unknown) => (v ? new Date(v as any) : undefined);
  const w = executedWindow(exqlQuery, { start: d(filters.startDate), end: d(filters.endDate) });
  return { since: w.since.toISOString(), until: w.until ? w.until.toISOString() : null };
}

/**
 * What to say about a zero when part of the data was not searched. Never
 * "true no-match": absence from the tiers that answered proves nothing about
 * the ones that did not.
 */
export function partialZeroWarning(): string {
  return "No matches in the searched hot/warm subset; historical absence is not verified. " +
    "Archived data for this window was not read for this query — run the same filter without the aggregate to read the archive rows.";
}

export interface ConsistencyCheckResult {
  /** High-value terms the probe searched for. */
  terms: string[];
  /** Rows in security_logs matching the terms (tenant + window scoped, capped). */
  fallbackRows: any[];
  /** Total matches in security_logs for the terms (window scoped). */
  fallbackTotal: number;
  /** Accepted rows still sitting in ingest_queue / security_logs_staging for this tenant. */
  pendingCount: number;
  /** Total tenant events in the probed window (any content). */
  tenantEventsInWindow: number;
  /** Timestamp of the tenant's newest security_logs row, if any. */
  latestEventAt: string | null;
  /** Human-readable warnings for the UI. Empty when the zero was a clean true zero. */
  warnings: string[];
  /**
   * Why the primary search tier returned zero while evidence existed
   * (B52-EXQL-001). These are different faults with different remedies and must
   * never be reported as one another:
   *   - `indexing-lag`   accepted events are still queued for indexing; the
   *                      rows are genuinely not searchable yet. Retrying works.
   *   - `query-rewrite`  the events ARE indexed and searchable — the executed
   *                      ExQL simply did not match them. Retrying changes
   *                      nothing; the query text is what has to change.
   *   - null             no fallback was served.
   */
  fallbackReason: "indexing-lag" | "query-rewrite" | null;
}

// Pending-tier tables exist only under their respective opt-in modes; probe
// their existence once per process.
let _pendingTables: string[] | null = null;
async function pendingTierTables(): Promise<string[]> {
  if (_pendingTables) return _pendingTables;
  const db = await getDb();
  const found: string[] = [];
  for (const t of ["ingest_queue", "security_logs_staging"]) {
    try {
      const r: any = await db.execute(sql`SELECT to_regclass(${"public." + t}) AS reg`);
      const reg = r?.rows?.[0]?.reg ?? r?.[0]?.reg;
      if (reg) found.push(t);
    } catch { /* treat as absent */ }
  }
  _pendingTables = found;
  return found;
}

/**
 * Run the consistency probe after a search surface returned ZERO rows.
 * Strictly tenant-scoped; never call with a null tenant (returns null).
 */
export async function zeroResultConsistencyCheck(opts: {
  originalQuery: string;
  exqlQuery: string;
  tenantId: string | null | undefined;
  /**
   * True when `exqlQuery` was machine-generated from natural language rather
   * than typed by the analyst. A rewritten query that misses indexed evidence
   * is a translation fault, and saying "the search tier is lagging" about it
   * sends the analyst to wait for an index that is already up to date.
   */
  translated?: boolean;
  /**
   * True when the CALLER will serve `fallbackRows` as the answer (AI Log Search
   * does; the structured ExQL surfaces only attach the warning).
   *
   * It changes the sentence, because it changes what is on the screen beside it.
   * The warning opened "Search returned 0 results, but 3 accepted event(s)
   * match…" — written for the structured surface, where zero rows really are
   * displayed. AI Log Search then overwrote totalCount and rows with the
   * fallback, so a first-run engineer was shown "0 results" over a Total Logs
   * of 3 and three rendered rows on one screen, and had to work out for
   * themselves that the zero described the discarded ExQL and the three
   * described what they were looking at. Both numbers were right; the sentence
   * was describing a result that had been replaced.
   */
  servesFallback?: boolean;
  /**
   * FOCUSED-SEARCH-002 (v74 external validation): explicit analyst-selected
   * facets — the Source/Category dropdowns, a level filter, an explicit date
   * window — are AUTHORITATIVE and must survive into the fallback probe. The
   * probe used to run tenant + inferred keywords + parsed window only, so a
   * search the analyst constrained to source "windows-security" fell back to
   * 17 mixed-source rows, 12 of which violated the selected facet, and those
   * rows REPLACED the direct result on screen. Every field here is bound
   * parametrically into the probe SQL; `start`/`end` also override the window
   * parsed from the executed query text.
   */
  effectiveFilters?: {
    source?: string;
    category?: string;
    level?: string;
    start?: Date;
    end?: Date;
  };
}): Promise<ConsistencyCheckResult | null> {
  const tenantId = opts.tenantId;
  if (!tenantId) return null;

  const terms = probeTerms(opts.originalQuery);
  const eff = opts.effectiveFilters ?? {};
  const { since, until } = executedWindow(opts.exqlQuery, eff);
  // Facet conditions shared by the row probe and the overflow count — the
  // fallback may only ever NARROW within what the analyst explicitly chose.
  const facetConds: any[] = [];
  if (eff.source) facetConds.push(sql`source ILIKE ${"%" + eff.source.replace(/[%_\\]/g, (c) => "\\" + c) + "%"}`);
  if (eff.category) facetConds.push(sql`category ILIKE ${"%" + eff.category.replace(/[%_\\]/g, (c) => "\\" + c) + "%"}`);
  if (eff.level) facetConds.push(sql`level = ${eff.level}`);
  if (until) facetConds.push(sql`timestamp <= ${until}`);
  const facetExpr = facetConds.length ? sql.join([sql``, ...facetConds], sql` AND `) : sql``;

  try {
    const db = await getDb();
    // Window stats for the tenant — qualifies a true zero.
    const statsRes: any = await db.execute(sql`
      SELECT count(*)::int AS in_window,
             (SELECT max(timestamp) FROM security_logs WHERE tenant_id = ${tenantId}) AS latest
      FROM security_logs
      WHERE tenant_id = ${tenantId} AND timestamp >= ${since} ${until ? sql`AND timestamp <= ${until}` : sql``}
    `);
    const statsRow = statsRes?.rows?.[0] ?? statsRes?.[0] ?? {};
    const tenantEventsInWindow = Number(statsRow.in_window ?? 0);
    const latestEventAt = statsRow.latest ? new Date(statsRow.latest).toISOString() : null;

    // Keyword probe of the relational evidence store.
    let fallbackRows: any[] = [];
    let fallbackTotal = 0;
    if (terms.length > 0) {
      const likeClauses = terms.map(t => sql`message ILIKE ${"%" + t.replace(/[%_\\]/g, c => "\\" + c) + "%"}`);
      const orExpr = sql.join(likeClauses, sql` OR `);
      const rowsRes: any = await db.execute(sql`
        SELECT id, timestamp, level, source, category, message, source_ip AS "sourceIp",
               destination_ip AS "destinationIp", "user", action, threat_score AS "threatScore", tenant_id AS "tenantId"
        FROM security_logs
        WHERE tenant_id = ${tenantId} AND timestamp >= ${since} AND (${orExpr})${facetExpr}
        ORDER BY timestamp DESC
        LIMIT ${FALLBACK_ROW_CAP}
      `);
      fallbackRows = rowsRes?.rows ?? rowsRes ?? [];
      if (fallbackRows.length >= FALLBACK_ROW_CAP) {
        const cntRes: any = await db.execute(sql`
          SELECT count(*)::int AS c FROM security_logs
          WHERE tenant_id = ${tenantId} AND timestamp >= ${since} AND (${orExpr})${facetExpr}
        `);
        fallbackTotal = Number((cntRes?.rows?.[0] ?? cntRes?.[0])?.c ?? fallbackRows.length);
      } else {
        fallbackTotal = fallbackRows.length;
      }
    }

    // Accepted-but-not-yet-searchable rows in the pending tiers.
    let pendingCount = 0;
    for (const t of await pendingTierTables()) {
      try {
        const r: any = await db.execute(sql`
          SELECT count(*)::int AS c FROM ${sql.raw(t)} WHERE tenant_id = ${tenantId}
        `);
        pendingCount += Number((r?.rows?.[0] ?? r?.[0])?.c ?? 0);
      } catch { /* table dropped between probe and query — ignore */ }
    }

    const warnings: string[] = [];
    // Separate the two faults before writing a word about either. Rows sitting
    // in a pending tier really are not searchable yet — that is indexing lag.
    // Rows the evidence store can return on demand ARE searchable, so a zero
    // from the primary tier means the executed query did not match them.
    let fallbackReason: ConsistencyCheckResult["fallbackReason"] = null;
    if (fallbackTotal > 0) {
      fallbackReason = pendingCount > 0 ? "indexing-lag" : "query-rewrite";
      const matched = `${fallbackTotal} accepted event(s) in this tenant's relational evidence store match ` +
        `${terms.map(t => `"${t}"`).join(", ")} within the searched window`;
      const ran = opts.translated ? `interpreted as \`${opts.exqlQuery}\`` : `\`${opts.exqlQuery}\``;
      // Two audiences, two sentences. Where the fallback rows are SHOWN, the
      // zero belongs to the query and must be attributed to it by name —
      // never to "search", which is the thing the analyst can see returned
      // rows.
      const opening = opts.servesFallback
        ? `The executed query — ${ran} — matched 0 events directly. The results shown are evidence-store matches: ${matched}.`
        : `Search returned 0 results, but ${matched}.`;
      warnings.push(
        fallbackReason === "indexing-lag"
          ? `${opening} The search tier appears to be lagging the ingest ` +
            `acknowledgement — do not treat this as an absence of evidence.`
          : `${opening} Those events are indexed and searchable, so this is not ` +
            `indexing lag: the executed query${opts.servesFallback ? "" : ` — ${ran} —`} ` +
            `did not match them. Retrying will not change the result; search the exact term in quotes, or use ` +
            `\`logs | search "<term>"\`, to query it directly.`,
      );
    }
    if (pendingCount > 0) {
      warnings.push(
        `${pendingCount} accepted event(s) for this tenant are still queued for indexing (ingest queue/staging) and are not yet ` +
        `searchable. Retry shortly; a zero result now does not mean the events are absent.`,
      );
    }
    // Scope receipt: when explicit facets constrained the probe, say so — the
    // analyst must be able to see that the fallback honored their selection.
    if (fallbackTotal > 0 && facetConds.length > 0) {
      const enforced = [
        eff.source ? `source~"${eff.source}"` : null,
        eff.category ? `category~"${eff.category}"` : null,
        eff.level ? `level=${eff.level}` : null,
        eff.start || eff.end ? "the selected date window" : null,
      ].filter(Boolean).join(", ");
      warnings.push(`Fallback evidence was constrained to your explicit filters (${enforced}).`);
    }

    return { terms, fallbackRows, fallbackTotal, pendingCount, tenantEventsInWindow, latestEventAt, warnings, fallbackReason };
  } catch (err: any) {
    // The probe is a truth-teller, never a breaker: on failure the original
    // (zero) result stands and we log why the qualification is missing.
    log.warn(`zero-result consistency probe failed: ${err?.message ?? String(err)}`);
    return null;
  }
}

/**
 * What a zero-result search shows (AI Log Search, server/routes.ts).
 *
 * B50-UI-002 / V72-AI-001: a zero over a tenant whose evidence store holds
 * events matching the query's terms is probed, and — for a query the platform
 * itself translated from prose — the matches are served as an explicitly
 * marked fallback (rows) or attached evidence (aggregates).
 *
 * EXSIEM-110-R03: that broadening also ran for a TYPED ExQL query. The probe
 * is an OR of the query's text terms over `message`, so
 * `logs | where sourceIp = "198.51.100.99" and message:"M"` — zero events
 * carry that typed source IP — came back with the four events that merely
 * mention the address in their text, in place of the analyst's exact zero.
 * A typed query's predicates are the question; the probe's terms are not. For
 * typed ExQL the zero now stands (reliability "direct"), the probe's count is
 * offered as `broadenAvailable`, and the evidence rows are served only when the
 * request opts in with `broadenToRawEvidence: true` — then still marked
 * "fallback", never as the query's own answer.
 */
export interface ZeroResultPolicy {
  consistencyWarnings: string[];
  fallbackServed: boolean;
  fallbackReason: "indexing-lag" | "query-rewrite" | null;
  aggregateFallbackEvidence: { total: number; rows: any[] } | null;
  /** Typed-query zero with text-only evidence not shown: how many events a deliberate broadening would show. */
  broadenAvailable: { total: number; terms: string[]; reason: "indexing-lag" | "query-rewrite" | null } | null;
}

export async function zeroResultPolicy(opts: {
  result: { success: boolean; totalCount: number; rows: any[]; aggregation?: unknown; timechart?: unknown };
  originalQuery: string;
  exqlQuery: string;
  tenantId: string | null;
  /** The query was typed ExQL (not translated from prose). */
  typed: boolean;
  /** The analyst explicitly asked to broaden a typed zero to raw evidence. */
  broaden: boolean;
  effectiveFilters?: Parameters<typeof zeroResultConsistencyCheck>[0]["effectiveFilters"];
  /** The engine marked this answer partial (a tier that holds the window was not read). */
  partial?: boolean;
}): Promise<ZeroResultPolicy> {
  const out: ZeroResultPolicy = { consistencyWarnings: [], fallbackServed: false, fallbackReason: null, aggregateFallbackEvidence: null, broadenAvailable: null };
  const { result } = opts;
  if (!result.success || result.totalCount !== 0 || !opts.tenantId) return out;
  const isAggregatePresentation = !!(result.aggregation || result.timechart);
  const authoritative = opts.typed && !opts.broaden;
  // servesFallback (non-aggregate only): this surface REPLACES the rows and the
  // count below, so the warning must describe the ExQL's zero, not "the search"'s.
  const probe = await zeroResultConsistencyCheck({
    originalQuery: opts.originalQuery, exqlQuery: opts.exqlQuery, tenantId: opts.tenantId, translated: !opts.typed,
    servesFallback: !isAggregatePresentation && !authoritative,
    // FOCUSED-SEARCH-002: the analyst's explicit selections bound the probe too.
    effectiveFilters: opts.effectiveFilters,
  });
  if (!probe) return out;
  out.consistencyWarnings = probe.warnings;
  if (probe.fallbackTotal > 0 && authoritative) {
    // The typed zero stands; the text-only evidence is an offer, not an answer.
    out.broadenAvailable = { total: probe.fallbackTotal, terms: probe.terms, reason: probe.fallbackReason };
    out.consistencyWarnings = [
      `No events matched the executed query — an exact zero for its predicates. ${probe.fallbackTotal} accepted event(s) mention ` +
      `${probe.terms.map((t) => `"${t}"`).join(", ")} in their text without satisfying those predicates; they are not shown. ` +
      `Choose "Broaden to raw evidence" to see them, labelled as fallback.`,
      ...probe.warnings.filter((w) => !/relational evidence store match/.test(w)),
    ];
  } else if (probe.fallbackTotal > 0 && !isAggregatePresentation) {
    out.fallbackServed = true;
    out.fallbackReason = probe.fallbackReason;
    result.rows = probe.fallbackRows;
    result.totalCount = probe.fallbackTotal;
  } else if (probe.fallbackTotal > 0 && isAggregatePresentation) {
    // Aggregate zero with matching raw evidence: the executed query — not the
    // estate — produced the zero. Keep the aggregate shape, attach the evidence.
    out.fallbackReason = probe.fallbackReason;
    out.aggregateFallbackEvidence = { total: probe.fallbackTotal, rows: probe.fallbackRows.slice(0, 50) };
    out.consistencyWarnings = [
      `The generated aggregate query matched 0 events, but ${probe.fallbackTotal} accepted event(s) in this tenant match the search terms — this is a query fault, not an absence of activity. The matching evidence is attached; rewrite the query (or use the suggested direct filter) for a verified aggregate.`,
      ...probe.warnings,
    ];
  } else if (opts.partial) {
    // ExSIEM-ANALYST-005: a partial zero is not an absence. The "true no-match"
    // sentence below was added beside the engine's own "incomplete" notice.
    out.consistencyWarnings = [partialZeroWarning(), ...probe.warnings];
  } else if (probe.warnings.length === 0) {
    out.consistencyWarnings = [
      probe.tenantEventsInWindow > 0
        ? `No events matched. This is a true no-match: the tenant has ${probe.tenantEventsInWindow} searchable event(s) in this window (latest at ${probe.latestEventAt ?? "unknown"}).`
        : `No events matched, and the tenant has no searchable events in this window at all${probe.latestEventAt ? ` (latest stored event: ${probe.latestEventAt})` : ""}.`,
    ];
  }
  return out;
}
