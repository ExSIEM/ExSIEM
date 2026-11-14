/**
 * Correlation-rule backtest — ONE implementation, and it is the engine's.
 *
 * Two routes ran two different backtests: /api/siem/correlation-rules/:id/backtest
 * replayed the conditions in process, while /api/correlation-rules/:id/backtest
 * pushed only the FIRST condition into a SQL count. Both now call this.
 *
 * The in-process replay then disagreed with production in its own way. It
 * handled four operators and returned true for every other one, so a
 * `not_contains` exclusion never excluded and `gt` / `exists` / `in_referenceset`
 * passed every row; it matched `startsWith` while the engine spells it
 * `starts_with`; it selected eight columns, so a condition on `user`,
 * `destinationIp`, `action` or a payload field read ""; it ignored groupBy and
 * uniqueField; and it divided by the full day count after scanning the newest
 * 50,000 rows, so a busy tenant's "per day" was silently the newest few hours.
 *
 * Now: rows are fetched with every column the engine's threshold recount reads
 * and hydrated by the engine's own hydrator; the rule is compiled by the engine's
 * compiler (server/ruleEvaluator.ts) and matched by the closure the engine runs;
 * firings are simulated by the engine's window/group/distinct/cooldown logic;
 * and the result says what span was actually covered. A rule body that has not
 * been saved can be backtested the same way (backtestRuleBody).
 */
import { db } from "./db";
import { inheritedRuleFor } from "./inheritedContent";
import { correlationRules } from "@shared/schema";
import { and, eq, sql } from "drizzle-orm";
import type { BatchLogEntry } from "./batchLogWriter";
import { resolveEntryField } from "./realtimePipeline";
import {
  type RuleBody, compileRuleBody, hydrateLogRow, matches, simulateFirings, loadReferenceSetsIfUsed,
} from "./ruleEvaluator";

/**
 * How far a replay may read.
 *
 * It used to read the newest 50,000 rows in one query and stop. A tenant taking
 * 100 events a second writes that many in eight minutes, so "replay the last 30
 * days" answered for the last few minutes and said `truncated` — true, and no
 * use to somebody deciding whether to switch a rule on. The replay now walks the
 * window in keyset pages and keeps only what matched, so memory follows the
 * matches rather than the window, and it stops on whichever comes first: the
 * window's start, the event ceiling, the time budget, or a match count past
 * which the answer ("far too noisy") cannot change.
 */
export const BACKTEST_DEFAULT_MAX_LOGS = 2_000_000;
export const BACKTEST_PAGE = 5_000;
export const BACKTEST_BUDGET_MS = 20_000;
export const BACKTEST_MAX_MATCHES = 50_000;

/** The event ceiling: RULE_REPLAY_MAX_EVENTS, clamped to [1,000, 20,000,000]. Read per call. */
export function backtestMaxLogs(): number {
  const raw = parseInt(String(process.env.RULE_REPLAY_MAX_EVENTS ?? ""), 10);
  if (!Number.isFinite(raw) || raw <= 0) return BACKTEST_DEFAULT_MAX_LOGS;
  return Math.min(Math.max(raw, 1_000), 20_000_000);
}

export type BacktestStop = "events" | "time" | "matches";

export interface BacktestResult {
  ruleId: string | null;
  ruleName: string;
  period: string;
  /** The requested window start. */
  since: string;
  /** The span the replay ACTUALLY covered: narrower than `since` when truncated. */
  coveredFrom: string;
  coveredTo: string;
  coveredDays: number;
  totalEvents: number;
  matchingEvents: number;
  matchRate: string;
  wouldHaveFired: number;
  threshold: number;
  timeWindowMinutes: number;
  groupBy: string | null;
  uniqueField: string | null;
  /** Matches per covered day, not per requested day. */
  avgMatchesPerDay: number;
  avgFiringsPerDay: number;
  sampleMatches: Array<{ id: string | null; timestamp: Date | null; source: string | null; message: string | null }>;
  firings: Array<{ at: string; groupValue: string; count: number }>;
  /**
   * What the matched events have in common, per field: how many carry it, how
   * many distinct values, and the commonest ones. This is what an author tunes
   * with — "91% of these come from one service account" is an exclusion;
   * "spread over 40 addresses" is a group-by.
   */
  matchBreakdown: BacktestFieldBreakdown[];
  /**
   * For a rule that counts events: how often it would have fired had it counted
   * per each candidate field instead — replayed, not estimated. Empty for a
   * single-event rule.
   */
  groupByOptions: Array<{ field: string | null; firings: number; current: boolean }>;
  /** Ids of matched rows (newest first, bounded) so a caller can compare verdicts row by row. */
  matchedLogIds: string[];
  recommendation: string;
  /** True when the replay stopped before the start of the requested window. */
  truncated: boolean;
  /** Why it stopped early: the event ceiling, the time budget, or too many matches to matter. */
  truncatedBy: BacktestStop | null;
  /** The event ceiling in force for this replay. */
  maxEvents: number;
}

export interface BacktestFieldBreakdown {
  field: string;
  /** Matched events that carry a value for this field. */
  present: number;
  distinct: number;
  top: Array<{ value: string; count: number; pct: number }>;
}

/** The stored columns an author can exclude on or count by. */
export const BREAKDOWN_FIELDS = ["source", "user", "sourceIp", "destinationIp", "action", "category"] as const;
/** Fields worth counting a threshold per. */
const GROUP_BY_CANDIDATES = ["sourceIp", "user", "source", "destinationIp"] as const;
const BREAKDOWN_TOP = 5;
const BREAKDOWN_MAX_DISTINCT = 5_000;

export function breakdownOf(matched: BatchLogEntry[]): BacktestFieldBreakdown[] {
  const out: BacktestFieldBreakdown[] = [];
  for (const field of BREAKDOWN_FIELDS) {
    const counts = new Map<string, number>();
    let present = 0, overflow = false;
    for (const e of matched) {
      // The engine's own resolver — the value a condition or a group-by on this
      // field would see, including one carried only in the normalized payload.
      const v = resolveEntryField(e, field);
      if (!v) continue;
      present++;
      const k = String(v).slice(0, 200);
      const n = counts.get(k);
      if (n !== undefined) counts.set(k, n + 1);
      else if (counts.size < BREAKDOWN_MAX_DISTINCT) counts.set(k, 1);
      else overflow = true;
    }
    if (present === 0) continue;
    const top = [...counts.entries()].sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : 1)).slice(0, BREAKDOWN_TOP)
      .map(([value, count]) => ({ value, count, pct: Math.round((1000 * count) / matched.length) / 10 }));
    // `distinct` past the cap is a floor, which is all a tuning decision needs.
    out.push({ field, present, distinct: counts.size + (overflow ? 1 : 0), top });
  }
  return out;
}

/** Clamp a caller-supplied day count to [1, 90]. */
export function backtestDays(raw: unknown): number {
  return Math.min(Math.max(parseInt(String(raw ?? 7), 10) || 7, 1), 90);
}

export async function backtestCorrelationRule(tenantId: string, ruleId: string, days: number): Promise<BacktestResult | null> {
  // An inherited rule this tenant may see (phase 2) replays over THIS tenant's
  // logs, as the engine evaluates it; the rule is read, never written.
  const inherited = await inheritedRuleFor(tenantId, ruleId);
  if (inherited) return backtestRuleBody(tenantId, { ...(inherited.rule.row as any), tenantId }, days);
  const [rule] = await db
    .select()
    .from(correlationRules)
    .where(and(eq(correlationRules.id, ruleId), eq(correlationRules.tenantId, tenantId)));
  if (!rule) return null;
  return backtestRuleBody(tenantId, { ...(rule as any), tenantId }, days);
}

/**
 * Backtest a rule body — a stored row or an unsaved editor payload. Throws when
 * the body cannot be compiled (no conditions); the route turns that into a 400.
 */
export async function backtestRuleBody(tenantId: string, body: RuleBody, days: number): Promise<BacktestResult> {
  const compiled = compileRuleBody({ ...body, tenantId });
  await loadReferenceSetsIfUsed(body);

  const now = new Date();
  const since = new Date(now.getTime() - days * 24 * 60 * 60 * 1000);
  // The same columns fetchThresholdCandidates selects, hydrated the same way,
  // so a condition on any column or payload path reads what production reads.
  const maxEvents = backtestMaxLogs();
  const started = Date.now();
  const matchedNewestFirst: BatchLogEntry[] = [];
  let totalEvents = 0;
  let oldest: Date | null = null;
  let stop: BacktestStop | null = null;
  // Keyset cursor. The timestamp travels as TEXT: the column holds microseconds
  // and a JS Date holds milliseconds, so a Date cursor would re-read or skip the
  // rows that share a millisecond with the page boundary.
  let cursorTs: string | null = null;
  let cursorId: string | null = null;
  for (;;) {
    const want = Math.min(BACKTEST_PAGE, maxEvents - totalEvents);
    if (want <= 0) { stop = "events"; break; }
    const r: any = await db.execute(sql`
      SELECT id, timestamp, tenant_id, source, level, category, message,
             source_ip, destination_ip, port, protocol, action, "user",
             threat_score, normalized_payload, raw_payload,
             to_char(timestamp, 'YYYY-MM-DD HH24:MI:SS.US') AS replay_cursor
        FROM security_logs
       WHERE tenant_id = ${tenantId}
         AND timestamp >= ${since}
         AND (${cursorTs}::text IS NULL OR (timestamp, id) < (${cursorTs}::timestamp, ${cursorId}::varchar))
       ORDER BY timestamp DESC, id DESC
       LIMIT ${want}`);
    const rows: any[] = (r.rows ?? r) as any[];
    if (rows.length === 0) break;
    for (const row of rows) {
      const entry = hydrateLogRow(row);
      if (matches(compiled, entry)) matchedNewestFirst.push(entry);
    }
    totalEvents += rows.length;
    const last = rows[rows.length - 1];
    cursorTs = String(last.replay_cursor);
    cursorId = String(last.id);
    oldest = new Date(last.timestamp);
    if (rows.length < want) break;                                   // the window is exhausted
    if (totalEvents >= maxEvents) { stop = "events"; break; }
    if (matchedNewestFirst.length >= BACKTEST_MAX_MATCHES) { stop = "matches"; break; }
    if (Date.now() - started > BACKTEST_BUDGET_MS) { stop = "time"; break; }
  }

  const truncated = stop !== null;
  const coveredFrom = truncated && oldest && oldest > since ? oldest : since;
  const coveredDays = Math.max((now.getTime() - coveredFrom.getTime()) / 86_400_000, 1 / 24);

  const matchingEvents = matchedNewestFirst.length;
  const firings = simulateFirings(compiled, [...matchedNewestFirst].reverse());
  const wouldHaveFired = firings.length;

  // Group-by options, replayed with the same simulator: the rule as written,
  // then as it would count per each field most of its matches carry.
  const groupByOptions: BacktestResult["groupByOptions"] = [];
  if (compiled.threshold > 1 && matchingEvents > 0) {
    const ascending = [...matchedNewestFirst].reverse();
    groupByOptions.push({ field: compiled.groupByField ?? null, firings: wouldHaveFired, current: true });
    for (const f of GROUP_BY_CANDIDATES) {
      if (f === compiled.groupByField) continue;
      const carrying = matchedNewestFirst.reduce((n, e) => n + (resolveEntryField(e, f) ? 1 : 0), 0);
      if (carrying < matchingEvents * 0.8) continue;      // a field most matches lack cannot key the count
      groupByOptions.push({ field: f, firings: simulateFirings({ ...compiled, groupByField: f } as typeof compiled, ascending).length, current: false });
    }
    if (compiled.groupByField) groupByOptions.push({ field: null, firings: simulateFirings({ ...compiled, groupByField: null } as unknown as typeof compiled, ascending).length, current: false });
  }

  const matchRate = totalEvents > 0 ? ((matchingEvents / totalEvents) * 100).toFixed(2) + "%" : "0%";
  const perDay = wouldHaveFired / coveredDays;
  let recommendation: string;
  if (matchingEvents === 0) {
    recommendation = "No matches — rule will not fire. Verify conditions match your log format.";
  } else if (perDay > 20) {
    recommendation = `Too noisy (${perDay.toFixed(0)} alerts/day) — tune threshold or tighten conditions.`;
  } else if (wouldHaveFired > 0) {
    recommendation = `Enable — would have generated ${wouldHaveFired} alert(s) over ${coveredDays.toFixed(1)} covered day(s) (avg ${perDay.toFixed(1)}/day).`;
  } else {
    recommendation = `Tune — ${matchingEvents} log matches but the threshold was not reached inside the ${compiled.timeWindowMs / 60000}-minute window${compiled.groupByField ? ` per ${compiled.groupByField}` : ""}. Lower the threshold, widen the window or broaden the conditions.`;
  }
  if (truncated) {
    const why = stop === "time"
      ? `the ${BACKTEST_BUDGET_MS / 1000}-second replay budget ran out`
      : stop === "matches"
        ? `${BACKTEST_MAX_MATCHES.toLocaleString()} events had already matched`
        : `the ${maxEvents.toLocaleString()}-event ceiling was reached`;
    recommendation += ` The replay stopped at ${coveredFrom.toISOString()} because ${why}: ${totalEvents.toLocaleString()} events were read; shorten the window to cover it fully.`;
  }

  return {
    ruleId: body.id ? String(body.id) : null,
    ruleName: String(body.name ?? "unsaved rule"),
    period: `${days} days`,
    since: since.toISOString(),
    coveredFrom: coveredFrom.toISOString(),
    coveredTo: now.toISOString(),
    coveredDays: parseFloat(coveredDays.toFixed(2)),
    totalEvents, matchingEvents, matchRate, wouldHaveFired,
    threshold: compiled.threshold,
    timeWindowMinutes: Math.round(compiled.timeWindowMs / 60000),
    groupBy: compiled.groupByField,
    uniqueField: compiled.uniqueField ?? null,
    avgMatchesPerDay: parseFloat((matchingEvents / coveredDays).toFixed(1)),
    avgFiringsPerDay: parseFloat(perDay.toFixed(1)),
    sampleMatches: matchedNewestFirst.slice(0, 5).map((e: any) => ({ id: e.id ?? null, timestamp: e.timestamp ?? null, source: e.source ?? null, message: e.message ?? null })),
    firings: firings.slice(0, 20).map((f) => ({ at: f.at, groupValue: f.groupValue, count: f.count })),
    matchBreakdown: breakdownOf(matchedNewestFirst),
    groupByOptions,
    matchedLogIds: matchedNewestFirst.slice(0, 1000).map((e: any) => String(e.id ?? "")).filter(Boolean),
    recommendation,
    truncated,
    truncatedBy: stop,
    maxEvents,
  };
}
