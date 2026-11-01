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
import {
  type RuleBody, compileRuleBody, hydrateLogRow, matches, simulateFirings, loadReferenceSetsIfUsed,
} from "./ruleEvaluator";

export const BACKTEST_MAX_LOGS = 50_000;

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
  /** Ids of matched rows (newest first, bounded) so a caller can compare verdicts row by row. */
  matchedLogIds: string[];
  recommendation: string;
  /** True when the window hit BACKTEST_MAX_LOGS and older events were not replayed. */
  truncated: boolean;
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
  const r: any = await db.execute(sql`
    SELECT id, timestamp, tenant_id, source, level, category, message,
           source_ip, destination_ip, port, protocol, action, "user",
           threat_score, normalized_payload, raw_payload
      FROM security_logs
     WHERE tenant_id = ${tenantId}
       AND timestamp >= ${since}
     ORDER BY timestamp DESC
     LIMIT ${BACKTEST_MAX_LOGS}`);
  const rows: any[] = (r.rows ?? r) as any[];
  const entries = rows.map(hydrateLogRow);

  const totalEvents = entries.length;
  const truncated = totalEvents >= BACKTEST_MAX_LOGS;
  const oldest = entries.length ? new Date((entries[entries.length - 1] as any).timestamp) : since;
  const coveredFrom = truncated && oldest > since ? oldest : since;
  const coveredDays = Math.max((now.getTime() - coveredFrom.getTime()) / 86_400_000, 1 / 24);

  const matchedNewestFirst = entries.filter((e) => matches(compiled, e));
  const matchingEvents = matchedNewestFirst.length;
  const firings = simulateFirings(compiled, [...matchedNewestFirst].reverse());
  const wouldHaveFired = firings.length;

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
    recommendation += ` Only the newest ${BACKTEST_MAX_LOGS.toLocaleString()} events (back to ${coveredFrom.toISOString()}) were replayed; shorten the window to cover it fully.`;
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
    matchedLogIds: matchedNewestFirst.slice(0, 1000).map((e: any) => String(e.id ?? "")).filter(Boolean),
    recommendation,
    truncated,
  };
}
