/**
 * Correlation-rule backtest — ONE implementation.
 *
 * Two routes ran two different backtests: /api/siem/correlation-rules/:id/backtest
 * replayed every condition (and the ruleLogic pattern, threshold and time window)
 * over the tenant's recent logs in process, while /api/correlation-rules/:id/backtest
 * pushed only the FIRST condition into a SQL count and divided by the threshold.
 * The same rule therefore reported different "would have fired" counts depending
 * on the URL. Both routes now call this; the in-process replay is the one the UI
 * shows and the one that honours the whole rule.
 */
import { db } from "./db";
import { correlationRules, securityLogs } from "@shared/schema";
import { and, desc, eq, sql } from "drizzle-orm";
import { isSafeRegex } from "./customParserEngine";

export const BACKTEST_MAX_LOGS = 50_000;

export interface BacktestResult {
  ruleId: string;
  ruleName: string;
  period: string;
  since: string;
  totalEvents: number;
  matchingEvents: number;
  matchRate: string;
  wouldHaveFired: number;
  threshold: number;
  avgMatchesPerDay: number;
  sampleMatches: Array<{ timestamp: Date | null; source: string | null; message: string | null }>;
  recommendation: string;
  /** True when the log window hit BACKTEST_MAX_LOGS and older events were not replayed. */
  truncated: boolean;
}

/** Clamp a caller-supplied day count to [1, 90]. */
export function backtestDays(raw: unknown): number {
  return Math.min(Math.max(parseInt(String(raw ?? 7), 10) || 7, 1), 90);
}

/** Reads a log field without ever resolving through the prototype chain. */
function ownFieldValue(row: unknown, field: string): unknown {
  if (!row || typeof row !== "object") return undefined;
  return Object.prototype.hasOwnProperty.call(row, field) ? (row as Record<string, unknown>)[field] : undefined;
}

export async function backtestCorrelationRule(tenantId: string, ruleId: string, days: number): Promise<BacktestResult | null> {
  const [rule] = await db
    .select()
    .from(correlationRules)
    .where(and(eq(correlationRules.id, ruleId), eq(correlationRules.tenantId, tenantId)));
  if (!rule) return null;

  const since = new Date(Date.now() - days * 24 * 60 * 60 * 1000);
  const logs = await db
    .select({
      id: securityLogs.id,
      timestamp: securityLogs.timestamp,
      source: securityLogs.source,
      message: securityLogs.message,
      level: securityLogs.level,
      category: securityLogs.category,
      sourceIp: securityLogs.sourceIp,
      threatScore: securityLogs.threatScore,
    })
    .from(securityLogs)
    .where(and(eq(securityLogs.tenantId, tenantId), sql`${securityLogs.timestamp} >= ${since}`))
    .orderBy(desc(securityLogs.timestamp))
    .limit(BACKTEST_MAX_LOGS);

  const totalEvents = logs.length;
  const conditions = (rule.conditions ?? []) as any[];
  const ruleLogic = (rule.ruleLogic ?? {}) as any;
  const timeWindowMs = (rule.timeWindowMinutes ?? 5) * 60 * 1000;

  let matchingLogs = [...logs];
  for (const cond of conditions) {
    const field = cond.field as string;
    const op = cond.operator as string;
    const val = String(cond.value ?? "").toLowerCase();
    // Compile once per condition, not once per row; guard the ReDoS sink since
    // the pattern runs against every row in the window.
    let condRegex: RegExp | null = null;
    if (op === "regex") {
      try { condRegex = isSafeRegex(val) ? new RegExp(val, "i") : null; } catch { condRegex = null; }
    }
    matchingLogs = matchingLogs.filter((l) => {
      // Own-property read only. A rule field of "constructor"/"__proto__"
      // otherwise resolves off the prototype chain and stringifies to
      // "function Object() { [native code] }", so a backtest reported matches
      // against a value no stored log ever carried.
      const raw = String(ownFieldValue(l, field) ?? "").toLowerCase();
      if (op === "equals") return raw === val;
      if (op === "contains") return raw.includes(val);
      if (op === "regex") return condRegex ? condRegex.test(raw) : false;
      if (op === "startsWith") return raw.startsWith(val);
      return true;
    });
  }
  if (ruleLogic?.pattern && isSafeRegex(ruleLogic.pattern)) {
    try {
      const re = new RegExp(ruleLogic.pattern, "i");
      matchingLogs = matchingLogs.filter((l) => re.test(l.message || "") || re.test(l.source || ""));
    } catch { /* invalid regex — skip */ }
  }

  const matchingEvents = matchingLogs.length;
  const thresholdCount = Number(ruleLogic?.threshold ?? 1) || 1;

  // Sliding window over ascending time: one firing per window that reaches the threshold.
  let wouldHaveFired = 0;
  if (matchingEvents > 0) {
    const ascending = [...matchingLogs].reverse();
    let windowEnd = ascending[0].timestamp!.getTime() + timeWindowMs;
    let countInWindow = 0;
    for (const l of ascending) {
      const t = l.timestamp!.getTime();
      if (t > windowEnd) {
        if (countInWindow >= thresholdCount) wouldHaveFired++;
        windowEnd = t + timeWindowMs;
        countInWindow = 1;
      } else {
        countInWindow++;
      }
    }
    if (countInWindow >= thresholdCount) wouldHaveFired++;
  }

  const matchRate = totalEvents > 0 ? ((matchingEvents / totalEvents) * 100).toFixed(2) + "%" : "0%";
  let recommendation: string;
  if (matchingEvents === 0) {
    recommendation = "No matches — rule will not fire. Verify conditions match your log format.";
  } else if (wouldHaveFired > days * 20) {
    recommendation = `Too noisy (${(wouldHaveFired / days).toFixed(0)} alerts/day) — tune threshold or tighten conditions.`;
  } else if (wouldHaveFired > 0) {
    recommendation = `Enable — would have generated ${wouldHaveFired} alert(s) over ${days} days (avg ${(wouldHaveFired / days).toFixed(1)}/day).`;
  } else {
    recommendation = `Tune — ${matchingEvents} log matches but threshold not reached. Lower threshold or broaden conditions.`;
  }

  return {
    ruleId, ruleName: rule.name,
    period: `${days} days`, since: since.toISOString(),
    totalEvents, matchingEvents, matchRate, wouldHaveFired, threshold: thresholdCount,
    avgMatchesPerDay: parseFloat((matchingEvents / days).toFixed(1)),
    sampleMatches: matchingLogs.slice(0, 5).map((l) => ({ timestamp: l.timestamp, source: l.source, message: l.message })),
    recommendation,
    truncated: totalEvents >= BACKTEST_MAX_LOGS,
  };
}
