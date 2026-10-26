/**
 * The filters Log Management's list, analytics cards and export share.
 *
 * Two things, each of which used to be written out separately per route — and
 * the copies are where the page went wrong:
 *
 *   · logTypeWhere — the condition a Log Management tab (shared/logTypes.ts)
 *     applies to security_logs. The list route never read `logType`, the
 *     analytics and export routes accepted it and ignored it, so every tab
 *     showed every log. One builder, used by storage.getSecurityLogsPaginated
 *     (list + export) and generateLogAnalytics (the cards), so the rows and
 *     the numbers above them cannot answer different questions.
 *   · logWindowStart — the start of a named time range. The list route, the
 *     export route and the analytics all carried their own copy of the same
 *     switch.
 *
 * Kept out of server/routes.ts and server/storage.ts for the module-size
 * ratchet (tests/module-size-ratchet.test.ts); same shape as
 * networkAssetFilter.ts and soarPlaybookFilter.ts.
 *
 * #StumpIndustriesLLC;)
 */
import { sql, type SQL } from "drizzle-orm";
import { securityLogs } from "@shared/schema";
import { findLogType } from "@shared/logTypes";

/** POSIX regex for "contains `word` as a whole word", separators as shared/logCategory.ts folds them. */
export function categoryWordPattern(word: string): string {
  return `(^|[-_[:space:]])${word.replace(/[^a-z0-9]/gi, "")}($|[-_[:space:]])`;
}

/**
 * The condition for one Log Management tab.
 *
 *   absent, "" or "all" → undefined: no narrowing
 *   a type in LOG_TYPES → its level or category-word condition
 *   anything else       → a condition no row meets. An unknown type is never
 *                         read as "all": widening a request silently is the
 *                         defect this module exists to end.
 */
export function logTypeWhere(logType: unknown): SQL | undefined {
  if (logType === undefined || logType === null || logType === "" || logType === "all") return undefined;
  const t = findLogType(logType);
  if (!t) return sql`false`;
  if (t.level) return sql`${securityLogs.level} = ${t.level}`;
  if (t.categoryWord) return sql`${securityLogs.category} ~* ${categoryWordPattern(t.categoryWord)}`;
  return undefined;
}

/** Start of a named time range (1h, 6h, 24h, 7d, 30d); anything else is 24h. */
export function logWindowStart(timeRange: unknown, now: Date = new Date()): Date {
  const hours: Record<string, number> = { "1h": 1, "6h": 6, "24h": 24, "7d": 7 * 24, "30d": 30 * 24 };
  const h = typeof timeRange === "string" && Object.hasOwn(hours, timeRange) ? hours[timeRange] : 24;
  return new Date(now.getTime() - h * 60 * 60 * 1000);
}
