/**
 * Log analytics for GET /api/logs/analytics — real counts over security_logs.
 *
 * Moved out of server/routes.ts for the module-size ratchet
 * (tests/module-size-ratchet.test.ts, M-15); see offenseArtifacts.ts for why.
 * Pure data access with no route-layer dependency.
 *
 * #StumpIndustriesLLC;)
 */
import { and, sql } from "drizzle-orm";
import { db } from "./db";
import { securityLogs } from "@shared/schema";
import { logTypeWhere, logWindowStart } from "./logManagementFilters";

export function generateLogAnalytics(logType: string, timeRange: string, tenantId: string) {
  // Real implementation — queries actual log data from the database
  return (async () => {
    const now = new Date();
    const since = logWindowStart(timeRange, now);

    const conditions: any[] = [];
    if (tenantId) conditions.push(sql`${securityLogs.tenantId} = ${tenantId}`);
    conditions.push(sql`${securityLogs.timestamp} >= ${since}`);
    // The tab the page is on. `logType` was accepted here and never applied, so
    // the four cards above every tab were the "All Logs" numbers.
    const typeCondition = logTypeWhere(logType);
    if (typeCondition) conditions.push(typeCondition);
    const where = and(...conditions);

    // Total logs
    const [countRow] = await db.select({ count: sql<number>`count(*)::int` }).from(securityLogs).where(where);
    const totalLogs = countRow?.count || 0;

    // Logs by level
    const byLevel = await db.select({
      level: securityLogs.level,
      count: sql<number>`count(*)::int`,
    }).from(securityLogs).where(where).groupBy(securityLogs.level);
    const logsByLevel: Record<string, number> = {};
    for (const r of byLevel) logsByLevel[r.level] = r.count;

    // Logs by source (top 10)
    const bySource = await db.select({
      source: securityLogs.source,
      count: sql<number>`count(*)::int`,
    }).from(securityLogs).where(where).groupBy(securityLogs.source).orderBy(sql`count(*) desc`).limit(10);
    const logsByComponent: Record<string, number> = {};
    for (const r of bySource) logsByComponent[r.source] = r.count;

    // Hourly distribution (last 24h)
    const hourlyRows = await db.select({
      hour: sql<string>`to_char(${securityLogs.timestamp}, 'HH24:MI')`,
      count: sql<number>`count(*)::int`,
    }).from(securityLogs).where(and(
      ...conditions,
      sql`${securityLogs.timestamp} >= ${new Date(now.getTime() - 24 * 60 * 60 * 1000).toISOString()}`
    )).groupBy(sql`to_char(${securityLogs.timestamp}, 'HH24:MI')`).orderBy(sql`to_char(${securityLogs.timestamp}, 'HH24:MI')`);
    const logsByHour = hourlyRows.map((r: any) => ({ hour: r.hour, count: r.count }));

    // Error rate
    const errorCount = logsByLevel["error"] || 0;
    const errorRate = totalLogs > 0 ? errorCount / totalLogs : 0;

    // Logs past the warm window are in the archive, not in the table counted
    // above. Say how many there may be rather than let a 90-day window read as
    // complete when it is the last 37 days (server/logManagementCold.ts).
    let archive: { objects: number; logsAtMost: number; from: string | null; to: string | null } | null = null;
    if (tenantId) {
      try {
        const { archiveInWindow } = await import("./logManagementCold");
        const a = await archiveInWindow(tenantId, since, now);
        archive = a.objects > 0 ? a : null;
      } catch { archive = null; }
    }

    return {
      archive,
      totalLogs,
      logsByLevel,
      logsByComponent,
      logsByHour,
      // These three are NOT measured. Returning [] is honest (nothing found is
      // indistinguishable from nothing computed only if the caller assumes the
      // former), so they are flagged explicitly rather than left to look like an
      // empty result set.
      topErrors: [],
      slowestOperations: [],
      topUsers: [],
      notComputed: ["topErrors", "slowestOperations", "topUsers", "averageResponseTime"],
      errorRate,
      // Was 0 — sitting among real measurements, so it read as "measured: zero
      // latency" rather than "response time is not tracked". Nothing in this
      // handler records request durations.
      averageResponseTime: null,
    };
  })();
}
