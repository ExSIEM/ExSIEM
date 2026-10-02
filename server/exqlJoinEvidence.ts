// EXQL-002: neither `alerts` nor `offenses` has a `sourceIp` column — the guide's
// documented `join source=alerts|offenses on sourceIp` could never match a single
// row, even though both carry a durable link to the log(s) that established them
// (alerts.sourceLogIds; log_offense_mapping for offenses). Resolve a `sourceIp`
// onto each right-side row from that evidence before the join runs its lookup, so
// the join key actually means something instead of being permanently absent.
//
// Kept off exqlEngine.ts (module-size ratchet) — exqlEngine.ts imports and calls
// this directly from the join pipe's right-row pre-population step.
import { and, desc, eq, inArray } from "drizzle-orm";
import { db } from "./db";
import { securityLogs, logOffenseMapping } from "@shared/schema";

export async function backfillJoinSourceIp(rightRows: any[], rightSourceName: string | undefined, tenantId: string): Promise<void> {
  if (rightSourceName === "alerts") {
    const need = rightRows.filter(r => r && r.sourceIp == null && Array.isArray(r.sourceLogIds) && r.sourceLogIds.length > 0);
    if (need.length === 0) return;
    const allLogIds = [...new Set(need.flatMap(r => r.sourceLogIds as string[]))].slice(0, 5000);
    if (allLogIds.length === 0) return;
    const logs = await db.select({ id: securityLogs.id, sourceIp: securityLogs.sourceIp })
      .from(securityLogs)
      .where(and(inArray(securityLogs.id, allLogIds), eq(securityLogs.tenantId, tenantId)));
    const ipByLogId = new Map(logs.map((l: { id: string; sourceIp: string | null }) => [l.id, l.sourceIp]));
    for (const r of need) {
      for (const logId of r.sourceLogIds as string[]) {
        const ip = ipByLogId.get(logId);
        if (ip) { r.sourceIp = ip; break; }
      }
    }
  } else if (rightSourceName === "offenses") {
    const need = rightRows.filter(r => r && r.sourceIp == null && typeof r.id === "string");
    if (need.length === 0) return;
    const offenseIds = need.map(r => r.id);
    const rows = await db.select({ offenseId: logOffenseMapping.offenseId, sourceIp: securityLogs.sourceIp, timestamp: securityLogs.timestamp })
      .from(logOffenseMapping)
      .innerJoin(securityLogs, eq(securityLogs.id, logOffenseMapping.logId))
      .where(and(inArray(logOffenseMapping.offenseId, offenseIds), eq(securityLogs.tenantId, tenantId)))
      .orderBy(desc(securityLogs.timestamp));
    const ipByOffenseId = new Map<string, string>();
    for (const row of rows) {
      if (row.offenseId && row.sourceIp && !ipByOffenseId.has(row.offenseId)) ipByOffenseId.set(row.offenseId, row.sourceIp);
    }
    for (const r of need) {
      const ip = ipByOffenseId.get(r.id);
      if (ip) r.sourceIp = ip;
    }
  }
}
