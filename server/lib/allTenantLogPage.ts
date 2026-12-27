/**
 * One page of the newest logs across EVERY tenant, without sorting the table.
 *
 * A superadmin's log list is not scoped to a tenant. Every index on
 * `security_logs` that carries the timestamp leads with `tenant_id`, so
 * "ORDER BY timestamp DESC LIMIT 50" with no tenant had no index to walk:
 * PostgreSQL read and sorted the whole table for each page. Measured
 * 2026-12-26 on 720,000 rows: 17 seconds for GET /api/siem/logs — and it grows
 * with the table, where the same page for one tenant is a 51-row index scan.
 *
 * The newest N rows overall are among the newest N rows of each tenant. So:
 * list the tenants that have logs (a skip scan over the same index — one probe
 * per tenant, not one per row), take each tenant's newest `offset + limit`
 * matching rows through `idx_security_logs_tenant_ts`, and merge. The answer is
 * the same page the full sort produced.
 *
 * The caller's filters are applied inside each tenant's probe.
 * tests/the-all-tenant-log-page-walks-an-index.test.ts
 */
import { sql, inArray, type SQL } from "drizzle-orm";
import { securityLogs } from "@shared/schema";

/** The ids of one page of the all-tenant log list, newest first. */
export function allTenantLogPageIds(where: SQL | undefined, limit: number, offset: number): SQL {
  const take = Math.max(1, limit) + Math.max(0, offset);
  return sql`
    WITH RECURSIVE tenant(id) AS (
      (SELECT tenant_id FROM security_logs ORDER BY tenant_id LIMIT 1)
      UNION ALL
      SELECT (SELECT s.tenant_id FROM security_logs s WHERE s.tenant_id > tenant.id ORDER BY s.tenant_id LIMIT 1)
      FROM tenant WHERE tenant.id IS NOT NULL
    )
    SELECT page.id, page.timestamp
    FROM tenant
    CROSS JOIN LATERAL (
      SELECT ${securityLogs.id} AS id, ${securityLogs.timestamp} AS timestamp
      FROM ${securityLogs}
      WHERE ${securityLogs.tenantId} = tenant.id${where ? sql` AND (${where})` : sql``}
      ORDER BY ${securityLogs.timestamp} DESC, ${securityLogs.id} DESC
      LIMIT ${take}
    ) page
    WHERE tenant.id IS NOT NULL
    ORDER BY page.timestamp DESC, page.id DESC
    LIMIT ${Math.max(1, limit)} OFFSET ${Math.max(0, offset)}`;
}

/** Put fetched rows back in the order the page query returned their ids. */
export function inPageOrder<T extends { id: unknown }>(rows: T[], ids: readonly unknown[]): T[] {
  const at = new Map(ids.map((id, i) => [String(id), i]));
  return [...rows].sort((a, b) => (at.get(String(a.id)) ?? 0) - (at.get(String(b.id)) ?? 0));
}

/** One page of the all-tenant log list as full rows, newest first. */
export async function allTenantLogPage(where: SQL | undefined, limit: number, offset: number): Promise<Array<typeof securityLogs.$inferSelect>> {
  const { db } = await import("../db");
  const paged: any = await db.execute(allTenantLogPageIds(where, limit, offset));
  const ids = ((paged.rows ?? paged) as any[]).map((r) => r.id);
  if (ids.length === 0) return [];
  return inPageOrder(await db.select().from(securityLogs).where(inArray(securityLogs.id, ids)), ids);
}
