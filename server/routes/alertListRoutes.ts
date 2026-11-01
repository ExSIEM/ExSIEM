/**
 * The SIEM alert list and its summary — registered on productionSiem's router
 * (so they live at /api/siem/alerts and /api/siem/alerts/stats/summary), moved
 * out of that module when they learned the aggregated tenant view.
 *
 * ONE tenant or the SET (tenant hierarchy, phase 3, server/tenantScope.ts):
 * a parent tenant's user reading with X-Tenant-Scope: aggregated gets their
 * own alerts plus those of every tenant aggregating to them, each row naming
 * its tenant; `?scopeTenant=<id>` narrows to one tenant of the set. The
 * single-tenant query is the one these routes always ran.
 *
 * Rule names in the aggregated view are resolved against the VIEWER's home
 * tenant first — its own rules and the ones it inherits are openable from
 * where the viewer is — and then against each row's own tenant for the rest,
 * which are named but not openable: the viewer cannot open a child's rule
 * without switching into that child.
 */
import type { Router, Request, Response } from "express";
import { and, desc, eq, ilike, or, sql } from "drizzle-orm";
import { alerts } from "@shared/schema";
import { isAuthenticated } from "../auth";
import { db } from "../db";
import { escapeLike } from "../storage";
import { createChildLogger } from "../logger";
import { enforceTenantIsolation, requestTenantId } from "../security";
import { requireScope } from "../apiKeyService";
import { RuleNames, ruleFieldsFor, ruleNameMap } from "../alertRuleNames";
import { asyncHandler } from "../lib/asyncHandler";
import { isAggregated, narrowScopeToParam, tenantScopeWhere, withTenantNames } from "../tenantScope";

const siemLog = createChildLogger("siem:alert-list");

// enforceTenantIsolation is async; asyncHandler hands a rejection to next().
// It keeps the guard's NAME so the route inventory and the scope ratchet record
// these routes as tenant-isolated (as server/routes/tenantHierarchy.ts does).
const tenantIsolation = asyncHandler(enforceTenantIsolation);
Object.defineProperty(tenantIsolation, "name", { value: "enforceTenantIsolation" });

/**
 * Rule names for a page of alerts: the viewer's tenant for every id, then each
 * other tenant of the page for what the viewer's tenant could not name. In the
 * single-tenant view this is exactly the one query it always was.
 */
async function ruleNamesForPage(viewerTenant: string, rows: Array<{ tenantId?: string | null; correlationRuleId?: string | null }>): Promise<RuleNames> {
  const names = await ruleNameMap(viewerTenant, rows.map((a) => a.correlationRuleId));
  const byTenant = new Map<string, string[]>();
  for (const a of rows) {
    if (!a.correlationRuleId || names.has(a.correlationRuleId) || !a.tenantId || a.tenantId === viewerTenant) continue;
    (byTenant.get(a.tenantId) ?? byTenant.set(a.tenantId, []).get(a.tenantId)!).push(a.correlationRuleId);
  }
  for (const [tenantId, ids] of byTenant) {
    const theirs = await ruleNameMap(tenantId, ids);
    for (const [id, name] of theirs) {
      if (names.has(id)) continue;
      names.set(id, name);
      // Named, not openable from the viewer's tenant.
      names.inherited.set(id, { openable: false });
    }
  }
  return names;
}

export function registerAlertListRoutes(router: Router): void {
  router.get("/alerts", isAuthenticated, requireScope("read:alerts"), tenantIsolation, asyncHandler(async (req: Request, res: Response) => {
    try {
      const tenantId = requestTenantId(req);
      if (!tenantId) {
        return res.status(400).json({ error: "Tenant context required" });
      }
      if (!narrowScopeToParam(req, res)) return;

      const limit = Math.min(Math.max(parseInt(req.query.limit as string) || 50, 1), 200);
      const offset = Math.max(parseInt(req.query.offset as string) || 0, 0);
      const severity = req.query.severity as string | undefined;
      const status = req.query.status as string | undefined;
      const search = req.query.search as string | undefined;
      const ruleId = req.query.ruleId as string | undefined;

      const conditions: any[] = [tenantScopeWhere(req, alerts.tenantId) ?? eq(alerts.tenantId, tenantId)];
      if (severity && severity !== 'all') conditions.push(eq(alerts.severity, severity as any));
      if (status && status !== 'all') conditions.push(eq(alerts.status, status as any));
      if (ruleId) conditions.push(eq(alerts.correlationRuleId, ruleId)); // the rule → alerts half of the round trip
      if (search) conditions.push( // title, description, category: what the page's old client-side search matched
        or(
          ilike(alerts.title, `%${escapeLike(String(search))}%`),
          ilike(alerts.description, `%${escapeLike(String(search))}%`),
          ilike(alerts.category, `%${escapeLike(String(search))}%`)
        )
      );

      // Page and count in parallel, against the SAME predicate, so the UI can
      // show "N of M" and page without a follow-up round-trip (it used to guess
      // via "rows.length === limit", which breaks on the last page).
      const [pageResult, countResult] = await Promise.all([
        db.select().from(alerts)
          .where(and(...conditions))
          .orderBy(desc(alerts.createdAt))
          .limit(limit)
          .offset(offset),
        db.select({ n: sql<number>`count(*)::int` }).from(alerts).where(and(...conditions)),
      ]);
      const total = Number((countResult as any)[0]?.n ?? 0);

      // The real rule name for every row, resolved with ONE query for the page (server/alertRuleNames.ts).
      const ruleNames = isAggregated(req)
        ? await ruleNamesForPage(tenantId, pageResult as any[])
        : await ruleNameMap(tenantId, pageResult.map((a: any) => a.correlationRuleId));
      // Transform to include fields the frontend expects
      const enriched = pageResult.map((alert: any) => {
        // Extract IPs from description
        const ips = (alert.description || "").match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g) || [];
        const techniques = alert.mitreTechniqueIds || [];

        return {
          ...alert,
          sourceIp: ips[0] || null,
          destinationIp: ips[1] || null,
          source: alert.category || "alert",
          ...ruleFieldsFor(alert, ruleNames),
          mitreAttackId: techniques[0] || null,
          mitreAttackIds: techniques,
        };
      });

      res.setHeader("X-Total-Count", String(total));
      res.json(await withTenantNames(req, enriched));
    } catch (error: any) {
      siemLog.error(`Error fetching alerts: ${error?.message ?? String(error)}`, { stack: error?.stack });
      res.status(500).json({ error: "Failed to fetch alerts" });
    }
  }));

  router.get("/alerts/stats/summary", isAuthenticated, tenantIsolation, asyncHandler(async (req: Request, res: Response) => {
    try {
      const tenantId = requestTenantId(req);
      if (!tenantId) {
        return res.status(400).json({ error: "Tenant context required" });
      }
      if (!narrowScopeToParam(req, res)) return;
      const where = tenantScopeWhere(req, alerts.tenantId) ?? eq(alerts.tenantId, tenantId);

      const [statusRows, severityRows, totalRow] = await Promise.all([
        db.select({ status: alerts.status, count: sql<number>`count(*)::int` })
          .from(alerts).where(where).groupBy(alerts.status),
        db.select({ severity: alerts.severity, count: sql<number>`count(*)::int` })
          .from(alerts).where(where).groupBy(alerts.severity),
        db.select({ count: sql<number>`count(*)::int` }).from(alerts).where(where),
      ]);

      const byStatus = { new: 0, acknowledged: 0, investigating: 0, escalated: 0, resolved: 0, closed: 0, false_positive: 0 } as Record<string, number>;
      for (const r of statusRows) byStatus[r.status] = r.count;
      const bySeverity = { critical: 0, high: 0, medium: 0, low: 0, informational: 0 } as Record<string, number>;
      for (const r of severityRows) bySeverity[r.severity] = r.count;

      const stats = {
        total: totalRow[0]?.count || 0,
        byStatus,
        bySeverity,
      };

      res.json(stats);
    } catch (error: any) {
      siemLog.error(`Error fetching alert statistics: ${error?.message ?? String(error)}`, { stack: error?.stack });
      res.status(500).json({ error: "Failed to fetch statistics" });
    }
  }));
}
