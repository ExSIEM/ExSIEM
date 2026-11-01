/**
 * GET /api/siem/correlation-rules — the paginated, rankable rules list.
 *
 * Registered on the /api/siem router by productionSiem.ts at the point the
 * inline list route used to be declared, so the route order the inventory
 * records is unchanged. The query and its efficacy join live in
 * server/correlationRuleList.ts.
 *
 * Query: limit, offset, search (name, description, technique id),
 * sort (fired | lastFired | precision | falsePositives | name | created),
 * order (asc | desc), severity, enabled (true | false), mitre (T#### or
 * T####.###; a base id also matches its sub-techniques).
 *
 * Not cached: the rows now carry verdict counts that change on every alert or
 * offense disposition, none of which invalidate a rules cache. The query is
 * one indexed statement over the tenant's rules with one bounded aggregate.
 */
import type { Router, Request, Response } from "express";
import { isAuthenticated } from "../auth";
import { enforceTenantIsolation, requestTenantId } from "../security";
import { asyncHandler } from "../lib/asyncHandler";
import { createChildLogger } from "../logger";
import { listCorrelationRules, parseRuleSort } from "../correlationRuleList";
import { presentCorrelationRule } from "../correlationRulePresenter";

const log = createChildLogger("rule-list");

export function registerCorrelationRuleListRoutes(router: Router): void {
  // `enforceTenantIsolation` is an async middleware that answers or calls next()
  // itself; the lint rule cannot see that (same note as server/tuningRoutes.ts).
  // eslint-disable-next-line @typescript-eslint/no-misused-promises
  router.get("/correlation-rules", isAuthenticated, enforceTenantIsolation, asyncHandler(async (req: Request, res: Response) => {
    const tenantId = requestTenantId(req);
    if (!tenantId) return res.status(400).json({ error: "Tenant context required" });
    const q = req.query as Record<string, string | undefined>;
    const limit = Math.min(Math.max(parseInt(q.limit ?? "", 10) || 50, 1), 500);
    const offset = Math.max(parseInt(q.offset ?? "", 10) || 0, 0);
    const enabled = q.enabled === "true" ? true : q.enabled === "false" ? false : undefined;
    const sort = parseRuleSort(q.sort);
    const order = q.order === "asc" || q.order === "desc" ? q.order : undefined;
    try {
      const origin = q.origin === "own" || q.origin === "inherited" ? q.origin : undefined;
      const { rows, total, scope } = await listCorrelationRules(tenantId, {
        limit, offset, search: q.search, sort, order, severity: q.severity, enabled, mitre: q.mitre, origin,
      });
      const rules = rows.map((r) => presentCorrelationRule(r));
      // no-store: create, edit, delete and enable/disable invalidate the page's
      // query, and a browser-cacheable answer would make that a no-op.
      res.set("Cache-Control", "no-store");
      // `scope`: the workspace's place in the tenant hierarchy (phase 2) — how
      // many tenants its propagated rules reach, how many rules it inherits,
      // and whether those are listed here.
      res.json({ rules, total, limit, offset, sort, order: order ?? null, scope });
    } catch (error: any) {
      log.error(`Error fetching correlation rules: ${error?.message ?? String(error)}`, { stack: error?.stack });
      res.status(500).json({ error: "Failed to fetch rules" });
    }
  }));
}
