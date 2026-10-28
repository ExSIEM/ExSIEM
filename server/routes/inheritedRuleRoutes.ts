/**
 * Detection rules across the tenant hierarchy (phase 2, policy propagation):
 * the stats card, and a child's opt-out of a rule it inherits.
 *
 *   GET    /api/siem/correlation-rules/stats           totals for the workspace — its own rules, and the ones it inherits
 *   POST   /api/siem/correlation-rules/:id/opt-out     a child switches an inherited rule off for ITSELF (content_developer+)
 *   DELETE /api/siem/correlation-rules/:id/opt-out     …and back on
 *   GET    /api/siem/correlation-rules/:id/opt-outs    the OWNER's view: which children opted out, when, by whom
 *
 * WHO MAY OPT OUT. Only a tenant the rule reaches, only when the owner set
 * child_may_disable on that rule, and only when the links on the way down let
 * the tenant see the rule at all — an inherited rule the links keep hidden is
 * a 404 here, as everywhere in the child. The owner's own tenant cannot "opt
 * out" of its own rule (it edits it). An opt-out is honoured by the engine at
 * its next refresh and only while the owner keeps allowing it.
 *
 * Registered on the /api/siem router from productionSiem.ts at the point the
 * stats route used to be declared, so the route order the inventory records
 * is unchanged for it. The stats handler moved here with the opt-out routes
 * (server/routes/productionSiem.ts is at its size cap).
 */
import type { Router, Request, Response } from "express";
import { and, count, eq, sql } from "drizzle-orm";
import { correlationRules } from "@shared/schema";
import { db } from "../db";
import { isAuthenticated } from "../auth";
import { requireContentDev } from "../rbac";
import { SecurityEvents, auditLog, enforceTenantIsolation, requestTenantId } from "../security";
import { asyncHandler } from "../lib/asyncHandler";
import { createChildLogger } from "../logger";
import {
  RULE_CONTENT, clearOptOut, inheritedRuleFor, inheritedRulesFor, optOutsOfContent, recordOptOut, tenantNames,
} from "../inheritedContent";

const log = createChildLogger("inherited-rules");

type WorkspacePredicate = (column: any, req: any) => any;

export function registerInheritedRuleRoutes(router: Router, workspacePredicate: WorkspacePredicate): void {
  // `enforceTenantIsolation` is an async middleware that answers or calls next()
  // itself; the lint rule cannot see that (same note as server/tuningRoutes.ts).
  // eslint-disable-next-line @typescript-eslint/no-misused-promises
  router.get("/correlation-rules/stats", isAuthenticated, enforceTenantIsolation, asyncHandler(async (req: Request, res: Response) => {
    try {
      const tenantId = requestTenantId(req);
      const isSuperAdmin = (req as any).isSuperAdmin;
      if (!isSuperAdmin && !tenantId) return res.status(400).json({ error: "Tenant context required" });
      // The caller's WORKSPACE, not their role. This used to be
      // `isSuperAdmin ? [] : [eq(tenantId)]`, so a superadmin who had selected a
      // customer workspace (X-Selected-Tenant) still got platform-wide counts on
      // the rules page while the list beside them showed only that tenant's rules.
      // workspacePredicate() is undefined only for the explicit "All tenants" view.
      const scope = workspacePredicate(correlationRules.tenantId, req);

      const [totalRes] = await db.select({ count: count() }).from(correlationRules)
        .where(scope);
      const [activeRes] = await db.select({ count: count() }).from(correlationRules)
        .where(and(scope, eq(correlationRules.isEnabled, true)));

      // Distinct MITRE techniques mapped BY THE RULES themselves. The UI counter
      // previously read /api/siem/mitre-techniques (the global ATT&CK reference
      // library, which is empty unless separately seeded → showed 0), so it never
      // reflected the rules' own coverage. Count distinct entries of the rules'
      // mitre_technique_ids array instead.
      const mitreRes: any = await db.execute(sql`
        SELECT array_agg(DISTINCT t) AS ids
        FROM (
          SELECT UNNEST(mitre_technique_ids) AS t
          FROM correlation_rules
          ${scope ? sql`WHERE ${scope}` : sql``}
        ) s
      `);
      const techniques = new Set<string>(((mitreRes.rows ?? mitreRes)[0]?.ids ?? []) as string[]);

      // Policy propagation (phase 2): the enabled rules inherited from above that
      // the engine evaluates for this workspace are rules it HAS, so they count —
      // whether or not the links let it list them. Never for the all-tenants view.
      let inherited = 0, propagated = 0;
      if (scope && tenantId) {
        const rows = await inheritedRulesFor(tenantId, { subjectTo: true });
        inherited = rows.length;
        for (const r of rows) for (const t of (r.row.mitreTechniqueIds ?? []) as string[]) techniques.add(t);
        const [p] = await db.select({ count: count() }).from(correlationRules)
          .where(and(scope, eq(correlationRules.isEnabled, true), eq(correlationRules.appliesToChildren, true)));
        propagated = Number(p.count);
      }

      res.json({
        total: Number(totalRes.count) + inherited,
        active: Number(activeRes.count) + inherited,
        mitreTechniques: techniques.size,
        own: Number(totalRes.count),
        inherited,
        propagated,
      });
    } catch (error: any) {
      log.error(`Error fetching correlation rules stats: ${error?.message ?? String(error)}`, { stack: error?.stack });
      res.status(500).json({ error: "Failed to fetch rules stats" });
    }
  }));

  /** The inherited rule a child may act on, or the refusal already sent. */
  async function optOutTarget(req: Request, res: Response): Promise<{ tenantId: string; row: any; ownerName: string | null } | null> {
    const tenantId = requestTenantId(req);
    if (!tenantId) { res.status(400).json({ error: "Tenant context required" }); return null; }
    const ruleId = String(req.params.id);
    // The tenant's own rule is edited, not opted out of.
    const [own] = await db.select({ id: correlationRules.id }).from(correlationRules)
      .where(and(eq(correlationRules.id, ruleId), eq(correlationRules.tenantId, tenantId))).limit(1);
    if (own) {
      res.status(400).json({ error: "own_rule", message: "This is your tenant's own rule: disable or edit it instead of opting out." });
      return null;
    }
    const hit = await inheritedRuleFor(tenantId, ruleId);
    if (!hit) { res.status(404).json({ error: "Rule not found" }); return null; }
    if (hit.rule.row.childMayDisable !== true) {
      res.status(403).json({
        error: "child_may_not_disable",
        message: `${hit.ownerName ?? "The parent tenant"} does not allow this inherited rule to be switched off here.`,
        inheritedFrom: hit.ownerName,
      });
      return null;
    }
    return { tenantId, row: hit.rule.row, ownerName: hit.ownerName };
  }

  // eslint-disable-next-line @typescript-eslint/no-misused-promises
  router.post("/correlation-rules/:id/opt-out", isAuthenticated, requireContentDev, enforceTenantIsolation, asyncHandler(async (req: Request, res: Response) => {
    try {
      const target = await optOutTarget(req, res);
      if (!target) return;
      const userId = (req.user as any)?.id ?? null;
      const reason = typeof req.body?.reason === "string" ? req.body.reason.slice(0, 500) : null;
      await recordOptOut(target.tenantId, RULE_CONTENT, target.row.id, userId, reason);
      auditLog(SecurityEvents.CONFIG_CHANGE, { userId, action: "inherited_rule_opted_out", ruleId: target.row.id, ruleName: target.row.name, inheritedFrom: target.ownerName, reason, tenantId: target.tenantId }, req);
      res.json({ success: true, ruleId: target.row.id, optedOut: true, inheritedFrom: target.ownerName, appliesFrom: "the engine's next rule refresh (within two minutes)" });
    } catch (error: any) {
      log.error(`POST /correlation-rules/:id/opt-out failed: ${error?.message ?? String(error)}`, { stack: error?.stack });
      res.status(500).json({ error: "Failed to opt out of the rule" });
    }
  }));

  // eslint-disable-next-line @typescript-eslint/no-misused-promises
  router.delete("/correlation-rules/:id/opt-out", isAuthenticated, requireContentDev, enforceTenantIsolation, asyncHandler(async (req: Request, res: Response) => {
    try {
      const target = await optOutTarget(req, res);
      if (!target) return;
      const userId = (req.user as any)?.id ?? null;
      const removed = await clearOptOut(target.tenantId, RULE_CONTENT, target.row.id);
      if (removed) auditLog(SecurityEvents.CONFIG_CHANGE, { userId, action: "inherited_rule_opted_in", ruleId: target.row.id, ruleName: target.row.name, inheritedFrom: target.ownerName, tenantId: target.tenantId }, req);
      res.json({ success: true, ruleId: target.row.id, optedOut: false, changed: removed });
    } catch (error: any) {
      log.error(`DELETE /correlation-rules/:id/opt-out failed: ${error?.message ?? String(error)}`, { stack: error?.stack });
      res.status(500).json({ error: "Failed to opt back in to the rule" });
    }
  }));

  // The owner's view. A child reading its inherited rule gets its own opt-out
  // (and nothing about siblings); anyone else, 404.
  // eslint-disable-next-line @typescript-eslint/no-misused-promises
  router.get("/correlation-rules/:id/opt-outs", isAuthenticated, enforceTenantIsolation, asyncHandler(async (req: Request, res: Response) => {
    try {
      const tenantId = requestTenantId(req);
      if (!tenantId) return res.status(400).json({ error: "Tenant context required" });
      const ruleId = String(req.params.id);
      const [own] = await db.select({ id: correlationRules.id, childMayDisable: correlationRules.childMayDisable, appliesToChildren: correlationRules.appliesToChildren })
        .from(correlationRules).where(and(eq(correlationRules.id, ruleId), eq(correlationRules.tenantId, tenantId))).limit(1);
      if (own) {
        const rows = await optOutsOfContent(RULE_CONTENT, ruleId);
        const names = await tenantNames(rows.map((r) => r.tenantId));
        res.set("Cache-Control", "no-store, private");
        return res.json({
          ruleId, appliesToChildren: own.appliesToChildren === true, childMayDisable: own.childMayDisable === true,
          // Recorded opt-outs are listed even while child_may_disable is off: the
          // owner should see what turning it on would honour.
          optOuts: rows.map((r) => ({ tenantId: r.tenantId, tenantName: names.get(r.tenantId) ?? r.tenantId, optedOutAt: r.optedOutAt, optedOutBy: r.optedOutBy, reason: r.reason })),
        });
      }
      const hit = await inheritedRuleFor(tenantId, ruleId);
      if (!hit) return res.status(404).json({ error: "Rule not found" });
      res.set("Cache-Control", "no-store, private");
      res.json({ ruleId, inheritedFrom: hit.ownerName, childMayDisable: hit.rule.row.childMayDisable === true, optedOut: hit.rule.optOut !== null, optOut: hit.rule.optOut });
    } catch (error: any) {
      log.error(`GET /correlation-rules/:id/opt-outs failed: ${error?.message ?? String(error)}`, { stack: error?.stack });
      res.status(500).json({ error: "Failed to read opt-outs" });
    }
  }));
}
