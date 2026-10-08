/**
 * Suppression rules: edit and delete.
 *
 * WHAT WAS WRONG. A suppression rule could be created and deleted and nothing
 * else: no route could extend or shorten its expiry, or disable it without
 * destroying it. The page could not say when one would lapse (its badge read
 * isActive alone, so an expired rule showed green "Active"), who created it, or
 * when it last fired. Every rule tuned from a case or an offense was created
 * permanent (TuneDialog hard-coded suppressDurationMinutes: 0).
 *
 * Registered on the /api/siem router by productionSiem.ts at the point the
 * inline DELETE route used to be declared, so the route order the inventory
 * records is unchanged.
 *
 *   PATCH  /suppression-rules/:id  — { expiresAt: ISO | null, isActive, name, description, reason }
 *   DELETE /suppression-rules/:id
 */
import type { Router, Request, Response } from "express";
import { z } from "zod";
import { isAuthenticated } from "../auth";
import { requireContentDev } from "../rbac";
import { enforceTenantIsolation, auditLog, SecurityEvents } from "../security";
import { asyncHandler } from "../lib/asyncHandler";
import { createChildLogger } from "../logger";
import { updateSuppressionRule, deleteSuppressionRule } from "../suppressionEngine";

const log = createChildLogger("suppression-routes");

const MAX_EXPIRY_MS = 366 * 24 * 60 * 60 * 1000;

const patchSchema = z.object({
  /** An ISO instant in the future, or null for "never expires". */
  expiresAt: z.string().datetime({ offset: true }).nullable().optional(),
  isActive: z.boolean().optional(),
  name: z.string().min(1).max(255).optional(),
  description: z.string().max(2000).optional(),
  reason: z.string().max(2000).optional(),
}).strict();

export function registerSuppressionRuleRoutes(router: Router): void {
  // `enforceTenantIsolation` is an async middleware that answers or calls next()
  // itself; the lint rule cannot see that (same note as server/tuningRoutes.ts).
  // eslint-disable-next-line @typescript-eslint/no-misused-promises
  router.patch("/suppression-rules/:id", isAuthenticated, requireContentDev, enforceTenantIsolation, asyncHandler(async (req: Request, res: Response) => {
    const tenantId = (req as any).tenantId;
    const userId = (req.user as any)?.id;
    const parsed = patchSchema.safeParse(req.body);
    if (!parsed.success) return res.status(400).json({ error: "Validation failed", details: parsed.error.errors });
    const body = parsed.data;
    if (Object.keys(body).length === 0) return res.status(400).json({ error: "Nothing to change: send expiresAt, isActive, name, description or reason" });
    let expiresAt: Date | null | undefined;
    if (body.expiresAt !== undefined) {
      if (body.expiresAt === null) expiresAt = null;
      else {
        const d = new Date(body.expiresAt);
        if (isNaN(d.getTime())) return res.status(400).json({ error: "expiresAt must be an ISO-8601 instant" });
        if (d.getTime() <= Date.now()) return res.status(400).json({ error: "expiresAt must be in the future (to end a suppression now, set isActive: false)" });
        if (d.getTime() - Date.now() > MAX_EXPIRY_MS) return res.status(400).json({ error: "expiresAt may be at most one year out" });
        expiresAt = d;
      }
    }
    try {
      const updated = await updateSuppressionRule(req.params.id, tenantId, {
        expiresAt, isActive: body.isActive, name: body.name, description: body.description, reason: body.reason,
      });
      if (!updated) return res.status(404).json({ error: "Suppression rule not found" });
      auditLog(SecurityEvents.CONFIG_CHANGE, { userId, action: "suppression_rule_updated", ruleId: req.params.id, tenantId, changes: Object.keys(body) });
      res.json(updated);
    } catch (err: any) {
      log.error(`Update suppression rule error: ${err?.message ?? String(err)}`, { stack: err?.stack });
      res.status(500).json({ error: "Failed to update suppression rule" });
    }
  }));

  // eslint-disable-next-line @typescript-eslint/no-misused-promises
  router.delete("/suppression-rules/:id", isAuthenticated, requireContentDev, enforceTenantIsolation, asyncHandler(async (req: Request, res: Response) => {
    try {
      const tenantId = (req as any).tenantId;
      await deleteSuppressionRule(req.params.id, tenantId);
      res.status(204).send();
    } catch (err: any) {
      log.error(`Delete suppression rule error: ${err?.message ?? String(err)}`, { stack: err?.stack });
      res.status(500).json({ error: "Failed to delete suppression rule" });
    }
  }));
}
