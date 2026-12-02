/**
 * Detection as code over HTTP (server/detectionSync.ts).
 *
 *   POST /api/siem/detections/plan   — what a sync from these files would do, with
 *                                       every rule's test lines run; changes nothing
 *   POST /api/siem/detections/apply  — do it, or nothing while anything fails
 *
 * Body: { source: "github.com/acme/detections", files: [{ path, yaml }],
 *         enableNew?: boolean, retire?: boolean }
 *
 * Content-developer and up, and an API key with manage:rules, which is how a CI
 * job in the rules repository calls it (tools/exsiem-detections.mjs).
 */
import type { Router, Request, Response } from "express";
import { isAuthenticated } from "../auth";
import { requireContentDev } from "../rbac";
import { enforceTenantIsolation, configTenantId, auditLog, SecurityEvents } from "../security";
import { asyncHandler } from "../lib/asyncHandler";
import { CacheService } from "../cacheService";
import { actorFromRequest } from "../ruleVersioning";
import { validateSyncInput, planDetectionSync, applyDetectionSync } from "../detectionSync";

export function registerDetectionSyncRoutes(router: Router): void {
  // `enforceTenantIsolation` is an async middleware that answers or calls next()
  // itself; the lint rule cannot see that (same note as ruleEvaluationRoutes.ts).
  // eslint-disable-next-line @typescript-eslint/no-misused-promises
  router.post("/detections/plan", isAuthenticated, requireContentDev, enforceTenantIsolation, asyncHandler(async (req: Request, res: Response) => {
    const tenantId = configTenantId(req);
    if (!tenantId) return res.status(400).json({ error: "Tenant context required" });
    const { input, error } = validateSyncInput(req.body);
    if (!input) return res.status(400).json({ error });
    const { desired: _d, live: _l, ...plan } = await planDetectionSync(tenantId, input);
    res.json(plan);
  }));

  // eslint-disable-next-line @typescript-eslint/no-misused-promises
  router.post("/detections/apply", isAuthenticated, requireContentDev, enforceTenantIsolation, asyncHandler(async (req: Request, res: Response) => {
    const tenantId = configTenantId(req);
    if (!tenantId) return res.status(400).json({ error: "Tenant context required" });
    const { input, error } = validateSyncInput(req.body);
    if (!input) return res.status(400).json({ error });
    const result = await applyDetectionSync(tenantId, input, actorFromRequest(req));
    if (!result.applied) return res.status(422).json(result);
    const s = result.plan.summary;
    auditLog(SecurityEvents.CONFIG_CHANGE, {
      action: "detection_sync_applied", tenantId, source: input.source,
      created: s.create, updated: s.update, retired: s.retire, unchanged: s.unchanged,
    }, req);
    if (s.create + s.update + s.retire > 0) CacheService.getInstance().deletePattern("query", `^corrules:${tenantId}:`);
    res.json(result);
  }));
}
