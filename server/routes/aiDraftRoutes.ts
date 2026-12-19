/**
 * POST /api/ai/drafts/:kind — a description in, a draft for that kind's form out.
 *
 * Nothing is stored: the draft goes back to the page, which puts it in its own
 * form, and the page's Save does the saving through its own route and checks.
 * So the role needed here is the role that kind's Save needs — a person who
 * could not save a pipeline rule cannot have one drafted either.
 */
import type { Express, Request, Response } from "express";
import { asyncHandler } from "../lib/asyncHandler";
import { isAuthenticated } from "../auth";
import { requireAnalyst, requireContentDev } from "../rbac";
import { aiSearchLimiter, apiLimiter, enforceTenantIsolation, requestTenantId } from "../security";
import { createChildLogger } from "../logger";
import { generateDraft, NoModelError, type DraftKind } from "../aiDrafts";

const log = createChildLogger("routes:ai-drafts");
/** Reports and saved searches are saved by analysts; every rule kind by content developers. */
export const ANALYST_DRAFT_KINDS: readonly DraftKind[] = ["scheduled_report", "saved_search"];

/** The one handler, for a kind. */
function draftHandler(kind: DraftKind) {
  return asyncHandler(async (request: Request, res: Response) => {
    const req = request as any;
    // The caller's own tenant, also in a superadmin's all-tenants view (where req.tenantId is deliberately null).
    const tenantId = requestTenantId(req);
    if (!tenantId) return res.status(400).json({ message: "Tenant context required" });
    const description = typeof req.body?.description === "string" ? req.body.description.trim() : "";
    if (description.length < 10) return res.status(400).json({ message: "Describe what you want in a sentence or two (at least 10 characters)." });
    if (description.length > 4000) return res.status(400).json({ message: "That description is too long (4,000 characters at most)." });
    try {
      res.json(await generateDraft(kind, description, { tenantId, userId: req.user?.id ?? req.user?.claims?.sub ?? null }));
    } catch (e: any) {
      if (e instanceof NoModelError) return res.status(424).json({ message: e.message, noModel: true }); // not 5xx: those bodies are replaced with a generic one, and the reason is the point
      log.error(`draft ${kind} failed: ${e?.message ?? String(e)}`, { stack: e?.stack });
      res.status(500).json({ message: "The draft could not be written. Try again." });
    }
  });
}

// One line per kind, each path written out: the route scans (the API
// reference, the route inventory) read paths from source, and a path built in
// a loop is a route they cannot see.
export function registerAiDraftRoutes(app: Express): void {
  // The isolation middleware is async; wrapped so a rejection reaches Express, and
  // named as itself for the route inventory (the pattern of routes/contentPackRoutes.ts).
  const tenantIsolation = asyncHandler(enforceTenantIsolation);
  Object.defineProperty(tenantIsolation, "name", { value: "enforceTenantIsolation" });
  app.post("/api/ai/drafts/detection_rule", aiSearchLimiter, apiLimiter, isAuthenticated, requireContentDev, tenantIsolation, draftHandler("detection_rule"));
  app.post("/api/ai/drafts/suppression_rule", aiSearchLimiter, apiLimiter, isAuthenticated, requireContentDev, tenantIsolation, draftHandler("suppression_rule"));
  app.post("/api/ai/drafts/sigma_rule", aiSearchLimiter, apiLimiter, isAuthenticated, requireContentDev, tenantIsolation, draftHandler("sigma_rule"));
  app.post("/api/ai/drafts/threat_rule", aiSearchLimiter, apiLimiter, isAuthenticated, requireContentDev, tenantIsolation, draftHandler("threat_rule"));
  app.post("/api/ai/drafts/pipeline_rule", aiSearchLimiter, apiLimiter, isAuthenticated, requireContentDev, tenantIsolation, draftHandler("pipeline_rule"));
  app.post("/api/ai/drafts/agent_detection_rule", aiSearchLimiter, apiLimiter, isAuthenticated, requireContentDev, tenantIsolation, draftHandler("agent_detection_rule"));
  app.post("/api/ai/drafts/scheduled_report", aiSearchLimiter, apiLimiter, isAuthenticated, requireAnalyst, tenantIsolation, draftHandler("scheduled_report"));
  app.post("/api/ai/drafts/saved_search", aiSearchLimiter, apiLimiter, isAuthenticated, requireAnalyst, tenantIsolation, draftHandler("saved_search"));
}
