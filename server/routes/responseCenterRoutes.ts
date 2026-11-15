/**
 * Routes behind the Response Center and the run view (server/soarResponseCenter.ts).
 * The two views are read-only, for analysts and up: the people who approve runs
 * could not open the playbook library (a content developer's page) to see what
 * they were approving. Approving, denying and stopping a RUN stay on the existing
 * PATCH /api/soar/executions/:id, with its separation-of-duties check.
 *
 * Also here: the protected-asset list and the decision on a containment that
 * was held because of it (server/soarProtectedAssets.ts).
 */
import type { Express, Request, Response } from "express";
import { isAuthenticated } from "../auth";
import { requireAdmin, requireAnalyst } from "../rbac";
import { apiLimiter, enforceTenantIsolation } from "../security";
import { asyncHandler } from "../lib/asyncHandler";
import { buildResponseCenter, buildRunDetail } from "../soarResponseCenter";
import { undoContainment } from "../containmentDispatch";
import { addProtectedAsset, decideHeldAction, listProtectedAssets, removeProtectedAsset } from "../soarProtectedAssets";

const userIdOf = (req: any): string | undefined => req.user?.claims?.sub || req.user?.id;

export function registerResponseCenterRoutes(app: Express): void {
  // `requireAnalyst` / `enforceTenantIsolation` are async middlewares that answer
  // or call next() themselves; the lint rule cannot see that (same note as
  // server/routes/soarPlaybookPropagation.ts).
  // eslint-disable-next-line @typescript-eslint/no-misused-promises
  app.get("/api/soar/response-center", apiLimiter, isAuthenticated, requireAnalyst, enforceTenantIsolation, asyncHandler(async (req: Request, res: Response) => {
    res.json(await buildResponseCenter((req as any).tenantId, userIdOf(req)));
  }));

  // eslint-disable-next-line @typescript-eslint/no-misused-promises
  app.get("/api/soar/executions/:id/detail", apiLimiter, isAuthenticated, requireAnalyst, enforceTenantIsolation, asyncHandler(async (req: Request, res: Response) => {
    const detail = await buildRunDetail(String(req.params.id), (req as any).tenantId, userIdOf(req));
    if (!detail) { res.status(404).json({ message: "Run not found" }); return; }
    res.json(detail);
  }));

  // ── Protected assets ──────────────────────────────────────────────────────
  // Analysts read the list (they need to know why an action was held); only an
  // administrator changes it, because removing an entry is what lets automation
  // act on that asset unattended.
  // eslint-disable-next-line @typescript-eslint/no-misused-promises
  app.get("/api/soar/protected-assets", apiLimiter, isAuthenticated, requireAnalyst, enforceTenantIsolation, asyncHandler(async (req: Request, res: Response) => {
    const tenantId = (req as any).tenantId as string | undefined;
    if (!tenantId) { res.status(400).json({ message: "Choose a tenant first — the protected list is kept per tenant." }); return; }
    res.json({ assets: await listProtectedAssets(tenantId) });
  }));

  // eslint-disable-next-line @typescript-eslint/no-misused-promises
  app.post("/api/soar/protected-assets", apiLimiter, isAuthenticated, requireAdmin, enforceTenantIsolation, asyncHandler(async (req: Request, res: Response) => {
    const tenantId = (req as any).tenantId as string | undefined;
    if (!tenantId) { res.status(400).json({ message: "Choose a tenant first — the protected list is kept per tenant." }); return; }
    const body = (req.body ?? {}) as { kind?: unknown; value?: unknown; note?: unknown };
    const out = await addProtectedAsset(tenantId, body, userIdOf(req) ?? null);
    if ("error" in out) { res.status(out.status).json({ message: out.error }); return; }
    res.status(201).json(out.asset);
  }));

  // eslint-disable-next-line @typescript-eslint/no-misused-promises
  app.delete("/api/soar/protected-assets/:id", apiLimiter, isAuthenticated, requireAdmin, enforceTenantIsolation, asyncHandler(async (req: Request, res: Response) => {
    const tenantId = (req as any).tenantId as string | undefined;
    if (!tenantId) { res.status(400).json({ message: "Choose a tenant first — the protected list is kept per tenant." }); return; }
    if (!(await removeProtectedAsset(tenantId, String(req.params.id)))) { res.status(404).json({ message: "Entry not found" }); return; }
    res.json({ removed: true });
  }));

  // ── Deciding a held action ────────────────────────────────────────────────
  // Approve runs that one containment, once; reject closes it. The person who
  // asked cannot approve (decideHeldAction), and the claim is atomic.
  // eslint-disable-next-line @typescript-eslint/no-misused-promises
  app.post("/api/soar/held-actions/:id/decide", apiLimiter, isAuthenticated, requireAnalyst, enforceTenantIsolation, asyncHandler(async (req: Request, res: Response) => {
    const tenantId = (req as any).tenantId as string | undefined;
    if (!tenantId) { res.status(400).json({ message: "Choose a tenant first." }); return; }
    const body = (req.body ?? {}) as { decision?: unknown; note?: unknown };
    if (body.decision !== "approve" && body.decision !== "reject") { res.status(400).json({ message: "decision must be approve or reject" }); return; }
    const out = await decideHeldAction({ tenantId, id: String(req.params.id), decision: body.decision, userId: userIdOf(req), note: body.note });
    if (!out.ok) { res.status(out.status).json({ message: out.message }); return; }
    res.json(out.action);
  }));

  // ── Undoing a containment ─────────────────────────────────────────────────
  // Reverses one isolate / block through whatever applied it; for a disabled
  // account (no reverse exists) `manual: true` records that a person re-enabled
  // it elsewhere. Analyst and up: the people who answer for the containment.
  // eslint-disable-next-line @typescript-eslint/no-misused-promises
  app.post("/api/soar/containments/:id/undo", apiLimiter, isAuthenticated, requireAnalyst, enforceTenantIsolation, asyncHandler(async (req: Request, res: Response) => {
    const tenantId = (req as any).tenantId as string | undefined;
    if (!tenantId) { res.status(400).json({ message: "Choose a tenant first." }); return; }
    const out = await undoContainment({ tenantId, id: String(req.params.id), userId: userIdOf(req), manual: (req.body ?? {}).manual === true });
    if (!out.ok) { res.status(out.status).json({ message: out.message }); return; }
    res.json({ record: out.record, detail: out.detail });
  }));
}
