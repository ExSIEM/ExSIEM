/**
 * Routes behind the Response Center and the run view (server/soarResponseCenter.ts).
 * Read-only, for analysts and up: the people who approve runs could not open
 * the playbook library (a content developer's page) to see what they were
 * approving. Approving, denying and stopping stay on the existing
 * PATCH /api/soar/executions/:id, with its separation-of-duties check.
 */
import type { Express, Request, Response } from "express";
import { isAuthenticated } from "../auth";
import { requireAnalyst } from "../rbac";
import { apiLimiter, enforceTenantIsolation } from "../security";
import { asyncHandler } from "../lib/asyncHandler";
import { buildResponseCenter, buildRunDetail } from "../soarResponseCenter";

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
}
