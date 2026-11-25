/**
 * Containment impact API.
 *
 *   GET /api/containment/impact?kind=user&target=<account>&days=30
 *   GET /api/containment/impact?kind=host&host=<name>&ip=<address>&days=30
 *
 * What the caller's tenant's logs show depending on an account or a host
 * (server/containmentImpact.ts). Read-only: it previews a containment, it does
 * not perform one.
 */
import type { Express, Request, Response, NextFunction, RequestHandler } from "express";
import { z } from "zod";
import { isAuthenticated } from "./auth";
import { enforceTenantIsolation } from "./security";
import { createChildLogger } from "./logger";
import { userImpact, hostImpact, IMPACT_DEFAULT_DAYS } from "./containmentImpact";

const log = createChildLogger("containment-impact");

const query = z.discriminatedUnion("kind", [
  z.object({ kind: z.literal("user"), target: z.string().trim().min(1).max(256), days: z.coerce.number().optional() }),
  z.object({
    kind: z.literal("host"),
    host: z.string().trim().min(1).max(256).optional(),
    ip: z.string().trim().regex(/^[0-9a-fA-F:.]{3,45}$/, "not an address").optional(),
    days: z.coerce.number().optional(),
  }).refine((v) => !!v.host || !!v.ip, { message: "give host, ip, or both" }),
]);

function getImpact(req: Request, res: Response): void {
  const parsed = query.safeParse(req.query);
  if (!parsed.success) {
    res.status(400).json({ message: "Validation error", errors: parsed.error.issues });
    return;
  }
  const tenantId = (req as any).tenantId as string;
  const q = parsed.data;
  const days = Number.isFinite(q.days) ? (q.days as number) : IMPACT_DEFAULT_DAYS;
  const work = q.kind === "user" ? userImpact(tenantId, q.target, days) : hostImpact(tenantId, { host: q.host, ip: q.ip }, days);
  work.then((out) => { res.json(out); }).catch((err: any) => {
    log.error(`GET /containment/impact error: ${err?.message ?? String(err)}`, { stack: err?.stack });
    res.status(500).json({ message: "Internal server error" });
  });
}

const guard = (fn: (req: Request, res: Response, next: NextFunction) => unknown): RequestHandler =>
  (req, res, next) => { Promise.resolve(fn(req, res, next)).catch(next); };

export function registerContainmentImpactRoutes(app: Express): void {
  app.get("/api/containment/impact", guard(isAuthenticated), guard(enforceTenantIsolation), getImpact);
}
