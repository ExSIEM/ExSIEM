/**
 * Attack replay API.
 *
 *   GET /api/offenses/:id/replay?days=14
 *
 * "Did this happen to anyone else?" — one offense, asked of every other tenant
 * the caller may read (server/attackReplay.ts). Read-only.
 *
 * The scope is the request's own: the aggregated set of a parent tenant
 * (X-Tenant-Scope: aggregated), or every tenant for the server's superadmin.
 * A request confined to one tenant has nobody else to ask and is answered 409
 * with how to ask; an offense outside the scope is 404, as any other tenant's
 * row is.
 */
import type { Express, Request, Response, NextFunction, RequestHandler } from "express";
import { isAuthenticated } from "./auth";
import { enforceTenantIsolation } from "./security";
import { createChildLogger } from "./logger";
import { scopeTenantIds, tenantScopeOf, tenantNamesFor } from "./tenantScope";
import { replayOffense, REPLAY_DEFAULT_DAYS } from "./attackReplay";

const log = createChildLogger("attack-replay");

function getReplay(req: Request, res: Response): void {
  const scope = scopeTenantIds(req);                       // null: every tenant (superadmin all-tenants view)
  if (scope && !tenantScopeOf(req)) {
    res.status(409).json({
      error: "replay_needs_more_than_one_tenant",
      message: "This request is confined to one tenant, so there is nobody else to ask. From a parent tenant, send X-Tenant-Scope: aggregated to ask the tenants below it.",
    });
    return;
  }
  const id = String(req.params.id ?? "");
  if (!/^[A-Za-z0-9-]{8,64}$/.test(id)) { res.status(400).json({ message: "Not an offense id" }); return; }
  const days = Number(req.query.days);
  replayOffense(id, scope, Number.isFinite(days) ? days : REPLAY_DEFAULT_DAYS)
    .then(async (out) => {
      if (!out) { res.status(404).json({ message: "Offense not found" }); return; }
      const names = await tenantNamesFor(out.tenants.map((t) => t.tenantId)).catch(() => new Map<string, string>());
      res.json({ ...out, tenants: out.tenants.map((t) => ({ ...t, tenantName: names.get(t.tenantId) })) });
    })
    .catch((err: any) => {
      log.error(`GET /offenses/:id/replay error: ${err?.message ?? String(err)}`, { stack: err?.stack });
      res.status(500).json({ message: "Internal server error" });
    });
}

const guard = (fn: (req: Request, res: Response, next: NextFunction) => unknown): RequestHandler =>
  (req, res, next) => { Promise.resolve(fn(req, res, next)).catch(next); };

export function registerAttackReplayRoutes(app: Express): void {
  app.get("/api/offenses/:id/replay", guard(isAuthenticated), guard(enforceTenantIsolation), getReplay);
}
