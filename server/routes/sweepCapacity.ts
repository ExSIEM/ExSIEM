/**
 * GET /api/logs/sweep-capacity — how many tenants one Log Search sweep may
 * name on this deployment, and why.
 *
 * The sweep's tenant limit scales with the deployment (20 per data node — see
 * server/lib/sweepRunner.ts), so the page's tenant picker cannot hard-code it:
 * it reads the same number POST /api/logs/ai-search enforces, with the same
 * one-line explanation ("20 per data node × 2: this server + 1 database
 * node"), and stops at it instead of letting the server refuse the sweep.
 *
 * Readable by exactly the callers who may sweep — a superadmin, or an analyst
 * whose tenant grants cover more than their home tenant — because the
 * breakdown counts the platform's data nodes, which is a fact about the
 * deployment, not about any one customer's tenant. API keys are refused, as
 * they are for the sweep itself.
 *
 * A bounded module: the route layer only registers it.
 *
 * #StumpIndustriesLLC;)
 */
import type { Express } from "express";
import { isAuthenticated } from "../auth";
import { requireAnalyst } from "../rbac";
import { apiLimiter, enforceTenantIsolation } from "../security";
import { asyncHandler } from "../lib/asyncHandler";
import { getSweepCapacity } from "../lib/sweepRunner";

/**
 * enforceTenantIsolation is async; passed bare it trips no-misused-promises
 * (Express 4 cannot await a middleware). Wrapped so a rejection reaches next(),
 * and named so the route inventory still shows which guard it is — the same
 * shape as server/routes/socCommandCenter.ts.
 */
const tenantIsolation = asyncHandler(enforceTenantIsolation);
Object.defineProperty(tenantIsolation, "name", { value: "enforceTenantIsolation" });

export function registerSweepCapacityRoutes(app: Express): void {
  app.get("/api/logs/sweep-capacity", isAuthenticated, apiLimiter, requireAnalyst, tenantIsolation, asyncHandler(async (req: any, res) => {
    if (!req.isSuperAdmin) {
      if (req.authMethod === "api_key") {
        return res.status(403).json({ message: "Cross-tenant search scope is not available to API keys" });
      }
      const { getGrantedTenantIds } = await import("../tenantGrants");
      const callerId = req.user?.id ?? req.user?.claims?.sub;
      const allowed = new Set<string>(await getGrantedTenantIds(callerId).catch(() => new Set<string>()));
      const home = req.homeTenantId ?? req.tenantId;
      if (home) allowed.add(home);
      if (allowed.size <= 1) {
        return res.status(403).json({ message: "Cross-tenant search scope requires superadmin or tenant grants" });
      }
    }
    res.set("Cache-Control", "no-store, private");
    res.json(await getSweepCapacity());
  }));
}
