/**
 * The fleet's capacity, node by node (server/growthFleet.ts).
 *
 *   GET /api/maintenance-alerts/capacity-fleet   every node's newest hour, what each needs, and what the fleet should do
 *
 * Platform-level, like the maintenance alerts it sits beside: one answer for
 * the deployment, for an admin. It names nodes (hostnames or EXSIEM_NODE_NAME)
 * and their load — nothing of any tenant's.
 */
import type { Express, Request, Response } from "express";
import { isAuthenticated } from "../auth";
import { requireAdmin } from "../rbac";
import { apiLimiter, enforceTenantIsolation } from "../security";
import { asyncHandler } from "../lib/asyncHandler";
import { readFleet } from "../growthFleet";

export function registerCapacityFleetRoutes(app: Express): void {
  // The request is tied to the caller's own tenant like every other; what it
  // returns is the deployment's (the pattern of routes/contentPackRoutes.ts).
  const tenantIsolation = asyncHandler(enforceTenantIsolation);
  Object.defineProperty(tenantIsolation, "name", { value: "enforceTenantIsolation" });
  app.get("/api/maintenance-alerts/capacity-fleet", apiLimiter, isAuthenticated, requireAdmin, tenantIsolation, asyncHandler(async (_req: Request, res: Response) => {
    const fleet = await readFleet();
    if (!fleet) return res.status(503).json({ error: "The nodes' capacity figures could not be read" });
    res.set("Cache-Control", "no-store, private");
    res.json({
      generatedAt: fleet.generatedAt,
      advice: fleet.advice,
      trends: fleet.trends,
      nodes: fleet.nodes.map((n) => ({
        node: n.node, hour: n.hour, workers: n.workers, cores: n.cores, busyPct: n.busyPct, busyAvgPct: n.busyAvgPct, heapPct: n.heapPct,
        rssMb: n.rssMb, memLimitMb: n.memLimitMb, laggingPct: n.laggingPct, needs: n.needs,
      })),
    });
  }));
}
