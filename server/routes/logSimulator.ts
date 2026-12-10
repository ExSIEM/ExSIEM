/**
 * Log Simulator routes — start, watch and stop a synthetic-log run from the GUI
 * (server/logSimulator.ts). Admin only: a run writes events into a tenant.
 */
import type { Express } from "express";
import { isAuthenticated } from "../auth";
import { effectiveRoleFor, requireAdmin } from "../rbac";
import { SecurityEvents, apiLimiter, auditLog, configTenantId, enforceTenantIsolation } from "../security";
import { createChildLogger } from "../logger";
import { asyncHandler } from "../lib/asyncHandler";
import {
  landingTenantId, parseSimConfig, simulatorCatalog, simulatorStatus, startSimulation, stopSimulation,
} from "../logSimulator";

const routeLog = createChildLogger("routes:log-simulator");

const isSuperadmin = (req: any) => effectiveRoleFor(req) === "superadmin";

export function registerLogSimulatorRoutes(app: Express): void {
  // enforceTenantIsolation is async; asyncHandler hands a rejection to next().
  // It keeps the guard's NAME so the route inventory records these routes as
  // tenant-isolated (the pattern configGitBackupRoutes.ts follows).
  const tenantIsolation = asyncHandler(enforceTenantIsolation);
  Object.defineProperty(tenantIsolation, "name", { value: "enforceTenantIsolation" });

  // What can be simulated, the limits, and the current or last run.
  app.get("/api/log-simulator", apiLimiter, isAuthenticated, requireAdmin, tenantIsolation, asyncHandler(async (req: any, res) => {
    try {
      const landing = await landingTenantId();
      const mine = configTenantId(req);
      res.json({
        ...simulatorCatalog(),
        ...simulatorStatus(),
        landingTenantId: landing,
        canRun: isSuperadmin(req) || mine === landing,
      });
    } catch (error: any) {
      routeLog.error(`Log simulator status failed: ${error?.message ?? String(error)}`);
      res.status(500).json({ error: "Failed to read the log simulator" });
    }
  }));

  app.post("/api/log-simulator/start", apiLimiter, isAuthenticated, requireAdmin, tenantIsolation, asyncHandler(async (req: any, res) => {
    try {
      const parsed = parseSimConfig(req.body);
      if (!parsed.ok) return res.status(400).json({ error: parsed.error });
      // The logs land wherever the syslog listener files an unmatched loopback
      // sender. An admin of another tenant may not write into that one.
      const landing = await landingTenantId();
      if (!isSuperadmin(req) && configTenantId(req) !== landing) {
        return res.status(403).json({ error: `Simulated logs arrive through syslog and are filed in the "${landing}" tenant. Only an admin of that tenant or a superadmin can start a run.` });
      }
      const userId = req.user?.id ?? req.user?.claims?.sub ?? null;
      const r = await startSimulation(parsed.config, { tenantId: landing, userId });
      if (!r.ok) return res.status(r.status).json({ error: r.error });
      auditLog(SecurityEvents.CONFIG_CHANGED, { action: "log_simulation_started", id: r.run.id, mode: parsed.config.mode, target: r.run.target }, req);
      res.status(202).json({ success: true, run: r.run });
    } catch (error: any) {
      routeLog.error(`Log simulator start failed: ${error?.message ?? String(error)}`);
      res.status(500).json({ error: "Failed to start the simulation" });
    }
  }));

  app.post("/api/log-simulator/stop", apiLimiter, isAuthenticated, requireAdmin, tenantIsolation, asyncHandler(async (req: any, res) => {
    const stopped = stopSimulation();
    if (stopped) auditLog(SecurityEvents.CONFIG_CHANGED, { action: "log_simulation_stopped" }, req);
    res.json({ success: true, stopped });
  }));
}
