/**
 * Autonomous Investigator — HTTP Routes
 *
 * Exposes the autonomous investigation engine. A single POST triggers a full
 * pipeline: context fetch → IOC enrichment → MITRE mapping → AI summary →
 * remediation steps → recommended playbooks. No human needed.
 */

import type { Express } from "express";
import { requireAnalyst } from "./rbac";
import { aiSearchLimiter } from "./security";
import {
  investigateAlert,
  investigateOffense,
  getInvestigationReport,
} from "./autonomousInvestigator";
import { createChildLogger } from "./logger";

const log = createChildLogger("investigator-routes");

// Active investigations (prevent duplicate runs for same id)
const _running = new Set<string>();

export function registerInvestigatorRoutes(
  app: Express,
  isAuthenticated: (...a: any[]) => any,
  enforceTenantIsolation: (...a: any[]) => any,
  apiLimiter: (...a: any[]) => any
): void {

  // POST /api/investigate/alert/:alertId
  // aiSearchLimiter (10/5min) in front of apiLimiter: each call runs a full LLM pipeline
  // ($$$ tokens). The per-id dedup set does not throttle distinct ids, so without the tight
  // limiter an analyst could burst ~500 LLM investigations/15min (matches /api/ai-analyst/investigate).
  app.post("/api/investigate/alert/:alertId", aiSearchLimiter, apiLimiter, isAuthenticated, requireAnalyst, enforceTenantIsolation, async (req: any, res) => {
    const { alertId } = req.params;
    const tenantId = (req as any).tenantId;
    if (_running.has(`alert:${tenantId}:${alertId}`)) {
      return res.status(409).json({ error: "Investigation already in progress for this alert" });
    }
    _running.add(`alert:${tenantId}:${alertId}`);
    try {
      log.info("Autonomous investigation triggered", { type: "alert", alertId, tenantId });
      const report = await investigateAlert(alertId, tenantId);
      res.json(report);
    } catch (err: any) {
      log.error(`Alert investigation failed for alert ${alertId}: ${err.message ?? String(err)}`, { stack: err.stack });
      res.status(500).json({ error: "Investigation failed" });
    } finally {
      _running.delete(`alert:${tenantId}:${alertId}`);
    }
  });

  // POST /api/investigate/offense/:offenseId  (aiSearchLimiter — same LLM-cost reason as above)
  app.post("/api/investigate/offense/:offenseId", aiSearchLimiter, apiLimiter, isAuthenticated, requireAnalyst, enforceTenantIsolation, async (req: any, res) => {
    const { offenseId } = req.params;
    const tenantId = (req as any).tenantId;
    if (_running.has(`offense:${tenantId}:${offenseId}`)) {
      return res.status(409).json({ error: "Investigation already in progress for this offense" });
    }
    _running.add(`offense:${tenantId}:${offenseId}`);
    try {
      log.info("Autonomous investigation triggered", { type: "offense", offenseId, tenantId });
      const report = await investigateOffense(offenseId, tenantId);
      res.json(report);
    } catch (err: any) {
      log.error(`Offense investigation failed for offense ${offenseId}: ${err.message ?? String(err)}`, { stack: err.stack });
      res.status(500).json({ error: "Investigation failed" });
    } finally {
      _running.delete(`offense:${tenantId}:${offenseId}`);
    }
  });

  // GET /api/investigate/report/:id — retrieve a cached report by ID
  app.get("/api/investigate/report/:id", apiLimiter, isAuthenticated, enforceTenantIsolation, async (req: any, res) => {
    try {
      const report = await getInvestigationReport(req.params.id);
      if (!report) return res.status(404).json({ error: "Report not found" });
      // Tenant isolation check
      if (report.tenantId !== (req as any).tenantId) return res.status(403).json({ error: "Forbidden" });
      res.json(report);
    } catch (err: any) {
      log.error(`GET /api/investigate/report/:id failed: ${err?.message ?? String(err)}`, { stack: err?.stack });
      res.status(500).json({ error: "Failed to retrieve report" });
    }
  });

  // GET /api/investigate/running — list in-progress investigations
  app.get("/api/investigate/running", apiLimiter, isAuthenticated, enforceTenantIsolation, async (req: any, res) => {
    // _running is a process-global set with tenant-qualified keys
    // (type:tenantId:id). Filter to the caller's tenant — dumping the whole set
    // leaked other tenants' live alert/offense IDs.
    const tenantId = (req as any).tenantId;
    const prefixes = [`alert:${tenantId}:`, `offense:${tenantId}:`];
    const running = [..._running].filter((k) => prefixes.some((p) => k.startsWith(p)));
    res.json({ running });
  });
}
