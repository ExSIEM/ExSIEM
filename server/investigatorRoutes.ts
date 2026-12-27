/**
 * Autonomous Investigator — HTTP Routes
 *
 * Exposes the autonomous investigation engine. A single POST triggers a full
 * pipeline: context fetch → IOC enrichment → MITRE mapping → AI summary →
 * remediation steps → recommended playbooks. No human needed.
 *
 * #StumpIndustriesLLC;)
 */

import { ownedRowExists } from "./lib/requestInputGuard";
import type { Express } from "express";
import { requireAnalyst } from "./rbac";
import { aiSearchLimiter } from "./security";
import {
  investigateAlert,
  investigateOffense,
  getInvestigationReport,
  getRunningInvestigations,
  investigationInFlight,
} from "./autonomousInvestigator";
import { autoInvestigationStats, autoInvestigateScope, maxPerHour } from "./autoInvestigationTrigger";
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
    // An investigation of an alert that does not exist was started and stored as "failed".
    if (!(await ownedRowExists("alerts", alertId, tenantId).catch(() => true))) return res.status(404).json({ error: "Alert not found" });
    // Cluster-wide, not per-process: `_running` alone only saw this worker, so
    // the same alert could be investigated concurrently on every worker — each
    // burning a full LLM pipeline. The DB check is authoritative; the local Set
    // is kept as a cheap first gate and for the same-worker race.
    if (_running.has(`alert:${tenantId}:${alertId}`) ||
        await investigationInFlight(tenantId, "alert", alertId).catch(() => false)) {
      return res.status(409).json({ error: "Investigation already in progress for this alert" });
    }
    _running.add(`alert:${tenantId}:${alertId}`);
    try {
      log.info("Autonomous investigation triggered", { type: "alert", alertId, tenantId });
      const report = await investigateAlert(alertId, tenantId, req.user?.id ?? req.user?.claims?.sub ?? null);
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
    if (!(await ownedRowExists("offenses", req.params.offenseId, tenantId).catch(() => true))) return res.status(404).json({ error: "Offense not found" });
    if (_running.has(`offense:${tenantId}:${offenseId}`) ||
        await investigationInFlight(tenantId, "offense", offenseId).catch(() => false)) {
      return res.status(409).json({ error: "Investigation already in progress for this offense" });
    }
    _running.add(`offense:${tenantId}:${offenseId}`);
    try {
      log.info("Autonomous investigation triggered", { type: "offense", offenseId, tenantId });
      const report = await investigateOffense(offenseId, tenantId, req.user?.id ?? req.user?.claims?.sub ?? null);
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
      const tenantId = (req as any).tenantId;
      const report = await getInvestigationReport(req.params.id, tenantId);
      if (!report) return res.status(404).json({ error: "Report not found" });
      // Belt-and-braces: the query above is already tenant-scoped.
      if (report.tenantId !== tenantId) return res.status(403).json({ error: "Forbidden" });
      res.json(report);
    } catch (err: any) {
      log.error(`GET /api/investigate/report/:id failed: ${err?.message ?? String(err)}`, { stack: err?.stack });
      res.status(500).json({ error: "Failed to retrieve report" });
    }
  });

  // GET /api/investigate/running — list in-progress investigations
  app.get("/api/investigate/running", apiLimiter, isAuthenticated, enforceTenantIsolation, async (req: any, res) => {
    // Read the CLUSTER-wide set from the DB. This used to filter the local
    // process's `_running` Set, so it reported roughly 1/N of what was actually
    // running — an analyst saw an empty list while investigations were in flight
    // on other workers. Still tenant-scoped (dumping everything leaked other
    // tenants' live alert/offense ids).
    const tenantId = (req as any).tenantId;
    try {
      const inflight = await getRunningInvestigations(tenantId);
      // Keep the historical `running` key (array of type:tenant:id strings) so
      // existing clients keep working, and add the richer form alongside it.
      const running = inflight.map((r) => `${r.triggeredBy}:${tenantId}:${r.triggerId}`);
      res.json({ running, investigations: inflight });
    } catch (err: any) {
      log.error(`GET /api/investigate/running failed: ${err?.message ?? String(err)}`, { stack: err?.stack });
      res.status(500).json({ error: "Failed to list running investigations" });
    }
  });

  // GET /api/investigate/auto-status — what the automatic trigger is doing.
  //
  // This endpoint is the reason the counters exist. Auto-investigation declines
  // to run for several legitimate reasons — over budget, rate cap reached, no
  // model assigned, already investigated — and every one of them looks
  // identical from the console: an offense with no report attached. Without a
  // readable breakdown an operator cannot tell "the cap did its job during a
  // burst" from "the investigator is broken", and a silent cap reads as
  // "nothing needed doing".
  app.get("/api/investigate/auto-status", apiLimiter, isAuthenticated, enforceTenantIsolation, async (_req: any, res) => {
    try {
      const s = autoInvestigationStats();
      res.json({
        scope: autoInvestigateScope(),
        maxPerHour: maxPerHour(),
        ...s,
        // Counters are PER WORKER, and saying so matters: in a cluster these are
        // this process's share, not the deployment total. Presenting a fraction
        // as a total is the kind of quiet misreport this platform keeps removing.
        scopeNote: "counters are per worker process, not cluster-wide totals",
        configuredBy: {
          scope: "AI_AUTO_INVESTIGATE (off | ai-platform | all)",
          minSeverity: "AI_AUTO_INVESTIGATE_MIN_SEVERITY",
          rateCap: "AI_AUTO_INVESTIGATE_MAX_PER_HOUR",
        },
      });
    } catch (err: any) {
      log.error(`GET /api/investigate/auto-status failed: ${err?.message ?? String(err)}`, { stack: err?.stack });
      res.status(500).json({ error: "Failed to read auto-investigation status" });
    }
  });
}
