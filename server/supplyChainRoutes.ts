// INTEGRATION REQUIRED - Add to server/index.ts:
// import { registerSupplyChainRoutes } from "./supplyChainRoutes";
// registerSupplyChainRoutes(app);

import type { Express, Request, Response } from "express";
import { sql, and, eq, desc } from "drizzle-orm";
import { db } from "./db";
import { isAuthenticated } from "./auth";
import { tenants } from "@shared/schema";
import { requireAdmin } from "./rbac";
import { apiLimiter, enforceTenantIsolation } from "./security";
import {
  scanForSupplyChainRisks,
  getSupplyChainRisks,
  supplyChainRisks,
  supplyChainAllowlist,
  ensureTablesExist,
} from "./supplyChainMonitor";
import { createChildLogger } from "./logger";

const log = createChildLogger("supply-chain-routes");

// In-flight guard for the manual scan. scanForSupplyChainRisks runs synchronously
// over up to 5000 logs × 7 detectors + multiple DB writes; the background cycle
// has its own reentrancy guard, but the manual route called it directly with none,
// so parallel POST /scan calls stacked concurrent full scans (CPU/DB exhaustion)
// and produced duplicate risks (dedup is a non-atomic pre-insert SELECT). Bound
// one manual scan per tenant at a time.
const scanInFlight = new Set<string>();

// ── Helpers ───────────────────────────────────────────────────────────────────

function getTenantId(req: Request): string {
  // enforceTenantIsolation sets (req as any).tenantId (null for superadmin)
  const mid = (req as any).tenantId;
  if (mid !== undefined) return mid ?? "";
  const user = (req as any).user as { tenantId?: string } | undefined;
  return user?.tenantId ?? "";
}

// ── Route Registration ────────────────────────────────────────────────────────

export function registerSupplyChainRoutes(app: Express): void {

  // Create the feature tables now, at boot (registration runs before listen on
  // every worker). These tables are defined in supplyChainMonitor.ts, not in
  // shared/schema.ts, so drizzle-kit push doesn't create them; previously they
  // only appeared when the staggered, leader-only monitor started ~40s after
  // boot, so these endpoints 500'd until then (and forever on a non-leader).
  ensureTablesExist().catch((e) => log.warn(`supply-chain table init failed: ${e?.message ?? String(e)}`));

  /**
   * GET /api/supply-chain/risks
   * List supply chain risks with optional filters.
   * Query params: status, severity, riskType, limit
   */
  app.get(["/api/supply-chain/risks", "/api/supply-chain/vendors"], apiLimiter, isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
    try {
      const tenantId = getTenantId(req);
      const { status, severity, riskType, limit } = req.query as Record<string, string>;

      const risks = await getSupplyChainRisks(tenantId, {
        status: status || undefined,
        severity: severity || undefined,
        riskType: riskType || undefined,
        limit: limit ? Math.max(1, Math.min(parseInt(limit, 10) || 100, 1000)) : 100,
      });

      res.json(risks);
    } catch (err: any) {
      log.error(`GET /api/supply-chain/risks error: ${err?.message ?? String(err)}`, { stack: err?.stack });
      res.status(500).json({ message: "Failed to fetch supply chain risks" });
    }
  });

  /**
   * GET /api/supply-chain/stats
   * Summary statistics for the supply chain dashboard.
   */
  app.get("/api/supply-chain/stats", apiLimiter, isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
    try {
      const tenantId = getTenantId(req);

      const stats = await db.execute(sql`
        SELECT
          COUNT(*) FILTER (WHERE status = 'active')                          AS active_risks,
          COUNT(*) FILTER (WHERE status = 'active' AND severity = 'critical') AS critical_risks,
          COUNT(*) FILTER (WHERE status = 'active' AND severity = 'high')     AS high_risks,
          COUNT(*) FILTER (WHERE status = 'active' AND severity = 'medium')   AS medium_risks,
          COUNT(*) FILTER (WHERE status = 'active' AND severity = 'low')      AS low_risks,
          COUNT(*) FILTER (WHERE status = 'investigating')                    AS investigating,
          COUNT(*) FILTER (WHERE status = 'resolved')                         AS resolved,
          COUNT(*) FILTER (WHERE status = 'false_positive')                   AS false_positives,
          COUNT(DISTINCT affected_component) FILTER (WHERE status = 'active') AS components_affected
        FROM supply_chain_risks
        WHERE tenant_id = ${tenantId}
      `);

      const riskTypeBreakdown = await db.execute(sql`
        SELECT risk_type, COUNT(*) AS count
        FROM supply_chain_risks
        WHERE tenant_id = ${tenantId} AND status IN ('active', 'investigating')
        GROUP BY risk_type
        ORDER BY count DESC
      `);

      // Last scan info
      const lastScan = await db.execute(sql`
        SELECT scanned_at, logs_analyzed, risks_found, scan_duration_ms
        FROM supply_chain_scans
        WHERE tenant_id = ${tenantId}
        ORDER BY scanned_at DESC
        LIMIT 1
      `);

      const row = (stats.rows?.[0] ?? {}) as Record<string, any>;

      res.json({
        activeRisks: parseInt(row.active_risks ?? "0", 10),
        criticalRisks: parseInt(row.critical_risks ?? "0", 10),
        highRisks: parseInt(row.high_risks ?? "0", 10),
        mediumRisks: parseInt(row.medium_risks ?? "0", 10),
        lowRisks: parseInt(row.low_risks ?? "0", 10),
        investigating: parseInt(row.investigating ?? "0", 10),
        resolved: parseInt(row.resolved ?? "0", 10),
        falsePositives: parseInt(row.false_positives ?? "0", 10),
        componentsAffected: parseInt(row.components_affected ?? "0", 10),
        riskTypeBreakdown: (riskTypeBreakdown.rows ?? []).map((r: any) => ({
          riskType: r.risk_type,
          count: parseInt(r.count, 10),
        })),
        lastScan: lastScan.rows?.[0] ?? null,
      });
    } catch (err: any) {
      log.error(`GET /api/supply-chain/stats error: ${err?.message ?? String(err)}`, { stack: err?.stack });
      res.status(500).json({ message: "Failed to fetch supply chain stats" });
    }
  });

  /**
   * PATCH /api/supply-chain/risks/:id
   * Update the status (or other fields) of a risk.
   * Body: { status, notes }
   */
  // Single-item GET (API_GAPS backlog closure). Tenant-scoped SELECT, matching
  // the list route's auth; a cross-tenant id returns 404.
  app.get("/api/supply-chain/risks/:id", apiLimiter, isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
    try {
      const tenantId = getTenantId(req);
      const result = await db.execute(
        sql`SELECT * FROM supply_chain_risks WHERE id = ${req.params.id} AND tenant_id = ${tenantId} LIMIT 1`
      );
      const rows = ((result as any).rows ?? result) as any[];
      if (!rows.length) return res.status(404).json({ message: "Risk not found" });
      res.json(rows[0]);
    } catch (err: any) {
      log.error(`GET /api/supply-chain/risks/:id error: ${err?.message ?? String(err)}`, { stack: err?.stack });
      res.status(500).json({ message: "Failed to fetch risk" });
    }
  });

  app.patch("/api/supply-chain/risks/:id", apiLimiter, isAuthenticated, requireAdmin, enforceTenantIsolation, async (req: Request, res: Response) => {
    try {
      const tenantId = getTenantId(req);
      const { id } = req.params;
      const { status } = req.body as { status?: string };

      const validStatuses = ["active", "investigating", "resolved", "false_positive"];
      if (status && !validStatuses.includes(status)) {
        return res.status(400).json({ message: "Invalid status value" });
      }

      const resolvedAt = status === "resolved" || status === "false_positive" ? "NOW()" : null;

      await db.execute(sql`
        UPDATE supply_chain_risks
        SET
          status     = COALESCE(${status ?? null}, status),
          resolved_at = CASE WHEN ${status ?? null} IN ('resolved', 'false_positive') THEN NOW() ELSE resolved_at END,
          updated_at = NOW()
        WHERE id = ${id} AND tenant_id = ${tenantId}
      `);

      const updated = await db.execute(sql`
        SELECT * FROM supply_chain_risks WHERE id = ${id} AND tenant_id = ${tenantId}
      `);

      if (!updated.rows?.length) {
        return res.status(404).json({ message: "Risk not found" });
      }

      res.json(updated.rows[0]);
    } catch (err: any) {
      log.error(`PATCH /api/supply-chain/risks/:id error: ${err?.message ?? String(err)}`, { stack: err?.stack });
      res.status(500).json({ message: "Failed to update risk" });
    }
  });

  /**
   * POST /api/supply-chain/scan
   * Trigger an immediate manual scan for the tenant.
   */
  app.post("/api/supply-chain/scan", apiLimiter, isAuthenticated, requireAdmin, enforceTenantIsolation, async (req: Request, res: Response) => {
    try {
      const userRole = (req as any).user?.role;
      if (!["admin", "superadmin"].includes(userRole)) return res.status(403).json({ message: "Admin access required" });
      const tenantId = getTenantId(req);
      if (scanInFlight.has(tenantId)) {
        return res.status(429).json({ message: "A supply-chain scan is already running for this tenant; try again shortly." });
      }
      log.info(`Manual supply chain scan triggered`, { tenantId });

      scanInFlight.add(tenantId);
      let result;
      try {
        result = await scanForSupplyChainRisks(tenantId);
      } finally {
        scanInFlight.delete(tenantId);
      }

      res.json({
        message: "Scan complete",
        risksFound: result.risksFound,
        logsAnalyzed: result.logsAnalyzed,
        durationMs: result.durationMs,
        scannedAt: new Date().toISOString(),
      });
    } catch (err: any) {
      log.error(`POST /api/supply-chain/scan error: ${err?.message ?? String(err)}`, { stack: err?.stack });
      res.status(500).json({ message: "Supply chain scan failed" });
    }
  });

  /**
   * GET /api/supply-chain/allowlist
   * Get the list of trusted/allowed package sources for this tenant.
   */
  app.get("/api/supply-chain/allowlist", apiLimiter, isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
    try {
      const tenantId = getTenantId(req);

      const entries = await db.execute(sql`
        SELECT id, hostname, description, added_by, created_at
        FROM supply_chain_allowlist
        WHERE tenant_id = ${tenantId}
        ORDER BY created_at DESC
      `);

      // Also include built-in safe registries so the UI can display them
      const builtIns = [
        "registry.npmjs.org", "pypi.org", "rubygems.org", "crates.io",
        "nuget.org", "pkg.go.dev", "maven.org", "repo.maven.apache.org",
        "central.maven.org", "github.com", "gitlab.com",
      ];

      res.json({
        builtIn: builtIns,
        custom: entries.rows ?? [],
      });
    } catch (err: any) {
      log.error(`GET /api/supply-chain/allowlist error: ${err?.message ?? String(err)}`, { stack: err?.stack });
      res.status(500).json({ message: "Failed to fetch allowlist" });
    }
  });

  /**
   * POST /api/supply-chain/allowlist
   * Add a trusted package source to the tenant's allowlist.
   * Body: { hostname, description }
   */
  app.post("/api/supply-chain/allowlist", apiLimiter, isAuthenticated, requireAdmin, enforceTenantIsolation, async (req: Request, res: Response) => {
    try {
      const userRole = (req as any).user?.role;
      if (!["admin", "superadmin"].includes(userRole)) return res.status(403).json({ message: "Admin access required" });
      const tenantId = getTenantId(req);
      const user = (req as any).user as { id?: string } | undefined;
      const { hostname, description } = req.body as { hostname?: string; description?: string };

      if (!hostname || typeof hostname !== "string") {
        return res.status(400).json({ message: "hostname is required" });
      }

      // Normalize: lowercase, strip protocol
      const normalized = hostname
        .toLowerCase()
        .replace(/^https?:\/\//, "")
        .replace(/\/.*$/, "")
        .trim();

      if (!normalized || !/^[\w.-]+$/.test(normalized)) {
        return res.status(400).json({ message: "Invalid hostname format" });
      }

      // Check for duplicates
      const existing = await db.execute(sql`
        SELECT id FROM supply_chain_allowlist
        WHERE tenant_id = ${tenantId} AND hostname = ${normalized}
        LIMIT 1
      `);
      if (existing.rows?.length) {
        return res.status(409).json({ message: "Hostname already in allowlist" });
      }

      const result = await db.execute(sql`
        INSERT INTO supply_chain_allowlist (id, tenant_id, hostname, description, added_by, created_at)
        VALUES (gen_random_uuid(), ${tenantId}, ${normalized}, ${description ?? null}, ${user?.id ?? null}, NOW())
        RETURNING *
      `);

      res.status(201).json(result.rows?.[0] ?? {});
    } catch (err: any) {
      log.error(`POST /api/supply-chain/allowlist error: ${err?.message ?? String(err)}`, { stack: err?.stack });
      res.status(500).json({ message: "Failed to add to allowlist" });
    }
  });

  /**
   * DELETE /api/supply-chain/allowlist/:id
   * Remove an entry from the tenant's allowlist.
   */
  app.delete("/api/supply-chain/allowlist/:id", apiLimiter, isAuthenticated, requireAdmin, enforceTenantIsolation, async (req: Request, res: Response) => {
    try {
      const userRole = (req as any).user?.role;
      if (!["admin", "superadmin"].includes(userRole)) return res.status(403).json({ message: "Admin access required" });
      const tenantId = getTenantId(req);
      const { id } = req.params;

      await db.execute(sql`
        DELETE FROM supply_chain_allowlist
        WHERE id = ${id} AND tenant_id = ${tenantId}
      `);

      res.json({ message: "Removed from allowlist" });
    } catch (err: any) {
      log.error(`DELETE /api/supply-chain/allowlist/:id error: ${err?.message ?? String(err)}`, { stack: err?.stack });
      res.status(500).json({ message: "Failed to remove from allowlist" });
    }
  });

  /**
   * GET /api/supply-chain/scan-history
   * Returns recent scan history for the tenant.
   */
  app.get("/api/supply-chain/scan-history", apiLimiter, isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
    try {
      const tenantId = getTenantId(req);

      const history = await db.execute(sql`
        SELECT id, scanned_at, logs_analyzed, risks_found, scan_duration_ms
        FROM supply_chain_scans
        WHERE tenant_id = ${tenantId}
        ORDER BY scanned_at DESC
        LIMIT 20
      `);

      res.json(history.rows ?? []);
    } catch (err: any) {
      log.error(`GET /api/supply-chain/scan-history error: ${err?.message ?? String(err)}`, { stack: err?.stack });
      res.status(500).json({ message: "Failed to fetch scan history" });
    }
  });

  log.info("Supply chain routes registered");
}
