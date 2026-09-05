/**
 * Attack Chain Predictor — HTTP Routes
 *
 * Exposes the attack chain predictor engine via REST.
 * The background analyzer runs every 5 minutes; these routes let the UI
 * read its output, trigger manual analysis, and retrieve predictions.
 *
 * #StumpIndustriesLLC;)
 */

import type { Express } from "express";
import { db } from "./db";
import { requireAnalyst } from "./rbac";
import { eq, desc, and } from "drizzle-orm";
import {
  getActiveChains,
  getChainById,
  getAllChainsForTenant,
  getChainStatsForTenant,
  analyzeAttackChains,
  predictNextMoves,
  attackChains,
} from "./attackChainPredictor";
import { createChildLogger } from "./logger";

const log = createChildLogger("attack-chain-routes");

export function registerAttackChainRoutes(
  app: Express,
  isAuthenticated: (...a: any[]) => any,
  enforceTenantIsolation: (...a: any[]) => any,
  apiLimiter: (...a: any[]) => any
): void {

  // GET /api/attack-chains — all active chains for tenant
  app.get("/api/attack-chains", apiLimiter, isAuthenticated, enforceTenantIsolation, async (req: any, res) => {
    try {
      const tenantId = (req as any).tenantId;
      const status = (req.query.status as string) ?? "active";
      let chains = await getAllChainsForTenant(tenantId);
      if (status !== "all") {
        chains = chains.filter((c) => c.status === status);
      }
      // `chains` is capped at 200 (lastActivityAt DESC), so chains.length is a
      // page size, not a total — the console's headline cards were folded over
      // it. `stats` is counted in SQL over every chain the tenant has; `total`
      // now reports the true count and `returned` the size of this page.
      const stats = await getChainStatsForTenant(tenantId);
      res.json({
        chains,
        total: status === "all" ? stats.total
          : status === "active" ? stats.active
          : status === "monitoring" ? stats.monitoring
          : status === "resolved" ? stats.resolved
          : chains.length,
        returned: chains.length,
        stats,
      });
    } catch (err: any) {
      log.error(`GET /api/attack-chains failed: ${err?.message ?? String(err)}`, { stack: err?.stack });
      res.status(500).json({ error: "Failed to retrieve attack chains" });
    }
  });

  // GET /api/attack-chains/active — shorthand for status=active
  app.get("/api/attack-chains/active", apiLimiter, isAuthenticated, enforceTenantIsolation, async (req: any, res) => {
    try {
      const chains = await getActiveChains((req as any).tenantId);
      res.json({ chains, total: chains.length });
    } catch (err: any) {
      log.error(`GET /api/attack-chains/active failed: ${err?.message ?? String(err)}`, { stack: err?.stack });
      res.status(500).json({ error: "Failed to retrieve active attack chains" });
    }
  });

  // GET /api/attack-chains/:id — single chain with predictions
  app.get("/api/attack-chains/:id", apiLimiter, isAuthenticated, enforceTenantIsolation, async (req: any, res) => {
    try {
      const chain = await getChainById((req as any).tenantId, req.params.id);
      if (!chain) return res.status(404).json({ error: "Attack chain not found" });
      const predictions = predictNextMoves(chain);
      res.json({ chain, predictions });
    } catch (err: any) {
      log.error(`GET /api/attack-chains/:id failed: ${err?.message ?? String(err)}`, { stack: err?.stack });
      res.status(500).json({ error: "Failed to retrieve attack chain" });
    }
  });

  // POST /api/attack-chains/analyze — trigger manual analysis run
  app.post("/api/attack-chains/analyze", apiLimiter, isAuthenticated, requireAnalyst, enforceTenantIsolation, async (req: any, res) => {
    try {
      const tenantId = (req as any).tenantId;
      log.info("Manual attack chain analysis triggered", { tenantId });
      await analyzeAttackChains(tenantId);
      const chains = await getActiveChains(tenantId);
      res.json({ triggered: true, activeChains: chains.length, chains });
    } catch (err: any) {
      log.error(`POST /api/attack-chains/analyze failed: ${err?.message ?? String(err)}`, { stack: err?.stack });
      res.status(500).json({ error: "Attack chain analysis failed" });
    }
  });

  // PATCH /api/attack-chains/:id/status — resolve or re-open a chain
  app.patch("/api/attack-chains/:id/status", apiLimiter, isAuthenticated, requireAnalyst, enforceTenantIsolation, async (req: any, res) => {
    try {
      const { status } = req.body;
      if (!["active", "resolved", "monitoring"].includes(status)) {
        return res.status(400).json({ error: "Invalid status" });
      }
      const [updated] = await db
        .update(attackChains)
        // Use null (not undefined) on re-open: Drizzle omits undefined keys from
        // the UPDATE, so re-opening a resolved chain would leave the stale
        // resolved_at — an active chain carrying a resolution timestamp corrupts
        // MTTR / "resolved between" queries and badges.
        .set({ status, updatedAt: new Date(), resolvedAt: status === "resolved" ? new Date() : null })
        .where(and(eq(attackChains.id, req.params.id), eq(attackChains.tenantId, (req as any).tenantId)))
        .returning();
      if (!updated) return res.status(404).json({ error: "Chain not found" });
      res.json(updated);
    } catch (err: any) {
      log.error(`PATCH /api/attack-chains/:id/status failed: ${err?.message ?? String(err)}`, { stack: err?.stack });
      res.status(500).json({ error: "Failed to update chain status" });
    }
  });
}
