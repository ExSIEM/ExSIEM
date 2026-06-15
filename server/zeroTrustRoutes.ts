// INTEGRATION REQUIRED - Add to server/index.ts:
// import { registerZeroTrustRoutes } from "./zeroTrustRoutes";
// registerZeroTrustRoutes(app);

import type { Express, Request, Response } from "express";
import { isAuthenticated } from "./auth";
import { enforceTenantIsolation } from "./security";
import {
  assessZeroTrust,
  getLatestAssessment,
  getAllAssessments,
  ensureTableExists,
  type AssessmentResult,
  type Gap,
  type Improvement,
} from "./zeroTrustEngine";
import { createChildLogger } from "./logger";

const log = createChildLogger("zero-trust-routes");

// ── Helpers ───────────────────────────────────────────────────────────────────

function getTenantId(req: Request): string {
  // enforceTenantIsolation sets (req as any).tenantId (null for superadmin)
  const mid = (req as any).tenantId;
  if (mid !== undefined) return mid ?? "";
  const user = (req as any).user as { tenantId?: string } | undefined;
  return user?.tenantId ?? "";
}

// ── Route Registration ────────────────────────────────────────────────────────

export function registerZeroTrustRoutes(app: Express): void {

  // Create the assessments table at boot — it lives in zeroTrustEngine.ts (not
  // shared/schema.ts), so drizzle-kit push doesn't create it and it otherwise
  // only appears when the staggered weekly scheduler first runs.
  ensureTableExists().catch((e) => log.warn(`zero-trust table init failed: ${e?.message ?? String(e)}`));

  // Tenant isolation for every route so req.tenantId is authoritative and
  // cross-tenant query/body tenantId inputs are rejected (esp. POST /assess).
  app.use("/api/zero-trust", isAuthenticated, enforceTenantIsolation);

  /**
   * GET /api/zero-trust/assessment
   * Get the latest assessment. If none exists, auto-runs one.
   */
  app.get("/api/zero-trust/assessment", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
    try {
      const tenantId = getTenantId(req);

      let assessment = await getLatestAssessment(tenantId);

      // Auto-run if no assessment exists yet
      if (!assessment) {
        log.info("No prior assessment — running initial Zero Trust assessment", { tenantId });
        assessment = await assessZeroTrust(tenantId);
      }

      res.json(assessment);
    } catch (err: any) {
      log.error(`GET /api/zero-trust/assessment error: ${err?.message ?? String(err)}`, { stack: err?.stack });
      res.status(500).json({ message: "Failed to get assessment" });
    }
  });

  /**
   * POST /api/zero-trust/assess
   * Trigger a fresh assessment.
   */
  app.post("/api/zero-trust/assess", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
    try {
      const userRole = (req as any).user?.role || (req as any).user?.claims?.role;
      if (!["admin", "superadmin"].includes(userRole)) return res.status(403).json({ message: "Admin access required" });
      const tenantId = getTenantId(req);
      log.info("Manual Zero Trust assessment triggered", { tenantId });

      const assessment = await assessZeroTrust(tenantId);
      res.json(assessment);
    } catch (err: any) {
      log.error(`POST /api/zero-trust/assess error: ${err?.message ?? String(err)}`, { stack: err?.stack });
      res.status(500).json({ message: "Assessment failed" });
    }
  });

  /**
   * GET /api/zero-trust/history
   * All historical assessments for the tenant (up to 52 weeks).
   */
  app.get("/api/zero-trust/history", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
    try {
      const tenantId = getTenantId(req);
      const history = await getAllAssessments(tenantId);
      res.json(history);
    } catch (err: any) {
      log.error(`GET /api/zero-trust/history error: ${err?.message ?? String(err)}`, { stack: err?.stack });
      res.status(500).json({ message: "Failed to fetch assessment history" });
    }
  });

  /**
   * GET /api/zero-trust/gaps
   * Returns just the gaps array from the latest assessment, sorted by impact.
   * Useful for the Gaps & Recommendations panel.
   */
  app.get("/api/zero-trust/gaps", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
    try {
      const tenantId = getTenantId(req);
      const assessment = await getLatestAssessment(tenantId);

      if (!assessment) {
        return res.json([]);
      }

      const impactOrder: Record<string, number> = { high: 0, medium: 1, low: 2 };
      const sorted = [...(assessment.gaps as Gap[])].sort(
        (a, b) => (impactOrder[a.impact] ?? 2) - (impactOrder[b.impact] ?? 2)
      );

      res.json(sorted);
    } catch (err: any) {
      log.error(`GET /api/zero-trust/gaps error: ${err?.message ?? String(err)}`, { stack: err?.stack });
      res.status(500).json({ message: "Failed to fetch gaps" });
    }
  });

  /**
   * GET /api/zero-trust/roadmap
   * Returns improvement actions sorted by estimated score gain (descending).
   * This is the improvement roadmap.
   */
  app.get("/api/zero-trust/roadmap", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
    try {
      const tenantId = getTenantId(req);
      const assessment = await getLatestAssessment(tenantId);

      if (!assessment) {
        return res.json([]);
      }

      const sorted = [...(assessment.improvements as Improvement[])].sort(
        (a, b) => b.estimatedScoreGain - a.estimatedScoreGain
      );

      res.json(sorted);
    } catch (err: any) {
      log.error(`GET /api/zero-trust/roadmap error: ${err?.message ?? String(err)}`, { stack: err?.stack });
      res.status(500).json({ message: "Failed to fetch roadmap" });
    }
  });

  log.info("Zero Trust routes registered");
}
