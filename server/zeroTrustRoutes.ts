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

// Tracks tenants with an in-flight assessment so concurrent page loads (or
// polling) never kick off more than one expensive (multi-second, log-scanning)
// compute at a time.
const assessmentsInFlight = new Set<string>();

// Computes an assessment in the background (fire-and-forget), de-duplicated per
// tenant. assessZeroTrust persists the result, so the next GET serves it fast.
function triggerAssessmentInBackground(tenantId: string): void {
  if (assessmentsInFlight.has(tenantId)) return;
  assessmentsInFlight.add(tenantId);
  assessZeroTrust(tenantId)
    .catch((e: any) => log.warn(`background zero-trust assessment failed: ${e?.message ?? String(e)}`))
    .finally(() => assessmentsInFlight.delete(tenantId));
}

// A valid, zeroed assessment returned immediately while the first real one is
// still computing — keeps the page responsive instead of blocking for seconds.
function pendingAssessment(tenantId: string): AssessmentResult & { pending: boolean } {
  return {
    id: "pending",
    tenantId,
    assessedAt: new Date(),
    overallScore: 0,
    maturityLevel: "initial",
    pillarScores: { identity: 0, device: 0, network: 0, application: 0, data: 0, visibility: 0 },
    gaps: [],
    improvements: [],
    createdAt: new Date(),
    pending: true,
  };
}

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

      const assessment = await getLatestAssessment(tenantId);

      // Never block the page on the first compute: assessZeroTrust scans
      // security_logs (multi-second on large tenants) and would stall the UI.
      // Serve the stored result if present; otherwise kick a background compute
      // (de-duplicated) and return a fast "pending" placeholder. The next load
      // serves the persisted result.
      if (!assessment) {
        log.info("No prior assessment — computing in background", { tenantId });
        triggerAssessmentInBackground(tenantId);
        return res.json(pendingAssessment(tenantId));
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
      // Use only the server-controlled role (auth.ts stamps it from the DB,
      // fail-closed to viewer). The old `|| user.claims.role` fallback trusted the
      // IdP-supplied role claim, contradicting the codebase invariant that
      // claims.role is never authoritative — an IdP-set claims.role="admin" must
      // not gate a privileged action.
      const userRole = (req as any).user?.role;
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
