/**
 * Issue-level tuning: propose suppression rules from the offense you are on.
 *
 * Its own module because server/routes/productionSiem.ts is under a size
 * ratchet and the ratchet's advice — "put the change in a bounded module" — is
 * the right advice: a 7,000-line route file is where routes go to stop being
 * findable. The case-level twin lives with the other case routes, in
 * server/caseRoutes.ts.
 *
 * Read-only by design. It PROPOSES; creating a rule stays on
 * POST /api/siem/suppression-rules, which is content-developer gated, so there
 * is one write path and one audit trail for every suppression this product
 * grows.
 *
 * #StumpIndustriesLLC;)
 */
import type { Router, Request, Response } from "express";
import { sql } from "drizzle-orm";
import { db } from "./db";
import { isAuthenticated } from "./auth";
import { enforceTenantIsolation } from "./security";
import { requireAnalyst } from "./rbac";
import { asyncHandler } from "./lib/asyncHandler";
import { createChildLogger } from "./logger";
import { proposeTuning } from "./tuning";

const log = createChildLogger("tuning-routes");

export function registerTuningRoutes(router: Router): void {
  // POST /api/siem/offenses/:id/tuning-proposals
  //
  // The analyst looking at the offense is the one who knows it is noise, and
  // was also the one with no path to say so short of leaving the investigation
  // and retyping a rule from memory on another page. Candidates are built from
  // THIS offense's own primary event and each is measured against real history
  // before anything is created (server/tuning.ts).
  // `enforceTenantIsolation` is an async middleware that answers or calls
  // next() itself; the lint rule cannot see that and flags it on every route in
  // the codebase that uses it. The handler beside it goes through asyncHandler,
  // which is the real guarantee that a rejection reaches the error middleware.
  // eslint-disable-next-line @typescript-eslint/no-misused-promises
  router.post("/offenses/:id/tuning-proposals", isAuthenticated, requireAnalyst, enforceTenantIsolation,
    asyncHandler(async (req: Request, res: Response) => {
      try {
        const tenantId = (req as any).tenantId;
        if (!tenantId) return res.status(400).json({ error: "tenantId required" });
        // Ownership first: a proposal names an event, so building one for
        // another tenant's offense would disclose that event's field values.
        const own = await db.execute(sql`SELECT id FROM offenses WHERE id = ${req.params.id} AND tenant_id = ${tenantId} LIMIT 1`);
        if (own.rows.length === 0) return res.status(404).json({ error: "Offense not found" });
        res.json(await proposeTuning(tenantId, { kind: "offense", id: req.params.id }));
      } catch (err: any) {
        log.error(`Tuning proposals (offense) error: ${err?.message ?? String(err)}`, { stack: err?.stack });
        res.status(500).json({ error: "Failed to build tuning proposals" });
      }
    }));
}
