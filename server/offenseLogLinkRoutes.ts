/**
 * Link log rows to an EXISTING offense — POST /api/offenses/:id/logs.
 *
 * WHAT WAS WRONG (#129). storage.linkLogsToOffense() existed and was called
 * from exactly one place: POST /api/offenses, at creation. A row an analyst
 * found in Log Search could start a NEW offense, but could not be added to
 * the one already open for the same campaign — the detail dialog's "Browse
 * Offenses" button opened the queue and said linking was not available.
 *
 * WHAT THIS DOES. One route, tenant-checked twice: the offense must belong
 * to the caller's tenant (404 otherwise — not 403, so a foreign id learns
 * nothing), and every log id must be a row in that same tenant; an id that
 * is not is REFUSED with the ids named, rather than silently dropped the way
 * the storage method's defence-in-depth filter would. The link itself goes
 * through storage.linkLogsToOffense(), which dedupes and bumps log_count, so
 * this route and offense creation cannot drift. The answer says how many
 * were newly linked and how many already were.
 *
 * Registered from server/index.ts beside the other bounded route modules
 * (after registerRoutes, so it sits behind the `/api` session gate).
 *
 * #StumpIndustriesLLC;)
 */
import type { Express } from "express";
import { and, eq, inArray } from "drizzle-orm";
import { isAuthenticated } from "./auth";
import { requireAnalyst } from "./rbac";
import { apiLimiter, enforceTenantIsolation } from "./security";
import { requireScope } from "./apiKeyService";
import { asyncHandler } from "./lib/asyncHandler";
import { db } from "./db";
import { storage } from "./storage";
import { offenses, securityLogs } from "@shared/schema";
import { createChildLogger } from "./logger";

const log = createChildLogger("offense-log-link");

/** The same cap POST /api/offenses applies to its logIds. */
export const OFFENSE_LINK_MAX_LOG_IDS = 10_000;

export function registerOffenseLogLinkRoutes(app: Express): void {
  // enforceTenantIsolation is async; asyncHandler hands a rejection to next()
  // instead of leaving the request open (the lint rule's point, see
  // server/lib/asyncHandler.ts). It keeps the guard's NAME so the route
  // inventory (tools/route-inventory.ts walks the live stack and prints
  // handler names) still records this route as tenant-isolated.
  const tenantIsolation = asyncHandler(enforceTenantIsolation);
  Object.defineProperty(tenantIsolation, "name", { value: "enforceTenantIsolation" });
  app.post(
    "/api/offenses/:id/logs",
    apiLimiter, isAuthenticated, requireScope("write:offenses"), requireAnalyst, tenantIsolation,
    asyncHandler(async (req, res) => {
      const tenantId: string | null = req.tenantId ?? null;
      if (!tenantId) return res.status(400).json({ message: "Select a tenant before linking logs to an offense" });

      const raw = req.body?.logIds;
      if (!Array.isArray(raw) || raw.length === 0) {
        return res.status(400).json({ message: "logIds must be a non-empty array of log ids" });
      }
      if (raw.length > OFFENSE_LINK_MAX_LOG_IDS) {
        return res.status(400).json({ message: `logIds may hold at most ${OFFENSE_LINK_MAX_LOG_IDS} ids` });
      }
      const logIds = [...new Set(raw.filter((v: unknown): v is string => typeof v === "string" && v.trim().length > 0 && v.length <= 128).map((v: string) => v.trim()))];
      if (logIds.length !== new Set(raw.map((v: unknown) => (typeof v === "string" ? v.trim() : v))).size) {
        return res.status(400).json({ message: "logIds must contain only non-empty string ids" });
      }

      const offenseId = String(req.params.id);
      const [own] = await db.select({ id: offenses.id, title: offenses.title })
        .from(offenses)
        .where(and(eq(offenses.id, offenseId), eq(offenses.tenantId, tenantId)))
        .limit(1);
      if (!own) return res.status(404).json({ message: "Offense not found" });

      // Every id must be a log in THIS tenant. A cross-tenant id or a typo is
      // refused and named, never silently skipped.
      const found = await db.select({ id: securityLogs.id })
        .from(securityLogs)
        .where(and(inArray(securityLogs.id, logIds), eq(securityLogs.tenantId, tenantId)));
      const present = new Set(found.map((r: { id: string }) => r.id));
      const unknownLogIds = logIds.filter((id) => !present.has(id));
      if (unknownLogIds.length > 0) {
        return res.status(400).json({
          message: `${unknownLogIds.length} log id(s) are not logs in this tenant`,
          unknownLogIds: unknownLogIds.slice(0, 50),
        });
      }

      const before = await storage.getLogsByOffenseCount(offenseId);
      await storage.linkLogsToOffense(logIds, offenseId);
      const after = await storage.getLogsByOffenseCount(offenseId);
      const linked = Math.max(0, after - before);
      log.info("Logs linked to offense", { offenseId, tenantId, requested: logIds.length, linked });
      return res.json({
        offenseId,
        offenseTitle: own.title,
        linked,
        alreadyLinked: logIds.length - linked,
        logCount: after,
      });
    }),
  );

  log.info("Offense log-link route registered");
}
