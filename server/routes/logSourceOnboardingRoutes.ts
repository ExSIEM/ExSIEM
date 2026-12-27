/**
 * "Is it working?" and "what would ExSIEM make of this line?" — the two
 * questions a person getting logs in asks (server/logSourceOnboarding.ts).
 * Read-only: nothing here stores or counts an event. Analyst and up, the
 * caller's own tenant.
 */
import type { Express, Request, Response } from "express";
import { isAuthenticated } from "../auth";
import { requireAnalyst } from "../rbac";
import { apiLimiter, enforceTenantIsolation } from "../security";
import { asyncHandler } from "../lib/asyncHandler";
import { sourceStatus, tryLine, mergeConfiguredSources, type ConfiguredSourceCounters } from "../logSourceOnboarding";
import { db } from "../db";
import { logIngestionSources } from "@shared/schema";
import { eq } from "drizzle-orm";

export function registerLogSourceOnboardingRoutes(app: Express): void {
  // `requireAnalyst` / `enforceTenantIsolation` answer or call next() themselves;
  // the lint rule cannot see that (same note as responseCenterRoutes.ts).
  // eslint-disable-next-line @typescript-eslint/no-misused-promises
  app.get("/api/log-sources/status", apiLimiter, isAuthenticated, requireAnalyst, enforceTenantIsolation, asyncHandler(async (req: Request, res: Response) => {
    const tenantId = (req as any).tenantId as string | undefined;
    if (!tenantId) { res.status(400).json({ message: "Choose a tenant first — sources are reported per tenant." }); return; }
    const sinceRaw = Number(req.query.since);
    const since = Number.isFinite(sinceRaw) && sinceRaw > 0 ? sinceRaw : undefined;
    res.set("Cache-Control", "no-store");
    // The recorder's sources, plus configured sources whose own counters show
    // arrivals it did not see (a push endpoint writes its batch without it).
    let configured: ConfiguredSourceCounters[] = [];
    try {
      configured = await db.select({ name: logIngestionSources.name, lastEventAt: logIngestionSources.lastEventAt, eventsReceived: logIngestionSources.eventsReceived,
        eventsLastHour: logIngestionSources.eventsLastHour, eventsDropped: logIngestionSources.eventsDropped })
        .from(logIngestionSources).where(eq(logIngestionSources.tenantId, tenantId)).limit(5_000);
    } catch { /* the recorder's view still stands */ }
    res.json(mergeConfiguredSources(sourceStatus(tenantId, { since }), configured, { since }));
  }));

  // eslint-disable-next-line @typescript-eslint/no-misused-promises
  app.post("/api/log-sources/try-line", apiLimiter, isAuthenticated, requireAnalyst, enforceTenantIsolation, asyncHandler(async (req: Request, res: Response) => {
    const tenantId = (req as any).tenantId as string | undefined;
    if (!tenantId) { res.status(400).json({ message: "Choose a tenant first." }); return; }
    const out = await Promise.resolve(tryLine(String((req.body ?? {}).line ?? ""), tenantId));
    if ("error" in out) { res.status(400).json({ message: out.error }); return; }
    res.json(out);
  }));
}
