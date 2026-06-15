/**
 * Hunt Workbench Routes — Saved ExQL Hunts with Scheduling & Alerting
 *
 * Like Splunk's "Saved Searches / Alerts" — SOC analysts can:
 *   - Write and save ExQL queries as "hunts"
 *   - Schedule them to run automatically (hourly / daily / weekly)
 *   - Get alerted when a hunt finds results above a threshold
 *   - View run history per hunt
 *
 * Tables: saved_hunts, hunt_results (defined in shared/schema.ts)
 */

import { sql, and, eq, desc } from "drizzle-orm";
import { randomUUID } from "crypto";
import { isAuthenticated } from "./auth";
import { enforceTenantIsolation } from "./security";
import { db } from "./db";
import { savedHunts, huntResults } from "@shared/schema";
import { executeExQL } from "./exqlEngine";
import { createChildLogger } from "./logger";
import { workerId } from "./cluster";
import { requireAnalyst } from "./rbac";

const log = createChildLogger("hunt-workbench");

// ── Schedule intervals in milliseconds ───────────────────────────────────────

const SCHEDULE_MS: Record<string, number> = {
  hourly: 60 * 60 * 1000,
  daily:  24 * 60 * 60 * 1000,
  weekly: 7  * 24 * 60 * 60 * 1000,
};

// ── Helper: execute and persist a hunt run ────────────────────────────────────

async function runHunt(hunt: typeof savedHunts.$inferSelect) {
  const start = Date.now();
  let resultCount = 0;
  let sampleJson: string | null = null;

  try {
    const result = await executeExQL(hunt.query, hunt.tenantId);
    resultCount = result.totalCount ?? result.rows.length;
    sampleJson = JSON.stringify(result.rows.slice(0, 5));
  } catch (err) {
    log.warn(`Hunt query error (huntId=${hunt.id}): ${(err as any)?.message ?? String(err)}`, { stack: (err as any)?.stack });
  }

  const durationMs = Date.now() - start;
  const triggered = hunt.alertOnResults && resultCount >= (hunt.alertThreshold ?? 1);

  // Persist run result
  await db.insert(huntResults).values({
    id: randomUUID(),
    huntId: hunt.id,
    tenantId: hunt.tenantId,
    resultCount,
    triggered,
    durationMs,
    sampleResults: sampleJson ?? undefined,
  });

  // Update hunt metadata
  await db
    .update(savedHunts)
    .set({
      lastRunAt: new Date(),
      lastRunCount: resultCount,
    })
    .where(eq(savedHunts.id, hunt.id));

  return { resultCount, durationMs, triggered, sampleJson };
}

// ── Background scheduler ───────────────────────────────────────────────────────

export function startHuntScheduler() {
  // Only one worker should run the scheduler to avoid duplicate runs
  if (workerId() > 1) return;

  const CHECK_INTERVAL = 5 * 60 * 1000; // check every 5 minutes

  const tick = async () => {
    try {
      const activeHunts = await db
        .select()
        .from(savedHunts)
        .where(and(
          eq(savedHunts.isActive, true),
          sql`${savedHunts.schedule} IS NOT NULL`,
        ));

      const now = Date.now();
      for (const hunt of activeHunts) {
        const schedule = hunt.schedule;
        if (!schedule || !SCHEDULE_MS[schedule]) continue;

        const interval = SCHEDULE_MS[schedule];
        const lastRun = hunt.lastRunAt ? new Date(hunt.lastRunAt).getTime() : 0;

        if (now - lastRun >= interval) {
          log.info("Scheduler: running hunt", { huntId: hunt.id, name: hunt.name, schedule });
          runHunt(hunt).catch((err) =>
            log.error(`Scheduler: hunt run failed (huntId=${hunt.id}): ${(err as any)?.message ?? String(err)}`, { stack: (err as any)?.stack })
          );
        }
      }
    } catch (err) {
      const _e = err as any;
      log.error(`Scheduler tick error: ${_e?.message ?? String(err)}${_e?.cause?.message ? ` | cause: ${_e.cause.message}` : ''}`, { stack: _e?.stack });
    }
  };

  setInterval(tick, CHECK_INTERVAL).unref();
  log.info("Hunt scheduler started (5-minute check interval)");
}

// ── Route Registration ────────────────────────────────────────────────────────

export function registerHuntWorkbenchRoutes(app: any) {
  // Start the background scheduler
  startHuntScheduler();

  // Tenant isolation for every route — these read req.tenantId directly and one
  // executes a saved ExQL query, so without this req.tenantId is undefined and
  // hunts collapse into a null-tenant namespace. (The earlier isolation pass
  // covered threatHunting/socGamification/zeroTrust but missed this module.)
  app.use("/api/hunts", isAuthenticated, enforceTenantIsolation);

  // ── GET /api/hunts — list all hunts for tenant ──────────────────────────────
  app.get("/api/hunts", isAuthenticated, enforceTenantIsolation, async (req: any, res: any) => {
    try {
      const tenantId: string = req.tenantId;
      const rows = await db
        .select()
        .from(savedHunts)
        .where(eq(savedHunts.tenantId, tenantId))
        .orderBy(desc(savedHunts.createdAt));

      return res.json(rows);
    } catch (err) {
      log.error(`GET /api/hunts failed: ${(err as any)?.message ?? String((err as any))}`, { stack: (err as any)?.stack });
      return res.status(500).json({ error: "Failed to fetch hunts" });
    }
  });

  // ── POST /api/hunts — create a new hunt ────────────────────────────────────

  app.post("/api/hunts", isAuthenticated, requireAnalyst, async (req: any, res: any) => {
    try {
      const tenantId: string = req.tenantId;
      const userId: string = req.user?.claims?.sub ?? req.user?.id;
      const { name, description, query, tags, schedule, alertOnResults, alertThreshold } = req.body;

      if (!name) return res.status(400).json({ error: "name is required" });
      if (!query) return res.status(400).json({ error: "query is required" });

      const id = randomUUID();
      await db.insert(savedHunts).values({
        id,
        tenantId,
        name,
        description: description ?? null,
        query,
        tags: Array.isArray(tags) ? tags : [],
        schedule: schedule || null,
        alertOnResults: alertOnResults ?? false,
        alertThreshold: alertThreshold ?? 1,
        createdBy: userId ?? null,
        isActive: true,
      });

      const created = await db
        .select()
        .from(savedHunts)
        .where(eq(savedHunts.id, id))
        .limit(1);

      return res.status(201).json(created[0]);
    } catch (err) {
      log.error(`POST /api/hunts failed: ${(err as any)?.message ?? String((err as any))}`, { stack: (err as any)?.stack });
      return res.status(500).json({ error: "Failed to create hunt" });
    }
  });

  // ── PUT /api/hunts/:id — update a hunt ────────────────────────────────────

  app.put("/api/hunts/:id", isAuthenticated, requireAnalyst, async (req: any, res: any) => {
    try {
      const tenantId: string = req.tenantId;
      const { id } = req.params;

      const allowed = ["name", "description", "query", "tags", "schedule",
                       "alertOnResults", "alertThreshold", "isActive"];
      const updates: Record<string, any> = {};
      for (const key of allowed) {
        if (req.body[key] !== undefined) updates[key] = req.body[key];
      }

      if (Object.keys(updates).length === 0) {
        return res.status(400).json({ error: "No valid fields to update" });
      }

      // Normalize schedule
      if ("schedule" in updates && !updates.schedule) updates.schedule = null;

      await db
        .update(savedHunts)
        .set(updates)
        .where(and(eq(savedHunts.id, id), eq(savedHunts.tenantId, tenantId)));

      const updated = await db
        .select()
        .from(savedHunts)
        .where(and(eq(savedHunts.id, id), eq(savedHunts.tenantId, tenantId)))
        .limit(1);

      if (!updated[0]) return res.status(404).json({ error: "Hunt not found" });
      return res.json(updated[0]);
    } catch (err) {
      log.error(`PUT /api/hunts/:id failed: ${(err as any)?.message ?? String((err as any))}`, { stack: (err as any)?.stack });
      return res.status(500).json({ error: "Failed to update hunt" });
    }
  });

  // ── DELETE /api/hunts/:id ─────────────────────────────────────────────────

  app.delete("/api/hunts/:id", isAuthenticated, requireAnalyst, async (req: any, res: any) => {
    try {
      const tenantId: string = req.tenantId;
      const { id } = req.params;

      await db
        .delete(savedHunts)
        .where(and(eq(savedHunts.id, id), eq(savedHunts.tenantId, tenantId)));

      return res.status(204).send();
    } catch (err) {
      log.error(`DELETE /api/hunts/:id failed: ${(err as any)?.message ?? String((err as any))}`, { stack: (err as any)?.stack });
      return res.status(500).json({ error: "Failed to delete hunt" });
    }
  });

  // ── POST /api/hunts/:id/run — execute now ─────────────────────────────────

  app.post("/api/hunts/:id/run", isAuthenticated, requireAnalyst, async (req: any, res: any) => {
    try {
      const tenantId: string = req.tenantId;
      const { id } = req.params;

      const rows = await db
        .select()
        .from(savedHunts)
        .where(and(eq(savedHunts.id, id), eq(savedHunts.tenantId, tenantId)))
        .limit(1);

      if (!rows[0]) return res.status(404).json({ error: "Hunt not found" });

      const hunt = rows[0];
      const start = Date.now();
      let results: any[] = [];
      let resultCount = 0;
      let error: string | undefined;

      try {
        const exqlResult = await executeExQL(hunt.query, tenantId);
        results = exqlResult.rows ?? [];
        resultCount = exqlResult.totalCount ?? results.length;
      } catch (err) {
        error = (err as any)?.message ?? "Query execution failed";
        log.warn("Hunt run query error", { huntId: id, error });
      }

      const durationMs = Date.now() - start;
      const triggered = hunt.alertOnResults && resultCount >= (hunt.alertThreshold ?? 1);
      const sampleJson = JSON.stringify(results.slice(0, 5));

      // Persist result
      await db.insert(huntResults).values({
        id: randomUUID(),
        huntId: id,
        tenantId,
        resultCount,
        triggered,
        durationMs,
        sampleResults: sampleJson,
      });

      // Update hunt stats
      await db
        .update(savedHunts)
        .set({ lastRunAt: new Date(), lastRunCount: resultCount })
        .where(and(eq(savedHunts.id, id), eq(savedHunts.tenantId, tenantId)));

      return res.json({ resultCount, results, durationMs, triggered, error });
    } catch (err) {
      log.error(`POST /api/hunts/:id/run failed: ${(err as any)?.message ?? String((err as any))}`, { stack: (err as any)?.stack });
      return res.status(500).json({ error: "Failed to run hunt" });
    }
  });

  // ── GET /api/hunts/:id/results — last 10 run results ─────────────────────
  app.get("/api/hunts/:id/results", isAuthenticated, enforceTenantIsolation, async (req: any, res: any) => {
    try {
      const tenantId: string = req.tenantId;
      const { id } = req.params;

      const rows = await db
        .select()
        .from(huntResults)
        .where(and(eq(huntResults.huntId, id), eq(huntResults.tenantId, tenantId)))
        .orderBy(desc(huntResults.ranAt))
        .limit(10);

      return res.json(rows);
    } catch (err) {
      log.error(`GET /api/hunts/:id/results failed: ${(err as any)?.message ?? String((err as any))}`, { stack: (err as any)?.stack });
      return res.status(500).json({ error: "Failed to fetch hunt results" });
    }
  });

  log.info("Hunt Workbench routes registered");
}
