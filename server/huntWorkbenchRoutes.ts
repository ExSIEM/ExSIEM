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
 *
 * #StumpIndustriesLLC;)
 */

import { sql, and, eq, desc } from "drizzle-orm";
import { randomUUID } from "crypto";
import { isAuthenticated } from "./auth";
import { enforceTenantIsolation, exqlSearchLimiter } from "./security";
import { exqlInFlightCap } from "./exqlInFlight";
import { db } from "./db";
import { savedHunts, huntResults, alerts } from "@shared/schema";
import { executeExQL } from "./exqlEngine";
import { createChildLogger } from "./logger";
import { workerId } from "./cluster";
import { requireAnalyst } from "./rbac";
import { wsManager } from "./websocket";

const log = createChildLogger("hunt-workbench");

// Store-time hardening for hunt fields. name/description/query are analyst-supplied
// and re-emitted verbatim into auto-generated alert title/description and back to
// the UI. React escapes on render, but strip control chars and length-cap here as
// defense-in-depth (log-injection into the alert text, oversized-field storage) so
// no downstream sink receives control characters or megabyte strings.
const HUNT_FIELD_CAPS = { name: 200, description: 5000, query: 10000, tag: 100 } as const;
function cleanHuntText(v: unknown, maxLen: number): string {
  return String(v ?? "").replace(/[\u0000-\u001f\u007f]/g, " ").slice(0, maxLen);
}
// alertThreshold is a NOT-NULL int4 column (schema: integer, default 1). A raw
// string/float/overflow value from the request body binds straight to the int
// parameter and Postgres 500s ("invalid input syntax for type integer" / "value out
// of range"). Coerce to a bounded positive integer — mirrors the sibling
// saved-searches clamp on alertMinResults.
function coerceAlertThreshold(v: any): number {
  const n = Number(v);
  return Number.isFinite(n) ? Math.max(1, Math.min(1_000_000, Math.floor(n))) : 1;
}
function sanitizeHuntUpdates(updates: Record<string, any>): void {
  if ("name" in updates) updates.name = cleanHuntText(updates.name, HUNT_FIELD_CAPS.name);
  if ("description" in updates) updates.description = updates.description == null ? null : cleanHuntText(updates.description, HUNT_FIELD_CAPS.description);
  if ("query" in updates) updates.query = cleanHuntText(updates.query, HUNT_FIELD_CAPS.query);
  if ("tags" in updates) {
    updates.tags = Array.isArray(updates.tags)
      ? updates.tags.slice(0, 50).map((t: unknown) => cleanHuntText(t, HUNT_FIELD_CAPS.tag))
      : [];
  }
  // Coerce the numeric/boolean columns so an unvalidated body can't 500 the DB write.
  if ("alertThreshold" in updates) updates.alertThreshold = coerceAlertThreshold(updates.alertThreshold);
  if ("alertOnResults" in updates) updates.alertOnResults = updates.alertOnResults === true || updates.alertOnResults === "true";
  if ("isActive" in updates) updates.isActive = updates.isActive === true || updates.isActive === "true";
}

// ── Schedule intervals in milliseconds ───────────────────────────────────────

const SCHEDULE_MS: Record<string, number> = {
  hourly: 60 * 60 * 1000,
  daily:  24 * 60 * 60 * 1000,
  weekly: 7  * 24 * 60 * 60 * 1000,
};

// ── Helper: execute and persist a hunt run ────────────────────────────────────

/**
 * hunt_results.error (migrations/0036_hunt_results_error.sql) — ensured lazily
 * here too, for a worker restarted before the migration ran, the same way
 * server/savedSearches.ts ensures its cache columns.
 */
let _errorColumnEnsured = false;
export async function ensureHuntResultColumns(): Promise<void> {
  if (_errorColumnEnsured) return;
  try {
    await db.execute(sql`ALTER TABLE hunt_results ADD COLUMN IF NOT EXISTS error text`);
    _errorColumnEnsured = true;
  } catch (err: any) {
    log.warn(`Could not ensure hunt_results.error: ${err?.message ?? String(err)}`);
  }
}

/**
 * Run a saved hunt's query and record the outcome. executeExQL returns
 * { success:false, error } rather than throwing, and this used to catch only
 * throws — so a refused query (a parse error, an unsupported field, a
 * timeout) was stored as resultCount 0, read back as a clean "0 events", and
 * the alert threshold was checked against that 0. A refusal is now a run
 * with an error, never a count. Exported so the gate can drive the
 * scheduler's path directly.
 */
export async function runHunt(hunt: typeof savedHunts.$inferSelect) {
  const start = Date.now();
  let resultCount = 0;
  let sampleJson: string | null = null;
  let error: string | null = null;

  try {
    const result = await executeExQL(hunt.query, hunt.tenantId);
    if (!result.success) {
      error = result.error || "The query could not be executed.";
      log.warn(`Hunt query refused (huntId=${hunt.id}): ${error}`);
    } else {
      resultCount = result.totalCount ?? result.rows.length;
      sampleJson = JSON.stringify(result.rows.slice(0, 5));
    }
  } catch (err) {
    error = (err as any)?.message ?? "Query execution failed";
    log.warn(`Hunt query error (huntId=${hunt.id}): ${error}`, { stack: (err as any)?.stack });
  }

  const durationMs = Date.now() - start;
  const triggered = !error && hunt.alertOnResults && resultCount >= (hunt.alertThreshold ?? 1);

  // Persist run result
  await ensureHuntResultColumns();
  await db.insert(huntResults).values({
    id: randomUUID(),
    huntId: hunt.id,
    tenantId: hunt.tenantId,
    resultCount,
    triggered,
    durationMs,
    sampleResults: sampleJson ?? undefined,
    error,
  });

  // Update hunt metadata. A refused run has no count: keep the last real one
  // rather than writing a 0 the list would show as "0 events".
  await db
    .update(savedHunts)
    .set({
      lastRunAt: new Date(),
      ...(error ? {} : { lastRunCount: resultCount }),
    })
    .where(eq(savedHunts.id, hunt.id));

  // Raise an alert + notification when a hunt crosses its threshold. `triggered`
  // was persisted into hunt_results but NOTHING consumed it, so an alertOnResults
  // hunt silently produced no alert — unlike the parallel runSavedSearch path. Mirror
  // it: tenant-scoped alert row + WS broadcast. Best-effort (never fail the run).
  if (triggered) {
    try {
      await db.insert(alerts).values({
        tenantId: hunt.tenantId,
        title: `Threat Hunt Alert: ${hunt.name}`,
        description: `Hunt "${hunt.name}" returned ${resultCount} results (threshold ${hunt.alertThreshold ?? 1}).\n\nQuery: ${hunt.query}\n\nAuto-generated by the hunt workbench.`,
        severity: "medium",
        status: "new",
        category: "other",
      } as any);
      wsManager.broadcastToTenant(hunt.tenantId, "hunt_alert", {
        huntId: hunt.id, huntName: hunt.name, resultCount,
      });
      log.info("Hunt alert created", { huntId: hunt.id, name: hunt.name, results: resultCount });
    } catch (err: any) {
      log.error(`Failed to create hunt alert (huntId=${hunt.id}): ${err?.message ?? String(err)}`, { stack: err?.stack });
    }
  }

  return { resultCount, durationMs, triggered, sampleJson, error };
}

// ── Background scheduler ───────────────────────────────────────────────────────

let huntSchedulerTimer: NodeJS.Timeout | null = null;

export function startHuntScheduler() {
  // Double-start guard: a second call would spawn a second 5-minute tick loop
  // (duplicate scheduled-hunt evaluation in this process).
  if (huntSchedulerTimer) return;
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
          // Atomic claim before running: only the worker/node whose UPDATE flips
          // lastRunAt (from the exact value we just read) proceeds. The workerId()>1
          // gate is per-NODE, so in a multi-node cluster every node's worker-1 would
          // otherwise run the SAME hunt each interval — duplicate compute + inflated
          // run history. This CAS makes it exactly-once cluster-wide (mirrors
          // savedSearches.schedulerCycle). runHunt re-sets lastRunAt with the count.
          const claim = await db
            .update(savedHunts)
            .set({ lastRunAt: new Date() })
            .where(and(
              eq(savedHunts.id, hunt.id),
              hunt.lastRunAt ? eq(savedHunts.lastRunAt, hunt.lastRunAt) : sql`${savedHunts.lastRunAt} IS NULL`,
            ));
          if (((claim as any).rowCount ?? 0) === 0) continue; // another node/worker claimed it
          log.info("Scheduler: running hunt", { huntId: hunt.id, name: hunt.name, schedule });
          // Sequential, like savedSearches.schedulerCycle: after a restart every
          // hourly/daily hunt is due at once, and fire-and-forget ran them all
          // concurrently against ExQL.
          try {
            await runHunt(hunt);
          } catch (err) {
            log.error(`Scheduler: hunt run failed (huntId=${hunt.id}): ${(err as any)?.message ?? String(err)}`, { stack: (err as any)?.stack });
          }
        }
      }
    } catch (err) {
      const _e = err as any;
      log.error(`Scheduler tick error: ${_e?.message ?? String(err)}${_e?.cause?.message ? ` | cause: ${_e.cause.message}` : ''}`, { stack: _e?.stack });
    }
  };

  huntSchedulerTimer = setInterval(tick, CHECK_INTERVAL);
  huntSchedulerTimer.unref();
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

      // Store-time hardening: strip control chars + length-cap the text fields.
      const clean: Record<string, any> = { name, description, query, tags };
      sanitizeHuntUpdates(clean);

      const id = randomUUID();
      await db.insert(savedHunts).values({
        id,
        tenantId,
        name: clean.name,
        description: clean.description ?? null,
        query: clean.query,
        tags: clean.tags,
        schedule: schedule || null,
        alertOnResults: alertOnResults === true || alertOnResults === "true",
        alertThreshold: coerceAlertThreshold(alertThreshold),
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

  // Single-item GET (API_GAPS backlog closure). Tenant-scoped in the query, so a
  // cross-tenant id returns 404 — same boundary as the PUT/DELETE below.
  app.get("/api/hunts/:id", isAuthenticated, enforceTenantIsolation, async (req: any, res: any) => {
    try {
      const tenantId: string = req.tenantId;
      const [hunt] = await db
        .select()
        .from(savedHunts)
        .where(and(eq(savedHunts.id, req.params.id), eq(savedHunts.tenantId, tenantId)))
        .limit(1);
      if (!hunt) return res.status(404).json({ error: "Hunt not found" });
      return res.json(hunt);
    } catch (err) {
      log.error(`GET /api/hunts/:id failed: ${(err as any)?.message ?? String((err as any))}`, { stack: (err as any)?.stack });
      return res.status(500).json({ error: "Failed to fetch hunt" });
    }
  });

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

      // Store-time hardening: strip control chars + length-cap the text fields.
      sanitizeHuntUpdates(updates);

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

      // Return 404 when the id isn't in the caller's tenant (or doesn't exist),
      // matching GET/PUT /api/hunts/:id and every sibling DELETE in the codebase.
      // The delete is already tenant-scoped, so cross-tenant deletion is
      // impossible — but the old unconditional 204 falsely reported "deleted" for
      // a hunt the caller can't see, unlike the 404 the read/update paths return.
      const deleted = await db
        .delete(savedHunts)
        .where(and(eq(savedHunts.id, id), eq(savedHunts.tenantId, tenantId)))
        .returning({ id: savedHunts.id });
      if (!deleted.length) return res.status(404).json({ error: "Hunt not found" });

      return res.status(204).send();
    } catch (err) {
      log.error(`DELETE /api/hunts/:id failed: ${(err as any)?.message ?? String((err as any))}`, { stack: (err as any)?.stack });
      return res.status(500).json({ error: "Failed to delete hunt" });
    }
  });

  // ── POST /api/hunts/:id/run — execute now ─────────────────────────────────

  app.post("/api/hunts/:id/run", isAuthenticated, exqlSearchLimiter, exqlInFlightCap, requireAnalyst, async (req: any, res: any) => {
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
        // executeExQL REFUSES with { success:false, error } rather than
        // throwing; this caught only throws, so a refused query came back as a
        // green "0 events found" with the threshold checked against 0.
        if (!exqlResult.success) {
          error = exqlResult.error || "The query could not be executed.";
          log.warn("Hunt run query refused", { huntId: id, error });
        } else {
          results = exqlResult.rows ?? [];
          resultCount = exqlResult.totalCount ?? results.length;
        }
      } catch (err) {
        error = (err as any)?.message ?? "Query execution failed";
        log.warn("Hunt run query error", { huntId: id, error });
      }

      const durationMs = Date.now() - start;
      const triggered = !error && hunt.alertOnResults && resultCount >= (hunt.alertThreshold ?? 1);
      const sampleJson = error ? null : JSON.stringify(results.slice(0, 5));

      // Persist result — the refusal included, so the history reads "refused",
      // not "0 events".
      await ensureHuntResultColumns();
      await db.insert(huntResults).values({
        id: randomUUID(),
        huntId: id,
        tenantId,
        resultCount,
        triggered,
        durationMs,
        sampleResults: sampleJson ?? undefined,
        error: error ?? null,
      });

      // Update hunt stats. A refused run keeps the last real count.
      await db
        .update(savedHunts)
        .set({ lastRunAt: new Date(), ...(error ? {} : { lastRunCount: resultCount }) })
        .where(and(eq(savedHunts.id, id), eq(savedHunts.tenantId, tenantId)));

      // Raise the alert + notification on a threshold crossing, exactly as the
      // scheduler's runHunt() does. This manual "Run now" path previously persisted
      // `triggered` but consumed it nowhere, so an alertOnResults hunt fired an alert
      // when the scheduler ran it but NOT when an analyst ran it by hand — an
      // inconsistency (the scheduler path was fixed for this in Round 68; the manual
      // path was missed). Best-effort so it never fails the run.
      if (triggered) {
        try {
          await db.insert(alerts).values({
            tenantId: hunt.tenantId,
            title: `Threat Hunt Alert: ${hunt.name}`,
            description: `Hunt "${hunt.name}" returned ${resultCount} results (threshold ${hunt.alertThreshold ?? 1}).\n\nQuery: ${hunt.query}\n\nAuto-generated by the hunt workbench.`,
            severity: "medium",
            status: "new",
            category: "other",
          } as any);
          wsManager.broadcastToTenant(hunt.tenantId, "hunt_alert", {
            huntId: hunt.id, huntName: hunt.name, resultCount,
          });
          log.info("Hunt alert created (manual run)", { huntId: hunt.id, name: hunt.name, results: resultCount });
        } catch (alertErr: any) {
          log.error("Failed to create hunt alert (manual)", { huntId: hunt.id, error: alertErr?.message ?? String(alertErr), stack: alertErr?.stack });
        }
      }

      // Cap the rows returned to the client. ExQL already bounds a query to 10k
      // rows, but returning all of them per "Run now" (repeatable) is a large
      // response-payload amplifier — return a bounded sample plus the true count.
      const RUN_RESPONSE_ROW_CAP = 1000;
      const truncated = results.length > RUN_RESPONSE_ROW_CAP;
      return res.json({
        // The query that ran — the SAVED one. The editor saves an edited
        // query before asking for a run, so what ran is what is on screen.
        query: hunt.query,
        resultCount,
        results: truncated ? results.slice(0, RUN_RESPONSE_ROW_CAP) : results,
        returnedRows: truncated ? RUN_RESPONSE_ROW_CAP : results.length,
        truncated,
        durationMs,
        triggered,
        error,
      });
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
