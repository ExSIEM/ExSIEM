/**
 * ExSIEM Saved Searches v2.0 — DB-backed
 *
 * Save ExQL queries with optional schedules and alerting.
 * Equivalent to: Splunk saved searches, QRadar saved searches,
 * Sentinel analytics rules, Elastic detection rules.
 *
 * Storage: PostgreSQL via Drizzle ORM (persists across restarts)
 * Run history: in-memory ring buffer (last 50 per search)
 *
 * #StumpIndustriesLLC;)
 */

import { cycleWatch, LONG_CYCLE_LIMIT_MS } from "./cycleWatch";
import { executeExQL, type ExQLResult } from "./exqlEngine";
import { db } from "./db";
import { alerts, savedSearches as savedSearchesTable } from "@shared/schema";
import { eq, and, desc, sql, isNull } from "drizzle-orm";
import { createChildLogger } from "./logger";
import { wsManager } from "./websocket";

const log = createChildLogger("saved-searches");

/**
 * Cap how many rows we materialise into the cached_rows JSONB column.
 *
 * 500 covers the analyst-display sweet spot (one screenful at typical
 * row heights) without bloating the saved_searches table when a user
 * pins a query that legitimately returns 100k rows. The full live
 * execution is always reachable via runSavedSearch — the cache is
 * just the "first page, instantly".
 */
const CACHED_RESULT_MAX_ROWS = 500;

/**
 * Lazy ensure for the cached_rows / cached_at columns. Mirrors the
 * pattern used by storageTieringEngine and coldTierQuery — keeps
 * older installs working without a manual drizzle-kit push.
 *
 * IMPORTANT: also invoked from the saved-search scheduler boot path
 * (startSavedSearchScheduler) so the columns exist *before* the GET
 * cached endpoint can be hit — otherwise a fresh install crashes the
 * first dashboard load with "column does not exist".
 */
let _cacheColsEnsured = false;
export async function ensureCacheColumns(): Promise<void> {
  if (_cacheColsEnsured) return;
  try {
    await db.execute(sql`ALTER TABLE saved_searches ADD COLUMN IF NOT EXISTS cached_rows JSONB`);
    await db.execute(sql`ALTER TABLE saved_searches ADD COLUMN IF NOT EXISTS cached_total_count INTEGER`);
    await db.execute(sql`ALTER TABLE saved_searches ADD COLUMN IF NOT EXISTS cached_at TIMESTAMP`);
    _cacheColsEnsured = true;
  } catch (err: any) {
    log.warn(`Could not ensure cache columns: ${err?.message ?? String(err)}`);
  }
}

/**
 * Coerce a request-supplied alertMinResults into a bounded positive integer.
 *
 * The alert threshold ("fire when the scheduled search returns >= N rows") binds
 * into an int column and gates alert firing. The route previously gated it with
 * `Number.isFinite(alertMinResults)` on the RAW body value — but Number.isFinite
 * does NOT coerce, so a string threshold ("100") — which arrives via
 * application/x-www-form-urlencoded (express.urlencoded is enabled) or any JSON
 * client that serialises the number as a string — returned false and the value
 * silently fell back to 1. Effect: a search meant to alert only at >=100 results
 * instead alerts on the FIRST matching row (alert-storm) and the analyst's
 * configured threshold is silently discarded. Mirror the hunt-workbench sibling
 * (coerceAlertThreshold), which does Number(v) first, so string/number/float all
 * coerce to the same bounded integer.
 */
export function coerceAlertMinResults(v: any): number {
  const n = Number(v);
  return Number.isFinite(n) ? Math.max(1, Math.min(100_000, Math.floor(n))) : 1;
}

// ── Types ────────────────────────────────────────────────────────────────────

export interface SavedSearch {
  id: string;
  tenantId: string;
  name: string;
  query: string;
  description?: string;
  schedule?: string;
  isEnabled: boolean;
  alertOnResults: boolean;
  alertSeverity: "critical" | "high" | "medium" | "low";
  alertMinResults: number;
  createdBy?: string;
  createdAt: Date;
  updatedAt: Date;
  lastRunAt?: Date;
  lastRunResults?: number;
  lastRunMs?: number;
  runCount: number;
  tags: string[];
  // Policy propagation (tenant hierarchy, phase 2b): listed read-only and
  // runnable on demand in every tenant below the owner whose links allow it,
  // from this one row; a child may opt out only where childMayDisable is set.
  // The schedule, the alerting and the result cache stay with the owner.
  appliesToChildren: boolean;
  childMayDisable: boolean;
}

export interface RunResult {
  searchId: string;
  searchName: string;
  query: string;
  result: ExQLResult;
  alertCreated: boolean;
  runAt: Date;
}

// ── In-memory run history (ephemeral, not persisted) ─────────────────────────
const runHistory = new Map<string, RunResult[]>();

// ── DB helpers ───────────────────────────────────────────────────────────────

function rowToSearch(row: any): SavedSearch {
  return {
    id: row.id,
    tenantId: row.tenantId,
    name: row.name,
    query: row.query,
    description: row.description ?? undefined,
    schedule: row.schedule ?? undefined,
    isEnabled: row.isEnabled,
    alertOnResults: row.alertOnResults,
    alertSeverity: (row.alertSeverity ?? "medium") as SavedSearch["alertSeverity"],
    alertMinResults: row.alertMinResults ?? 1,
    createdBy: row.createdBy ?? undefined,
    createdAt: row.createdAt instanceof Date ? row.createdAt : new Date(row.createdAt),
    updatedAt: row.updatedAt instanceof Date ? row.updatedAt : new Date(row.updatedAt),
    lastRunAt: row.lastRunAt ? (row.lastRunAt instanceof Date ? row.lastRunAt : new Date(row.lastRunAt)) : undefined,
    lastRunResults: row.lastRunResults ?? undefined,
    lastRunMs: row.lastRunMs ?? undefined,
    runCount: row.runCount ?? 0,
    tags: Array.isArray(row.tags) ? row.tags : [],
    appliesToChildren: row.appliesToChildren === true,
    childMayDisable: row.childMayDisable === true,
  };
}
export { rowToSearch };

// ── CRUD ─────────────────────────────────────────────────────────────────────

export async function listSavedSearches(tenantId: string): Promise<SavedSearch[]> {
  const rows = await db.select().from(savedSearchesTable)
    .where(eq(savedSearchesTable.tenantId, tenantId))
    .orderBy(desc(savedSearchesTable.updatedAt))
    .limit(500);
  return rows.map(rowToSearch);
}

export async function getSavedSearch(id: string, tenantId?: string): Promise<SavedSearch | null> {
  const where = tenantId
    ? and(eq(savedSearchesTable.id, id), eq(savedSearchesTable.tenantId, tenantId))
    : eq(savedSearchesTable.id, id);
  const [row] = await db.select().from(savedSearchesTable).where(where).limit(1);
  return row ? rowToSearch(row) : null;
}

export async function createSavedSearch(data: Omit<SavedSearch, "id" | "createdAt" | "updatedAt" | "runCount" | "lastRunAt" | "lastRunResults" | "lastRunMs" | "appliesToChildren" | "childMayDisable"> & { appliesToChildren?: boolean; childMayDisable?: boolean }): Promise<SavedSearch> {
  const [row] = await db.insert(savedSearchesTable).values({
    tenantId: data.tenantId,
    name: data.name,
    query: data.query,
    description: data.description,
    schedule: data.schedule,
    isEnabled: data.isEnabled ?? true,
    alertOnResults: data.alertOnResults ?? false,
    alertSeverity: data.alertSeverity ?? "medium",
    alertMinResults: data.alertMinResults ?? 1,
    tags: data.tags ?? [],
    createdBy: data.createdBy,
    appliesToChildren: data.appliesToChildren === true,
    childMayDisable: data.appliesToChildren === true && data.childMayDisable === true,
  }).returning();
  log.info("Saved search created", { id: row.id, name: row.name, schedule: row.schedule });
  return rowToSearch(row);
}

export async function updateSavedSearch(id: string, updates: Partial<SavedSearch>, tenantId?: string): Promise<SavedSearch | null> {
  const allowed: Record<string, any> = {};
  const fields = ["name", "description", "query", "schedule", "isEnabled", "tags", "alertOnResults", "alertSeverity", "alertMinResults", "appliesToChildren", "childMayDisable"] as const;
  for (const f of fields) {
    if (updates[f] !== undefined) allowed[f] = updates[f];
  }
  // The allowance means nothing without propagation: turning propagation off withdraws it.
  if (updates.appliesToChildren === false) allowed.childMayDisable = false;
  if (Object.keys(allowed).length === 0) return getSavedSearch(id);
  allowed.updatedAt = new Date();
  // Changing the query invalidates the materialised result cache. Without this,
  // the /cached read path keeps serving the OLD query's rows (with cached:true)
  // under the NEW query until the next run — misleading on pinned dashboards.
  if (allowed.query !== undefined) {
    await ensureCacheColumns();
    allowed.cachedRows = null;
    allowed.cachedTotalCount = null;
    allowed.cachedAt = null;
  }
  const whereClause = tenantId
    ? and(eq(savedSearchesTable.id, id), eq(savedSearchesTable.tenantId, tenantId))
    : eq(savedSearchesTable.id, id);
  const [row] = await db.update(savedSearchesTable).set(allowed).where(whereClause).returning();
  return row ? rowToSearch(row) : null;
}

export async function deleteSavedSearch(id: string, tenantId?: string): Promise<boolean> {
  const whereClause = tenantId
    ? and(eq(savedSearchesTable.id, id), eq(savedSearchesTable.tenantId, tenantId))
    : eq(savedSearchesTable.id, id);
  const result = await db.delete(savedSearchesTable).where(whereClause).returning({ id: savedSearchesTable.id });
  const deleted = result.length > 0;
  // Only evict the in-memory run history AFTER the tenant-scoped DB delete
  // confirms the caller actually owned this search. Doing it unconditionally let
  // an analyst in tenant A drop tenant B's ephemeral run-history cache for a known
  // search id (the DB delete correctly 404s, but the eviction had already fired).
  if (deleted) runHistory.delete(id);
  return deleted;
}

export function getRunHistory(searchId: string): RunResult[] {
  return (runHistory.get(searchId) || []).slice(0, 50);
}

// ── Execute a Saved Search ───────────────────────────────────────────────────

export async function runSavedSearch(id: string, tenantId?: string): Promise<RunResult | null> {
  const search = await getSavedSearch(id, tenantId);
  if (!search) return null;

  const t0 = Date.now();
  const result = await executeExQL(search.query, search.tenantId);
  const duration = Date.now() - t0;

  // Materialise the result into the cache row so the read endpoint
  // can serve dashboard pins in O(1) instead of re-running ExQL.
  // Cap rows so a 100k-row result doesn't bloat the row.
  await ensureCacheColumns();

  // Persist execution stats always; the materialised CACHE only on a SUCCESSFUL
  // run. executeExQL returns a graceful { success:false, totalCount:0, rows:[] }
  // on a transient failure (parse error, tier timeout, …) rather than throwing,
  // so unconditionally writing cachedRows/cachedTotalCount/cachedAt would clobber
  // the last-good materialised result with an empty set stamped cachedAt=now —
  // and the /cached endpoint would then serve `cached:true` with 0 rows, silently
  // blanking a pinned dashboard until the next healthy run. Keep the prior cache
  // intact across a failed refresh; only overwrite it with real, complete data.
  const setValues: Record<string, any> = {
    lastRunAt: new Date(),
    // A failed run has no result count: keep the last good one rather than
    // writing 0, which the page showed as "Last results: 0".
    lastRunResults: result.success ? result.totalCount : sql`${savedSearchesTable.lastRunResults}`,
    lastRunMs: duration,
    runCount: sql`${savedSearchesTable.runCount} + 1`,
    updatedAt: new Date(),
  };
  if (result.success) {
    setValues.cachedRows = (Array.isArray(result.rows)
      ? result.rows.slice(0, CACHED_RESULT_MAX_ROWS)
      : []) as any;
    setValues.cachedTotalCount = result.totalCount ?? null;
    setValues.cachedAt = new Date();
  }
  await db.update(savedSearchesTable).set(setValues).where(eq(savedSearchesTable.id, id));

  let alertCreated = false;

  if (search.alertOnResults && result.success && result.totalCount >= search.alertMinResults) {
    try {
      await db.insert(alerts).values({
        tenantId: search.tenantId,
        title: `Saved Search Alert: ${search.name}`,
        description: `Scheduled query "${search.name}" returned ${result.totalCount} results.\n\nQuery: ${search.query}\n\nThis alert was auto-generated by a saved search.`,
        severity: search.alertSeverity || "medium",
        status: "new",
        category: "other",
      } as any);
      alertCreated = true;

      wsManager.broadcastToTenant(search.tenantId, "saved_search_alert", {
        searchId: id,
        searchName: search.name,
        resultCount: result.totalCount,
        severity: search.alertSeverity,
      });

      log.info("Saved search alert created", { id, name: search.name, results: result.totalCount });
    } catch (err: any) {
      log.error(`Failed to create saved search alert: ${err?.message ?? String(err)}`, { stack: err?.stack, searchId: id });
    }
  }

  const runResult: RunResult = {
    searchId: id,
    searchName: search.name,
    query: search.query,
    result,
    alertCreated,
    runAt: new Date(),
  };

  if (!runHistory.has(id)) runHistory.set(id, []);
  const hist = runHistory.get(id)!;
  hist.unshift(runResult);
  if (hist.length > 50) hist.length = 50;

  return runResult;
}

// ── Scheduler ────────────────────────────────────────────────────────────────

function parseCronMinutes(cron: string): number | null {
  const parts = cron.trim().split(/\s+/);
  if (parts.length !== 5) return null;
  const [minute, hour, dom, month, dow] = parts;

  // */N * * * * — every N minutes
  const everyN = minute.match(/^\*\/(\d+)$/);
  if (everyN && hour === "*" && dom === "*" && month === "*" && dow === "*") {
    return parseInt(everyN[1], 10);
  }
  // N */H * * * — every H hours (interval on the HOUR field, at a fixed minute).
  // The app's own "Every 6 hours" preset emits "0 */6 * * *"; without this branch
  // it fell through every case to null and the scheduler skipped the search forever
  // (enabled, badge shown, but never executed — only a manual Run worked).
  const everyH = hour.match(/^\*\/(\d+)$/);
  if (/^\d+$/.test(minute) && everyH && dom === "*" && month === "*" && dow === "*") {
    return parseInt(everyH[1], 10) * 60;
  }
  // N * * * * — hourly (at a specific minute)
  if (/^\d+$/.test(minute) && hour === "*" && dom === "*" && month === "*" && dow === "*") {
    return 60;
  }
  // N N * * * — daily (specific hour:minute, any day)
  if (/^\d+$/.test(minute) && /^\d+$/.test(hour) && dom === "*" && month === "*" && dow === "*") {
    return 1440;
  }
  // N N * * N — weekly (specific day of week)
  if (/^\d+$/.test(minute) && /^\d+$/.test(hour) && dom === "*" && month === "*" && /^\d+$/.test(dow)) {
    return 10080;
  }
  return null;
}

let schedulerTimer: NodeJS.Timeout | null = null;
let schedulerRunning = false;

/** Notices this job if a run never finishes, and lets the next tick run it (server/cycleWatch.ts). */
const _watch_saved_search_scheduler = cycleWatch("saved-search-scheduler", { limitMs: LONG_CYCLE_LIMIT_MS });
async function schedulerCycle(): Promise<void> {
  if (_watch_saved_search_scheduler.busy(schedulerRunning)) {
    log.warn("Scheduler cycle already in-flight, skipping overlap");
    return;
  }
  schedulerRunning = true;
  try {
    const now = Date.now();
    // Load all enabled scheduled searches from DB each cycle
    let searches: SavedSearch[] = [];
    try {
      const rows = await db.select().from(savedSearchesTable)
        .where(and(eq(savedSearchesTable.isEnabled, true), sql`${savedSearchesTable.schedule} IS NOT NULL`))
        .limit(1000);
      searches = rows.map(rowToSearch);
    } catch (err: any) {
      log.error(`Scheduler failed to load searches: ${err?.message ?? String(err)}${err?.cause?.message ? ` | cause: ${err.cause.message}` : ''}`, { stack: err?.stack });
      return;
    }

    for (const search of searches) {
      if (!search.schedule) continue;
      const intervalMinutes = parseCronMinutes(search.schedule);
      if (!intervalMinutes) continue;

      const lastRun = search.lastRunAt?.getTime() || 0;
      const intervalMs = intervalMinutes * 60000;

      if (now - lastRun >= intervalMs) {
        // Atomically claim the run before executing. In a multi-node cluster
        // each leader worker reads the same stale last_run_at and would both run
        // the search (and fire duplicate notifications). The conditional UPDATE
        // (matching the exact last_run_at we read, or NULL) lets one node win;
        // the losers match no row and skip. runSavedSearch re-stamps last_run_at
        // on completion.
        let claimed = false;
        try {
          const rows = await db.update(savedSearchesTable)
            .set({ lastRunAt: new Date() })
            .where(and(
              eq(savedSearchesTable.id, search.id),
              search.lastRunAt
                ? eq(savedSearchesTable.lastRunAt, search.lastRunAt)
                : isNull(savedSearchesTable.lastRunAt),
            ))
            .returning({ id: savedSearchesTable.id });
          claimed = rows.length > 0;
        } catch (err: any) {
          log.error(`Scheduled search claim failed: ${err?.message ?? String(err)}`, { stack: err?.stack, id: search.id });
        }
        if (!claimed) continue;
        try {
          await runSavedSearch(search.id, search.tenantId);
        } catch (err: any) {
          log.error(`Scheduled search failed: ${err?.message ?? String(err)}`, { stack: err?.stack, id: search.id, name: search.name });
        }
      }
    }
  } finally {
    schedulerRunning = false;
  }
}

export function startSavedSearchScheduler(): void {
  // Double-start guard: a second call would orphan the prior interval —
  // stopSavedSearchScheduler can only clear the most-recent handle.
  if (schedulerTimer) return;
  log.info("Saved search scheduler starting (DB-backed)");
  // Ensure cache columns exist before the GET /api/saved-searches/:id/cached
  // endpoint can be hit on a fresh install. The lazy ensure path inside
  // runSavedSearch only fires when a search is actually run; the cache
  // read path needs the columns to exist before that.
  ensureCacheColumns().catch((err: any) =>
    log.warn(`ensureCacheColumns at boot failed: ${err?.message ?? String(err)}`),
  );
  schedulerTimer = setInterval(schedulerCycle, 60_000);
  schedulerTimer.unref();
}

export function stopSavedSearchScheduler(): void {
  if (schedulerTimer) { clearInterval(schedulerTimer); schedulerTimer = null; }
  log.info("Saved search scheduler stopped");
}

// ── Cached materialised result accessor (restored) ──
export interface CachedResult {
  searchId: string;
  searchName: string;
  query: string;
  cached: boolean;
  cachedAt: Date | null;
  rows: any[];
  totalCount: number | null;
  /** True if this run captured the full result set (totalCount <= cap). */
  complete: boolean;
}
export async function getSavedSearchCachedResult(
  id: string,
  tenantId?: string,
): Promise<CachedResult | null> {
  await ensureCacheColumns();
  const search = await getSavedSearch(id);
  if (!search) return null;
  if (tenantId && search.tenantId !== tenantId) return null; // tenant scoping
  const row = await db.select({
    cachedRows: (savedSearchesTable as any).cachedRows,
    cachedTotalCount: (savedSearchesTable as any).cachedTotalCount,
    cachedAt: (savedSearchesTable as any).cachedAt,
  }).from(savedSearchesTable).where(eq(savedSearchesTable.id, id)).limit(1);
  const r = row[0];
  if (!r || !r.cachedAt) {
    return {
      searchId: id,
      searchName: search.name,
      query: search.query,
      cached: false,
      cachedAt: null,
      rows: [],
      totalCount: null,
      complete: false,
    };
  }
  const rows = Array.isArray(r.cachedRows) ? r.cachedRows as any[] : [];
  return {
    searchId: id,
    searchName: search.name,
    query: search.query,
    cached: true,
    cachedAt: r.cachedAt as Date,
    rows,
    totalCount: r.cachedTotalCount ?? null,
    complete: (r.cachedTotalCount ?? 0) <= rows.length,
  };
}

