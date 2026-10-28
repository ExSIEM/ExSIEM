/**
 * GET /api/soc-command-center/overview — the SOC Command Center's aggregates,
 * counted in SQL over a stated window.
 *
 * WHAT WAS WRONG. The page fetched `/api/offenses?limit=50` — the 50 most
 * recently UPDATED offenses, whatever their age or status — and built its
 * "Last 7 Days" severity timeline, the category breakdown, the attack-source
 * table, mean time to detect and the analyst-workload strip from those rows in
 * the browser. On any tenant with more than fifty offenses every one of those
 * views was a sample of whatever had been touched lately: the timeline under-
 * counted the week, a category that had not been edited recently vanished, and
 * the workload strip's "N total open" was the open subset of fifty rows.
 *
 * WHAT IT IS NOW. One request, five aggregates, each over a population the
 * response names:
 *   - `timeline`, `categories`, `sources`, `mttd`: offenses CREATED in the
 *     last `days` days (1–30, default 7), every one of them;
 *   - `workload`: the ACTIVE queue — status open or investigating, the same
 *     definition /api/offenses/counts and the queue page use — by assignee,
 *     with no window, because it is the queue as it stands.
 *
 * A bounded module: the route layer only registers it.
 *
 * #StumpIndustriesLLC;)
 */
import type { Express, Response } from "express";
import { sql } from "drizzle-orm";
import { db } from "../db";
import { isAuthenticated } from "../auth";
import { apiLimiter, enforceTenantIsolation } from "../security";
import { scopeTenantIds } from "../tenantScope";
import { asyncHandler } from "../lib/asyncHandler";
import { createChildLogger } from "../logger";

const log = createChildLogger("routes:soc-command-center");

export const SOC_OVERVIEW_MAX_DAYS = 30;
export const SOC_OVERVIEW_DEFAULT_DAYS = 7;
/** The one definition of "active" the page uses — stated in the response. */
export const SOC_ACTIVE_DEFINITION = "open or investigating";

export interface SocOverview {
  window: { days: number; since: string; until: string };
  activeDefinition: string;
  /** One row per day in the window, oldest first, offenses created that day by severity (UTC days). */
  timeline: Array<{ date: string; label: string; critical: number; high: number; medium: number; low: number }>;
  /** Offenses created in the window, by category, most first (top 10). */
  categories: Array<{ name: string; count: number; topSeverity: string }>;
  /** Offenses created in the window, by detecting source, most first (top 10). */
  sources: Array<{ source: string; type: string; count: number; severity: string; lastSeen: string | null }>;
  /** The active queue by assignee; `assignedTo` null is unassigned. */
  workload: { entries: Array<{ assignedTo: string | null; count: number }>; total: number };
  /** Mean first_seen → created_at over the window's offenses, in hours; null without a sample. */
  mttd: { avgHours: number | null; samples: number };
}

const DAY_LABELS = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
const SEVERITY_RANK = sql`CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END`;

/** 1..SOC_OVERVIEW_MAX_DAYS; anything else is the default. */
export function clampOverviewDays(raw: unknown): number {
  const n = Number(raw);
  if (!Number.isInteger(n) || n < 1 || n > SOC_OVERVIEW_MAX_DAYS) return SOC_OVERVIEW_DEFAULT_DAYS;
  return n;
}

/**
 * `tenantId` is one tenant, every tenant (null — the superadmin all-tenants
 * view) or, in the aggregated view (tenant hierarchy, phase 3), the parent's
 * SET: its own rows plus those of every tenant aggregating to it.
 */
export async function buildSocOverview(tenantId: string | string[] | null | undefined, days: number, now = new Date()): Promise<SocOverview> {
  const tf = Array.isArray(tenantId)
    ? (tenantId.length === 1 ? sql`tenant_id = ${tenantId[0]}` : sql`tenant_id IN (${sql.join(tenantId.map((id) => sql`${id}`), sql`, `)})`)
    : tenantId ? sql`tenant_id = ${tenantId}` : sql`TRUE`;
  // The window is `days` whole UTC days ending today, so the timeline's last
  // bucket is today and the first is (days − 1) days ago.
  const todayUtc = Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate());
  const since = new Date(todayUtc - (days - 1) * 86_400_000);

  const [dayRows, catRows, srcRows, workRows, mttdRows] = await Promise.all([
    db.execute(sql`
      SELECT to_char(date_trunc('day', created_at), 'YYYY-MM-DD') AS day,
             COALESCE(severity, 'low') AS severity, COUNT(*)::int AS n
      FROM offenses WHERE ${tf} AND created_at >= ${since}
      GROUP BY 1, 2
    `).then((r: any) => (r.rows ?? []) as any[]),
    db.execute(sql`
      SELECT COALESCE(NULLIF(category, ''), 'unknown') AS name, COUNT(*)::int AS n,
             (array_agg(COALESCE(severity, 'low') ORDER BY ${SEVERITY_RANK}))[1] AS top_severity
      FROM offenses WHERE ${tf} AND created_at >= ${since}
      GROUP BY 1 ORDER BY n DESC, name ASC LIMIT 10
    `).then((r: any) => (r.rows ?? []) as any[]),
    db.execute(sql`
      SELECT source, COUNT(*)::int AS n,
             (array_agg(COALESCE(severity, 'low') ORDER BY ${SEVERITY_RANK}))[1] AS severity,
             (array_agg(COALESCE(NULLIF(category, ''), 'unknown') ORDER BY created_at DESC))[1] AS type,
             MAX(COALESCE(last_updated, created_at)) AS last_seen
      FROM offenses WHERE ${tf} AND created_at >= ${since} AND source IS NOT NULL AND source <> ''
      GROUP BY source ORDER BY n DESC, source ASC LIMIT 10
    `).then((r: any) => (r.rows ?? []) as any[]),
    db.execute(sql`
      SELECT assigned_to, COUNT(*)::int AS n
      FROM offenses WHERE ${tf} AND status IN ('open', 'investigating')
      GROUP BY assigned_to ORDER BY n DESC LIMIT 100
    `).then((r: any) => (r.rows ?? []) as any[]),
    db.execute(sql`
      SELECT AVG(EXTRACT(EPOCH FROM (created_at - first_seen))) / 3600.0 AS avg_hours, COUNT(*)::int AS samples
      FROM offenses WHERE ${tf} AND created_at >= ${since}
        AND first_seen IS NOT NULL AND created_at IS NOT NULL AND created_at >= first_seen
    `).then((r: any) => (r.rows ?? []) as any[]),
  ]);

  const byDay = new Map<string, { critical: number; high: number; medium: number; low: number }>();
  for (let i = 0; i < days; i++) {
    const d = new Date(since.getTime() + i * 86_400_000);
    byDay.set(d.toISOString().slice(0, 10), { critical: 0, high: 0, medium: 0, low: 0 });
  }
  for (const r of dayRows) {
    const bucket = byDay.get(String(r.day));
    const sev = String(r.severity) as "critical" | "high" | "medium" | "low";
    if (bucket && sev in bucket) bucket[sev] += Number(r.n) || 0;
  }
  const timeline = [...byDay.entries()].map(([date, counts]) => ({
    date,
    label: DAY_LABELS[new Date(`${date}T00:00:00Z`).getUTCDay()],
    ...counts,
  }));

  const workloadEntries = workRows.map((r: any) => ({ assignedTo: r.assigned_to ? String(r.assigned_to) : null, count: Number(r.n) || 0 }));
  const avg = mttdRows[0]?.avg_hours;

  return {
    window: { days, since: since.toISOString(), until: now.toISOString() },
    activeDefinition: SOC_ACTIVE_DEFINITION,
    timeline,
    categories: catRows.map((r: any) => ({ name: String(r.name), count: Number(r.n) || 0, topSeverity: String(r.top_severity ?? "low") })),
    sources: srcRows.map((r: any) => ({
      source: String(r.source),
      type: String(r.type ?? "unknown"),
      count: Number(r.n) || 0,
      severity: String(r.severity ?? "low"),
      lastSeen: r.last_seen ? new Date(r.last_seen).toISOString() : null,
    })),
    workload: { entries: workloadEntries, total: workloadEntries.reduce((s: number, e: { count: number }) => s + e.count, 0) },
    mttd: { avgHours: avg === null || avg === undefined ? null : Number(avg), samples: Number(mttdRows[0]?.samples) || 0 },
  };
}

/**
 * enforceTenantIsolation is an async function. Passed bare to app.get it trips
 * no-misused-promises — Express 4 cannot await a middleware, so a rejection
 * would be dropped — and this module starts with a lint baseline of zero.
 * Wrapped through asyncHandler so a rejection reaches next(), and declared as
 * a named function so the route inventory still shows which guard this is.
 */
const tenantIsolation = asyncHandler(enforceTenantIsolation);
// The route inventory records guards by function name and the route-scope
// ratchet reads the registration line for `tenantIsolation`/`enforceTenantIsolation`;
// a wrapper called anything else reads as a route with no isolation.
Object.defineProperty(tenantIsolation, "name", { value: "enforceTenantIsolation" });

export function registerSocCommandCenterRoutes(app: Express): void {
  app.get("/api/soc-command-center/overview", apiLimiter, isAuthenticated, tenantIsolation, asyncHandler(async (req: any, res: Response) => {
    try {
      res.set("Cache-Control", "private, no-store");
      res.json(await buildSocOverview(scopeTenantIds(req), clampOverviewDays(req.query?.days)));
    } catch (err: any) {
      log.error(`GET /api/soc-command-center/overview failed: ${err?.message ?? String(err)}`, { stack: err?.stack });
      res.status(500).json({ message: "Failed to build the SOC overview" });
    }
  }));
}
