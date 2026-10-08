/**
 * The 7-day analyst coverage heatmap, measured from recorded work.
 *
 * WHAT WAS WRONG. GET /api/soc-metrics/team-summary filled weekday 08–18 with
 * round(analysts × 0.7) and every other cell with 0, then — because the cells
 * it had just zeroed were zero — always added the weakness "No analyst
 * coverage between midnight and 6am". The page rendered both as measured.
 *
 * WHAT IT IS NOW. Each cell is the number of DISTINCT analysts with recorded
 * activity in that hour of that weekday over the last 7 days, read from the
 * tables where analyst work leaves a row: case_activities (performed_by),
 * offense_activities (user_id, through the offense's tenant) and alert_notes
 * (user_id, through the alert's tenant). Hours are UTC — the tables store
 * timestamps without a zone, written by the server's clock. A table that does
 * not exist on this install is skipped and named in `sources`, so a partial
 * measurement says what it measured. With no activity at all the grid is
 * empty and `activityRows` is 0: the page then says "no activity recorded"
 * rather than painting zeros as a measurement. The midnight weakness is
 * raised only from a measured grid whose 00:00–06:00 cells are all empty.
 *
 * #StumpIndustriesLLC;)
 */
import { sql } from "drizzle-orm";
import { db } from "./db";

export const COVERAGE_WINDOW_DAYS = 7;
export const COVERAGE_DAY_LABELS = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];

export interface CoverageCell { day: string; hour: number; count: number }

export interface CoverageMeta {
  windowDays: number;
  since: string;
  timezone: "UTC";
  /** Activity rows found in the window across every source that exists. */
  activityRows: number;
  /** Distinct analysts seen in the window. */
  analysts: number;
  /** The activity tables that were read; a missing table is absent here. */
  sources: string[];
  /** True when something was recorded, so the grid is a measurement. */
  measured: boolean;
}

export interface AnalystCoverage {
  grid: CoverageCell[];
  meta: CoverageMeta;
  /** A measured grid with nothing recorded between 00:00 and 06:00 UTC on any day. */
  overnightGap: boolean;
}

/** Fold hour-of-day × weekday rows (dow 0 = Sunday) into the 7×24 grid, Monday first. */
export function foldCoverageRows(rows: ReadonlyArray<{ dow?: unknown; hr?: unknown; analysts?: unknown }>): CoverageCell[] {
  const byKey = new Map<string, number>();
  for (const r of rows) {
    const dow = Number(r.dow), hr = Number(r.hr);
    if (!Number.isInteger(dow) || !Number.isInteger(hr) || dow < 0 || dow > 6 || hr < 0 || hr > 23) continue;
    byKey.set(`${dow}-${hr}`, Number(r.analysts) || 0);
  }
  const grid: CoverageCell[] = [];
  for (const dow of [1, 2, 3, 4, 5, 6, 0]) {
    for (let hr = 0; hr < 24; hr++) grid.push({ day: COVERAGE_DAY_LABELS[dow], hour: hr, count: byKey.get(`${dow}-${hr}`) ?? 0 });
  }
  return grid;
}

/** The overnight rule, on a grid: true when every 00:00–05:59 cell is empty. */
export function hasOvernightGap(grid: ReadonlyArray<CoverageCell>): boolean {
  return grid.length > 0 && grid.filter((c) => c.hour >= 0 && c.hour < 6).every((c) => c.count === 0);
}

/**
 * Each source as a SELECT of (user_id, created_at) over its own columns, with
 * the tenant filter, the window and the not-null guard spelled against the
 * aliased table — a WHERE cannot use the SELECT's aliases, and both
 * offense_activities and offenses carry a created_at.
 */
const SOURCES: ReadonlyArray<{ table: string; via: string | null; select: (tenantId: string, since: Date) => ReturnType<typeof sql> }> = [
  { table: "case_activities", via: null, select: (t, s) => sql`SELECT ca.performed_by AS user_id, ca.created_at AS created_at FROM case_activities ca WHERE ca.tenant_id = ${t} AND ca.created_at >= ${s} AND ca.performed_by IS NOT NULL` },
  { table: "offense_activities", via: "offenses", select: (t, s) => sql`SELECT oa.user_id AS user_id, oa.created_at AS created_at FROM offense_activities oa JOIN offenses o ON o.id = oa.offense_id WHERE o.tenant_id = ${t} AND oa.created_at >= ${s} AND oa.user_id IS NOT NULL` },
  { table: "alert_notes", via: "alerts", select: (t, s) => sql`SELECT an.user_id AS user_id, an.created_at AS created_at FROM alert_notes an JOIN alerts a ON a.id = an.alert_id WHERE a.tenant_id = ${t} AND an.created_at >= ${s} AND an.user_id IS NOT NULL` },
];

async function existingTables(names: readonly string[]): Promise<Set<string>> {
  // One placeholder per name: drizzle expands a JS array into a tuple, which
  // `= ANY($1::text[])` cannot take.
  const r: any = await db.execute(sql`
    SELECT table_name FROM information_schema.tables
    WHERE table_schema = 'public' AND table_name IN (${sql.join(names.map((n) => sql`${n}`), sql`, `)})
  `);
  return new Set(((r.rows ?? []) as any[]).map((x) => String(x.table_name)));
}

export async function buildAnalystCoverage(tenantId: string, now = new Date()): Promise<AnalystCoverage> {
  const since = new Date(now.getTime() - COVERAGE_WINDOW_DAYS * 86_400_000);
  const present = await existingTables([...SOURCES.map((s) => s.table), "offenses", "alerts"]);
  const usable = SOURCES.filter((s) => present.has(s.table) && (!s.via || present.has(s.via)));
  const sources = usable.map((s) => s.table);

  const empty = (): AnalystCoverage => ({
    grid: [],
    meta: { windowDays: COVERAGE_WINDOW_DAYS, since: since.toISOString(), timezone: "UTC", activityRows: 0, analysts: 0, sources, measured: false },
    overnightGap: false,
  });
  if (usable.length === 0) return empty();

  // UNION ALL of every usable source, each tenant-scoped and windowed.
  const union = sql.join(usable.map((s) => s.select(tenantId, since)), sql` UNION ALL `);
  const r: any = await db.execute(sql`
    WITH acts AS (${union})
    SELECT EXTRACT(DOW FROM created_at)::int AS dow, EXTRACT(HOUR FROM created_at)::int AS hr,
           COUNT(DISTINCT user_id)::int AS analysts, COUNT(*)::int AS actions
    FROM acts GROUP BY 1, 2
  `);
  const rows = (r.rows ?? []) as any[];
  const activityRows = rows.reduce((s, x) => s + (Number(x.actions) || 0), 0);
  if (activityRows === 0) return empty();

  const distinct: any = await db.execute(sql`WITH acts AS (${union}) SELECT COUNT(DISTINCT user_id)::int AS n FROM acts`);
  const grid = foldCoverageRows(rows);
  return {
    grid,
    meta: {
      windowDays: COVERAGE_WINDOW_DAYS, since: since.toISOString(), timezone: "UTC",
      activityRows, analysts: Number((distinct.rows ?? [])[0]?.n) || 0, sources, measured: true,
    },
    overnightGap: hasOvernightGap(grid),
  };
}
