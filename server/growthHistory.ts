/**
 * When will this server need to grow? — the trend behind the advice.
 *
 * server/growthAdvisor.ts says what the LAST HOUR shows: this server needs
 * more memory now, or it has room. "It has room" is true and of little use to
 * someone adding ten customers a month, who needs to know how long the room
 * lasts. An hour cannot say; weeks of hours can.
 *
 * So each node writes one row an hour to `capacity_history` — the hour's peak
 * of what the advisor measures, plus the tenant count and the database's size
 * — and `projectTrend` fits a straight line through the DAILY PEAKS of the
 * last thirty days:
 *
 *   short    fewer than seven days of history: nothing is said about a trend
 *   flat     no rise worth the name (under 2% of the limit a month)
 *   rising   so much a day, and — at that rate — so many days to the limit
 *
 * WHAT IT IS AND IS NOT. A straight line through daily peaks. It will be wrong
 * about a customer onboarded tomorrow and about growth that is not linear, and
 * the message says "at this rate". It is not a forecast of load; it is the
 * arithmetic an operator would do with the same numbers, done for them. A
 * projection inside two weeks is raised as an alert; one inside ninety days is
 * said on the card; further out, or flat, it says there is no sign of it.
 *
 * `projectTrend` and `trendSentence` are pure and tested without a database.
 *
 * #StumpIndustriesLLC;)
 */
import os from "os";
import { sql } from "drizzle-orm";
import { createChildLogger } from "./logger";
import { cycleWatch } from "./cycleWatch";

const log = createChildLogger("growth-history");
const database = async () => (await import("./db")).db;

export const TREND_MIN_DAYS = 7;
export const TREND_WINDOW_DAYS = 30;
/** A projection this close is an alert; this close is said on the card. */
export const TREND_ALERT_DAYS = 14;
export const TREND_MENTION_DAYS = 90;
const KEEP_DAYS = 400;

export interface TrendPoint { day: number; value: number }
export type Trend =
  | { status: "short"; haveDays: number }
  | { status: "flat"; haveDays: number; perDay: number }
  | { status: "rising"; haveDays: number; perDay: number; daysToLimit: number };

/**
 * A straight line through one value per day (the day's peak), and when it
 * reaches `limit`. `day` is a day number (days since the epoch); days with no
 * measurement are simply absent.
 */
export function projectTrend(points: ReadonlyArray<TrendPoint>, limit: number): Trend {
  const byDay = new Map<number, number>();
  for (const p of points) if (Number.isFinite(p.day) && Number.isFinite(p.value)) byDay.set(p.day, Math.max(byDay.get(p.day) ?? -Infinity, p.value));
  const days = [...byDay.keys()].sort((a, b) => a - b);
  const last = days[days.length - 1];
  const used = days.filter((d) => d > last - TREND_WINDOW_DAYS);
  if (used.length < TREND_MIN_DAYS) return { status: "short", haveDays: used.length };
  const n = used.length;
  const mx = used.reduce((a, d) => a + d, 0) / n, my = used.reduce((a, d) => a + byDay.get(d)!, 0) / n;
  let sxy = 0, sxx = 0;
  for (const d of used) { sxy += (d - mx) * (byDay.get(d)! - my); sxx += (d - mx) ** 2; }
  const perDay = sxx === 0 ? 0 : sxy / sxx;
  // "Rising" has to be worth saying: at least 2% of the limit in a month.
  if (!(limit > 0) || perDay * 30 < limit * 0.02) return { status: "flat", haveDays: n, perDay };
  // From where it stands now: the higher of the line's value today and the
  // latest day actually measured, so a high last day is not averaged away.
  const now = Math.max(my + perDay * (last - mx), byDay.get(last)!);
  return { status: "rising", haveDays: n, perDay, daysToLimit: Math.max(0, Math.ceil((limit - now) / perDay)) };
}

const span = (days: number) => (days <= 0 ? "now" : days < 21 ? `about ${days} day${days === 1 ? "" : "s"}` : days < 120 ? `about ${Math.round(days / 7)} weeks` : `about ${Math.round(days / 30)} months`);

/** The sentence a trend adds to a capacity message. `what` reads "Memory in use", `rate` formats a per-day amount. */
export function trendSentence(t: Trend, what: string, rate: (perDay: number) => string, limitName: string): string {
  if (t.status === "short") return `A trend needs ${TREND_MIN_DAYS} days of history; this server has ${t.haveDays}.`;
  if (t.status === "flat") return `No upward trend over the last ${t.haveDays} days.`;
  if (t.daysToLimit > TREND_MENTION_DAYS) return `${what} is rising by ${rate(t.perDay)} a day over the last ${t.haveDays} days; at that rate ${limitName} is more than three months away.`;
  return `${what} is rising by ${rate(t.perDay)} a day over the last ${t.haveDays} days; at this rate it reaches ${limitName} in ${span(t.daysToLimit)}.`;
}

// ── The record ───────────────────────────────────────────────────────────────

let ensured: Promise<boolean> | null = null;
export function ensureCapacityHistoryTable(): Promise<boolean> {
  ensured ??= (async () => {
    const db = await database();
    await db.execute(sql`
      CREATE TABLE IF NOT EXISTS capacity_history (
        node          TEXT NOT NULL,
        hour          TIMESTAMPTZ NOT NULL,
        busy_pct      INTEGER NOT NULL DEFAULT 0,
        busy_avg_pct  INTEGER NOT NULL DEFAULT 0,
        heap_pct      INTEGER NOT NULL DEFAULT 0,
        rss_mb        INTEGER NOT NULL DEFAULT 0,
        mem_limit_mb  INTEGER NOT NULL DEFAULT 0,
        lagging_pct   INTEGER NOT NULL DEFAULT 0,
        tenants       INTEGER NOT NULL DEFAULT 0,
        db_mb         BIGINT NOT NULL DEFAULT 0,
        PRIMARY KEY (node, hour)
      )`);
    // How many workers the node ran on how many cores — what a fleet view needs
    // to say which fix applies to which node (server/growthFleet.ts).
    await db.execute(sql`ALTER TABLE capacity_history ADD COLUMN IF NOT EXISTS workers INTEGER NOT NULL DEFAULT 0`);
    await db.execute(sql`ALTER TABLE capacity_history ADD COLUMN IF NOT EXISTS cores INTEGER NOT NULL DEFAULT 0`);
    return true;
  })().catch((e: any) => { ensured = null; log.warn(`[Growth] could not create capacity_history: ${e?.message ?? String(e)}`); return false; });
  return ensured;
}

/** This node's name in the record. One row an hour per node. */
export function capacityNodeName(): string { return (process.env.EXSIEM_NODE_NAME || os.hostname() || "node").slice(0, 200); }

export interface CapacityHour { busyPct: number; busyAvgPct: number; heapPct: number; rssMb: number; memLimitMb: number; laggingPct: number; workers?: number; cores?: number }

/** Write this hour's figures — the PEAK of each within the hour, however often it is called. */
export async function recordCapacityHour(h: CapacityHour, node = capacityNodeName(), at: Date = new Date()): Promise<boolean> {
  if (!(await ensureCapacityHistoryTable())) return false;
  try {
    const db = await database();
    const int = (v: number) => Math.max(0, Math.round(Number.isFinite(v) ? v : 0));
    await db.execute(sql`
      INSERT INTO capacity_history (node, hour, busy_pct, busy_avg_pct, heap_pct, rss_mb, mem_limit_mb, lagging_pct, workers, cores, tenants, db_mb)
      VALUES (${node}, date_trunc('hour', ${at.toISOString()}::timestamptz), ${int(h.busyPct)}, ${int(h.busyAvgPct)}, ${int(h.heapPct)}, ${int(h.rssMb)}, ${int(h.memLimitMb)}, ${int(h.laggingPct)}, ${int(h.workers ?? 0)}, ${int(h.cores ?? 0)},
              (SELECT count(*)::int FROM tenants), (pg_database_size(current_database()) / 1048576))
      ON CONFLICT (node, hour) DO UPDATE SET
        busy_pct = GREATEST(capacity_history.busy_pct, EXCLUDED.busy_pct), busy_avg_pct = GREATEST(capacity_history.busy_avg_pct, EXCLUDED.busy_avg_pct),
        heap_pct = GREATEST(capacity_history.heap_pct, EXCLUDED.heap_pct), rss_mb = GREATEST(capacity_history.rss_mb, EXCLUDED.rss_mb),
        mem_limit_mb = EXCLUDED.mem_limit_mb, lagging_pct = GREATEST(capacity_history.lagging_pct, EXCLUDED.lagging_pct),
        workers = EXCLUDED.workers, cores = EXCLUDED.cores, tenants = EXCLUDED.tenants, db_mb = EXCLUDED.db_mb`);
    await db.execute(sql`DELETE FROM capacity_history WHERE hour < now() - make_interval(days => ${KEEP_DAYS})`);
    return true;
  } catch (e: any) { log.warn(`[Growth] this hour's capacity figures were not recorded: ${e?.message ?? String(e)}`); return false; }
}

export interface CapacityTrends {
  memory: Trend; cpu: Trend; tenants: Trend; database: Trend;
  /** The newest day's figures, for the sentences. */
  latest: { rssMb: number; memLimitMb: number; busyAvgPct: number; tenants: number; dbMb: number } | null;
}

/** The share of the memory limit, and of a worker's time, at which the advisor says "grow now". */
export const MEMORY_LIMIT_SHARE = 0.85;
export const CPU_LIMIT_PCT = 80;

/** Trends from daily peaks. Pure: the gate hands it rows; `readCapacityTrends` hands it the table's. */
export function trendsFromDays(rows: ReadonlyArray<{ day: number; rssMb: number; memLimitMb: number; busyAvgPct: number; tenants: number; dbMb: number }>): CapacityTrends {
  if (rows.length === 0) { const short: Trend = { status: "short", haveDays: 0 }; return { memory: short, cpu: short, tenants: short, database: short, latest: null }; }
  const sorted = [...rows].sort((a, b) => a.day - b.day);
  const latest = sorted[sorted.length - 1];
  const of = (f: (r: (typeof rows)[number]) => number) => sorted.map((r) => ({ day: r.day, value: f(r) }));
  return {
    memory: projectTrend(of((r) => r.rssMb), latest.memLimitMb * MEMORY_LIMIT_SHARE),
    cpu: projectTrend(of((r) => r.busyAvgPct), CPU_LIMIT_PCT),
    // No limit of their own: "rising" needs one to measure against, so each is measured against twice where it stands.
    tenants: projectTrend(of((r) => r.tenants), Math.max(1, latest.tenants) * 2),
    database: projectTrend(of((r) => r.dbMb), Math.max(1, latest.dbMb) * 2),
    latest: { rssMb: latest.rssMb, memLimitMb: latest.memLimitMb, busyAvgPct: latest.busyAvgPct, tenants: latest.tenants, dbMb: latest.dbMb },
  };
}

let cached: { at: number; node: string; value: CapacityTrends } | null = null;
/** This node's trends, read at most every ten minutes. Null when the record cannot be read. */
export async function readCapacityTrends(node = capacityNodeName()): Promise<CapacityTrends | null> {
  if (cached && cached.node === node && Date.now() - cached.at < 10 * 60_000) return cached.value;
  if (!(await ensureCapacityHistoryTable())) return null;
  try {
    const db = await database();
    const r: any = await db.execute(sql`
      SELECT (extract(epoch FROM date_trunc('day', hour)) / 86400)::int AS day,
             max(rss_mb)::int AS rss_mb, max(mem_limit_mb)::int AS mem_limit_mb, max(busy_avg_pct)::int AS busy_avg_pct,
             max(tenants)::int AS tenants, max(db_mb)::bigint AS db_mb
        FROM capacity_history
       WHERE node = ${node} AND hour > now() - make_interval(days => ${TREND_WINDOW_DAYS + 1})
       GROUP BY 1 ORDER BY 1`);
    const value = trendsFromDays(((r.rows ?? r) as any[]).map((x) => ({ day: Number(x.day), rssMb: Number(x.rss_mb), memLimitMb: Number(x.mem_limit_mb), busyAvgPct: Number(x.busy_avg_pct), tenants: Number(x.tenants), dbMb: Number(x.db_mb) })));
    cached = { at: Date.now(), node, value };
    return value;
  } catch (e: any) { log.warn(`[Growth] capacity history could not be read: ${e?.message ?? String(e)}`); return null; }
}
export function _resetCapacityTrendCacheForTest(): void { cached = null; }

// ── The hourly write ─────────────────────────────────────────────────────────

const _watch = cycleWatch("capacity-history");
let writing = false;
let timer: ReturnType<typeof setInterval> | null = null;

/**
 * Record this node's hour, from the facts every process on it published.
 * Runs every ten minutes — the row keeps the hour's peak — on the one worker
 * per node that runs the capacity monitor.
 */
export function startCapacityHistory(read: () => CapacityHour | null): void {
  if (timer) return;
  const tick = async () => {
    if (_watch.busy(writing)) return;
    writing = true;
    try { const h = read(); if (h) await recordCapacityHour(h); }
    catch (e: any) { log.warn(`[Growth] capacity history tick failed: ${e?.message ?? String(e)}`); }
    finally { writing = false; }
  };
  timer = setInterval(() => { void tick(); }, 10 * 60_000);
  timer.unref?.();
}
