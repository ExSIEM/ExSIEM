/**
 * Distinct-cardinality hourly rollup refresher.
 *
 * Mirror of rollupRefresher.ts, but instead of storing COUNT(*) per
 * (tenant, hour, source, level, category) cell it stores a HyperLogLog
 * sketch of distinct `user` and distinct `source_ip` values. Dashboards
 * like "unique users per hour" or "unique source IPs per source per day"
 * become constant-space SUMs over a small number of sketches.
 *
 * Extension vs. fallback
 * ----------------------
 * If the postgres-hll extension is installed, the entire aggregation runs
 * in-database with `hll_add_agg(hll_hash_text(...))`. That's the fast
 * path — one INSERT … ON CONFLICT … and we're done.
 *
 * If the extension isn't available (vanilla Postgres, no contrib build),
 * we fall back to streaming distinct (key, dim) tuples into a Node-side
 * `HLL` (./hyperloglog.ts) per cell, then UPSERTing serialized sketches
 * as BYTEA. Still O(distinct_rows) network bandwidth, but constant memory.
 *
 * Like rollupRefresher.ts: every REFRESH_MS (default 60s) we re-aggregate
 * the trailing REAGG_HOURS (default 2) to absorb late-arriving events.
 *
 * #StumpIndustriesLLC;)
 */

import { cycleWatch } from "./cycleWatch";
import { db } from "./db";
import { sql } from "drizzle-orm";
import { createChildLogger } from "./logger";
import { HLL, HLL_SKETCH_BYTES } from "./hyperloglog";

const rlog = createChildLogger("distinct-rollup");

const ENABLED     = process.env.DISTINCT_ROLLUP_REFRESHER       !== "false";
const REFRESH_MS  = parseInt(process.env.DISTINCT_ROLLUP_REFRESH_MS  ?? "60000", 10);
const REAGG_HOURS = parseInt(process.env.DISTINCT_ROLLUP_REAGG_HOURS ?? "2",     10);

let _timer: NodeJS.Timeout | null = null;
let _running = false;
let _refreshCount = 0;
let _lastRefreshMs = 0;
let _lastRowsUpserted = 0;
let _hasExtension = false;
let _initialized = false;

/**
 * One-shot bootstrap: create the table, indexes, and probe whether the
 * postgres-hll extension is usable. Idempotent — safe to call on every
 * startup and across cluster workers.
 */
async function init(): Promise<void> {
  if (_initialized) return;
  // Probe + (optionally) create extension. We attempt CREATE EXTENSION so
  // an op who installed the .so without enabling it gets auto-onboarded.
  try {
    await db.execute(sql`CREATE EXTENSION IF NOT EXISTS hll`);
  } catch {
    // Extension not installed; we'll use the JS fallback.
  }
  const probe = await db.execute(sql`
    SELECT 1 AS ok FROM pg_extension WHERE extname = 'hll'
  `);
  _hasExtension = ((probe as any).rows?.length ?? 0) > 0;

  await db.execute(sql`
    CREATE TABLE IF NOT EXISTS log_rollup_distinct_hourly (
      tenant_id              VARCHAR NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
      hour_bucket            TIMESTAMP NOT NULL,
      source                 TEXT NOT NULL,
      level                  TEXT NOT NULL,
      category               TEXT NOT NULL,
      distinct_users_hll     BYTEA,
      distinct_source_ips_hll BYTEA,
      last_refreshed         TIMESTAMP NOT NULL DEFAULT NOW(),
      PRIMARY KEY (tenant_id, hour_bucket, source, level, category)
    )
  `);
  await db.execute(sql`
    CREATE INDEX IF NOT EXISTS idx_log_rollup_distinct_hourly_tenant_bucket
      ON log_rollup_distinct_hourly (tenant_id, hour_bucket)
  `);

  _initialized = true;
  rlog.info(
    `init complete — extension=${_hasExtension ? "postgres-hll" : "js-fallback"} ` +
    `precision=14 sketchBytes=${HLL_SKETCH_BYTES}`,
  );
}

async function refreshWithExtension(): Promise<number> {
  // hll_hash_text is null-safe (it hashes the empty string). We FILTER out
  // NULL user / source_ip rows so each sketch reflects true distincts
  // rather than a "null bucket".
  const result = await db.execute(sql`
    INSERT INTO log_rollup_distinct_hourly (
      tenant_id, hour_bucket, source, level, category,
      distinct_users_hll, distinct_source_ips_hll, last_refreshed
    )
    SELECT
      tenant_id,
      date_trunc('hour', timestamp)             AS hour_bucket,
      COALESCE(source,   'unknown')             AS source,
      COALESCE(level,    'info')                AS level,
      COALESCE(category, 'general')             AS category,
      hll_add_agg(hll_hash_text("user"))      FILTER (WHERE "user"   IS NOT NULL) AS distinct_users_hll,
      hll_add_agg(hll_hash_text(source_ip))   FILTER (WHERE source_ip IS NOT NULL) AS distinct_source_ips_hll,
      NOW() AS last_refreshed
    FROM security_logs
    -- Hour-align the trailing window (see rollupRefresher.ts): a NOW()-anchored
    -- start leaves the oldest in-window hour partially covered, and the
    -- ON CONFLICT DO UPDATE overwrites that hour's complete sketch with a
    -- shrinking fragment until the bucket ages out — permanently undercounting
    -- distinct users/source-IPs for every completed hour.
    WHERE timestamp >= date_trunc('hour', NOW()) - (${REAGG_HOURS} || ' hours')::interval
      AND tenant_id IS NOT NULL
    GROUP BY tenant_id, date_trunc('hour', timestamp),
             COALESCE(source,   'unknown'),
             COALESCE(level,    'info'),
             COALESCE(category, 'general')
    ON CONFLICT (tenant_id, hour_bucket, source, level, category) DO UPDATE
      SET distinct_users_hll      = EXCLUDED.distinct_users_hll,
          distinct_source_ips_hll = EXCLUDED.distinct_source_ips_hll,
          last_refreshed          = EXCLUDED.last_refreshed
  `);
  return (result as any).rowCount ?? 0;
}

/**
 * JS-fallback rollup. Pulls DISTINCT (cell, dim) tuples — one query per
 * dimension — and streams them into a Node-side HLL per cell.
 *
 * The previous implementation SELECTed every raw row in the trailing window
 * (no LIMIT, plus an ORDER BY over the whole window) and hashed each row
 * synchronously: at 1k EPS that is ~7M rows materialized into one JS array
 * and two murmur hashes per row with no yield — the event loop froze for the
 * duration, every 60s, which is exactly an "the UI is slow at times" profile.
 * GROUP BY in the database instead: Postgres dedups with a hash aggregate, so
 * only distinct tuples (typically orders of magnitude fewer than raw rows)
 * cross the wire, and the identical values that dominated the hash loop are
 * gone. HLL results are unchanged — adding a value once or N times is the
 * same sketch. The remaining loop yields to the event loop periodically so
 * even a high-cardinality window can't stall concurrent requests.
 */
async function refreshWithJs(): Promise<number> {
  // The two sketches are allocated LAZILY. Each dense HLL is 16,388 bytes, so a
  // cell cost 32.6 KB the moment it existed — measured, not estimated — even
  // though most cells only ever see one of the two dimensions and the upsert
  // below already writes NULL for the unused one. Allocating on first add makes
  // an unused dimension free and halves the common case. `users === null` now
  // carries what a separate boolean flag used to.
  type Cell = {
    tenantId: string; hourBucket: Date; source: string; level: string; category: string;
    users: HLL | null; ips: HLL | null;
  };

  const cells = new Map<string, Cell>();
  // Bounded like every other per-tenant sweep in the codebase: an unbounded map
  // of 32 KB cells is a memory cliff on a wide estate (sources x levels x
  // categories x tenants x REAGG_HOURS). Past the cap the refresh stops adding
  // NEW cells and says so, rather than growing until the worker dies — a
  // logged coverage gap, not silent truncation.
  const MAX_CELLS = Math.max(100, parseInt(process.env.DISTINCT_ROLLUP_MAX_CELLS ?? "5000", 10) || 5000);
  let cellsDropped = 0;
  const getCell = (r: { tenant_id: string; hour_bucket: Date | string; source: string; level: string; category: string }): Cell | null => {
    const hour = r.hour_bucket instanceof Date ? r.hour_bucket : new Date(r.hour_bucket);
    const key = `${r.tenant_id}|${hour.toISOString()}|${r.source}|${r.level}|${r.category}`;
    let cell = cells.get(key);
    if (!cell) {
      if (cells.size >= MAX_CELLS) { cellsDropped++; return null; }
      cell = {
        tenantId: r.tenant_id, hourBucket: hour,
        source: r.source, level: r.level, category: r.category,
        users: null, ips: null,
      };
      cells.set(key, cell);
    }
    return cell;
  };

  const YIELD_EVERY = 5_000;
  const yieldToLoop = () => new Promise<void>((resolve) => setImmediate(resolve));

  const distinctTuples = (dimCol: ReturnType<typeof sql.raw>) => db.execute(sql`
    SELECT
      tenant_id,
      date_trunc('hour', timestamp) AS hour_bucket,
      COALESCE(source,   'unknown') AS source,
      COALESCE(level,    'info')    AS level,
      COALESCE(category, 'general') AS category,
      ${dimCol} AS dim_val
    FROM security_logs
    -- Hour-aligned trailing window — same reason as the extension path above:
    -- avoids clobbering completed hours' sketches with partial-hour fragments.
    WHERE timestamp >= date_trunc('hour', NOW()) - (${REAGG_HOURS} || ' hours')::interval
      AND tenant_id IS NOT NULL
      AND ${dimCol} IS NOT NULL
    GROUP BY 1, 2, 3, 4, 5, 6
  `);

  const userRows = ((await distinctTuples(sql.raw(`"user"`))) as any).rows as any[];
  let n = 0;
  for (const r of userRows) {
    const cell = getCell(r);
    if (!cell) { if (++n % YIELD_EVERY === 0) await yieldToLoop(); continue; }
    (cell.users ??= HLL.empty()).add(String(r.dim_val));
    if (++n % YIELD_EVERY === 0) await yieldToLoop();
  }

  const ipRows = ((await distinctTuples(sql.raw("source_ip"))) as any).rows as any[];
  for (const r of ipRows) {
    const cell = getCell(r);
    if (!cell) { if (++n % YIELD_EVERY === 0) await yieldToLoop(); continue; }
    (cell.ips ??= HLL.empty()).add(String(r.dim_val));
    if (++n % YIELD_EVERY === 0) await yieldToLoop();
  }

  if (cellsDropped > 0) {
    rlog.warn(`distinct rollup: ${cellsDropped} cell(s) past the ${MAX_CELLS}-cell cap were not aggregated this pass — raise DISTINCT_ROLLUP_MAX_CELLS or narrow DISTINCT_ROLLUP_REAGG_HOURS (distinct counts for those source/level/category buckets are stale, not wrong)`);
  }
  if (cells.size === 0) return 0;

  // Single multi-row upsert. The BYTEA params go in as Node Buffers and
  // Drizzle's `sql` helper parameterizes each one cleanly.
  let upserted = 0;
  // Postgres extended-query protocol caps at ~32767 parameters per call;
  // each row carries 8 params, so we chunk at ~3000 rows to stay safe.
  const CHUNK = 1000;
  const list = Array.from(cells.values());
  for (let off = 0; off < list.length; off += CHUNK) {
    const slice = list.slice(off, off + CHUNK);
    const values = slice.map((c) => sql`(
      ${c.tenantId}, ${c.hourBucket}, ${c.source}, ${c.level}, ${c.category},
      ${c.users ? c.users.serialize() : null},
      ${c.ips   ? c.ips.serialize()   : null},
      NOW()
    )`);
    const joined = sql.join(values, sql`, `);
    const result = await db.execute(sql`
      INSERT INTO log_rollup_distinct_hourly (
        tenant_id, hour_bucket, source, level, category,
        distinct_users_hll, distinct_source_ips_hll, last_refreshed
      ) VALUES ${joined}
      ON CONFLICT (tenant_id, hour_bucket, source, level, category) DO UPDATE
        SET distinct_users_hll      = EXCLUDED.distinct_users_hll,
            distinct_source_ips_hll = EXCLUDED.distinct_source_ips_hll,
            last_refreshed          = EXCLUDED.last_refreshed
    `);
    upserted += (result as any).rowCount ?? 0;
  }
  return upserted;
}

/** Notices this job if a run never finishes, and lets the next tick run it (server/cycleWatch.ts). */
const _watch_distinct_rollup_refresh = cycleWatch("distinct-rollup-refresh");
async function refresh(): Promise<number> {
  if (_watch_distinct_rollup_refresh.busy(_running)) return 0;
  _running = true;
  const startedAt = Date.now();
  try {
    await init();
    const upserted = _hasExtension ? await refreshWithExtension() : await refreshWithJs();
    _refreshCount++;
    _lastRefreshMs = Date.now() - startedAt;
    _lastRowsUpserted = upserted;
    if (_refreshCount % 60 === 0 || _lastRefreshMs > 5000) {
      rlog.info(`refresh #${_refreshCount} upserted=${upserted} ms=${_lastRefreshMs} path=${_hasExtension ? "ext" : "js"}`);
    }
    return upserted;
  } catch (err: any) {
    rlog.error(`refresh failed: ${err?.message ?? String(err)}`);
    return 0;
  } finally {
    _running = false;
  }
}

export function startDistinctRollupRefresher(): void {
  // Double-start guard: a second call would orphan the prior interval —
  // stopDistinctRollupRefresher can only clear the most-recent handle.
  if (_timer) return;
  if (!ENABLED) {
    rlog.info("disabled via DISTINCT_ROLLUP_REFRESHER=false");
    return;
  }
  rlog.info(`started — interval=${REFRESH_MS}ms reaggHours=${REAGG_HOURS}`);
  refresh().catch((e) => rlog.warn(`initial refresh: ${e?.message}`));
  _timer = setInterval(() => {
    refresh().catch((e) => rlog.warn(`scheduled refresh: ${e?.message}`));
  }, REFRESH_MS);
  if (_timer.unref) _timer.unref();
}

export function stopDistinctRollupRefresher(): void {
  if (_timer) { clearInterval(_timer); _timer = null; }
}

export function getDistinctRollupStats(): {
  refreshCount: number;
  lastRefreshMs: number;
  lastRowsUpserted: number;
  hasExtension: boolean;
} {
  return {
    refreshCount: _refreshCount,
    lastRefreshMs: _lastRefreshMs,
    lastRowsUpserted: _lastRowsUpserted,
    hasExtension: _hasExtension,
  };
}

/** Surface for the dashboard endpoint — true if we're using postgres-hll. */
export function isDistinctRollupExtensionActive(): boolean {
  return _hasExtension;
}

/**
 * Force the refresher to (re-)run init and return the resolved path. Used
 * by the dashboard endpoint to pick its query strategy on the first hit
 * even if the background timer hasn't fired yet.
 */
export async function ensureDistinctRollupReady(): Promise<boolean> {
  await init();
  return _hasExtension;
}
