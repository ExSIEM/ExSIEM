/**
 * Hourly rollup refresher.
 *
 * Re-aggregates security_logs into log_rollup_hourly on a rolling window,
 * so dashboards that ask "events per hour by source/level/category over
 * the last N days" hit a small pre-computed table instead of scanning
 * millions of raw rows.
 *
 * Refresh strategy
 * ----------------
 * Every REFRESH_MS milliseconds (default 60s), re-aggregate the trailing
 * REAGG_HOURS hours (default 2). 2 hours covers late-arriving events
 * (clock skew, retried inserts, parser backlog) without re-summing the
 * whole table. Each refresh:
 *
 *   1. SELECT (tenant, hour, source, level, category, count(*)) FROM
 *      security_logs WHERE timestamp >= now() - 2 hours GROUP BY ...
 *   2. INSERT ... ON CONFLICT (..) DO UPDATE — overwrites stale counts.
 *
 * The PK on the dimension tuple makes the upsert an index seek, not a
 * scan. Even at 50 sources × 4 levels × 8 categories × 2 hours = 3200
 * rows touched per refresh.
 *
 * Backfill
 * --------
 * The rollup starts empty on first launch. Operators who want historical
 * data can run `node -e "require('./dist/index.js').backfillRollups('30 days')"`
 * — see backfillRollups() below.
 *
 * Why not TimescaleDB continuous aggregates? They'd be simpler but require
 * the extension. We stay pure-Postgres.
 *
 * #StumpIndustriesLLC;)
 */

import { cycleWatch } from "./cycleWatch";
import { db } from "./db";
import { sql } from "drizzle-orm";
import { createChildLogger } from "./logger";

const rlog = createChildLogger("rollup-refresher");

const ENABLED       = process.env.ROLLUP_REFRESHER          !== "false";
const REFRESH_MS    = parseInt(process.env.ROLLUP_REFRESH_MS    ?? "60000", 10);
const REAGG_HOURS   = parseInt(process.env.ROLLUP_REAGG_HOURS   ?? "2",     10);

let _timer: NodeJS.Timeout | null = null;
let _running = false;
let _refreshCount = 0;
let _lastRefreshMs = 0;
let _lastRowsUpserted = 0;

/** Notices this job if a run never finishes, and lets the next tick run it (server/cycleWatch.ts). */
const _watch_rollup_refresh = cycleWatch("rollup-refresh");
async function refresh(): Promise<number> {
  if (_watch_rollup_refresh.busy(_running)) return 0;
  _running = true;
  const startedAt = Date.now();
  try {
    const result = await db.execute(sql`
      INSERT INTO log_rollup_hourly (
        tenant_id, hour_bucket, source, level, category, count, last_refreshed
      )
      SELECT
        tenant_id,
        date_trunc('hour', timestamp) AS hour_bucket,
        COALESCE(source, 'unknown')   AS source,
        COALESCE(level,  'info')      AS level,
        COALESCE(category, 'general') AS category,
        COUNT(*)::int                 AS count,
        NOW()                         AS last_refreshed
      FROM security_logs
      -- Anchor the trailing window to an HOUR boundary, not NOW(). date_trunc
      -- groups by whole hours, so a NOW()-anchored start leaves the oldest
      -- in-window hour only partially covered — and the ON CONFLICT DO UPDATE
      -- below overwrites that hour's previously-complete count with the
      -- fragment. As the bucket ages toward the window edge the fragment
      -- shrinks to minutes, then the bucket falls out of range and is never
      -- recomputed, permanently undercounting every completed hour.
      WHERE timestamp >= date_trunc('hour', NOW()) - (${REAGG_HOURS} || ' hours')::interval
        AND tenant_id IS NOT NULL
      GROUP BY tenant_id, date_trunc('hour', timestamp),
               COALESCE(source, 'unknown'),
               COALESCE(level,  'info'),
               COALESCE(category, 'general')
      ON CONFLICT (tenant_id, hour_bucket, source, level, category) DO UPDATE
        SET count = EXCLUDED.count,
            last_refreshed = EXCLUDED.last_refreshed
    `);
    const rowCount = (result as any).rowCount ?? 0;
    _refreshCount++;
    _lastRefreshMs = Date.now() - startedAt;
    _lastRowsUpserted = rowCount;
    if (_refreshCount % 60 === 0 || _lastRefreshMs > 5000) {
      rlog.info(`refresh #${_refreshCount} upserted=${rowCount} ms=${_lastRefreshMs}`);
    }
    return rowCount;
  } catch (err: any) {
    rlog.error(`refresh failed: ${err?.message ?? String(err)}`);
    return 0;
  } finally {
    _running = false;
  }
}

export function startRollupRefresher(): void {
  // Double-start guard: a second call would orphan the prior interval —
  // stopRollupRefresher can only clear the most-recent handle.
  if (_timer) return;
  if (!ENABLED) {
    rlog.info("disabled via ROLLUP_REFRESHER=false");
    return;
  }
  rlog.info(`started — interval=${REFRESH_MS}ms reaggHours=${REAGG_HOURS}`);
  // Kick off one refresh on boot so dashboards have data immediately.
  refresh().catch((e) => rlog.warn(`initial refresh: ${e?.message}`));
  _timer = setInterval(() => {
    refresh().catch((e) => rlog.warn(`scheduled refresh: ${e?.message}`));
  }, REFRESH_MS);
  if (_timer.unref) _timer.unref();
}

export function stopRollupRefresher(): void {
  if (_timer) { clearInterval(_timer); _timer = null; }
}

export function getRollupStats(): {
  refreshCount: number;
  lastRefreshMs: number;
  lastRowsUpserted: number;
} {
  return {
    refreshCount: _refreshCount,
    lastRefreshMs: _lastRefreshMs,
    lastRowsUpserted: _lastRowsUpserted,
  };
}

/**
 * Manual backfill: re-aggregate the last N days/hours of `security_logs`
 * into the rollup table. Use after a long downtime or initial install.
 *
 * `window` is anything parsable by Postgres's interval syntax —
 * e.g. "30 days", "7 days", "12 hours".
 */
export async function backfillRollups(window: string = "30 days"): Promise<number> {
  rlog.info(`backfillRollups starting for trailing ${window}`);
  const t = Date.now();
  const result = await db.execute(sql`
    INSERT INTO log_rollup_hourly (
      tenant_id, hour_bucket, source, level, category, count, last_refreshed
    )
    SELECT
      tenant_id,
      date_trunc('hour', timestamp) AS hour_bucket,
      COALESCE(source, 'unknown')   AS source,
      COALESCE(level,  'info')      AS level,
      COALESCE(category, 'general') AS category,
      COUNT(*)::int                 AS count,
      NOW()                         AS last_refreshed
    FROM security_logs
    -- Anchor to the hour boundary, same as refresh(). A NOW()-anchored start
    -- leaves the OLDEST in-window hour only partially covered, and the
    -- ON CONFLICT DO UPDATE below then overwrites that hour's already-correct
    -- count with the fragment — a silent, permanent undercount, since the bucket
    -- sits outside the 2-hour refresh window that would otherwise repair it.
    WHERE timestamp >= date_trunc('hour', NOW()) - ${window}::interval
      AND tenant_id IS NOT NULL
    GROUP BY tenant_id, date_trunc('hour', timestamp),
             COALESCE(source, 'unknown'),
             COALESCE(level,  'info'),
             COALESCE(category, 'general')
    ON CONFLICT (tenant_id, hour_bucket, source, level, category) DO UPDATE
      SET count = EXCLUDED.count,
          last_refreshed = EXCLUDED.last_refreshed
  `);
  const rows = (result as any).rowCount ?? 0;
  rlog.info(`backfillRollups complete: ${rows} rows in ${Date.now() - t}ms`);
  return rows;
}
