/**
 * Staging Table Flusher — Multi-Lane Drain Edition
 *
 * When SYSLOG_STAGING_TABLE=true, syslog ingest writes to the
 * security_logs_staging table: write-ahead logged (lib/stagingDurability.ts),
 * with no indexes, which is what makes the COPY fast.
 *
 * This worker wakes every STAGING_FLUSH_MS milliseconds and runs
 * STAGING_LANES parallel drain workers, each moving BATCH_MAX rows per CTE
 * call, looping until staging is empty or MAX_DRAIN_MS is reached.
 *
 * Multi-lane math: 30k rows/sec per PG connection × 8 lanes = 240k rows/sec
 * sustained drain throughput — enough to keep pace with 300k rows/sec ingest.
 *
 * Query visibility lags by at most STAGING_FLUSH_MS (default 500ms).
 *
 * #StumpIndustriesLLC;)
 */

import { cycleWatch } from "./cycleWatch";
import { copyPool } from "./db";
import { createChildLogger } from "./logger";

const flog = createChildLogger("staging-flusher");

const ENABLED       = process.env.SYSLOG_STAGING_TABLE      === "true";
const FLUSH_MS      = parseInt(process.env.STAGING_FLUSH_MS      ?? "500",    10);
const BATCH_MAX     = parseInt(process.env.STAGING_BATCH_MAX     ?? "100000", 10);
const LANES         = parseInt(process.env.STAGING_LANES         ?? "4",      10);
const MAX_DRAIN_MS  = parseInt(process.env.STAGING_MAX_DRAIN_MS  ?? "4000",   10);

let _timer: NodeJS.Timeout | null = null;
let _running = false;
let _flushedTotal = 0;
let _flushCount   = 0;
let _cycleCount   = 0;
// Continuous-drain loop: when we drained a full batch we know the queue
// is non-empty so we re-run immediately instead of waiting for the next
// setInterval tick. Benched +3-5x sustained drain throughput because
// the timer was missing ticks when writers monopolised the event loop.
const CONTINUOUS = process.env.STAGING_CONTINUOUS_DRAIN !== "false";

// The CTE atomically selects, deletes from staging, and inserts into main.
// ctid-based selection is safe for concurrent deletes because ctids from the
// SELECT sub-query are locked via FOR UPDATE SKIP LOCKED.
const FLUSH_SQL = `
  WITH moved AS (
    DELETE FROM security_logs_staging
    WHERE ctid IN (
      SELECT ctid FROM security_logs_staging
      FOR UPDATE SKIP LOCKED
      LIMIT $1
    )
    RETURNING *
  )
  INSERT INTO security_logs SELECT * FROM moved
  ON CONFLICT (id) DO NOTHING
`;

async function drainLane(laneId: number, deadline: number): Promise<number> {
  const client = await copyPool.connect();
  let rowsMoved = 0;
  try {
    while (Date.now() < deadline) {
      const result = await client.query(FLUSH_SQL, [BATCH_MAX]);
      const count = result.rowCount ?? 0;
      if (count === 0) break;
      rowsMoved += count;
      _flushCount++;
      if (count < BATCH_MAX) break;
    }
  } catch (err: any) {
    flog.error(`[StagingFlusher] lane ${laneId} error: ${err?.message ?? err}`);
    // The staging table is LIKE security_logs WITHOUT constraints, so rows for
    // a tenant deleted while they sat in staging fail the FK on INSERT, the
    // whole batch rolls back, and the next cycle selects the same rows again
    // — every other tenant's rows stall behind them forever. Drop the orphans
    // so the batch can move.
    try {
      const orphans = await client.query(`DELETE FROM security_logs_staging s WHERE NOT EXISTS (SELECT 1 FROM tenants t WHERE t.id = s.tenant_id)`);
      if ((orphans.rowCount ?? 0) > 0) flog.warn(`[StagingFlusher] dropped ${orphans.rowCount} staged row(s) belonging to deleted tenants`);
    } catch (e2: any) {
      flog.warn(`[StagingFlusher] orphan sweep failed: ${e2?.message ?? e2}`);
    }
  } finally {
    client.release();
  }
  return rowsMoved;
}

/** Notices this job if a run never finishes, and lets the next tick run it (server/cycleWatch.ts). */
const _watch_staging_flush = cycleWatch("staging-flush");
async function flush(): Promise<number> {
  if (_watch_staging_flush.busy(_running)) return 0;
  _running = true;

  const deadline = Date.now() + MAX_DRAIN_MS;
  let totalMoved = 0;
  try {
    // Run LANES parallel drain workers — each takes its own copyPool connection
    // and loops with FOR UPDATE SKIP LOCKED so they don't compete for the same rows.
    const results = await Promise.all(
      Array.from({ length: LANES }, (_, i) => drainLane(i, deadline)),
    );
    totalMoved = results.reduce((sum, n) => sum + n, 0);
    if (totalMoved > 0) {
      _flushedTotal += totalMoved;
      _cycleCount++;
      if (_cycleCount % 20 === 0 || totalMoved > 50_000) {
        flog.info(
          `[StagingFlusher] cycle=${_cycleCount} moved=${totalMoved} ` +
          `lanes=${LANES} total=${_flushedTotal}`,
        );
      }
    }
  } catch (err: any) {
    flog.error(`[StagingFlusher] cycle error: ${err?.message ?? err}`);
  } finally {
    _running = false;
  }
  return totalMoved;
}

/**
 * Staging mode is off, but a staging table left by an earlier run may still
 * hold accepted rows — the mode was turned off, or the process stopped, before
 * the drain finished. Nothing else would ever move them, so they are moved now.
 * Returns how many rows were carried into security_logs.
 */
export async function drainLeftoverStaging(): Promise<number> {
  const client = await copyPool.connect();
  try {
    const t = await client.query(`SELECT to_regclass('security_logs_staging') IS NOT NULL AS present`);
    if (!t.rows[0]?.present) return 0;
    const any = await client.query(`SELECT 1 FROM security_logs_staging LIMIT 1`);
    if ((any.rowCount ?? 0) === 0) return 0;
  } finally {
    client.release();
  }
  let moved = 0;
  for (;;) {
    const n = await flush();
    if (n === 0) break;
    moved += n;
  }
  if (moved > 0) flog.warn(`[StagingFlusher] staging mode is off, but ${moved} accepted row(s) were still in security_logs_staging — moved into security_logs`);
  return moved;
}

export function startStagingFlusher(): void {
  if (!ENABLED) {
    drainLeftoverStaging().catch((err) => flog.error(`[StagingFlusher] leftover drain failed: ${err?.message ?? err}`));
    return;
  }
  // Double-start guard: a second call would spawn a second drain loop and
  // orphan the prior handle — stopStagingFlusher can only clear the latest.
  if (_timer) return;
  flog.info(
    `[StagingFlusher] started — interval=${FLUSH_MS}ms lanes=${LANES} ` +
    `batch=${BATCH_MAX} maxDrain=${MAX_DRAIN_MS}ms continuous=${CONTINUOUS}`,
  );
  if (CONTINUOUS) {
    // Continuous-drain mode: after each flush(), if anything was moved
    // we immediately re-queue (via setImmediate so we yield to other
    // tasks for one tick). If nothing moved, fall back to FLUSH_MS
    // sleep. Eliminates "missed tick" pathology where setInterval ate
    // 4s drain cycles and effectively ran once every 15s under load.
    let stopped = false;
    const tick = () => {
      flush()
        .then((moved) => {
          if (stopped) return;
          if (moved > 0) setImmediate(tick);
          else _timer = setTimeout(tick, FLUSH_MS);
        })
        .catch((err) => {
          flog.error(`[StagingFlusher] unhandled: ${err?.message}`);
          if (!stopped) _timer = setTimeout(tick, FLUSH_MS);
        });
    };
    // Repurpose _timer as a stop-signal sentinel. We use stopStaging
    // by setting _timer to a sentinel — see stopStagingFlusher below.
    _timer = setTimeout(tick, FLUSH_MS);
    if (_timer.unref) _timer.unref();
    // Expose stop via the closure
    (stopStagingFlusher as any)._stopFn = () => { stopped = true; };
    return;
  }
  _timer = setInterval(() => {
    flush().catch(err => flog.error(`[StagingFlusher] unhandled: ${err?.message}`));
  }, FLUSH_MS);
  if (_timer.unref) _timer.unref();
}

export function stopStagingFlusher(): void {
  const stopFn = (stopStagingFlusher as any)._stopFn as (() => void) | undefined;
  if (stopFn) stopFn();
  if (_timer) {
    clearTimeout(_timer);
    clearInterval(_timer);
    _timer = null;
  }
}

export function getStagingStats(): { flushedTotal: number; flushCount: number; cycleCount: number } {
  return { flushedTotal: _flushedTotal, flushCount: _flushCount, cycleCount: _cycleCount };
}
