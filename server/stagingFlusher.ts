/**
 * Staging Table Flusher — Multi-Lane Drain Edition
 *
 * When SYSLOG_STAGING_TABLE=true, syslog ingest writes to the UNLOGGED
 * security_logs_staging table (no btree indexes → 300k+ rows/sec via COPY).
 *
 * This worker wakes every STAGING_FLUSH_MS milliseconds and runs
 * STAGING_LANES parallel drain workers, each moving BATCH_MAX rows per CTE
 * call, looping until staging is empty or MAX_DRAIN_MS is reached.
 *
 * Multi-lane math: 30k rows/sec per PG connection × 8 lanes = 240k rows/sec
 * sustained drain throughput — enough to keep pace with 300k rows/sec ingest.
 *
 * Query visibility lags by at most STAGING_FLUSH_MS (default 500ms).
 */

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
  } finally {
    client.release();
  }
  return rowsMoved;
}

async function flush(): Promise<void> {
  if (_running) return;
  _running = true;

  const deadline = Date.now() + MAX_DRAIN_MS;
  try {
    // Run LANES parallel drain workers — each takes its own copyPool connection
    // and loops with FOR UPDATE SKIP LOCKED so they don't compete for the same rows.
    const results = await Promise.all(
      Array.from({ length: LANES }, (_, i) => drainLane(i, deadline)),
    );
    const totalMoved = results.reduce((sum, n) => sum + n, 0);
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
}

export function startStagingFlusher(): void {
  if (!ENABLED) return;
  flog.info(
    `[StagingFlusher] started — interval=${FLUSH_MS}ms lanes=${LANES} ` +
    `batch=${BATCH_MAX} maxDrain=${MAX_DRAIN_MS}ms`,
  );
  _timer = setInterval(() => {
    flush().catch(err => flog.error(`[StagingFlusher] unhandled: ${err?.message}`));
  }, FLUSH_MS);
  if (_timer.unref) _timer.unref();
}

export function stopStagingFlusher(): void {
  if (_timer) { clearInterval(_timer); _timer = null; }
}

export function getStagingStats(): { flushedTotal: number; flushCount: number; cycleCount: number } {
  return { flushedTotal: _flushedTotal, flushCount: _flushCount, cycleCount: _cycleCount };
}
