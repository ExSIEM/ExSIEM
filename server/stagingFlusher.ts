/**
 * Staging Table Flusher
 *
 * When SYSLOG_STAGING_TABLE=true, syslog ingest writes to the UNLOGGED
 * security_logs_staging table (no btree indexes → 200k+ rows/sec).
 * This worker wakes every STAGING_FLUSH_MS milliseconds and moves all
 * pending rows from staging to the indexed main table via a single
 * INSERT ... SELECT ... DELETE transaction.
 *
 * Throughput: ingest is limited only by WAL-free append speed; query
 * visibility lags by at most STAGING_FLUSH_MS (default 2000ms).
 */

import { copyPool } from "./db";
import { createChildLogger } from "./logger";

const flog = createChildLogger("staging-flusher");

const ENABLED = process.env.SYSLOG_STAGING_TABLE === "true";
const FLUSH_MS = parseInt(process.env.STAGING_FLUSH_MS ?? "2000", 10);
const BATCH_MAX = parseInt(process.env.STAGING_BATCH_MAX ?? "100000", 10);

let _timer: NodeJS.Timeout | null = null;
let _running = false;
let _flushedTotal = 0;
let _flushCount = 0;

async function flush(): Promise<void> {
  if (_running) return;
  _running = true;
  const client = await copyPool.connect();
  try {
    // Use a CTE to atomically move up to BATCH_MAX rows: read IDs, insert, delete.
    // ctid-based batching avoids a sequence column on the staging table.
    const result = await client.query(`
      WITH moved AS (
        DELETE FROM security_logs_staging
        WHERE ctid IN (
          SELECT ctid FROM security_logs_staging LIMIT $1
        )
        RETURNING *
      )
      INSERT INTO security_logs SELECT * FROM moved
      ON CONFLICT (id) DO NOTHING
    `, [BATCH_MAX]);
    const count = result.rowCount ?? 0;
    if (count > 0) {
      _flushedTotal += count;
      _flushCount++;
      if (_flushCount % 10 === 0) {
        flog.info(`[StagingFlusher] moved ${_flushedTotal} rows in ${_flushCount} flushes`);
      }
    }
  } catch (err: any) {
    flog.error(`[StagingFlusher] flush error: ${err?.message ?? err}`);
  } finally {
    client.release();
    _running = false;
  }
}

export function startStagingFlusher(): void {
  if (!ENABLED) return;
  flog.info(`[StagingFlusher] started — interval=${FLUSH_MS}ms batch=${BATCH_MAX}`);
  _timer = setInterval(() => {
    flush().catch(err => flog.error(`[StagingFlusher] unhandled: ${err?.message}`));
  }, FLUSH_MS);
  if (_timer.unref) _timer.unref();
}

export function stopStagingFlusher(): void {
  if (_timer) { clearInterval(_timer); _timer = null; }
}

export function getStagingStats(): { flushedTotal: number; flushCount: number } {
  return { flushedTotal: _flushedTotal, flushCount: _flushCount };
}
