/**
 * Ingest Queue Drain — horizontal, crash-safe move of the durable `ingest_queue`
 * into `security_logs` (Phase-0 sub-phase 2).
 *
 * Runs on every node's drain worker. Because each lane claims rows with
 * `FOR UPDATE SKIP LOCKED`, N nodes drain the same queue without contending for
 * the same rows — add a node and burn-down rate rises. This is the horizontal
 * scale-out that retires the ingestForwarder single-manager SPOF.
 *
 * The move is a single atomic CTE: DELETE the claimed rows RETURNING them, then
 * INSERT into security_logs ON CONFLICT (id) DO NOTHING — identical mechanics to
 * stagingFlusher.ts. Atomicity is the durability guarantee: if a drainer dies
 * mid-move the transaction rolls back, the rows stay queued, and another drainer
 * (or the same one on restart) redelivers them. ON CONFLICT collapses that
 * at-least-once redelivery to exactly-once. No queued log is ever lost.
 *
 * Flag: INGEST_QUEUE_MODE=pg (default off ⇒ this worker never starts).
 *
 * #StumpIndustriesLLC;)
 */

import { copyPool } from "./db";
import { createChildLogger } from "./logger";
import { ingestQueueEnabled, ensureIngestQueueTable } from "./ingestQueue";
import { correlateDrainedRows } from "./realtimePipeline";

const dlog = createChildLogger("ingest-queue-drain");

const FLUSH_MS     = parseInt(process.env.INGEST_QUEUE_DRAIN_MS   ?? "500",   10);
const BATCH_MAX    = parseInt(process.env.INGEST_QUEUE_BATCH_MAX  ?? "10000", 10);
const BASE_LANES   = parseInt(process.env.INGEST_QUEUE_LANES      ?? "4",     10);
const MAX_LANES    = Math.max(BASE_LANES, parseInt(process.env.INGEST_QUEUE_LANES_MAX ?? String(BASE_LANES * 4), 10));
const MAX_DRAIN_MS = parseInt(process.env.INGEST_QUEUE_MAX_DRAIN_MS ?? "4000", 10);

// Elastic lane count: capacityMonitor bumps this toward MAX_LANES when the queue
// is backing up (orchestrator-independent, in-node relief) and eases it back to
// BASE_LANES when healthy. Clamped to [BASE_LANES, MAX_LANES]; each lane takes
// its own copyPool connection, so MAX_LANES bounds the connection draw.
let _lanes = BASE_LANES;
export function setDrainLanes(n: number): number {
  _lanes = Math.max(BASE_LANES, Math.min(MAX_LANES, Math.round(n)));
  return _lanes;
}
export function getDrainLaneInfo(): { lanes: number; base: number; max: number } {
  return { lanes: _lanes, base: BASE_LANES, max: MAX_LANES };
}

let _timer: NodeJS.Timeout | null = null;
let _stopped = false;
let _running = false;
let _drainedTotal = 0;
let _cycleCount = 0;

// ctid-based selection is safe for concurrent deletes: ctids from the SELECT
// sub-query are locked via FOR UPDATE SKIP LOCKED, so two lanes/nodes never
// claim the same physical row. `claimed` deletes-and-returns atomically, `ins`
// lands them in the indexed main table (dedup on id), and the final SELECT
// reports how many rows left the QUEUE.
//
// The progress metric is the claimed (deleted) count, NOT the inserted count:
// on redelivery every id already exists in security_logs, so ON CONFLICT inserts
// 0 — but the queue rows were still consumed. Counting inserts would make the
// lane break early and re-drain the same duplicate front 500 rows per cycle
// (throughput collapse), while counting claims drains the whole backlog and
// correctly discards the already-persisted duplicates. No log is lost either
// way (a discarded row is one already in security_logs); this keeps the drain
// fast and the stats honest.
const DRAIN_SQL = `
  WITH claimed AS (
    DELETE FROM ingest_queue
    WHERE ctid IN (
      SELECT ctid FROM ingest_queue
      FOR UPDATE SKIP LOCKED
      LIMIT $1
    )
    RETURNING *
  ), ins AS (
    INSERT INTO security_logs SELECT * FROM claimed
    ON CONFLICT (id) DO NOTHING
    RETURNING 1
  )
  SELECT
    (SELECT count(*) FROM claimed)::int AS claimed_count,
    (SELECT count(*) FROM ins)::int     AS inserted_count,
    (SELECT json_agg(claimed) FROM claimed) AS moved_rows
`;

// A batch that cannot be inserted (a tenant deleted while its rows were queued
// — the queue copies NOT NULL but not the tenant FK — or a column added to
// security_logs that the queue table never gained) rolled the whole CTE back,
// and the same rows sat at the head of the queue, so every lane on every node
// failed every 500 ms forever. On a batch error the lane moves rows ONE AT A
// TIME and parks the ones that cannot be inserted in ingest_queue_dead with the
// database's reason, so the queue keeps draining around them.
const DEAD_TABLE_DDL = `
  CREATE TABLE IF NOT EXISTS ingest_queue_dead (
    LIKE ingest_queue INCLUDING DEFAULTS,
    dead_reason TEXT,
    dead_at TIMESTAMP DEFAULT now()
  )`;
const POISON_PASS_MAX = parseInt(process.env.INGEST_QUEUE_POISON_PASS_MAX ?? "200", 10);
let _deadTotal = 0;
export function getIngestQueueDeadTotal(): number { return _deadTotal; }

async function quarantinePoisonRows(client: { query: (q: string, p?: any[]) => Promise<any> }, laneId: number): Promise<number> {
  let moved = 0, dead = 0;
  for (let i = 0; i < POISON_PASS_MAX; i++) {
    await client.query("BEGIN");
    try {
      const pick = await client.query(`SELECT ctid FROM ingest_queue FOR UPDATE SKIP LOCKED LIMIT 1`);
      const ctid = pick.rows[0]?.ctid;
      if (!ctid) { await client.query("COMMIT"); break; }
      await client.query("SAVEPOINT one");
      try {
        await client.query(
          `WITH claimed AS (DELETE FROM ingest_queue WHERE ctid = $1 RETURNING *)
           INSERT INTO security_logs SELECT * FROM claimed ON CONFLICT (id) DO NOTHING`, [ctid]);
        moved++;
      } catch (rowErr: any) {
        await client.query("ROLLBACK TO SAVEPOINT one");
        const reason = String(rowErr?.message ?? rowErr).slice(0, 500);
        await client.query(
          `WITH claimed AS (DELETE FROM ingest_queue WHERE ctid = $1 RETURNING *)
           INSERT INTO ingest_queue_dead SELECT claimed.*, $2, now() FROM claimed`, [ctid, reason]);
        dead++;
      }
      await client.query("COMMIT");
    } catch (err: any) {
      await client.query("ROLLBACK").catch(() => {});
      dlog.error(`[IngestQueueDrain] lane ${laneId} poison pass aborted: ${err?.message ?? err}`);
      break;
    }
  }
  if (dead > 0) {
    _deadTotal += dead;
    dlog.error(`[IngestQueueDrain] lane ${laneId} parked ${dead} undeliverable row(s) in ingest_queue_dead (moved ${moved} around them) — inspect dead_reason`);
  }
  return moved;
}

async function drainLane(laneId: number, deadline: number): Promise<number> {
  const client = await copyPool.connect();
  let moved = 0;
  try {
    while (Date.now() < deadline) {
      const result = await client.query(DRAIN_SQL, [BATCH_MAX]);
      const claimed = result.rows[0]?.claimed_count ?? 0;
      if (claimed === 0) break;             // queue is empty
      // The rows are durable in security_logs now; run detection over them.
      // Awaited so a hot queue cannot outrun the correlation engine.
      const movedRows = result.rows[0]?.moved_rows;
      if (Array.isArray(movedRows) && movedRows.length > 0) {
        try { await correlateDrainedRows(movedRows); }
        catch (err: any) { dlog.error(`[IngestQueueDrain] lane ${laneId} correlation error: ${err?.message ?? err}`); }
      }
      // Count CLAIMED (physically drained from the queue), not INSERTED. On
      // redelivery after a restart every id already exists in security_logs, so
      // ON CONFLICT DO NOTHING inserts 0 while a full batch is drained — reporting
      // inserted_count made drainRate read 0 mid-drain and corrupted the capacity
      // state machine's enqueueRate>drainRate comparison.
      moved += claimed;
      if (claimed < BATCH_MAX) break;       // drained the last (partial) batch this cycle
    }
  } catch (err: any) {
    dlog.error(`[IngestQueueDrain] lane ${laneId} error: ${err?.message ?? err} — switching to row-at-a-time to isolate poison rows`);
    try { moved += await quarantinePoisonRows(client, laneId); }
    catch (qErr: any) { dlog.error(`[IngestQueueDrain] lane ${laneId} poison isolation failed: ${qErr?.message ?? qErr}`); }
  } finally {
    client.release();
  }
  return moved;
}

async function drainCycle(): Promise<number> {
  if (_running) return 0;
  _running = true;
  const deadline = Date.now() + MAX_DRAIN_MS;
  let total = 0;
  try {
    const laneCount = _lanes;
    const results = await Promise.all(
      Array.from({ length: laneCount }, (_, i) => drainLane(i, deadline)),
    );
    total = results.reduce((s, n) => s + n, 0);
    if (total > 0) {
      _drainedTotal += total;
      _cycleCount++;
      if (_cycleCount % 20 === 0 || total > 25_000) {
        dlog.info(`[IngestQueueDrain] cycle=${_cycleCount} moved=${total} lanes=${laneCount} total=${_drainedTotal}`);
      }
    }
  } catch (err: any) {
    dlog.error(`[IngestQueueDrain] cycle error: ${err?.message ?? err}`);
  } finally {
    _running = false;
  }
  return total;
}

export function startIngestQueueDrain(): void {
  if (!ingestQueueEnabled()) return;
  // Double-start guard: a second call would spawn a second drain loop and
  // orphan the prior handle — stopIngestQueueDrain can only clear the latest.
  if (_timer) return;
  _stopped = false;
  ensureIngestQueueTable()
    .then(() => copyPool.query(DEAD_TABLE_DDL))
    .then(() => {
      // Re-check after the async table init: two synchronous start calls both
      // pass the guard above (the timer only exists once init resolves).
      if (_stopped || _timer) return;
      dlog.info(
        `[IngestQueueDrain] started — interval=${FLUSH_MS}ms lanes=${BASE_LANES}..${MAX_LANES} ` +
        `batch=${BATCH_MAX} maxDrain=${MAX_DRAIN_MS}ms`,
      );
      // Continuous-drain: if a cycle moved a full-ish batch the queue is still
      // hot, so re-run on the next tick instead of sleeping FLUSH_MS. Prevents
      // the setInterval "missed tick" pathology when writers monopolize the loop.
      const tick = () => {
        drainCycle()
          .then((moved) => {
            if (_stopped) return;
            if (moved > 0) setImmediate(tick);
            else { _timer = setTimeout(tick, FLUSH_MS); _timer.unref?.(); }
          })
          .catch((err) => {
            dlog.error(`[IngestQueueDrain] unhandled: ${err?.message}`);
            if (!_stopped) { _timer = setTimeout(tick, FLUSH_MS); _timer.unref?.(); }
          });
      };
      _timer = setTimeout(tick, FLUSH_MS);
      _timer.unref?.();
    })
    .catch((err) => dlog.error(`[IngestQueueDrain] table init failed: ${err?.message ?? err}`));
}

export function stopIngestQueueDrain(): void {
  _stopped = true;
  if (_timer) { clearTimeout(_timer); _timer = null; }
}

export function getIngestQueueDrainStats(): { drainedTotal: number; cycleCount: number } {
  return { drainedTotal: _drainedTotal, cycleCount: _cycleCount };
}
