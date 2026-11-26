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
 * The same statement also records every moved id in `correlation_outbox`. The
 * move commits BEFORE detection runs, and detection is a call into the
 * correlation engine that can fail (a DB blip in the window recount, a rule that
 * throws, a crash between commit and the call). It used to be logged and
 * forgotten: the log sat in security_logs, searchable, while its alert, offense
 * and SOAR run were simply never going to happen — a stored event that the SIEM
 * would swear it had seen and never detected on. Now the debt is durable: the
 * outbox row is written in the same transaction as the log, deleted only once
 * correlation succeeds, and a sweeper retries what is owed with backoff until a
 * bounded number of attempts moves it to `correlation_outbox_dead` with the
 * reason. Missed detection becomes a queue an operator can see, not a silence.
 *
 * Flag: INGEST_QUEUE_MODE=pg (default off ⇒ this worker never starts).
 *
 * #StumpIndustriesLLC;)
 */

import { cycleWatch } from "./cycleWatch";
import { copyPool } from "./db";
import { createChildLogger } from "./logger";
import { ingestQueueEnabled, ensureIngestQueueTable, runSerializedDdl, INGEST_QUEUE_DDL_LOCK as INGEST_QUEUE_DDL_LOCK_NAME, type PgConnectable } from "./ingestQueue";
import { correlateDrainedRows } from "./realtimePipeline";

const dlog = createChildLogger("ingest-queue-drain");

/** The slice of a pg client / pool this module needs; tests pass a recorder. */
export type PgQueryable = { query: (q: string, p?: any[]) => Promise<any> };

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
let _sweepTimer: NodeJS.Timeout | null = null;
let _stopped = false;
let _running = false;
let _drainedTotal = 0;
let _cycleCount = 0;

// ctid-based selection is safe for concurrent deletes: ctids from the SELECT
// sub-query are locked via FOR UPDATE SKIP LOCKED, so two lanes/nodes never
// claim the same physical row. `claimed` deletes-and-returns atomically, `ins`
// lands them in the indexed main table (dedup on id), `ins_outbox` records the
// correlation owed for each of them, and the final SELECT reports how many rows
// left the QUEUE.
//
// The outbox insert is in THIS statement on purpose. Correlation runs after the
// move commits, and anything that runs after a commit can be skipped by a
// crash; the only way the "still to correlate" record cannot go missing is for
// it to commit with the log. Every claimed row is enqueued (not just the ones
// `ins` actually inserted): a claimed row whose id already existed is the
// at-least-once redelivery case, and its earlier outbox row is either still
// there (ON CONFLICT keeps it) or was deleted because correlation already
// succeeded — in which case re-correlating one row costs a fingerprint-dedup
// hit, whereas skipping a row that was never correlated costs a detection.
//
// The progress metric is the claimed (deleted) count, NOT the inserted count:
// on redelivery every id already exists in security_logs, so ON CONFLICT inserts
// 0 — but the queue rows were still consumed. Counting inserts would make the
// lane break early and re-drain the same duplicate front 500 rows per cycle
// (throughput collapse), while counting claims drains the whole backlog and
// correctly discards the already-persisted duplicates. No log is lost either
// way (a discarded row is one already in security_logs); this keeps the drain
// fast and the stats honest.
export const DRAIN_SQL = `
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
  ), ins_outbox AS (
    INSERT INTO correlation_outbox (log_id, tenant_id, next_attempt_at)
    SELECT id, tenant_id, now() + ($2::float8 * interval '1 millisecond') FROM claimed
    ON CONFLICT (log_id) DO NOTHING
    RETURNING 1
  )
  SELECT
    (SELECT count(*) FROM claimed)::int    AS claimed_count,
    (SELECT count(*) FROM ins)::int        AS inserted_count,
    (SELECT count(*) FROM ins_outbox)::int AS outbox_count,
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
export const DEAD_MOVE_SQL = `
  WITH claimed AS (DELETE FROM ingest_queue WHERE ctid = $1 RETURNING *)
  INSERT INTO ingest_queue_dead
  SELECT (jsonb_populate_record(NULL::ingest_queue_dead,
            to_jsonb(claimed) || jsonb_build_object('dead_reason', $2::text, 'dead_at', now()))).*
  FROM claimed`;
const POISON_PASS_MAX = parseInt(process.env.INGEST_QUEUE_POISON_PASS_MAX ?? "200", 10);
let _deadTotal = 0;
export function getIngestQueueDeadTotal(): number { return _deadTotal; }

// The one-row move used by the poison pass. Same three writes as DRAIN_SQL, in
// one statement, so a row that survives the poison pass is owed correlation
// exactly like a batch-moved row (the pass moved rows that the lane then never
// correlated — the sweeper now picks them up from the outbox). The
// security_logs insert is a CTE and the outbox insert is the main statement;
// either failing fails the whole statement, which is what the SAVEPOINT below
// relies on.
export const POISON_MOVE_SQL = `
  WITH claimed AS (DELETE FROM ingest_queue WHERE ctid = $1 RETURNING *),
       ins AS (INSERT INTO security_logs SELECT * FROM claimed ON CONFLICT (id) DO NOTHING RETURNING 1)
  INSERT INTO correlation_outbox (log_id, tenant_id, next_attempt_at)
  SELECT id, tenant_id, now() + ($2::float8 * interval '1 millisecond') FROM claimed
  ON CONFLICT (log_id) DO NOTHING`;

// ── Correlation outbox ───────────────────────────────────────────────────────
// Runtime DDL, like ingest_queue and ingest_queue_dead beside it, rather than
// shared/schema.ts + a migration: the outbox only has meaning in queue mode,
// its rows are keyed to rows this module moves, and a deployment that never
// enables INGEST_QUEUE_MODE=pg should not carry two empty tables in its pushed
// schema. Whatever creates the queue creates the debt ledger for it.
export const OUTBOX_DDL: readonly string[] = [
  `CREATE TABLE IF NOT EXISTS correlation_outbox (
     log_id          TEXT PRIMARY KEY,
     tenant_id       TEXT,
     enqueued_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
     attempts        INT NOT NULL DEFAULT 0,
     next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT now(),
     last_error      TEXT
   )`,
  `CREATE INDEX IF NOT EXISTS correlation_outbox_due_idx ON correlation_outbox (next_attempt_at)`,
  `CREATE TABLE IF NOT EXISTS correlation_outbox_dead (
     log_id      TEXT PRIMARY KEY,
     tenant_id   TEXT,
     enqueued_at TIMESTAMPTZ,
     attempts    INT,
     last_error  TEXT,
     dead_reason TEXT,
     dead_at     TIMESTAMPTZ NOT NULL DEFAULT now()
   )`,
];

/** Attempts (the inline one counts) before a row is parked in correlation_outbox_dead. */
const CORRELATION_MAX_ATTEMPTS = Math.max(1, parseInt(process.env.INGEST_CORRELATION_MAX_ATTEMPTS ?? "10", 10) || 10);
// Exponential backoff between attempts: 5 s doubling to a 10-minute ceiling.
// With the default 10 attempts a row is retried for roughly 40 minutes before
// it is declared dead — long enough to ride out a DB failover, short enough
// that a wedged rule is reported the same hour.
const CORRELATION_RETRY_BASE_MS = 5_000;
const CORRELATION_RETRY_CAP_MS  = 10 * 60_000;
// The sweeper runs on its own timer AND from the drain's idle path; the gap
// keeps an idle 500 ms tick from turning into a 500 ms poll of the outbox.
const CORRELATION_SWEEP_MS      = 30_000;
const CORRELATION_SWEEP_MIN_GAP_MS = 5_000;
const CORRELATION_SWEEP_BATCH   = 500;
// A claimed row is leased (its next_attempt_at pushed out) so another node's
// sweeper does not correlate the same rows concurrently; a sweeper that dies
// mid-batch simply lets the lease lapse and the rows come due again. The
// lane that MOVES a row holds the same lease from the insert: DRAIN_SQL and
// POISON_MOVE_SQL write next_attempt_at = now() + lease, so the sweeper
// (this node's 30 s timer, or a sibling's) cannot claim rows the lane is
// still correlating inline — which it did on every hot cycle when the rows
// were inserted due immediately: the same batch ran through detection twice,
// the sweeper counted retries that had never failed, and the lane's settle
// then deleted rows out from under it.
const CORRELATION_SWEEP_LEASE_MS = 120_000;

// Success: the debt is paid. Failure: attempts+1, the reason, and a backoff
// computed from the PRE-increment attempt count so the first retry waits the
// base delay. float8 × interval keeps it to one expression per row.
const OUTBOX_SETTLE_OK_SQL   = `DELETE FROM correlation_outbox WHERE log_id = ANY($1::text[])`;
const OUTBOX_SETTLE_FAIL_SQL = `
  UPDATE correlation_outbox
     SET attempts        = attempts + 1,
         last_error      = $2,
         next_attempt_at = now() + (LEAST($3::float8, $4::float8 * power(2::float8, attempts::float8)) * interval '1 millisecond')
   WHERE log_id = ANY($1::text[])`;
// Claim due rows under a lease, oldest-due first, skipping rows another
// sweeper holds. SKIP LOCKED inside the sub-select is what makes N nodes safe.
const OUTBOX_CLAIM_SQL = `
  UPDATE correlation_outbox o
     SET next_attempt_at = now() + ($2::float8 * interval '1 millisecond')
   WHERE o.log_id IN (
     SELECT log_id FROM correlation_outbox
      WHERE next_attempt_at <= now()
      ORDER BY next_attempt_at
      LIMIT $1
      FOR UPDATE SKIP LOCKED
   )
  RETURNING o.log_id, o.tenant_id, o.attempts, o.last_error, o.enqueued_at`;
const OUTBOX_DEAD_LETTER_SQL = `
  WITH moved AS (DELETE FROM correlation_outbox WHERE log_id = ANY($1::text[]) RETURNING *)
  INSERT INTO correlation_outbox_dead (log_id, tenant_id, enqueued_at, attempts, last_error, dead_reason)
  SELECT log_id, tenant_id, enqueued_at, attempts, last_error, $2 FROM moved
  ON CONFLICT (log_id) DO NOTHING`;
const OUTBOX_LOGS_SQL = `SELECT * FROM security_logs WHERE id = ANY($1::text[])`;
const OUTBOX_SNAPSHOT_SQL = `
  SELECT
    (SELECT count(*) FROM correlation_outbox)::int AS pending,
    (SELECT count(*) FROM correlation_outbox_dead)::int AS dead,
    (SELECT EXTRACT(EPOCH FROM (now() - min(enqueued_at))) * 1000 FROM correlation_outbox)::float8 AS oldest_ms`;

const _outbox = {
  retriedTotal: 0,   // rows the sweeper re-ran through correlation
  failedTotal: 0,    // rows whose correlation attempt threw (inline or sweep)
  deadTotal: 0,      // rows parked in correlation_outbox_dead
  orphanedTotal: 0,  // rows whose log was gone from security_logs (retention) — nothing left to correlate
  // Last observed table state. Gauges need a query; the sweeper refreshes them
  // each run so the getter stays synchronous like every other stats export.
  pending: 0,
  dead: 0,
  oldestPendingAgeMs: 0,
  sampledAt: 0,
};

/**
 * Correlation debt: what is owed, what has been given up on, and how old the
 * oldest debt is. `sampledAt` is 0 until the first sweep has looked at the
 * table — pending/dead/oldest are unknown before that, not zero.
 */
export function getCorrelationOutboxStats(): {
  pending: number;
  dead: number;
  oldestPendingAgeMs: number;
  retriedTotal: number;
  failedTotal: number;
  deadTotal: number;
  orphanedTotal: number;
  maxAttempts: number;
  sampledAt: number;
} {
  return {
    pending: _outbox.pending,
    dead: _outbox.dead,
    oldestPendingAgeMs: _outbox.oldestPendingAgeMs,
    retriedTotal: _outbox.retriedTotal,
    failedTotal: _outbox.failedTotal,
    deadTotal: _outbox.deadTotal,
    orphanedTotal: _outbox.orphanedTotal,
    maxAttempts: CORRELATION_MAX_ATTEMPTS,
    sampledAt: _outbox.sampledAt,
  };
}

// The engine call is behind an indirection so a test can make it fail on
// demand; production never changes it.
let _correlate: typeof correlateDrainedRows = correlateDrainedRows;
export function _setCorrelatorForTests(fn: typeof correlateDrainedRows | null): void {
  _correlate = fn ?? correlateDrainedRows;
}
export function _resetCorrelationOutboxStatsForTests(): void {
  _outbox.retriedTotal = 0; _outbox.failedTotal = 0; _outbox.deadTotal = 0; _outbox.orphanedTotal = 0;
  _outbox.pending = 0; _outbox.dead = 0; _outbox.oldestPendingAgeMs = 0; _outbox.sampledAt = 0;
  _lastSweepAt = 0;
}

const idsOf = (rows: Array<Record<string, unknown>>): string[] =>
  rows.map((r) => r?.id).filter((v): v is string => typeof v === "string" && v.length > 0);

/** Pay the debt for `ids`, or record the failure with backoff. */
export async function settleCorrelationOutbox(
  client: PgQueryable,
  ids: string[],
  outcome: { ok: true } | { ok: false; error: string },
): Promise<void> {
  if (ids.length === 0) return;
  if (outcome.ok) {
    await client.query(OUTBOX_SETTLE_OK_SQL, [ids]);
  } else {
    await client.query(OUTBOX_SETTLE_FAIL_SQL, [ids, outcome.error.slice(0, 500), CORRELATION_RETRY_CAP_MS, CORRELATION_RETRY_BASE_MS]);
  }
}

/**
 * Run detection over rows the drain just moved and settle their outbox rows.
 * Never throws: a failure here must not abort the lane (the queue must keep
 * draining), and it is no longer merely logged — the outbox row keeps the
 * work alive for the sweeper. If the settle itself fails after a successful
 * correlation, the rows stay owed and the sweeper re-correlates them: that is
 * the at-least-once side of the ledger, absorbed by alert fingerprint dedup.
 */
async function correlateMovedRows(client: PgQueryable, laneId: number, movedRows: Array<Record<string, unknown>>): Promise<void> {
  const ids = idsOf(movedRows);
  try {
    await _correlate(movedRows);
  } catch (err: any) {
    const message = String(err?.message ?? err);
    _outbox.failedTotal += ids.length;
    dlog.error(`[IngestQueueDrain] lane ${laneId} correlation error on ${ids.length} row(s) — kept in correlation_outbox for retry: ${message}`);
    await settleCorrelationOutbox(client, ids, { ok: false, error: message })
      .catch((e: any) => dlog.error(`[IngestQueueDrain] lane ${laneId} could not record the correlation failure (rows stay owed at attempt 0): ${e?.message ?? e}`));
    return;
  }
  await settleCorrelationOutbox(client, ids, { ok: true })
    .catch((e: any) => dlog.warn(`[IngestQueueDrain] lane ${laneId} correlated ${ids.length} row(s) but could not clear their outbox rows; the sweeper will re-run them: ${e?.message ?? e}`));
}

let _sweeping = false;
let _lastSweepAt = 0;
let _lastDeadWarnAt = 0;

/** Notices this job if a run never finishes, and lets the next tick run it (server/cycleWatch.ts). */
const _watch_correlation_sweep = cycleWatch("correlation-sweep");
/**
 * Retry owed correlation in bounded batches: claim due rows under a lease,
 * dead-letter the exhausted ones, re-read the rest from security_logs and run
 * them through the same engine the drain uses. Runs on its own timer and from
 * the drain's idle path; `force` bypasses the min-gap for the boot-time sweep.
 */
export async function sweepCorrelationOutbox(
  client: PgQueryable = copyPool,
  opts: { force?: boolean } = {},
): Promise<{ claimed: number; succeeded: number; failed: number; dead: number; orphaned: number }> {
  const out = { claimed: 0, succeeded: 0, failed: 0, dead: 0, orphaned: 0 };
  if (_watch_correlation_sweep.busy(_sweeping)) return out;
  if (!opts.force && Date.now() - _lastSweepAt < CORRELATION_SWEEP_MIN_GAP_MS) return out;
  _sweeping = true;
  _lastSweepAt = Date.now();
  try {
    const claimed = await client.query(OUTBOX_CLAIM_SQL, [CORRELATION_SWEEP_BATCH, CORRELATION_SWEEP_LEASE_MS]);
    const rows: Array<{ log_id: string; tenant_id: string | null; attempts: number; last_error: string | null }> = claimed?.rows ?? [];
    out.claimed = rows.length;

    // Give up on rows that have had their attempts. They keep their last error
    // and are parked, not deleted: the log they belong to was never detected
    // on, and that is a fact an operator has to be able to find.
    const exhausted = rows.filter((r) => Number(r.attempts) >= CORRELATION_MAX_ATTEMPTS);
    if (exhausted.length > 0) {
      await client.query(OUTBOX_DEAD_LETTER_SQL, [exhausted.map((r) => r.log_id), `exceeded ${CORRELATION_MAX_ATTEMPTS} correlation attempts`]);
      out.dead = exhausted.length;
      _outbox.deadTotal += exhausted.length;
      const now = Date.now();
      if (now - _lastDeadWarnAt > 60_000) {
        _lastDeadWarnAt = now;
        dlog.error(`[IngestQueueDrain] ${exhausted.length} log row(s) exhausted ${CORRELATION_MAX_ATTEMPTS} correlation attempts and were parked in correlation_outbox_dead — these events were stored but NEVER detected on; inspect last_error (latest: ${exhausted[0]?.last_error ?? "n/a"})`);
      }
    }

    const retry = rows.filter((r) => Number(r.attempts) < CORRELATION_MAX_ATTEMPTS);
    if (retry.length > 0) {
      const ids = retry.map((r) => r.log_id);
      const found = await client.query(OUTBOX_LOGS_SQL, [ids]);
      const logs: Array<Record<string, unknown>> = found?.rows ?? [];
      const present = new Set(idsOf(logs));
      // The log is gone (retention or an operator delete). Nothing is left to
      // detect on, so the debt is void — counted, so a surprising number here
      // points at retention shorter than the outbox backoff.
      const orphaned = ids.filter((id) => !present.has(id));
      if (orphaned.length > 0) {
        await client.query(OUTBOX_SETTLE_OK_SQL, [orphaned]);
        out.orphaned = orphaned.length;
        _outbox.orphanedTotal += orphaned.length;
      }
      if (logs.length > 0) {
        const logIds = idsOf(logs);
        _outbox.retriedTotal += logs.length;
        try {
          await _correlate(logs);
          await settleCorrelationOutbox(client, logIds, { ok: true });
          out.succeeded = logs.length;
        } catch (err: any) {
          const message = String(err?.message ?? err);
          _outbox.failedTotal += logs.length;
          out.failed = logs.length;
          dlog.warn(`[IngestQueueDrain] outbox retry failed for ${logs.length} row(s): ${message}`);
          await settleCorrelationOutbox(client, logIds, { ok: false, error: message })
            .catch((e: any) => dlog.error(`[IngestQueueDrain] could not record outbox retry failure: ${e?.message ?? e}`));
        }
      }
    }

    const snap = await client.query(OUTBOX_SNAPSHOT_SQL);
    const s = snap?.rows?.[0];
    if (s) {
      _outbox.pending = Number(s.pending) || 0;
      _outbox.dead = Number(s.dead) || 0;
      _outbox.oldestPendingAgeMs = Math.max(0, Number(s.oldest_ms) || 0);
      _outbox.sampledAt = Date.now();
    }
  } catch (err: any) {
    dlog.error(`[IngestQueueDrain] correlation outbox sweep error: ${err?.message ?? err}`);
  } finally {
    _sweeping = false;
  }
  return out;
}

async function quarantinePoisonRows(client: PgQueryable, laneId: number): Promise<number> {
  let moved = 0, dead = 0;
  for (let i = 0; i < POISON_PASS_MAX; i++) {
    await client.query("BEGIN");
    try {
      const pick = await client.query(`SELECT ctid FROM ingest_queue FOR UPDATE SKIP LOCKED LIMIT 1`);
      const ctid = pick.rows[0]?.ctid;
      if (!ctid) { await client.query("COMMIT"); break; }
      await client.query("SAVEPOINT one");
      try {
        await client.query(POISON_MOVE_SQL, [ctid, CORRELATION_SWEEP_LEASE_MS]);
        moved++;
      } catch (rowErr: any) {
        await client.query("ROLLBACK TO SAVEPOINT one");
        const reason = String(rowErr?.message ?? rowErr).slice(0, 500);
        // By column NAME (OPS-25): ingest_queue_dead was created LIKE the queue
        // plus two trailing columns, so once the queue gains a column the
        // positional `claimed.*, $2, now()` no longer lines up.
        await client.query(DEAD_MOVE_SQL, [ctid, reason]);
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

/** One lane's drain loop over a caller-supplied connection (the test seam). */
export async function drainLaneWith(client: PgQueryable, laneId: number, deadline: number): Promise<number> {
  let moved = 0;
  try {
    while (Date.now() < deadline) {
      const result = await client.query(DRAIN_SQL, [BATCH_MAX, CORRELATION_SWEEP_LEASE_MS]);
      const claimed = result.rows[0]?.claimed_count ?? 0;
      if (claimed === 0) break;             // queue is empty
      // The rows are durable in security_logs now — and so is the record that
      // they are owed detection. Run it, awaited so a hot queue cannot outrun
      // the correlation engine, and settle the outbox either way.
      const movedRows = result.rows[0]?.moved_rows;
      if (Array.isArray(movedRows) && movedRows.length > 0) {
        await correlateMovedRows(client, laneId, movedRows);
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
  }
  return moved;
}

async function drainLane(laneId: number, deadline: number): Promise<number> {
  const client = await copyPool.connect();
  try {
    return await drainLaneWith(client, laneId, deadline);
  } finally {
    client.release();
  }
}

/** Notices this job if a run never finishes, and lets the next tick run it (server/cycleWatch.ts). */
const _watch_ingest_queue_drain = cycleWatch("ingest-queue-drain");
async function drainCycle(): Promise<number> {
  if (_watch_ingest_queue_drain.busy(_running)) return 0;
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

/**
 * Every table the drain needs, in dependency order (ingest_queue_dead is LIKE
 * ingest_queue), each batch under the queue's DDL lock — see runSerializedDdl.
 */
export async function initIngestQueueTables(pool: PgConnectable = copyPool): Promise<void> {
  await ensureIngestQueueTable(pool);
  await runSerializedDdl([DEAD_TABLE_DDL, ...OUTBOX_DDL], pool);
  await reconcileIngestQueueSchema(pool);
}

/** Thrown when the queue cannot be made column-compatible with security_logs without losing queued rows. */
export class IngestQueueSchemaError extends Error {
  constructor(message: string) { super(message); this.name = "IngestQueueSchemaError"; }
}

const COLUMNS_SQL = `
  SELECT a.attname AS name, format_type(a.atttypid, a.atttypmod) AS type,
         pg_get_expr(d.adbin, d.adrelid) AS default_expr
    FROM pg_attribute a
    LEFT JOIN pg_attrdef d ON d.adrelid = a.attrelid AND d.adnum = a.attnum
   WHERE a.attrelid = to_regclass($1) AND a.attnum > 0 AND NOT a.attisdropped
   ORDER BY a.attnum`;

const qid = (name: string) => `"${name.replace(/"/g, '""')}"`;

/**
 * Keep the durable queue column-compatible with security_logs (OPS-25).
 *
 * ingest_queue is created `LIKE security_logs` ONCE, and the drain moves rows
 * with `INSERT INTO security_logs SELECT * FROM claimed` — positional. A
 * security_logs column added later was never added to the queue, and a column
 * dropped, retyped or reordered there misaligns every moved row (or fails every
 * batch into the dead table). Readiness used to be "the table exists".
 *
 * Under the queue's DDL lock, in one transaction:
 *   - columns security_logs gained at its END are appended to ingest_queue
 *     (and to ingest_queue_dead), with the same type and default — the
 *     positional insert stays aligned;
 *   - any other difference (a dropped, retyped or reordered column): an EMPTY
 *     queue is recreated `LIKE security_logs`; a queue holding rows is left
 *     untouched and the drain refuses to start (IngestQueueSchemaError), so no
 *     row is written into the wrong column. The rows stay durable in the queue.
 */
export async function reconcileIngestQueueSchema(pool: PgConnectable = copyPool): Promise<{ added: string[]; recreated: boolean }> {
  const client = await pool.connect();
  const added: string[] = [];
  let recreated = false;
  try {
    await client.query("BEGIN");
    await client.query("SELECT pg_advisory_xact_lock(hashtext($1))", [INGEST_QUEUE_DDL_LOCK_NAME]);
    const cols = async (t: string) => (await client.query(COLUMNS_SQL, [t])).rows as Array<{ name: string; type: string; default_expr: string | null }>;
    const logs = await cols("public.security_logs");
    let queue = await cols("public.ingest_queue");
    if (logs.length === 0 || queue.length === 0) throw new IngestQueueSchemaError("security_logs or ingest_queue is missing — cannot check queue compatibility");
    const prefixMatches = (a: typeof logs, b: typeof logs, n: number) =>
      a.slice(0, n).every((c, i) => b[i] && b[i].name === c.name && b[i].type === c.type);
    if (queue.length < logs.length && prefixMatches(queue, logs, queue.length)) {
      for (const c of logs.slice(queue.length)) {
        const def = c.default_expr ? ` DEFAULT ${c.default_expr}` : "";
        await client.query(`ALTER TABLE ingest_queue ADD COLUMN IF NOT EXISTS ${qid(c.name)} ${c.type}${def}`);
        await client.query(`ALTER TABLE ingest_queue_dead ADD COLUMN IF NOT EXISTS ${qid(c.name)} ${c.type}${def}`);
        added.push(c.name);
      }
      queue = await cols("public.ingest_queue");
    }
    const compatible = queue.length === logs.length && prefixMatches(logs, queue, logs.length);
    if (!compatible) {
      const pending = Number((await client.query("SELECT count(*)::bigint AS n FROM (SELECT 1 FROM ingest_queue LIMIT 1) q")).rows[0]?.n ?? 0);
      const diff = `ingest_queue (${queue.map((c) => `${c.name} ${c.type}`).join(", ")}) vs security_logs (${logs.map((c) => `${c.name} ${c.type}`).join(", ")})`;
      if (pending > 0) {
        throw new IngestQueueSchemaError(
          `ingest_queue is not column-compatible with security_logs and still holds rows, so it is NOT drained ` +
          `(moving them positionally would write values into the wrong columns). The rows are durable where they are. ` +
          `Restore the security_logs shape the rows were queued under, or move them by column name, then restart. ${diff}`);
      }
      await client.query("DROP TABLE ingest_queue");
      await client.query("CREATE TABLE ingest_queue (LIKE security_logs INCLUDING DEFAULTS)");
      await client.query("CREATE UNIQUE INDEX IF NOT EXISTS ingest_queue_id_uidx ON ingest_queue (id)");
      // The dead table moves rows by name now; give it any column it lacks.
      for (const c of logs) {
        const def = c.default_expr ? ` DEFAULT ${c.default_expr}` : "";
        await client.query(`ALTER TABLE ingest_queue_dead ADD COLUMN IF NOT EXISTS ${qid(c.name)} ${c.type}${def}`);
      }
      recreated = true;
    }
    await client.query("COMMIT");
  } catch (err) {
    await client.query("ROLLBACK").catch(() => undefined);
    throw err;
  } finally {
    client.release();
  }
  if (added.length > 0) dlog.warn(`[IngestQueueDrain] ingest_queue gained security_logs column(s) added since it was created: ${added.join(", ")}`);
  if (recreated) dlog.warn("[IngestQueueDrain] ingest_queue was empty and no longer matched security_logs — recreated LIKE security_logs");
  return { added, recreated };
}

// A node whose table init failed used to log one line and never drain — for
// the life of the process, while the other nodes' logs showed nothing wrong
// (two of four nodes in the 2026-11-01 drill). Init now retries on this
// schedule, then every 30 s, until it succeeds or the drain is stopped: a
// connect timeout at boot costs seconds, not the node.
export const INIT_RETRY_MS: readonly number[] = [1_000, 2_000, 5_000, 10_000, 30_000];
let _initTimer: NodeJS.Timeout | null = null;
let _initAttempts = 0;

export function startIngestQueueDrain(opts: { pool?: PgConnectable; initRetryMs?: readonly number[] } = {}): void {
  if (!ingestQueueEnabled()) return;
  // Double-start guard: a second call would spawn a second drain loop and
  // orphan the prior handle — stopIngestQueueDrain can only clear the latest.
  if (_timer || _initTimer) return;
  _stopped = false;
  const pool = opts.pool ?? copyPool;
  const retryMs = opts.initRetryMs ?? INIT_RETRY_MS;
  const attempt = (n: number): void => {
    _initTimer = null;
    _initAttempts = n + 1;
    initIngestQueueTables(pool)
      .then(() => {
        // Re-check after the async table init: two synchronous start calls both
        // pass the guard above (the timer only exists once init resolves).
        if (_stopped || _timer) return;
        dlog.info(
          `[IngestQueueDrain] started — interval=${FLUSH_MS}ms lanes=${BASE_LANES}..${MAX_LANES} ` +
          `batch=${BATCH_MAX} maxDrain=${MAX_DRAIN_MS}ms correlationOutbox(maxAttempts=${CORRELATION_MAX_ATTEMPTS})`,
        );
        // Continuous-drain: if a cycle moved a full-ish batch the queue is still
        // hot, so re-run on the next tick instead of sleeping FLUSH_MS. Prevents
        // the setInterval "missed tick" pathology when writers monopolize the loop.
        const tick = () => {
          drainCycle()
            .then((moved) => {
              if (_stopped) return;
              if (moved > 0) setImmediate(tick);
              else {
                // Idle: pay down correlation debt while there is nothing to move
                // (min-gap-limited inside, so this is not a 500 ms poll).
                void sweepCorrelationOutbox();
                _timer = setTimeout(tick, FLUSH_MS); _timer.unref?.();
              }
            })
            .catch((err) => {
              dlog.error(`[IngestQueueDrain] unhandled: ${err?.message}`);
              if (!_stopped) { _timer = setTimeout(tick, FLUSH_MS); _timer.unref?.(); }
            });
        };
        _timer = setTimeout(tick, FLUSH_MS);
        _timer.unref?.();
        // The sweeper's own cadence, independent of the drain being idle: a node
        // that is never idle still has to retry what it owes. The first run is
        // forced so debt left by a crash is picked up at boot, not 30 s later.
        void sweepCorrelationOutbox(copyPool, { force: true });
        _sweepTimer = setInterval(() => { void sweepCorrelationOutbox(); }, CORRELATION_SWEEP_MS);
        _sweepTimer.unref?.();
      })
      .catch((err) => {
        if (_stopped || _timer) return;
        const delay = retryMs[Math.min(n, retryMs.length - 1)];
        dlog.error(
          `[IngestQueueDrain] table init failed (attempt ${n + 1}), retrying in ${delay} ms — ` +
          `this node is not draining until it succeeds: ${err?.message ?? err}`,
        );
        _initTimer = setTimeout(() => attempt(n + 1), delay);
        _initTimer.unref?.();
      });
  };
  attempt(0);
}

export function stopIngestQueueDrain(): void {
  _stopped = true;
  if (_initTimer) { clearTimeout(_initTimer); _initTimer = null; }
  if (_timer) { clearTimeout(_timer); _timer = null; }
  if (_sweepTimer) { clearInterval(_sweepTimer); _sweepTimer = null; }
}

export function getIngestQueueDrainStats(): {
  drainedTotal: number;
  cycleCount: number;
  correlationOutbox: ReturnType<typeof getCorrelationOutboxStats>;
  /** The drain loop is scheduled: table init succeeded and the node drains. */
  started: boolean;
  /** Table-init attempts so far (1 on a clean boot); a pending retry means the node is not draining yet. */
  initAttempts: number;
  initRetryPending: boolean;
} {
  return {
    drainedTotal: _drainedTotal, cycleCount: _cycleCount, correlationOutbox: getCorrelationOutboxStats(),
    started: _timer !== null, initAttempts: _initAttempts, initRetryPending: _initTimer !== null,
  };
}
