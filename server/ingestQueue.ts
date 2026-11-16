/**
 * Durable cross-node ingest queue (Phase-0 sub-phase 2 — horizontal drain).
 *
 * Retires the ingestForwarder single-manager SPOF. Instead of HTTP-forwarding
 * gated logs to one EXSIEM_MANAGER_URL (whose in-memory buffer silently drops
 * oldest-on-overflow — ingestForwarder.ts:23-31,154-163), an ingest node gates
 * locally and INSERTs the finished rows into a LOGGED `ingest_queue` table. Any
 * number of nodes then drain it into `security_logs` via
 * `FOR UPDATE SKIP LOCKED` + `ON CONFLICT (id) DO NOTHING` — the exact atomic
 * move `stagingFlusher.ts` already runs at ~240k rows/s. See ingestQueueDrain.ts.
 *
 * Why this is zero-drop where the forwarder was not:
 *   - The queue is durable Postgres, not a heap buffer — a crash loses nothing.
 *   - The drain is an ATOMIC CTE (DELETE...RETURNING → INSERT), so a drainer
 *     crash mid-move rolls back and the rows are redelivered (at-least-once);
 *     ON CONFLICT (id) collapses redelivery to exactly-once.
 *   - No single manager → no SPOF. Add a node and its drainer joins the pool.
 *
 * `ingest_queue` is `LIKE security_logs` (identical column set + order) so the
 * drain can `INSERT INTO security_logs SELECT *`. It carries no extra columns
 * and (deliberately) no indexes — an index-free append/drain table is fastest,
 * matching the staging design.
 *
 * Flag: INGEST_QUEUE_MODE (off|pg|kafka, default off). `off` ⇒ this module is
 * never touched and behavior is byte-for-byte the forwarder path.
 *
 * #StumpIndustriesLLC;)
 */

import { clampEventTimestamp, stripNulFromRow } from "./batchLogWriter";
import { copyPool } from "./db";
import { createChildLogger } from "./logger";

const qlog = createChildLogger("ingest-queue");

export type IngestQueueMode = "off" | "pg" | "kafka";

export function ingestQueueMode(): IngestQueueMode {
  const m = (process.env.INGEST_QUEUE_MODE ?? "off").toLowerCase();
  return m === "pg" || m === "kafka" ? (m as IngestQueueMode) : "off";
}

/** True when the Postgres durable queue should intercept the ingest path. */
export function ingestQueueEnabled(): boolean {
  return ingestQueueMode() === "pg";
}

let _tableReady = false;
let _enqueuedTotal = 0;

/**
 * The durable queue table. LOGGED (survives crash — as the staging table
 * now does too) and shaped `LIKE security_logs INCLUDING DEFAULTS` so `id`/`timestamp`/
 * `created_at` defaults apply to a column-subset INSERT and the drain's
 * `SELECT *` lines up column-for-column with security_logs. LIKE does not copy
 * the source PK, so one cheap unique btree on id follows — needed for the
 * enqueue ON CONFLICT (id) (collapses source-resend duplicates before they
 * reach the drain) and deliberately the ONLY index: the queue stays index-light
 * for fast append/drain; the heavy security_logs GIN/trigram indexes are not
 * copied.
 */
export const INGEST_QUEUE_DDL: readonly string[] = [
  `CREATE TABLE IF NOT EXISTS ingest_queue (LIKE security_logs INCLUDING DEFAULTS)`,
  `CREATE UNIQUE INDEX IF NOT EXISTS ingest_queue_id_uidx ON ingest_queue (id)`,
];

/**
 * Every runtime table of the queue subsystem (this one, ingest_queue_dead and
 * the correlation outbox in ingestQueueDrain.ts) is created through
 * runSerializedDdl: one transaction, under one transaction-scoped advisory lock.
 * `CREATE TABLE IF NOT EXISTS` is not safe between two sessions — when two nodes
 * boot together and reach the catalog at once, PostgreSQL answers the loser
 * `duplicate key value violates unique constraint "pg_type_typname_nsp_index"`
 * (23505), not a skip — and the 2026-11-01 four-node drill lost two of its four
 * drain workers to exactly that. Under the lock the second node waits for the
 * first to commit, and its IF NOT EXISTS then finds the table and does nothing.
 */
export const INGEST_QUEUE_DDL_LOCK = "exsiem:ingest_queue_tables";

/** The slice of a pg pool this module needs; tests pass a fake. */
export type PgConnectable = {
  connect: () => Promise<{ query: (q: string, p?: any[]) => Promise<any>; release: (err?: any) => void }>;
};

export async function runSerializedDdl(statements: readonly string[], pool: PgConnectable = copyPool, lockKey: string = INGEST_QUEUE_DDL_LOCK): Promise<void> {
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    await client.query("SELECT pg_advisory_xact_lock(hashtext($1))", [lockKey]);
    for (const statement of statements) await client.query(statement);
    await client.query("COMMIT");
  } catch (err) {
    await client.query("ROLLBACK").catch(() => undefined);
    throw err;
  } finally {
    client.release();
  }
}

/** Create the durable queue table if absent (INGEST_QUEUE_DDL, through runSerializedDdl). */
export async function ensureIngestQueueTable(pool: PgConnectable = copyPool): Promise<void> {
  if (_tableReady) return;
  await runSerializedDdl(INGEST_QUEUE_DDL, pool);
  _tableReady = true;
  qlog.info("[IngestQueue] durable ingest_queue table ready (INGEST_QUEUE_MODE=pg)");
}

// Columns the gate populates. The remaining security_logs columns default to
// NULL in both ingest_queue and security_logs, so the drain's SELECT * matches.
// Kept intentionally aligned with storage.createSecurityLogBatch's unnest so a
// queued row is byte-identical to one written on the direct path.
export interface IngestQueueRow {
  id?: string;
  tenantId?: string | null;
  source?: string;
  level?: string;
  message?: string;
  category?: string;
  timestamp?: Date | string;
  sourceIp?: string | null;
  destinationIp?: string | null;
  port?: number | null;
  protocol?: string | null;
  action?: string | null;
  user?: string | null;
  iocs?: string[] | null;
  threatScore?: number | null;
  sourceAgentType?: string | null;
  sourceAgentId?: string | null;
  ingestBatchId?: string | null;
  rawPayload?: any;
  normalizedPayload?: any;
}

/**
 * Durably enqueue gated log rows. Bulk unnest INSERT into the index-free queue
 * table (fast, ~240k rows/s). NEVER drops: on a DB error it throws so the caller
 * backpressures its source (HTTP 503 / syslog pause) rather than discard.
 * Returns the number of rows accepted into the durable queue.
 */
export async function enqueueToIngestQueue(rows: IngestQueueRow[]): Promise<{ enqueued: number }> {
  if (rows.length === 0) return { enqueued: 0 };
  if (!_tableReady) await ensureIngestQueueTable();
  // The writer's NUL sanitation, applied here too (audit 110 ING-16): this path
  // bypasses batchLogWriter.normalize(), and one NUL in a message, an IOC or a
  // payload (key or value, at any depth) makes Postgres refuse the WHOLE
  // insert — with no dead-letter tier here, a permanently failing batch.
  for (const r of rows) stripNulFromRow(r as any);

  const ids          = rows.map(r => r.id ?? null);
  const timestamps   = rows.map(r => {
    const t = r.timestamp instanceof Date ? r.timestamp : (r.timestamp ? new Date(r.timestamp) : new Date());
    // Same plausibility window batchLogWriter.normalize() applies: in queue
    // mode HEC/OTLP/agent timestamps reached security_logs unclamped (a 1970
    // row expired on the next ClickHouse TTL merge; a year-2200 row never did).
    return clampEventTimestamp(t);
  });
  const sources      = rows.map(r => r.source ?? "");
  const levels       = rows.map(r => r.level ?? "info");
  const messages     = rows.map(r => r.message ?? "");
  const sourceIps    = rows.map(r => r.sourceIp ?? null);
  const destIps      = rows.map(r => r.destinationIp ?? null);
  const ports        = rows.map(r => {
    // Clamp to a valid PG int4 (0-65535), mirroring batchLogWriter.normalize(). An
    // out-of-range port (e.g. Palo Alto's 2147483648 sentinel, which several parsers
    // emit via raw parseInt without safePort) would make the whole `unnest($8::int4[])`
    // INSERT throw "integer out of range". Unlike createSecurityLogBatch this queue
    // path has NO dead-letter fallback, so one poison row permanently blocks its entire
    // batch and stalls the source's retries — durable data loss. Drop only the bad port.
    if (r.port == null) return null;
    const pn = Number(r.port);
    return (Number.isFinite(pn) && pn >= 0 && pn <= 65535) ? Math.trunc(pn) : null;
  });
  const protocols    = rows.map(r => r.protocol ?? null);
  const actions      = rows.map(r => r.action ?? null);
  const users        = rows.map(r => r.user ?? null);
  const categories   = rows.map(r => r.category ?? "general");
  const threatScores = rows.map(r => r.threatScore ?? null);
  const iocArrays    = rows.map(r =>
    r.iocs == null ? null : `{${(r.iocs as string[]).map(v => `"${String(v).replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"`).join(",")}}`,
  );
  const tenantIds    = rows.map(r => r.tenantId ?? null);
  const agentTypes   = rows.map(r => r.sourceAgentType ?? null);
  const agentIds     = rows.map(r => r.sourceAgentId ?? null);
  const batchIds     = rows.map(r => r.ingestBatchId ?? null);
  const rawPayloads  = rows.map(r => r.rawPayload != null ? JSON.stringify(r.rawPayload) : null);
  const normPayloads = rows.map(r => r.normalizedPayload != null ? JSON.stringify(r.normalizedPayload) : null);

  // ON CONFLICT (id) DO NOTHING: if the same batch is retried after a partial
  // failure (source resend), a duplicate id is a no-op rather than an abort.
  const insertRes = await copyPool.query(
    `INSERT INTO ingest_queue (
        id, timestamp, source, level, message,
        source_ip, destination_ip, port, protocol, action, "user",
        category, threat_score, iocs, tenant_id,
        source_agent_type, source_agent_id, ingest_batch_id,
        raw_payload, normalized_payload
     )
     SELECT
        unnest($1::uuid[]),  unnest($2::timestamptz[]), unnest($3::text[]),
        unnest($4::text[]),  unnest($5::text[]),
        unnest($6::text[]),  unnest($7::text[]),  unnest($8::int4[]),
        unnest($9::text[]),  unnest($10::text[]), unnest($11::text[]),
        unnest($12::text[]), unnest($13::int4[]), unnest($14::text[])::text[],
        unnest($15::text[]),
        unnest($16::text[]), unnest($17::text[]), unnest($18::text[]),
        unnest($19::jsonb[]), unnest($20::jsonb[])
     ON CONFLICT (id) DO NOTHING`,
    [ids, timestamps, sources, levels, messages, sourceIps, destIps, ports, protocols, actions, users,
     categories, threatScores, iocArrays, tenantIds, agentTypes, agentIds, batchIds, rawPayloads, normPayloads],
  );

  // Count only rows the INSERT actually admitted — ON CONFLICT no-ops (idempotent
  // source resends after a partial-batch failure) are DB no-ops and must NOT inflate
  // the lifetime enqueue counter. capacityMonitor derives enqueueRate from the delta
  // of _enqueuedTotal; counting rows.length would overstate intake on a resend storm
  // (queueDepth/drainRate reflect only real rows), spuriously flipping the
  // `enqueueRate > drainRate` backing-up/critical clauses and poking scale-out.
  const admitted = insertRes.rowCount ?? rows.length;
  _enqueuedTotal += admitted;
  return { enqueued: admitted };
}

/** Current queue backlog (rows awaiting drain) + lifetime enqueued count. */
export async function getIngestQueueDepth(): Promise<number> {
  if (!_tableReady) return 0;
  try {
    const r = await copyPool.query(`SELECT count(*)::int AS c FROM ingest_queue`);
    return r.rows[0]?.c ?? 0;
  } catch {
    return -1;
  }
}

export function getIngestQueueStats(): { mode: IngestQueueMode; enqueuedTotal: number; tableReady: boolean } {
  return { mode: ingestQueueMode(), enqueuedTotal: _enqueuedTotal, tableReady: _tableReady };
}
