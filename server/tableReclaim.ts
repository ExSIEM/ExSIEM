/**
 * Giving back the disk that deleted logs leave behind.
 *
 * Retention deletes old logs; PostgreSQL does not return the space. The pages
 * stay in the table's file, empty, and autovacuum only ever cuts empty pages
 * off the END of that file. So a server that once held a great deal — a busy
 * month, a load test — keeps a file that size forever, and every read that
 * cannot use an index walks all of it. Found on the owner's own instance:
 * `security_logs` was 82 GB on disk holding 97,086 rows, a 5,000-row read
 * timed out every five minutes, and opening old logs "took forever".
 *
 * Two things happen here.
 *
 *   SAYING SO. `assessTable` works out, from the planner's own statistics, how
 *   much of a table's file its live rows can account for. A table over 1 GB
 *   that is at least 60% empty is reported in System Health with the figures.
 *   The estimate is deliberately generous to the table (a row is assumed to
 *   take up to a full 2 KB in the main file, the most it can before
 *   PostgreSQL moves the rest out of line), so what it reports as empty is.
 *
 *   GIVING IT BACK. `VACUUM FULL` rewrites the table compactly. It deletes no
 *   row. It also holds the table locked while it runs, so it is done
 *   automatically only where that is short and safe:
 *
 *     - the live rows are small (5 GB or less), so the rewrite is quick;
 *     - nothing is being written to the table right now, or it is the quiet
 *       window (02:00–05:00 server time);
 *     - the lock is taken only if it is free within five seconds — a waiting
 *       lock request would otherwise stall every other query behind it;
 *     - the statement is cancelled at fifteen minutes. A cancelled or failed
 *       VACUUM FULL changes nothing: the old file stays as it was.
 *
 *   Logs arriving while the table is locked are not lost: the writer's batch
 *   fails or waits, and the durable ingest spool holds them until it can
 *   store them (server/batchLogWriter.ts). Reads of that table wait or time
 *   out for those minutes, which is why it is not done under load.
 *
 *   A table too large to rewrite inside those limits is NOT touched. It is
 *   reported, with the command and what running it costs, for a maintenance
 *   window an operator chooses.
 *
 * `TABLE_RECLAIM=advise` reports and never rewrites; `off` does neither.
 * One node does this at a time (a PostgreSQL advisory lock).
 *
 * `assessTable` and `reclaimDecision` are pure and tested without a database.
 */
import { createChildLogger } from "./logger";
import { cycleWatch } from "./cycleWatch";

const log = createChildLogger("table-reclaim");

/** A table smaller than this is never worth a rewrite, however empty. */
export const RECLAIM_MIN_HEAP_BYTES = 1024 ** 3;
/** The share of the file that must be empty before anything is said. */
export const RECLAIM_MIN_WASTED_FRACTION = 0.6;
/** Live rows above this are not rewritten automatically: the lock would be long. */
export const RECLAIM_AUTO_MAX_LIVE_BYTES = 5 * 1024 ** 3;
/** The most a row occupies in the main file before PostgreSQL moves the rest out of line. */
export const MAIN_HEAP_ROW_CEILING_BYTES = 2100;
export const RECLAIM_LOCK_WAIT_MS = 5_000;
export const RECLAIM_MAX_RUN_MS = 15 * 60_000;
/** After this many failed attempts on a table, it is reported and left alone until restart. */
export const RECLAIM_MAX_ATTEMPTS = 3;
const QUIET_FROM_HOUR = 2, QUIET_TO_HOUR = 5;
const CHECK_EVERY_MS = 10 * 60_000;
const ADVISORY_LOCK_KEY = 778_312_041;

export type ReclaimMode = "auto" | "advise" | "off";
export function reclaimModeFromEnv(env: Record<string, string | undefined> = process.env): ReclaimMode {
  const v = (env.TABLE_RECLAIM ?? "").trim().toLowerCase();
  return v === "off" || v === "advise" ? v : "auto";
}

export interface TableFacts {
  table: string;
  /** Bytes of the table's main file (pg_relation_size). */
  heapBytes: number;
  /** Everything: main file, out-of-line storage, indexes (pg_total_relation_size). */
  totalBytes: number;
  /** Live rows, from the statistics the planner uses; null when never analysed. */
  liveRows: number | null;
  /** Sum of the columns' average stored widths (pg_stats); null when unknown. */
  avgRowBytes: number | null;
  /** Rows inserted since the statistics were last reset (pg_stat_user_tables.n_tup_ins). */
  inserted: number;
}

export interface TableAssessment {
  table: string;
  heapBytes: number;
  totalBytes: number;
  /** The most the live rows can account for in the main file. */
  liveBytes: number;
  wastedBytes: number;
  wastedFraction: number;
  bloated: boolean;
  /** False when there are no statistics to judge by: nothing is concluded. */
  known: boolean;
}

/** How much of a table's file its live rows can account for. Pure. */
export function assessTable(f: TableFacts, minHeapBytes: number = RECLAIM_MIN_HEAP_BYTES): TableAssessment {
  const base = { table: f.table, heapBytes: f.heapBytes, totalBytes: f.totalBytes };
  if (f.liveRows === null || f.liveRows < 0 || !Number.isFinite(f.liveRows)) {
    return { ...base, liveBytes: 0, wastedBytes: 0, wastedFraction: 0, bloated: false, known: false };
  }
  // 28 bytes of header and line pointer per row; 90% page fill. With no width
  // statistics the ceiling is assumed, which can only understate the waste.
  const width = f.avgRowBytes === null ? MAIN_HEAP_ROW_CEILING_BYTES : Math.max(64, Math.min(MAIN_HEAP_ROW_CEILING_BYTES, f.avgRowBytes + 28));
  const liveBytes = Math.min(f.heapBytes, Math.ceil((f.liveRows * width) / 0.9));
  const wastedBytes = Math.max(0, f.heapBytes - liveBytes);
  const wastedFraction = f.heapBytes > 0 ? wastedBytes / f.heapBytes : 0;
  const bloated = f.heapBytes >= minHeapBytes && wastedFraction >= RECLAIM_MIN_WASTED_FRACTION;
  return { ...base, liveBytes, wastedBytes, wastedFraction, bloated, known: true };
}

export type ReclaimAction = "none" | "reclaim" | "wait" | "advise";
export interface ReclaimDecision { action: ReclaimAction; reason: string }

/**
 * What to do about one table now. Pure.
 *
 *   none     not bloated, or reclaiming is off
 *   reclaim  rewrite it now
 *   wait     it will be rewritten automatically, but not this minute
 *   advise   it will not be rewritten automatically: an operator decides
 */
export function reclaimDecision(a: TableAssessment, c: {
  mode: ReclaimMode;
  /** Rows written to the table since the previous check; null on the first check. */
  insertedSinceLastCheck: number | null;
  hour: number;
  spoolEnabled: boolean;
  failedAttempts: number;
}): ReclaimDecision {
  if (c.mode === "off") return { action: "none", reason: "TABLE_RECLAIM=off" };
  if (!a.known) return { action: "none", reason: "no statistics for this table yet" };
  if (!a.bloated) return { action: "none", reason: "the table's file is in use" };
  if (c.mode === "advise") return { action: "advise", reason: "TABLE_RECLAIM=advise: reported, never rewritten automatically" };
  if (a.liveBytes > RECLAIM_AUTO_MAX_LIVE_BYTES) {
    return { action: "advise", reason: `its live rows are about ${gb(a.liveBytes)} GB, more than the ${gb(RECLAIM_AUTO_MAX_LIVE_BYTES)} GB that is rewritten automatically — the table would be locked too long` };
  }
  if (c.failedAttempts >= RECLAIM_MAX_ATTEMPTS) {
    return { action: "advise", reason: `${c.failedAttempts} automatic attempts did not complete` };
  }
  // Checked before anything else that could lead to a rewrite: a table that is
  // idle now can be written to a second after the lock is taken.
  if (!c.spoolEnabled) return { action: "advise", reason: "the ingest spool is off, so nothing would hold logs that arrive while the table is locked" };
  if (c.insertedSinceLastCheck === null) return { action: "wait", reason: "measuring whether the table is being written to" };
  if (c.insertedSinceLastCheck === 0) return { action: "reclaim", reason: "nothing is being written to the table" };
  const quiet = c.hour >= QUIET_FROM_HOUR && c.hour < QUIET_TO_HOUR;
  if (!quiet) return { action: "wait", reason: `the table is being written to; it is rewritten in the quiet window (0${QUIET_FROM_HOUR}:00–0${QUIET_TO_HOUR}:00 server time)` };
  return { action: "reclaim", reason: "quiet window; arriving logs are held in the ingest spool while the table is locked" };
}

const gb = (bytes: number) => (bytes / 1024 ** 3).toFixed(bytes >= 10 * 1024 ** 3 ? 0 : 1);

/** The sentence an operator reads. Pure. */
export function reclaimSentence(a: TableAssessment, d: ReclaimDecision): string {
  const what = `${a.table} takes ${gb(a.totalBytes)} GB on disk; its rows account for about ${gb(a.liveBytes)} GB of its ${gb(a.heapBytes)} GB main file (${Math.round(a.wastedFraction * 100)}% is space deleted rows left behind). Searches that cannot use an index read all of it.`;
  if (d.action === "reclaim" || d.action === "wait") return `${what} ExSIEM will give the space back itself: ${d.reason}.`;
  return `${what} It is not rewritten automatically: ${d.reason}. In a maintenance window, with log senders paused or the ingest spool on, run:  VACUUM (FULL, ANALYZE) "${a.table}";  — it deletes no rows and locks the table while it runs.`;
}

const SAFE_TABLE = /^[a-z_][a-z0-9_]{0,62}$/;

/** Every ordinary table in the public schema, with the figures `assessTable` needs. */
export async function readTableFacts(client: { query: (q: string) => Promise<{ rows: any[] }> }, minHeapBytes: number = RECLAIM_MIN_HEAP_BYTES): Promise<TableFacts[]> {
  const r = await client.query(`
    SELECT c.relname AS "table",
           pg_relation_size(c.oid)::float8 AS heap,
           pg_total_relation_size(c.oid)::float8 AS total,
           CASE WHEN c.reltuples < 0 THEN NULL ELSE GREATEST(c.reltuples, COALESCE(s.n_live_tup, 0))::float8 END AS live,
           (SELECT SUM(avg_width)::float8 FROM pg_stats p WHERE p.schemaname = 'public' AND p.tablename = c.relname) AS width,
           COALESCE(s.n_tup_ins, 0)::float8 AS inserted
      FROM pg_class c
      JOIN pg_namespace n ON n.oid = c.relnamespace AND n.nspname = 'public'
      LEFT JOIN pg_stat_user_tables s ON s.relid = c.oid
     WHERE c.relkind = 'r' AND pg_relation_size(c.oid) >= ${Math.max(0, Math.floor(minHeapBytes))}`);
  return r.rows.filter((x) => SAFE_TABLE.test(String(x.table))).map((x) => ({
    table: String(x.table), heapBytes: Number(x.heap), totalBytes: Number(x.total),
    liveRows: x.live === null ? null : Number(x.live), avgRowBytes: x.width === null ? null : Number(x.width),
    inserted: Number(x.inserted),
  }));
}

export interface ReclaimResult { ok: boolean; table: string; beforeBytes: number; afterBytes: number; ms: number; error?: string }

/**
 * Rewrite one table compactly. Takes the lock only if it is free within
 * `lockWaitMs`, and is cancelled at `maxRunMs`; either way a run that does not
 * finish leaves the table exactly as it was.
 */
export async function reclaimTable(
  client: { query: (q: string) => Promise<{ rows: any[] }> },
  table: string,
  o: { lockWaitMs?: number; maxRunMs?: number } = {},
): Promise<ReclaimResult> {
  if (!SAFE_TABLE.test(table)) return { ok: false, table, beforeBytes: 0, afterBytes: 0, ms: 0, error: "not a table name" };
  const size = async () => Number((await client.query(`SELECT pg_total_relation_size('public."${table}"'::regclass)::float8 AS b`)).rows[0]?.b ?? 0);
  const t0 = Date.now();
  let beforeBytes = 0;
  try {
    beforeBytes = await size();
    await client.query(`SET lock_timeout = ${Math.max(1, Math.floor(o.lockWaitMs ?? RECLAIM_LOCK_WAIT_MS))}`);
    await client.query(`SET statement_timeout = ${Math.max(1, Math.floor(o.maxRunMs ?? RECLAIM_MAX_RUN_MS))}`);
    await client.query(`VACUUM (FULL, ANALYZE) public."${table}"`);
    await client.query("RESET statement_timeout");
    return { ok: true, table, beforeBytes, afterBytes: await size(), ms: Date.now() - t0 };
  } catch (e: any) {
    return { ok: false, table, beforeBytes, afterBytes: beforeBytes, ms: Date.now() - t0, error: String(e?.message ?? e) };
  } finally {
    try { await client.query("RESET statement_timeout"); await client.query("RESET lock_timeout"); } catch { /* the connection is being discarded anyway */ }
  }
}

/** The ingest spool's own on/off rule (server/batchLogWriter.ts SPOOL_ENABLED), read the same way. */
export function ingestSpoolEnabledFromEnv(env: Record<string, string | undefined> = process.env): boolean {
  return env.INGEST_SPOOL_ENABLED === "true" || (env.INGEST_SPOOL_ENABLED === undefined && env.NODE_ENV === "production");
}

// ── The running state, for System Health ─────────────────────────────────────
export interface ReclaimReport { table: string; assessment: TableAssessment; decision: ReclaimDecision; sentence: string }
let lastReports: ReclaimReport[] = [];
let lastReclaimed: ReclaimResult[] = [];
let lastCheckedAt: number | null = null;
const lastInserted = new Map<string, number>();
const failures = new Map<string, number>();

export function tableReclaimStatus(): { checkedAt: number | null; reports: ReclaimReport[]; reclaimed: ReclaimResult[]; mode: ReclaimMode } {
  return { checkedAt: lastCheckedAt, reports: lastReports, reclaimed: lastReclaimed.slice(-10), mode: reclaimModeFromEnv() };
}

/** One pass: assess every large table, rewrite those that may be. Exported for the gate. */
export async function reclaimPass(o: {
  client: { query: (q: string) => Promise<{ rows: any[] }> };
  mode: ReclaimMode; hour: number; spoolEnabled: boolean;
  lockWaitMs?: number; maxRunMs?: number;
  /** The size below which a table is ignored. The gate lowers it; nothing else does. */
  minHeapBytes?: number;
}): Promise<ReclaimReport[]> {
  const reports: ReclaimReport[] = [];
  if (o.mode === "off") { lastReports = []; lastCheckedAt = Date.now(); return reports; }
  for (const f of await readTableFacts(o.client, o.minHeapBytes)) {
    const a = assessTable(f, o.minHeapBytes);
    const prev = lastInserted.get(f.table);
    lastInserted.set(f.table, f.inserted);
    let d = reclaimDecision(a, {
      mode: o.mode, hour: o.hour, spoolEnabled: o.spoolEnabled,
      insertedSinceLastCheck: prev === undefined ? null : Math.max(0, f.inserted - prev),
      failedAttempts: failures.get(f.table) ?? 0,
    });
    if (d.action === "none") continue;
    if (d.action === "reclaim") {
      log.info(`[Reclaim] rewriting ${f.table}: ${gb(a.heapBytes)} GB main file, about ${gb(a.liveBytes)} GB of rows (${d.reason})`);
      const r = await reclaimTable(o.client, f.table, { lockWaitMs: o.lockWaitMs, maxRunMs: o.maxRunMs });
      lastReclaimed.push(r);
      if (r.ok) {
        failures.delete(f.table);
        log.info(`[Reclaim] ${f.table}: ${gb(r.beforeBytes)} GB → ${gb(r.afterBytes)} GB in ${Math.round(r.ms / 1000)} s; no rows were deleted`);
        continue;
      }
      failures.set(f.table, (failures.get(f.table) ?? 0) + 1);
      log.warn(`[Reclaim] ${f.table} was not rewritten and is unchanged: ${r.error}`);
      d = (failures.get(f.table) ?? 0) >= RECLAIM_MAX_ATTEMPTS
        ? { action: "advise", reason: `${failures.get(f.table)} automatic attempts did not complete (last: ${r.error})` }
        : { action: "wait", reason: `the last attempt did not complete (${r.error}); it will be tried again` };
    }
    reports.push({ table: f.table, assessment: a, decision: d, sentence: reclaimSentence(a, d) });
  }
  lastReports = reports;
  lastCheckedAt = Date.now();
  return reports;
}

const _watch = cycleWatch("table-reclaim", { limitMs: RECLAIM_MAX_RUN_MS + 60_000 });
let timer: ReturnType<typeof setInterval> | null = null;
let running = false;

/** Start the periodic check. Call on one worker per node; nodes take turns through an advisory lock. */
export function startTableReclaim(spoolEnabled: () => boolean = ingestSpoolEnabledFromEnv): void {
  if (timer || reclaimModeFromEnv() === "off") return;
  const tick = async () => {
    if (_watch.busy(running)) return;
    running = true;
    let client: any = null;
    try {
      const { ddlPool } = await import("./db");
      client = await ddlPool.connect();
      const got = (await client.query(`SELECT pg_try_advisory_lock(${ADVISORY_LOCK_KEY}) AS got`)).rows[0]?.got;
      if (!got) return;
      try {
        await reclaimPass({ client, mode: reclaimModeFromEnv(), hour: new Date().getHours(), spoolEnabled: spoolEnabled() });
      } finally {
        await client.query(`SELECT pg_advisory_unlock(${ADVISORY_LOCK_KEY})`).catch(() => {});
      }
    } catch (e: any) {
      log.warn(`[Reclaim] check failed: ${e?.message ?? String(e)}`);
    } finally {
      try { client?.release(); } catch { /* already gone */ }
      running = false;
    }
  };
  timer = setInterval(() => { void tick(); }, CHECK_EVERY_MS);
  timer.unref?.();
  const first = setTimeout(() => { void tick(); }, 3 * 60_000);
  first.unref?.();
}

export function _resetTableReclaimForTests(): void {
  lastReports = []; lastReclaimed = []; lastCheckedAt = null; lastInserted.clear(); failures.clear();
}
