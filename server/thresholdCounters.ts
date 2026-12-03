/**
 * Streaming threshold engine — event-time bucket counters in PostgreSQL.
 *
 * WHAT IT REPLACES. A threshold rule ("5 failed logins from one IP in 5
 * minutes") used to be evaluated by a per-(rule, group) WAITER: every
 * matching event scheduled a check that re-read up to 20,000 security_logs
 * rows for the window and re-evaluated the rule against each one. Twelve
 * checks ran at a time, 1,000 keys could wait per tenant, and past that the
 * key was deferred and eventually declared "DETECTION LOST". The 2026-11-01
 * system-wide test filled that cap with a 480 events/s burst of 1,000
 * distinct users — the kind of traffic a credential-stuffing run or a port
 * sweep produces — while single-event rules on the same box evaluated at
 * 127,000 events/s. Detection scaled with KEY COUNT, not event rate.
 *
 * WHAT THIS DOES. A matching event is one in-memory increment: pending
 * buckets keyed (rule, tenant, group, event-time bucket). Every
 * THRESHOLD_FLUSH_MS (or sooner when enough keys are pending) one flush
 * writes them all with ONE upsert (unnest), reads the window sum for every
 * touched key with ONE query, and fires the keys that crossed their
 * threshold through the pipeline's existing cooldown / stamp / alert path.
 * Cost per flush is proportional to the DISTINCT (KEY, BUCKET) PAIRS touched in that
 * interval, never to events, and security_logs is never read.
 *
 * WHY POSTGRESQL AND NOT A MAP. Every node of a cluster correlates the
 * events it drains, so a count kept in one process would be a per-node count
 * — a burst split across four nodes would never cross a threshold on any of
 * them. The buckets live in the shared database, so counts are global, they
 * survive a restart (a waiter's in-flight work did not), and the per-group
 * cooldown (threshold_fired) is cluster-wide instead of per process.
 *
 * SEMANTICS KEPT FROM THE RECOUNT. The window ends at the EVENT's time, not
 * the wall clock, so late and out-of-order events count in the window they
 * belong to — and ONLY in it: a window is bounded above by the bucket holding
 * its anchor event, so events stamped AFTER the anchor never count toward it
 * (2026-12: a replayed 09:50/09:51 pair was summed with live 10:00–10:03
 * events and fired a "5 in 5 minutes" rule no real window supports). Each
 * event-time bucket touched in a flush is checked as its own window; group keys are case-folded by the same resolveGroupKey; a
 * `uniqueField` rule counts DISTINCT members (threshold_members); the alert
 * carries contributing log ids (a bounded set of the most recent ones);
 * simulated (purple-team) triggers bypass the cooldown as before. The one
 * approximation: windows are measured in buckets (THRESHOLD_BUCKET_MS, 10 s),
 * so a count can include up to one bucket older than the exact window. A rule
 * edited mid-window keeps the counts its old conditions produced until they
 * age out; the recount re-filtered history, this does not.
 *
 * THRESHOLD_ENGINE=waiters restores the recount path for one release.
 *
 * #StumpIndustriesLLC;)
 */
import { pool } from "./db";
import { createChildLogger } from "./logger";
import { runSerializedDdl } from "./ingestQueue";
import type { BatchLogEntry } from "./batchLogWriter";

const tlog = createChildLogger("threshold-counters");

/** The slice of a compiled correlation rule this engine reads. */
export interface ThresholdRuleLike {
  id: string;
  tenantId: string;
  threshold: number;
  timeWindowMs: number;
  groupByField: string | null;
  uniqueField?: string | null;
}

export interface ThresholdEngineHooks {
  /** The pipeline's firing half: cooldown gates, the rule's trigger stamp, the alert. */
  fire: (rule: any, log: BatchLogEntry, groupVal: string, contributingLogIds: string[], evtAnchorMs: number) => Promise<void>;
  resolveGroupKey: (entry: any, field: string) => string;
  resolveEntryField: (entry: any, field: string) => string;
  isSimulated: (log: BatchLogEntry) => boolean;
  /** Longest window among the loaded threshold rules — what the retention sweep keeps. */
  maxWindowMs: () => number;
}

export const THRESHOLD_ENGINE: "streaming" | "waiters" =
  /^(waiters|recount|legacy|off|0|false)$/i.test(process.env.THRESHOLD_ENGINE ?? "") ? "waiters" : "streaming";
export function streamingThresholdsEnabled(): boolean { return THRESHOLD_ENGINE === "streaming"; }

const envInt = (name: string, dflt: number, min: number) => Math.max(min, parseInt(process.env[name] ?? String(dflt), 10) || dflt);
export const THRESHOLD_BUCKET_MS = envInt("THRESHOLD_BUCKET_MS", 10_000, 1_000);
export const THRESHOLD_FLUSH_MS = envInt("THRESHOLD_FLUSH_MS", 200, 10);
export const THRESHOLD_FLUSH_KEYS = envInt("THRESHOLD_FLUSH_KEYS", 2_000, 100);
/** Pending keys the engine will hold while the database is unreachable; past this, hits are counted as lost and logged. */
export const THRESHOLD_PENDING_MAX = envInt("THRESHOLD_PENDING_MAX", 200_000, 1_000);
export const THRESHOLD_RECENT_IDS_PER_BUCKET = envInt("THRESHOLD_RECENT_IDS_PER_BUCKET", 32, 1);
export const THRESHOLD_CONTRIBUTING_IDS_MAX = envInt("THRESHOLD_CONTRIBUTING_IDS_MAX", 200, 1);
const RETENTION_SWEEP_MS = envInt("THRESHOLD_RETENTION_SWEEP_MS", 60_000, 5_000);
/** Crossings fire through a bounded concurrent queue: alert creation (~15 ms each) never holds the next flush. */
export const THRESHOLD_FIRE_CONCURRENCY = envInt("THRESHOLD_FIRE_CONCURRENCY", 8, 1);
export const THRESHOLD_FIRE_QUEUE_MAX = envInt("THRESHOLD_FIRE_QUEUE_MAX", 50_000, 100);
const GROUP_KEY_MAX_CHARS = 512;
export const THRESHOLD_DDL_LOCK = "exsiem:threshold_counter_tables";

export const THRESHOLD_COUNTER_DDL: readonly string[] = [
  `CREATE TABLE IF NOT EXISTS threshold_buckets (
     rule_id    TEXT NOT NULL,
     tenant_id  TEXT NOT NULL,
     group_key  TEXT NOT NULL,
     bucket     TIMESTAMPTZ NOT NULL,
     n          INTEGER NOT NULL DEFAULT 0,
     recent_ids TEXT[] NOT NULL DEFAULT '{}',
     PRIMARY KEY (rule_id, tenant_id, group_key, bucket)
   )`,
  `CREATE INDEX IF NOT EXISTS threshold_buckets_bucket_idx ON threshold_buckets (bucket)`,
  // One row per (member, bucket) it was seen in. A single "latest bucket" per
  // member cannot answer a bounded window: a member seen at 09:51 and again at
  // 10:02 would read as 10:02 only and drop out of the 09:51 window — and a
  // first/last pair is no better (seen 09:40 and 10:02 is not "in" 09:46–09:51).
  `CREATE TABLE IF NOT EXISTS threshold_members (
     rule_id   TEXT NOT NULL,
     tenant_id TEXT NOT NULL,
     group_key TEXT NOT NULL,
     member    TEXT NOT NULL,
     bucket    TIMESTAMPTZ NOT NULL,
     PRIMARY KEY (rule_id, tenant_id, group_key, member, bucket)
   )`,
  // A table created before the per-bucket key kept one row per member: widen its key in place (rows stay valid).
  `DO $$
   DECLARE pk text;
   BEGIN
     SELECT c.conname INTO pk FROM pg_constraint c JOIN pg_index i ON i.indexrelid = c.conindid
      WHERE c.conrelid = to_regclass('threshold_members') AND c.contype = 'p' AND i.indnatts = 4;
     IF pk IS NOT NULL THEN
       EXECUTE format('ALTER TABLE threshold_members DROP CONSTRAINT %I, ADD PRIMARY KEY (rule_id, tenant_id, group_key, member, bucket)', pk);
     END IF;
   END $$`,
  `CREATE INDEX IF NOT EXISTS threshold_members_bucket_idx ON threshold_members (bucket)`,
  `CREATE TABLE IF NOT EXISTS threshold_fired (
     rule_id   TEXT NOT NULL,
     tenant_id TEXT NOT NULL,
     group_key TEXT NOT NULL,
     fired_at  TIMESTAMPTZ NOT NULL,
     PRIMARY KEY (rule_id, tenant_id, group_key)
   )`,
];

interface PendingBucket { ruleId: string; tenantId: string; groupKey: string; bucketMs: number; n: number; ids: string[] }
/** One (rule, tenant, group, event-time bucket) touched in a flush: checked as the window ending at its latest event. */
interface Touched {
  rule: ThresholdRuleLike; log: BatchLogEntry; groupKey: string; anchorMs: number; bucketMs: number; simulated: boolean;
  members: Set<string> | null; // distinct members seen in this bucket
}

let _hooks: ThresholdEngineHooks | null = null;
let _pending = new Map<string, PendingBucket>();
let _touched = new Map<string, Touched>();
let _pendingHits = 0;
let _oldestPendingAt = 0;
let _flushTimer: NodeJS.Timeout | null = null;
let _sweepTimer: NodeJS.Timeout | null = null;
let _flushing: Promise<FlushReport> | null = null;
let _tablesReady = false;
let _tablesEnsuring: Promise<void> | null = null;
let _lastSweepAt = 0;
const _fireQueue: Touched[] = [];
let _fireActive = 0;
let _fireDrainWaiters: Array<() => void> = [];

const stats = {
  hits: 0, flushes: 0, flushErrors: 0, lastError: "" as string, upsertedBuckets: 0, upsertedMembers: 0,
  checks: 0, crossed: 0, fired: 0, fireErrors: 0, fireQueueDropped: 0, lostTotal: 0, unwiredHits: 0, lastFlushMs: 0, maxLagMs: 0, sweeps: 0, sweptRows: 0,
};

export interface FlushReport { buckets: number; members: number; checked: number; crossed: number; lagMs: number }

function pendingKey(ruleId: string, tenantId: string, groupKey: string, bucketMs: number): string {
  return `${ruleId}\u0000${tenantId}\u0000${groupKey}\u0000${bucketMs}`;
}
function touchedKey(ruleId: string, tenantId: string, groupKey: string, bucketMs: number): string {
  return `${ruleId}\u0000${tenantId}\u0000${groupKey}\u0000${bucketMs}`;
}
/** First bucket of the window that ends at anchorMs. */
function windowStartBucket(x: Touched): number {
  return Math.floor((x.anchorMs - x.rule.timeWindowMs) / THRESHOLD_BUCKET_MS) * THRESHOLD_BUCKET_MS;
}

export async function ensureThresholdCounterTables(): Promise<void> {
  if (_tablesReady) return;
  if (!_tablesEnsuring) {
    _tablesEnsuring = runSerializedDdl(THRESHOLD_COUNTER_DDL, pool, THRESHOLD_DDL_LOCK)
      .then(() => { _tablesReady = true; })
      .finally(() => { _tablesEnsuring = null; });
  }
  await _tablesEnsuring;
}

/**
 * Hand the engine the pipeline's hooks. No database access, so the pipeline
 * module calls this at load: whichever process correlates events — a cluster
 * worker, the drain, a test that never starts the pipeline — counts hits.
 * On 2026-11-03 this lived only in startRealtimePipeline(), and a production
 * process that correlated a brute-force burst without that start dropped every
 * hit at `if (!hooks)` with nothing logged.
 */
export function wireThresholdCounters(hooks: ThresholdEngineHooks): void {
  _hooks = hooks;
}

/** Wire, create the tables, start the retention sweep — the production start. */
export function startThresholdCounters(hooks: ThresholdEngineHooks): void {
  wireThresholdCounters(hooks);
  if (!streamingThresholdsEnabled()) return;
  ensureThresholdCounterTables().catch((err: any) => {
    tlog.error(`[ThresholdCounters] table init failed, retrying at the first flush: ${err?.message ?? err}`);
  });
  if (!_sweepTimer) {
    _sweepTimer = setInterval(() => { void sweepThresholdCounters(); }, RETENTION_SWEEP_MS);
    _sweepTimer.unref?.();
  }
}

export function stopThresholdCounters(): void {
  if (_flushTimer) { clearTimeout(_flushTimer); _flushTimer = null; }
  if (_sweepTimer) { clearInterval(_sweepTimer); _sweepTimer = null; }
}

function scheduleFlush(immediate: boolean): void {
  if (_flushTimer) {
    if (!immediate) return;
    clearTimeout(_flushTimer);
  }
  _flushTimer = setTimeout(() => { _flushTimer = null; void flushThresholdCounters(); }, immediate ? 0 : THRESHOLD_FLUSH_MS);
  _flushTimer.unref?.();
}

function foldKey(k: string): string {
  return k.length > GROUP_KEY_MAX_CHARS ? k.slice(0, GROUP_KEY_MAX_CHARS) : k;
}

/**
 * One matching event for a threshold rule (threshold > 1). Synchronous and
 * allocation-light: a map increment and, for a uniqueField rule, a set add.
 */
export function recordThresholdHit(rule: ThresholdRuleLike, log: BatchLogEntry): void {
  const hooks = _hooks;
  if (!hooks) {
    // Cannot happen once server/realtimePipeline.ts has loaded (it wires at
    // load); if it ever does, it is a DETECTION LOST and must be loud.
    stats.unwiredHits++;
    if (stats.unwiredHits === 1 || stats.unwiredHits % 10_000 === 0) {
      tlog.error(`[ThresholdCounters] DETECTION LOST — a threshold match arrived before the engine was wired (${stats.unwiredHits} so far); server/realtimePipeline.ts must wire it at load`);
    }
    return;
  }
  const tenantId = log.tenantId || "";
  if (!tenantId) return;
  let groupKey = "";
  if (rule.groupByField) {
    groupKey = foldKey(hooks.resolveGroupKey(log, rule.groupByField));
    if (!groupKey) return;
  }
  const evtMs = new Date((log as any).timestamp ?? Date.now()).getTime();
  const anchorMs = Number.isNaN(evtMs) ? Date.now() : evtMs;
  const bucketMs = Math.floor(anchorMs / THRESHOLD_BUCKET_MS) * THRESHOLD_BUCKET_MS;

  if (_pending.size >= THRESHOLD_PENDING_MAX && !_pending.has(pendingKey(rule.id, tenantId, groupKey, bucketMs))) {
    stats.lostTotal++;
    if (stats.lostTotal === 1 || stats.lostTotal % 10_000 === 0) {
      tlog.error(`[ThresholdCounters] DETECTION LOST — ${THRESHOLD_PENDING_MAX} keys are pending and the database has not taken them; ${stats.lostTotal} hit(s) dropped so far${stats.lastError ? ` (last flush error: ${stats.lastError})` : ""}`);
    }
    return;
  }

  const pk = pendingKey(rule.id, tenantId, groupKey, bucketMs);
  let b = _pending.get(pk);
  if (!b) { b = { ruleId: rule.id, tenantId, groupKey, bucketMs, n: 0, ids: [] }; _pending.set(pk, b); }
  b.n++;
  const id = (log as any).id;
  if (typeof id === "string" && id && b.ids.length < THRESHOLD_RECENT_IDS_PER_BUCKET) b.ids.push(id);

  const tk = touchedKey(rule.id, tenantId, groupKey, bucketMs);
  let t = _touched.get(tk);
  if (!t) {
    t = { rule, log, groupKey, anchorMs, bucketMs, simulated: hooks.isSimulated(log), members: rule.uniqueField ? new Set() : null };
    _touched.set(tk, t);
  } else if (anchorMs >= t.anchorMs) {
    t.rule = rule; t.log = log; t.anchorMs = anchorMs; t.simulated = hooks.isSimulated(log);
  }
  if (t.members && rule.uniqueField) {
    const member = hooks.resolveEntryField(log, rule.uniqueField);
    if (member) t.members.add(member);
  }
  stats.hits++;
  if (_pendingHits++ === 0) _oldestPendingAt = Date.now();
  scheduleFlush(_pending.size >= THRESHOLD_FLUSH_KEYS);
}

/**
 * Write every pending bucket, read the window sums for every touched key, fire
 * what crossed. Resolves only when every hit recorded BEFORE the call has been
 * flushed: a flush already in flight took its own batch, so a caller that
 * arrives during it waits for it and then flushes what arrived since.
 */
export async function flushThresholdCounters(): Promise<FlushReport> {
  let report: FlushReport = { buckets: 0, members: 0, checked: 0, crossed: 0, lagMs: 0 };
  for (let round = 0; round < 1000; round++) {
    while (_flushing) await _flushing.catch(() => undefined);
    if (_pending.size === 0) break;
    _flushing = doFlush().finally(() => { _flushing = null; });
    const r = await _flushing;
    report = { buckets: report.buckets + r.buckets, members: report.members + r.members, checked: report.checked + r.checked, crossed: report.crossed + r.crossed, lagMs: Math.max(report.lagMs, r.lagMs) };
    if (_pending.size === 0) break;
  }
  await fireQueueDrained();
  return report;
}

async function doFlush(): Promise<FlushReport> {
  const hooks = _hooks;
  const report: FlushReport = { buckets: 0, members: 0, checked: 0, crossed: 0, lagMs: 0 };
  if (!hooks || _pending.size === 0) return report;
  const startedAt = Date.now();
  report.lagMs = _oldestPendingAt ? startedAt - _oldestPendingAt : 0;
  if (report.lagMs > stats.maxLagMs) stats.maxLagMs = report.lagMs;

  try {
    await ensureThresholdCounterTables();
  } catch (err: any) {
    stats.flushErrors++; stats.lastError = String(err?.message ?? err);
    tlog.error(`[ThresholdCounters] tables not ready, pending kept (${_pending.size} keys): ${stats.lastError}`);
    scheduleFlush(false);
    return report;
  }

  // Take the pending work; a hit that lands during the flush starts the next batch.
  const pending = _pending; const touched = _touched;
  _pending = new Map(); _touched = new Map(); _pendingHits = 0; _oldestPendingAt = 0;

  try {
    const r: string[] = [], t: string[] = [], g: string[] = [], bk: Date[] = [], n: number[] = [], ij: string[] = [];
    for (const b of pending.values()) { r.push(b.ruleId); t.push(b.tenantId); g.push(b.groupKey); bk.push(new Date(b.bucketMs)); n.push(b.n); ij.push(JSON.stringify(b.ids)); }
    await pool.query(
      `INSERT INTO threshold_buckets AS b (rule_id, tenant_id, group_key, bucket, n, recent_ids)
       SELECT u.r, u.t, u.g, u.bk, u.n, COALESCE(ARRAY(SELECT jsonb_array_elements_text(u.ij::jsonb)), '{}'::text[])
         FROM unnest($1::text[], $2::text[], $3::text[], $4::timestamptz[], $5::int[], $6::text[]) AS u(r, t, g, bk, n, ij)
       ON CONFLICT (rule_id, tenant_id, group_key, bucket) DO UPDATE
         SET n = b.n + EXCLUDED.n,
             recent_ids = (EXCLUDED.recent_ids || b.recent_ids)[1:($7)::int]`,
      [r, t, g, bk, n, ij, THRESHOLD_RECENT_IDS_PER_BUCKET],
    );
    report.buckets = r.length; stats.upsertedBuckets += r.length;

    const mr: string[] = [], mt: string[] = [], mg: string[] = [], mm: string[] = [], mb: Date[] = [];
    for (const x of touched.values()) {
      if (!x.members) continue;
      for (const member of x.members) { mr.push(x.rule.id); mt.push(x.log.tenantId || ""); mg.push(x.groupKey); mm.push(member.length > GROUP_KEY_MAX_CHARS ? member.slice(0, GROUP_KEY_MAX_CHARS) : member); mb.push(new Date(x.bucketMs)); }
    }
    if (mr.length > 0) {
      await pool.query(
        `INSERT INTO threshold_members AS m (rule_id, tenant_id, group_key, member, bucket)
         SELECT * FROM unnest($1::text[], $2::text[], $3::text[], $4::text[], $5::timestamptz[])
         ON CONFLICT (rule_id, tenant_id, group_key, member, bucket) DO NOTHING`,
        [mr, mt, mg, mm, mb],
      );
      report.members = mr.length; stats.upsertedMembers += mr.length;
    }

    // Window sums for every touched (key, bucket), in one statement each (counts,
    // then distinct members). A window is [start bucket, the anchor's bucket]:
    // without the upper bound a late event's window also summed every bucket
    // after it, so replayed history plus live traffic crossed thresholds no
    // real window did.
    const cr: string[] = [], ct: string[] = [], cg: string[] = [], cws: Date[] = [], cwe: Date[] = [], keys: Touched[] = [];
    const dr: string[] = [], dt: string[] = [], dg: string[] = [], dws: Date[] = [], dwe: Date[] = [], dkeys: Touched[] = [];
    for (const x of touched.values()) {
      const ws = new Date(windowStartBucket(x)), we = new Date(x.bucketMs);
      if (x.members) { dr.push(x.rule.id); dt.push(x.log.tenantId || ""); dg.push(x.groupKey); dws.push(ws); dwe.push(we); dkeys.push(x); }
      else { cr.push(x.rule.id); ct.push(x.log.tenantId || ""); cg.push(x.groupKey); cws.push(ws); cwe.push(we); keys.push(x); }
    }
    const crossed: Touched[] = [];
    if (keys.length > 0) {
      const res = await pool.query(
        `SELECT u.i, COALESCE(sum(b.n), 0)::int AS n
           FROM unnest($1::text[], $2::text[], $3::text[], $4::timestamptz[], $5::timestamptz[]) WITH ORDINALITY AS u(r, t, g, ws, we, i)
           LEFT JOIN threshold_buckets b
             ON b.rule_id = u.r AND b.tenant_id = u.t AND b.group_key = u.g AND b.bucket >= u.ws AND b.bucket <= u.we
          GROUP BY u.i`,
        [cr, ct, cg, cws, cwe],
      );
      for (const row of res.rows as Array<{ i: string | number; n: number }>) {
        const x = keys[Number(row.i) - 1];
        if (x && Number(row.n) >= x.rule.threshold) crossed.push(x);
      }
    }
    if (dkeys.length > 0) {
      const res = await pool.query(
        `SELECT u.i, count(DISTINCT m.member)::int AS n
           FROM unnest($1::text[], $2::text[], $3::text[], $4::timestamptz[], $5::timestamptz[]) WITH ORDINALITY AS u(r, t, g, ws, we, i)
           LEFT JOIN threshold_members m
             ON m.rule_id = u.r AND m.tenant_id = u.t AND m.group_key = u.g AND m.bucket >= u.ws AND m.bucket <= u.we
          GROUP BY u.i`,
        [dr, dt, dg, dws, dwe],
      );
      for (const row of res.rows as Array<{ i: string | number; n: number }>) {
        const x = dkeys[Number(row.i) - 1];
        if (x && Number(row.n) >= x.rule.threshold) crossed.push(x);
      }
    }
    report.checked = keys.length + dkeys.length; stats.checks += report.checked;

    // Earliest window first: the cooldown then anchors on the first window that crossed.
    crossed.sort((a, b) => a.anchorMs - b.anchorMs);
    for (const x of crossed) enqueueFire(x);
    report.crossed = crossed.length; stats.crossed += crossed.length;
    stats.flushes++;
  } catch (err: any) {
    // The database refused the batch: put the work back (merged with whatever arrived since) and try again.
    stats.flushErrors++; stats.lastError = String(err?.message ?? err);
    for (const [k, b] of pending) {
      const cur = _pending.get(k);
      if (cur) { cur.n += b.n; for (const id of b.ids) if (cur.ids.length < THRESHOLD_RECENT_IDS_PER_BUCKET) cur.ids.push(id); }
      else _pending.set(k, b);
    }
    for (const [k, x] of touched) {
      const cur = _touched.get(k);
      if (!cur) _touched.set(k, x);
      else if (cur.members && x.members) for (const m of x.members) cur.members.add(m);
    }
    _pendingHits = Math.max(_pendingHits, 1);
    if (!_oldestPendingAt) _oldestPendingAt = startedAt;
    tlog.error(`[ThresholdCounters] flush failed, ${_pending.size} key(s) kept for retry: ${stats.lastError}${err?.cause?.message ? ` — cause: ${err.cause.message}` : ""}`);
    scheduleFlush(false);
  } finally {
    stats.lastFlushMs = Date.now() - startedAt;
  }
  return report;
}

function enqueueFire(x: Touched): void {
  if (_fireQueue.length >= THRESHOLD_FIRE_QUEUE_MAX) {
    stats.fireQueueDropped++;
    if (stats.fireQueueDropped === 1 || stats.fireQueueDropped % 1000 === 0) {
      tlog.error(`[ThresholdCounters] DETECTION LOST — ${THRESHOLD_FIRE_QUEUE_MAX} crossings are waiting to fire and alert creation is not keeping up; ${stats.fireQueueDropped} dropped so far`);
    }
    return;
  }
  _fireQueue.push(x);
  pumpFire();
}

function pumpFire(): void {
  while (_fireActive < THRESHOLD_FIRE_CONCURRENCY && _fireQueue.length > 0) {
    const x = _fireQueue.shift()!;
    _fireActive++;
    void fireOne(x).finally(() => {
      _fireActive--;
      if (_fireQueue.length > 0) pumpFire();
      else if (_fireActive === 0) { const w = _fireDrainWaiters; _fireDrainWaiters = []; for (const f of w) f(); }
    });
  }
}

/** Resolves once no crossing is queued or in flight. */
export function fireQueueDrained(): Promise<void> {
  if (_fireActive === 0 && _fireQueue.length === 0) return Promise.resolve();
  return new Promise((r) => _fireDrainWaiters.push(r));
}

async function fireOne(x: Touched): Promise<void> {
  const hooks = _hooks;
  if (!hooks) return;
  const tenantId = x.log.tenantId || "";
  try {
    if (!x.simulated) {
      // Cluster-wide per-group cooldown: one firing per window, whichever node sees the crossing.
      const gate = await pool.query(
        `INSERT INTO threshold_fired AS f (rule_id, tenant_id, group_key, fired_at)
         VALUES ($1, $2, $3, $4)
         ON CONFLICT (rule_id, tenant_id, group_key) DO UPDATE SET fired_at = EXCLUDED.fired_at
           WHERE abs(extract(epoch FROM (EXCLUDED.fired_at - f.fired_at))) * 1000 >= $5::float8
         RETURNING 1`,
        [x.rule.id, tenantId, x.groupKey, new Date(x.anchorMs), x.rule.timeWindowMs],
      );
      if ((gate.rowCount ?? gate.rows?.length ?? 0) === 0) return;
    }
    // Evidence from the same bounded window that crossed — never from events after the anchor.
    const idsRes = await pool.query(
      `SELECT recent_ids FROM threshold_buckets
        WHERE rule_id = $1 AND tenant_id = $2 AND group_key = $3 AND bucket >= $4 AND bucket <= $5
        ORDER BY bucket DESC LIMIT 16`,
      [x.rule.id, tenantId, x.groupKey, new Date(windowStartBucket(x)), new Date(x.bucketMs)],
    );
    const ids: string[] = [];
    const seen = new Set<string>();
    for (const row of idsRes.rows as Array<{ recent_ids: string[] }>) {
      for (const id of row.recent_ids ?? []) { if (!seen.has(id)) { seen.add(id); ids.push(id); if (ids.length >= THRESHOLD_CONTRIBUTING_IDS_MAX) break; } }
      if (ids.length >= THRESHOLD_CONTRIBUTING_IDS_MAX) break;
    }
    await hooks.fire(x.rule, x.log, x.groupKey, ids, x.anchorMs);
    stats.fired++;
  } catch (err: any) {
    stats.fireErrors++; stats.lastError = String(err?.message ?? err);
    tlog.error(`[ThresholdCounters] firing rule ${x.rule.id} for group "${x.groupKey}" failed: ${stats.lastError}`);
  }
}

/** Drop buckets, members and firing marks older than any loaded window. Cheap, index-backed, any node may run it. */
export async function sweepThresholdCounters(force = false): Promise<number> {
  const hooks = _hooks;
  if (!hooks || !_tablesReady) return 0;
  const now = Date.now();
  if (!force && now - _lastSweepAt < RETENTION_SWEEP_MS - 500) return 0;
  _lastSweepAt = now;
  const keepMs = Math.max(hooks.maxWindowMs(), THRESHOLD_BUCKET_MS) + 2 * THRESHOLD_BUCKET_MS + 60_000;
  try {
    const cutoff = new Date(now - keepMs);
    const a = await pool.query(`DELETE FROM threshold_buckets WHERE bucket < $1`, [cutoff]);
    const b = await pool.query(`DELETE FROM threshold_members WHERE bucket < $1`, [cutoff]);
    const c = await pool.query(`DELETE FROM threshold_fired WHERE fired_at < $1`, [new Date(now - 2 * keepMs)]);
    const swept = (a.rowCount ?? 0) + (b.rowCount ?? 0) + (c.rowCount ?? 0);
    stats.sweeps++; stats.sweptRows += swept;
    return swept;
  } catch (err: any) {
    stats.lastError = String(err?.message ?? err);
    tlog.warn(`[ThresholdCounters] retention sweep failed: ${stats.lastError}`);
    return 0;
  }
}

export function getThresholdCounterStats() {
  return {
    engine: THRESHOLD_ENGINE,
    wired: _hooks !== null,
    tablesReady: _tablesReady,
    pendingKeys: _pending.size,
    pendingHits: _pendingHits,
    bucketMs: THRESHOLD_BUCKET_MS,
    flushMs: THRESHOLD_FLUSH_MS,
    flushKeys: THRESHOLD_FLUSH_KEYS,
    pendingMax: THRESHOLD_PENDING_MAX,
    fireQueueDepth: _fireQueue.length,
    fireActive: _fireActive,
    fireConcurrency: THRESHOLD_FIRE_CONCURRENCY,
    ...stats,
  };
}

export function _resetThresholdCountersForTests(): void {
  stopThresholdCounters();
  _pending = new Map(); _touched = new Map(); _pendingHits = 0; _oldestPendingAt = 0; _lastSweepAt = 0; _fireQueue.length = 0;
  for (const k of Object.keys(stats) as Array<keyof typeof stats>) (stats as any)[k] = typeof stats[k] === "number" ? 0 : "";
}
