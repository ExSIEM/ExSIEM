/**
 * The ingest ledger: what came in, what was stored, and where the rest went.
 *
 * A SIEM that says it loses nothing has to be able to show it. Until now the
 * counts that would show it were process-wide totals in memory: no way to ask
 * "of what firewall-01 sent between two and three, how much is in the store,
 * and if not all of it, why not?" — and after a restart, no counts at all.
 *
 * Every line is counted at the two places it cannot avoid, per tenant and
 * source, into hourly rows that survive a restart:
 *
 *   at the gate (server/gateVerdicts.ts — every parsed line gets a verdict)
 *     received         a verdict was given
 *     filtered_<why>   the verdict was "drop": noise, a tenant's gate rule, low
 *                      score, duplicate, rate, classifier. Deliberate, and named.
 *
 *   at the writer (server/batchLogWriter.ts — the only way into the store)
 *     accepted         handed to the writer
 *     stored           written to the store by a flush
 *     spooled          moved to the durable spool instead (queue full, or the
 *                      store refused the batch)
 *     replayed         written to the store from the spool, later
 *     dropped          could not be queued or spooled — a loss, and counted
 *
 * From those, for any source and any closed hour:
 *
 *     in flight   = accepted − stored − spooled − dropped     (0 when settled)
 *     on disk     = spooled − replayed                         (waiting, not lost)
 *     before the writer = (received − filtered) − accepted     (see below)
 *
 * WHAT THE LEDGER CANNOT SAY, so that nobody reads more into it:
 *   - It starts at the gate. A datagram the kernel refused, or a line dropped
 *     before it was parsed (oversized, a source over its rate with no journal,
 *     a sender no tenant claims), never had a tenant and source to be counted
 *     under; those are the node-wide counters the ledger API returns beside it.
 *   - A line is counted in the hour the count happened, so a line received at
 *     02:59:59 and stored at 03:00:01 is +1 in one hour and −1 in the next. The
 *     window total is exact; a single hour can be off by what was in flight at
 *     its edges.
 *   - Counts are kept in memory for up to 30 s before they are written. A
 *     process that is KILLED loses those counts (not the lines — the journal
 *     keeps those), so the ledger around a crash can be off by that much.
 *   - When the spool can take only part of a batch, the spool does not say
 *     which lines it refused; the batch is counted as spooled and the refusal
 *     appears in the node-wide spool counters.
 *   - Some sources reach the writer without passing the gate (events the
 *     server writes about itself). For those `received` is 0 and "before the
 *     writer" is negative; it is reported as `notGated`, not as a surplus.
 */
import { sql } from "drizzle-orm";
import { createChildLogger } from "./logger";
import { cycleWatch } from "./cycleWatch";

const log = createChildLogger("ingest-ledger");

// The database is loaded when the ledger is first written or read, not when
// this module is: the counting functions are called from the gate and the
// writer, and a module that only counts must not need a database to load.
const database = async () => (await import("./db")).db;

export const LEDGER_FIELDS = [
  "received", "filtered_noise", "filtered_gate_rule", "filtered_low_score", "filtered_duplicate", "filtered_rate", "filtered_classifier",
  "accepted", "stored", "spooled", "replayed", "dropped",
] as const;
export type LedgerField = typeof LEDGER_FIELDS[number];
const IDX: Record<LedgerField, number> = Object.fromEntries(LEDGER_FIELDS.map((f, i) => [f, i])) as any;
const N = LEDGER_FIELDS.length;

const HOUR = 3_600_000;
export const LEDGER_FLUSH_MS = Math.max(1_000, parseInt(process.env.INGEST_LEDGER_FLUSH_MS ?? "30000", 10) || 30_000);
export const LEDGER_RETENTION_DAYS = Math.max(1, parseInt(process.env.INGEST_LEDGER_RETENTION_DAYS ?? "35", 10) || 35);
/** Distinct (tenant, source) pairs one process holds between flushes. Past it, counts go to OTHER. */
export const LEDGER_MAX_KEYS = 50_000;
export const LEDGER_OTHER_SOURCE = "(other sources)";
const ENABLED = process.env.INGEST_LEDGER !== "off";

// hour → tenant → source → counts. Two map lookups and no string built per line.
type Counts = Float64Array;
const pending = new Map<number, Map<string, Map<string, Counts>>>();
let keys = 0;

/** Count `n` lines for a source. Called per line on the ingest path: no allocation once the source is known. */
export function ledgerNote(tenantId: string | undefined | null, source: string | undefined | null, field: LedgerField, n = 1, now = Date.now()): void {
  if (!ENABLED || !tenantId || n <= 0) return;
  const hour = now - (now % HOUR);
  let byTenant = pending.get(hour);
  if (!byTenant) { byTenant = new Map(); pending.set(hour, byTenant); }
  let bySource = byTenant.get(tenantId);
  if (!bySource) { bySource = new Map(); byTenant.set(tenantId, bySource); }
  let src = source || "(no source)";
  let c = bySource.get(src);
  if (!c) {
    if (keys >= LEDGER_MAX_KEYS) { src = LEDGER_OTHER_SOURCE; c = bySource.get(src); }
    if (!c) { c = new Float64Array(N); bySource.set(src, c); keys++; }
  }
  c[IDX[field]] += n;
}

const DROP_CLASS_FIELD: Record<string, LedgerField> = {
  noise: "filtered_noise", gate_rule: "filtered_gate_rule", low_score: "filtered_low_score",
  duplicate: "filtered_duplicate", rate: "filtered_rate", classifier: "filtered_classifier",
};
/** The gate gave a verdict. `dropClass` is the class of a "drop" (server/gateVerdicts.ts). */
export function ledgerGateVerdict(tenantId: string | undefined, source: string, dropClass?: string): void {
  ledgerNote(tenantId, source, "received");
  if (dropClass) ledgerNote(tenantId, source, DROP_CLASS_FIELD[dropClass] ?? "filtered_classifier");
}

/** Count a batch of writer entries under one field, grouped by tenant and source. */
export function ledgerNoteEntries(entries: ReadonlyArray<{ tenantId?: string | null; source?: string | null }>, field: LedgerField): void {
  if (!ENABLED) return;
  const now = Date.now();
  for (let i = 0; i < entries.length; i++) ledgerNote(entries[i].tenantId, entries[i].source, field, 1, now);
}

let ensured = false;
export async function ensureIngestLedgerTable(): Promise<boolean> {
  if (ensured) return true;
  try {
    const db = await database();
    await db.execute(sql.raw(`
      CREATE TABLE IF NOT EXISTS ingest_ledger (
        tenant_id VARCHAR NOT NULL,
        source    TEXT NOT NULL,
        hour      TIMESTAMPTZ NOT NULL,
        ${LEDGER_FIELDS.map((f) => `${f} BIGINT NOT NULL DEFAULT 0`).join(",\n        ")},
        updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        PRIMARY KEY (tenant_id, source, hour)
      )`));
    await db.execute(sql.raw(`CREATE INDEX IF NOT EXISTS ingest_ledger_hour_idx ON ingest_ledger (hour)`));
    // What was turned away BEFORE the gate, by sender. tenant_id is '' when the
    // refusal came before any tenant was known (most do).
    await db.execute(sql.raw(`
      CREATE TABLE IF NOT EXISTS ingest_refusals (
        hour      TIMESTAMPTZ NOT NULL,
        sender    TEXT NOT NULL,
        reason    TEXT NOT NULL,
        tenant_id VARCHAR NOT NULL DEFAULT '',
        n         BIGINT NOT NULL DEFAULT 0,
        updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        PRIMARY KEY (hour, sender, reason, tenant_id)
      )`));
    // The server's own cache-warming line was counted as received for a day
    // (2.1405.0) and never stored, so it showed as a source that had lost every
    // line. Those rows say nothing true: remove the ones with nothing behind
    // them. A real device of that name has lines accepted, and is left alone.
    await db.execute(sql.raw(`DELETE FROM ingest_ledger WHERE source = 'syslog-server' AND accepted = 0 AND stored = 0 AND spooled = 0 AND replayed = 0 AND dropped = 0`)).catch(() => {});
    ensured = true;
  } catch (e: any) {
    log.warn(`[IngestLedger] could not create the ledger table: ${e?.message ?? String(e)}`);
  }
  return ensured;
}

const _watch = cycleWatch("ingest-ledger-flush");
let flushing = false;
let lastPruneAt = 0;
const stats = { flushes: 0, rowsWritten: 0, flushErrors: 0, lastError: null as string | null, lastFlushAt: 0 };
export function getIngestLedgerStats() { return { enabled: ENABLED, pendingKeys: keys, ...stats }; }

/**
 * Add what has been counted since the last flush to the hourly rows. Counts
 * are ADDED (several workers write the same row), and a flush that fails puts
 * them back to be tried again.
 */
export async function flushIngestLedger(): Promise<number> {
  if (!ENABLED || pending.size === 0) return 0;
  if (_watch.busy(flushing)) return 0;
  flushing = true;
  // Take everything counted so far; lines counted while the write is in
  // progress start a fresh set.
  const taken = new Map(pending);
  pending.clear(); keys = 0;
  try {
    if (!(await ensureIngestLedgerTable())) throw new Error("the ledger table is not there");
    const db = await database();
    const rows: Array<{ hour: number; tenant: string; source: string; c: Counts }> = [];
    for (const [hour, byTenant] of taken) for (const [tenant, bySource] of byTenant) for (const [source, c] of bySource) rows.push({ hour, tenant, source, c });
    const cols = LEDGER_FIELDS.join(", ");
    const add = LEDGER_FIELDS.map((f) => `${f} = ingest_ledger.${f} + EXCLUDED.${f}`).join(", ");
    for (let i = 0; i < rows.length; i += 500) {
      const chunk = rows.slice(i, i + 500);
      const values = sql.join(chunk.map((r) => sql`(${r.tenant}, ${r.source.slice(0, 512)}, to_timestamp(${r.hour / 1000}), ${sql.join(Array.from(r.c, (v) => sql`${Math.round(v)}`), sql`, `)})`), sql`, `);
      await db.execute(sql`INSERT INTO ingest_ledger (tenant_id, source, hour, ${sql.raw(cols)}) VALUES ${values} ON CONFLICT (tenant_id, source, hour) DO UPDATE SET ${sql.raw(add)}, updated_at = NOW()`);
      // This chunk is in the ledger now: it must not be put back if a later one fails.
      for (const r of chunk) taken.get(r.hour)?.get(r.tenant)?.delete(r.source);
      stats.rowsWritten += chunk.length;
    }
    stats.flushes++; stats.lastFlushAt = Date.now();
    if (Date.now() - lastPruneAt > 6 * HOUR) {
      lastPruneAt = Date.now();
      await db.execute(sql`DELETE FROM ingest_ledger WHERE hour < NOW() - make_interval(days => ${LEDGER_RETENTION_DAYS})`).catch(() => {});
      await db.execute(sql`DELETE FROM ingest_refusals WHERE hour < NOW() - make_interval(days => ${LEDGER_RETENTION_DAYS})`).catch(() => {});
      await db.execute(sql`DELETE FROM ingest_refusals x WHERE tenant_id <> '' AND NOT EXISTS (SELECT 1 FROM tenants WHERE tenants.id = x.tenant_id)`).catch(() => {});
      await pruneRowsOfDeletedTenants().catch(() => {});
    }
    return rows.length;
  } catch (e: any) {
    stats.flushErrors++; stats.lastError = e?.message ?? String(e);
    // Put back what was not written, under what has been counted since.
    for (const [hour, byTenant] of taken) for (const [tenant, bySource] of byTenant) for (const [source, c] of bySource) {
      for (let k = 0; k < N; k++) if (c[k] > 0) ledgerNote(tenant, source, LEDGER_FIELDS[k], c[k], hour);
    }
    return 0;
  } finally {
    flushing = false;
  }
}

// ── Refused before the gate ──────────────────────────────────────────────────
//
// The ledger above starts where a line is given a verdict: it has a tenant and
// a source by then. A line turned away earlier has neither — only the address
// it came from — and was counted in one number for the whole node, which says
// THAT lines were refused and not WHOSE. These are filed by sender.

export const REFUSAL_REASONS = {
  sender_rate:      "over the per-sender datagram rate (SYSLOG_IP_RATE_LIMIT)",
  oversized:        "longer than the largest line accepted",
  untrusted_sender: "from an address outside the trusted networks, with no Log Sources entry",
  no_source_match:  "no Log Sources entry matches the sender (SYSLOG_REQUIRE_SOURCE_MATCH)",
  shed:             "shed under backpressure with no journal to hold it",
  source_rate:      "over the source's own events-per-second cap with no journal to hold it",
  tenant_rate:      "over the tenant's events-per-second cap with no journal to hold it",
  connection_limit: "a TCP connection over the per-sender limit (connections, not lines)",
} as const;
export type RefusalReason = keyof typeof REFUSAL_REASONS;
/** Distinct senders kept between two flushes; a flood of addresses is counted under one name beyond it. */
export const REFUSAL_MAX_SENDERS = 5_000;
export const REFUSAL_OTHER_SENDER = "(other senders)";

interface Refusal { hour: number; sender: string; reason: RefusalReason; tenantId: string; n: number }
const refused = new Map<string, Refusal>();

/** Count `n` lines from `sender` turned away before the gate. On the ingest path: one map lookup. */
export function ledgerRefuse(sender: string | undefined | null, reason: RefusalReason, n = 1, tenantId: string | undefined | null = "", now = Date.now()): void {
  if (!ENABLED || n <= 0) return;
  const hour = now - (now % HOUR);
  let who = (sender || "(unknown)").slice(0, 64);
  let key = `${hour}|${who}|${reason}|${tenantId || ""}`;
  let r = refused.get(key);
  if (!r) {
    if (refused.size >= REFUSAL_MAX_SENDERS) {
      who = REFUSAL_OTHER_SENDER; key = `${hour}|${who}|${reason}|${tenantId || ""}`;
      r = refused.get(key);
    }
    if (!r) { r = { hour, sender: who, reason, tenantId: tenantId || "", n: 0 }; refused.set(key, r); }
  }
  r.n += n;
}

const _watchRefusals = cycleWatch("ingest-refusals-flush");
let flushingRefusals = false;
/** Add what was refused since the last flush to the hourly rows; a failed write is put back. */
export async function flushIngestRefusals(): Promise<number> {
  if (!ENABLED || refused.size === 0) return 0;
  if (_watchRefusals.busy(flushingRefusals)) return 0;
  flushingRefusals = true;
  const taken = [...refused.values()];
  refused.clear();
  let written = 0;
  try {
    if (!(await ensureIngestLedgerTable())) throw new Error("the ledger tables are not there");
    const db = await database();
    for (; written < taken.length; written += 500) {
      const chunk = taken.slice(written, written + 500);
      const values = sql.join(chunk.map((r) => sql`(to_timestamp(${r.hour / 1000}), ${r.sender}, ${r.reason}, ${r.tenantId}, ${Math.round(r.n)})`), sql`, `);
      await db.execute(sql`INSERT INTO ingest_refusals (hour, sender, reason, tenant_id, n) VALUES ${values} ON CONFLICT (hour, sender, reason, tenant_id) DO UPDATE SET n = ingest_refusals.n + EXCLUDED.n, updated_at = NOW()`);
    }
    return taken.length;
  } catch (e: any) {
    stats.flushErrors++; stats.lastError = e?.message ?? String(e);
    for (const r of taken.slice(written)) ledgerRefuse(r.sender, r.reason, r.n, r.tenantId, r.hour);
    return 0;
  } finally { flushingRefusals = false; }
}

export interface RefusedSender { sender: string; tenantId: string | null; total: number; byReason: Partial<Record<RefusalReason, number>>; lastHour: string }
/**
 * Who was turned away before the gate, most first. A tenant scope sees the
 * refusals filed under its tenants; refusals that came before any tenant was
 * known belong to the node: they are returned to the all-tenant scope (null)
 * and to a caller who runs the platform (`withNode`).
 */
export async function readIngestRefusals(tenantIds: string[] | null, hours = 24, limit = 100, withNode = false): Promise<{ senders: RefusedSender[]; total: number; reasons: typeof REFUSAL_REASONS }> {
  if (tenantIds !== null && tenantIds.length === 0 && !withNode) return { senders: [], total: 0, reasons: REFUSAL_REASONS };
  if (!(await ensureIngestLedgerTable())) return { senders: [], total: 0, reasons: REFUSAL_REASONS };
  const db = await database();
  const h = Math.min(744, Math.max(1, Math.floor(hours) || 24));
  // withNode: the caller runs the platform (a superadmin), whatever tenant the
  // request is looking at — on an install with one tenant that is the only
  // person there is to show the node's refusals to.
  const ids = tenantIds === null ? null : withNode ? [...tenantIds, ""] : tenantIds;
  const scope = ids === null ? sql`TRUE` : sql`tenant_id IN (${sql.join(ids.map((t) => sql`${t}`), sql`, `)})`;
  const res: any = await db.execute(sql`
    SELECT sender, tenant_id, reason, SUM(n)::float8 AS n, MAX(hour) AS last_hour
    FROM ingest_refusals WHERE hour >= date_trunc('hour', NOW()) - make_interval(hours => ${h - 1}) AND ${scope}
    GROUP BY sender, tenant_id, reason`);
  const by = new Map<string, RefusedSender>();
  let total = 0;
  for (const r of (res.rows ?? res) as any[]) {
    const key = `${r.sender}|${r.tenant_id}`;
    let s = by.get(key);
    if (!s) { s = { sender: r.sender, tenantId: r.tenant_id || null, total: 0, byReason: {}, lastHour: new Date(r.last_hour).toISOString() }; by.set(key, s); }
    const n = Number(r.n) || 0;
    s.total += n; total += n;
    s.byReason[r.reason as RefusalReason] = (s.byReason[r.reason as RefusalReason] ?? 0) + n;
    const lh = new Date(r.last_hour).toISOString(); if (lh > s.lastHour) s.lastHour = lh;
  }
  const senders = [...by.values()].sort((a, b) => b.total - a.total).slice(0, Math.min(1000, Math.max(1, Math.floor(limit) || 100)));
  return { senders, total, reasons: REFUSAL_REASONS };
}

let timer: NodeJS.Timeout | null = null;
export function startIngestLedger(): void {
  if (!ENABLED || timer) return;
  void ensureIngestLedgerTable();
  timer = setInterval(() => { void flushIngestLedger(); void flushIngestRefusals(); }, LEDGER_FLUSH_MS);
  timer.unref();
}
/** Write what is still in memory. Called from the stop, after the writer has flushed. */
/** Stops the timer. The caller writes what is still in memory with flushIngestLedger(). */
export function stopIngestLedger(): void {
  if (timer) { clearInterval(timer); timer = null; }
}

// ── Reading it ───────────────────────────────────────────────────────────────

export interface LedgerSourceRow {
  tenantId: string;
  source: string;
  received: number;
  filtered: number;
  filteredBy: Record<string, number>;
  accepted: number;
  stored: number;
  replayed: number;
  /** spooled − replayed: on the durable spool, waiting. Not lost. */
  onDisk: number;
  /** Could not be queued or spooled. A loss. */
  dropped: number;
  /** accepted − stored − spooled − dropped: handed to the writer and not yet settled. */
  inFlight: number;
  /** (received − filtered) − accepted, when positive: passed the gate and never reached the writer. */
  lostBeforeWriter: number;
  /** accepted − (received − filtered), when positive: reached the writer without passing the gate. */
  notGated: number;
  /** "balanced" | "in_flight" | "on_disk" | "loss" */
  verdict: "balanced" | "in_flight" | "on_disk" | "loss";
}

export function summariseLedgerRow(tenantId: string, source: string, c: Record<LedgerField, number>): LedgerSourceRow {
  const filteredBy: Record<string, number> = {};
  let filtered = 0;
  for (const f of LEDGER_FIELDS) if (f.startsWith("filtered_") && c[f] > 0) { filteredBy[f.slice(9)] = c[f]; filtered += c[f]; }
  const passed = c.received - filtered;
  const inFlight = c.accepted - c.stored - c.spooled - c.dropped;
  const onDisk = Math.max(0, c.spooled - c.replayed);
  const lostBeforeWriter = c.received > 0 ? Math.max(0, passed - c.accepted) : 0;
  const notGated = Math.max(0, c.accepted - Math.max(0, passed));
  const verdict: LedgerSourceRow["verdict"] =
    c.dropped > 0 || lostBeforeWriter > 0 ? "loss" : onDisk > 0 ? "on_disk" : inFlight !== 0 ? "in_flight" : "balanced";
  return { tenantId, source, received: c.received, filtered, filteredBy, accepted: c.accepted, stored: c.stored, replayed: c.replayed, onDisk, dropped: c.dropped, inFlight, lostBeforeWriter, notGated, verdict };
}

export interface LedgerReport {
  hours: number;
  from: string;
  to: string;
  sources: LedgerSourceRow[];
  totals: LedgerSourceRow;
  /** How many sources there were beyond the ones returned. */
  moreSources: number;
}

export const LEDGER_MAX_HOURS = 24 * 31;
export const LEDGER_MAX_SOURCES = 500;

/** `tenantIds` null means every tenant (the superadmin's all-tenants view). */
export async function readIngestLedger(tenantIds: string[] | null, hoursRaw: unknown, limitRaw?: unknown): Promise<LedgerReport> {
  const hours = Math.min(LEDGER_MAX_HOURS, Math.max(1, Math.floor(Number(hoursRaw)) || 24));
  const limit = Math.min(LEDGER_MAX_SOURCES, Math.max(1, Math.floor(Number(limitRaw)) || 200));
  await flushIngestLedger().catch(() => 0);          // this process's own counts, so the answer is not 30 s behind for them
  await ensureIngestLedgerTable();
  const db = await database();
  const sums = LEDGER_FIELDS.map((f) => `COALESCE(SUM(${f}), 0)::float8 AS ${f}`).join(", ");
  const scope = tenantIds === null ? sql`TRUE` : sql`tenant_id IN (${sql.join(tenantIds.map((t) => sql`${t}`), sql`, `)})`;
  const res: any = tenantIds !== null && tenantIds.length === 0 ? { rows: [] } : await db.execute(sql`
    SELECT tenant_id, source, ${sql.raw(sums)}
    FROM ingest_ledger
    WHERE ${scope}
      AND hour >= date_trunc('hour', NOW()) - make_interval(hours => ${hours - 1})
    GROUP BY tenant_id, source`);
  const all: LedgerSourceRow[] = (res.rows ?? []).map((r: any) => summariseLedgerRow(r.tenant_id, r.source, Object.fromEntries(LEDGER_FIELDS.map((f) => [f, Number(r[f]) || 0])) as any));
  const total = Object.fromEntries(LEDGER_FIELDS.map((f) => [f, 0])) as Record<LedgerField, number>;
  for (const r of res.rows ?? []) for (const f of LEDGER_FIELDS) total[f] += Number(r[f]) || 0;
  const rank = { loss: 0, on_disk: 1, in_flight: 2, balanced: 3 } as const;
  all.sort((a, b) => rank[a.verdict] - rank[b.verdict] || b.received + b.accepted - (a.received + a.accepted));
  const now = Date.now();
  const totals = summariseLedgerRow("", "(all sources)", total);
  // A total is a loss if any source lost something, even if another's surplus hides it in the sum.
  if (all.some((s) => s.verdict === "loss")) { totals.verdict = "loss"; totals.lostBeforeWriter = all.reduce((n, s) => n + s.lostBeforeWriter, 0); }
  return {
    hours, from: new Date(now - (now % HOUR) - (hours - 1) * HOUR).toISOString(), to: new Date(now).toISOString(),
    sources: all.slice(0, limit), totals, moreSources: Math.max(0, all.length - limit),
  };
}

/** For tests: forget what is in memory. */
export function _resetIngestLedgerForTest(): void { pending.clear(); keys = 0; refused.clear(); }

/** The assurance tables are created at runtime and carry no foreign key, so a
 *  deleted tenant's rows would outlive it. Removes them; returns how many. */
export const ASSURANCE_TENANT_TABLES = ["ingest_ledger", "source_clock", "source_clock_correction", "rule_retro", "alert_creation", "alert_seals"] as const;
export async function pruneRowsOfDeletedTenants(): Promise<number> {
  const db = await database();
  let removed = 0;
  for (const t of ASSURANCE_TENANT_TABLES) {
    const there: any = await db.execute(sql`SELECT to_regclass(${t}) IS NOT NULL AS ok`);
    if (!(there.rows ?? there)[0]?.ok) continue;
    const r: any = await db.execute(sql`DELETE FROM ${sql.identifier(t)} x WHERE NOT EXISTS (SELECT 1 FROM tenants WHERE tenants.id = x.tenant_id)`);
    removed += Number(r.rowCount ?? 0);
  }
  return removed;
}
