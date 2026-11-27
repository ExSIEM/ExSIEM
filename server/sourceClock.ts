/**
 * A source whose clock is wrong is found, by comparing what its events say
 * the time is with when they arrive.
 *
 * Correlation is done on event time. A firewall stamping local time as UTC, or
 * a server whose clock drifted twenty minutes, still sends events and still
 * parses — and every window that should have joined its events to another
 * source's quietly does not. Nothing reports it: the events are there.
 *
 * Every event handed to the writer has its event time compared with the
 * arrival time (server/batchLogWriter.ts, normalize). Per tenant and source the
 * most recent 64 differences are kept, and read like this:
 *
 *   ahead      the event time is in the FUTURE by more than two minutes. No
 *              amount of delivery delay produces that: the clock, or its zone,
 *              is wrong.
 *   timezone   the difference is steady and within 90 s of a whole number of
 *              half-hours (30 min or more, either direction): local time is
 *              being read as UTC, or the reverse.
 *   behind     the event time is more than fifteen minutes old on arrival and
 *              the difference is STEADY (the middle half of the samples within
 *              30 s of each other): a clock that is slow, not a delivery that
 *              is late.
 *   late       old on arrival, but by varying amounts: a batch collector or a
 *              backlog. Reported for information; not a clock fault.
 *
 * It reports; it does not rewrite. Changing an event's time on a guess would
 * falsify the one field an investigation leans on hardest. The report carries
 * the correction that WOULD line the source up, for an operator to apply at
 * the source.
 *
 * Kept per process and written to a table every minute, so the answer does not
 * depend on which worker is asked and the leader's health sweep can raise the
 * alert whichever worker ingested the events.
 */
import { sql } from "drizzle-orm";
import { createChildLogger } from "./logger";
import { cycleWatch } from "./cycleWatch";

const log = createChildLogger("source-clock");
const database = async () => (await import("./db")).db;

export const CLOCK_RING = 64;
export const CLOCK_MIN_SAMPLES = 20;
export const AHEAD_S = 120;
export const BEHIND_S = 15 * 60;
export const TZ_TOLERANCE_S = 90;
export const STEADY_IQR_S = 30;
const MAX_SOURCES = 20_000;
const ENABLED = process.env.SOURCE_CLOCK_WATCH !== "off";

interface Ring { buf: Float64Array; n: number; i: number; lastAt: number }
const rings = new Map<string, Map<string, Ring>>();
let ringCount = 0;

/** One event: `eventMs` is what it says the time is, `nowMs` is when it arrived. */
export function noteClockSample(tenantId: string | undefined | null, source: string | undefined | null, eventMs: number, nowMs: number): void {
  if (!ENABLED || !tenantId || !source || !Number.isFinite(eventMs)) return;
  let bySource = rings.get(tenantId);
  if (!bySource) { bySource = new Map(); rings.set(tenantId, bySource); }
  let r = bySource.get(source);
  if (!r) {
    if (ringCount >= MAX_SOURCES) return;
    r = { buf: new Float64Array(CLOCK_RING), n: 0, i: 0, lastAt: 0 }; bySource.set(source, r); ringCount++;
  }
  r.buf[r.i] = (nowMs - eventMs) / 1000;         // + = the event is older than its arrival
  r.i = (r.i + 1) % CLOCK_RING;
  if (r.n < CLOCK_RING) r.n++;
  r.lastAt = nowMs;
}

export type ClockKind = "ok" | "ahead" | "timezone" | "behind" | "late";
export interface ClockReading {
  kind: ClockKind;
  /** Median of (arrival − event time), seconds. Negative: the source's clock is ahead. */
  offsetSeconds: number;
  /** Spread of the middle half of the samples, seconds. Small = a steady error. */
  spreadSeconds: number;
  samples: number;
  /** Seconds to add to the source's event times to line them up. 0 when nothing is wrong. */
  correctionSeconds: number;
  detail: string;
}

const hm = (s: number): string => {
  const a = Math.abs(s);
  if (a >= 3600) { const h = Math.floor(a / 3600), m = Math.round((a % 3600) / 60); return m ? `${h} h ${m} min` : `${h} h`; }
  return a >= 120 ? `${Math.round(a / 60)} min` : `${Math.round(a)} s`;
};

/** Read a set of (arrival − event) differences. Pure. */
export function readClock(offsets: ArrayLike<number>): ClockReading {
  const n = offsets.length;
  const sorted = Array.from(offsets).sort((a, b) => a - b);
  const q = (p: number) => sorted[Math.min(n - 1, Math.max(0, Math.floor(p * (n - 1))))] ?? 0;
  const median = q(0.5), spread = q(0.75) - q(0.25);
  const base = { offsetSeconds: Math.round(median), spreadSeconds: Math.round(spread), samples: n };
  if (n < CLOCK_MIN_SAMPLES) return { ...base, kind: "ok", correctionSeconds: 0, detail: `Only ${n} event(s) seen; ${CLOCK_MIN_SAMPLES} are needed before a clock is judged.` };
  const steady = spread <= STEADY_IQR_S;
  const halfHours = Math.round(median / 1800);
  const tzShaped = steady && Math.abs(halfHours) >= 1 && Math.abs(median - halfHours * 1800) <= TZ_TOLERANCE_S;
  if (tzShaped) {
    const ahead = median < 0;
    return { ...base, kind: "timezone", correctionSeconds: halfHours * 1800,
      detail: `Event times are ${hm(halfHours * 1800)} ${ahead ? "ahead of" : "behind"} arrival, steadily, and that is a whole number of half-hours: the source is most likely writing local time that is being read as UTC, or the reverse. Set the source to send UTC or an explicit offset.` };
  }
  if (median < -AHEAD_S) {
    return { ...base, kind: "ahead", correctionSeconds: Math.round(median),
      detail: `Event times are ${hm(median)} in the future on arrival. Delivery delay cannot do that: the source's clock is ahead. Check its time synchronisation.` };
  }
  if (median > BEHIND_S && steady) {
    return { ...base, kind: "behind", correctionSeconds: Math.round(median),
      detail: `Event times are ${hm(median)} old on arrival, and steadily so (the middle half within ${Math.round(spread)} s): a clock that is slow, not a delivery that is late. Check its time synchronisation.` };
  }
  if (median > BEHIND_S) {
    return { ...base, kind: "late", correctionSeconds: 0,
      detail: `Events arrive ${hm(median)} after they happened, by varying amounts (spread ${hm(spread)}): a batch collector or a backlog, not a clock fault.` };
  }
  return { ...base, kind: "ok", correctionSeconds: 0, detail: "Event times agree with arrival." };
}

export interface SourceClock extends ClockReading {
  tenantId: string; source: string; lastEventAt: string;
  /** Seconds being added to this source's event times at ingest, when a correction has been applied; else null. */
  applied?: number | null; appliedAt?: string | null; appliedBy?: string | null;
}

// ── Applying a correction, on request ────────────────────────────────────────
//
// A reading says how far off a source is and what would line it up. Nothing is
// changed unless an administrator applies that correction to the source. From
// then on its event times are shifted at ingest — and the time the source gave
// is kept beside the event (rawPayload.originalTimestamp).
//
// The correction is checked against EACH event, not assumed: it is applied
// only if the shifted time lands where an event from a source that is off by
// that much would — no further in the future than CORRECTION_AHEAD_S, no
// older than CORRECTION_LATE_S. So the day the device's clock is fixed, its
// (now correct) times are left alone from the first event, with no window in
// which good timestamps are moved by hours. Nothing already stored is changed.

/** A correction larger than this is not a clock or a timezone. */
export const CORRECTION_MAX_S = 15 * 3600;
export const CORRECTION_AHEAD_S = 120;
export const CORRECTION_LATE_S = 3600;

const corrections = new Map<string, Map<string, number>>();   // tenant → source → seconds to add
const correctionStats = { applied: 0, leftAlone: 0, refreshedAt: 0 };
export function getClockCorrectionStats() { return { ...correctionStats, sources: [...corrections.values()].reduce((n, m) => n + m.size, 0) }; }

/** Milliseconds to add to this event's time: the source's applied correction if this event is off by about that much, else 0. On the ingest path. */
export function clockCorrectionMs(tenantId: string | undefined | null, source: string | undefined | null, eventMs: number, nowMs: number): number {
  if (corrections.size === 0 || !tenantId || !source) return 0;
  const sec = corrections.get(tenantId)?.get(source);
  if (!sec) return 0;
  const after = (eventMs + sec * 1000 - nowMs) / 1000;   // where the shifted time lands, relative to now
  if (after > CORRECTION_AHEAD_S || after < -CORRECTION_LATE_S) { correctionStats.leftAlone++; return 0; }
  correctionStats.applied++;
  return sec * 1000;
}

/** For tests, and for the process that has just changed one. */
export function _setClockCorrectionForTest(tenantId: string, source: string, seconds: number | null): void {
  let m = corrections.get(tenantId);
  if (seconds === null || seconds === 0) { m?.delete(source); if (m && m.size === 0) corrections.delete(tenantId); return; }
  if (!m) { m = new Map(); corrections.set(tenantId, m); }
  m.set(source, seconds);
}

/** Load the applied corrections. Every worker does, on a timer: the one that took the request is not the only one ingesting. */
export async function refreshClockCorrections(): Promise<number> {
  if (!ENABLED || !(await ensureSourceClockTable())) return 0;
  const db = await database();
  const r: any = await db.execute(sql`SELECT tenant_id, source, seconds FROM source_clock_correction`);
  const next = new Map<string, Map<string, number>>();
  let n = 0;
  for (const x of (r.rows ?? r) as any[]) {
    const sec = Number(x.seconds);
    if (!Number.isFinite(sec) || sec === 0 || Math.abs(sec) > CORRECTION_MAX_S) continue;
    let m = next.get(x.tenant_id); if (!m) { m = new Map(); next.set(x.tenant_id, m); }
    m.set(x.source, sec); n++;
  }
  corrections.clear(); for (const [k, v] of next) corrections.set(k, v);
  correctionStats.refreshedAt = Date.now();
  return n;
}

export type ApplyCorrectionResult = { ok: true; seconds: number | null } | { ok: false; reason: string };
/**
 * Apply the correction the source's CURRENT reading gives, or stop applying
 * one (`apply: false`). The amount is never the caller's: it is what was
 * measured, and only for a reading that says the clock is wrong.
 */
export async function setSourceClockCorrection(tenantId: string, source: string, apply: boolean, by: string): Promise<ApplyCorrectionResult> {
  if (!ENABLED) return { ok: false, reason: "The source clock watch is off (SOURCE_CLOCK_WATCH)." };
  if (!(await ensureSourceClockTable())) return { ok: false, reason: "The clock tables are not there." };
  const db = await database();
  if (!apply) {
    await db.execute(sql`DELETE FROM source_clock_correction WHERE tenant_id = ${tenantId} AND source = ${source}`);
    _setClockCorrectionForTest(tenantId, source, null);
    return { ok: true, seconds: null };
  }
  await flushSourceClocks().catch(() => 0);
  const r: any = await db.execute(sql`SELECT kind, correction_seconds, samples FROM source_clock WHERE tenant_id = ${tenantId} AND source = ${source} AND last_event_at > NOW() - interval '24 hours'`);
  const row = ((r.rows ?? r) as any[])[0];
  if (!row) return { ok: false, reason: "There is no recent reading for that source." };
  const sec = Number(row.correction_seconds);
  if (!["ahead", "timezone", "behind"].includes(row.kind) || !sec) return { ok: false, reason: "The current reading does not say this source's clock is wrong, so there is nothing to apply." };
  if (Math.abs(sec) > CORRECTION_MAX_S) return { ok: false, reason: `The difference is ${hm(sec)}: more than a clock or a timezone can be off. Not applied.` };
  await db.execute(sql`
    INSERT INTO source_clock_correction (tenant_id, source, seconds, applied_by) VALUES (${tenantId}, ${source}, ${sec}, ${by.slice(0, 200)})
    ON CONFLICT (tenant_id, source) DO UPDATE SET seconds = EXCLUDED.seconds, applied_by = EXCLUDED.applied_by, applied_at = NOW()`);
  _setClockCorrectionForTest(tenantId, source, sec);
  return { ok: true, seconds: sec };
}

/** This process's own readings. */
export function localSourceClocks(): SourceClock[] {
  const out: SourceClock[] = [];
  for (const [tenantId, bySource] of rings) for (const [source, r] of bySource) {
    out.push({ tenantId, source, lastEventAt: new Date(r.lastAt).toISOString(), ...readClock(r.buf.subarray(0, r.n)) });
  }
  return out;
}

let ensured = false;
export async function ensureSourceClockTable(): Promise<boolean> {
  if (ensured) return true;
  try {
    const db = await database();
    await db.execute(sql`
      CREATE TABLE IF NOT EXISTS source_clock (
        tenant_id          VARCHAR NOT NULL,
        source             TEXT NOT NULL,
        kind               TEXT NOT NULL,
        offset_seconds     BIGINT NOT NULL DEFAULT 0,
        spread_seconds     BIGINT NOT NULL DEFAULT 0,
        samples            INTEGER NOT NULL DEFAULT 0,
        correction_seconds BIGINT NOT NULL DEFAULT 0,
        detail             TEXT NOT NULL DEFAULT '',
        last_event_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        updated_at         TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        PRIMARY KEY (tenant_id, source)
      )`);
    await db.execute(sql`
      CREATE TABLE IF NOT EXISTS source_clock_correction (
        tenant_id  VARCHAR NOT NULL,
        source     TEXT NOT NULL,
        seconds    BIGINT NOT NULL,
        applied_by TEXT NOT NULL DEFAULT '',
        applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        PRIMARY KEY (tenant_id, source)
      )`);
    ensured = true;
  } catch (e: any) { log.warn(`[SourceClock] could not create the table: ${e?.message ?? String(e)}`); }
  return ensured;
}

const _watch = cycleWatch("source-clock-flush");
let writing = false;
/** Write this process's readings (those with enough samples). The newest reading of a source wins. */
export async function flushSourceClocks(): Promise<number> {
  if (!ENABLED || rings.size === 0) return 0;
  if (_watch.busy(writing)) return 0;
  writing = true;
  try {
    if (!(await ensureSourceClockTable())) return 0;
    const db = await database();
    const rows = localSourceClocks().filter((c) => c.samples >= CLOCK_MIN_SAMPLES);
    for (let i = 0; i < rows.length; i += 300) {
      const chunk = rows.slice(i, i + 300);
      const values = sql.join(chunk.map((c) => sql`(${c.tenantId}, ${c.source.slice(0, 512)}, ${c.kind}, ${c.offsetSeconds}, ${c.spreadSeconds}, ${c.samples}, ${c.correctionSeconds}, ${c.detail}, ${c.lastEventAt}::timestamptz)`), sql`, `);
      await db.execute(sql`
        INSERT INTO source_clock (tenant_id, source, kind, offset_seconds, spread_seconds, samples, correction_seconds, detail, last_event_at)
        VALUES ${values}
        ON CONFLICT (tenant_id, source) DO UPDATE SET
          kind = EXCLUDED.kind, offset_seconds = EXCLUDED.offset_seconds, spread_seconds = EXCLUDED.spread_seconds, samples = EXCLUDED.samples,
          correction_seconds = EXCLUDED.correction_seconds, detail = EXCLUDED.detail, last_event_at = EXCLUDED.last_event_at, updated_at = NOW()
        WHERE source_clock.last_event_at <= EXCLUDED.last_event_at`);
    }
    return rows.length;
  } catch (e: any) {
    log.warn(`[SourceClock] flush failed: ${e?.message ?? String(e)}`);
    return 0;
  } finally { writing = false; }
}

let timer: NodeJS.Timeout | null = null;
export function startSourceClockWatch(): void {
  if (!ENABLED || timer) return;
  void ensureSourceClockTable();
  timer = setInterval(() => { void flushSourceClocks(); }, Math.max(1_000, parseInt(process.env.SOURCE_CLOCK_FLUSH_MS ?? "60000", 10) || 60_000));
  timer.unref();
  void refreshClockCorrections().catch(() => 0);
  correctionTimer = setInterval(() => { void refreshClockCorrections().catch(() => 0); }, 30_000);
  correctionTimer.unref();
}
let correctionTimer: NodeJS.Timeout | null = null;
/** Stops the timer. The caller writes what is still in memory with flushSourceClocks(). */
export function stopSourceClockWatch(): void {
  if (timer) { clearInterval(timer); timer = null; }
  if (correctionTimer) { clearInterval(correctionTimer); correctionTimer = null; }
}

/** What every worker has written, for a set of tenants (null: all). Sources not heard from in a day are left out. */
export async function readSourceClocks(tenantIds: string[] | null, onlyWrong = false): Promise<SourceClock[]> {
  if (tenantIds !== null && tenantIds.length === 0) return [];
  await flushSourceClocks().catch(() => 0);
  if (!(await ensureSourceClockTable())) return [];
  const db = await database();
  const scope = tenantIds === null ? sql`TRUE` : sql`tenant_id IN (${sql.join(tenantIds.map((t) => sql`${t}`), sql`, `)})`;
  const r: any = await db.execute(sql`
    SELECT c.tenant_id, c.source, c.kind, c.offset_seconds, c.spread_seconds, c.samples, c.correction_seconds, c.detail, c.last_event_at,
           k.seconds AS applied, k.applied_at, k.applied_by
      FROM source_clock c LEFT JOIN source_clock_correction k ON k.tenant_id = c.tenant_id AND k.source = c.source
     WHERE ${tenantIds === null ? sql`TRUE` : sql`c.tenant_id IN (${sql.join(tenantIds.map((t) => sql`${t}`), sql`, `)})`} AND c.last_event_at > NOW() - interval '24 hours' ${onlyWrong ? sql`AND c.kind IN ('ahead', 'timezone', 'behind')` : sql``}
     ORDER BY (kind IN ('ahead', 'timezone', 'behind')) DESC, abs(offset_seconds) DESC
     LIMIT 1000`);
  return ((r.rows ?? r) as any[]).map((x) => ({
    tenantId: x.tenant_id, source: x.source, kind: x.kind, offsetSeconds: Number(x.offset_seconds), spreadSeconds: Number(x.spread_seconds),
    samples: Number(x.samples), correctionSeconds: Number(x.correction_seconds), detail: x.detail, lastEventAt: new Date(x.last_event_at).toISOString(),
    applied: x.applied === null || x.applied === undefined ? null : Number(x.applied), appliedAt: x.applied_at ? new Date(x.applied_at).toISOString() : null, appliedBy: x.applied_by ?? null,
  }));
}

/** For tests. */
export function _resetSourceClockForTest(): void { rings.clear(); ringCount = 0; corrections.clear(); correctionStats.applied = 0; correctionStats.leftAlone = 0; }
