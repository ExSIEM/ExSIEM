/**
 * What the log gate did, by source — the answer to "where did my logs go?"
 *
 * The gate's counters (getGateStats) are process-wide totals: so many dropped
 * for a low score, so many as duplicates. They cannot say WHICH source lost
 * what, or show a line that was dropped, and nothing in the product could
 * either: a firewall whose allowed-traffic records are all discarded and a
 * firewall that is silent looked the same on every screen. This keeps, per
 * tenant and source, the count of each verdict and the last few lines dropped
 * for each reason, so the Log Sources page can show them and an operator can
 * turn a dropped line into a keep rule.
 *
 * In-process and bounded, like parserHealth: it resets on restart and each
 * cluster worker holds its own slice. Counts cover the current day-long window
 * and the one before it. Sample lines are the tenant's own logs, held only in
 * memory, truncated, and served only to that tenant's admins.
 */
import { ledgerGateVerdict } from "./ingestLedger";

export type GateDropClass = "noise" | "gate_rule" | "low_score" | "duplicate" | "rate" | "classifier";
export const GATE_DROP_CLASSES: readonly GateDropClass[] = ["noise", "gate_rule", "low_score", "duplicate", "rate", "classifier"];

const WINDOW_MS = 24 * 60 * 60 * 1000;
const MAX_SOURCES = 5_000;
const SAMPLES_PER_CLASS = 3;
const SAMPLE_MAX_LEN = 400;

export interface GateDropSample { line: string; at: number; reason: string; parser?: string; category?: string; level?: string }
interface Window {
  start: number; stored: number; keptByRule: number;
  dropped: Record<GateDropClass, number>;
}
interface SourceVerdicts {
  tenantId: string; source: string; cur: Window; prev?: Window; lastSeen: number;
  samples: Partial<Record<GateDropClass, GateDropSample[]>>;
}
const newWindow = (start: number): Window => ({
  start, stored: 0, keptByRule: 0,
  dropped: { noise: 0, gate_rule: 0, low_score: 0, duplicate: 0, rate: 0, classifier: 0 },
});
const sources = new Map<string, SourceVerdicts>();

/** The class of a gate `reason` string. Anything unrecognised on a drop is the classifier's. */
export function gateDropClass(reason: string): GateDropClass {
  if (reason === "noise-pattern") return "noise";
  if (reason.startsWith("tenant-rule:")) return "gate_rule";
  if (reason.startsWith("low-score")) return "low_score";
  if (reason === "duplicate") return "duplicate";
  if (reason.startsWith("rate-")) return "rate";
  return "classifier";
}

export function recordGateVerdict(
  tenantId: string | undefined, source: string,
  verdict: { action: "store" | "drop"; reason: string; category?: string; level?: string; parserUsed?: string },
  raw: string,
): void {
  // The ledger counts every verdict, per source, into hourly rows that outlive
  // this process (server/ingestLedger.ts). The tally below is the recent window
  // with samples; the ledger is the account.
  ledgerGateVerdict(tenantId, source, verdict.action === "drop" ? gateDropClass(verdict.reason) : undefined);
  const key = `${tenantId ?? ""}\u0000${source}`;
  const now = Date.now();
  let s = sources.get(key);
  if (!s) {
    if (sources.size >= MAX_SOURCES) {
      const oldest = sources.keys().next();
      if (!oldest.done) sources.delete(oldest.value);
    }
    s = { tenantId: tenantId ?? "", source, cur: newWindow(now), lastSeen: now, samples: {} };
    sources.set(key, s);
  }
  s.lastSeen = now;
  if (now - s.cur.start >= WINDOW_MS) { s.prev = s.cur; s.cur = newWindow(now); }
  if (verdict.action === "store") {
    s.cur.stored++;
    if (verdict.reason.startsWith("rule-match")) s.cur.keptByRule++;
    return;
  }
  const cls = gateDropClass(verdict.reason);
  s.cur.dropped[cls]++;
  // Keep the most recent few. A duplicate's line is by definition one already
  // stored, so there is nothing to show for it.
  if (cls === "duplicate") return;
  const list = s.samples[cls] ?? (s.samples[cls] = []);
  const line = raw.length > SAMPLE_MAX_LEN ? raw.slice(0, SAMPLE_MAX_LEN) + "…" : raw;
  if (list.length && list[list.length - 1].line === line) { list[list.length - 1].at = now; return; }
  list.push({ line, at: now, reason: verdict.reason, parser: verdict.parserUsed, category: verdict.category, level: verdict.level });
  if (list.length > SAMPLES_PER_CLASS) list.shift();
}

export interface GateVerdictRow {
  tenantId: string; source: string; lastSeen: number; windowStart: number;
  stored: number; keptByRule: number; dropped: Record<GateDropClass, number>; droppedTotal: number;
  /** Share of this source's lines that were dropped, 0–100. */
  droppedPct: number;
  previous?: { stored: number; droppedTotal: number };
  samples: Partial<Record<GateDropClass, GateDropSample[]>>;
}

/** Per-source verdicts, most-dropped first. `tenantId` undefined = every tenant (superadmin). */
export function getGateVerdicts(tenantId: string | undefined, limit = 200): { sources: GateVerdictRow[]; totalSources: number; windowMs: number } {
  const rows: GateVerdictRow[] = [];
  for (const s of sources.values()) {
    if (tenantId !== undefined && s.tenantId !== tenantId) continue;
    const droppedTotal = GATE_DROP_CLASSES.reduce((n, c) => n + s.cur.dropped[c], 0);
    const total = droppedTotal + s.cur.stored;
    const prevDropped = s.prev ? GATE_DROP_CLASSES.reduce((n, c) => n + s.prev!.dropped[c], 0) : 0;
    rows.push({
      tenantId: s.tenantId, source: s.source, lastSeen: s.lastSeen, windowStart: s.cur.start,
      stored: s.cur.stored, keptByRule: s.cur.keptByRule, dropped: { ...s.cur.dropped }, droppedTotal,
      droppedPct: total ? Math.round((1000 * droppedTotal) / total) / 10 : 0,
      previous: s.prev ? { stored: s.prev.stored, droppedTotal: prevDropped } : undefined,
      samples: s.samples,
    });
  }
  rows.sort((a, b) => b.droppedTotal - a.droppedTotal || b.stored - a.stored);
  return { sources: rows.slice(0, limit), totalSources: rows.length, windowMs: WINDOW_MS };
}

/** Test seam. */
export function _resetGateVerdictsForTest(): void { sources.clear(); }
