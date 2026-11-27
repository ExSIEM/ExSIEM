/**
 * Parser health tracking — per-source parser distribution, fallback rate, and
 * parse-drift detection.
 *
 * Every stored row has always carried `parserUsed`, but nothing aggregated it:
 * an operator could not answer "what % of source X is falling to raw/kv-generic"
 * or notice that a firewall which parsed as fortinet-fortigate yesterday is 40%
 * raw today (the classic silent-misparse failure mode in legacy SIEMs — a
 * device firmware update subtly changes the format and detection coverage
 * silently evaporates while events keep flowing).
 *
 * Design: a bounded in-memory tally keyed (tenantId, source), fed from the two
 * gate paths (gateLog / gateLogSync — every parsed line passes one of them).
 * Hourly windows: on roll, the previous window's dominant parser + fallback%
 * are stashed so the drift sweep can compare consecutive windows. The sweep
 * (called from sourceHealthMonitor's 5-minute cycle) returns findings; the
 * monitor raises them through the normal alert pipeline.
 *
 * Pure in-memory, per-process (like sourceRateLimiter): counters reset on
 * restart, and in a multi-node cluster each node sees its own slice — good
 * enough for drift detection, which compares a source against itself.
 *
 * #StumpIndustriesLLC;)
 */
import { createChildLogger } from "./logger";

const phLog = createChildLogger("parser-health");

const WINDOW_MS = parseInt(process.env.PARSER_HEALTH_WINDOW_MS ?? "", 10) || 60 * 60 * 1000;
const MAX_SOURCES = 10_000;
// A window participates in drift comparison only with a meaningful sample.
const MIN_WINDOW_EVENTS = parseInt(process.env.PARSER_HEALTH_MIN_EVENTS ?? "", 10) || 50;
// Fallback spike: current fallback% ≥ this while previous window was below the floor.
const FALLBACK_SPIKE_PCT = 30;
const FALLBACK_FLOOR_PCT = 5;
// Dominant-parser change: only meaningful when the dominant parser really owns
// the source's traffic in both windows.
const DOMINANT_SHARE_PCT = 60;

// Parsers that mean "we did not really understand this line".
export const FALLBACK_PARSERS = new Set([
  "raw", "raw-oversized-token", "kv-generic", "empty", "error", "unparsed", "unknown",
]);

interface SourceWindow {
  parsers: Map<string, number>;
  total: number;
  fallback: number;
  windowStart: number;
  // Extraction depth: structured tokens seen in raw lines vs fields actually
  // extracted (columns + fields map + residual labels). Exposes SHALLOW parses
  // the same way fallback rate exposes NO-parse.
  depthTokens: number;
  depthExtracted: number;
  // How many lines carried each core field (CORE_FIELDS order). A parser that
  // still claims the lines but has stopped lifting `user` out of them changes
  // neither the dominant parser nor the fallback rate; this is what shows it.
  fieldSeen: number[];
}

/** The fields a detection most often needs. A bit per field in the `fields` mask of recordParse. */
export const CORE_FIELDS = ["sourceIp", "destinationIp", "user", "action", "hostname", "protocol"] as const;
/** The mask of core fields that have a value in a parser's output. */
export function coreFieldMask(f: Partial<Record<(typeof CORE_FIELDS)[number], unknown>> | null | undefined): number {
  if (!f) return 0;
  let m = 0;
  for (let i = 0; i < CORE_FIELDS.length; i++) { const v = (f as any)[CORE_FIELDS[i]]; if (v !== undefined && v !== null && v !== "") m |= 1 << i; }
  return m;
}
const newWindow = (now: number): SourceWindow => ({ parsers: new Map(), total: 0, fallback: 0, windowStart: now, depthTokens: 0, depthExtracted: 0, fieldSeen: new Array(CORE_FIELDS.length).fill(0) });

interface SourceHealth {
  tenantId: string;
  source: string;
  cur: SourceWindow;
  prev?: { dominant: string; dominantSharePct: number; fallbackPct: number; total: number; fieldPct?: number[] };
  lastSeen: number;
}

const sources = new Map<string, SourceHealth>();
const totals = { recorded: 0, fallback: 0, windowRolls: 0, evictions: 0 };

function dominantOf(w: SourceWindow): { parser: string; sharePct: number } {
  let best = "", bestN = 0;
  for (const [p, n] of w.parsers) {
    if (n > bestN) { best = p; bestN = n; }
  }
  return { parser: best, sharePct: w.total > 0 ? (bestN / w.total) * 100 : 0 };
}

/** Record one parsed line's parser attribution. O(1); called on the gate hot path. */
export function recordParse(tenantId: string | undefined, source: string, parserUsed: string | undefined, depth?: { tokens: number; extracted: number }, fields?: number): void {
  const key = `${tenantId ?? ""}\u0000${source}`;
  const now = Date.now();
  let sh = sources.get(key);
  if (!sh) {
    if (sources.size >= MAX_SOURCES) {
      const oldest = sources.keys().next();
      if (!oldest.done) { sources.delete(oldest.value); totals.evictions++; }
    }
    sh = {
      tenantId: tenantId ?? "", source,
      cur: newWindow(now),
      lastSeen: now,
    };
    sources.set(key, sh);
  } else {
    // Recency: delete+set keeps the Map insertion-ordered for cheap LRU-ish eviction.
    sources.delete(key);
    sources.set(key, sh);
  }
  sh.lastSeen = now;

  // Hourly window roll — stash the closed window's summary for drift comparison.
  if (now - sh.cur.windowStart >= WINDOW_MS) {
    if (sh.cur.total >= MIN_WINDOW_EVENTS) {
      const dom = dominantOf(sh.cur);
      sh.prev = {
        dominant: dom.parser,
        dominantSharePct: dom.sharePct,
        fallbackPct: (sh.cur.fallback / sh.cur.total) * 100,
        total: sh.cur.total,
        fieldPct: sh.cur.fieldSeen.map((n) => (n / sh!.cur.total) * 100),
      };
    }
    sh.cur = newWindow(now);
    totals.windowRolls++;
  }

  if (depth && depth.tokens > 0) {
    sh.cur.depthTokens += Math.min(depth.tokens, 64);
    sh.cur.depthExtracted += Math.min(depth.extracted, depth.tokens, 64);
  }
  if (fields) { for (let i = 0; i < CORE_FIELDS.length; i++) if (fields & (1 << i)) sh.cur.fieldSeen[i]++; }
  const p = parserUsed || "unparsed";
  sh.cur.parsers.set(p, (sh.cur.parsers.get(p) ?? 0) + 1);
  sh.cur.total++;
  totals.recorded++;
  if (FALLBACK_PARSERS.has(p)) { sh.cur.fallback++; totals.fallback++; }
}

export interface ParserHealthSource {
  tenantId: string;
  source: string;
  total: number;
  fallbackPct: number;
  dominantParser: string;
  dominantSharePct: number;
  extractionDepthPct?: number;
  distribution: Record<string, number>;
  windowStart: string;
  drift?: "fallback-spike" | "dominant-change" | "field-loss";
}

/** Snapshot for the API/UI: top sources by fallback severity + volume. */
export function getParserHealthStats(limit = 50): {
  sources: number; recorded: number; fallback: number;
  fallbackRatePct: number; windowRolls: number; evictions: number;
  top: ParserHealthSource[];
} {
  const rows: ParserHealthSource[] = [];
  for (const sh of sources.values()) {
    if (sh.cur.total === 0) continue;
    const dom = dominantOf(sh.cur);
    const fallbackPct = (sh.cur.fallback / sh.cur.total) * 100;
    const row: ParserHealthSource = {
      tenantId: sh.tenantId,
      source: sh.source,
      total: sh.cur.total,
      fallbackPct: +fallbackPct.toFixed(1),
      dominantParser: dom.parser,
      dominantSharePct: +dom.sharePct.toFixed(1),
      distribution: Object.fromEntries(sh.cur.parsers),
      windowStart: new Date(sh.cur.windowStart).toISOString(),
    };
    if (sh.cur.depthTokens >= 20) {
      row.extractionDepthPct = +((sh.cur.depthExtracted / sh.cur.depthTokens) * 100).toFixed(1);
    }
    const d = classifyDrift(sh);
    if (d) row.drift = d;
    rows.push(row);
  }
  // Worst parse health first: fallback share weighted by volume.
  rows.sort((a, b) => (b.fallbackPct * Math.log10(b.total + 10)) - (a.fallbackPct * Math.log10(a.total + 10)));
  return {
    sources: sources.size,
    recorded: totals.recorded,
    fallback: totals.fallback,
    fallbackRatePct: totals.recorded > 0 ? +((totals.fallback / totals.recorded) * 100).toFixed(1) : 0,
    windowRolls: totals.windowRolls,
    evictions: totals.evictions,
    top: rows.slice(0, limit),
  };
}

/** A field counts as "was being extracted" at this share of a window's lines… */
export const FIELD_PRESENT_PCT = 60;
/** …and as lost when it falls to this share or below in the next. */
export const FIELD_LOST_PCT = 15;

/** Core fields that were on most of the previous window's lines and are on few of this one's. */
function lostFields(sh: SourceHealth): Array<{ field: string; wasPct: number; nowPct: number }> {
  if (!sh.prev?.fieldPct || sh.cur.total < MIN_WINDOW_EVENTS) return [];
  const out: Array<{ field: string; wasPct: number; nowPct: number }> = [];
  for (let i = 0; i < CORE_FIELDS.length; i++) {
    const was = sh.prev.fieldPct[i] ?? 0, now = (sh.cur.fieldSeen[i] / sh.cur.total) * 100;
    if (was >= FIELD_PRESENT_PCT && now <= FIELD_LOST_PCT) out.push({ field: CORE_FIELDS[i], wasPct: was, nowPct: now });
  }
  return out;
}

function classifyDrift(sh: SourceHealth): "fallback-spike" | "dominant-change" | "field-loss" | undefined {
  if (!sh.prev || sh.cur.total < MIN_WINDOW_EVENTS) return undefined;
  const curFallbackPct = (sh.cur.fallback / sh.cur.total) * 100;
  if (curFallbackPct >= FALLBACK_SPIKE_PCT && sh.prev.fallbackPct < FALLBACK_FLOOR_PCT) {
    return "fallback-spike";
  }
  const dom = dominantOf(sh.cur);
  if (
    dom.parser !== sh.prev.dominant &&
    dom.sharePct >= DOMINANT_SHARE_PCT &&
    sh.prev.dominantSharePct >= DOMINANT_SHARE_PCT &&
    // A swap between two fallback parsers (raw ↔ kv-generic) is noise, not drift.
    !(FALLBACK_PARSERS.has(dom.parser) && FALLBACK_PARSERS.has(sh.prev.dominant))
  ) {
    return "dominant-change";
  }
  // The parser is the same and nothing fell to a fallback — and a field that
  // was on most lines is now on almost none. Events keep arriving and keep
  // "parsing"; every rule that reads that field has gone quiet.
  if (lostFields(sh).length > 0) return "field-loss";
  return undefined;
}

export interface ParserDriftFinding {
  tenantId: string;
  source: string;
  kind: "fallback-spike" | "dominant-change" | "field-loss";
  detail: string;
}

// One alert per (source, kind) per cooldown — the sweep runs every 5 minutes but
// a drifted source stays drifted for the whole window.
const driftAlerted = new Map<string, number>();
const DRIFT_ALERT_COOLDOWN_MS = 6 * 60 * 60 * 1000;

/** Called by sourceHealthMonitor's periodic cycle; returns fresh findings to alert on. */
export function sweepParserDrift(): ParserDriftFinding[] {
  const findings: ParserDriftFinding[] = [];
  const now = Date.now();
  for (const sh of sources.values()) {
    const kind = classifyDrift(sh);
    if (!kind || !sh.prev) continue;
    const key = `${sh.tenantId}\u0000${sh.source}\u0000${kind}`;
    const last = driftAlerted.get(key);
    if (last && now - last < DRIFT_ALERT_COOLDOWN_MS) continue;
    driftAlerted.set(key, now);
    const dom = dominantOf(sh.cur);
    const curFallbackPct = ((sh.cur.fallback / sh.cur.total) * 100).toFixed(1);
    findings.push({
      tenantId: sh.tenantId,
      source: sh.source,
      kind,
      detail: kind === "field-loss"
        ? `${lostFields(sh).map((f) => `"${f.field}" was extracted from ${f.wasPct.toFixed(0)}% of events in the previous window and from ${f.nowPct.toFixed(0)}% in this one`).join("; ")}. The parser ("${dom.parser}") still claims the lines, so nothing else looks wrong — but every detection that reads ${lostFields(sh).length > 1 ? "those fields" : "that field"} has stopped seeing ${lostFields(sh).length > 1 ? "them" : "it"}. The device's log format has most likely changed.`
        : kind === "fallback-spike"
        ? `fallback parsing jumped to ${curFallbackPct}% of events (previous window: ${sh.prev.fallbackPct.toFixed(1)}%). The device format may have changed (firmware update, config change) — field extraction and detection coverage are degraded while events keep flowing.`
        : `dominant parser changed from "${sh.prev.dominant}" (${sh.prev.dominantSharePct.toFixed(0)}% of traffic) to "${dom.parser}" (${dom.sharePct.toFixed(0)}%). Verify the source is still being parsed as the intended product.`,
    });
  }
  // Bound the dedup map.
  if (driftAlerted.size > MAX_SOURCES) {
    for (const [k, t] of driftAlerted) {
      if (now - t > DRIFT_ALERT_COOLDOWN_MS) driftAlerted.delete(k);
    }
  }
  if (findings.length > 0) {
    phLog.warn(`parser drift detected on ${findings.length} source(s)`, { sources: findings.map(f => f.source).slice(0, 10) });
  }
  return findings;
}

/** Test hook: reset all state (per-process module singleton). */
export function _resetParserHealthForTest(): void {
  sources.clear();
  driftAlerted.clear();
  totals.recorded = 0; totals.fallback = 0; totals.windowRolls = 0; totals.evictions = 0;
}
