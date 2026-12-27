/**
 * Getting logs in, and knowing whether they got in.
 *
 * A new administrator had to assemble the answer to "is it working?" from four
 * places: the source list (configured, not observed), Parse Health (does ExSIEM
 * recognise the format), Stored & Dropped (did the gate keep it) and Log Search
 * (is it actually there). Each was honest; none answered the question.
 *
 * This module answers it per source, from what the server has measured:
 *
 *   sourceStatus  — every source seen, one verdict each: working, not recognised,
 *                   all dropped, or gone quiet — with the screen that fixes it.
 *   tryLine       — one pasted line: which parser claims it and what it reads,
 *                   before anything is sent.
 *
 * Everything here reads the gate's and the parser-health recorder's own
 * counters (server/gateVerdicts.ts, server/parserHealth.ts). They are in the
 * memory of the node that ingested the events and cover the last 24 hours at
 * most, so a source this node has not seen since it started is not listed —
 * the answer says how far back it can see rather than implying "nothing".
 */
import { getGateVerdicts, GATE_DROP_CLASSES, type GateDropClass } from "./gateVerdicts";
import { getParserHealthStats, FALLBACK_PARSERS } from "./parserHealth";
import { parseLogLine } from "./logParsers";
import { ruleInterestIn } from "./realtimePipeline";

export type SourceVerdict = "working" | "not_recognised" | "all_dropped" | "quiet";

export interface SourceStatus {
  source: string;
  lastSeen: string;
  /** Lines the gate has judged from this source in the window. */
  received: number;
  stored: number;
  dropped: number;
  /** The parser that claimed most of its lines, when the recorder has seen it. */
  parser: string | null;
  /** Share of lines a real parser (not a catch-all) claimed, 0–100; null when unmeasured. */
  recognisedPct: number | null;
  verdict: SourceVerdict;
  /** One sentence, in the operator's terms. */
  summary: string;
  /** Where to go to fix it — null when there is nothing to fix. */
  fix: { label: string; href: string } | null;
  /**
   * False when this row comes from the source's own stored counters and not
   * from the per-line recorder: arrival and acceptance are known, how each line
   * parsed is not.
   */
  measured?: boolean;
}

const DROP_WORDS: Record<GateDropClass, string> = {
  noise: "matched the built-in noise patterns",
  gate_rule: "matched one of your drop rules",
  low_score: "scored too low to keep",
  duplicate: "were repeats of a line just stored",
  rate: "were over this source's rate limit",
  classifier: "were classified as not security-relevant",
};

/** A source that has sent nothing for this long, having sent before, is "quiet". */
export const QUIET_AFTER_MS = 60 * 60 * 1000;

export function judgeSource(row: {
  source: string; lastSeen: number; stored: number; dropped: Record<GateDropClass, number>;
  parser?: string | null; fallbackPct?: number | null;
}, now = Date.now()): SourceStatus {
  const dropped = GATE_DROP_CLASSES.reduce((n, c) => n + (row.dropped[c] ?? 0), 0);
  const received = row.stored + dropped;
  const recognisedPct = row.fallbackPct == null ? null : Math.max(0, Math.round((100 - row.fallbackPct) * 10) / 10);
  const base = {
    source: row.source, lastSeen: new Date(row.lastSeen).toISOString(), received, stored: row.stored, dropped,
    parser: row.parser ?? null, recognisedPct,
  };
  const topDrop = GATE_DROP_CLASSES.reduce<GateDropClass | null>((best, c) => ((row.dropped[c] ?? 0) > (best ? row.dropped[best] ?? 0 : 0) ? c : best), null);

  if (now - row.lastSeen > QUIET_AFTER_MS) {
    const mins = Math.round((now - row.lastSeen) / 60_000);
    return { ...base, verdict: "quiet", summary: `Nothing has arrived for ${mins >= 120 ? `${Math.round(mins / 60)} hours` : `${mins} minutes`}. If it should be sending, check the sender and the network path.`, fix: { label: "How to send logs here", href: "/log-sources?tab=add" } };
  }
  if (received > 0 && row.stored === 0) {
    return { ...base, verdict: "all_dropped", summary: `It is arriving, but every line was dropped${topDrop ? ` — most ${DROP_WORDS[topDrop]}` : ""}. Nothing from it is searchable.`, fix: { label: "See what was dropped and why", href: "/log-sources?tab=gate" } };
  }
  if (recognisedPct !== null && recognisedPct < 50) {
    return { ...base, verdict: "not_recognised", summary: `It is arriving and stored, but ExSIEM does not recognise the format (${recognisedPct}% of lines parsed). It is searchable as text; rules that read fields will not match it.`, fix: { label: "Teach ExSIEM this format", href: "/log-sources?tab=custom-parsers" } };
  }
  const share = received ? Math.round((100 * dropped) / received) : 0;
  return {
    ...base, verdict: "working",
    summary: `Working: ${row.stored.toLocaleString("en-US")} stored${row.parser ? `, read as ${row.parser}` : ""}${dropped ? `; ${share}% dropped${topDrop ? ` (most ${DROP_WORDS[topDrop]})` : ""}` : ""}.`,
    fix: null,
  };
}

/** Every source this node has seen, worst first. `since` (ms) keeps only sources heard from at or after it. */
export function sourceStatus(tenantId: string, opts: { since?: number; now?: number } = {}): { sources: SourceStatus[]; windowHours: number } {
  const now = opts.now ?? Date.now();
  const gate = getGateVerdicts(tenantId, 5_000);
  const health = new Map(getParserHealthStats(5_000).top.filter((h) => h.tenantId === tenantId).map((h) => [h.source, h]));
  const rows = gate.sources
    .filter((g) => opts.since === undefined || g.lastSeen >= opts.since)
    .map((g) => {
      const h = health.get(g.source);
      return judgeSource({ source: g.source, lastSeen: g.lastSeen, stored: g.stored, dropped: g.dropped, parser: h?.dominantParser ?? null, fallbackPct: h ? h.fallbackPct : null }, now);
    });
  const rank: Record<SourceVerdict, number> = { all_dropped: 0, not_recognised: 1, quiet: 2, working: 3 };
  rows.sort((a, b) => rank[a.verdict] - rank[b.verdict] || b.received - a.received);
  return { sources: rows, windowHours: Math.round(gate.windowMs / 3_600_000) };
}

/** A configured source's stored counters (`log_ingestion_sources`). */
export interface ConfiguredSourceCounters {
  name: string; lastEventAt: Date | string | null; eventsReceived: number | null; eventsLastHour: number | null; eventsDropped: number | null;
}

/**
 * Judge a configured source from its own counters.
 *
 * Release report EXSIEM-120-03 (2026-12-27): a source had just pushed 72
 * events — accepted, stored, searchable, `eventsReceived: 72` on its record —
 * and "Is it working?" said no source had sent anything since the server
 * started. That card lists what the per-line recorder saw, and the push
 * endpoint (like the cloud and EDR collectors) writes its batch without passing
 * each line through the recorder. So an unmeasured source read as an absent one.
 *
 * Arrival, acceptance and per-line parsing are different facts. These rows
 * state the first two from the counters and say plainly that the third is not
 * measured for this kind of source.
 */
export function judgeConfiguredSource(row: ConfiguredSourceCounters, now = Date.now()): SourceStatus | null {
  const last = row.lastEventAt ? new Date(row.lastEventAt).getTime() : NaN;
  if (!Number.isFinite(last)) return null;
  const received = Number(row.eventsReceived ?? 0), dropped = Number(row.eventsDropped ?? 0);
  if (received + dropped <= 0) return null;
  const base = { source: row.name, lastSeen: new Date(last).toISOString(), received: received + dropped, stored: received, dropped, parser: null, recognisedPct: null, measured: false };
  const tail = " How each line parsed is not measured for a source that sends batches to its own endpoint.";
  if (now - last > QUIET_AFTER_MS) {
    const mins = Math.round((now - last) / 60_000);
    return { ...base, verdict: "quiet", summary: `Nothing has arrived for ${mins >= 120 ? `${Math.round(mins / 60)} hours` : `${mins} minutes`}; ${received.toLocaleString("en-US")} event${received === 1 ? "" : "s"} accepted in total before that. If it should be sending, check the sender and its key.`, fix: { label: "Check the source", href: "/log-sources" } };
  }
  if (received === 0) {
    return { ...base, verdict: "all_dropped", summary: `It is arriving, but every event was refused (${dropped.toLocaleString("en-US")}). Nothing from it is searchable.`, fix: { label: "Check the source", href: "/log-sources" } };
  }
  return { ...base, verdict: "working", summary: `Working: ${received.toLocaleString("en-US")} event${received === 1 ? "" : "s"} accepted and stored${dropped ? `; ${dropped.toLocaleString("en-US")} refused` : ""}.${tail}`, fix: null };
}

/**
 * The recorder's sources, plus every configured source it did not see that has
 * its own evidence of arrival in the window. A source in both is listed once,
 * from the recorder (it has the per-line detail).
 */
export function mergeConfiguredSources(
  measured: { sources: SourceStatus[]; windowHours: number }, configured: readonly ConfiguredSourceCounters[],
  opts: { since?: number; now?: number } = {},
): { sources: SourceStatus[]; windowHours: number } {
  const now = opts.now ?? Date.now();
  const floor = Math.max(opts.since ?? 0, now - measured.windowHours * 3_600_000);
  const have = new Set(measured.sources.map((s) => s.source.toLowerCase()));
  const extra = configured
    .filter((c) => !have.has(String(c.name).toLowerCase()))
    .map((c) => judgeConfiguredSource(c, now))
    .filter((s): s is SourceStatus => s !== null && new Date(s.lastSeen).getTime() >= floor);
  const rank: Record<SourceVerdict, number> = { all_dropped: 0, not_recognised: 1, quiet: 2, working: 3 };
  const sources = [...measured.sources, ...extra].sort((a, b) => rank[a.verdict] - rank[b.verdict] || b.received - a.received);
  return { sources, windowHours: measured.windowHours };
}

export interface TryLineResult {
  parser: string;
  /** False when only a catch-all claimed it: stored as text, fields unread. */
  recognised: boolean;
  level: string; category: string; message: string;
  /** What ExSIEM read out of the line — only the fields it actually filled. */
  fields: { name: string; value: string }[];
  /** Whether an enabled detection rule would look at this event at all. */
  ruleInterest: "none" | "candidate" | "match";
  summary: string;
}

export const TRY_LINE_MAX = 16_384;

/** Parse one line exactly as ingest would, and say what came out. Stores nothing, counts nothing. */
export function tryLine(line: string, tenantId: string): TryLineResult | { error: string } {
  const raw = String(line ?? "").replace(/\r?\n$/, "");
  if (!raw.trim()) return { error: "Paste one log line." };
  if (raw.length > TRY_LINE_MAX) return { error: `That line is ${raw.length.toLocaleString("en-US")} characters; the limit here is ${TRY_LINE_MAX.toLocaleString("en-US")}.` };
  if (/\n/.test(raw.trim())) return { error: "That is more than one line — paste a single event." };
  const p = parseLogLine(raw, tenantId);
  const parser = String(p.parserUsed ?? "unknown");
  const recognised = !FALLBACK_PARSERS.has(parser) && parser !== "unknown";
  const named: Array<[string, unknown]> = [
    ["source", p.source], ["hostname", p.hostname], ["application", p.application], ["user", p.user], ["action", p.action],
    ["sourceIp", p.sourceIp], ["destinationIp", p.destinationIp], ["port", p.port], ["protocol", p.protocol],
  ];
  const fields = named.filter(([, v]) => v !== undefined && v !== null && String(v) !== "").map(([name, v]) => ({ name, value: String(v).slice(0, 300) }));
  let interest: 0 | 1 | 2 = 0;
  try {
    interest = ruleInterestIn({
      tenantId, source: String(p.source ?? ""), level: String(p.level), category: String(p.category), message: String(p.message ?? ""),
      sourceIp: p.sourceIp, destinationIp: p.destinationIp, user: p.user, action: p.action, application: p.application,
      hostname: p.hostname, protocol: p.protocol, port: p.port, rawPayload: { rawLine: raw },
    }) as 0 | 1 | 2;
  } catch { /* the rule engine is not loaded in this process — report none rather than fail the parse */ }
  const ruleInterest = interest === 2 ? "match" : interest === 1 ? "candidate" : "none";
  const summary = recognised
    ? `ExSIEM reads this as ${parser}: ${fields.length} field${fields.length === 1 ? "" : "s"} filled, level ${p.level}, category ${p.category}.`
    : `No parser recognises this format — it would be stored as text (${parser}), with ${fields.length} field${fields.length === 1 ? "" : "s"} read. A custom parser can teach ExSIEM its fields.`;
  return { parser, recognised, level: String(p.level), category: String(p.category), message: String(p.message ?? "").slice(0, 1_000), fields, ruleInterest, summary };
}
