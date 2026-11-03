/**
 * Fluent Bit → security events.
 *
 * `POST /api/fluentbit/logs/:agentId` is advertised beside Beats and the generic
 * HTTP route as a forwarder target, and until 2026-11-01 it stored the body as
 * an uploaded file for the AI / rule file analysis and did nothing else: not one
 * record a Fluent Bit `http` output sent became a searchable security log (the
 * 2026-11-01 system-wide check posted a useradd line with a marker, got 201
 * "processed successfully", and never found it). This module turns the body into
 * IngestableLog rows for processIngestedLogs — the same gate → writer path Beats
 * and the generic route use — so a Fluent Bit forwarder behaves like every other
 * collector.
 *
 * Body shapes the Fluent Bit http output produces (out_http `format`):
 *   json         — a JSON array of records                 [{…}, {…}]
 *   json_stream  — records concatenated                    {…}{…}
 *   json_lines   — one record per line (NDJSON)            {…}\n{…}
 * `json_date_key` (default "date") carries the record time as epoch seconds
 * (a float) or, with `json_date_format iso8601`, a string. Tail-input records
 * carry the line in `log`; other inputs use `message` or `msg`.
 *
 * #StumpIndustriesLLC;)
 */
import type { IngestableLog } from "./routes";
import { normalizeLevel } from "./parsers/common";
import { scanConcatenatedJson } from "./lib/jsonStream";
import { structuredRecordFields } from "./lib/structuredRecord";
import { endpointIp } from "./lib/ipAddress";

const MAX_MESSAGE_CHARS = 32_768;

/**
 * Records per request — the cap every sibling receiver applies (agent, HEC,
 * OTLP, the generic route: 10 000). This decoder had none: a 270 KB body of
 * 10 001 tiny records was materialised and normalised whole (audit 110 ING-11).
 */
export const MAX_FLUENTBIT_RECORDS_PER_REQUEST = 10_000;

/** Thrown by the decoder, before materialising records, when a body carries more than the cap. */
export class FluentbitRecordBudgetError extends Error {
  constructor(public readonly limit: number, public readonly seen: string) {
    super(`Too many Fluent Bit records (${seen}); cap is ${limit} per request. Lower the http output's batch size.`);
    this.name = "FluentbitRecordBudgetError";
  }
}

function str(v: unknown): string | undefined {
  return typeof v === "string" && v.length > 0 ? v : undefined;
}

/**
 * The ONE level vocabulary (parsers/common normalizeLevel) — audit 110 ING-14.
 * This module carried a table of its own that graded syslog's `notice` as info
 * where every parser and every other receiver grade it warn.
 */
function levelFrom(v: unknown): IngestableLog["level"] {
  return normalizeLevel(v);
}

/** Epoch seconds (Fluent Bit's default `date`), epoch milliseconds, or an ISO string; never an Invalid Date. */
function recordTime(rec: Record<string, unknown>): Date {
  const raw = rec.date ?? rec["@timestamp"] ?? rec.timestamp ?? rec.time;
  let d: Date | undefined;
  if (typeof raw === "number" && Number.isFinite(raw)) d = new Date(raw < 1e11 ? raw * 1000 : raw);
  else if (typeof raw === "string" && raw.trim()) {
    const n = Number(raw);
    d = Number.isFinite(n) ? new Date(n < 1e11 ? n * 1000 : n) : new Date(raw);
  }
  return d && !Number.isNaN(d.getTime()) ? d : new Date();
}

function toRecord(v: unknown): Record<string, unknown> {
  return v !== null && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : { log: String(v) };
}

function documents(v: unknown): Record<string, unknown>[] {
  return Array.isArray(v) ? v.map(toRecord) : [toRecord(v)];
}

/**
 * Top-level element count of a JSON array text, by the same quote-aware lexer
 * idea as lib/jsonStream — run BEFORE JSON.parse so an over-cap `json` body is
 * refused without materialising it. -1 when `text` is not one array.
 */
function topLevelArrayCount(text: string, stopAfter: number): number {
  if (text.charCodeAt(0) !== 0x5b) return -1;
  let depth = 0, inStr = false, esc = false, items = 0, sawValue = false;
  for (let i = 0; i < text.length; i++) {
    const ch = text.charCodeAt(i);
    if (inStr) {
      if (esc) esc = false; else if (ch === 0x5c) esc = true; else if (ch === 0x22) inStr = false;
      continue;
    }
    if (ch === 0x22) { inStr = true; if (depth === 1) sawValue = true; continue; }
    if (ch === 0x7b || ch === 0x5b) { depth++; if (depth === 2) sawValue = true; continue; }
    if (ch === 0x7d || ch === 0x5d) {
      depth--;
      if (depth === 0) return items + (sawValue ? 1 : 0);
      continue;
    }
    if (depth === 1) {
      if (ch === 0x2c /* , */) { items++; if (items >= stopAfter) return items + 1; }
      else if (ch !== 0x20 && ch !== 0x0a && ch !== 0x0d && ch !== 0x09) sawValue = true;
    }
  }
  return -1;
}

/**
 * The records in a Fluent Bit http-output body, whichever of its three formats
 * produced it. Throws FluentbitRecordBudgetError past `maxRecords` — counted
 * before the records are built.
 */
export function parseFluentbitBody(body: Buffer | string, maxRecords = MAX_FLUENTBIT_RECORDS_PER_REQUEST): Record<string, unknown>[] {
  const text = (Buffer.isBuffer(body) ? body.toString("utf8") : String(body ?? "")).trim();
  if (!text) return [];
  const capped = (docs: Record<string, unknown>[]) => {
    if (docs.length > maxRecords) throw new FluentbitRecordBudgetError(maxRecords, String(docs.length));
    return docs;
  };
  // json — one array (or one object).
  const arrayCount = topLevelArrayCount(text, maxRecords);
  if (arrayCount > maxRecords) throw new FluentbitRecordBudgetError(maxRecords, `more than ${maxRecords}`);
  try { return capped(documents(JSON.parse(text))); } catch (e) { if (e instanceof FluentbitRecordBudgetError) throw e; /* not one document: json_lines or json_stream */ }
  // json_lines — one record per line. Counted before any line is parsed.
  const lines = text.split(/\r?\n/).filter((l) => l.trim());
  if (lines.length > maxRecords) throw new FluentbitRecordBudgetError(maxRecords, String(lines.length));
  const fromLines: Record<string, unknown>[] = [];
  let everyLineParsed = true;
  for (const line of lines) {
    try { fromLines.push(...documents(JSON.parse(line))); } catch { everyLineParsed = false; break; }
    if (fromLines.length > maxRecords) throw new FluentbitRecordBudgetError(maxRecords, `more than ${maxRecords}`);
  }
  if (everyLineParsed) return fromLines;
  // json_stream — records back to back. A quote/escape-aware scan (ING-10): the
  // old `}\s*{` regex split inside string values, so `"a }{ b"` broke the body
  // into fragments and the whole request fell back to one raw blob.
  const scanned = scanConcatenatedJson(text, maxRecords);
  if (!scanned.ok && scanned.reason === "too-many") throw new FluentbitRecordBudgetError(maxRecords, `more than ${maxRecords}`);
  if (!scanned.ok) return [toRecord(text)];
  const fromStream: Record<string, unknown>[] = [];
  for (const v of scanned.values) fromStream.push(...documents(v));
  return capped(fromStream);
}

/** IngestableLog rows for processIngestedLogs, one per record. Throws FluentbitRecordBudgetError past the cap. */
export function fluentbitRecordsToLogs(body: Buffer | string, posterIp?: string): IngestableLog[] {
  return parseFluentbitBody(body).map((rec) => {
    const k8s = rec.kubernetes !== null && typeof rec.kubernetes === "object" ? (rec.kubernetes as Record<string, unknown>) : undefined;
    let message = str(rec.log) ?? str(rec.message) ?? str(rec.msg) ?? "";
    if (!message) {
      try { message = JSON.stringify(rec) ?? ""; } catch { message = `[unserializable fluent bit record: ${Object.keys(rec).slice(0, 20).join(",")}]`; }
    }
    if (message.length > MAX_MESSAGE_CHARS) message = message.slice(0, MAX_MESSAGE_CHARS) + "…[truncated]";
    // The record's own structured fields — nested ECS source/destination/
    // process/url included — read by the shared normalizer, so they reach the
    // typed columns and the ExNorm document instead of losing to whatever the
    // log line's text mentions (audit 110 ING-05).
    const sf = structuredRecordFields(rec);
    return {
      timestamp: recordTime(rec),
      source: str(rec.host) ?? str(rec.hostname) ?? str(k8s?.host) ?? "fluentbit",
      level: levelFrom(rec.level ?? rec.severity ?? rec.priority),
      category: str(rec.tag) ?? str(k8s?.container_name) ?? str(rec.source) ?? "fluentbit",
      message,
      rawPayload: rec,
      sourceIp: endpointIp(rec.source_ip) ?? endpointIp(rec.src_ip) ?? endpointIp(rec.client_ip) ?? sf.sourceIp,
      destinationIp: endpointIp(rec.dest_ip) ?? endpointIp(rec.dst_ip) ?? sf.destinationIp,
      user: str(rec.user) ?? str(rec.username) ?? sf.user,
      port: sf.port,
      protocol: sf.protocol,
      action: sf.action,
      normalizedPayload: sf.normalizedPayload,
      posterIp,
    };
  });
}
