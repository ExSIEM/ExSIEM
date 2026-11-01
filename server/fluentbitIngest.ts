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

const MAX_MESSAGE_CHARS = 32_768;

const LEVELS: Record<string, IngestableLog["level"]> = {
  emerg: "error", alert: "error", crit: "error", critical: "error", fatal: "error", err: "error", error: "error",
  warn: "warn", warning: "warn",
  notice: "info", info: "info", informational: "info",
  debug: "debug", trace: "debug",
};

function str(v: unknown): string | undefined {
  return typeof v === "string" && v.length > 0 ? v : undefined;
}

function levelFrom(v: unknown): IngestableLog["level"] {
  return (typeof v === "string" && LEVELS[v.toLowerCase()]) || "info";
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

/** The records in a Fluent Bit http-output body, whichever of its three formats produced it. */
export function parseFluentbitBody(body: Buffer | string): Record<string, unknown>[] {
  const text = (Buffer.isBuffer(body) ? body.toString("utf8") : String(body ?? "")).trim();
  if (!text) return [];
  try { return documents(JSON.parse(text)); } catch { /* not one document: json_lines or json_stream */ }
  const lines = text.split(/\r?\n/).filter((l) => l.trim());
  const fromLines: Record<string, unknown>[] = [];
  let everyLineParsed = true;
  for (const line of lines) {
    try { fromLines.push(...documents(JSON.parse(line))); } catch { everyLineParsed = false; break; }
  }
  if (everyLineParsed) return fromLines;
  const fromStream: Record<string, unknown>[] = [];
  for (const piece of text.split(/(?<=\})\s*(?=\{)/)) {
    try { fromStream.push(...documents(JSON.parse(piece))); } catch { return [toRecord(text)]; }
  }
  return fromStream;
}

/** IngestableLog rows for processIngestedLogs, one per record. */
export function fluentbitRecordsToLogs(body: Buffer | string, posterIp?: string): IngestableLog[] {
  return parseFluentbitBody(body).map((rec) => {
    const k8s = rec.kubernetes !== null && typeof rec.kubernetes === "object" ? (rec.kubernetes as Record<string, unknown>) : undefined;
    let message = str(rec.log) ?? str(rec.message) ?? str(rec.msg) ?? "";
    if (!message) {
      try { message = JSON.stringify(rec) ?? ""; } catch { message = `[unserializable fluent bit record: ${Object.keys(rec).slice(0, 20).join(",")}]`; }
    }
    if (message.length > MAX_MESSAGE_CHARS) message = message.slice(0, MAX_MESSAGE_CHARS) + "…[truncated]";
    return {
      timestamp: recordTime(rec),
      source: str(rec.host) ?? str(rec.hostname) ?? str(k8s?.host) ?? "fluentbit",
      level: levelFrom(rec.level ?? rec.severity ?? rec.priority),
      category: str(rec.tag) ?? str(k8s?.container_name) ?? str(rec.source) ?? "fluentbit",
      message,
      rawPayload: rec,
      sourceIp: str(rec.source_ip) ?? str(rec.src_ip) ?? str(rec.client_ip),
      destinationIp: str(rec.dest_ip) ?? str(rec.dst_ip),
      user: str(rec.user) ?? str(rec.username),
      posterIp,
    };
  });
}
