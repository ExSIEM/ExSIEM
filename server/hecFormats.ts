/**
 * Format handling for the universal HTTP/HEC collector — pure functions with
 * no storage/pipeline imports, so every decision the receiver makes about a
 * request body is unit-testable without a database or an Express app.
 *
 * The receiver's contract is "point anything at it and it runs":
 *
 *   · Splunk HEC envelopes — a single {event,...} object, a JSON array of
 *     them, or Splunk's real-world CONCATENATED objects (not valid JSON as a
 *     whole document).
 *   · Bare JSON that is NOT a HEC envelope — e.g. a PAN-OS/Panorama HTTP
 *     server profile posting a JSON payload format, or any appliance webhook.
 *     The whole object IS the event; nothing is rejected for missing `event`.
 *   · Line-oriented text in any vendor format — PAN-OS CSV (TRAFFIC, THREAT,
 *     CONFIG, GLOBALPROTECT, ...), CEF, LEEF, syslog, or plain text. Each
 *     line becomes one event and the parser universe downstream (gateLog →
 *     parseLogLine) identifies the format and extracts the fields.
 *
 * #StumpIndustriesLLC;)
 */

import { extractTimestamp, normalizeLevel } from "./parsers/common";

/** Structural twin of routes.ts' IngestableLog (kept import-free on purpose). */
export interface HttpIngestLog {
  timestamp: Date;
  source: string;
  level: "error" | "warn" | "info" | "debug";
  category: string;
  message: string;
  rawPayload: any;
  /** The record's own source address, read from the event; never the poster's. */
  sourceIp?: string;
  /** The HTTP poster's address: a fallback the pipeline applies last (Ingest D4). */
  posterIp?: string;
}

// ── Body classification ──────────────────────────────────────────────────────

/**
 * Decide the ingestion lane for a request body. A body whose first
 * non-whitespace byte opens a JSON value is the JSON lane (HEC envelopes and
 * bare objects both live there, including NDJSON — the scanner walks
 * concatenated objects). Everything else is the line lane: one event per
 * non-empty line, format detected downstream. A JSON-looking body that yields
 * NO parseable values falls back to the line lane so a malformed batch is
 * ingested as text instead of dropped.
 */
export function classifyBody(raw: string): { kind: "json"; events: any[] } | { kind: "lines"; lines: string[] } {
  const s = raw.trim();
  if (s.startsWith("{") || s.startsWith("[")) {
    const events = parseHecEventBody(s);
    if (events.length > 0) return { kind: "json", events };
  }
  return { kind: "lines", lines: s.split(/\r?\n/).filter((l) => l.trim()) };
}

/**
 * Parse a HEC /event body into an array of raw event values.
 *
 * Splunk accepts MULTIPLE JSON objects concatenated (whitespace/newline
 * separated) in one request — NOT a JSON array — so JSON.parse on the whole
 * body fails for the common multi-event case. Scan for top-level JSON values.
 */
export function parseHecEventBody(raw: string): any[] {
  const s = raw.trim();
  if (!s) return [];
  // Fast path: a single value or a JSON array.
  try {
    const one = JSON.parse(s);
    return Array.isArray(one) ? one : [one];
  } catch { /* multi-object stream — scan below */ }

  const out: any[] = [];
  let depth = 0, start = -1, inStr = false, esc = false;
  for (let i = 0; i < s.length; i++) {
    const ch = s[i];
    if (inStr) {
      if (esc) esc = false;
      else if (ch === "\\") esc = true;
      else if (ch === '"') inStr = false;
      continue;
    }
    if (ch === '"') { inStr = true; continue; }
    if (ch === "{") { if (depth === 0) start = i; depth++; }
    else if (ch === "}") {
      depth--;
      if (depth === 0 && start >= 0) {
        try { out.push(JSON.parse(s.slice(start, i + 1))); } catch { /* skip malformed object */ }
        start = -1;
      }
    }
  }
  return out;
}

// ── Field coercion ───────────────────────────────────────────────────────────

/** HEC `time` is epoch seconds (may be fractional / ms). Normalize to a Date. */
export function hecTime(v: any): Date {
  if (v == null || v === "") return new Date();
  const n = typeof v === "number" ? v : parseFloat(String(v));
  if (!isFinite(n)) { const d = new Date(v); return isNaN(d.getTime()) ? new Date() : d; }
  // Heuristic: >1e12 is already ms, otherwise seconds. Splunk documents seconds.
  const ms = n > 1e12 ? n : n * 1000;
  const d = new Date(ms);
  return isNaN(d.getTime()) ? new Date() : d;
}

/**
 * ONE level vocabulary (see beatsReceiver.levelFrom): this table lacked `crit`,
 * so a HEC event whose severity was Splunk's own abbreviation was stored as
 * info. It delegates to the parsers' normalizeLevel now, as every ingest path
 * does; tests/every-ingest-path-grades-a-level-the-same.test.ts holds it there.
 */
export function levelFrom(v: unknown): "error" | "warn" | "info" | "debug" {
  return normalizeLevel(v);
}

// Time keys appliances actually use, in rough order of specificity. PAN-OS
// JSON payloads carry receive_time/generated_time ("2026/08/18 09:12:44");
// most webhooks use one of the first four.
const _JSON_TIME_KEYS = [
  "time", "timestamp", "@timestamp", "eventTime", "event_time", "eventtime",
  "receive_time", "generated_time", "TimeGenerated", "creationTime", "date",
];

/** Best-effort event time for a bare JSON object (not a HEC envelope). */
export function jsonEventTime(obj: any): Date {
  for (const k of _JSON_TIME_KEYS) {
    const v = obj?.[k];
    if (v == null || v === "") continue;
    if (typeof v === "number") return hecTime(v);
    const s = String(v);
    // Epoch-in-a-string goes through the width heuristic, not Date().
    if (/^\d{10}(?:\.\d+)?$/.test(s) || /^\d{13}$/.test(s)) return hecTime(s);
    const d = new Date(s);
    if (!isNaN(d.getTime())) return d;
  }
  return new Date();
}

// ── Event materialization ────────────────────────────────────────────────────

const _IP_RE = /^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/;

function _firstIpish(...vals: any[]): string | undefined {
  for (const v of vals) if (typeof v === "string" && _IP_RE.test(v)) return v;
  return undefined;
}

/**
 * Turn one JSON value from the request body into an ingestable log.
 *
 * A HEC envelope ({event, time, host, sourcetype, fields}) keeps its Splunk
 * semantics. ANY OTHER object is treated as the event itself — the receiver
 * used to answer 400 "Invalid data format" for those, which is precisely the
 * response a Panorama HTTP server profile or a generic appliance webhook got
 * for a perfectly good record. Scalars become plain-text events.
 */
export function eventToLog(ev: any, reqIp: string | undefined): HttpIngestLog | null {
  if (ev == null) return null;

  // Scalar body entry ("just a string" / number) — a plain text event.
  if (typeof ev !== "object") {
    const message = String(ev);
    if (!message.trim()) return null;
    const sniff = sniffLineSource(message);
    return {
      timestamp: lineEventTime(message), source: sniff.source, level: "info",
      category: sniff.category, message, rawPayload: { raw: ev }, posterIp: reqIp,
    };
  }

  const e = ev.event;
  if (e === undefined) {
    // Bare JSON object — the object IS the event. The gate's JSON parsers
    // (PAN-OS, CEF-in-JSON, vendor webhooks, ...) re-identify it from the
    // serialized message downstream.
    let message: string;
    try { message = JSON.stringify(ev); } catch { return null; }
    return {
      timestamp: jsonEventTime(ev),
      source: String(ev.sourcetype ?? ev.source ?? ev.host ?? "http-json"),
      level: levelFrom(ev.level ?? ev.severity),
      category: String(ev.sourcetype ?? "http"),
      message,
      rawPayload: ev,
      sourceIp: _firstIpish(ev.src_ip, ev.sourceIp, ev.client_ip, ev.src),
      posterIp: reqIp,
    };
  }

  // HEC envelope. `event` may be a string or an object.
  let message: string;
  if (typeof e === "string") message = e;
  else if (e != null) { try { message = JSON.stringify(e); } catch { message = String(e); } }
  else return null; // {"event": null} — explicitly empty

  const fields = (ev.fields && typeof ev.fields === "object") ? ev.fields : {};
  const eObj = (e && typeof e === "object") ? e : {};
  return {
    timestamp: hecTime(ev.time),
    source: String(ev.sourcetype ?? ev.source ?? ev.host ?? "splunk-hec"),
    level: levelFrom((eObj as any).level ?? (eObj as any).severity ?? fields.level ?? ev.level),
    category: String(ev.sourcetype ?? "hec"),
    message,
    rawPayload: ev,
    sourceIp: _firstIpish((eObj as any).src_ip, fields.src_ip, ev.host),
    posterIp: reqIp,
  };
}

// ── Line lane ────────────────────────────────────────────────────────────────

// PAN-OS CSV record marker — the full type vocabulary, so a GLOBALPROTECT or
// USERID line is labeled `paloalto` even though a different parser in the
// universe extracts it. This is a LABELING sniff only: the gate's parser chain
// makes the real extraction decisions.
const _PAN_CSV_RE = /,(?:TRAFFIC|THREAT|SYSTEM|CONFIG|GLOBALPROTECT|USERID|HIP-?MATCH|DECRYPTION|TUNNEL|AUTH(?:ENTICATION)?|CORRELATION|IPTAG|GTP|SCTP),/;

/**
 * Cheap per-line origin sniff for the line lane, so `source` — a groupBy
 * dimension and the per-source parser-health key — reflects the wire format
 * instead of every unlabeled HTTP line landing in one "splunk-hec-raw"
 * bucket. Labels only; extraction stays with the parser universe.
 */
export function sniffLineSource(line: string): { source: string; category: string } {
  if (_PAN_CSV_RE.test(line)) return { source: "paloalto", category: "firewall" };
  if (line.includes("CEF:")) return { source: "cef", category: "security" };
  if (line.includes("LEEF:")) return { source: "leef", category: "security" };
  if (/^\s*<\d{1,3}>/.test(line)) return { source: "syslog", category: "syslog" };
  if (/^\s*\{/.test(line)) return { source: "http-json", category: "http" };
  return { source: "http-raw", category: "http" };
}

/**
 * Event time for a raw text line. extractTimestamp covers ISO, RFC-3164 (with
 * or without PRI/year), Fortinet split date/time and bare epochs; PAN-OS's
 * "YYYY/MM/DD HH:MM:SS" is the one high-volume shape it does not know, so
 * that is read here first (confined to the line head — a date deep in a
 * message body is not the event time).
 */
export function lineEventTime(line: string): Date {
  const pan = line.slice(0, 64).match(/\b(\d{4})\/(\d{2})\/(\d{2})[ T](\d{2}):(\d{2}):(\d{2})\b/);
  if (pan) {
    // Local-time semantics, matching parsePaloAlto's own new Date("Y/M/D H:M:S").
    const d = new Date(`${pan[1]}/${pan[2]}/${pan[3]} ${pan[4]}:${pan[5]}:${pan[6]}`);
    if (!isNaN(d.getTime())) return d;
  }
  const d = new Date(extractTimestamp(line));
  return isNaN(d.getTime()) ? new Date() : d;
}

/**
 * One raw line → one ingestable log. Explicit query params (Splunk's /raw
 * convention: ?sourcetype=&source=&host=&time=) win over the sniff.
 */
export function rawLineToLog(
  line: string,
  q: Record<string, unknown>,
  reqIp: string | undefined,
): HttpIngestLog {
  const sniff = sniffLineSource(line);
  const declared = (q.sourcetype ?? q.source) as string | undefined;
  return {
    timestamp: q.time ? hecTime(q.time) : lineEventTime(line),
    source: declared ? String(declared) : sniff.source,
    level: "info",
    category: q.sourcetype ? String(q.sourcetype) : sniff.category,
    message: line,
    rawPayload: { raw: line, ...(q.host ? { host: String(q.host) } : {}) },
    posterIp: reqIp,
  };
}

// ── Credential extraction ────────────────────────────────────────────────────

/**
 * Pull the presented token from wherever the shipper can put one:
 *   · `Authorization: Splunk <token>` — Splunk's own convention
 *   · `Authorization: Bearer <token>`
 *   · `Authorization: Basic <base64>` — token as the password (any username);
 *     some appliances can only speak Basic
 *   · `X-Api-Key: <token>` — ExSIEM's native machine-ingest header
 *   · `?token=<token>` — last resort for devices that cannot set headers at
 *     all; documented with the caveat that query strings can land in access
 *     logs, so prefer a header when the sender supports one
 */
export function extractHecToken(
  headers: Record<string, unknown>,
  query: Record<string, unknown>,
): string | undefined {
  const auth = String(headers["authorization"] ?? "").trim();
  const m = /^(?:Splunk|Bearer)\s+(.+)$/i.exec(auth);
  if (m?.[1]?.trim()) return m[1].trim();
  const basic = /^Basic\s+(.+)$/i.exec(auth);
  if (basic) {
    try {
      const decoded = Buffer.from(basic[1], "base64").toString("utf8");
      const idx = decoded.indexOf(":");
      const tok = (idx >= 0 ? decoded.slice(idx + 1) : decoded).trim();
      if (tok) return tok;
    } catch { /* not base64 — fall through */ }
  }
  const apiKey = headers["x-api-key"];
  if (typeof apiKey === "string" && apiKey.trim()) return apiKey.trim();
  const qTok = query["token"];
  if (typeof qTok === "string" && qTok.trim()) return qTok.trim();
  return undefined;
}
