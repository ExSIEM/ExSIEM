/**
 * The row a pushed JSON record becomes — the direct-ingest routes' contract.
 *
 * WHY THIS IS ITS OWN MODULE. The two push endpoints in
 * server/routes/productionSiem.ts (the webhook receiver and
 * /api/siem/log-sources/:id/ingest) each assembled their security_logs row
 * inline, and each applied its own raw-object fallbacks AFTER the normalizer
 * had run. The 2.1355.0 ExNorm retest showed what that buys: the model had
 * just been corrected so that `host.ip` is the asset's own address, and the
 * route's `?? obj.host?.ip` fallback put it straight back into the typed
 * source_ip column (XNR-001); `obj.host?.name` was read without a type check,
 * so a nested host object became the literal source "[object Object]"
 * (XNR-003). A gate that imports the normalizer could not see any of it,
 * because the defect lived in the route.
 *
 * So the assembly is one pure function the gate executes directly, and the
 * rules are stated here once:
 *
 *   - The typed network columns come from the normalizer, which reads the
 *     ExNorm model. The only fallbacks are the exact legacy flat spellings
 *     this route has always accepted, and only as SCALARS. Nothing is ever
 *     derived from host.*: an asset's address is not a connection's peer.
 *   - Every column that takes text is filled by scalarText(), which refuses
 *     objects and arrays. A nested object is never stringified.
 *   - A numeric timestamp between 1e9 and 1e12 is epoch SECONDS; the Date
 *     constructor would read it as milliseconds and file the event in 1970,
 *     past every retention cutoff.
 *
 * tests/exnorm-model.test.ts (section 8) runs this over the retest's own
 * payloads and over the source of productionSiem.ts, so the route cannot grow
 * a fallback of its own again without the gate noticing.
 */
import { isIP } from "node:net";
import type { NormalizedLogResult } from "../logNormalizer";
import { normalizeLevel } from "../parsers/common";

/** Past this many characters a message is cut and says so; a 64 KB row is a blob, not a line. */
export const MAX_PUSHED_MESSAGE_LEN = 65536;

export type PushedLevel = "error" | "warn" | "info" | "debug";

/**
 * The security_logs level enum, from any spelling either push route ever
 * accepted — and it is the parsers' vocabulary (parsers/common normalizeLevel),
 * not a table of its own. It was the seventh table grading a vendor's word:
 * `high` was info here, error on the batch route's own table and warn on every
 * parser. tests/every-ingest-path-grades-a-level-the-same.test.ts holds it.
 */
export function normalizePushedLevel(v: unknown): PushedLevel {
  return normalizeLevel(v);
}

/** A string or a finite number, trimmed. Never an object, an array, a boolean or an empty string. */
export function scalarText(v: unknown): string | undefined {
  if (typeof v === "number") return Number.isFinite(v) ? String(v) : undefined;
  if (typeof v !== "string") return undefined;
  const s = v.trim();
  return s === "" ? undefined : s;
}

/** The event time, or `now` when the record carries none the Date constructor can read. */
export function pushedTimestamp(raw: unknown, now: Date): Date {
  if (raw === null || raw === undefined || raw === "") return now;
  let input: unknown = raw;
  const n = typeof raw === "number" ? raw : Number(raw);
  if (Number.isFinite(n) && n > 1e9 && n < 1e12) input = n * 1000; // epoch seconds → ms
  const d = new Date(input as string | number);
  return isNaN(d.getTime()) ? now : d;
}

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return v !== null && typeof v === "object" && !Array.isArray(v);
}

/**
 * XN103-001 (ExNorm Live Retest, 2026-10-03) — the generic JSON ingest route
 * (POST /api/logs/ingest) built its row's normalizedPayload from `pushedLogRow`
 * (the ExNorm tree: host, process, url, …), then LATER replaced it wholesale
 * with the gate's own re-parse of the message (`normalizedPayload:
 * gate.normalizedPayload`), discarding every ExNorm leaf the structured JSON
 * carried. A live event kept its typed source_ip column but stored empty
 * host/process/url fields and was invisible to `logs | where host.name = …`,
 * while the identical shape sent through the per-source and webhook routes
 * (which never overwrite the ExNorm tree) stayed searchable.
 *
 * Merge, don't replace — and recursively: a shallow `{...gate, ...exnorm}` (or
 * the reverse) still loses data the moment both sides set the SAME nested
 * family (e.g. `host`) with different leaves, because one object replaces the
 * other outright instead of combining their fields.
 *
 * Precedence: every ExNorm leaf is retained. The gate's parse of the message
 * fills in only what the structured payload left empty — a value ExNorm never
 * carried (text-only extraction, IOCs pulled from an unstructured message) —
 * never the reverse, since the whole point of sending structured JSON is that
 * it is the more authoritative source for the fields it actually sets.
 */
export function mergeNormalizedPayload(parserPayload: unknown, exnormPayload: unknown): Record<string, unknown> {
  if (!isPlainObject(exnormPayload)) return isPlainObject(parserPayload) ? parserPayload : {};
  if (!isPlainObject(parserPayload)) return exnormPayload;
  const out: Record<string, unknown> = { ...parserPayload };
  for (const key of Object.keys(exnormPayload)) {
    const ev = exnormPayload[key];
    if (ev === undefined) continue;
    const pv = out[key];
    out[key] = isPlainObject(pv) && isPlainObject(ev) ? mergeNormalizedPayload(pv, ev) : ev;
  }
  return out;
}

/**
 * EXSIEM-104-001 (2.1359.0 differential retest, High) — mergeNormalizedPayload
 * fixed the normalized-payload TREE, but the generic ingest route separately
 * assigned the typed, indexed `source_ip`/`destination_ip` columns from the
 * gate's text re-parse of the message, falling back to the structured value
 * only when the parser found none. A conflicting IP incidentally present in
 * the free-text message therefore silently overrode a valid, authoritative
 * structured IP in the one column ExQL's `sourceIp`/`destinationIp` filters
 * actually read — an analyst searching the authoritative IP got zero rows
 * while the incidental text IP returned the event.
 *
 * Structured wins whenever it is present and a well-formed IP; the parser
 * fills in only what the structured payload left absent or malformed — never
 * the reverse, since sending structured JSON is what makes a field
 * authoritative in the first place. Unlike mergeNormalizedPayload, this never
 * trusts an invalid structured value just because it is present: an adapter
 * that puts garbage in `source.ip` must not silently blank the column when
 * the parser found a real address in the text.
 */
export function preferStructuredIp(structuredIp: string | undefined, parsedIp: string | undefined): string | undefined {
  return structuredIp !== undefined && isIP(structuredIp) !== 0 ? structuredIp : parsedIp;
}

export interface PushedLogRow {
  message: string;
  level: PushedLevel;
  source: string;
  category: string;
  timestamp: Date;
  sourceIp?: string;
  destinationIp?: string;
  port?: number;
  protocol?: string;
  action?: string;
  user?: string;
  threatScore?: number;
  iocs?: string[];
  rawPayload: Record<string, unknown>;
  normalizedPayload: NormalizedLogResult["normalizedPayload"];
}

/**
 * The row for one pushed record. `obj` is the record as received; `norm` is
 * the normalizer's reading of it; `sourceName` is the configured source's own
 * name, used when the record names no product; `defaultCategory` is the
 * route's own when the record names none (the push routes' is `ingested`, the
 * batch route's `general`).
 */
export function pushedLogRow(
  obj: Record<string, unknown>,
  norm: NormalizedLogResult,
  opts: { now: Date; sourceName: string; defaultCategory?: string },
): PushedLogRow {
  const log = obj.log as Record<string, unknown> | undefined;
  const host = obj.host as Record<string, unknown> | undefined;
  let message = scalarText(obj.message) ?? scalarText(obj.msg) ?? scalarText(log?.message) ?? JSON.stringify(obj);
  if (message.length > MAX_PUSHED_MESSAGE_LEN) {
    message = message.slice(0, MAX_PUSHED_MESSAGE_LEN) + ` …[truncated ${message.length - MAX_PUSHED_MESSAGE_LEN} chars]`;
  }
  return {
    message,
    level: normalizePushedLevel(obj.level ?? obj.severity ?? log?.level ?? obj["log.level"]),
    source: scalarText(obj.source) ?? scalarText(host?.name) ?? scalarText(obj.hostname) ?? opts.sourceName,
    category: scalarText(obj.category) ?? scalarText(obj.type) ?? scalarText(log?.logger) ?? opts.defaultCategory ?? "ingested",
    timestamp: pushedTimestamp(obj.timestamp ?? obj["@timestamp"], opts.now),
    // The normalizer first; then the legacy flat spellings, as scalars only.
    // Never host.ip (XNR-001).
    sourceIp: norm.sourceIp ?? scalarText(obj.sourceIp) ?? scalarText(obj.source_ip),
    destinationIp: norm.destinationIp ?? scalarText(obj.destinationIp) ?? scalarText(obj.destination_ip)
      ?? scalarText(obj.destIp) ?? scalarText(obj.dest_ip),
    port: norm.port,
    protocol: norm.protocol,
    action: norm.action,
    user: norm.user,
    threatScore: norm.threatScore,
    iocs: norm.iocs && norm.iocs.length > 0 ? norm.iocs : undefined,
    rawPayload: norm.rawPayload,
    normalizedPayload: norm.normalizedPayload,
  };
}

/** The parts of a gate verdict the merge reads; logGate's GateResult satisfies it. */
export interface GateVerdictLike {
  level: string;
  category: string;
  message: string;
  parsedFields: {
    sourceIp?: string; destinationIp?: string; user?: string; action?: string;
    protocol?: string; port?: number; iocs?: string[];
  };
  normalizedPayload?: Record<string, unknown>;
}

/** The typed fields of a structured record's row, as pushedLogRow or a route's own entry type carries them. */
export interface StructuredRowLike {
  sourceIp?: string; destinationIp?: string; user?: string; action?: string;
  port?: number; protocol?: string; iocs?: string[]; normalizedPayload?: unknown;
}

export interface GatedPushedRow {
  level: string;
  category: string;
  message: string;
  sourceIp?: string;
  destinationIp?: string;
  user?: string;
  action?: string;
  port?: number;
  protocol?: string;
  iocs?: string[];
  normalizedPayload: Record<string, unknown>;
}

/**
 * One merge of a structured record's row with the gate's parse of its text,
 * shared by the generic route (POST /api/logs/ingest) and the batch route
 * (POST /api/logs/ingest/batch) — Ingest D2 in docs/EXNORM.md. The batch
 * route had a merge of its own: three spellings of the source address read by
 * hand, the parser's address winning over the record's, and no document from
 * the record at all, so a shipper's source.port, user.name or host.name was
 * lost unless the text parser happened to re-extract it from the message.
 *
 *   - level, category and message are the gate's (its parse may have stripped
 *     a header; a tenant rule may have re-levelled the line).
 *   - The record's own typed value wins; the parser fills what the record
 *     left empty. For the two addresses that is preferStructuredIp, which
 *     also refuses a malformed structured value (EXSIEM-104-001).
 *   - IOCs are the union, the parser's first, each once.
 *   - The two documents merge leaf by leaf, the record's leaves retained
 *     (mergeNormalizedPayload, XN103-001).
 */
export function gatedPushedRow(row: StructuredRowLike, gate: GateVerdictLike): GatedPushedRow {
  const iocs = [...(gate.parsedFields.iocs ?? []), ...(row.iocs ?? [])].filter((v, i, a) => a.indexOf(v) === i);
  return {
    level: gate.level,
    category: gate.category,
    message: gate.message,
    sourceIp: preferStructuredIp(row.sourceIp, gate.parsedFields.sourceIp),
    destinationIp: preferStructuredIp(row.destinationIp, gate.parsedFields.destinationIp),
    user: row.user ?? gate.parsedFields.user,
    action: row.action ?? gate.parsedFields.action,
    port: row.port ?? gate.parsedFields.port,
    protocol: row.protocol ?? gate.parsedFields.protocol,
    iocs: iocs.length > 0 ? iocs : undefined,
    normalizedPayload: mergeNormalizedPayload(gate.normalizedPayload, row.normalizedPayload),
  };
}
