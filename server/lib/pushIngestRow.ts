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
import { endpointIp } from "./ipAddress";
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
  // Both sides are validated (audit 110 ING-07): the parser's fallback used to
  // be trusted as-is, so a parser that let `1::2::3` or a CIDR through stored it
  // in the endpoint column and, via withSelectedAddresses, in the document.
  return endpointIp(structuredIp) ?? endpointIp(parsedIp);
}

/**
 * EXSIEM-109-007 (2.1399.0 release assessment, High) — preferStructuredIp kept
 * a malformed structured address out of the COLUMN, but the document was built
 * from the record as received: columnsDocument copied the receiver's address
 * whatever it held, a pushed record's ExNorm document carried it too, and both
 * win the leaf-by-leaf merge over the parser's leaf. So a Beats document whose
 * source.ip was "999.999.999.999", an OTLP record whose server.address was a
 * host name, or a pushed record with a garbage src_ip stored the parser's valid
 * address in source_ip / destination_ip and the garbage in the document's
 * source.ip / destination.ip — a column predicate and a document predicate
 * disagreed about one event.
 *
 * So the document's two address leaves are the addresses the columns
 * selected: set to the selected address when there is one, and a leaf that is
 * not an address at all is dropped when there is none. The record's own text
 * is still in rawPayload. Returns a new object; the inputs are not mutated (a
 * merge may hand back the gate's own document).
 */
export function withSelectedAddresses(
  doc: Record<string, unknown>, sourceIp: string | undefined, destinationIp: string | undefined,
): Record<string, unknown> {
  let out = doc;
  for (const [family, selected] of [["source", sourceIp], ["destination", destinationIp]] as const) {
    const fam = out[family];
    const leaf = isPlainObject(fam) ? fam.ip : undefined;
    if (selected !== undefined) {
      if (leaf !== selected) out = { ...out, [family]: { ...(isPlainObject(fam) ? fam : {}), ip: selected } };
    } else if (leaf !== undefined && endpointIp(leaf) === undefined) {
      const { ip: _malformed, ...rest } = fam as Record<string, unknown>;
      out = { ...out };
      if (Object.keys(rest).length > 0) out[family] = rest;
      else delete out[family];
    }
  }
  return out;
}

/**
 * The normalizer's own classification (ECS `event.category`, first value) for
 * a record that names no category of its own. Without it every structured
 * record on the push routes stored the route's placeholder (`ingested`) in
 * the category column, while the same event parsed from a syslog line stored
 * `authentication` — so a rule keyed on the column (the shipped
 * `Brute Force - 5 Failed Logins in 5 Minutes` reads `category contains auth`)
 * could never count a JSON-shipped Windows 4625 (EXSIEM-110-R04). The record's
 * own category, type or logger still wins.
 */
function normalizedEventCategory(norm: NormalizedLogResult): string | undefined {
  const ev = (norm?.normalizedPayload as Record<string, unknown> | undefined)?.event as Record<string, unknown> | undefined;
  const c = ev?.category;
  const first = Array.isArray(c) ? c.find((v) => typeof v === "string" && v.trim() !== "") : c;
  return typeof first === "string" && first.trim() !== "" ? first.trim() : undefined;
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
    category: scalarText(obj.category) ?? scalarText(obj.type) ?? scalarText(log?.logger)
      ?? normalizedEventCategory(norm) ?? opts.defaultCategory ?? "ingested",
    timestamp: pushedTimestamp(obj.timestamp ?? obj["@timestamp"], opts.now),
    // The normalizer first; then the legacy flat spellings, as scalars only.
    // Never host.ip (XNR-001).
    // Addresses only (audit 110 ING-08): a legacy spelling holding `not-an-ip`
    // was stored in the typed column of the direct push and webhook rows.
    sourceIp: endpointIp(norm.sourceIp) ?? endpointIp(obj.sourceIp) ?? endpointIp(obj.source_ip),
    destinationIp: endpointIp(norm.destinationIp) ?? endpointIp(obj.destinationIp) ?? endpointIp(obj.destination_ip)
      ?? endpointIp(obj.destIp) ?? endpointIp(obj.dest_ip),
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
 *     (mergeNormalizedPayload, XN103-001) — except the two address leaves,
 *     which hold what the address columns selected (withSelectedAddresses,
 *     EXSIEM-109-007), so a malformed structured address that lost its column
 *     does not keep its document leaf.
 */
export function gatedPushedRow(row: StructuredRowLike, gate: GateVerdictLike): GatedPushedRow {
  const iocs = [...(gate.parsedFields.iocs ?? []), ...(row.iocs ?? [])].filter((v, i, a) => a.indexOf(v) === i);
  const out: GatedPushedRow = {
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
  return { ...out, normalizedPayload: withSelectedAddresses(out.normalizedPayload, out.sourceIp, out.destinationIp) };
}

/**
 * The document a record's typed fields imply — `source.ip` for its source
 * address, `destination.port` for its port (the column is the destination
 * port whenever one is known), and so on — so a receiver that fills columns
 * but builds no document (Beats, HEC, OTLP, the pollers) still stores a
 * document a long-range predicate can find the row by. Only present fields;
 * never the sender's address.
 */
export function columnsDocument(row: StructuredRowLike): Record<string, unknown> {
  const doc: Record<string, unknown> = {};
  if (row.sourceIp) doc.source = { ip: row.sourceIp };
  if (row.destinationIp || row.port !== undefined) {
    doc.destination = { ...(row.destinationIp ? { ip: row.destinationIp } : {}), ...(row.port !== undefined ? { port: row.port } : {}) };
  }
  if (row.user) doc.user = { name: row.user };
  if (row.action) doc.event = { action: row.action };
  if (row.protocol) doc.network = { protocol: row.protocol };
  return doc;
}

/** What a receiver's row carries beyond the structured fields: the sender's own address, and an agent-relayed syslog line's canonical header parse. */
export interface ReceivedRowLike extends StructuredRowLike {
  /** The shipper's TCP peer, the HTTP poster, the OTLP exporter: a fallback only (D6). */
  posterIp?: string;
  /** The canonical parse of an agent-relayed syslog line (F-003). */
  syslog?: { category: string; protocol: string } | null;
}

/**
 * The typed columns of a received row — Ingest D4 in docs/EXNORM.md, the merge
 * processIngestedLogs runs for Beats, HEC, OTLP, the agent, the OCSF importer,
 * file_watch and the pollers. It used to be the gate's own (`gate.parsedFields.x
 * ?? log.x`), so a conflicting address in a record's text replaced the address
 * the record carried, and three receivers' sender-address fallbacks sat in
 * `sourceIp` where the flip would have promoted them to structured sources.
 *
 *   - gatedPushedRow: the record's value wins, the parser fills what it left
 *     empty, the documents merge leaf by leaf — and the record's typed fields
 *     are in the document too (columnsDocument), beneath any document the
 *     receiver built.
 *   - The sender's address is a fallback behind the record's and the
 *     parser's, never a structured source (D6).
 *   - An agent-relayed syslog line keeps its canonical category and listener
 *     protocol over the gate's re-derivation (F-003), unless the record itself
 *     states a protocol.
 *   - The document's address leaves are the record's or the parser's address
 *     the columns selected (withSelectedAddresses, EXSIEM-109-007) — never the
 *     sender's fallback, which stays a column-only value (D6).
 */
export function receivedRowColumns(log: ReceivedRowLike, gate: GateVerdictLike): GatedPushedRow {
  const gated = gatedPushedRow(log, gate);
  const sc = log.syslog ?? undefined;
  const row: GatedPushedRow = {
    ...gated,
    category: sc?.category ?? gated.category,
    protocol: log.protocol ?? sc?.protocol ?? gate.parsedFields.protocol,
    sourceIp: gated.sourceIp ?? log.posterIp,
    normalizedPayload: mergeNormalizedPayload(gate.normalizedPayload, mergeNormalizedPayload(columnsDocument(log), log.normalizedPayload)),
  };
  return { ...row, normalizedPayload: withSelectedAddresses(row.normalizedPayload, gated.sourceIp, gated.destinationIp) };
}

/**
 * The records of a JSON ingest body: a bare array, a single record, or the
 * `{ logs: [...] }` / `{ events: [...] }` / `{ records: [...] }` envelope that
 * ExSIEM's own agent endpoint and most shippers use. Until 2026-11-01 the
 * envelope was ONE record whose message was the whole body as text: the
 * kv-generic parser claimed it, scored it 0, and the gate dropped it as noise
 * while the route answered 200 (accepted 0, policyDropped 1), so a mis-shaped
 * sender saw "working" and nothing ever landed. An object whose `logs` is not
 * an array is still one record — a log about log rotation is not an envelope.
 */
export const ENVELOPE_KEYS = ["logs", "events", "records"] as const;
export function ingestItems(body: unknown): unknown[] {
  if (Array.isArray(body)) return body;
  if (body !== null && typeof body === "object") {
    for (const key of ENVELOPE_KEYS) {
      const inner = (body as Record<string, unknown>)[key];
      if (Array.isArray(inner)) return inner;
    }
  }
  return [body];
}
