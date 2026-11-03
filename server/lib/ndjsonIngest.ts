/**
 * NDJSON bodies for POST /api/logs/ingest — one record per line, with the same
 * two protections a JSON body gets.
 *
 * A JSON body reaches the route already through two passes (server/index.ts):
 * sanitizeBody drops __proto__/constructor/prototype and $-prefixed KEYS from
 * what parsing and normalization see, and a snapshot taken BEFORE that pass —
 * with a literal NUL shown as the text "\u0000" — is what the row stores as
 * rawPayload, so the sender's own evidence keeps every key and byte.
 *
 * NDJSON arrives as text (express.text) and neither pass applies to a string.
 * When audit 110 ING-04 split it into one record per line, the parsed lines
 * fed processing directly: a `__proto__` or `$where` key a JSON body could
 * never carry past sanitizeBody reached the normalizer, and a NUL escape was
 * stripped from the stored evidence by the writer with nothing to say so.
 * This applies both passes per line: `items` sanitized for processing,
 * `rawItems` the line as sent (NUL encoded) for rawPayload, same length.
 */
import { sanitizeObject } from "../securityHardening";

export const NDJSON_MAX_LINES = 10_000;

function encodeNul(v: any, depth: number): any {
  if (depth > 64) return v;
  if (typeof v === "string") return v.includes("\u0000") ? v.replace(/\u0000/g, "\\u0000") : v;
  if (Array.isArray(v)) return v.map((x) => encodeNul(x, depth + 1));
  if (v && typeof v === "object") {
    const out: Record<string, unknown> = {};
    // defineProperty, not assignment: a "__proto__" key stays an own data
    // property of the evidence copy instead of re-pointing its prototype.
    for (const k of Object.keys(v)) Object.defineProperty(out, k, { value: encodeNul(v[k], depth + 1), enumerable: true, writable: true, configurable: true });
    return out;
  }
  return v;
}

export interface NdjsonIngest {
  /** Sanitized like a JSON req.body — what parsing and normalization read. */
  items: unknown[];
  /** Each line as the sender wrote it, NUL encoded — what rawPayload stores. */
  rawItems: unknown[];
  malformedLines: number;
  lineCount: number;
}

/**
 * Split, parse and protect an NDJSON body. Over NDJSON_MAX_LINES nothing is
 * parsed and `lineCount` says how many there were, so the caller refuses.
 */
export function decodeNdjsonIngest(body: string): NdjsonIngest {
  const lines = body.split(/\r?\n/).filter((l) => l.trim());
  if (lines.length > NDJSON_MAX_LINES) return { items: [], rawItems: [], malformedLines: 0, lineCount: lines.length };
  let malformedLines = 0;
  const parsed = lines.map((line) => {
    try { return JSON.parse(line); }
    catch { malformedLines++; return { message: line, ndjsonMalformed: true }; }
  });
  return {
    items: parsed.map((p) => sanitizeObject(p)),
    rawItems: parsed.map((p) => encodeNul(p, 0)),
    malformedLines,
    lineCount: lines.length,
  };
}
