/**
 * Concatenated-JSON framing for the receivers that accept it (Splunk HEC's
 * multi-event body, Fluent Bit's `json_stream`), with one lexer and one
 * verdict (audit 110 ING-09, ING-10, ING-11).
 *
 * What it replaces:
 *   · HEC scanned for balanced braces but skipped any object that failed to
 *     parse, ignored garbage between objects and an unterminated final
 *     object, and reported success if ANY object parsed — so a valid event
 *     followed by `{"event":` or `{bad}` was accepted as one event with the
 *     malformed remainder silently gone.
 *   · Fluent Bit split on the regex `}\s*{` with no idea of string state, so a
 *     brace pair inside a string value (`"security }{ blocked"`) was taken as
 *     a record boundary and the whole body fell back to one raw blob.
 *   · Neither bounded the number of values before materialising them.
 *
 * The scanner here is quote- and escape-aware, accepts ONLY whitespace between
 * top-level values, requires the last value to be complete, and stops as soon
 * as the value budget is exceeded. A malformed body is reported as malformed
 * (with where) — never as a shorter success.
 *
 * Pure; no I/O.
 */

export type JsonStreamResult =
  | { ok: true; values: unknown[] }
  | { ok: false; reason: "malformed"; at: number; parsed: number }
  | { ok: false; reason: "too-many"; limit: number };

/**
 * Parse `text` as one or more top-level JSON objects/arrays written back to
 * back (whitespace-separated or not). Scalars at the top level are malformed
 * framing here: both protocols frame objects.
 */
export function scanConcatenatedJson(text: string, maxValues: number): JsonStreamResult {
  const values: unknown[] = [];
  const n = text.length;
  let i = 0;
  while (i < n) {
    const c = text.charCodeAt(i);
    // Whitespace between values (JSON's four).
    if (c === 0x20 || c === 0x0a || c === 0x0d || c === 0x09) { i++; continue; }
    if (c !== 0x7b /* { */ && c !== 0x5b /* [ */) return { ok: false, reason: "malformed", at: i, parsed: values.length };
    const start = i;
    let depth = 0, inStr = false, esc = false, end = -1;
    for (; i < n; i++) {
      const ch = text.charCodeAt(i);
      if (inStr) {
        if (esc) esc = false;
        else if (ch === 0x5c /* \ */) esc = true;
        else if (ch === 0x22 /* " */) inStr = false;
        continue;
      }
      if (ch === 0x22) { inStr = true; continue; }
      if (ch === 0x7b || ch === 0x5b) depth++;
      else if (ch === 0x7d || ch === 0x5d) {
        depth--;
        if (depth === 0) { end = i; break; }
        if (depth < 0) break;
      }
    }
    if (end < 0) return { ok: false, reason: "malformed", at: start, parsed: values.length };
    if (values.length >= maxValues) return { ok: false, reason: "too-many", limit: maxValues };
    let v: unknown;
    try { v = JSON.parse(text.slice(start, end + 1)); } catch { return { ok: false, reason: "malformed", at: start, parsed: values.length }; }
    values.push(v);
    i = end + 1;
  }
  return { ok: true, values };
}
