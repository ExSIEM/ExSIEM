/**
 * What an event's retained payload actually is.
 *
 * Release report EXSIEM-120-04 (2026-12-27): Log Search said "No raw payload
 * retained for this event" under an event whose `rawPayload` was a seven-field
 * object — the JSON the sender posted. The page looked only for
 * `rawPayload.raw`, the verbatim line a syslog or agent source carries; an event
 * that arrived as structured JSON has no such line, and its retained input was
 * described as absent.
 *
 * Three different things, and the page now says which:
 *
 *   line        the verbatim text the device sent (`raw`, or the alternate names
 *               other shippers use) — evidence, byte for byte as stored;
 *   structured  the fields the sender submitted, retained as an object. Shown
 *               as JSON and labelled as such: it is the retained input, but a
 *               re-serialised object is not the original wire bytes;
 *   absent      nothing retained (a stripped warm-tier row, or an install
 *               running EXSIEM_WARM_KEEP_RAW=false).
 *
 * tests/a-summary-follows-the-outcome.test.ts
 */

export type RetainedPayload =
  | { kind: "line"; text: string }
  | { kind: "structured"; json: string; fields: number }
  | { kind: "absent" };

/** Names a verbatim line is stored under, most common first. */
const LINE_FIELDS = ["raw", "_raw", "original", "rawLine", "raw_line", "rawMessage", "raw_message"] as const;

export function retainedPayload(rawPayload: unknown): RetainedPayload {
  if (typeof rawPayload === "string") return rawPayload.trim() ? { kind: "line", text: rawPayload } : { kind: "absent" };
  if (!rawPayload || typeof rawPayload !== "object") return { kind: "absent" };
  const o = rawPayload as Record<string, unknown>;
  for (const f of LINE_FIELDS) {
    const v = o[f];
    if (typeof v === "string" && v.trim()) return { kind: "line", text: v };
  }
  const original = (o.event as any)?.original;
  if (typeof original === "string" && original.trim()) return { kind: "line", text: original };
  const keys = Object.keys(o).filter((k) => o[k] !== undefined && o[k] !== null && !(typeof o[k] === "string" && !(o[k] as string).trim()));
  if (keys.length === 0) return { kind: "absent" };
  let json: string;
  try { json = JSON.stringify(o, null, 2); } catch { json = String(o); }
  return { kind: "structured", json, fields: keys.length };
}
