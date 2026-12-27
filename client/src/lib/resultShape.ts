/**
 * Is a search result a list of events, or a table of something else?
 *
 * Log Search drew every result as log cards. `stats count by category` returns
 * four GROUPS — category and count, no id, no message — and they were shown as
 * "4 Total Logs", four blank cards each with Create Offense, and a category
 * facet of one apiece (ExSIEM-ANALYST-003). The numbers were right; what they
 * were said to be was not.
 *
 * A row is an event when it carries an event's identity (`id`). A result with
 * rows and no identities is a table: groups when the query aggregates, plain
 * projected rows otherwise (`table user, sourceIp`).
 *
 * tests/a-search-result-is-drawn-as-what-it-is.test.ts
 */
export type ResultShape =
  | { kind: "events" }
  | { kind: "groups" | "rows"; columns: string[]; underlyingEvents: number | null };

/** An unquoted aggregating pipe: stats, count, top, rare, timechart, chart. */
export function queryAggregates(query: string | null | undefined): boolean {
  if (!query) return false;
  let masked = "", quote: string | null = null;
  for (let i = 0; i < query.length; i++) {
    const c = query[i];
    if (quote) { if (c === "\\") { masked += "  "; i++; continue; } if (c === quote) quote = null; masked += " "; }
    else if (c === '"' || c === "'") { quote = c; masked += " "; }
    else masked += c;
  }
  return /(?:^|\|)\s*(?:stats|count|top|rare|timechart|chart)\b/i.test(masked);
}

const isEvent = (r: unknown) => !!r && typeof r === "object" && (r as any).id != null && (r as any).id !== "";

export function resultShape(rows: readonly unknown[] | null | undefined, query?: string | null): ResultShape {
  const list = rows ?? [];
  if (list.length === 0 || list.some(isEvent)) return { kind: "events" };
  const columns: string[] = [];
  for (const r of list) if (r && typeof r === "object") for (const k of Object.keys(r as object)) if (!k.startsWith("_") && !columns.includes(k)) columns.push(k);
  const aggregates = queryAggregates(query);
  // "N underlying events" is said only when it is known: an aggregate whose
  // rows each carry a numeric `count`.
  let underlyingEvents: number | null = null;
  if (aggregates && columns.includes("count")) {
    let sum = 0, all = true;
    for (const r of list) { const n = Number((r as any)?.count); if (Number.isFinite(n) && (r as any)?.count !== null && (r as any)?.count !== "") sum += n; else all = false; }
    underlyingEvents = all ? sum : null;
  }
  return { kind: aggregates ? "groups" : "rows", columns, underlyingEvents };
}

/** A cell as text: objects as JSON, nothing as an empty string. */
export function cellText(v: unknown): string {
  if (v == null) return "";
  if (typeof v === "object") { try { return JSON.stringify(v); } catch { return String(v); } }
  return String(v);
}
