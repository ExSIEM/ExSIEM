/**
 * Is a search result a list of events, or a table of something else?
 *
 * Log Search drew every result as log cards. `stats count by category` returns
 * four GROUPS — category and count, no id, no message — and they were shown as
 * "4 Total Logs", four blank cards each with Create Offense, and a category
 * facet of one apiece (ExSIEM-ANALYST-003). The numbers were right; what they
 * were said to be was not.
 *
 * A query that aggregates returns groups, whatever its columns are called. A
 * result that does not aggregate is events when its rows carry an event's
 * identity (`id`), and plain projected rows otherwise (`table user, sourceIp`).
 *
 * tests/a-search-result-is-drawn-as-what-it-is.test.ts
 */
export type ResultShape =
  | { kind: "events" }
  | { kind: "groups" | "rows"; columns: string[]; underlyingEvents: number | null };

const maskQuoted = (query: string): string => {
  let masked = "", quote: string | null = null;
  for (let i = 0; i < query.length; i++) {
    const c = query[i];
    if (quote) { if (c === "\\") { masked += "  "; i++; continue; } if (c === quote) quote = null; masked += " "; }
    else if (c === '"' || c === "'") { quote = c; masked += " "; }
    else masked += c;
  }
  return masked;
};
const AGGREGATE_CMD = /^\s*(stats|count|top|rare|timechart|chart)\b/i;

/** An unquoted aggregating pipe: stats, count, top, rare, timechart, chart. */
export function queryAggregates(query: string | null | undefined): boolean {
  if (!query) return false;
  return maskQuoted(query).split("|").some((seg) => AGGREGATE_CMD.test(seg));
}

/** Pipes after an aggregate that leave each group's statistic as it was computed. */
const KEEPS_STATISTIC = /^\s*(?:sort|head|tail|limit|where|table|fields)\b/i;

/**
 * The column that holds a COUNT OF EVENTS per group — or null when the query
 * does not produce one that can be trusted.
 *
 * The page said "13,290 underlying events" over `stats sum(port) as count by
 * category`: a port total, on 30 events, that happened to be named `count`
 * (EXSIEM-121-08). A column's name says nothing about what was computed. So the
 * aggregate itself is read: `count`, `count by …`, `top`, `rare`, `timechart …
 * count`, or a `count` / `count()` term in `stats` — under its own alias when it
 * has one — and only when no other statistic was given that same name and no
 * later pipe recomputes it.
 */
export function eventCountColumn(query: string | null | undefined): string | null {
  if (!query) return null;
  const segs = maskQuoted(query).split("|");
  let at = -1;
  for (let i = 0; i < segs.length; i++) if (AGGREGATE_CMD.test(segs[i])) at = i;
  if (at < 0) return null;
  if (segs.slice(at + 1).some((seg) => seg.trim() !== "" && !KEEPS_STATISTIC.test(seg))) return null;
  const seg = segs[at].trim(), cmd = AGGREGATE_CMD.exec(seg)![1].toLowerCase();
  if (cmd === "count" || cmd === "top" || cmd === "rare") return "count";
  const terms = seg.replace(/^\s*\w+\b/, "").replace(/\bby\b[\s\S]*$/i, "").replace(/\bspan\s*=\s*\S+/gi, "").split(",").map((t) => t.trim()).filter(Boolean);
  let column: string | null = null;
  const others = new Set<string>();
  for (const t of terms) {
    const c = /^count(?:\(\s*\*?\s*\))?(?:\s+as\s+([\w.]+))?$/i.exec(t);
    if (c) { if (column !== null) return null; column = c[1] ?? "count"; continue; } // two counts: which is "the" count is not ours to say
    const alias = /\bas\s+([\w.]+)\s*$/i.exec(t)?.[1];
    if (alias) others.add(alias);
  }
  return column !== null && !others.has(column) ? column : null;
}

/** Keys that are the engine's bookkeeping, never a result column. `_bucket` — a timechart's time — is not one. */
const INTERNAL_KEY = /^__/;

export function resultShape(rows: readonly unknown[] | null | undefined, query?: string | null): ResultShape {
  const list = rows ?? [];
  if (list.length === 0) return { kind: "events" };
  // What the query DOES decides first. `stats count as id by category` returns
  // groups whose count is named `id`; judged by that name they were drawn as
  // events, with Create Offense on a category total (EXSIEM-121-07).
  const aggregates = queryAggregates(query);
  if (!aggregates && list.some((r) => !!r && typeof r === "object" && (r as any).id != null && (r as any).id !== "")) return { kind: "events" };
  const columns: string[] = [];
  for (const r of list) if (r && typeof r === "object") for (const k of Object.keys(r as object)) if (!INTERNAL_KEY.test(k) && !columns.includes(k)) columns.push(k);
  // A timechart's bucket is its first column: a count with no hour is not a timechart
  // (it was dropped with every other underscore key — EXSIEM-121-06).
  if (columns.includes("_bucket")) { columns.splice(columns.indexOf("_bucket"), 1); columns.unshift("_bucket"); }
  let underlyingEvents: number | null = null;
  const countCol = aggregates ? eventCountColumn(query) : null;
  if (countCol && columns.includes(countCol)) {
    let sum = 0, all = true;
    for (const r of list) { const v = (r as any)?.[countCol], n = Number(v); if (Number.isFinite(n) && v !== null && v !== "") sum += n; else all = false; }
    underlyingEvents = all ? sum : null;
  }
  return { kind: aggregates ? "groups" : "rows", columns, underlyingEvents };
}

/** How a column is headed: a timechart's `_bucket` is its time. */
export function columnLabel(column: string): string {
  return column === "_bucket" ? "time bucket" : column;
}

/** A cell as text: objects as JSON, nothing as an empty string. */
export function cellText(v: unknown): string {
  if (v == null) return "";
  if (typeof v === "object") { try { return JSON.stringify(v); } catch { return String(v); } }
  return String(v);
}
