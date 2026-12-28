/**
 * Pipes that decide which rows an aggregate sees, by where they stand.
 *
 * An aggregate is worked out by PostgreSQL from the search and its `where`
 * filters. A pipe written before it that picks rows or changes what a row
 * holds was not part of that, and was dropped without a word (2026-12-28):
 *
 *   head 10 | stats count                          900 — every matching event
 *   sort port desc | head 10 | stats sum(port)     the sum of all of them
 *   where port > 900 | head 5 | stats count by …   all 80, not 5
 *   sample 50 | stats count                        900
 *   fields user, port | stats dc(user)             a row with no columns
 *   streamstats count as i | where i <= 3 | stats count
 *                                                  900, and a stray column
 *   accum port as running | stats max(running)     0
 *   fillnull value="none" user | stats count by user
 *                                                  a group with no name
 *   eval user = coalesce(user, "none") | where user = none
 *                                                  nothing: the filter read
 *                                                  the column, not the eval
 *   dedup user, category                           one row per user
 *
 * Three remedies, each the narrowest that is right:
 *
 *  - `fillnull` naming its fields is the same thing as an `eval` of each, which
 *    the engine already works out exactly over every matching row: it is
 *    rewritten (fillnullAsEval).
 *  - A `where` on a column that an earlier `eval` or `fillnull` assigned is
 *    decided after that pipe, not pushed into the scan (overwrittenBefore).
 *  - For the rest the rows are read first, as the row search reads them, and
 *    the aggregate is worked out over those rows (rowsFirst, run by
 *    exqlChainedAggregate.ts). `head`, `tail` and `sample` name how many rows
 *    that is. Without one the engine reads its pool of ROW_POOL rows, and when
 *    more matched the result says the statistic is over the rows read.
 *
 * tests/a-pipe-before-an-aggregate-decides-its-rows.test.ts
 */
import { splitPipesSafe } from "./exqlTextHelpers";

/** Rows read for an aggregate that follows a row-shaping pipe with no limit of its own. */
export const ROW_POOL = 50_000;

const AGGREGATE = /^(?:stats|multistats|count|top|rare|timechart)\b/i;
/** A pipe that picks rows by position, or rewrites a row in a way the aggregate's SQL does not see. */
const ROWS_FIRST = /^(?:head|tail|limit|sample|fields|table|streamstats|delta|accum|fillnull)\b/i;

const quoted = (v: string) => (/^-?\d+(\.\d+)?$/.test(v) ? v : `"${v.replace(/["\\]/g, "")}"`);

/**
 * `fillnull value=X f1 f2` written before an aggregate, as the `eval` that
 * means the same: an empty string is filled as well as a missing value.
 * A `fillnull` with no field list fills every column and is left alone
 * (rowsFirst reads the rows for it). The query is returned unchanged when
 * there is nothing to rewrite.
 */
export function fillnullAsEval(query: string): string {
  const segs = splitPipesSafe(query).map((s) => s.trim());
  const first = segs.findIndex((s, i) => i > 0 && AGGREGATE.test(s));
  if (first < 0) return query;
  let changed = false;
  for (let i = 1; i < first; i++) {
    if (!/^fillnull\b/i.test(segs[i])) continue;
    const value = /\bvalue=("[^"]*"|'[^']*'|\S+)/i.exec(segs[i])?.[1];
    if (value === undefined) continue;
    const fields = segs[i].replace(/^fillnull\b/i, "").replace(/\bvalue=("[^"]*"|'[^']*'|\S+)/i, "").trim().split(/[\s,]+/).filter(Boolean);
    if (!fields.length || fields.some((f) => !/^[\w.]+$/.test(f))) continue;
    const v = quoted(value.replace(/^["']|["']$/g, ""));
    segs[i] = `eval ${fields.map((f) => `${f} = coalesce(${f}, ${v})`).join(", ")}`; // coalesce skips "" as fillnull does
    changed = true;
  }
  return changed ? segs.join(" | ") : query;
}

interface PipeLike { type: string; args?: any }

/**
 * Whether a pipe before `at` assigned `field`: an `eval` of that name, or a
 * `fillnull` that fills it. A `where` on such a field means the new value.
 */
export function overwrittenBefore(pipes: readonly PipeLike[], at: PipeLike, field: string): boolean {
  for (const p of pipes) {
    if (p === at) return false;
    if (p.type === "eval" && p.args?.name === field) return true;
    if (p.type === "fillnull" && (!(p.args?.fields?.length > 0) || p.args.fields.includes(field))) return true;
  }
  return false;
}

export interface RowsFirst {
  /** The row search: everything before the first row-shaping pipe, with a limit. */
  head: string;
  /** Every pipe from there on, to be applied to those rows one after another. */
  rest: string[];
  /** True when the limit is the engine's pool, not one the query named. */
  pooled: boolean;
  /**
   * `sort <field> | head N` standing first, as the row search itself: PostgreSQL
   * ranks a range that stays in the resident tier exactly, however many rows
   * match, so that answer is used when the archive is not part of the range.
   */
  direct?: { head: string; rest: string[] };
}

/**
 * The parts of a query whose aggregate follows a row-shaping pipe — or null.
 *
 * The split is at the FIRST such pipe, not at the aggregate: everything from
 * there on is applied to the rows in the order it was written. A `head N` or
 * `tail N` standing first is the row search's own limit; anything else reads
 * the pool.
 */
export function rowsFirst(query: string): RowsFirst | null {
  const segs = splitPipesSafe(query).map((s) => s.trim());
  const first = segs.findIndex((s, i) => i > 0 && AGGREGATE.test(s));
  if (first < 2) return null;
  const shaped = segs.findIndex((s, i) => i > 0 && i < first && ROWS_FIRST.test(s));
  if (shaped < 0) return null;
  // A sort on anything but time, before that pipe, is applied to the rows as well: the
  // row search ranks each tier by itself, so its `sort port desc | head 10` is not the
  // ten largest of a range that reaches the archive (rankedAcrossTiers below).
  const ranked = segs.findIndex((s, i) => i > 0 && i < shaped && rankKey(s) !== null);
  const k = ranked > 0 ? ranked : shaped;
  if (ranked > 0 && /^(?:head|limit)\s+\d+\s*$/i.test(segs[ranked + 1] ?? "")) {
    return { head: [...segs.slice(0, k), `head ${ROW_POOL}`].join(" | "), rest: segs.slice(k), pooled: true, direct: { head: segs.slice(0, ranked + 2).join(" | "), rest: segs.slice(ranked + 2) } };
  }
  const named = /^(?:head|limit|tail)\s+\d+\s*$/i.test(segs[k]);
  return named
    ? { head: segs.slice(0, k + 1).join(" | "), rest: segs.slice(k + 1), pooled: false }
    : { head: [...segs.slice(0, k), `head ${ROW_POOL}`].join(" | "), rest: segs.slice(k), pooled: true };
}

const TIME_KEYS = new Set(["timestamp", "@timestamp", "time", "_time", "ts", "datetime"]);

/** The field a `sort` segment ranks by when it is not time — or null (not a sort, or a sort by time). */
export function rankKey(segment: string): string | null {
  const m = /^sort\s+(.+)$/i.exec(segment.trim());
  if (!m) return null;
  const keys = m[1].split(",").map((x) => x.trim().replace(/^[+-]/, "").split(/\s+/)[0]).filter(Boolean);
  const other = keys.find((k) => !TIME_KEYS.has(k));
  return other ?? null;
}

/**
 * A row search ranked by a field, over a range that reaches the archive.
 *
 * `logs last 90d | sort port desc | head 10` returned the ten largest of the
 * resident tier and called the answer complete: each tier is read in time
 * order, and nothing ranked the archive's rows (2026-12-28; the archive held
 * ten larger). When the archive is part of the answer, the rows are read first
 * — the pool of ROW_POOL, newest first, across every tier — and ranked here.
 * That is exact when the pool holds every match. When more matched, the
 * engine's answer is kept (PostgreSQL's exact ranking of what is resident) and
 * is marked incomplete: it is the better partial answer, and no longer passes
 * for the whole one.
 *
 * Returns null when the query is not that shape, so the caller keeps its answer.
 */
export function rankedSplit(query: string): { head: string; rest: string[] } | null {
  const segs = splitPipesSafe(query).map((s) => s.trim());
  if (segs.some((s, i) => i > 0 && AGGREGATE.test(s))) return null;
  const k = segs.findIndex((s, i) => i > 0 && rankKey(s) !== null);
  if (k < 0 || segs.slice(1, k).some((s) => ROWS_FIRST.test(s))) return null;
  return { head: [...segs.slice(0, k), `head ${ROW_POOL}`].join(" | "), rest: segs.slice(k) };
}

/** Whether a result's receipt says the archive is part of the range it answered for. */
export function reachesArchive(plan: { tiers?: string[]; reason?: string } | undefined): boolean {
  // "within the 30d warm-retention boundary" is the opposite case, in nearly the same words.
  return !!plan && ((plan.tiers ?? []).includes("cold_parquet") || /crosses the \S+ warm-retention boundary|before the warm-retention boundary|past the warm tier/.test(String(plan.reason ?? "")));
}

/** What `top` and `rare` cannot be given: they rank one field, and a `by` was ignored. */
export function rankProblems(cmd: string, segment: string): string[] {
  if (cmd !== "top" && cmd !== "rare") return [];
  const seg = segment.replace(/"[^"]*"|'[^']*'/g, '""');
  const m = /^\s*(?:top|rare)\s+\d+\s+([\w.]+)\s+by\s+([\w.,\s]+)$/i.exec(seg);
  return m ? [`${cmd}: "by ${m[2].trim()}" is not read — ${cmd} ranks one field. For a count split by both: stats count by ${m[2].trim()}, ${m[1]} | sort count ${cmd === "top" ? "desc" : "asc"}`] : [];
}
