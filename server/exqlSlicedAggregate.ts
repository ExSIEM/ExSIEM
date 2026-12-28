/**
 * A grouping by a computed field, over every matching row.
 *
 * `rex "Failed password for (?P<who>\w+)" | top 5 who` has no SQL form: the
 * field exists only after the row has been read. The engine works such a query
 * out in memory over a pool of the newest 50,000 matching rows. Since
 * 2026-12-23 it says so when more rows matched — but over a week of 436,430
 * events the honest answer to "who is being brute-forced" was still "no row
 * in the newest 50,000 carries a value", while the table held 26 accounts.
 *
 * A count is mergeable: the count over a week is the sum of the counts over its
 * days. So when the pooled answer was a sample, and the query is one whose
 * parts can be added up, the window is cut into slices that each fit the pool,
 * the same query runs over each slice, and the groups are merged:
 *
 *   - the pipes before the aggregate must be row-local (`eval`, `rex`, `bin`,
 *     `where`, `join`, …) — a `dedup`, `streamstats` or `head` reads across rows, so its
 *     result over a slice is not a part of its result over the whole;
 *   - the aggregate must be `count by`, `top`, `rare`, or a single `stats` of
 *     `count`, `sum`, `min`, `max` or `avg` — an average is carried as its sum
 *     and its count of numeric values and divided once, at the end; a distinct
 *     count or a percentile of slices is not that of the whole;
 *   - the pipes after the aggregate run once, over the merged groups.
 *
 * The slices are not guessed. Each run asks for "the newest rows of what is
 * left, as many as the pool holds": the engine reads its pool newest-first,
 * drops the rows of the oldest instant it reached (that instant may continue
 * past the pool), answers for the rest, and reports where it stopped
 * (`sampled.cut`). The next run ends there. A burst of 70,000 events in a minute
 * costs two runs, not a search for a boundary.
 *
 * The work is bounded — SLICE_MAX_ROWS matching rows, SLICE_MAX_MS of time — and
 * a query outside those bounds, or one that is not mergeable, keeps the sampled
 * answer and its warning. Slices cover the hot and warm tiers, as the pooled
 * path does.
 *
 * tests/a-computed-grouping-counts-every-row.test.ts compares the result with
 * the database over a tenant larger than the pool.
 */
import type { ExQLResult, Filter } from "./exqlEngine";
import type { ExQLExecuteOptions } from "./exqlCountBudget";
import { finishAggregate, isTrailingRowFilter } from "./exqlExactAggregate";
import { splitPipesSafe } from "./exqlTextHelpers";

type PipeLike = { type: string; args: any };
type Merge = "sum" | "min" | "max";
const AGGREGATES = new Set(["count", "top", "rare", "stats", "multistats"]);

/** Most matching rows a sliced aggregate will read. Past this the sample stands. */
export const SLICE_MAX_ROWS = 2_000_000;
/** Longest a sliced aggregate may run before the sample stands. */
export const SLICE_MAX_MS = 60_000;
/** Pipes whose output for a row depends on that row alone. */
export const ROW_LOCAL = new Set(["where", "where_or", "eval", "rex", "extract", "bin", "replace", "coalesce", "fillnull",
  "len", "urldecode", "split", "concatv", "mvexpand", "join"]);
const MERGEABLE_STATS = new Set(["count", "sum", "min", "max"]); // avg and mean: see slicePlan

export interface SliceDeps {
  core: (query: string, tenantId: string | null, offset: number, opts?: ExQLExecuteOptions) => Promise<ExQLResult>;
  pipes: (query: string) => PipeLike[];
  match: (row: any, f: Filter) => boolean;
  run: (rows: any[], pipes: PipeLike[]) => any[];
}

/**
 * The query to run per slice and how to merge its rows — or null when the query
 * is not one whose slices add up.
 */
export function slicePlan(query: string, pipes: readonly PipeLike[]): { sub: string; pre: string[]; agg: PipeLike; merge: Merge | Merge[]; rank: number | null; avgAs?: string } | null {
  const segs = splitPipesSafe(query);
  if (segs.length !== pipes.length + 1) return null;
  const at = pipes.findIndex((p) => p.type === "count" || p.type === "top" || p.type === "rare" || p.type === "stats" || p.type === "multistats");
  if (at < 0) return null;
  const agg = pipes[at];
  // A single total (`stats count`) merges like one group. Several statistics merge
  // column by column when each of them adds up.
  if (agg.type === "multistats") {
    const fns: Array<{ fn: string }> = agg.args?.fns ?? [];
    if (fns.length === 0 || !fns.every((f) => MERGEABLE_STATS.has(String(f.fn).toLowerCase()))) return null;
    if (pipes.slice(0, at).some((p) => !ROW_LOCAL.has(p.type)) || pipes.slice(at + 1).some((p) => AGGREGATES.has(p.type))) return null;
    const pre = preOf(segs, pipes, at);
    const sub = [...pre, segs[at + 1], "head 100000"].map((x) => x.trim()).join(" | ");
    return { sub, pre, agg, merge: fns.map((f) => { const n = String(f.fn).toLowerCase(); return n === "min" ? "min" : n === "max" ? "max" : "sum"; }), rank: null };
  }
  if (pipes.slice(0, at).some((p) => !ROW_LOCAL.has(p.type))) return null;
  if (pipes.slice(at + 1).some((p) => p.type === "count" || p.type === "top" || p.type === "rare" || p.type === "stats" || p.type === "multistats")) return null;
  const fn = agg.type === "stats" ? String(agg.args?.fn ?? "count").toLowerCase() : "count";
  const pre = preOf(segs, pipes, at);
  let aggText = segs[at + 1].trim();
  let rank: number | null = null;
  if (fn === "avg" || fn === "mean") {
    // sum and count of the numeric values per slice; the division happens once, over the whole.
    const field = String(agg.args?.rawFnField ?? agg.args?.fnField ?? "");
    const by = /\sby\s+(.+)$/i.exec(aggText)?.[1];
    if (!/^[\w.]+$/.test(field)) return null;
    const sub = [...pre, `eval __n = if(isnum(${field}), 1, 0)`, `stats sum(${field}) as __s, sum(__n) as __n${by ? ` by ${by}` : ""}`, "head 100000"].map((x) => x.trim()).join(" | ");
    return { sub, pre, agg, merge: "sum", rank: null, avgAs: String(agg.args?.fnAlias ?? `${fn}_${agg.args?.fnText ?? agg.args?.fnField}`) };
  }
  if (!MERGEABLE_STATS.has(fn)) return null;
  if (agg.type === "top" || agg.type === "rare") {
    // The top N of a slice is not a part of the top N of the whole: count every group, rank once.
    if (/\sby\s/i.test(aggText) || !agg.args?.field) return null;
    aggText = `count by ${agg.args.rawField ?? agg.args.field}`;
    rank = Math.max(1, Number(agg.args.n) || 10);
  }
  const sub = [...pre, aggText, "head 100000"].map((s) => s.trim()).join(" | ");
  return { sub, pre, agg, merge: fn === "min" ? "min" : fn === "max" ? "max" : "sum", rank };
}

/**
 * Everything that decides WHICH ROWS reach the aggregate: the search, the pipes
 * before it — and any `where` on a log column written AFTER it. The database
 * applies such a filter before grouping (`stats count by category | where user
 * = "x"` counts x's events), so a merge that runs the aggregate itself has to
 * put it there too. Left out, the filter was simply not applied (EXSIEM-121-01).
 */
function preOf(segs: string[], pipes: readonly PipeLike[], at: number): string[] {
  const trailing = pipes.map((p, i) => (i > at && isTrailingRowFilter(p) ? segs[i + 1] : null)).filter((x): x is string => x !== null);
  return [...segs.slice(0, at + 1), ...trailing].map((x) => x.trim());
}

/**
 * Add one slice's groups into the running merge. The last `values` columns are
 * statistics; the rest are the key.
 */
export function mergeGroups(into: Map<string, any>, rows: readonly any[], how: Merge | Merge[], values = Array.isArray(how) ? how.length : 1): void {
  for (const r of rows) {
    const cols = Object.keys(r);
    // By text: one tier hands a port back as 443 and another as "443"; they are one group.
    const key = JSON.stringify(cols.slice(0, -values).map((c) => (r[c] == null ? null : String(r[c]))));
    const have = into.get(key);
    if (!have) { into.set(key, { ...r }); continue; }
    cols.slice(-values).forEach((valueCol, i) => {
      const a = have[valueCol], b = r[valueCol], h = Array.isArray(how) ? how[i] : how;
      if (b == null) return;
      have[valueCol] = a == null ? b : h === "sum" ? Number(a) + Number(b) : h === "min" ? Math.min(Number(a), Number(b)) : Math.max(Number(a), Number(b));
    });
  }
}

/** Turn merged `__s` / `__n` into the average, rounded as the in-memory average is. */
export function finishAverage(rows: any[], as: string): any[] {
  return rows.map(({ __s, __n, ...key }) => ({ ...key, [as]: Number(__n) > 0 ? parseFloat((Number(__s) / Number(__n)).toFixed(4)) : 0 }));
}

/**
 * The engine's side of `window.fit`: a pool that came back full is cut back to
 * the rows newer than the oldest instant it reached. Rows arrive newest-first.
 */
export function fitPool<T extends { timestamp?: any }>(rows: T[], limit: number, opts?: ExQLExecuteOptions): { rows: T[]; cut?: Date } {
  if (!opts?.window?.fit || rows.length < limit || rows.length === 0) return { rows };
  const cut = new Date(rows[rows.length - 1].timestamp).getTime();
  return { rows: rows.filter((r) => new Date(r.timestamp).getTime() > cut), cut: new Date(cut) };
}

/**
 * Run the query; when its aggregate was worked out over a sample and its parts
 * add up, run it again slice by slice and return the merged, exact result.
 */
export async function exactWhenSampled(
  query: string, tenantId: string | null, offset: number, opts: ExQLExecuteOptions | undefined, deps: SliceDeps,
): Promise<ExQLResult> {
  const first = await deps.core(query, tenantId, offset, opts);
  const s = first.sampled;
  if (!first.success || !s || opts?.window || s.matched > SLICE_MAX_ROWS || !s.start) return first;
  let pipes: PipeLike[];
  try { pipes = deps.pipes(query); } catch { return first; }
  const plan = slicePlan(query, pipes);
  if (!plan) return first;

  const t0 = Date.now();
  const from = s.start;
  let end = new Date((s.end ?? new Date()).getTime() + 1); // the window is [from, end)
  const merged = new Map<string, any>();
  for (;;) {
    if (Date.now() - t0 > SLICE_MAX_MS) return first;
    const r = await deps.core(plan.sub, tenantId, 0, { ...opts, window: { start: from, end, endExclusive: true, fit: true } });
    if (!r.success) return first;
    mergeGroups(merged, r.rows, plan.merge, plan.avgAs ? 2 : undefined);
    const cut = r.sampled?.cut;
    if (!cut) break;                      // the pool held everything that was left
    const next = new Date(cut.getTime() + 1);
    if (next >= end) return first;        // one instant holds more rows than the pool
    end = next;
  }

  return finishMerged(first, plan, pipes, merged, deps, Date.now() - t0) ?? first;
}

/**
 * Turn merged groups into the final result: the average divided once, the
 * ranking applied once, the pipes after the aggregate run once.
 */
export function finishMerged(
  first: ExQLResult, plan: NonNullable<ReturnType<typeof slicePlan>>, pipes: PipeLike[], merged: Map<string, any>,
  deps: Pick<SliceDeps, "match" | "run">, tookMs: number,
): ExQLResult | null {
  let rows = plan.avgAs ? finishAverage([...merged.values()], plan.avgAs) : [...merged.values()];
  // Order by the statistic (the first of several), largest first — smallest first for `rare`.
  const cols = rows.length ? Object.keys(rows[0]) : ["count"];
  const valueCol = cols[cols.length - (Array.isArray(plan.merge) ? plan.merge.length : 1)] ?? cols[cols.length - 1];
  const desc = plan.agg.type !== "rare";
  rows.sort((x, y) => (desc ? Number(y[valueCol] ?? 0) - Number(x[valueCol] ?? 0) : Number(x[valueCol] ?? 0) - Number(y[valueCol] ?? 0)));
  if (plan.rank != null) rows = rows.slice(0, plan.rank);
  const fin = finishAggregate(rows, plan.agg, pipes, { match: deps.match, run: deps.run, merged: true });
  // A filter after the aggregate that could not be evaluated on the merged groups:
  // the caller keeps its original, labelled answer rather than return an unfiltered one.
  if (fin.unapplied) return null;
  const kept = (first.warnings ?? []).filter((w) => !/^Computed over the /.test(w) && !/no row in the matched set carries a value/.test(w));
  const warnings = [...kept, ...(fin.notice ? [fin.notice] : [])];
  const { sampled: _dropped, ...rest } = first;
  return {
    ...rest,
    rows: fin.rows, totalCount: fin.total, executionMs: (first.executionMs ?? 0) + tookMs,
    columns: fin.rows.length ? Object.keys(fin.rows[0]) : first.columns,
    aggregation: first.aggregation && fin.rows.length
      ? { groupBy: first.aggregation.groupBy, values: Object.fromEntries(fin.rows.map((r) => [String(Object.values(r)[0] ?? "null"), Number(r[valueCol] ?? 0)])) }
      : undefined,
    warnings: warnings.length ? warnings : undefined,
  };
}

/**
 * The filters on computed fields that still have to run on the rows a
 * multi-statistic pipe produced.
 *
 * `eval x = port * 2 | where x > 100 | stats sum(x) as s, count as c` returned
 * NO ROW. The in-memory processor applies the `where` before the statistics, as
 * written; the engine then applied it a second time to the result — one row
 * with `s` and `c` and no `x` — which no row can pass. (A single statistic was
 * already exempt.) After a multi-statistic pipe only a filter on what it
 * outputs — an alias or a group key — is left to apply.
 */
export function wheresStillToApply<F extends { field: string; rawField?: string }>(wheres: F[], multistats: PipeLike | undefined): F[] {
  if (!multistats) return wheres;
  const out = new Set<string>([...(multistats.args?.fns ?? []).map((f: any) => String(f.as)), ...(multistats.args?.byFields ?? []), ...(multistats.args?.rawByFields ?? [])]);
  return wheres.filter((f) => out.has(f.field) || (f.rawField !== undefined && out.has(String(f.rawField))));
}
