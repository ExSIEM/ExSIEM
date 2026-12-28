/**
 * Statistics that do not add up, and timecharts, worked out across tiers.
 *
 * A count over a year is the sum of the counts over its tiers, so
 * exqlArchiveAggregate.ts could always merge `count by`, `sum`, `min`, `max`
 * and `avg`. A distinct count, a percentile, a median, a standard deviation
 * are not sums: 43 users in PostgreSQL and 43 in the archive are 43 users, or
 * 86, or anything between. Those kept their "incomplete" label and answered
 * for the resident tier alone — `stats p95(port)` over a window whose events
 * were 99% archived described the other 1%.
 *
 * What does add up is the table of values behind them: "how many events carry
 * each value of the field, per group". That table — a histogram — is a
 * `count by <groups>, <field>`, which merges across tiers exactly as a count
 * does. From the merged table every statistic here is worked out once:
 *
 *   dc / distinct          the number of values in the table
 *   median, p<N>           the value at the weighted position (interpolated as
 *                          percentile_cont does, rounded to 2 places)
 *   stddev, variance       population forms, over the weighted values
 *   range, mode, values    read off the table
 *   count, sum, sumsq, avg, min, max   as before, so one `stats` line may mix them
 *
 * `first`, `last` and `list` depend on the order of single events, not on how
 * many carry a value; they are not worked out here and keep their label.
 *
 * Each function below returns what the engine's own `computeStatValue` returns
 * for the same values written out one by one — the gate checks that over
 * random tables, so the two cannot drift.
 *
 * A timechart is a count by time bucket (and one field): the archive's rows are
 * put in the same buckets and the two sets of buckets are added.
 *
 * tests/a-statistic-counts-the-archive.test.ts
 */
import { splitPipesSafe } from "./exqlTextHelpers";
import { CHART_VALUE_FNS, CHART_PARTS_FN, noParts, addValue, addParts, partsFromRow, chartValue } from "./exqlChartValue";
import { ROW_LOCAL } from "./exqlSlicedAggregate";
import { isTrailingRowFilter } from "./exqlExactAggregate";

type PipeLike = { type: string; args: any };
/** One value of a field and how many events carry it. */
export type Weighted = [value: unknown, events: number];

const ADDITIVE = new Set(["count", "sum", "min", "max", "avg", "mean"]);
const MERGED_AS_WRITTEN = new Set(["count", "sum", "min", "max"]);
const FROM_TABLE = new Set(["count", "sum", "sumsq", "avg", "mean", "min", "max", "median", "dc", "distinct", "stddev", "std", "variance", "range", "values", "mode"]);
const isPercentile = (fn: string) => /^p\d{1,3}$/.test(fn);
/** True for a statistic that can be worked out from a table of values and counts. */
export const worksFromTable = (fn: string): boolean => FROM_TABLE.has(fn) || isPercentile(fn);

const numeric = (v: unknown): v is number | string => v !== null && v !== undefined && String(v).trim() !== "" && Number.isFinite(Number(v));

function percentileOf(sorted: Array<[number, number]>, total: number, p: number): number {
  if (total === 0) return 0;
  if (total === 1) return sorted[0][0];
  const idx = p * (total - 1);
  const lo = Math.floor(idx), hi = Math.ceil(idx);
  // The value at position k of the values written out in order.
  let a = NaN, b = NaN, seen = 0;
  for (const [v, w] of sorted) {
    if (Number.isNaN(a) && lo < seen + w) a = v;
    if (hi < seen + w) { b = v; break; }
    seen += w;
  }
  const val = lo === hi ? a : a + (b - a) * (idx - lo);
  return Math.round(val * 100) / 100;
}

/**
 * One statistic over a table of values. `pairs` holds every value of the field
 * in the group with the number of events carrying it (a value may appear more
 * than once; null is a value).
 */
export function weightedStat(fn: string, pairs: readonly Weighted[]): number | string | null {
  let events = 0;
  for (const [, w] of pairs) events += w;
  if (fn === "count") { let n = 0; for (const [v, w] of pairs) if (v != null) n += w; return n; } // count(field): the events that carry it

  if (fn === "dc" || fn === "distinct" || fn === "values" || fn === "mode") {
    const seen = new Map<string, { value: unknown; events: number }>();
    for (const [v, w] of pairs) {
      if (v == null) continue;
      const k = String(v), have = seen.get(k);
      if (have) have.events += w; else seen.set(k, { value: v, events: w });
    }
    if (fn === "values") return [...seen.keys()].join(", ");
    if (fn === "mode") { let best: unknown = null, n = -1; for (const s of seen.values()) if (s.events > n) { n = s.events; best = s.value; } return best as any; }
    return seen.size;
  }

  const byValue = new Map<number, number>();
  for (const [v, w] of pairs) if (numeric(v)) byValue.set(Number(v), (byValue.get(Number(v)) ?? 0) + w);
  const nums = [...byValue].sort((x, y) => x[0] - y[0]);
  let n = 0, sum = 0;
  for (const [v, w] of nums) { n += w; sum += v * w; }
  switch (fn) {
    case "sum": return sum;
    case "sumsq": { let s = 0; for (const [v, w] of nums) s += v * v * w; return s; }
    case "avg": case "mean": return n ? parseFloat((sum / n).toFixed(4)) : 0;
    case "min": return n ? nums[0][0] : 0;
    case "max": return n ? nums[nums.length - 1][0] : 0;
    case "range": return n ? nums[nums.length - 1][0] - nums[0][0] : 0;
    case "median": return percentileOf(nums, n, 0.5);
    case "stddev": case "std": case "variance": {
      if (!n) return 0;
      const mean = sum / n;
      let sq = 0;
      for (const [v, w] of nums) sq += (v - mean) ** 2 * w;
      return parseFloat((fn === "variance" ? sq / n : Math.sqrt(sq / n)).toFixed(4));
    }
    default: {
      const pm = /^p(\d{1,3})$/.exec(fn);
      return pm ? percentileOf(nums, n, Math.min(1, Math.max(0, Number(pm[1]) / 100))) : events;
    }
  }
}

export interface TablePlan {
  /** The histogram query: the search, the row filters, `stats count as __c by <groups>, <fields>`. */
  sub: string;
  /** What decides which rows are counted (search, pipes before the aggregate, trailing row filters). */
  pre: string[];
  agg: PipeLike;
  /** Number of grouping columns the analyst wrote. */
  groups: number;
  /** The statistics, in the order they are written, each with the histogram column holding its field. */
  fns: Array<{ fn: string; column: number | null }>;
  /** Columns the histogram has before its count. */
  width: number;
}

/**
 * The histogram behind a `stats` whose functions do not all add up — or null
 * when the query is not one this can answer (and its label stays).
 */
export function tablePlan(query: string, pipes: readonly PipeLike[]): TablePlan | null {
  const segs = splitPipesSafe(query);
  if (segs.length !== pipes.length + 1) return null;
  const isAgg = (p: PipeLike) => p.type === "count" || p.type === "top" || p.type === "rare" || p.type === "stats" || p.type === "multistats" || p.type === "timechart";
  const at = pipes.findIndex(isAgg);
  if (at < 0) return null;
  const agg = pipes[at];
  if (agg.type !== "stats" && agg.type !== "multistats") return null;
  if (pipes.slice(0, at).some((p) => !ROW_LOCAL.has(p.type)) || pipes.slice(at + 1).some(isAgg)) return null;
  const stated: Array<{ fn: string; field?: string }> = agg.type === "multistats"
    ? (agg.args?.fns ?? []).map((f: any) => ({ fn: String(f.fn).toLowerCase(), field: f.field }))
    : [{ fn: String(agg.args?.fn ?? "count").toLowerCase(), field: agg.args?.rawFnField ?? agg.args?.fnField }];
  if (stated.length === 0 || !stated.every((f) => worksFromTable(f.fn))) return null;
  // What adds up is merged directly by exqlSlicedAggregate's plan: count, sum, min and max in any number, an
  // average alone. An average BESIDE another statistic is not — `stats avg(port), sum(port)` fell between the
  // two plans and stayed a resident-only answer — so it is worked out from the table here.
  const direct = agg.type === "multistats" ? MERGED_AS_WRITTEN : ADDITIVE;
  if (stated.every((f) => direct.has(f.fn))) return null;
  const text = segs[at + 1].trim();
  const byText = /\sby\s+(.+)$/i.exec(text)?.[1]?.trim();
  const by = byText ? byText.split(",").map((s) => s.trim()).filter(Boolean) : [];
  if (by.some((b) => !/^[\w.]+$/.test(b))) return null;
  const columns = [...by];
  const fns: TablePlan["fns"] = [];
  for (const f of stated) {
    if (f.fn === "count" && !f.field) { fns.push({ fn: "count", column: null }); continue; }
    const field = String(f.field ?? "");
    if (!/^[\w.]+$/.test(field)) return null;
    let i = columns.indexOf(field);
    if (i < 0) { columns.push(field); i = columns.length - 1; }
    fns.push({ fn: f.fn, column: i });
  }
  if (columns.length === 0 || columns.length > by.length + 3) return null; // the table of three fields' combinations is the data itself
  const trailing = pipes.map((p, i) => (i > at && isTrailingRowFilter(p) ? segs[i + 1] : null)).filter((x): x is string => x !== null);
  const pre = [...segs.slice(0, at + 1), ...trailing].map((x) => x.trim());
  const sub = [...pre, `stats count as __c by ${columns.join(", ")}`, "head 100000"].join(" | ");
  return { sub, pre, agg, groups: by.length, fns, width: columns.length };
}

/**
 * The analyst's rows from the merged histogram. `out` names the result's
 * columns — the grouping columns, then one per statistic — as the engine names
 * them for this query. Returns null when the table is not the shape planned.
 */
export function rowsFromTable(table: readonly any[], plan: TablePlan, out: readonly string[]): any[] | null {
  if (out.length !== plan.groups + plan.fns.length) return null;
  const byGroup = new Map<string, { key: unknown[]; rows: Array<{ cells: unknown[]; events: number }> }>();
  for (const r of table) {
    const cells = Object.values(r);
    if (cells.length !== plan.width + 1) return null;
    const events = Number(cells[plan.width]);
    if (!Number.isFinite(events)) return null;
    const key = cells.slice(0, plan.groups);
    const k = JSON.stringify(key.map((v) => (v == null ? null : String(v))));
    let g = byGroup.get(k);
    if (!g) byGroup.set(k, g = { key, rows: [] });
    g.rows.push({ cells, events });
  }
  // A total with no grouping is one row even when nothing matched, as `stats` gives it.
  if (plan.groups === 0 && byGroup.size === 0) byGroup.set("[]", { key: [], rows: [] });
  const single = plan.agg.type === "stats";
  const rows: any[] = [];
  for (const g of byGroup.values()) {
    const row: Record<string, unknown> = {};
    for (let i = 0; i < plan.groups; i++) row[out[i]] = g.key[i];
    plan.fns.forEach((f, j) => {
      const v = weightedStat(f.fn, g.rows.map((x): Weighted => [f.column == null ? 1 : x.cells[f.column], x.events]));
      row[out[plan.groups + j]] = single && typeof v === "number" ? parseFloat(v.toFixed(4)) : v;
    });
    rows.push(row);
  }
  return rows;
}

/** Pipes `timechart` hands to the post-processor, in the order the engine applies them. */
const TIMECHART_POST = new Set(["delta", "accum", "eventstats", "streamstats", "eval", "rename", "replace", "fillnull", "addtotals", "sample", "transpose", "coalesce"]);
/** Most buckets a timechart returns; the newest are kept. */
export const TIMECHART_MAX_BUCKETS = 10_000;

export interface ChartPlan {
  sub: string; pre: string[]; spanMs: number; by: string | null; post: PipeLike[]; cuts: PipeLike[];
  /** The statistic of a field the chart draws (exqlChartValue.ts) — null for a count. */
  value: { fn: string; field: string; label: string } | null;
}

/** A `timechart` whose buckets can be added across tiers — or null. */
export function chartPlan(query: string, pipes: readonly PipeLike[]): ChartPlan | null {
  const segs = splitPipesSafe(query);
  if (segs.length !== pipes.length + 1) return null;
  const at = pipes.findIndex((p) => p.type === "timechart");
  if (at < 0) return null;
  const tc = pipes[at];
  const fn = String(tc.args?.fn ?? "count").toLowerCase();
  const field = String(tc.args?.fnField ?? "");
  // A value is read off the archive's rows by column name, so it has to be one.
  if (fn !== "count" && (!CHART_VALUE_FNS.has(fn) || !/^\w+$/.test(field))) return null;
  const value = fn === "count" ? null : { fn, field, label: String(tc.args?.fnLabel || `${fn}_${field}`) };
  // The chart reads its filters from the search and `where`; nothing else may shape the rows.
  if (pipes.slice(0, at).some((p) => p.type !== "where" && p.type !== "where_or")) return null;
  const after = pipes.slice(at + 1);
  if (after.some((p) => !TIMECHART_POST.has(p.type) && p.type !== "head" && p.type !== "tail")) return null;
  const by = tc.args?.byField ? String(tc.args.byField) : null;
  if (by && !/^\w+$/.test(by)) return null;
  const minutes = Math.min(Math.max(1, Number(tc.args?.spanMinutes) || 60), 525_600);
  const pre = segs.slice(0, at + 1).map((x) => x.trim());
  return {
    // For a value the resident tier is asked for each bucket's four numbers, which add up; its own answer does not.
    sub: [...pre, value ? `timechart span=${minutes}m ${CHART_PARTS_FN}(${value.field})${by ? ` by ${by}` : ""}` : segs[at + 1].trim()].join(" | "),
    pre, spanMs: minutes * 60_000, by, value,
    post: after.filter((p) => TIMECHART_POST.has(p.type)), cuts: after.filter((p) => p.type === "head" || p.type === "tail"),
  };
}

const bucketKey = (bucket: string | null, by: unknown) => JSON.stringify([bucket, by == null ? null : String(by)]);

/** Add rows' buckets into the running chart. */
export function addToChart(into: Map<string, any>, rows: readonly any[], plan: ChartPlan): void {
  for (const r of rows) {
    const t = new Date(r.timestamp).getTime();
    const bucket = Number.isFinite(t) ? new Date(Math.floor(t / plan.spanMs) * plan.spanMs).toISOString() : null;
    const by = plan.by ? (r[plan.by] ?? null) : null;
    const k = bucketKey(bucket, by), have = into.get(k);
    let cell = have;
    if (cell) cell.count += 1; else into.set(k, cell = { _bucket: bucket, ...(plan.by ? { [plan.by]: by } : {}), count: 1, ...(plan.value ? { __parts: noParts() } : {}) });
    if (plan.value) addValue(cell.__parts, r[plan.value.field]);
  }
}

/** Add buckets a tier already counted. False when a row is not a bucket. */
export function addBuckets(into: Map<string, any>, buckets: readonly any[], plan: ChartPlan): boolean {
  for (const b of buckets) {
    const n = Number(b?.count);
    if (!b || !("_bucket" in b) || !Number.isFinite(n)) return false;
    const by = plan.by ? (b[plan.by] ?? null) : null;
    const k = bucketKey(b._bucket ?? null, by), have = into.get(k);
    const parts = plan.value ? partsFromRow(b) : null;
    if (plan.value && !parts) return false;
    let cell = have;
    if (cell) cell.count += n; else into.set(k, cell = { _bucket: b._bucket ?? null, ...(plan.by ? { [plan.by]: by } : {}), count: n, ...(plan.value ? { __parts: noParts() } : {}) });
    if (parts) addParts(cell.__parts, parts);
  }
  return true;
}

/** The merged chart in time order, the newest TIMECHART_MAX_BUCKETS of it, with the pipes after it applied. */
export function finishChart(merged: Map<string, any>, plan: ChartPlan, run: (rows: any[], pipes: PipeLike[]) => any[]): any[] {
  let rows = [...merged.values()].sort((a, b) => ((a._bucket ?? "") < (b._bucket ?? "") ? -1 : (a._bucket ?? "") > (b._bucket ?? "") ? 1 : 0));
  if (rows.length > TIMECHART_MAX_BUCKETS) rows = rows.slice(-TIMECHART_MAX_BUCKETS);
  const v = plan.value;
  if (v) rows = rows.map(({ __parts, ...cell }) => ({ ...cell, [v.label]: chartValue(v.fn, __parts) }));
  if (plan.post.length) rows = run(rows, plan.post);
  for (const p of plan.cuts) rows = p.type === "head" ? rows.slice(0, p.args.n) : p.args.n > 0 ? rows.slice(-p.args.n) : [];
  return rows;
}
