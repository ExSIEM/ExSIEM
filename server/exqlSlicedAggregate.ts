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
 *     `count`, `sum`, `min` or `max` — an average or a distinct count of slices
 *     is not the average or distinct count of the whole;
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
import { finishAggregate } from "./exqlExactAggregate";
import { splitPipesSafe } from "./exqlTextHelpers";

type PipeLike = { type: string; args: any };

/** Most matching rows a sliced aggregate will read. Past this the sample stands. */
export const SLICE_MAX_ROWS = 2_000_000;
/** Longest a sliced aggregate may run before the sample stands. */
export const SLICE_MAX_MS = 60_000;
/** Pipes whose output for a row depends on that row alone. */
const ROW_LOCAL = new Set(["where", "where_or", "eval", "rex", "extract", "bin", "replace", "coalesce", "fillnull",
  "len", "urldecode", "split", "concatv", "mvexpand", "join"]);
const MERGEABLE_STATS = new Set(["count", "sum", "min", "max"]);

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
export function slicePlan(query: string, pipes: readonly PipeLike[]): { sub: string; agg: PipeLike; merge: "sum" | "min" | "max"; rank: number | null } | null {
  const segs = splitPipesSafe(query);
  if (segs.length !== pipes.length + 1) return null;
  const at = pipes.findIndex((p) => p.type === "count" || p.type === "top" || p.type === "rare" || p.type === "stats" || p.type === "multistats");
  if (at < 0) return null;
  const agg = pipes[at];
  if (agg.type === "multistats" || agg.args?.totalOnly) return null;
  if (pipes.slice(0, at).some((p) => !ROW_LOCAL.has(p.type))) return null;
  if (pipes.slice(at + 1).some((p) => p.type === "count" || p.type === "top" || p.type === "rare" || p.type === "stats" || p.type === "multistats")) return null;
  const fn = agg.type === "stats" ? String(agg.args?.fn ?? "count").toLowerCase() : "count";
  if (!MERGEABLE_STATS.has(fn)) return null;
  let aggText = segs[at + 1].trim();
  let rank: number | null = null;
  if (agg.type === "top" || agg.type === "rare") {
    // The top N of a slice is not a part of the top N of the whole: count every group, rank once.
    if (/\sby\s/i.test(aggText) || !agg.args?.field) return null;
    aggText = `count by ${agg.args.rawField ?? agg.args.field}`;
    rank = Math.max(1, Number(agg.args.n) || 10);
  }
  const sub = [...segs.slice(0, at + 1), aggText, "head 100000"].map((s) => s.trim()).join(" | ");
  return { sub, agg, merge: fn === "min" ? "min" : fn === "max" ? "max" : "sum", rank };
}

/** Add one slice's groups into the running merge. The last column is the statistic; the rest are the key. */
export function mergeGroups(into: Map<string, any>, rows: readonly any[], how: "sum" | "min" | "max"): void {
  for (const r of rows) {
    const cols = Object.keys(r);
    const valueCol = cols[cols.length - 1];
    const key = JSON.stringify(cols.slice(0, -1).map((c) => r[c] ?? null));
    const have = into.get(key);
    if (!have) { into.set(key, { ...r }); continue; }
    const a = have[valueCol], b = r[valueCol];
    if (b == null) continue;
    have[valueCol] = a == null ? b : how === "sum" ? Number(a) + Number(b) : how === "min" ? Math.min(Number(a), Number(b)) : Math.max(Number(a), Number(b));
  }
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
    mergeGroups(merged, r.rows, plan.merge);
    const cut = r.sampled?.cut;
    if (!cut) break;                      // the pool held everything that was left
    const next = new Date(cut.getTime() + 1);
    if (next >= end) return first;        // one instant holds more rows than the pool
    end = next;
  }

  let rows = [...merged.values()];
  const valueCol = rows.length ? Object.keys(rows[0]).pop()! : "count";
  const desc = plan.agg.type !== "rare";
  rows.sort((x, y) => (desc ? Number(y[valueCol] ?? 0) - Number(x[valueCol] ?? 0) : Number(x[valueCol] ?? 0) - Number(y[valueCol] ?? 0)));
  if (plan.rank != null) rows = rows.slice(0, plan.rank);
  const fin = finishAggregate(rows, plan.agg, pipes, { match: deps.match, run: deps.run });
  const kept = (first.warnings ?? []).filter((w) => !/^Computed over the /.test(w) && !/no row in the matched set carries a value/.test(w));
  const warnings = [...kept, ...(fin.notice ? [fin.notice] : [])];
  const { sampled: _dropped, ...rest } = first;
  return {
    ...rest,
    rows: fin.rows, totalCount: fin.total, executionMs: (first.executionMs ?? 0) + (Date.now() - t0),
    columns: fin.rows.length ? Object.keys(fin.rows[0]) : first.columns,
    aggregation: first.aggregation && fin.rows.length
      ? { groupBy: first.aggregation.groupBy, values: Object.fromEntries(fin.rows.map((r) => [String(Object.values(r)[0] ?? "null"), Number(r[valueCol] ?? 0)])) }
      : undefined,
    warnings: warnings.length ? warnings : undefined,
  };
}
