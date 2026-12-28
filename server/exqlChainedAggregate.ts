/**
 * An aggregate of an aggregate: `stats count by port | stats count`.
 *
 * The engine ran the first aggregate and dropped every one after it without a
 * word (found 2026-12-28 by asking for answers that were already known):
 *
 *   stats count by port | stats count          the 971 port groups, not "971"
 *   stats count by user | where count > 60 | stats count
 *                                              the users, not how many
 *   count by port | stats sum(count)           the groups again
 *   top 5 user | stats sum(count)              the five users
 *   timechart span=1h count | stats sum(count) the buckets
 *
 * "How many sources sent more than a thousand events" is that second shape, and
 * the answer on screen was a list the analyst had to count by hand — or, read
 * quickly, the wrong number.
 *
 * The first aggregate is answered by the engine exactly as it is alone — every
 * tier, the archive merged in — and asked for all of its groups rather than
 * the 50 a screen shows. Everything from the second aggregate on is then
 * worked out over those rows. When the first aggregate matched more groups than
 * the engine reads (GROUP_READ_LIMIT), the second is over the largest of them
 * only and the result says so.
 *
 * tests/a-statistic-answers-what-was-asked.test.ts §1, §5
 */
import { splitPipesSafe } from "./exqlTextHelpers";
import { GROUP_READ_LIMIT, applyAggTrailingPipes } from "./exqlExactAggregate";
import { rowsFirst, rankedSplit, rankKey, reachesArchive, ROW_POOL } from "./exqlRowOrder";
import { chartPlan, addToChart, finishChart } from "./exqlArchiveStatistics";

const AGGREGATE = /^(?:stats|multistats|count|top|rare|timechart)\b/i;
/** An aggregate that can read another aggregate's rows. */
const OVER_ROWS = /^(?:stats|multistats|count|top|rare)\b/i;
const CUT = /^(?:head|tail)\b/i;

export interface Chain {
  /** The query up to, not including, the second aggregate — with every group asked for. */
  head: string;
  /** The rest, one stage per aggregate: the aggregate and the pipes that follow it. */
  stages: string[][];
  /** Whether every group was asked for here (the query set no limit of its own). */
  all: boolean;
  /**
   * Set when the first part is a row search, not an aggregate (exqlRowOrder.ts):
   * `pooled` when its limit is the engine's pool and not one the query named.
   */
  rows?: { pooled: boolean; direct?: { head: string; rest: string[] } };
}

/** A query whose aggregate follows a row-shaping pipe, as a chain whose first part reads the rows. */
export function rowsChain(query: string): Chain | null {
  const r = rowsFirst(query);
  return r ? { head: r.head, stages: r.rest.map((seg) => [seg]), all: false, rows: { pooled: r.pooled, direct: r.direct } } : null;
}

/** The parts of a query that aggregates twice — or null when it does not. */
export function chainOf(query: string): Chain | null {
  const segs = splitPipesSafe(query).map((s) => s.trim());
  const first = segs.findIndex((s, i) => i > 0 && AGGREGATE.test(s));
  if (first < 0) return null;
  const second = segs.findIndex((s, i) => i > first && AGGREGATE.test(s));
  if (second < 0 || !OVER_ROWS.test(segs[second])) return null;
  const headSegs = segs.slice(0, second);
  // The engine lists 50 groups unless the query says how many; the next aggregate needs them all.
  const all = !headSegs.slice(first + 1).some((s) => CUT.test(s));
  if (all) headSegs.push(`head ${GROUP_READ_LIMIT}`);
  const stages: string[][] = [];
  for (const s of segs.slice(second)) {
    if (AGGREGATE.test(s) || stages.length === 0) stages.push([s]); else stages[stages.length - 1].push(s);
  }
  return { head: headSegs.join(" | "), stages, all };
}

/**
 * What a query that aggregates twice cannot be given. A `timechart` buckets
 * events by their time, and the rows of an aggregate have none.
 */
export function chainProblems(query: string): string[] {
  const segs = splitPipesSafe(query).map((s) => s.trim());
  const first = segs.findIndex((s, i) => i > 0 && AGGREGATE.test(s));
  if (first < 0) return [];
  const late = segs.find((s, i) => i > first && /^timechart\b/i.test(s));
  return late ? [`timechart: it follows "${segs[first].split(/\s+/)[0]}", whose rows are groups with no time to bucket — put the timechart first, or drop the earlier aggregate`] : [];
}

/**
 * The in-memory aggregate writes its group keys as text, so a count used as a
 * key came back "167" and `sort n desc` put it after "2". A column that held
 * only numbers going in holds numbers coming out.
 */
export function numbersKept(before: readonly any[], after: any[]): any[] {
  if (!before.length || !after.length) return after;
  const numeric = Object.keys(after[0]).filter((k) => {
    let seen = false;
    for (const r of before) { const v = r[k]; if (v == null) continue; if (typeof v !== "number") return false; seen = true; }
    return seen;
  });
  if (!numeric.length) return after;
  return after.map((r) => {
    const out = { ...r };
    for (const k of numeric) if (typeof out[k] === "string" && out[k].trim() !== "" && Number.isFinite(Number(out[k]))) out[k] = Number(out[k]);
    return out;
  });
}

/**
 * One pipe over rows already in hand, as it is written: a cut cuts, a filter
 * filters, a timechart buckets, and anything else is computed by the
 * post-processor. Used when the rows were read first (exqlRowOrder.ts), where
 * the order of the pipes is the whole point.
 */
export function onePipe(rows: any[], segment: string, pipes: any[], deps: Pick<ChainDeps<any>, "run" | "match">): any[] {
  const cmd = segment.split(/\s+/)[0].toLowerCase();
  const n = Number(pipes[0]?.args?.n);
  if (cmd === "head" || cmd === "limit") return rows.slice(0, Number.isFinite(n) ? n : 10);
  if (cmd === "tail") return Number.isFinite(n) && n > 0 ? rows.slice(-n) : [];
  if (cmd === "sample") {
    const pick = [...rows];
    for (let i = pick.length - 1; i > 0; i--) { const j = Math.floor(Math.random() * (i + 1)); [pick[i], pick[j]] = [pick[j], pick[i]]; }
    return pick.slice(0, Number.isFinite(n) ? n : 100);
  }
  if (cmd === "where" && deps.match) {
    const keys = new Set(rows.slice(0, 50).flatMap((r) => Object.keys(r)));
    const named = (f: any) => ({ ...f, field: keys.has(f.field) || !keys.has(String(f.rawField)) ? f.field : String(f.rawField) });
    return rows.filter((r) => pipes.every((p) => p.type === "where_or"
      ? (p.args?.orGroups ?? []).some((g: any[]) => g.every((f) => deps.match!(r, named(f))))
      : p.type === "where" ? deps.match!(r, named(p.args)) : true));
  }
  if (cmd === "sort") return applyAggTrailingPipes(deps.run(rows, pipes.filter((p) => p.type !== "sort")), pipes.filter((p) => p.type === "sort"));
  if (cmd === "timechart") {
    const plan = chartPlan(`logs | ${segment}`, pipes);
    if (!plan) return rows;
    const merged = new Map<string, any>();
    addToChart(merged, rows, plan);
    return finishChart(merged, plan, deps.run);
  }
  return numbersKept(rows, deps.run(rows, pipes));
}

export interface ChainDeps<R> {
  /** The whole engine, for the first aggregate. */
  execute: (query: string) => Promise<R>;
  pipes: (query: string) => any[];
  run: (rows: any[], pipes: any[]) => any[];
  /** Whether a row passes one `where` filter. */
  match?: (row: any, filter: any) => boolean;
  /** True when the long-range tier ranks a sort itself (ClickHouse takes the ORDER BY): its answer stands. */
  ranksItself?: () => boolean;
}

/** Run a query that aggregates twice. */
export async function runChain<R extends { success: boolean; rows?: any[]; totalCount?: number; warnings?: string[]; [k: string]: any }>(
  query: string, chain: Chain, deps: ChainDeps<R>,
): Promise<R> {
  const t0 = Date.now();
  // A ranked `sort | head N` that stays in the resident tier is PostgreSQL's own, exact answer.
  const direct = chain.rows?.direct ? await deps.execute(chain.rows.direct.head) : null;
  if (direct?.success && (!reachesArchive(direct.plan) || deps.ranksItself?.())) chain = { ...chain, stages: chain.rows!.direct!.rest.map((seg) => [seg]), rows: { pooled: false } };
  let first = direct?.success && !chain.rows?.pooled ? direct : await deps.execute(chain.head);
  if (!first.success) return { ...first, query };
  let residentOnly = false;
  if (direct?.success && chain.rows?.pooled && Number(first.totalCount ?? 0) > (first.rows ?? []).length) {
    // More matched than can be ranked together: PostgreSQL's ranking of the resident tier is the better
    // partial answer than a ranking of the newest rows, and is said to be partial.
    first = direct; residentOnly = true;
    chain = { ...chain, stages: chain.rows.direct!.rest.map((seg) => [seg]), rows: { pooled: false } };
  }
  let rows = first.rows ?? [];
  const groups = rows.length;
  const matched = Number(first.totalCount ?? 0);
  for (const stage of chain.stages) {
    const pipes = deps.pipes(["logs", ...stage].join(" | "));
    if (chain.rows) { rows = onePipe(rows, stage[0], pipes, deps); continue; }
    // The post-processor computes; the order and the cut after an aggregate are applied here, as they are after the first.
    rows = applyAggTrailingPipes(numbersKept(rows, deps.run(rows, pipes)), pipes);
  }
  const warnings = (first.warnings ?? []).filter((w) => !/^Showing \d+ of /.test(w));
  if (residentOnly) {
    warnings.push(`The rows before the aggregate were ranked within the resident tier: the range reaches the archive, and more events match than can be ranked together, so the archive's rows were not ranked.`);
  }
  if (chain.rows?.pooled && matched > groups) {
    warnings.push(`Computed over the ${groups.toLocaleString("en-US")} most recent of ${matched.toLocaleString("en-US")} matching rows: a pipe before the aggregate is applied to rows as they are read, ` +
      `so these figures are for the rows read, not for the whole match set. Narrow the time range or add a filter until the query matches fewer than ${ROW_POOL.toLocaleString("en-US")} rows.`);
  }
  if (chain.all && groups >= GROUP_READ_LIMIT) {
    warnings.push(`The first aggregate matched ${GROUP_READ_LIMIT.toLocaleString("en-US")} groups or more and its ${GROUP_READ_LIMIT.toLocaleString("en-US")} largest were read, so the aggregate after it covers those only.`);
  }
  const { aggregation: _a, timechart: _t, ...rest } = first as any;
  if (chain.rows && rest.plan) {
    // The row search's own receipt about its total says nothing of the statistic.
    const { totalCountIsLowerBound: _l, totalPending: _p, totalProgress: _g, ...plan } = rest.plan;
    rest.plan = residentOnly || (chain.rows.pooled && matched > groups) ? { ...plan, incomplete: true } : plan;
  }
  return {
    ...rest, query, rows, totalCount: rows.length, executionMs: Date.now() - t0,
    columns: rows.length ? Object.keys(rows[0]) : [],
    ...(warnings.length ? { warnings } : { warnings: undefined }),
  } as R;
}

/**
 * A row search ranked by a field, re-answered from the rows of every tier when
 * the archive is part of its range (exqlRowOrder.ts, rankedSplit). `first` is
 * the engine's own answer and is returned as it is for any other query.
 */
export async function rankedAcrossTiers<R extends { success: boolean; rows?: any[]; totalCount?: number; warnings?: string[]; [k: string]: any }>(
  first: R, query: string, offset: number, deps: ChainDeps<R>,
): Promise<R> {
  if (!first.success || !reachesArchive(first.plan) || deps.ranksItself?.()) return first;
  const split = rankedSplit(query);
  if (!split) return first;
  // When every match fits the rows read here, this ranking is exact and is used. When it does not,
  // the engine's answer is kept — PostgreSQL's exact ranking of the resident tier, or its pooled
  // ranking of a computed field — and marked incomplete with the reason.
  const fields = [rankKey(split.rest[0]) ?? "the field"];
  const t0 = Date.now();
  const pool = await deps.execute(split.head);
  if (!pool.success) return first;
  let rows = pool.rows ?? [];
  const read = rows.length, matched = Number(pool.totalCount ?? read);
  if (matched > read) {
    // More matched than can be ranked together. The engine's answer ranks what PostgreSQL holds exactly and
    // the archive not at all; it is kept, and no longer called complete.
    const note = `Ranked by ${fields.join(", ")} within the resident tier: the range reaches the archive, and its ${matched.toLocaleString("en-US")} matching events are more than can be ranked together ` +
      `(${read.toLocaleString("en-US")} were read), so a larger or smaller ${fields[0]} may exist among the archived events. Narrow the time range or add a filter.`;
    return { ...first, plan: { ...(first.plan ?? {}), incomplete: true }, warnings: [...(first.warnings ?? []), note] } as R;
  }
  let cut = false;
  for (const seg of split.rest) {
    if (/^(?:head|limit|tail)\b/i.test(seg)) cut = true;
    rows = onePipe(rows, seg, deps.pipes(`logs | ${seg}`), deps);
  }
  // With no limit of its own the search returns a page, as it did.
  const page = Math.max(1, (first.rows ?? []).length || 100);
  if (!cut) rows = rows.slice(Math.max(0, offset), Math.max(0, offset) + page);
  const key = fields[0];
  const warnings = [...(pool.warnings ?? [])];
  const { totalCountIsLowerBound: _l, totalPending: _p, totalProgress: _g, ...plan } = (pool.plan ?? {}) as any;
  return {
    ...pool, query, rows, totalCount: matched, executionMs: (first.executionMs ?? 0) + (Date.now() - t0),
    columns: rows.length ? Object.keys(rows[0]) : first.columns,
    plan: { ...plan, reason: `ranked by ${key} over every matching event, resident and archived (${read.toLocaleString("en-US")})` },
    ...(warnings.length ? { warnings } : { warnings: undefined }),
  } as R;
}
