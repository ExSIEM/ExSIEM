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

export interface ChainDeps<R> {
  /** The whole engine, for the first aggregate. */
  execute: (query: string) => Promise<R>;
  pipes: (query: string) => any[];
  run: (rows: any[], pipes: any[]) => any[];
}

/** Run a query that aggregates twice. */
export async function runChain<R extends { success: boolean; rows?: any[]; totalCount?: number; warnings?: string[]; [k: string]: any }>(
  query: string, chain: Chain, deps: ChainDeps<R>,
): Promise<R> {
  const t0 = Date.now();
  const first = await deps.execute(chain.head);
  if (!first.success) return { ...first, query };
  let rows = first.rows ?? [];
  const groups = rows.length;
  for (const stage of chain.stages) {
    const pipes = deps.pipes(["logs", ...stage].join(" | "));
    // The post-processor computes; the order and the cut after an aggregate are applied here, as they are after the first.
    rows = applyAggTrailingPipes(numbersKept(rows, deps.run(rows, pipes)), pipes);
  }
  const warnings = (first.warnings ?? []).filter((w) => !/^Showing \d+ of /.test(w));
  if (chain.all && groups >= GROUP_READ_LIMIT) {
    warnings.push(`The first aggregate matched ${GROUP_READ_LIMIT.toLocaleString("en-US")} groups or more and its ${GROUP_READ_LIMIT.toLocaleString("en-US")} largest were read, so the aggregate after it covers those only.`);
  }
  const { aggregation: _a, timechart: _t, ...rest } = first as any;
  return {
    ...rest, query, rows, totalCount: rows.length, executionMs: Date.now() - t0,
    columns: rows.length ? Object.keys(rows[0]) : [],
    ...(warnings.length ? { warnings } : { warnings: undefined }),
  } as R;
}
