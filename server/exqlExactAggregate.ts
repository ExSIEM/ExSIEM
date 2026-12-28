/**
 * An aggregate is over every matching row, or it says it is not.
 *
 * Found by asking PostgreSQL the same questions as ExQL over one week of
 * 436,430 simulated events (2026-12-23). Four shapes answered with numbers that
 * were not the numbers, and none of them said so:
 *
 *   stats count, distinct(user) by category     syslog 44,628 — the table holds 145,425
 *   count by source | where count > 5000        2 sources, one with 16,339 — 9 sources, 74,427
 *   eval hour = strftime(…) | count by hour     9 hours of 223 — 24 hours of ~1,560
 *   count by category                           50 groups, totalCount 50 — 201 groups
 *
 * The first three were worked out in memory over a pool of the newest rows
 * (50,000; 50,000; 2,000). The pool exists for pipes that have no SQL form, but
 * two of these have one, and all three reported the sample as the answer:
 *
 *   - `stats`/`multistats` with several functions never went to SQL at all.
 *     `exactMultistats` builds the GROUP BY when every field is a column or a
 *     document path and nothing computed comes before it.
 *   - a `where` on the aggregate's own output (`where count > 5000`) was filed
 *     with the filters on computed fields, which forces the pool. It is a filter
 *     on the aggregated rows: `isPostAggregateWhere` keeps it out of that list
 *     and `finishAggregate` applies it after the database has counted.
 *   - an aggregate that really must be pooled (grouping by an `eval`/`rex`/`bin`
 *     field) keeps its pool — now the same 50,000 as its siblings — and
 *     `pooledAggregateWarning` says how much of the match set it read.
 *
 * The fourth: a grouped count read the 50 largest groups and reported 50 as the
 * total, and a `sort`/`head` after it worked on those 50 only, so
 * `count by user | sort count asc | head 5` was the smallest five of the largest
 * fifty. The groups are now read up to GROUP_READ_LIMIT, the trailing pipes run
 * over all of them, and a result still cut to the display default says how many
 * groups there are.
 *
 * tests/an-aggregate-counts-every-matching-row.test.ts runs each shape against
 * a seeded tenant and compares it with the database.
 */
import { timeSql } from "./exqlTimeStatistics";
import { sql } from "drizzle-orm";
import { db } from "./db";
import type { Filter } from "./exqlEngine";
import { fieldSqlExpr } from "./exqlFieldSql";
import { SECURITY_LOG_DB_FIELDS, LOG_DERIVED_ROW_FIELDS } from "./exqlLogColumns";
import { isAggregatableJsonbPath } from "./exqlPayloadFields";

type PipeLike = { type: string; args: any };

/** Groups read from the database before trailing pipes run. */
export const GROUP_READ_LIMIT = 10_000;
/** Groups shown when the query names no `head`/`tail` (unchanged). */
export const GROUP_DISPLAY_DEFAULT = 50;

const AGG_TYPES = new Set(["count", "top", "rare", "stats", "multistats"]);
/** Pipes that may sit before an aggregate and still leave it expressible in SQL. */
const SQL_SAFE_BEFORE = new Set(["where", "where_or", "sort", "timeline", "format"]);

const isRowField = (f: string | undefined): boolean =>
  !!f && (SECURITY_LOG_DB_FIELDS.has(f) || f.startsWith("np.") || f.startsWith("rp."));

/** The first aggregating pipe of a query, if any. */
export function firstAggregate<P extends PipeLike>(pipes: readonly P[]): P | undefined {
  return pipes.find((p) => AGG_TYPES.has(p.type));
}

/** Field names a pipe adds to its rows. */
function produced(p: PipeLike): string[] {
  const out = [p.args?.name, p.args?.as, p.args?.fnAlias].filter((x) => typeof x === "string") as string[];
  if (p.type === "rex" || p.type === "extract") {
    for (const m of String(p.args?.pattern ?? "").replace(/\(\?P</g, "(?<").matchAll(/\(\?<(\w+)>/g)) out.push(m[1]);
  }
  return out;
}

/**
 * True for a `where` that filters the aggregate's OUTPUT: it comes after the
 * aggregate and names something no log row carries and no pipe BEFORE the
 * aggregate computed — `count`, an `as` alias, `distinct_sourceIp`, or a field
 * an `eval` after the aggregate derives from them.
 */
export function isPostAggregateWhere(
  pipes: readonly PipeLike[], pipe: PipeLike, field: string, reserved: ReadonlySet<string>,
): boolean {
  const agg = firstAggregate(pipes);
  if (!agg || pipe.type !== "where") return false;
  const at = pipes.indexOf(agg);
  if (pipes.indexOf(pipe) < at) return false;
  if (isRowField(field) || LOG_DERIVED_ROW_FIELDS.has(field) || reserved.has(field)) return false;
  const before = new Set(pipes.slice(0, at).flatMap(produced));
  return !before.has(field) && !before.has(String(pipe.args?.rawField ?? field));
}

/** How many groups to read: `top N`/`rare N` read N, everything else reads them all (bounded). */
export function groupReadLimit(pipe: PipeLike): number {
  if (pipe.type === "top" || pipe.type === "rare") return Math.min(Math.max(1, pipe.args?.n || GROUP_DISPLAY_DEFAULT), 1000);
  return GROUP_READ_LIMIT + 1;
}

function compare(a: any, b: any): number {
  if (a == null && b == null) return 0;
  if (a == null) return 1;
  if (b == null) return -1;
  return typeof a === "number" && typeof b === "number" ? a - b : String(a).localeCompare(String(b));
}

/** Pipes that reshape aggregated rows; they run through the engine's own post-processor. */
const RESHAPING = new Set(["transpose", "eval", "rename", "replace", "coalesce", "addtotals", "fillnull",
  "delta", "accum", "eventstats", "streamstats", "sample", "bin", "format", "join"]);

/**
 * `merged`: the groups were put together OUTSIDE the database (slices of a
 * window, or the resident tier plus the archive). Nothing after the aggregate
 * was applied by SQL, so nothing may be skipped on the assumption that it was.
 */
type Tail = { match: (row: any, f: Filter) => boolean; run: (rows: any[], pipes: PipeLike[]) => any[]; merged?: boolean };

/**
 * The pipes after an aggregate, IN THE ORDER THEY WERE WRITTEN, over all of its
 * groups: a `where` on its output, `sort`, `head`, `tail`, and the reshaping
 * pipes between them. (They used to run as "sort, then head/tail, then every
 * eval" whatever the order, so `eval pct = … | where pct > 5` filtered on a
 * field that did not exist yet.)
 */
function runAfter(rows: any[], after: readonly PipeLike[], t: Tail): { rows: any[]; sliced: boolean; filtered: boolean; unapplied: boolean } {
  let out = rows, sliced = false, filtered = false, unapplied = false;
  let batch: PipeLike[] = [];
  const flush = () => { if (batch.length) { out = t.run(out, batch); batch = []; } };
  for (const p of after) {
    if (RESHAPING.has(p.type)) { batch.push(p); continue; }
    if (p.type === "where_or" && t.merged) {
      // `where count > 100 OR count < 0` after the aggregate. On merged groups it
      // was skipped — every group survived (EXSIEM-121-01). It is evaluated here
      // when each field it reads is a column of the groups; otherwise it cannot be.
      flush();
      const groups: Filter[][] = p.args?.orGroups ?? [];
      const keys = new Set(out.flatMap((r) => Object.keys(r)));
      const col = (f: Filter) => (keys.has(f.field) ? f.field : keys.has(String(f.rawField)) ? String(f.rawField) : null);
      if (out.length > 0 && groups.some((g) => g.some((f) => col(f) === null))) { unapplied = true; continue; }
      out = out.filter((r) => groups.some((g) => g.every((f) => t.match(r, { ...f, field: col(f) ?? f.field }))));
      filtered = true;
      continue;
    }
    if (p.type !== "where" && p.type !== "sort" && p.type !== "head" && p.type !== "tail") continue;
    flush();
    if (p.type === "where") {
      const f = p.args as Filter;
      const keys = new Set(out.flatMap((r) => Object.keys(r)));
      const name = keys.has(f.field) ? f.field : keys.has(String(f.rawField)) ? String(f.rawField) : null;
      // A filter on a log column was applied by the database, before the grouping
      // — unless the groups were merged outside it. Then a group KEY is filtered
      // here (`stats count by category | where category = "authentication"` kept
      // every category, EXSIEM-121-01); a column the groups do not carry must have
      // been applied before grouping by whoever merged them (slicePlan().pre).
      if (isRowField(f.field) || LOG_DERIVED_ROW_FIELDS.has(f.field)) {
        if (t.merged && name) { out = out.filter((r) => t.match(r, { ...f, field: name })); filtered = true; }
        continue;
      }
      out = name ? out.filter((r) => t.match(r, { ...f, field: name })) : [];
      filtered = true;
    } else if (p.type === "sort") {
      const sf = keysOf(out).has(p.args.field) ? p.args.field : String(p.args.rawField ?? p.args.field), asc = p.args.direction === "asc";
      out = [...out].sort((a, b) => (a[sf] == null || b[sf] == null) ? compare(a[sf], b[sf]) : asc ? compare(a[sf], b[sf]) : -compare(a[sf], b[sf]));
    } else if (p.type === "head") { out = out.slice(0, p.args.n); sliced = true; }
    else { out = p.args.n > 0 ? out.slice(-p.args.n) : []; sliced = true; }
  }
  flush();
  return { rows: out, sliced, filtered, unapplied };
}

/** True for a `where` after an aggregate that reads a log column — one the database applies before grouping. */
export function isTrailingRowFilter(p: PipeLike): boolean {
  return p.type === "where" && (isRowField(p.args?.field) || LOG_DERIVED_ROW_FIELDS.has(p.args?.field));
}
const keysOf = (rows: any[]): Set<string> => new Set(rows.length ? Object.keys(rows[0]) : []);

const many = (n: number) => n.toLocaleString("en-US");

/**
 * Finish a single-statistic aggregate: run the pipes that follow it, report how
 * many groups there are, and say so when fewer are shown.
 */
export function finishAggregate(
  rows: any[], agg: PipeLike, allPipes: readonly PipeLike[] | undefined, t: Tail,
): { rows: any[]; total: number; notice: string | null; unapplied?: boolean } {
  const inQuery = allPipes ? firstAggregate(allPipes) : undefined;
  const after = allPipes && inQuery ? allPipes.slice(allPipes.indexOf(inQuery) + 1) : [];
  const ranked = agg.type === "top" || agg.type === "rare";
  const overRead = !ranked && rows.length > GROUP_READ_LIMIT;
  const r = runAfter(overRead ? rows.slice(0, GROUP_READ_LIMIT) : rows, after, t);
  let out = r.rows;
  const total = out.length;
  const notices: string[] = [];
  if (overRead) notices.push(`More than ${many(GROUP_READ_LIMIT)} groups matched; the ${many(GROUP_READ_LIMIT)} largest were read, so a sort or filter after the aggregate covers those only.`);
  if (!r.sliced && !ranked && !agg.args?.totalOnly && agg.type !== "multistats" && out.length > GROUP_DISPLAY_DEFAULT) {
    notices.push(`Showing ${GROUP_DISPLAY_DEFAULT} of ${many(total)}${overRead ? "+" : ""} groups — add "| head N" to list more.`);
    out = out.slice(0, GROUP_DISPLAY_DEFAULT);
  }
  return { rows: out, total, notice: notices.length ? notices.join(" ") : null, unapplied: r.unapplied };
}

/**
 * `sort` + `head`/`tail` over merged aggregate rows — the cross-tier COUNT
 * fan-out's trailing step (moved here from exqlEngine.ts, unchanged).
 */
export function applyAggTrailingPipes(rows: any[], allPipes?: readonly PipeLike[]): any[] {
  if (!allPipes) return rows;
  let out = rows;
  const sortPipeDown = allPipes.find(p => p.type === "sort");
  if (sortPipeDown) {
    const sf = sortPipeDown.args.field, sd = sortPipeDown.args.direction;
    out = [...out].sort((a, b) => {
      const av = a[sf], bv = b[sf];
      if (av === null && bv === null) return 0;
      if (av === null) return 1;
      if (bv === null) return -1;
      const diff = typeof av === "number" && typeof bv === "number" ? av - bv : String(av).localeCompare(String(bv));
      return sd === "asc" ? diff : -diff;
    });
  }
  for (const pipe of allPipes) {
    if (pipe.type === "head") out = out.slice(0, pipe.args.n);
    else if (pipe.type === "tail") out = pipe.args.n > 0 ? out.slice(-pipe.args.n) : [];
  }
  return out;
}

/** Text guarded into a number, the way the in-memory statistics read a value. */
const numeric = (expr: string): string =>
  `(CASE WHEN (${expr})::text ~ '^-?[0-9]+(\\.[0-9]+)?$' THEN (${expr})::text::numeric END)`;

/** One statistic as SQL, with the rounding and empty-group value the in-memory multistats gives. */
function statSql(fn: string, expr: string | null): string | null {
  if (fn === "count") return expr ? `count(${expr})::int` : "count(*)::int"; // count(field): the events that carry it
  if (!expr) return null;
  const n = numeric(expr);
  const pm = /^p(\d{1,3})$/.exec(fn);
  if (pm || fn === "median") {
    const frac = pm ? Math.min(1, Math.max(0, Number(pm[1]) / 100)) : 0.5;
    return `coalesce(round((percentile_cont(${frac}) within group (order by ${n}))::numeric, 2), 0)::float8`;
  }
  switch (fn) {
    case "sum": return `coalesce(sum(${n}), 0)::float8`;
    case "sumsq": return `coalesce(sum(${n} * ${n}), 0)::float8`;
    case "avg": case "mean": return `coalesce(round(avg(${n}), 4), 0)::float8`;
    case "min": return `coalesce(min(${n}), 0)::float8`;
    case "max": return `coalesce(max(${n}), 0)::float8`;
    case "stddev": case "std": return `coalesce(round(stddev_pop(${n}), 4), 0)::float8`;
    case "variance": return `coalesce(round(var_pop(${n}), 4), 0)::float8`;
    case "range": return `coalesce(max(${n}) - min(${n}), 0)::float8`;
    case "dc": case "distinct": return `count(distinct (${expr})::text)::int`;
    case "values": return `coalesce(array_to_string(array_agg(distinct (${expr})::text) filter (where (${expr}) is not null), ', '), '')`;
    case "mode": return `mode() within group (order by ${expr})`;
    case "first": return `(array_agg(${expr} order by "timestamp" desc, "id" desc))[1]`;
    case "last": return `(array_agg(${expr} order by "timestamp" asc, "id" asc))[1]`;
    // `list` keeps every value of every row: no bounded SQL form, so it stays pooled.
    default: return null;
  }
}

/**
 * `stats f1, f2 by k` / `multistats …` as one GROUP BY over every matching row.
 *
 * Returns null when the query is not expressible that way — a field that is not
 * a column or document path, a function with no bounded SQL form, or a pipe
 * before the aggregate that computes or reshapes rows — and the caller keeps its
 * pooled path. `finish` runs the pipes that follow over the aggregated rows.
 */
export async function exactMultistats(opts: {
  table: any; where: any; pipes: readonly PipeLike[]; blocked: boolean; tail: Tail;
}): Promise<{ rows: any[]; total: number; notice: string | null } | null> {
  const { pipes } = opts;
  const ms = pipes.find((p) => p.type === "multistats");
  if (!ms || opts.blocked) return null;
  const at = pipes.indexOf(ms);
  if (pipes.slice(0, at).some((p) => !SQL_SAFE_BEFORE.has(p.type))) return null;
  // A filter on a row field AFTER the aggregate was pushed into the scan by the
  // caller; only a filter on a group key means the same thing there.
  const byFields: string[] = (ms.args.byFields ?? []).map((f: string) => (f === "severity" ? "level" : f));
  if (pipes.slice(at + 1).some((p) => p.type === "where" && isRowField(p.args?.field) && !byFields.includes(p.args.field))) return null;
  if (pipes.slice(at + 1).some((p) => p.type === "where_or" || AGG_TYPES.has(p.type))) return null;
  const usable = (f: string) => SECURITY_LOG_DB_FIELDS.has(f) || isAggregatableJsonbPath(f);
  if (!byFields.every(usable)) return null;
  const fns: Array<{ fn: string; field?: string; as: string }> = ms.args.fns ?? [];
  const cols: string[] = [];
  for (const f of fns) {
    if (f.field && !usable(f.field)) return null;
    const s = statSql(f.fn, f.field ? timeSql(f.fn, f.field, fieldSqlExpr(f.field)) : null); // a time is read as milliseconds
    if (!s) return null;
    cols.push(s);
  }
  if (cols.length === 0) return null;
  const keySql = byFields.map((f) => fieldSqlExpr(f));
  const select = [...keySql.map((k, i) => `${k} as k${i}`), ...cols.map((c, i) => `${c} as v${i}`)].join(", ");
  const group = keySql.length ? sql` group by ${sql.raw(keySql.map((_, i) => String(i + 1)).join(", "))}` : sql``;
  const order = keySql.length ? sql` order by ${sql.raw(String(keySql.length + 1))} desc nulls last, ${sql.raw(keySql.map((_, i) => String(i + 1)).join(", "))}` : sql``;
  const q = sql`select ${sql.raw(select)} from ${opts.table}${opts.where ? sql` where ${opts.where}` : sql``}${group}${order} limit ${GROUP_READ_LIMIT + 1}`;
  const res: any = await db.execute(q);
  const raw: any[] = Array.isArray(res) ? res : (res.rows ?? []);
  const overRead = raw.length > GROUP_READ_LIMIT;
  const original: string[] = ms.args.byFields ?? [];
  const rows = (overRead ? raw.slice(0, GROUP_READ_LIMIT) : raw).map((r) => {
    const row: Record<string, any> = {};
    original.forEach((f, i) => { row[f] = r[`k${i}`]; });
    fns.forEach((f, i) => { const v = r[`v${i}`]; row[f.as] = typeof v === "string" && /^-?\d+(\.\d+)?$/.test(v) && f.fn !== "values" && f.fn !== "first" && f.fn !== "last" && f.fn !== "mode" ? Number(v) : v; });
    return row;
  });
  const groups = rows.length;
  const r = runAfter(rows, pipes.slice(at + 1), opts.tail);
  return {
    rows: r.rows, total: r.sliced || r.filtered ? r.rows.length : groups,
    notice: overRead ? `More than ${many(GROUP_READ_LIMIT)} groups matched; the ${many(GROUP_READ_LIMIT)} largest by the first statistic were read.` : null,
  };
}

const STAT_FUNCTIONS = /^(?:count|sum|avg|mean|min|max|median|mode|stddev|std|variance|range|values|list|first|last|sumsq|dc|distinct|distinct_count|p\d{1,3})$/i;

/**
 * Function names in a `stats`-family segment that are not statistics. An
 * unknown one fell through to a row count labelled with its name —
 * `stats bogus(port)` answered `bogus_port: 719191`.
 */
export function unknownStatFunctions(segment: string): string[] {
  const body = segment.replace(/"[^"]*"|'[^']*'/g, "").replace(/\sby\s[\s\S]*$/i, "");
  return [...new Set([...body.matchAll(/\b([A-Za-z_]\w*)\s*\(/g)].map((m) => m[1]).filter((n) => !STAT_FUNCTIONS.test(n)))];
}

/**
 * The warning for an aggregate worked out in memory over a pool that did not
 * hold every matching row. Null when the pool held them all — the answer is
 * then exact and there is nothing to say.
 */
export function pooledAggregateWarning(what: string, read: number, matched: number): string | null {
  if (!(matched > read) || read <= 0) return null;
  const n = (x: number) => x.toLocaleString("en-US");
  return `Computed over the ${n(read)} most recent of ${n(matched)} matching rows: ${what} is worked out in memory ` +
    `because it reads a value the database does not store as a column, so these figures are for that sample, ` +
    `not for the whole match set. Narrow the time range or add a filter until the query matches fewer than ${n(read)} rows.`;
}

/**
 * The group keys of an in-memory multi-statistic pipe, as the rows carry them.
 *
 * `eval host = lower(source) | stats sum(port) as s, count as c by host`
 * returned ONE group. `host` is also a spelling of the `hostname` column, so
 * the parser normalised the key to `hostname` — and the rows carry the field
 * the eval made, `host`. Every row grouped under "no value". (A single
 * statistic already fell back to the name as written.) Where the rows carry
 * the name as written, that is the key.
 */
export function groupKeysAsCarried(args: { byFields?: string[]; rawByFields?: string[] }, rows: readonly any[]): string[] {
  const sample = rows.slice(0, 50);
  return (args.byFields ?? []).map((f, i) => {
    const raw = args.rawByFields?.[i];
    return raw && raw !== f && sample.some((r) => r != null && raw in r) ? raw : f;
  });
}
