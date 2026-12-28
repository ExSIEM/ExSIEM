/**
 * A `timechart` of a value: `timechart span=1h avg(bytes)`.
 *
 * The reference listed `count, avg, sum, min, max` as the functions a timechart
 * takes. The parser looked for those words standing alone, so `avg(bytes)` was
 * not one of them, and every bucket was counted whatever was asked
 * (2026-12-28): `timechart span=1h avg(port)`, `sum(port)`, `dc(user)` and
 * `p95(port)` all drew the same line — the number of events — under no label
 * that said so. A chart of traffic volume that is really a chart of event
 * counts is read as the thing it was asked for.
 *
 * sum, avg, min and max of a field are now computed, in PostgreSQL and over the
 * archive alike, from four numbers a bucket can be added up from: the sum of
 * the field's numeric values, how many there were, the smallest and the
 * largest. Anything else is refused by the validator (exqlPipeArgChecks.ts).
 *
 * A bucket in which no event carries a number has no average, minimum or
 * maximum: the cell is null, not 0. Its sum is 0.
 *
 * tests/a-statistic-answers-what-was-asked.test.ts §2, §6
 */

/** The statistics of a field a timechart can draw. */
export const CHART_VALUE_FNS: ReadonlySet<string> = new Set(["sum", "avg", "min", "max"]);
/** The engine's own request for a bucket's four numbers, used to merge tiers. */
export const CHART_PARTS_FN = "parts";

export interface ChartParts { s: number; n: number; lo: number | null; hi: number | null }

export const noParts = (): ChartParts => ({ s: 0, n: 0, lo: null, hi: null });

/** What the engine's statistics count as a number (computeStatValue's rule). */
const isNumber = (v: unknown) => v !== null && v !== undefined && String(v).trim() !== "" && Number.isFinite(Number(v));

/** Add one event's value to a bucket. */
export function addValue(p: ChartParts, v: unknown): void {
  if (!isNumber(v)) return;
  const x = Number(v);
  p.s += x; p.n += 1;
  if (p.lo === null || x < p.lo) p.lo = x;
  if (p.hi === null || x > p.hi) p.hi = x;
}

/** Add a bucket a tier already worked out. */
export function addParts(p: ChartParts, q: ChartParts): void {
  p.s += q.s; p.n += q.n;
  if (q.lo !== null && (p.lo === null || q.lo < p.lo)) p.lo = q.lo;
  if (q.hi !== null && (p.hi === null || q.hi > p.hi)) p.hi = q.hi;
}

/** The statistic of a bucket. */
export function chartValue(fn: string, p: ChartParts): number | null {
  switch (fn) {
    case "sum": return parseFloat(p.s.toFixed(4));
    case "avg": return p.n ? parseFloat((p.s / p.n).toFixed(4)) : null;
    case "min": return p.lo;
    case "max": return p.hi;
    default: return null;
  }
}

/** A SQL expression that is the field's value as a number, or NULL when it is not one. */
export function numericSql(fieldSql: string): string {
  return `(CASE WHEN (${fieldSql})::text ~ '^\\s*-?[0-9]+(\\.[0-9]+)?\\s*$' THEN (${fieldSql})::text::float8 END)`;
}

/** The four aggregates of a bucket, as SQL text keyed by the column they are selected as. */
export function partsSql(fieldSql: string): { vs: string; vn: string; vlo: string; vhi: string } {
  const x = numericSql(fieldSql);
  return { vs: `coalesce(sum(${x}), 0)::float8`, vn: `count(${x})::int`, vlo: `min(${x})`, vhi: `max(${x})` };
}

const num = (v: unknown): number | null => (v === null || v === undefined || !Number.isFinite(Number(v)) ? null : Number(v));

/** A bucket's four numbers from the columns partsSql selected. */
export function partsFromSql(r: any): ChartParts {
  return { s: num(r.vs) ?? 0, n: num(r.vn) ?? 0, lo: num(r.vlo), hi: num(r.vhi) };
}

/** A bucket's four numbers from a row the engine answered `parts(field)` with — or null when it is not one. */
export function partsFromRow(r: any): ChartParts | null {
  if (!r || !("__n" in r)) return null;
  return { s: num(r.__s) ?? 0, n: num(r.__n) ?? 0, lo: num(r.__lo), hi: num(r.__hi) };
}

/**
 * The cells a timechart row carries beside its count: the statistic under its
 * label, or — for the engine's own `parts` request — the four numbers.
 */
export function chartCells(args: { fn?: string; fnLabel?: string } | undefined, p: ChartParts | null): Record<string, number | null> {
  const fn = String(args?.fn ?? "count").toLowerCase();
  if (!p) return {};
  if (fn === CHART_PARTS_FN) return { __s: p.s, __n: p.n, __lo: p.lo, __hi: p.hi };
  if (!CHART_VALUE_FNS.has(fn)) return {};
  return { [args?.fnLabel || fn]: chartValue(fn, p) };
}
