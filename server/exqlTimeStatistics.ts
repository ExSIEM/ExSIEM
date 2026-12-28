/**
 * The earliest and latest time of a set of events: `stats min(timestamp),
 * max(timestamp) by user` — first seen and last seen.
 *
 * It answered three different things depending on how the query was worked
 * out (2026-12-28). Two statistics in one `stats` are computed in memory, where
 * a statistic reads numbers and a timestamp is not one: both came back 0. The
 * archive's rows carry a Date, which is a number of milliseconds, so the same
 * query over an archived range answered `min 0, max 1781407863192` — one made
 * up and one unreadable. Only a single statistic, worked out by PostgreSQL,
 * gave a time.
 *
 * A time is now a number of milliseconds wherever a minimum, maximum or range
 * is worked out — so it merges across tiers and sorts like any other number —
 * and is written as an ISO-8601 time on the way out. No events means no time:
 * the cell is null, not 1970.
 *
 * tests/a-statistic-answers-what-was-asked.test.ts §4, §7, §8
 */

/** Fields that hold a time, on a log and on the sources a search can read. */
export const TIME_FIELDS: ReadonlySet<string> = new Set(["timestamp", "createdAt", "updatedAt", "detectedAt", "firstSeen", "lastSeen", "ingestedAt", "resolvedAt", "acknowledgedAt", "closedAt"]);

const ORDERED = new Set(["min", "max", "range"]);

/** The value a statistic reads from a row: a time as milliseconds for min, max and range; anything else as it is. */
export function statCell(row: any, field: string, fn: string): unknown {
  const v = row?.[field];
  if (!ORDERED.has(fn) || !TIME_FIELDS.has(field) || v == null) return v;
  if (v instanceof Date) return v.getTime();
  if (typeof v === "string") { const t = Date.parse(v); return Number.isFinite(t) ? t : v; }
  return v;
}

/**
 * The SQL a statistic reads a field through: a time as milliseconds for min,
 * max and range (PostgreSQL cannot subtract or cast a timestamp as a number,
 * and `range(timestamp)` failed with its error text), anything else unchanged.
 */
export function timeSql(fn: string, field: string | null | undefined, fieldSql: string | null): string | null {
  if (!fieldSql || !field || !ORDERED.has(fn) || !TIME_FIELDS.has(field)) return fieldSql;
  return `(extract(epoch from ${fieldSql}) * 1000)::bigint`;
}

interface PipeLike { type: string; args?: any }

/** The result columns that are the earliest or latest of a time field, for the first aggregate of a query. */
export function timeStatLabels(pipes: readonly PipeLike[]): string[] {
  const agg = pipes.find((p) => p.type === "stats" || p.type === "multistats");
  if (!agg) return [];
  const edge = (fn: unknown, field: unknown) => (fn === "min" || fn === "max") && typeof field === "string" && TIME_FIELDS.has(field);
  if (agg.type === "multistats") {
    return (agg.args?.fns ?? []).filter((f: any) => edge(String(f.fn).toLowerCase(), f.field)).map((f: any) => String(f.as));
  }
  const fn = String(agg.args?.fn ?? "count").toLowerCase(), field = agg.args?.fnField;
  return edge(fn, field) ? [String(agg.args?.fnAlias || `${fn}_${agg.args?.fnText ?? field}`)] : [];
}

/** One cell as a time: a Date or milliseconds become ISO-8601; 0 (nothing to take the minimum of) becomes null. */
export function asTime(v: unknown): unknown {
  if (v instanceof Date) return Number.isFinite(v.getTime()) ? v.toISOString() : null;
  if (typeof v === "string" && /^\d{11,}(\.\d+)?$/.test(v)) v = Number(v);
  if (typeof v === "number") return v > 0 && Number.isFinite(v) ? new Date(v).toISOString() : null;
  return v;
}

/** A result with its earliest/latest columns written as times. */
export function timesWritten<R extends { success: boolean; rows?: any[] }>(res: R, pipes: readonly PipeLike[]): R {
  if (!res.success || !res.rows?.length) return res;
  const labels = timeStatLabels(pipes).filter((l) => l in res.rows![0]);
  if (!labels.length) return res;
  return { ...res, rows: res.rows.map((r) => { const o = { ...r }; for (const l of labels) o[l] = asTime(o[l]); return o; }) };
}

const TEXT_STATISTICS = new Set(["values", "list", "first", "last", "mode"]);

/**
 * A statistic PostgreSQL worked out, as a number. Its `numeric` type arrives as
 * text, so `stats sum(port)` answered "992911" in quotes and `avg(port)` "498.45"
 * — while the same statistic beside another one, or over an archived range,
 * answered a number to four places. One query, one type, one precision.
 */
export function statNumber(fn: string, v: unknown): unknown {
  if (TEXT_STATISTICS.has(fn) || typeof v !== "string" || v.trim() === "" || !Number.isFinite(Number(v))) return v;
  return parseFloat(Number(v).toFixed(4));
}
