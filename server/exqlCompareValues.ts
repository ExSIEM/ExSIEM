/**
 * The two sides of `<`, `<=`, `>`, `>=` as numbers — for rows compared in memory.
 *
 * The in-memory comparator converted both sides with Number(). A timestamp
 * compared with an ISO string — `where timestamp >= "2019-02-01T00:00:00Z"` —
 * became a comparison with NaN, which is false for every row: over the archive,
 * where rows are filtered in memory, the predicate matched nothing, and the
 * count that followed was a complete-looking zero where four events matched
 * (EXSIEM-121-02). PostgreSQL answers the same predicate correctly, because the
 * SQL builder knows a timestamp column: a date string is a timestamp, a bare
 * number is epoch seconds. This is that rule, for rows.
 */
const TIMESTAMP_FIELDS = new Set(["timestamp", "createdAt", "created_at", "updatedAt", "updated_at", "aiTriagedAt", "ai_triaged_at",
  "firstSeen", "first_seen", "lastSeen", "last_seen", "_time", "@timestamp"]);
const DATE_SHAPED = /^\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?)?(?:Z|[+-]\d{2}:?\d{2})?$/;

/** An instant in epoch milliseconds, or NaN. A bare number is epoch SECONDS, as the SQL path reads it. */
function instant(v: unknown, bareNumberIsSeconds: boolean): number {
  if (v instanceof Date) return v.getTime();
  if (typeof v === "number") return bareNumberIsSeconds ? v * 1000 : v;
  const s = String(v ?? "").trim();
  if (!s) return NaN;
  if (DATE_SHAPED.test(s)) {
    // A date-time with no zone is UTC, as `::timestamp` reads it on a UTC server.
    const zoned = /(?:Z|[+-]\d{2}:?\d{2})$/.test(s) || !/[T ]\d{2}:/.test(s) ? s : `${s.replace(" ", "T")}Z`;
    return Date.parse(zoned.replace(" ", "T"));
  }
  const n = Number(s);
  return Number.isFinite(n) ? (bareNumberIsSeconds ? n * 1000 : n) : NaN;
}

/**
 * [row value, compared value] as numbers. Timestamp semantics when the field is
 * a timestamp, or when the row's value is a Date, or when the compared value is
 * date-shaped; plain numbers otherwise. NaN on either side means "not comparable".
 */
export function orderOperands(rowValue: unknown, compared: unknown, ...fields: Array<string | undefined>): [number, number] {
  const temporal = fields.some((f) => !!f && TIMESTAMP_FIELDS.has(f)) || rowValue instanceof Date
    || (typeof compared === "string" && DATE_SHAPED.test(compared.trim()) && /\d{4}-\d{2}-\d{2}/.test(String(rowValue ?? "")));
  if (!temporal) return [Number(rowValue), Number(compared)];
  // The row's own value is an instant already (a Date, an ISO string, or epoch ms from a reader).
  return [instant(rowValue, false), instant(compared, true)];
}
