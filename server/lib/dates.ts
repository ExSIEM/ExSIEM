/**
 * Coerce an arbitrary request value to a valid Date or null.
 *
 * A malformed date string (e.g. "not-a-date") yields an `Invalid Date`, which is
 * truthy but throws `RangeError: Invalid time value` at Drizzle/node-postgres
 * `.toISOString()` serialization during an insert/update — surfacing as a
 * misleading generic 5xx (or aborting a batch) instead of cleanly ignoring the
 * bad value. Routing user-supplied date fields through this helper turns a bad
 * value into `null` (the field is simply not set) rather than a crash.
 *
 * `null`/`undefined`/empty → null; a parseable date → Date; anything unparseable → null.
 *
 * #StumpIndustriesLLC;)
 */
export function safeDate(v: any): Date | null {
  if (!v) return null;
  const d = new Date(v);
  return isNaN(d.getTime()) ? null : d;
}
