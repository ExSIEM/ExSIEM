/**
 * Convert a `<input type="datetime-local">` value to an ISO-8601 instant.
 *
 * The input yields `YYYY-MM-DDTHH:mm` with NO zone. The server pins its
 * process to UTC and parses with `new Date(v)`, which reads a zone-less string
 * as UTC — so an analyst in UTC-5 who searched "14:00–15:00" got the 09:00
 * window, and a case SLA deadline of 17:00 was stored as 17:00 Z (12:00 local)
 * and breached five hours early. The browser is the one place where the
 * zone-less string is parsed correctly (as the user's local time); convert
 * here and send an unambiguous instant.
 */
export function localInputToIso(value: string | undefined | null): string | undefined {
  if (!value) return undefined;
  const d = new Date(value);
  if (Number.isNaN(d.getTime())) return undefined;
  return d.toISOString();
}
