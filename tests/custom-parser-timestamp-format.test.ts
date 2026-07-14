import { parseTimestampWithFormat } from "../server/customParserEngine";

let pass = 0, fail = 0;
function eq(label: string, got: string | null, want: string | null) {
  if (got === want) { pass++; }
  else { fail++; console.log(`FAIL ${label}: got ${got} want ${want}`); }
}
const iso = (d: Date | null) => d ? d.toISOString() : null;

// EU day/month order — the classic case JS Date misparses or rejects
eq("DD/MM/YYYY 13th", iso(parseTimestampWithFormat("13/06/2026", "DD/MM/YYYY")), "2026-06-13T00:00:00.000Z");
eq("DD/MM/YYYY HH:mm:ss", iso(parseTimestampWithFormat("06/03/2026 14:30:05", "DD/MM/YYYY HH:mm:ss")), "2026-03-06T14:30:05.000Z");
// ISO-ish explicit
eq("YYYY-MM-DD HH:mm:ss", iso(parseTimestampWithFormat("2026-01-02 03:04:05", "YYYY-MM-DD HH:mm:ss")), "2026-01-02T03:04:05.000Z");
// syslog-style month name
const _yr = new Date().getUTCFullYear();
eq("MMM D HH:mm:ss (year-less→current)", iso(parseTimestampWithFormat("Mar 5 07:08:09", "MMM D HH:mm:ss")), `${_yr}-03-05T07:08:09.000Z`);
// 12-hour with AM/PM
eq("12h PM", iso(parseTimestampWithFormat("2026-07-14 01:15:00 PM", "YYYY-MM-DD hh:mm:ss A")), "2026-07-14T13:15:00.000Z");
eq("12h AM midnight", iso(parseTimestampWithFormat("2026-07-14 12:00:00 AM", "YYYY-MM-DD hh:mm:ss A")), "2026-07-14T00:00:00.000Z");
// millis
eq("with SSS", iso(parseTimestampWithFormat("2026-07-14T10:20:30.456", "YYYY-MM-DDTHH:mm:ss.SSS")), "2026-07-14T10:20:30.456Z");
// explicit offset honored
eq("offset +05:30", iso(parseTimestampWithFormat("2026-07-14 10:00:00 +05:30", "YYYY-MM-DD HH:mm:ss ZZ")), "2026-07-14T04:30:00.000Z");
eq("offset Z", iso(parseTimestampWithFormat("2026-07-14 10:00:00 Z", "YYYY-MM-DD HH:mm:ss Z")), "2026-07-14T10:00:00.000Z");
// epoch
eq("epoch X", iso(parseTimestampWithFormat("1752489630", "X")), new Date(1752489630000).toISOString());
// YY two-digit year
eq("YY", iso(parseTimestampWithFormat("14/07/26", "DD/MM/YY")), "2026-07-14T00:00:00.000Z");
// mismatch → null (caller falls back)
eq("mismatch null", iso(parseTimestampWithFormat("not a date", "YYYY-MM-DD")), null);
eq("impossible month → null", iso(parseTimestampWithFormat("2026-13-01", "YYYY-MM-DD")), null);
eq("empty → null", iso(parseTimestampWithFormat("", "YYYY-MM-DD")), null);

console.log(`\ncustom-parser timestamp-format: ${pass} passed, ${fail} failed`);
if (fail > 0) process.exit(1);
