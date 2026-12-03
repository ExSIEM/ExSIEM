/** ExSIEM — release regression test. */
/**
 * CEF `rt=` / LEEF `devTime=` without a year, with a zone, or with a LEEF
 * `devTimeFormat` must land on the instant the device meant.
 *
 * The ArcSight CEF spec allows `MMM dd HH:mm:ss[.SSS] [zzz]` — no year. Both
 * parsers handed that to `new Date()`, which picks V8's default year: 2001.
 * `rt=Nov 14 2025 22:13:20 CET` was Invalid Date and became ingest time, and a
 * LEEF `devTimeFormat=dd/MM/yyyy HH:mm:ss` was ignored, so its devTime became
 * ingest time too. The year is inferred with the RFC-3164 rule, so this
 * compares against `_parseRfc3164Utc` rather than restating the rule.
 *
 * Run: npx tsx tests/cef-leef-device-time-has-a-year.test.ts
 */
if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgresql://test:test@localhost:5432/test";
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "x".repeat(32);
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "x".repeat(64);

import { parseLogLine } from "../server/logParsers";
import { _parseRfc3164Utc, _MONTH_ABBR } from "../server/parsers/common";
import { parseArcSightCEF } from "../server/parsers/pack13-juniper-fortinac-varonis-proofpoint-tap-mime";

let pass = 0, fail = 0;
function eq(label: string, got: unknown, want: unknown) {
  if (got === want) { pass++; console.log(`  ✓ ${label}`); }
  else { fail++; console.log(`  ✗ ${label}\n      got:  ${got}\n      want: ${want}`); }
}
const iso = (r: any) => (r?.timestamp instanceof Date && !isNaN(r.timestamp.getTime()) ? r.timestamp.toISOString() : String(r?.timestamp));

// A stamp ten days ago and one sixty days ahead (which must be LAST year's).
const pad = (n: number) => String(n).padStart(2, "0");
function yearless(offsetDays: number) {
  const d = new Date(Date.now() + offsetDays * 86400_000);
  return `${_MONTH_ABBR[d.getUTCMonth()]} ${pad(d.getUTCDate())} 22:13:20`;
}
const past = yearless(-10), ahead = yearless(60);
const want = (s: string) => _parseRfc3164Utc(s)!.toISOString();

console.log("CEF rt= without a year");
eq("rt=<10 days ago>", iso(parseLogLine(`CEF:0|Acme|NGFW|1.0|100|Deny|5|rt=${past} src=10.0.0.1 dst=10.0.0.2`)), want(past));
eq("rt=<60 days ahead> is last year's", iso(parseLogLine(`CEF:0|Acme|NGFW|1.0|100|Deny|5|rt=${ahead} src=10.0.0.1`)), want(ahead));
eq("rt with .SSS keeps the millis",
  iso(parseLogLine(`CEF:0|Acme|NGFW|1.0|100|Deny|5|rt=${past}.123 src=10.0.0.1`)),
  want(past).replace(".000Z", ".123Z"));
eq("behind a syslog header",
  iso(parseLogLine(`<134>${past} fw01 CEF:0|Acme|NGFW|1.0|100|Deny|5|rt=${past} src=10.0.0.1`)), want(past));
eq("end= without a year", iso(parseLogLine(`CEF:0|Acme|NGFW|1.0|100|Deny|5|end=${past} src=10.0.0.1`)), want(past));
eq("generic ArcSight parser too", iso(parseArcSightCEF(`CEF:0|Acme|NGFW|1.0|100|Deny|5|rt=${past} src=10.0.0.1`)), want(past));

console.log("CEF rt= with a zone");
eq("CET is +01:00", iso(parseLogLine("CEF:0|Acme|NGFW|1.0|100|Deny|5|rt=Nov 14 2025 22:13:20 CET src=10.0.0.1")), "2025-11-14T21:13:20.000Z");
eq("GMT+05:30", iso(parseLogLine("CEF:0|Acme|NGFW|1.0|100|Deny|5|rt=Nov 14 2025 22:13:20.500 GMT+05:30 src=10.0.0.1")), "2025-11-14T16:43:20.500Z");
eq("PST keeps the meaning it had", iso(parseLogLine("CEF:0|Acme|NGFW|1.0|100|Deny|5|rt=Nov 14 2025 22:13:20 PST src=10.0.0.1")), "2025-11-15T06:13:20.000Z");
eq("yearless + CET", iso(parseLogLine(`CEF:0|Acme|NGFW|1.0|100|Deny|5|rt=${past} CET src=10.0.0.1`)),
  new Date(Date.parse(want(past)) - 3600_000).toISOString());
// An ambiguous name is not guessed: the wall clock is read as if no zone were
// written, never replaced by ingest time.
eq("ambiguous IST: wall clock kept", iso(parseLogLine("CEF:0|Acme|NGFW|1.0|100|Deny|5|rt=Nov 14 2025 22:13:20 IST src=10.0.0.1")), "2025-11-14T22:13:20.000Z");
eq("epoch millis unchanged", iso(parseLogLine("CEF:0|Acme|NGFW|1.0|100|Deny|5|rt=1763158400000 src=10.0.0.1")), new Date(1763158400000).toISOString());

console.log("LEEF devTime= and devTimeFormat=");
eq("devTime without a year", iso(parseLogLine(`LEEF:1.0|Acme|IPS|1.0|ev1|devTime=${past}\tsrc=10.0.0.1`)), want(past));
eq("dd/MM/yyyy HH:mm:ss (LEEF 1.0, tab)",
  iso(parseLogLine("LEEF:1.0|Acme|IPS|1.0|ev1|devTime=03/02/2025 22:13:20\tdevTimeFormat=dd/MM/yyyy HH:mm:ss\tsrc=10.0.0.1")),
  "2025-02-03T22:13:20.000Z");
eq("dd/MM/yyyy HH:mm:ss (LEEF 2.0, ^)",
  iso(parseLogLine("LEEF:2.0|Acme|IPS|1.0|ev1|^|devTime=14/11/2025 22:13:20^devTimeFormat=dd/MM/yyyy HH:mm:ss^src=10.0.0.1")),
  "2025-11-14T22:13:20.000Z");
eq("MMM dd yyyy HH:mm:ss.SSS z",
  iso(parseLogLine("LEEF:1.0|Acme|IPS|1.0|ev1|devTime=Nov 14 2025 22:13:20.250 CEST\tdevTimeFormat=MMM dd yyyy HH:mm:ss.SSS z\tsrc=10.0.0.1")),
  "2025-11-14T20:13:20.250Z");
eq("yyyy-MM-dd'T'HH:mm:ssZ",
  iso(parseLogLine("LEEF:1.0|Acme|IPS|1.0|ev1|devTime=2025-11-14T22:13:20-0500\tdevTimeFormat=yyyy-MM-dd'T'HH:mm:ssZ\tsrc=10.0.0.1")),
  "2025-11-15T03:13:20.000Z");
eq("MM/dd/yyyy hh:mm:ss a",
  iso(parseLogLine("LEEF:1.0|Acme|IPS|1.0|ev1|devTime=11/14/2025 10:13:20 PM\tdevTimeFormat=MM/dd/yyyy hh:mm:ss a\tsrc=10.0.0.1")),
  "2025-11-14T22:13:20.000Z");
eq("epoch millis unchanged", iso(parseLogLine("LEEF:1.0|Acme|IPS|1.0|ev1|devTime=1763158400000\tsrc=10.0.0.1")), new Date(1763158400000).toISOString());

console.log("Nothing lands in 2001");
for (const l of [
  `CEF:0|Acme|NGFW|1.0|100|Deny|5|rt=${past} src=10.0.0.1`,
  `LEEF:1.0|Acme|IPS|1.0|ev1|devTime=${past}\tsrc=10.0.0.1`,
  `LEEF:1.0|Acme|IPS|1.0|ev1|devTime=31/02/2025 22:13:20\tdevTimeFormat=dd/MM/yyyy HH:mm:ss\tsrc=10.0.0.1`,
]) {
  const y = new Date(iso(parseLogLine(l))).getUTCFullYear();
  eq(`year >= ${new Date().getUTCFullYear() - 1}: ${l.slice(0, 60)}`, y >= new Date().getUTCFullYear() - 1, true);
}

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
