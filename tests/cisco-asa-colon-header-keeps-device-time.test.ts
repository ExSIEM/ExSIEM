/** ExSIEM — release regression test. */
/**
 * A Cisco ASA record whose header opens with `:` keeps the device's time.
 *
 * With `logging timestamp` on and no device-id, ASA writes
 *
 *   <166>:Aug 09 14:22:31 UTC: %ASA-6-302013: Built inbound TCP connection …
 *
 * — a colon between the PRI and the date. `extractTimestamp`'s RFC-3164 branch
 * is anchored (a date in prose must not become the event time) and stepped over
 * the PRI only, so this header matched nothing and every such record was dated
 * to whenever the collector read it. The same record with a hostname in place
 * of the colon kept its time. The anchor now also steps over that one colon.
 * Year inference is the RFC-3164 rule, so this compares against
 * `_parseRfc3164Utc` rather than restating it.
 *
 * Run: npx tsx tests/cisco-asa-colon-header-keeps-device-time.test.ts
 */
if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgresql://test:test@localhost:5432/test";
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "x".repeat(32);
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "x".repeat(64);

import { parseLogLine } from "../server/logParsers";
import { extractTimestamp, _parseRfc3164Utc, _MONTH_ABBR } from "../server/parsers/common";

let pass = 0, fail = 0;
function eq(label: string, got: unknown, want: unknown) {
  if (got === want) { pass++; console.log(`  ✓ ${label}`); }
  else { fail++; console.log(`  ✗ ${label}\n      got:  ${got}\n      want: ${want}`); }
}
const iso = (d: unknown) => (d instanceof Date && !isNaN(d.getTime()) ? d.toISOString() : String(d));

const t = new Date(Date.now() - 5 * 86400_000);
const stamp = `${_MONTH_ABBR[t.getUTCMonth()]} ${String(t.getUTCDate()).padStart(2, "0")} 14:22:31`;
const want = _parseRfc3164Utc(stamp)!.toISOString();
const body = "%ASA-6-302013: Built inbound TCP connection 1 for outside:198.51.100.7/5555 (198.51.100.7/5555) to inside:10.0.0.5/443 (10.0.0.5/443)";

const colon = `<166>:${stamp} UTC: ${body}`;
eq("extractTimestamp reads `<PRI>:Mon dd HH:MM:SS`", extractTimestamp(colon), want);
eq("the ASA record is dated by the device", iso(parseLogLine(colon)?.timestamp), want);
eq("…and with no PRI", iso(parseLogLine(`:${stamp} UTC: ${body}`)?.timestamp), want);
eq("the hostname form is unchanged", iso(parseLogLine(`<166>${stamp} asa01 : ${body}`)?.timestamp), want);

// Still anchored: a date written further into the line is not the event time.
const prose = `<14>app: user note: ${stamp} meeting moved`;
eq("a date in prose is still not read", extractTimestamp(prose) === want, false);
eq("nor after two colons", extractTimestamp(`<14>::${stamp} x`) === want, false);

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
