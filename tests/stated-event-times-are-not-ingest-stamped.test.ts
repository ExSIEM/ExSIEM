/**
 * If the line says when it happened, the record says when it happened.
 *
 * `extractTimestamp` is the one helper ~1,300 parser call sites fall back to,
 * and its last line is `return new Date().toISOString()` — ingest time. That
 * fallback is correct for a line carrying no time at all, and catastrophic for
 * a line that states one: the event sorts to whenever the collector happened to
 * read it, which reorders the timeline an analyst reads and empties every
 * "N events in M seconds" rule that spans a burst.
 *
 * Two whole wire formats reached that fallback:
 *
 *   <190>2026 Aug 23 10:21:00 sw-core-01 %ETHPORT-5-IF_DOWN_LINK_FAILURE: …
 *   [Wed Jul 02 14:23:11.123456 2026] [security2:error] … ModSecurity: …
 *
 * The first is `YYYY Mon DD` — the same RFC3164 shape the helper already knew
 * with the year moved to the front, which is what Cisco NX-OS and IOS-XE emit
 * under `logging timestamp`. The ISO branch needs dashes, the `Mon DD YYYY`
 * branch needs the year third, and the yearless branch needs a month name
 * immediately after the PRI — so a Nexus switch's own clock was thrown away.
 * The second is C `ctime()`: Apache/ModSecurity bracket it, osquery puts it in
 * `calendarTime`, Oracle's audit trail opens every record with it.
 *
 * Deliberately still NOT parsed, and asserted so below: `07/02/2026:14:23:11`.
 * A purely numeric slash date is either 2 July or 7 February depending on the
 * device's locale, and the line carries nothing that says which. Guessing would
 * turn a visible gap into a silent five-month error.
 *
 * Usage: npx tsx tests/stated-event-times-are-not-ingest-stamped.test.ts
 */
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@localhost:5432/t";
process.env.FIELD_ENCRYPTION_KEY = process.env.FIELD_ENCRYPTION_KEY || "0".repeat(64);
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-16-chars";

import { readFileSync, readdirSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";
const __dirname = dirname(fileURLToPath(import.meta.url));
const ROOT = join(__dirname, "..");

const { parseLogLine } = await import("../server/logParsers");
const { extractTimestamp } = await import("../server/parsers/common");

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; } else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

console.log("\nstated event times are not replaced with ingest time\n");

const tsOf = (line: string): string | null => {
  try {
    const r: any = parseLogLine(line);
    return r?.timestamp != null ? new Date(r.timestamp).toISOString() : null;
  } catch { return null; }
};

// ── 1. The corpus: a line stating an unambiguous time is never ingest-stamped ─
//
// Ingest-stamping is detected by NONDETERMINISM — parsing the same line twice
// and seeing the answer move — rather than by comparing against the clock. A
// clock comparison needs a fudge factor and starts lying the moment a fixture's
// date drifts near today; `new Date()` called twice simply never agrees.
{
  const dir = join(ROOT, "tests/fixtures/parser-corpus");
  const lines: string[] = [];
  for (const f of readdirSync(dir)) {
    if (!f.endsWith(".json")) continue;
    let j: any; try { j = JSON.parse(readFileSync(join(dir, f), "utf8")); } catch { continue; }
    for (const c of (Array.isArray(j) ? j : (j.cases || j.lines || []))) {
      const l = typeof c === "string" ? c : c?.line;
      if (typeof l === "string" && l.trim()) lines.push(l);
    }
  }

  // Only shapes that name exactly one instant. A yearless RFC3164 header is
  // excluded — it has its own branch and its own ambiguity — as is a numeric
  // slash date, for the locale reason in the header comment.
  const UNAMBIGUOUS = [
    /\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}/,                                        // ISO
    /(?:^|[>\s])(?:19|20)\d{2}\s+[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}/,        // YYYY Mon DD
    /\b[A-Z][a-z]{2}\s+\d{1,2}\s+(?:19|20)\d{2}\s+\d{2}:\d{2}:\d{2}/,                 // Mon DD YYYY
    /\b(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun)\s+[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}(?:\.\d+)?\s+(?:19|20)\d{2}/, // ctime
    /\bdate=\d{4}-\d{2}-\d{2}\b[\s\S]*\btime=\d{2}:\d{2}:\d{2}/,                      // Forti split
  ];

  let probed = 0;
  const offenders = new Map<string, string>();
  for (const l of lines) {
    if (!UNAMBIGUOUS.some((p) => p.test(l))) continue;
    const a = tsOf(l);
    if (a == null) continue;
    probed++;
    const b = tsOf(l);
    if (a === b) continue;                       // deterministic: a real extraction
    const pu = String((() => { try { return (parseLogLine(l) as any)?.parserUsed; } catch { return "?"; } })());
    if (!offenders.has(pu)) offenders.set(pu, l.slice(0, 110));
  }

  ok(probed >= 1500,
    `1: the scan actually ran (probed ${probed} corpus records whose line states an unambiguous time)`);
  ok(offenders.size === 0,
    `1: no parser replaces a stated event time with ingest time ` +
    `(${[...offenders.entries()].slice(0, 6).map(([k, v]) => `${k} — ${v}`).join(" | ")})`);
  console.log(`  stated event times: ${probed} probed, ${offenders.size} parsers ingest-stamping`);
}

// ── 2. The exact instants ────────────────────────────────────────────────────
//
// Section 1 only proves the answer is stable. These prove it is right — a
// parser that consistently returned the wrong instant would satisfy the sweep.
const INSTANTS: Array<[string, string, string]> = [
  ["NX-OS with a PRI",
   `<190>2026 Aug 23 10:21:00 sw-core-01 %ETHPORT-5-IF_DOWN_LINK_FAILURE: Interface Ethernet1/12 is down (Link failure)`,
   "2026-08-23T10:21:00.000Z"],
  ["NX-OS, space-padded day, no PRI",
   `2026 Jul  2 14:25:10 n9k-agg01 %VPC-2-PEER_KEEP_ALIVE_RECV_FAIL: In domain 100, VPC peer keep-alive receive failed`,
   "2026-07-02T14:25:10.000Z"],
  ["IOS with fractional seconds and a stated zone",
   `<189>2026 Aug 23 10:20:11.123 UTC: %SEC_LOGIN-4-LOGIN_FAILED: Login failed [user: admin] [Source: 198.51.100.23]`,
   "2026-08-23T10:20:11.000Z"],
  ["CyberArk copying the same format",
   `2026 Aug 25 08:10:00 cyberark CyberArk: Safe=PROD-DB Activity="Retrieve password" Requester=contractor@acme.com TargetAccount=oracle`,
   "2026-08-25T08:10:00.000Z"],
  ["ModSecurity ctime with microseconds",
   `[Wed Jul 02 14:23:11.123456 2026] [security2:error] [pid 2345:tid 140123456789] [client 203.0.113.99:44231] ModSecurity: Access denied with code 403 (phase 2).`,
   "2026-07-02T14:23:11.000Z"],
  ["osquery calendarTime, zone stated as UTC",
   `{"name":"process_events","hostIdentifier":"uptycs-linux-05","calendarTime":"Tue Jun 30 14:00:01 2026 UTC","action":"added","columns":{"pid":"9921"}}`,
   "2026-06-30T14:00:01.000Z"],
  ["Oracle audit ctime with a NEGATIVE offset, which must move the instant",
   `Mon Oct 15 14:22:31 2023 -07:00\nACTION :[7] 'CONNECT'\nDATABASE USER:[3] 'SYS'`,
   "2023-10-15T21:22:31.000Z"],
];
for (const [what, line, want] of INSTANTS) {
  const got = extractTimestamp(line);
  ok(got === want, `2: ${what} — expected ${want}, got ${JSON.stringify(got)}`);
}

// ── 3. The formats already handled are not disturbed ─────────────────────────
//
// Two new branches were inserted into a chain of seven. The risk is not that
// they fail, it is that they capture a line that a LATER branch was handling
// correctly. These are the neighbours on both sides.
const UNCHANGED: Array<[string, string, string]> = [
  ["ISO still wins over everything",
   `2026-07-20T15:00:00Z gw user=analyst@corp.com status=200`, "2026-07-20T15:00:00.000Z"],
  ["Cisco ASA `Mon DD YYYY` keeps its own branch",
   `<133>Jun 30 2026 14:00:01 asa01 %ASA-6-302013: Built inbound TCP connection`, "2026-06-30T14:00:01.000Z"],
  ["yearless RFC3164 behind a PRI keeps its own branch",
   `<134>Aug 18 02:14:33 host app: something happened`, "2026-08-18T02:14:33.000Z"],
];
for (const [what, line, want] of UNCHANGED) {
  ok(extractTimestamp(line) === want,
    `3: ${what} — expected ${want}, got ${JSON.stringify(extractTimestamp(line))}`);
}

// ── 4. The ambiguity that is deliberately left alone ─────────────────────────
//
// This asserts a NON-fix, so that "finish the job" does not later become a
// silent five-month error. 07/02 is 2 July to a Citrix ADC configured one way
// and 7 February configured another, and the line says nothing about which.
// Ingest time is a visible, measurable gap; a confidently wrong date is not.
{
  const citrix = `07/02/2026:14:23:11 GMT ns 0-PPE-2 : default APPFW APPFW_SQL 599 0 :  203.0.113.150 1005-PPE2 SQL Injection check failed`;
  const got = extractTimestamp(citrix);
  // Comparing two calls would be unsound here — both can land in the same
  // millisecond — so this asserts the substance instead: neither reading of
  // 07/02 was committed to.
  const JULY_2 = "2026-07-02T14:23:11.000Z", FEB_7 = "2026-02-07T14:23:11.000Z";
  ok(got !== JULY_2 && got !== FEB_7,
    `4: a purely numeric slash date is NOT guessed — 07/02 is 2 July or 7 February ` +
    `depending on the device's locale, and the line says nothing about which ` +
    `(got ${JSON.stringify(got)}). If this is ever fixed deliberately, the fix must first ` +
    `establish which order the device emits; replace this assertion with the instant then.`);
  ok(Math.abs(Date.parse(got) - Date.now()) < 60_000,
    `4: …and what it falls back to is ingest time, which is a visible, measurable gap ` +
    `rather than a confidently wrong date (got ${JSON.stringify(got)})`);
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFailures:"); fails.forEach((f) => console.log(`  - ${f}`)); process.exit(1); }
console.log("\n✅ if the line says when it happened, so does the record");
