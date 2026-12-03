/** ExSIEM — release regression test. */
/**
 * A Snare Windows event behind a syslog header is read by the Snare parser.
 *
 * Snare's banner follows the host with a TAB when it sends straight to a
 * collector (`FIN-DC-01\tMSWinEventLog\t1\t…`), but with a SPACE behind a
 * syslog header (`<13>Aug  9 14:22:31 FIN-DC-01 MSWinEventLog\t1\t…`), and the
 * dispatcher's envelope strip leaves the banner at the start of the line. The
 * parser and its dispatch gate both demanded `\tMSWinEventLog\t`, so every
 * forwarded 4625 was taken by the generic syslog parser: user and action empty,
 * and the brute-force rules keyed on them saw nothing.
 *
 * Run: npx tsx tests/snare-behind-a-syslog-header-keeps-user-and-action.test.ts
 */
if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgresql://test:test@localhost:5432/test";
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "x".repeat(32);
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "x".repeat(64);

import { parseLogLine } from "../server/logParsers";

let passed = 0, failed = 0;
const ok = (c: boolean, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; console.log(`  ✗ FAIL: ${m}`); } };

const body = "An account failed to log on.  Subject: Account Name: -  Logon Type: 3  Account For Which Logon Failed: Account Name: amcguire  Source Network Address: 10.44.2.117";
const snare = `MSWinEventLog\t1\tSecurity\t4711\tSun Aug 09 14:22:31 2026\t4625\tMicrosoft-Windows-Security-Auditing\tN/A\tN/A\tFailure Audit\tFIN-DC-01.corp.local\tLogon\t\t${body}\t42`;

const shapes: Array<[string, string]> = [
  ["tab after the host, no header (the form that always worked)", `FIN-DC-01\t${snare}`],
  ["<PRI> + RFC 3164 header, space before the banner", `<13>Aug  9 14:22:31 FIN-DC-01 ${snare}`],
  ["<PRI> + RFC 3164 header, tab before the banner", `<13>Aug  9 14:22:31 FIN-DC-01\t${snare}`],
  ["RFC 3164 header without <PRI>", `Aug  9 14:22:31 FIN-DC-01 ${snare}`],
  ["the banner opening the line", snare],
];
for (const [label, line] of shapes) {
  const r: any = parseLogLine(line);
  console.log(label);
  ok(r.parserUsed === "snare-windows", `parsed by snare-windows  [${r.parserUsed}]`);
  ok(r.user === "amcguire", `user is the account that failed, not the Subject's "-"  [${r.user}]`);
  ok(r.action === "fail", `action is fail  [${r.action}]`);
  ok(r.sourceIp === "10.44.2.117", `source IP from Source Network Address  [${r.sourceIp}]`);
  ok(r.timestamp instanceof Date && r.timestamp.toISOString() === "2026-08-09T14:22:31.000Z", `event time from the Snare date field  [${r.timestamp?.toISOString?.()}]`);
}

console.log("not every line naming MSWinEventLog is Snare");
const short: any = parseLogLine("<134>Aug 20 09:01:00 dc01 MSWinEventLog\t5136\tSecurity\tattribute description value modified on CN=jdoe,CN=Users, by CORP\\helpdesk1");
ok(short.parserUsed !== "snare-windows", `a line with too few Snare columns is not claimed  [${short.parserUsed}]`);

console.log(`\n${failed === 0 ? "✅" : "❌"} ${passed} passed, ${failed} failed`);
process.exit(failed === 0 ? 0 : 1);
