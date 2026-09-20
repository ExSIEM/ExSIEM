/**
 * A timestamp a parser has already matched, handed straight to `new Date()`.
 *
 * Nine call sites in one pack share a shape: a regex matching an ISO-ish stamp,
 * often alternating with a yearless RFC-3164 one, then
 * `timestamp: m ? new Date(m[1]) : …`. That is wrong on BOTH branches, and V8
 * makes it wrong silently:
 *
 *   new Date("Jul 28 14:32:11")      -> 2001-07-28   no year, so V8 uses 2001
 *   new Date("2023-07-28 14:32:11")  -> the SERVER's local time, because a
 *                                       date-time carrying no zone is
 *                                       implementation-local
 *
 * The first is the severe one. A record stamped 2001 is twenty-five years in
 * the past: every time-windowed correlation rule skips it, retention drops it,
 * it never reaches a dashboard. Six corpus records landed there — Extreme,
 * Ruckus/Brocade and Aruba switch lines reporting link-down, 802.1X failures
 * and `telnet access denied`.
 *
 * `_parseRfc3164Utc` has existed for the first case all along, and the
 * collector-timezone work fixed the second elsewhere. One parser in the pack,
 * `kerberos`, already did both — inline, with a comment naming this exact bug —
 * while eight neighbours bypassed both: extreme-networks, ruckus-brocade,
 * aruba-os, nsx-t, logrhythm, splunk, exim and keycloak. The last three carry
 * only the zone half; they match no yearless form. `_matchedTimestampUtc` is
 * kerberos's expression lifted into common.ts so there is one definition.
 *
 * Two of the eight were found by section 4 of this file, not by the source
 * sweep that opened the round: `exim` and `keycloak` name their match variable
 * `tsM` and `ts`, and the sweep keyed on `m`.
 *
 * Blast radius against a control worktree, ingest-stamped records excluded by
 * running the control against itself first (878 of them): 6 records, every one
 * `2001 -> 2026`, no other field on any record moved.
 *
 * The zone half produces NO corpus change here, because this container runs in
 * UTC. Section 3 exercises it directly instead.
 *
 * Usage: npx tsx tests/a-matched-timestamp-is-read-as-utc.test.ts
 */
// This gate sets its own timezone, and that is load-bearing rather than tidy.
//
// A stamp read as local and a stamp read as UTC are the SAME INSTANT on a
// machine running in UTC, which is what this container and most CI runners do.
// Verified: with the UTC pinning removed from the helper, this file fails under
// TZ=America/Denver and PASSES under UTC — so left to the ambient zone, the
// whole zone half of the gate would be decoration. Setting TZ here makes it
// fail wherever it runs, rather than only where someone remembered to export a
// variable. Node applies this because it is set before the first Date is built.
process.env.TZ = "America/Denver";
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@localhost:5432/t";
process.env.FIELD_ENCRYPTION_KEY = process.env.FIELD_ENCRYPTION_KEY || "0".repeat(64);
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-16-chars";

const { _matchedTimestampUtc } = await import("../server/parsers/common");
const { parseLogLine } = await import("../server/logParsers");

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; } else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}
const iso = (v: unknown) => {
  const d = v instanceof Date ? v : new Date(v as any);
  return isNaN(d.getTime()) ? "Invalid" : d.toISOString();
};

console.log("\na matched timestamp is read as UTC\n");

// ── 1. The six corpus records that were stamped 2001 ─────────────────────────
//
// Asserted as "not 2001, and the right month/day/time", rather than pinned to a
// literal year: the year of a yearless stamp is INFERRED from the current date,
// so pinning 2026 would make this gate start failing on its own in January.
const YEARLESS: Array<[string, string, string]> = [
  ["Extreme XOS, a port going down",
   `Jul 28 14:32:11 Summit-X460 Stack.Slot-1: Port 1:24 Link Down`, "07-28T14:32:11"],
  ["Extreme XOS, a failed login",
   `Jul 28 09:18:02 Summit-X670 AAA: WARNING login failed for user netadmin from src=192.0.2.44`, "07-28T09:18:02"],
  ["Ruckus/Brocade, an interface change",
   `Jul 28 14:32:11 icx7150-switch Brocade: System: Interface ethernet 1/1/24, state up`, "07-28T14:32:11"],
  ["Ruckus/Brocade, telnet access denied",
   `Jul 28 09:19:10 FastIron-router Brocade: security: telnet access denied for user guest src 198.51.100.7`, "07-28T09:19:10"],
  ["Aruba, a station deauth",
   `Jul 28 14:32:11 sw-core AOS-CX: station 00:11:22:33:44:55 deauth from AP-215 reason unspecified`, "07-28T14:32:11"],
  ["Aruba, an 802.1X failure",
   `Jul 28 09:21:44 sw-edge2 AOS-CX: port 1/1/12 authentication failed for client 66:77:88:99:aa:bb`, "07-28T09:21:44"],
];
const thisYear = new Date().getUTCFullYear();
for (const [what, line, tail] of YEARLESS) {
  const rec: any = parseLogLine(line);
  const got = iso(rec?.timestamp);
  ok(!got.startsWith("2001-"),
    `1: ${what} — not stamped 2001 (got ${got} from ${JSON.stringify(rec?.parserUsed)})`);
  ok(got.includes(tail),
    `1: …and the month, day and time the line states survive — expected …${tail} (got ${got})`);
  const y = Number(got.slice(0, 4));
  ok(y === thisYear || y === thisYear - 1 || y === thisYear + 1,
    `1: …and the inferred year is adjacent to now, not a constant (got ${y}, now ${thisYear})`);
}

// ── 2. The helper, on each branch it has to tell apart ───────────────────────
const CASES: Array<[string, string, string]> = [
  ["a yearless RFC-3164 stamp is not 2001", "Jul 28 14:32:11", "-07-28T14:32:11"],
  ["a space-separated ISO stamp is UTC", "2023-07-28 14:32:11", "2023-07-28T14:32:11.000Z"],
  ["a T-separated ISO stamp with no zone is UTC", "2023-07-28T14:32:11", "2023-07-28T14:32:11.000Z"],
  ["…and keeps its fraction", "2023-07-28T14:32:11.456", "2023-07-28T14:32:11.456Z"],
  ["a stamp that states Z is left alone", "2023-07-28T14:32:11Z", "2023-07-28T14:32:11.000Z"],
  ["a stated offset is honoured, not overwritten", "2023-07-28T14:32:11+02:00", "2023-07-28T12:32:11.000Z"],
  ["a negative offset likewise", "2023-07-28T14:32:11-07:00", "2023-07-28T21:32:11.000Z"],
  // splunkd.log writes the stamp month-first, with the fraction and the
  // daemon's own offset after it: `07-28-2023 14:32:11.123 -0500`. The offset
  // is the device's zone and is applied; a stamp without one is pinned to UTC
  // like every other zoneless shape, never read in the collector's zone. This
  // was the gap the first round recorded rather than widened: the parser's
  // regex stopped before the offset, and the helper had no branch for the
  // shape, so V8 read it as collector-local.
  ["a splunkd month-first stamp applies its stated offset", "07-28-2023 14:32:11.123 -0500", "2023-07-28T19:32:11.123Z"],
  ["…a positive offset likewise", "07-28-2023 14:32:11.123 +0530", "2023-07-28T09:02:11.123Z"],
  ["…and without an offset it is UTC, not the collector's zone", "07-28-2023 14:32:11.123", "2023-07-28T14:32:11.123Z"],
  ["…the fraction is optional", "07-28-2023 14:32:11 -0500", "2023-07-28T19:32:11.000Z"],
];
for (const [what, input, wantFragment] of CASES) {
  const got = iso(_matchedTimestampUtc(input));
  ok(got.includes(wantFragment),
    `2: ${what} — _matchedTimestampUtc(${JSON.stringify(input)}) = ${got}, expected to contain ${wantFragment}`);
}
ok(_matchedTimestampUtc("Jul 28 14:32:11") !== null && !iso(_matchedTimestampUtc("Jul 28 14:32:11")).startsWith("2001-"),
  `2: the yearless branch never lands on V8's 2001 default`);
// Nothing usable must produce a confident wrong answer rather than declining.
for (const junk of ["", "   ", "not a date", "1:24", "13-45-2023 99:00:00", 42 as any, null as any, undefined as any]) {
  ok(_matchedTimestampUtc(junk) === null,
    `2: ${JSON.stringify(junk)} declines rather than inventing a time (got ${String(_matchedTimestampUtc(junk))})`);
}

// ── 3. The zone half, which the corpus cannot show ───────────────────────────
//
// This container runs in UTC, so a stamp read as local and a stamp read as UTC
// are the same instant here and the blast radius saw nothing. The defect is
// that the answer depends on where the COLLECTOR happens to run. Asserting the
// absolute instant is exactly that claim: it holds only if the parse ignored
// the ambient zone. Under TZ=America/Denver the unfixed parsers returned
// 2023-07-28T20:32:11Z for these, six hours out.
{
  const nsx: any = parseLogLine(
    `2023-07-28T14:32:11 nsxmgr NSX 12345 FIREWALL [nsx@6876 comp="nsx-edge"] src=10.0.0.5 dst=10.0.0.9 action=DROP`);
  ok(iso(nsx?.timestamp) === "2023-07-28T14:32:11.000Z",
    `3: a zoneless NSX-T stamp is the device's 14:32, wherever the collector runs ` +
    `(got ${iso(nsx?.timestamp)} from ${JSON.stringify(nsx?.parserUsed)})`);

  const lr: any = parseLogLine(`2023-07-28 14:32:11 LogRhythm Mediator: alarm triggered src=10.0.0.5`);
  ok(iso(lr?.timestamp) === "2023-07-28T14:32:11.000Z",
    `3: …and so is a space-separated LogRhythm stamp ` +
    `(got ${iso(lr?.timestamp)} from ${JSON.stringify(lr?.parserUsed)})`);

  // The Splunk parser has to CAPTURE the offset for the helper to see it: the
  // original regex matched `07-28-2023 14:32:11.123` and stopped, so the
  // `-0500` splunkd wrote was discarded and the stamp read as collector-local.
  const { parseSplunk } = await import("../server/parsers/pack03-apache-tomcat");
  const sp: any = parseSplunk(`splunkd: 07-28-2023 14:32:11.123 -0500 INFO  TcpOutputProc - Connected to idx=10.0.0.9:9997`);
  ok(iso(sp?.timestamp) === "2023-07-28T19:32:11.123Z",
    `3: a splunkd line's own offset is applied, so 14:32 -0500 is 19:32Z (got ${iso(sp?.timestamp)})`);
  const sp2: any = parseSplunk(`splunkd: 07-28-2023 14:32:11.123 WARN  TailReader - Could not send data to output queue`);
  ok(iso(sp2?.timestamp) === "2023-07-28T14:32:11.123Z",
    `3: …and a splunkd line with no offset is the device's 14:32 UTC, wherever the collector runs (got ${iso(sp2?.timestamp)})`);
}

// ── 4. One definition, and no call site left on the raw constructor ──────────
//
// The point of lifting kerberos's expression out was to stop six parsers each
// having their own chance to get this wrong. This fails if the shape comes back.
{
  const { readFileSync } = await import("fs");
  const { fileURLToPath } = await import("url");
  const { dirname, join } = await import("path");
  const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
  const common = readFileSync(join(ROOT, "server/parsers/common.ts"), "utf8");
  ok(/export function _matchedTimestampUtc\(/.test(common),
    `4: _matchedTimestampUtc is declared in common.ts`);

  const pack = readFileSync(join(ROOT, "server/parsers/pack03-apache-tomcat.ts"), "utf8");
  const raw = pack.match(/timestamp:\s*\w+\s*\?\s*new Date\(\w+\[\d+\]\)/g) ?? [];
  ok(raw.length === 0,
    `4: no parser in the pack hands a matched timestamp straight to new Date() ` +
    `(found ${raw.length}: ${raw.slice(0, 3).join(" | ")})`);
  ok((pack.match(/_matchedTimestampUtc\(/g) ?? []).length >= 9,
    `4: …all nine call sites read the shared helper ` +
    `(found ${(pack.match(/_matchedTimestampUtc\(/g) ?? []).length})`);
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFailures:"); fails.forEach((f) => console.log(`  - ${f}`)); process.exit(1); }
console.log("\n✅ the event's time is the device's, in the year it happened and the zone it stated");
