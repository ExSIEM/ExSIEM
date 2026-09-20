/**
 * A syslog timestamp that carries a year is still a syslog header.
 *
 * RFC 3164 has no year field. Devices told to stamp one anyway put it where
 * their vendor chose, and the two orderings in the wild are both real:
 *
 *   Cisco NX-OS   2026 Aug 23 10:21:00 sw-core-01 %ETHPORT-5-IF_DOWN…: …
 *   Cisco IOS     Aug 23 2026 10:21:00 sw-core-01 %ETHPORT-5-IF_DOWN…: …
 *   ESET          Jun 30 2026 15:22:10 ESET-EP-03 ESET: event_type="…"
 *
 * `_SYSLOG_HOST_BSD` required a bare `Mon DD HH:MM:SS`, so on every one of
 * those the host slot was not recognised as a host slot at all. The helper and
 * the dispatcher's backfill both read that pattern, so neither could see the
 * device — and these are lines where the header is the ONLY statement of it.
 * The asset column came out empty on records from a Nexus switch, a Firepower
 * FMC, Proofpoint TAP, CyberArk (two parsers) and Guardium.
 *
 * Measured against a control worktree over the whole corpus: nine records
 * changed, every one of them `hostname: null -> the host its header states`.
 * No other field on any record moved, and rule firings were identical.
 *
 * What this deliberately does NOT change is section 4 below.
 *
 * Usage: npx tsx tests/a-year-in-the-header-is-still-a-header.test.ts
 */
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@localhost:5432/t";
process.env.FIELD_ENCRYPTION_KEY = process.env.FIELD_ENCRYPTION_KEY || "0".repeat(64);
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-16-chars";

const { extractHostname } = await import("../server/parsers/common");
const { parseLogLine } = await import("../server/logParsers");

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; } else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

console.log("\na year in the header is still a header\n");

// ── 1. Both orderings of the year, and the shape that never had one ──────────
const FRAMINGS: Array<[string, string, string]> = [
  ["no year at all — RFC 3164 as written",
   `Aug 23 10:21:00 sw-core-01 %ETHPORT-5-IF_DOWN_LINK_FAILURE: Interface Ethernet1/12 is down`, "sw-core-01"],
  ["year before the month — Cisco NX-OS",
   `2026 Aug 23 10:21:00 sw-core-01 %ETHPORT-5-IF_DOWN_LINK_FAILURE: Interface Ethernet1/12 is down`, "sw-core-01"],
  ["year after the day — Cisco IOS and ESET",
   `Jun 30 2026 15:22:10 ESET-EP-03 ESET: event_type="Threat_Event"`, "ESET-EP-03"],
  ["a year behind a PRI",
   `<190>2026 Aug 23 10:21:00 sw-core-01 %ETHPORT-5-IF_DOWN_LINK_FAILURE: Interface Ethernet1/12 is down`, "sw-core-01"],
  ["a space-padded day with a year",
   `2026 Jul  2 14:25:10 n9k-agg01 %VPC-2-PEER_KEEP_ALIVE_RECV_FAIL: In domain 100`, "n9k-agg01"],
  ["a year AND the severity word F5 puts after the host",
   `2026 Jul  2 14:35:00 bigip-ltm01 notice mcpd[5544]: 01070638:5: Pool member monitor status down`, "bigip-ltm01"],
];
for (const [what, line, want] of FRAMINGS) {
  ok(extractHostname(line) === want,
    `1: ${what} — got ${JSON.stringify(extractHostname(line))}, want ${JSON.stringify(want)}`);
}

// ── 2. The nine real corpus records, through the dispatcher ──────────────────
//
// The helper returning the right answer is not the claim. The claim is about
// the `hostname` column of the parsed record, so these go through
// `parseLogLine` — the same reason the sibling asset-column gate was rewritten
// after it was found passing 21/0 with `parseLogLine` replaced by a throw.
//
// Each of these was empty before the pattern was widened. They are the exact
// lines the corpus ships, across six different parsers.
const CORPUS: Array<[string, string, string]> = [
  ["a Nexus switch reporting a link failure",
   `<190>2026 Aug 23 10:21:00 sw-core-01 %ETHPORT-5-IF_DOWN_LINK_FAILURE: Interface Ethernet1/12 is down (Link failure)`,
   "sw-core-01"],
  ["a Nexus switch with no PRI",
   `2026 Jul  2 14:25:10 n9k-agg01 %ETHPORT-5-IF_DOWN_LINK_FAILURE: Interface Ethernet1/12 is down (Link failure)`,
   "n9k-agg01"],
  ["a vPC peer keep-alive failure",
   `2026 Jul  2 14:26:03 n9k-agg01 %VPC-2-PEER_KEEP_ALIVE_RECV_FAIL: In domain 100, VPC peer keep-alive receive has failed`,
   "n9k-agg01"],
  ["Firepower FMC",
   `<113>2026 Aug 24 09:00:00 fmc01 SFIMS: [Primary Detection Engine (a1b2c3d4-0000-1111-2222-333344445555)] [Rule: 1:2019401:5] [Impact: 2]`,
   "fmc01"],
  ["Proofpoint TAP",
   `<134>2026 Aug 24 09:35:00 pptap ProofpointTAP: messageID=abc123@evil.example sender=attacker@evil.example recipient=finance@acme.com`,
   "pptap"],
  ["CyberArk PAS",
   `2026 Aug 25 08:10:00 cyberark CyberArk: Safe=PROD-DB Activity="Retrieve password" Requester=contractor@acme.com TargetAccount=oracle`,
   "cyberark"],
  ["CyberArk's other syslog shape",
   `2026 Aug 25 08:41:00 vault01 cyberark: vault=EPV1 safe=UNIX-ROOT account=root user=alice session_id=S-77 activity="Retrieve password"`,
   "vault01"],
  ["Guardium",
   `<131>2026 Aug 25 08:15:00 guardium Guardium: Policy=PCI_Monitor Rule=SelectCardholder DB_User=APPSVC OS_User=svc_app`,
   "guardium"],
];
for (const [what, line, want] of CORPUS) {
  const rec: any = parseLogLine(line);
  ok(rec?.hostname === want,
    `2: ${what} — the record's hostname column is ${JSON.stringify(want)} ` +
    `(got ${JSON.stringify(rec?.hostname)} from ${JSON.stringify(rec?.parserUsed)})`);
}

// ── 3. The tag-only protection survives in all three framings ────────────────
//
// The host slot is recognised by what FOLLOWS it — a program tag ending in a
// colon — not by position. That is what stops `Aug  8 14:22:31 dhcpd DHCPACK
// on …`, which has no host slot, from donating `dhcpd`. Widening the timestamp
// is exactly the kind of change that quietly costs that protection, so it is
// asserted once per framing rather than once.
const TAG_ONLY = [
  ["no year", `Aug  8 14:22:31 dhcpd DHCPACK on 10.0.0.5 to 00:11:22:33:44:55`],
  ["year before the month", `2026 Aug  8 14:22:31 dhcpd DHCPACK on 10.0.0.5 to 00:11:22:33:44:55`],
  ["year after the day", `Aug  8 2026 14:22:31 dhcpd DHCPACK on 10.0.0.5 to 00:11:22:33:44:55`],
];
for (const [what, line] of TAG_ONLY) {
  ok(extractHostname(line) !== "dhcpd",
    `3: a tag-only line (${what}) does not donate its program name ` +
    `(got ${JSON.stringify(extractHostname(line))})`);
}
// A dotted version string is not a year, so it does not open a header either.
ok(extractHostname(`1.2.3 Jan 01 12:00:00 not-a-host thing: x`) === undefined,
  `3: four digits means four digits — a dotted version does not become a timestamp`);

// ── 4. The endpoint-as-asset convention is NOT what changed ──────────────────
//
// McAfee ePO and BeyondTrust PM are management consoles: the line is emitted by
// the console but the event happened on an endpoint the body names, and those
// parsers deliberately file the ENDPOINT in the asset column. Both lines carry
// a year-first header, so they sit squarely in the blast radius of this change
// and both were verified unmoved by it.
//
// Whether a relayed record should name the console or the endpoint is a real
// question with a decision already recorded against it elsewhere in this suite.
// This gate does not reopen it; it pins the answer so that widening a timestamp
// pattern can never silently decide it.
const RELAYED: Array<[string, string, string]> = [
  ["McAfee ePO names the workstation, not the console",
   `<134>2026 Aug 24 09:05:00 epo01 EPOEvents: ThreatName="EICAR test file" ThreatType="Virus" ThreatSeverity="2" ThreatActionTaken="Deleted" SourceHostName="WKS-14"`,
   "WKS-14"],
  ["BeyondTrust PM names the workstation, not the PM server",
   `<134>2026 Aug 25 08:25:00 btpm BeyondTrust: EventType=ProcessElevation User=CORP\\jdoe Host=WKS-14 Application="cmd.exe"`,
   "WKS-14"],
];
for (const [what, line, want] of RELAYED) {
  const rec: any = parseLogLine(line);
  ok(rec?.hostname === want,
    `4: ${what} — still ${JSON.stringify(want)} ` +
    `(got ${JSON.stringify(rec?.hostname)} from ${JSON.stringify(rec?.parserUsed)})`);
}

// ── 5. One pattern, still shared ─────────────────────────────────────────────
//
// The widening has to land in the shared constant. A second copy carrying the
// year, left in a parser pack or in the dispatcher, is how the helper and the
// backfill disagreed about a syslog header in the first place.
{
  const { readFileSync } = await import("fs");
  const { fileURLToPath } = await import("url");
  const { dirname, join } = await import("path");
  const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
  const common = readFileSync(join(ROOT, "server/parsers/common.ts"), "utf8");
  const bsd = /export const _SYSLOG_HOST_BSD\s*=\s*\n?\s*(\/.*\/i?;)/.exec(common)?.[1] ?? "";
  ok(/\(\?:\\d\{4\}\\s\+\)\?/.test(bsd),
    `5: the year is optional in the shared BSD pattern itself, not bolted on at a call site`);
  const dispatch = readFileSync(join(ROOT, "server/logParsers.ts"), "utf8");
  ok(!/const _SYSLOG_HOST_BSD\s*=/.test(dispatch),
    `5: the dispatcher still imports the pattern rather than keeping its own`);
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFailures:"); fails.forEach((f) => console.log(`  - ${f}`)); process.exit(1); }
console.log("\n✅ a stamped year does not hide the machine that stamped it");
