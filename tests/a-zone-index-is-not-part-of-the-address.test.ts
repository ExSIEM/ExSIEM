/**
 * A link-local peer still has an address.
 *
 * `safeIp` is the guard every parser passes an address through before it
 * reaches a column, and it had no handling for an IPv6 zone index — the
 * `%12` Windows appends, the `%eth0` Linux and network gear append. The
 * hex-only test rejected the `%`, so the guard dropped the WHOLE address
 * instead of the zone.
 *
 * The result was a split between the two extraction paths. An address written
 * in free text survived, because the text scan matches the address and stops at
 * the `%`:
 *
 *   sshd … from fe80::abcd:1234%eth0 port 51022   -> sourceIp fe80::abcd:1234
 *
 * An address read from a structured field did not, because that path goes
 * through `safeIp`:
 *
 *   {"EventID":4625, … "IpAddress":"fe80::1%12"}  -> sourceIp ABSENT
 *
 * A Windows 4625 failed logon is one of the highest-value records a SIEM
 * carries, and from a link-local peer it reached storage with no source address
 * at all — invisible to every IP-keyed threshold, watchlist and UEBA baseline,
 * while the identical address from a text log was visible to all of them.
 *
 * The zone is stripped rather than kept, for the reason the `::ffff:`
 * normalisation in the same function already gives: `fe80::1%12`, `fe80::1%eth0`
 * and `fe80::1` are one address and must group as one. A zone names an
 * interface on the emitting host and means nothing on any other machine, so it
 * cannot be part of a key shared across a fleet.
 *
 * Usage: npx tsx tests/a-zone-index-is-not-part-of-the-address.test.ts
 */
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@localhost:5432/t";
process.env.FIELD_ENCRYPTION_KEY = process.env.FIELD_ENCRYPTION_KEY || "0".repeat(64);
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-16-chars";

const { parseLogLine } = await import("../server/logParsers");
const { safeIp } = await import("../server/parsers/common");

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; } else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}
const P = (l: string): any => { try { return parseLogLine(l); } catch { return null; } };

console.log("\na zone index is not part of the address\n");

// ── 1. The guard, directly ───────────────────────────────────────────────────
const CASES: Array<[string, string, string | undefined]> = [
  ["a Windows numeric zone", "fe80::1%12", "fe80::1"],
  ["a Linux named zone", "fe80::1%eth0", "fe80::1"],
  ["a longer address with a zone", "fe80::abcd:1234%ens192", "fe80::abcd:1234"],
  ["a zone alongside a prefix length", "fe80::1%12/64", "fe80::1/64"],
  ["no zone, returned unchanged", "2001:db8::1", "2001:db8::1"],
  ["the full eight-group form", "2001:0db8:85a3:0000:0000:8a2e:0370:7334", "2001:0db8:85a3:0000:0000:8a2e:0370:7334"],
  ["IPv4 is untouched", "10.0.0.5", "10.0.0.5"],
  ["the ::ffff: normalisation still applies", "::ffff:10.0.0.5", "10.0.0.5"],
];
for (const [what, input, want] of CASES) {
  ok(safeIp(input) === want,
    `1: ${what} — ${JSON.stringify(input)} -> ${JSON.stringify(safeIp(input))}, want ${JSON.stringify(want)}`);
}

// ── 2. What the guard must still refuse ──────────────────────────────────────
//
// Stripping a `%` is a widening, and the whole point of this guard is that a
// non-address never reaches an IP column — a hostname or a service name there
// poisons threat-intel lookups, geo enrichment and entity resolution at once.
// These hold the widening to IPv6 zones only.
const REFUSED: Array<[string, string]> = [
  ["a hostname with a percent in it", "web-01%eth0"],
  ["a bare zone with no address", "%eth0"],
  ["a hostname", "web-01.corp"],
  ["an address with a port stuck to it", "10.0.0.5:443"],
  ["an out-of-range IPv4", "999.1.1.1"],
  ["a placeholder", "-"],
  ["an IPv4 with a percent", "10.0.0.5%eth0"],
];
for (const [what, input] of REFUSED) {
  ok(safeIp(input) === undefined,
    `2: ${what} is still refused — ${JSON.stringify(input)} -> ${JSON.stringify(safeIp(input))}`);
}

// ── 3. The two paths now agree, end to end ───────────────────────────────────
//
// This is the asymmetry the defect actually produced, and the reason a unit
// assertion alone would not have caught it: the free-text path was already
// right, so only a comparison between the two shows the gap.
{
  const structured = P(`{"EventID":4625,"Computer":"WS-14.corp.example","TargetUserName":"jdoe","IpAddress":"fe80::1%12","IpPort":"52144","LogonType":3,"Status":"0xC000006D"}`);
  ok(structured?.parserUsed === "parseWindowsLogonJson",
    `3: the 4625 routes to the Windows logon parser (got ${JSON.stringify(structured?.parserUsed)})`);
  ok(structured?.sourceIp === "fe80::1",
    `3: a failed logon from a link-local peer keeps its source address ` +
    `(got ${JSON.stringify(structured?.sourceIp)})`);

  const text = P(`Aug 12 09:16:02 app01 sshd[4412]: Failed password for invalid user root from fe80::1%eth0 port 51022 ssh2`);
  ok(text?.sourceIp === "fe80::1",
    `3: …and the free-text path, which was already right, still is ` +
    `(got ${JSON.stringify(text?.sourceIp)})`);
  ok(structured?.sourceIp === text?.sourceIp,
    `3: the structured and free-text paths agree on the same address — the split ` +
    `between them was the defect (structured=${JSON.stringify(structured?.sourceIp)} ` +
    `text=${JSON.stringify(text?.sourceIp)})`);
}

// ── 4. Two spellings of one peer group as one ────────────────────────────────
//
// The zone is stripped rather than carried so that a host logging `%12` and a
// host logging `%eth0` for the same neighbour do not produce two entities.
{
  const a = P(`{"EventID":4625,"Computer":"WS-14","TargetUserName":"jdoe","IpAddress":"fe80::1%12","LogonType":3}`);
  const b = P(`{"EventID":4625,"Computer":"WS-15","TargetUserName":"jdoe","IpAddress":"fe80::1%ethernet_32769","LogonType":3}`);
  ok(a?.sourceIp === b?.sourceIp && a?.sourceIp === "fe80::1",
    `4: the same neighbour seen from two hosts is one address, not two entities ` +
    `(${JSON.stringify(a?.sourceIp)} vs ${JSON.stringify(b?.sourceIp)})`);
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFailures:"); fails.forEach((f) => console.log(`  - ${f}`)); process.exit(1); }
console.log("\n✅ the zone names an interface; the address names the peer");
