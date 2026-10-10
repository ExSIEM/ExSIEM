/**
 * The hostname column names the machine that wrote the line.
 *
 * `extractHostname` is read by ~1,240 call sites across thirteen parser packs,
 * and it asked the wrong question first: it looked for `host=` or `Host:`
 * ANYWHERE in the line before looking at the syslog header. The body is where
 * the peer is named, so the body won:
 *
 *   WatchGuard  msg="blocked GET http://invoice-payments-secure.example/pay
 *                    host=invoice-payments-secure.example"  -> the attacker's domain
 *   squid       denied request Host: malware-cdn.example.net -> the malware CDN
 *   postfix     connect to host=mx.partner.example failed    -> the peer
 *
 * In every one of those the device that wrote the line is sitting in the
 * header, and the asset column got the other party instead — the same defect
 * the auditd work fixed for one vendor, here in the helper a thousand parsers
 * share. The dispatcher's own backfill already refused to call this helper,
 * in a comment naming the WatchGuard case, so it was known and routed around
 * in exactly one place while everything else still called it.
 *
 * Its header branch could not have helped anyway: anchored at `^` with no
 * allowance for a PRI, so `<134>Aug 18 …` matched nothing, and PRI-prefixed
 * RFC3164 is the default wire format for firewalls and network gear.
 *
 * Usage: npx tsx tests/the-asset-column-names-the-emitter.test.ts
 */
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@localhost:5432/t";
process.env.FIELD_ENCRYPTION_KEY = process.env.FIELD_ENCRYPTION_KEY || "0".repeat(64);
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-16-chars";

import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";
const __dirname = dirname(fileURLToPath(import.meta.url));
const ROOT = join(__dirname, "..");

const { extractHostname } = await import("../server/parsers/common");

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; } else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

console.log("\nthe asset column names the emitter\n");

// ── 1. The header beats anything in the message body ─────────────────────────
const BODY_WINS_NO_MORE: Array<[string, string, string]> = [
  ["a domain repeated in the message",
   `<134>Aug 18 02:14:33 fw-edge-02 WatchGuard: msg="blocked GET http://invoice-payments-secure.example/pay host=invoice-payments-secure.example" src_ip=10.1.1.5`,
   "fw-edge-02"],
  ["an HTTP Host header quoted in prose",
   `<134>Aug 18 02:14:33 proxy-07 squid: denied request Host: malware-cdn.example.net for client 10.2.3.4`,
   "proxy-07"],
  ["a peer the message names",
   `<134>Aug 18 02:14:33 relay-01 postfix: connect to host=mx.partner.example failed`,
   "relay-01"],
];
for (const [what, line, want] of BODY_WINS_NO_MORE) {
  ok(extractHostname(line) === want,
    `1: ${what} — the emitter is ${want}, not the other party ` +
    `(got ${JSON.stringify(extractHostname(line))})`);
}

// ── 2. Every framing the product carries, with and without a PRI ─────────────
const FRAMINGS: Array<[string, string, string]> = [
  ["bare RFC3164", `Aug 18 02:14:33 web-01 sshd[1]: Accepted publickey for jdoe`, "web-01"],
  ["RFC3164 behind a PRI", `<134>Aug 18 02:14:33 web-01 sshd[1]: Accepted publickey for jdoe`, "web-01"],
  ["a space-padded single-digit day", `Aug  8 02:14:33 db-prod-01 sshd[1]: x`, "db-prod-01"],
  ["single-digit day behind a PRI", `<13>Aug  8 02:14:33 db-prod-01 sshd[1]: x`, "db-prod-01"],
  ["host, severity, then tag — F5's framing",
   `Jul  2 14:35:00 bigip-ltm01 notice mcpd[5544]: 01070638:5: Pool member monitor status down`, "bigip-ltm01"],
  ["ISO framing", `2026-08-18T02:14:33Z app-07 nginx: GET / 200`, "app-07"],
  ["ISO framing behind a PRI", `<134>2026-08-18T02:14:33Z app-07 nginx: GET / 200`, "app-07"],
  ["RFC 5424", `<134>1 2026-08-18T02:14:33Z srv-12 myapp 1234 ID47 - message`, "srv-12"],
];
for (const [what, line, want] of FRAMINGS) {
  ok(extractHostname(line) === want,
    `2: ${what} — got ${JSON.stringify(extractHostname(line))}, want ${JSON.stringify(want)}`);
}

// ── 3. What must NOT become a hostname ───────────────────────────────────────
//
// The header patterns require the rest of the header to be there — a trailing
// `tag:` — precisely so a line with no host slot cannot donate its program name
// to the asset column. Loosening that is the obvious way to "fix" a parser that
// reports no host, and it invents a machine instead.
{
  const tagOnly = `Aug  8 14:22:31 dhcpd DHCPACK on 10.0.0.5 to 00:11:22:33:44:55`;
  ok(extractHostname(tagOnly) !== "dhcpd",
    `3: a tag-only line does not donate its program name (got ${JSON.stringify(extractHostname(tagOnly))})`);
}

// ── 4. Records with no header are unchanged ──────────────────────────────────
//
// No key was removed from the fallback. A vendor that states its own device in
// a key=value field, with no syslog framing at all, resolves exactly as before.
const HEADERLESS: Array<[string, string, string]> = [
  ["a bare KV record", `action=deny host=edge-fw-03 src=10.0.0.1`, "edge-fw-03"],
  ["the longer spelling", `action=deny hostname=edge-fw-03 src=10.0.0.1`, "edge-fw-03"],
];
for (const [what, line, want] of HEADERLESS) {
  ok(extractHostname(line) === want,
    `4: ${what} still resolves (got ${JSON.stringify(extractHostname(line))})`);
}

// ── 5. One definition, read by both callers ──────────────────────────────────
//
// The dispatcher's backfill and this helper disagreed about what a syslog host
// slot looks like, and the helper was the wrong one. They now share the
// patterns; this fails if a second copy is ever reintroduced.
{
  const common = readFileSync(join(ROOT, "server/parsers/common.ts"), "utf8");
  const dispatch = readFileSync(join(ROOT, "server/logParsers.ts"), "utf8");
  // The dispatcher's backfill moved into server/parsers/postParseBackfills.ts
  // when logParsers.ts crossed its module-size ceiling; the dispatcher calls
  // it on every parsed record, and the module is where the pattern is used.
  const backfill = readFileSync(join(ROOT, "server/parsers/postParseBackfills.ts"), "utf8");
  for (const name of ["_SYSLOG_HOST_BSD", "_SYSLOG_HOST_5424", "_SYSLOG_HOST_ISO"]) {
    ok(new RegExp(`export const ${name}\\s*=`).test(common),
      `5: ${name} is declared once, in common.ts`);
    ok(!new RegExp(`const ${name}\\s*=`).test(dispatch) && !new RegExp(`const ${name}\\s*=`).test(backfill),
      `5: …and neither logParsers.ts nor postParseBackfills.ts declares its own ${name}`);
  }
  ok(/_SYSLOG_HOST_BSD/.test(backfill),
    `5: the dispatcher's backfill still uses the shared pattern`);
  // The dispatcher reaches the backfill through postParseBackfills' own aggregate now
  // (the six passes and their order moved there to stop each new one growing a
  // 12,000-line file). Both links are pinned, so the chain is no weaker than the single
  // call this used to look for: a dispatcher that stopped calling the aggregate, or an
  // aggregate that dropped this pass, still fails here.
  ok(/applyPostParseBackfills\(result, line\)/.test(dispatch),
    `5: …and the dispatcher runs the post-parse backfills on every parsed record`);
  ok(/export function applyPostParseBackfills/.test(backfill) && /backfillHostnameFromHeader\(result, line\)/.test(backfill),
    `5: …and that aggregate is the one that runs this backfill`);
}

// ── 6. The column, not just the helper ───────────────────────────────────────
//
// Sections 1-5 call `extractHostname` directly. That is not what this file's
// title claims, and the difference is measurable: with `parseLogLine` replaced
// by a `throw`, sections 1-5 pass 21/0 — the gate stayed green with parsing
// entirely disabled, because nothing here went through the pipeline.
//
// A helper that returns the right answer proves nothing if the caller drops it.
// Both ways that has already happened are live: the dispatcher's backfill used
// to overwrite the result with the body domain, and a parser can simply stop
// calling the helper and fill `hostname` from its own scan. Either one leaves
// sections 1-5 green. So these assert the `hostname` field of the parsed
// record, through the real dispatcher, for the same lines and for real corpus
// samples that route to vendor parsers.
{
  const { parseLogLine } = await import("../server/logParsers");

  const THROUGH_THE_PIPELINE: Array<[string, string, string]> = [
    // The three lines from section 1 — here the body names a different host,
    // so a record carrying the body's answer is visibly wrong.
    ["WatchGuard's own body domain", BODY_WINS_NO_MORE[0][1], "fw-edge-02"],
    ["squid's Host: in prose", BODY_WINS_NO_MORE[1][1], "proxy-07"],
    ["postfix's peer", BODY_WINS_NO_MORE[2][1], "relay-01"],
    // Host-severity-tag framing, which the BSD pattern has to allow for.
    ["F5's host-severity-tag framing",
     `Jul  2 14:35:00 bigip-ltm01 notice mcpd[5544]: 01070638:5: Pool member monitor status down`,
     "bigip-ltm01"],
    // Real corpus lines, each routing to a different vendor parser, all
    // PRI-prefixed — the framing the old anchored-at-^ header branch missed.
    ["pfsense filterlog",
     `<134>Aug  8 14:22:31 fw-edge-01 filterlog[48221]: 5,,,1000000103,igb0,match,block,in,4,0x0,,64,18291,0,DF,6,tcp,60,203.0.113.99,10.44.2.117,55123,3389,0,S,3689149554,,64240,,mss;sackOK;TS;nop;wscale`,
     "fw-edge-01"],
    ["RFC 5424 with structured data",
     `<165>1 2026-08-08T14:22:31.847Z fw-edge-01 exsiem-agent 1847 ID47 [exampleSDID@32473 iut="3" eventSource="Application" eventID="1011"] BOMAn application event log entry`,
     "fw-edge-01"],
    ["an HP printer repeating itself in the body",
     `<134>Aug 11 14:22:31 mfp-fl4-02 HP: mfp-fl4-02: DEVICE ERROR: 49.4c02 SERVICE ERROR - firmware update from 10.44.2.117 failed integrity check`,
     "mfp-fl4-02"],
    ["OPNsense filterlog",
     `<134>Jul 22 10:15:30 OPNsense.localdomain filterlog: block,match,igb1,in,4,6,tcp,52,203.0.113.45,192.0.2.10,50841,443`,
     "OPNsense.localdomain"],
    ["Pulse Secure, whose body carries a second address",
     `<134>Jan 15 10:25:30 vpn01 PulseSecure: AUT24603 primaryUsername=baduser remoteAddr=10.20.30.55 msg="Primary authentication denied for baduser"`,
     "vpn01"],
  ];

  for (const [what, line, want] of THROUGH_THE_PIPELINE) {
    const rec: any = await parseLogLine(line);
    ok(rec?.hostname === want,
      `6: ${what} — the parsed record's hostname column is ${JSON.stringify(want)} ` +
      `(got ${JSON.stringify(rec?.hostname)} from ${JSON.stringify(rec?.parserUsed)})`);
  }

  // And the negative: a line with no host slot must not have had one invented
  // for it by the time it reaches a record either.
  const tagOnly: any = await parseLogLine(
    `Aug  8 14:22:31 dhcpd DHCPACK on 10.0.0.5 to 00:11:22:33:44:55`);
  ok(tagOnly?.hostname !== "dhcpd",
    `6: a tag-only line does not reach a record with its program name as the asset ` +
    `(got ${JSON.stringify(tagOnly?.hostname)})`);
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFailures:"); fails.forEach((f) => console.log(`  - ${f}`)); process.exit(1); }
console.log("\n✅ the header names the machine; the body names everyone else");
