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
  for (const name of ["_SYSLOG_HOST_BSD", "_SYSLOG_HOST_5424", "_SYSLOG_HOST_ISO"]) {
    ok(new RegExp(`export const ${name}\\s*=`).test(common),
      `5: ${name} is declared once, in common.ts`);
    ok(!new RegExp(`const ${name}\\s*=`).test(dispatch),
      `5: …and logParsers.ts imports it rather than declaring its own ${name}`);
  }
  ok(/_SYSLOG_HOST_BSD/.test(dispatch),
    `5: the dispatcher still uses the shared pattern for its own backfill`);
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFailures:"); fails.forEach((f) => console.log(`  - ${f}`)); process.exit(1); }
console.log("\n✅ the header names the machine; the body names everyone else");
