/**
 * An SNMP OID is not three IP addresses.
 *
 * `IP_RE` bounded its match with `\b`, and `\b` fires against a dot. Inside a
 * dotted-decimal run LONGER than four parts it therefore matched the first four
 * and called them an address — and then kept going:
 *
 *   oid=1.3.6.1.4.1.9.9.41.1.2.3  ->  ["1.3.6.1", "4.1.9.9", "41.1.2.3"]
 *
 * One OID, three addresses that belong to no host, with `1.3.6.1` landing in
 * `sourceIp`. That is precisely the poisoning `safeIp` exists to prevent —
 * "a non-address passes into storage silently and then poisons every IP-keyed
 * feature at once: threat-intel lookups, geo enrichment, IP correlation, UEBA
 * entity resolution, watchlists" — arriving through the other door, as a string
 * that IS a syntactically valid address and so passes every guard downstream.
 * Network gear emits OIDs constantly; an SNMP trap is an ordinary log line.
 *
 * The same pattern, with the same `\b` and without even octet-range validation,
 * had a second copy in `server/autoLogNormalizer.ts`, which is reachable from
 * the API at `/api/logs/normalize-auto`. Both are fixed.
 *
 * The boundary is deliberately narrow: it rejects only a run that CONTINUES
 * with another dotted number on one side or the other. A four-part run is still
 * an address everywhere one can appear — including at the end of a sentence,
 * which is why the lookahead is `(?!\.\d)` and not `(?!\.)`. Half this file
 * holds that line, because the cheap over-correction here silently drops real
 * addresses instead of inventing fake ones, and that is the worse failure.
 *
 * Usage: npx tsx tests/a-dotted-number-is-not-always-an-address.test.ts
 */
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@localhost:5432/t";
process.env.FIELD_ENCRYPTION_KEY = process.env.FIELD_ENCRYPTION_KEY || "0".repeat(64);
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-16-chars";

import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";
const __dirname = dirname(fileURLToPath(import.meta.url));
const ROOT = join(__dirname, "..");

const { parseLogLine } = await import("../server/logParsers");
const { extractIPs } = await import("../server/parsers/common");

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; } else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}
const P = (l: string): any => { try { return parseLogLine(l); } catch { return null; } };
const eq = (a: unknown, b: unknown) => JSON.stringify(a) === JSON.stringify(b);

console.log("\na dotted number is not always an address\n");

// ── 1. Runs longer than four parts yield nothing ─────────────────────────────
const OIDS: Array<[string, string]> = [
  ["a Cisco enterprise OID", `Trap received oid=1.3.6.1.4.1.9.9.41.1.2.3 value=linkDown`],
  ["a standard trap OID", `1.3.6.1.6.3.1.1.5.3 enterprise-specific trap from agent`],
  ["a leading-dot sysObjectID", `sysObjectID .1.3.6.1.4.1.2011.2.23.201 polled`],
  ["a five-part build number", `build 6.2.9200.16384.1 shipped`],
];
for (const [what, line] of OIDS) {
  ok(eq(extractIPs(line), []),
    `1: ${what} yields no address (got ${JSON.stringify(extractIPs(line))})`);
}

// ── 2. …and nothing reaches the column ───────────────────────────────────────
{
  const r = P(`Aug 12 09:15:44 sw-core-01 snmpd[912]: Trap received oid=1.3.6.1.4.1.9.9.41.1.2.3 value=linkDown ifIndex=12`);
  ok(r?.sourceIp == null,
    `2: an SNMP trap files no source address (got ${JSON.stringify(r?.sourceIp)}) — ` +
    `before this fix it filed "1.3.6.1", which every downstream guard accepted ` +
    `because it is a syntactically valid address`);
  ok(r?.destinationIp == null,
    `2: …and no destination either (got ${JSON.stringify(r?.destinationIp)})`);

  // A real address next to an OID survives; only the OID is refused.
  const mixed = P(`Aug 12 09:16:20 nms01 snmpd[913]: agent src_ip=10.20.30.9 sent oid=1.3.6.1.6.3.1.1.5.3 linkDown ifIndex=7`);
  ok(mixed?.sourceIp === "10.20.30.9",
    `2: a real address beside an OID is still read (got ${JSON.stringify(mixed?.sourceIp)})`);
}

// ── 3. The addresses that must still be found ────────────────────────────────
//
// This is the half that matters most. Tightening an address boundary is cheap
// and the over-correction is invisible: it drops real addresses rather than
// inventing fake ones, and an empty column looks like a quiet log.
const KEPT: Array<[string, string, string[]]> = [
  ["a plain pair", `deny from 203.0.113.9 to 10.0.0.8`, ["203.0.113.9", "10.0.0.8"]],
  ["at the end of a sentence", `connection from 10.0.0.5.`, ["10.0.0.5"]],
  ["followed by a comma", `peers 10.0.0.5, 10.0.0.6 up`, ["10.0.0.5", "10.0.0.6"]],
  ["with a CIDR suffix", `route 10.0.0.0/8 via 10.0.0.1`, ["10.0.0.0", "10.0.0.1"]],
  ["inside a URL path", `GET https://10.20.30.40/api/v1 200`, ["10.20.30.40"]],
  ["with a port attached", `bind 10.0.0.9:8443 ok`, ["10.0.0.9"]],
  ["in brackets", `[10.0.0.7] said hello`, ["10.0.0.7"]],
  ["in JSON quotes", `{"src":"10.0.0.8"}`, ["10.0.0.8"]],
  ["an out-of-range run is still refused", `id 999.888.777.666`, []],
];
for (const [what, line, want] of KEPT) {
  ok(eq(extractIPs(line), want),
    `3: ${what} — got ${JSON.stringify(extractIPs(line))}, want ${JSON.stringify(want)}`);
}

// ── 4. Both copies of the pattern carry the fix ──────────────────────────────
//
// The same regex lived twice. The second copy is reachable from the API, so a
// caller of /api/logs/normalize-auto got the bogus address even after the
// parser path stopped producing it. Read from source, because the two live in
// different modules and nothing else would notice them drifting apart again.
{
  const files = ["server/parsers/common.ts", "server/autoLogNormalizer.ts"];
  for (const f of files) {
    const src = readFileSync(join(ROOT, f), "utf8");
    const m = /const IP_RE = \/(.+?)\/g;/.exec(src);
    ok(m != null, `4: ${f} still declares an IP_RE`);
    if (!m) continue;
    ok(m[1].includes("(?<!\\d\\.)") && m[1].includes("(?!\\.\\d)"),
      `4: ${f} bounds its match against a continuing dotted run, not with \\b ` +
      `(got /${m[1]}/)`);
    ok(m[1].includes("25[0-5]"),
      `4: ${f} also validates octet ranges — the second copy used to accept ` +
      `999.888.777.666 (got /${m[1]}/)`);
  }
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFailures:"); fails.forEach((f) => console.log(`  - ${f}`)); process.exit(1); }
console.log("\n✅ four numbers separated by dots, and nothing on either side of them");
