/**
 * A relayed auditd record is still an auditd record, and the host it names is
 * the machine being connected TO.
 *
 * Two defects, both on the most common authentication telemetry Linux produces.
 *
 * 1. The dispatcher gate read `/^type=\w+\s+msg=audit/` — anchored. auditd writes
 *    bare records to audit.log, but audispd and rsyslog relay them behind a
 *    syslog header, and only the `<PRI>`-prefixed form ever arrived: that path
 *    strips the header and re-dispatches, so the inner text starts with `type=`.
 *    A plain BSD header matched nothing and fell all the way to the generic
 *    syslog3164-bsd normalization, which kept the source address and dropped
 *    everything else. A failed SSH authentication as `admin` from an external
 *    host arrived with no user, no verdict, no process, no outcome, and level
 *    `info` instead of `warn` — so no per-account brute-force rule could see it.
 *    This is the same anchoring mistake extractTimestamp's rfc3164 branch
 *    already records fixing.
 *
 * 2. `hostname` held the REMOTE PEER. On the PAM and network record types — the
 *    only ones where auditd populates it — `hostname=` is the party that
 *    connected, the same value as `addr=`, which was already going to sourceIp.
 *    So the asset column for a failed login named the attacker's machine, and
 *    since it was non-empty the syslog-header fill could not replace it with the
 *    server. Two things had to change together: the parser stopped claiming it,
 *    and the generic key-value backfill — which runs BEFORE the header fill and
 *    put it straight back — learned to recognise a peer.
 *
 * Assertion 4 is the general form: a machine is not the address that connected
 * to it, whoever wrote the field.
 *
 * Usage: npx tsx tests/auditd-relayed-and-the-asset-column.test.ts
 */
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@localhost:5432/t";
process.env.FIELD_ENCRYPTION_KEY = process.env.FIELD_ENCRYPTION_KEY || "0".repeat(64);
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-16-chars";

import { readFileSync, readdirSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";
const __dirname = dirname(fileURLToPath(import.meta.url));

const { parseLogLine } = await import("../server/logParsers");

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; } else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}
const parse = (line: string) => { try { return parseLogLine(line) as any; } catch { return null; } };

console.log("\nauditd: relayed records, and the asset column\n");

// ── 1. Every way a real collector ships an auditd record reaches the parser ──
const BODY =
  `type=USER_AUTH msg=audit(1687905200.111:812): pid=3301 uid=0 auid=4294967295 ` +
  `msg='op=PAM:authentication acct="admin" exe="/usr/sbin/sshd" ` +
  `hostname=attacker-box.evil.io addr=203.0.113.44 terminal=ssh res=failed'`;
const SHIPPINGS: Array<[string, string]> = [
  ["bare (audit.log, file collection)", BODY],
  ["relayed behind a plain BSD header", `Aug  8 14:22:31 db-prod-01 audispd: ${BODY}`],
  ["relayed with a <PRI>", `<86>Aug  8 14:22:31 db-prod-01 audispd[991]: ${BODY}`],
  ["relayed via the kernel audit prefix", `Aug  8 14:22:31 db-prod-01 kernel: audit: ${BODY}`],
];
for (const [how, line] of SHIPPINGS) {
  const r = parse(line);
  ok(r?.parserUsed === "auditd",
    `1: ${how} — reaches the auditd parser (got ${JSON.stringify(r?.parserUsed)}); ` +
    `the generic syslog normalization keeps the address and drops the rest`);
  if (r?.parserUsed !== "auditd") continue;
  ok(r?.user === "admin",
    `1: ${how} — the ACCOUNT survives (got ${JSON.stringify(r?.user)})`);
  ok(String(r?.action) === "PAM:authentication:failed",
    `1: ${how} — the verdict survives (got ${JSON.stringify(r?.action)})`);
  ok(r?.level === "warn",
    `1: ${how} — a failed authentication is warn, not info (got ${JSON.stringify(r?.level)})`);
  ok(String(r?.fields?.outcome) === "failure" && String(r?.fields?.processName) === "/usr/sbin/sshd",
    `1: ${how} — the outcome and the process survive (got ${JSON.stringify(r?.fields)})`);
  ok(String(r?.sourceIp) === "203.0.113.44",
    `1: ${how} — the peer address is still the source (got ${JSON.stringify(r?.sourceIp)})`);
}

// ── 2. The asset column names the server, never the peer ─────────────────────
{
  const relayed = parse(`<86>Aug  8 14:22:31 db-prod-01 audispd[991]: ${BODY}`);
  ok(relayed?.hostname === "db-prod-01",
    `2: the host is the SERVER from the syslog header, not the machine that ` +
    `connected to it (got ${JSON.stringify(relayed?.hostname)})`);
  ok(String(relayed?.fields?.sourceHostname) === "attacker-box.evil.io",
    `2: …and the peer's name is not lost, it is filed as sourceHostname ` +
    `(got ${JSON.stringify(relayed?.fields?.sourceHostname)})`);

  // Bare: there is no header, so there is no asset to name. Empty is the honest
  // answer — better than the attacker, which is what it used to be.
  const bare = parse(BODY);
  ok(bare?.hostname == null,
    `2: a bare record names no host rather than the peer (got ${JSON.stringify(bare?.hostname)})`);

  // The peer as an ADDRESS is the corpus case, and it defeats a name-shaped
  // check: hostname= and addr= carry the same value, so the tell is that the
  // asset column equalled sourceIp.
  const ipPeer = parse(BODY.replace("hostname=attacker-box.evil.io", "hostname=203.0.113.44"));
  ok(ipPeer?.hostname == null,
    `2: an ADDRESS in hostname= is the peer too and does not become the asset ` +
    `(got ${JSON.stringify(ipPeer?.hostname)})`);
}

// ── 3. A vendor that means its own device by hostname= is untouched ──────────
//
// The backfill this change narrowed serves every key-value source in the
// library. It may only decline the peer, never a real device name.
{
  // Headerless deliberately. With a syslog header the header host wins for every
  // vendor, before this backfill is consulted at all — verified identical in a
  // control build — so a header line would prove nothing about the change.
  const vendor = parse(
    `vendorapp: action=block hostname=web-prod-07 src=203.0.113.9 msg="policy hit"`);
  ok(vendor?.hostname === "web-prod-07",
    `3: a vendor naming its own device by hostname= still gets it ` +
    `(got ${JSON.stringify(vendor?.hostname)})`);
  // …and the narrowing is genuinely narrow: the same line with the device name
  // equal to the source address is the peer shape and must be declined.
  const samesame = parse(
    `vendorapp: action=block hostname=203.0.113.9 src=203.0.113.9 msg="policy hit"`);
  ok(samesame?.hostname == null,
    `3: …but a "device name" identical to the source address is declined ` +
    `(got ${JSON.stringify(samesame?.hostname)})`);
}

// ── 4. Corpus-wide: no record's asset is its own source address ─────────────
{
  const dir = join(__dirname, "fixtures/parser-corpus");
  let n = 0;
  const guilty: string[] = [];
  for (const f of readdirSync(dir).filter((x) => x.endsWith(".json"))) {
    let j: any;
    try { j = JSON.parse(readFileSync(join(dir, f), "utf8")); } catch { continue; }
    for (const c of (Array.isArray(j) ? j : (j.cases || j.lines || []))) {
      const line = typeof c === "string" ? c : c?.line;
      if (typeof line !== "string") continue;
      const r = parse(line);
      if (!r) continue;
      n++;
      if (r.hostname != null && r.sourceIp != null && String(r.hostname) === String(r.sourceIp))
        guilty.push(`${r.parserUsed} ${r.hostname} [${f}]`);
    }
  }
  console.log(`  corpus records checked: ${n}`);
  ok(guilty.length === 0,
    `4: no record names its own source address as the host — a machine is not the ` +
    `address that connected to it (${guilty.slice(0, 5).join(", ")})`);
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFailures:"); fails.forEach((f) => console.log(`  - ${f}`)); process.exit(1); }
console.log("\n✅ relayed auditd parses like bare auditd, and the host is the host");
