/**
 * An endpoint names more than the machine, and the extra split one asset into
 * several.
 *
 * Two parsers filed a composite value straight into the `hostname` column:
 *
 *   Grafana Loki    instance="pay-worker-14:3100"   -> hostname pay-worker-14:3100
 *   WALLIX Bastion  target=root@db01.internal       -> hostname root@db01.internal
 *
 * Neither extra belongs to a host's name. Prometheus and Loki write `instance`
 * as the SCRAPE TARGET, `<host>:<port>`, so the same box scraped on `:3100` and
 * `:9100` arrives as two assets — and neither of them joins to the syslog
 * records that call it `pay-worker-14`. That is not hypothetical here: the
 * corpus holds an `authlog` record for that exact machine, and section 3 pins
 * the two together.
 *
 * On a bastion the `user@` prefix is worse, because which privileged account
 * was assumed on which host is the whole point of the record: `root@db01` and
 * `dba@db01` are one server filed as two, and the asset view of a jump host
 * fragments along the accounts that passed through it.
 *
 * Blast radius against a control worktree over the whole corpus: 2 records,
 * both of them the above, no other field on any record moved.
 *
 * NOT changed, and recorded rather than fixed: `cloudtrail` files
 * `recipientAccountId` — a 12-digit AWS account number — into `hostname`, on
 * 11 corpus records. That one carries a written rationale at the assignment
 * ("promote it to hostname so cross-account abuse is visible in the standard
 * field"). Disagreeing with a documented decision needs an argument about the
 * decision, not a count of rows, so it stands.
 *
 * Usage: npx tsx tests/one-machine-is-one-asset.test.ts
 */
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@localhost:5432/t";
process.env.FIELD_ENCRYPTION_KEY = process.env.FIELD_ENCRYPTION_KEY || "0".repeat(64);
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-16-chars";

const { hostOnly } = await import("../server/parsers/common");
const { parseLogLine } = await import("../server/logParsers");

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; } else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

console.log("\none machine is one asset\n");

// ── 1. What the helper keeps and what it drops ───────────────────────────────
const CASES: Array<[string, unknown, string | undefined]> = [
  ["a plain hostname is untouched", "pay-worker-14", "pay-worker-14"],
  ["an FQDN is untouched", "db01.internal.example", "db01.internal.example"],
  ["a scrape target loses its port", "pay-worker-14:3100", "pay-worker-14"],
  ["the other exporter on the same box agrees", "pay-worker-14:9100", "pay-worker-14"],
  ["an assumed account is not part of the name", "root@db01.internal", "db01.internal"],
  ["…nor is a different one", "dba@db01.internal", "db01.internal"],
  ["both at once", "root@db01.internal:22", "db01.internal"],
  ["an IPv4 address survives", "10.44.6.88", "10.44.6.88"],
  ["an IPv4 address with a port loses the port", "10.44.6.88:8080", "10.44.6.88"],
  // The reason the port is stripped only when nothing else has a colon.
  ["a bare IPv6 address is NOT truncated", "fe80::1", "fe80::1"],
  ["a full IPv6 address is NOT truncated", "2001:db8:0:0:0:0:0:1", "2001:db8:0:0:0:0:0:1"],
  ["bracketed IPv6 is unwrapped", "[::1]", "::1"],
  ["bracketed IPv6 with a port keeps the address", "[2001:db8::1]:3100", "2001:db8::1"],
  ["an empty string is absent, not empty", "", undefined],
  ["whitespace is absent", "   ", undefined],
  ["a non-string is absent", 42, undefined],
  ["undefined stays undefined", undefined, undefined],
];
for (const [what, input, want] of CASES) {
  const got = hostOnly(input);
  ok(got === want, `1: ${what} — hostOnly(${JSON.stringify(input)}) = ${JSON.stringify(got)}, want ${JSON.stringify(want)}`);
}

// ── 2. The two records, through the dispatcher ───────────────────────────────
//
// The helper is not the claim; the `hostname` column of the parsed record is.
const LOKI = `{job="payments-api", instance="pay-worker-14:3100", namespace="payments"} 2026-08-08T14:22:31.847Z level=error msg="upstream timeout" upstream=10.44.6.12`;
const WALLIX = `Jul 21 11:35:12 bastion01 WALLIX Bastion: session_id=WAB-88213 user=ops.admin target=root@db01.internal protocol=SSH action=session_start src_ip=10.44.6.30`;
{
  const loki: any = parseLogLine(LOKI);
  ok(loki?.hostname === "pay-worker-14",
    `2: Loki's asset is the machine, not the scrape target ` +
    `(got ${JSON.stringify(loki?.hostname)} from ${JSON.stringify(loki?.parserUsed)})`);
  // The port is information; it is not LOST, it is just not the asset.
  ok(typeof loki?.message === "string" && loki.message.includes("pay-worker-14:3100"),
    `2: …and the full instance label is still readable in the message`);

  const wal: any = parseLogLine(WALLIX);
  ok(wal?.hostname === "db01.internal",
    `2: the bastion's asset is the server, not account@server ` +
    `(got ${JSON.stringify(wal?.hostname)} from ${JSON.stringify(wal?.parserUsed)})`);
  ok(typeof wal?.message === "string" && wal.message.includes("target=root@db01.internal"),
    `2: …and which account was assumed is still readable in the message`);
}

// ── 3. The join this was costing ─────────────────────────────────────────────
//
// The point of the column is that two records about one machine agree on its
// name. These two are about `pay-worker-14`, arrive by completely different
// routes, and before this change one of them called it `pay-worker-14:3100`.
{
  const viaLoki: any = parseLogLine(LOKI);
  const viaSyslog: any = parseLogLine(
    `Aug  8 14:22:31 pay-worker-14 sshd[48221]: Failed password for invalid user postgres from 203.0.113.99 port 51234 ssh2`);
  ok(viaSyslog?.hostname === "pay-worker-14",
    `3: the syslog record names the machine (got ${JSON.stringify(viaSyslog?.hostname)})`);
  ok(viaLoki?.hostname === viaSyslog?.hostname && typeof viaLoki?.hostname === "string",
    `3: a metrics record and an auth record about one machine agree on its name ` +
    `(${JSON.stringify(viaLoki?.hostname)} vs ${JSON.stringify(viaSyslog?.hostname)})`);
  ok(viaLoki?.parserUsed !== viaSyslog?.parserUsed,
    `3: …and they did arrive by different parsers, so the agreement means something ` +
    `(${viaLoki?.parserUsed} / ${viaSyslog?.parserUsed})`);
}

// ── 4. One definition ────────────────────────────────────────────────────────
//
// Both call sites read the same helper. A second inline `split(":")` in a
// parser pack is how the rule drifts back out.
{
  const { readFileSync } = await import("fs");
  const { fileURLToPath } = await import("url");
  const { dirname, join } = await import("path");
  const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
  const common = readFileSync(join(ROOT, "server/parsers/common.ts"), "utf8");
  ok(/export function hostOnly\(/.test(common),
    `4: hostOnly is declared in common.ts`);
  for (const [f, needle] of [
    ["server/parsers/pack14-more-endpoint-email-security.ts", "hostname: hostOnly(labels.instance)"],
    ["server/parsers/pack03-apache-tomcat.ts", "hostname: hostOnly(target)"],
  ] as const) {
    ok(readFileSync(join(ROOT, f), "utf8").includes(needle),
      `4: ${f.split("/").pop()} reads the shared helper — ${needle}`);
  }
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFailures:"); fails.forEach((f) => console.log(`  - ${f}`)); process.exit(1); }
console.log("\n✅ the port names an exporter and the prefix names an account; neither names a machine");
