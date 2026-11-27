/** ExSIEM — release regression test. */
/**
 * One sender is one source, whatever lane its lines were parsed on.
 *
 * A line shaped "<PRI>ISO-timestamp host tag: …" (rsyslog's high-precision
 * forward format) gets no hostname from the syslog header parse; the format
 * parser supplies it. On the header-only lane — SYSLOG_FAST_LANE, a slow-parse
 * degrade, a quarantined source — the format parser does not run, and the line
 * was filed under the sender's address. Found by the ingest ledger: 200 lines
 * from one host, 110 under "127.0.0.1" and 90 under the host, on a busy machine.
 *
 * Usage: npx tsx tests/a-source-keeps-its-name-when-the-node-parses-header-only.test.ts
 */
import worker, { hostOfIsoPriLine, recoverSourceIdentity } from "../server/syslogWorker";

let passed = 0, failed = 0;
const ok = (c: boolean, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; console.log(`  ✗ FAIL: ${m}`); } };
const hostOn = (line: string, fastLane: boolean) => worker({ lines: [line], sourceIp: "45.83.64.77", fastLane })[0]?.hostname;

console.log("\n1. the same line, both lanes");
for (const [what, line, want] of [
  ["PRI + ISO timestamp", "<14>2026-11-27T03:10:05.123Z edge-fw-01 app[1]: session opened for user kim", "edge-fw-01"],
  ["PRI + ISO with an offset", "<134>2026-11-27T03:10:05+01:00 edge-fw-02 sshd[4411]: Accepted publickey for kim", "edge-fw-02"],
  ["RFC 5424", "<14>1 2026-11-27T03:10:05.123Z core-sw-01 app 1 - - link up", "core-sw-01"],
  ["RFC 3164", "<14>Nov 27 03:10:05 mail1 dovecot: imap-login: Login", "mail1"],
] as const) {
  const full = hostOn(line, false), fast = hostOn(line, true);
  ok(full === want && fast === want, `${what}: "${want}" on the full lane and on the header-only lane  [full ${full}, header-only ${fast}]`);
}

console.log("\n2. only that shape");
ok(hostOn("<14>something with no header at all", true) === "45.83.64.77", "a line with no host in it is still filed under the sender's address");
ok(hostOfIsoPriLine("2026-11-27T03:10:05Z host app: no PRI") === null, "a line without a PRI is left to the parse that already handles it");
ok(hostOfIsoPriLine("<14>2026-11-27T03:10:05Z - app: nil host") === null, "a nil host is not a name");
ok(hostOfIsoPriLine("<14>2026-11-27T03:10:05Z just some words here") === null, "an ISO timestamp followed by prose is not a header");
ok(recoverSourceIdentity("<14>2026-11-27T03:10:05Z edge-fw-01 app[1]: hello", "45.83.64.77") === "edge-fw-01", "the re-attribution sweep reads the same name the worker does");

console.log(`\n${failed === 0 ? "✅" : "❌"} ${passed} passed, ${failed} failed`);
process.exit(failed === 0 ? 0 : 1);
