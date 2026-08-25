/**
 * No more source='unknown' log rows.
 *
 * The syslog header parser only recognized headers that start with <PRI>.
 * Everything else — PRI-less BSD lines from relays and file forwarders, ISO-
 * timestamp headers, raw JSON events — fell to a fallback that stamps the
 * literal hostname "unknown", which the pipeline stores as the row's `source`.
 * Measured on one live database: 27,196 such rows (6,235 PRI-less BSD, 8,518
 * ISO, 11,722 JSON), most with the real hostname sitting in plain sight:
 *
 *     Aug 24 04:46:52 mail1 dovecot: imap-login: Login: …        → "unknown"
 *     2026-08-24T04:46:52 host1 veeam: backup user=frank …       → "unknown"
 *     {"…","endpoint_hostname":"SRV-DB-02",…}                    → "unknown"
 *
 * The identity chain is now: header hostname → format-parser hostname (a JSON
 * event's endpoint_hostname, a CEF host field) → the sending socket's address.
 * "unknown" survives only when even the sender address is missing — a value an
 * analyst can neither pivot on nor group by is a last resort, not a default.
 *
 * Also pinned: normalizeRelayedSyslog's contract that "unknown" means "not
 * syslog-shaped" must not move — it prepends a PRI before parsing, and the new
 * PRI-less patterns only engage on text that does NOT start with '<', so a
 * relayed non-syslog agent event still returns null and keeps its own fields.
 *
 * Run: npx tsx tests/syslog-unknown-source-recovery.test.ts
 */
import worker, { normalizeRelayedSyslog } from "../server/syslogWorker";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) {
  if (cond) { passed++; console.log("  ✓ " + msg); }
  else { failed++; fails.push(msg); console.log("  ❌ " + msg); }
}

const IP = "198.51.100.9";
const run = (line: string, fastLane = false) =>
  worker({ lines: [line], sourceIp: IP, fastLane })[0];

console.log("\n=== PRI-less headers recover their hostname and timestamp ===");
{
  const e = run("Aug 24 04:46:52 mail1 dovecot: imap-login: Login: user=<dave>, rip=172.27.166.201");
  ok(e.hostname === "mail1", `PRI-less BSD line → hostname from the header (got ${e.hostname})`);
  ok(e.appName === "dovecot", "…and its app name");
  ok(e.timestamp.includes("04:46:52"), "…and the header timestamp, not ingest time");
}
{
  const e = run("2026-08-24T04:46:52 host1 veeam: backup user=frank src_ip=192.0.2.15 status=200");
  ok(e.hostname === "host1", `ISO-timestamp line → hostname from the header (got ${e.hostname})`);
  ok(e.timestamp.startsWith("2026-08-24"), "…and the ISO timestamp");
}
{
  const e = run("Aug 24 04:46:52 sophos-utm ulogd[3542]: id=\"2001\" severity=\"info\" name=\"Packet dropped\" action=\"drop\"");
  ok(e.hostname === "sophos-utm", "a bracketed-PID PRI-less line resolves too");
}

console.log("\n=== the format parser's hostname beats the socket for body-named events ===");
{
  const e = run('{"id":"c9","type":"Event::Endpoint::NonCompliant","endpoint_id":"7a","endpoint_hostname":"SRV-DB-02","endpoint_type":"server","severity":"high","name":"x","group":"POLICY","customer_id":"1","created_at":"2026-08-24T04:46:52Z"}');
  ok(e.hostname === "SRV-DB-02",
    `a JSON event with no syslog header is attributed to its body hostname (got ${e.hostname})`);
}

console.log("\n=== the sender address is the last resort — never the literal 'unknown' ===");
{
  const e = run("totally unstructured garbage with no header at all");
  ok(e.hostname === IP, `an unparseable line is attributed to its sender (got ${e.hostname})`);
}
{
  const e = run("<134>1 2026-08-24T04:46:52Z - app 123 - - nil hostname rfc5424 line");
  ok(e.hostname === IP, "an RFC5424 nil ('-') hostname falls back to the sender too");
}
{
  const e = run("totally unstructured garbage with no header at all", true);
  ok(e.hostname === IP, "the fast lane (header-only parse) gets the sender fallback as well");
}
{
  // The one legitimate "unknown": no header, no parser hit, no sender either.
  const e = worker({ lines: ["garbage"], sourceIp: "" as any })[0];
  ok(e.hostname === "unknown", "with no sender address at all, 'unknown' remains the honest answer");
}

console.log("\n=== proper headers are untouched ===");
{
  const e = run("<134>Aug 24 04:46:52 fw-real kernel: iptables: denied SRC=1.2.3.4");
  ok(e.hostname === "fw-real", "an RFC3164 line still takes its header hostname");
}
{
  const e = run("<134>1 2026-08-24T04:46:52Z edge-01 app 123 - - structured line");
  ok(e.hostname === "edge-01", "an RFC5424 line still takes its header hostname");
}

console.log("\n=== the relay contract does not move ===");
ok(normalizeRelayedSyslog("just some agent event text", "10.0.0.1") === null,
  "a relayed NON-syslog event still returns null (the agent's own fields are kept)");
ok(normalizeRelayedSyslog("<134>Aug 24 04:46:52 fw-x kernel: denied", "10.0.0.1")?.hostname === "fw-x",
  "a relayed real syslog line still normalizes");

console.log(`\n${passed} passed, ${failed} failed`);
if (fails.length) { console.log("FAILURES:"); fails.forEach(f => console.log(" - " + f)); }
process.exit(failed > 0 ? 1 : 0);
