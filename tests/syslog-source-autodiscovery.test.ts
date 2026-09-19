/**
 * Syslog log-source auto-discovery.
 *
 * Syslog is the only ingest path where events arrive with no Log Sources row:
 * every push surface needs a token minted from an existing row, but pointing a
 * firewall at the syslog port just works — and the Operations dashboard then
 * said "Log Sources: 0" forever over tens of thousands of that firewall's
 * events. First event from an uncovered device now registers a row.
 *
 * The scenarios below are the safety rules that keep fail-open registration
 * safe, each exercised against a real database:
 *   1. first sender  → exactly one row, correct identity, marked auto-discovered
 *   2. same sender   → still one row (process cache cleared, so the DB guard is
 *                      what is being tested)
 *   3. a DISABLED row for the device → nothing created, row stays disabled
 *      (audit F8: traffic must never light a source an admin switched off)
 *   4. per-tenant cap → row creation stops at the cap, ingest does not
 *   5. EXSIEM_SYSLOG_AUTODISCOVER=false → nothing created (and the flag is
 *      read per call, not at module load)
 *   6. the TCP protocol note → row typed syslog_tcp, not defaulted
 *
 * Requires DATABASE_URL (a live PostgreSQL). Without one this test SKIPS —
 * which is why ci.yml runs it in the DB-backed job, not typecheck-and-tests.
 *
 * Run: DATABASE_URL=… npx tsx tests/syslog-source-autodiscovery.test.ts
 */
import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";
import { requireLiveDb } from "./_require-live-db";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) {
  if (cond) { passed++; console.log("  ✓ " + msg); }
  else { failed++; fails.push(msg); console.log("  ❌ " + msg); }
}

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");

// ── Static wiring: the ingest path actually calls this ──────────────────────
// These hold regardless of a database, so they run first.
console.log("\n=== the syslog server is wired to discovery ===");
const server = read("server/syslogServer.ts");
ok(/if \(!srcCfg\) autoDiscoverSyslogSource\(tenantId, sourceIp\);/.test(server),
  "processBatch registers first-seen senders — only when no configured row matched");
{
  // Discovery must run AFTER tenant resolution (it needs the right tenant) and
  // by then a strict-mode drop has already happened, so explicit-config
  // deployments never auto-register.
  const resolveAt = server.indexOf("srcCfg?.tenantId || await getOrResolveTenantId()");
  const discoverAt = server.indexOf("autoDiscoverSyslogSource(tenantId, sourceIp)");
  const strictAt = server.indexOf('process.env.SYSLOG_REQUIRE_SOURCE_MATCH === "1"');
  ok(resolveAt > 0 && discoverAt > resolveAt,
    "discovery runs after tenant resolution");
  ok(strictAt > 0 && strictAt < discoverAt,
    "the strict-mode drop sits before discovery — SYSLOG_REQUIRE_SOURCE_MATCH keeps meaning explicit config");
}
ok(/noteSyslogProtocol\(rinfo\.address, "syslog_udp"\)/.test(server),
  "the UDP listener notes its protocol for the row's sourceType");
ok(/noteSyslogProtocol\(clientIp, "syslog_tcp"\)/.test(server),
  "the TCP listener notes its protocol");

const mod = read("server/sourceAutoDiscovery.ts");
ok(/pg_advisory_xact_lock/.test(mod),
  "the insert is serialized per (tenant, ip) — racing ingest workers cannot mint duplicates");
ok(/process\.env\.EXSIEM_SYSLOG_AUTODISCOVER !== "false"/.test(mod) &&
   /function autodiscoverEnabled\(\)/.test(mod),
  "the off switch is read per call, never at module load");
ok(!/e\.hostname|parsedFields/.test(mod),
  "row identity comes from the socket peer only — never from message content");

// ── DB-backed scenarios ─────────────────────────────────────────────────────
// Gated through requireLiveDb rather than a bare DATABASE_URL check: CI has a
// database, so a missing one there is a broken job, not a reason to report a
// pass for a live exercise that never ran. The previous form ended the run
// with `process.exit(failed > 0 ? 1 : 0)`, which tests/db-gates-fail-closed
// could not see — it looked only for a literal exit(0).
if (!requireLiveDb("the syslog auto-discovery scenarios")) {
  console.log(`\n${passed} passed, ${failed} failed`);
  process.exit(failed > 0 ? 1 : 0);
}

const { db } = await import("../server/db");
const { sql } = await import("drizzle-orm");
const {
  autoDiscoverSyslogSource, noteSyslogProtocol,
  _resetAutoDiscoveryForTest, _flushAutoDiscoveryForTest,
} = await import("../server/sourceAutoDiscovery");

const TENANT = "autodisc-test-tenant";
const q = (s: any) => db.execute(s).then((r: any) => r.rows ?? []);
const rowsFor = (ip: string) =>
  q(sql`SELECT name, source_type, source_ip, status, is_enabled, parser_config
        FROM log_ingestion_sources WHERE tenant_id = ${TENANT} AND source_ip = ${ip}`);
const cleanup = async () => {
  await q(sql`DELETE FROM log_ingestion_sources WHERE tenant_id = ${TENANT}`);
  await q(sql`DELETE FROM tenants WHERE id = ${TENANT}`);
};

await cleanup();
await q(sql`INSERT INTO tenants (id,name,contact_email) VALUES (${TENANT},'AutoDisc','a@local') ON CONFLICT (id) DO NOTHING`);
delete process.env.EXSIEM_SYSLOG_AUTODISCOVER;
delete process.env.EXSIEM_SYSLOG_AUTODISCOVER_MAX;

try {
  console.log("\n=== 1. first sender registers exactly one row ===");
  _resetAutoDiscoveryForTest();
  autoDiscoverSyslogSource(TENANT, "203.0.113.10");
  await _flushAutoDiscoveryForTest();
  let rows = await rowsFor("203.0.113.10");
  ok(rows.length === 1, `one row created (got ${rows.length})`);
  ok(rows[0]?.name === "Auto-discovered syslog (203.0.113.10)", "named by the socket peer address");
  ok(rows[0]?.source_type === "syslog_udp", "defaults to syslog_udp with no protocol note");
  ok(rows[0]?.status === "active" && rows[0]?.is_enabled === true, "active and enabled — an event just arrived");
  ok(rows[0]?.parser_config?.autoDiscovered === true, "marked autoDiscovered (what the cap counts)");

  console.log("\n=== 2. the DB guard, not the process cache, prevents duplicates ===");
  _resetAutoDiscoveryForTest(); // forget it ever saw this device
  autoDiscoverSyslogSource(TENANT, "203.0.113.10");
  await _flushAutoDiscoveryForTest();
  rows = await rowsFor("203.0.113.10");
  ok(rows.length === 1, `still one row after a fresh process re-discovers (got ${rows.length})`);

  console.log("\n=== 3. a disabled row is never resurrected or duplicated (F8) ===");
  await q(sql`INSERT INTO log_ingestion_sources (tenant_id, name, source_type, source_ip, is_enabled, status)
              VALUES (${TENANT}, 'Admin disabled this device', 'syslog_udp', '203.0.113.20', false, 'configuring')`);
  _resetAutoDiscoveryForTest();
  autoDiscoverSyslogSource(TENANT, "203.0.113.20");
  await _flushAutoDiscoveryForTest();
  rows = await rowsFor("203.0.113.20");
  ok(rows.length === 1, `no second row beside the disabled one (got ${rows.length})`);
  ok(rows[0]?.is_enabled === false && rows[0]?.status === "configuring",
    "the disabled row is untouched — traffic did not light it up");

  console.log("\n=== 4. the per-tenant cap stops row creation, not ingest ===");
  process.env.EXSIEM_SYSLOG_AUTODISCOVER_MAX = "2"; // one auto row exists already
  _resetAutoDiscoveryForTest();
  autoDiscoverSyslogSource(TENANT, "203.0.113.30"); // auto row #2 — allowed
  await _flushAutoDiscoveryForTest();
  autoDiscoverSyslogSource(TENANT, "203.0.113.31"); // would be #3 — over cap
  await _flushAutoDiscoveryForTest();
  ok((await rowsFor("203.0.113.30")).length === 1, "the sender under the cap is registered");
  ok((await rowsFor("203.0.113.31")).length === 0, "the sender over the cap is not");
  delete process.env.EXSIEM_SYSLOG_AUTODISCOVER_MAX;

  console.log("\n=== 5. the off switch works when set AFTER module load ===");
  process.env.EXSIEM_SYSLOG_AUTODISCOVER = "false";
  _resetAutoDiscoveryForTest();
  autoDiscoverSyslogSource(TENANT, "203.0.113.40");
  await _flushAutoDiscoveryForTest();
  ok((await rowsFor("203.0.113.40")).length === 0, "EXSIEM_SYSLOG_AUTODISCOVER=false registers nothing");
  delete process.env.EXSIEM_SYSLOG_AUTODISCOVER;

  console.log("\n=== 6. the protocol note types the row ===");
  _resetAutoDiscoveryForTest();
  noteSyslogProtocol("203.0.113.50", "syslog_tcp");
  autoDiscoverSyslogSource(TENANT, "203.0.113.50");
  await _flushAutoDiscoveryForTest();
  rows = await rowsFor("203.0.113.50");
  ok(rows[0]?.source_type === "syslog_tcp", "a TCP sender's row is typed syslog_tcp");
} finally {
  await cleanup();
}

console.log(`\n${passed} passed, ${failed} failed`);
if (fails.length) { console.log("FAILURES:"); fails.forEach(f => console.log(" - " + f)); }
process.exit(failed > 0 ? 1 : 0);
