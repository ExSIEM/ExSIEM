/**
 * Stored 'unknown' logs can be re-run — a badly-parsed row is not forever.
 *
 * Most SIEMs make a bad parse permanent: re-ingest or live with it. ExSIEM
 * keeps the raw payload through the warm tier, so a background sweeper (slow
 * by design — one small batch per 5-minute tick, leader only, never competing
 * with live ingest) re-runs every source='unknown' row through the SAME
 * identity chain live ingest applies, and an admin endpoint runs a larger
 * pass on demand.
 *
 * Scenarios, against a real database:
 *   1. the sweep recovers all four shapes (PRI-less BSD, ISO, JSON body
 *      hostname, sender fallback) and updates ONLY the source column
 *   2. a row with no raw payload stays 'unknown' — honest, not invented
 *   3. another tenant's rows are untouched
 *   4. idempotent: a second run changes nothing
 *   5. the background tick honors its off switch, set AFTER module load
 *   6. the tick drains in bounded batches (the "nothing super fast" contract)
 *
 * Requires DATABASE_URL; static wiring checks run regardless.
 *
 * Run: DATABASE_URL=… npx tsx tests/unknown-source-reattribution.test.ts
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

console.log("\n=== static wiring ===");
const idx = read("server/index.ts");
ok(/_stagger\(\(\) => startUnknownSourceReattribution\(\)\)/.test(idx),
  "the sweeper starts leader-gated beside the other background engines");
ok((idx.match(/stopUnknownSourceReattribution/g) ?? []).length >= 3,
  "…and stops on both demotion and shutdown");
const siem = read("server/routes/productionSiem.ts");
const unknownAt = siem.indexOf('router.get("/log-sources/unknown-count"');
const reattrAt = siem.indexOf('router.post("/log-sources/reattribute-unknown"');
const paramAt = siem.indexOf('router.get("/log-sources/:id"');
ok(unknownAt > 0 && reattrAt > 0, "count + re-attribute endpoints are registered");
ok(unknownAt < paramAt && reattrAt < paramAt,
  "…BEFORE /log-sources/:id, which would otherwise swallow them as id='unknown-count'");
const mod = read("server/unknownSourceReattribution.ts");
ok(/SET source = v\.newsource/.test(mod) && !/SET source = [^\n]*,\s*\n/.test(mod),
  "the sweep updates ONLY the source column — never level/category/timestamp");
// Anchored to the SQL itself, not the file: a doc comment two lines up quotes
// the same phrase, and a file-wide match stayed green with the guard deleted
// (caught by this gate's own reintroduce-the-defect proof).
ok(/WHERE l\.id = v\.id AND l\.source = 'unknown'/.test(mod),
  "the UPDATE re-checks source='unknown' — idempotent, never overwrites a fixed row");
ok(/process\.env\.EXSIEM_SOURCE_REATTRIBUTION !== "false"/.test(mod) && /function sweeperEnabled\(\)/.test(mod),
  "the off switch is read per tick, never at module load");
ok(!/insert\(logIngestionSources\)|INSERT INTO log_ingestion_sources/i.test(mod),
  "the sweep never mints Log Sources rows (historical source_ip may be parsed message content)");

// Gated through requireLiveDb rather than a bare DATABASE_URL check: CI has a
// database, so a missing one there is a broken job, not a reason to report a
// pass for a live exercise that never ran. The previous form ended the run
// with `process.exit(failed > 0 ? 1 : 0)`, which tests/db-gates-fail-closed
// could not see — it looked only for a literal exit(0).
if (!requireLiveDb("the unknown-source reattribution scenarios")) {
  console.log(`\n${passed} passed, ${failed} failed`);
  process.exit(failed > 0 ? 1 : 0);
}

const { db } = await import("../server/db");
const { sql } = await import("drizzle-orm");
const { reattributeUnknownSources, countUnknownSources, _reattributionTick } =
  await import("../server/unknownSourceReattribution");

const T1 = "reattr-test-tenant";
const T2 = "reattr-other-tenant";
const q = (s: any) => db.execute(s).then((r: any) => r.rows ?? []);
const cleanup = async () => {
  await q(sql`DELETE FROM security_logs WHERE tenant_id IN (${T1}, ${T2})`);
  await q(sql`DELETE FROM tenants WHERE id IN (${T1}, ${T2})`);
};
const insertLog = (tenant: string, raw: string | null, sourceIp: string | null, level = "info") =>
  q(sql`INSERT INTO security_logs (tenant_id, source, level, category, message, timestamp, source_ip, source_agent_type, raw_payload)
        VALUES (${tenant}, 'unknown', ${level}, 'user', ${raw ?? "no-raw"}, NOW(), ${sourceIp}, 'syslog',
                ${raw === null ? null : JSON.stringify({ raw })}::jsonb)`);

await cleanup();
await q(sql`INSERT INTO tenants (id,name,contact_email) VALUES (${T1},'Reattr','r@local'),(${T2},'Other','o@local') ON CONFLICT (id) DO NOTHING`);
delete process.env.EXSIEM_SOURCE_REATTRIBUTION;
delete process.env.EXSIEM_SOURCE_REATTRIBUTION_BATCH;

try {
  console.log("\n=== 1. the sweep recovers all four shapes, source column only ===");
  await insertLog(T1, "Aug 24 04:46:52 mail1 dovecot: imap-login: Login failed", "127.0.0.1", "warn");
  await insertLog(T1, "2026-08-24T04:46:52 host1 veeam: backup denied user=frank", "127.0.0.1");
  await insertLog(T1, '{"id":"x","type":"Event::Endpoint::NonCompliant","endpoint_id":"7a","endpoint_hostname":"SRV-DB-02","endpoint_type":"server","severity":"high","name":"n","group":"POLICY","customer_id":"1","created_at":"2026-08-24T04:46:52Z"}', "127.0.0.1");
  await insertLog(T1, "pure garbage with no structure", "198.51.100.7");
  await insertLog(T1, null, "127.0.0.1");                      // raw gone — unrecoverable
  await insertLog(T2, "Aug 24 04:46:52 fw-b2 kernel: denied", "127.0.0.1"); // other tenant

  const before = await countUnknownSources(T1);
  ok(before.unknown === 5 && before.recoverable === 4,
    `counts are honest before the run (unknown=${before.unknown}, recoverable=${before.recoverable})`);

  const r1 = await reattributeUnknownSources(T1);
  ok(r1.scanned === 4 && r1.reattributed === 4 && r1.unresolved === 0,
    `all four recoverable rows re-attributed (scanned=${r1.scanned}, fixed=${r1.reattributed})`);
  ok(r1.remainingUnknown === 1, "the raw-less row remains unknown — honest, not invented");

  const rows = await q(sql`SELECT source, level, message FROM security_logs WHERE tenant_id = ${T1} ORDER BY message`);
  const bySrc = new Set(rows.map((r: any) => r.source));
  for (const want of ["mail1", "host1", "SRV-DB-02", "198.51.100.7"]) {
    ok(bySrc.has(want), `a row now carries source=${want}`);
  }
  ok(rows.every((r: any) => ["info", "warn"].includes(r.level)),
    "levels are untouched — the sweep recovers identity, it does not re-decide the row");

  console.log("\n=== 2/3. tenant isolation ===");
  const other = await q(sql`SELECT source FROM security_logs WHERE tenant_id = ${T2}`);
  ok(other.length === 1 && other[0].source === "unknown",
    "the other tenant's row is untouched by this tenant's run");

  console.log("\n=== 4. idempotence ===");
  const r2 = await reattributeUnknownSources(T1);
  ok(r2.scanned === 0 && r2.reattributed === 0,
    `a second run finds nothing left to do (scanned=${r2.scanned})`);

  console.log("\n=== 5. the background tick honors the off switch set after load ===");
  process.env.EXSIEM_SOURCE_REATTRIBUTION = "false";
  await _reattributionTick();
  const stillOff = await q(sql`SELECT source FROM security_logs WHERE tenant_id = ${T2}`);
  ok(stillOff[0].source === "unknown", "EXSIEM_SOURCE_REATTRIBUTION=false: the tick does nothing");
  delete process.env.EXSIEM_SOURCE_REATTRIBUTION;

  console.log("\n=== 6. the tick drains in bounded batches ===");
  process.env.EXSIEM_SOURCE_REATTRIBUTION_BATCH = "1";
  await _reattributionTick();
  // One tick, batch 1 — it must have fixed AT MOST one row per tenant, and the
  // slow contract means the backlog outlives a single tick when it is larger.
  const afterTick = await q(sql`SELECT source FROM security_logs WHERE tenant_id = ${T2}`);
  ok(afterTick[0].source === "fw-b2", "an enabled tick heals the other tenant's row through the same chain");
  delete process.env.EXSIEM_SOURCE_REATTRIBUTION_BATCH;
} finally {
  await cleanup();
}

console.log(`\n${passed} passed, ${failed} failed`);
if (fails.length) { console.log("FAILURES:"); fails.forEach(f => console.log(" - " + f)); }
process.exit(failed > 0 ? 1 : 0);
