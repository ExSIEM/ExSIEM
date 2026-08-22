/**
 * Three ways the system reported health it had not established.
 *
 *   • A cross-tenant ExQL query asked ClickHouse for `tenant_id = ''` — a value
 *     no row can hold — got zero rows, and the plan still listed `clickhouse`
 *     among the tiers that answered. A superadmin's 90-day search came back with
 *     Postgres's ~7 days and read as complete.
 *   • `CREATE INDEX CONCURRENTLY` that fails leaves the index marked
 *     `indisvalid = false`. The planner never uses it; every INSERT still
 *     maintains it. `IF NOT EXISTS` then finds the name on the next startup and
 *     no-ops, so it is never repaired — cost without benefit, permanently. The
 *     apply loop's error handler specifically ignored errors mentioning
 *     "CONCURRENTLY", i.e. exactly the class that leaves one behind.
 *   • Five maintenance probes returned `status: "ok"` with a message like
 *     `probe error: …`. "ok" means verified healthy; nothing downstream reads
 *     the message. A broken monitor looked identical to a healthy system.
 *
 * The INVALID-index claims are verified against a live Postgres further down
 * (that half is skipped without DATABASE_URL); the rest are structural, because
 * they are about which branch runs and what it reports.
 *
 * Run:  DATABASE_URL=... npx tsx tests/health-and-index-integrity.test.ts
 */
import { readFileSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: any, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

const here = dirname(fileURLToPath(import.meta.url));
const read = (...p: string[]) => readFileSync(join(here, "..", ...p), "utf8");
const strip = (t: string) => t.replace(/\/\*[\s\S]*?\*\//g, "").replace(/^\s*\/\/.*$/gm, "");

const exql = read("server", "exqlEngine.ts");
const exqlCode = strip(exql);
const opt = read("server", "dbOptimize.ts");
const optCode = strip(opt);
const maint = read("server", "maintenanceMonitor.ts");
const maintCode = strip(maint);

async function main() {

console.log("\n=== a cross-tenant query must not claim ClickHouse answered ===");
ok(/const useFanout = _fanoutWanted && !!tenantId;/.test(exqlCode),
  "the fan-out requires a tenant id — queryLogs always carries `tenant_id = {tenantId:String}` and the call site passes `tenantId ?? \"\"`, which matches no row");
ok(/_fanoutNeedsTenant = _fanoutWanted && !tenantId/.test(exqlCode),
  "…and the case where it WOULD have fanned out but has no tenant is tracked, rather than silently collapsing into the ordinary no-fan-out path");
ok(/_fanoutNeedsTenant\)[\s\S]{0,700}?degraded: \[\{ tier: "clickhouse"/.test(exqlCode),
  "…and reported as a DEGRADED tier: the old code listed clickhouse among the tiers that answered with rows: 0 and no degraded entry");
ok(/_fanoutNeedsTenant\)[\s\S]{0,900}?incomplete: true/.test(exqlCode),
  "…with `incomplete`, the flag that already means 'do not present these rows as exhaustive'");
ok(/Re-run scoped to a tenant for the full range/.test(exql),
  "…and the reason tells the operator what to do about it, not merely that something is missing");

console.log("\n=== an INVALID index is reclaimed, not inherited forever ===");
ok(/async function dropInvalidManagedIndexes/.test(optCode),
  "there is a sweep for invalid indexes — without one, IF NOT EXISTS finds the broken relation and skips the repair on every future startup");
ok(/NOT x\.indisvalid/.test(optCode),
  "…keyed on pg_index.indisvalid, which is what a failed CONCURRENTLY build actually leaves behind");
ok(/if \(!managed\.has\(name\)\) continue;/.test(optCode),
  "…scoped to index names THIS file creates: an invalid index is indistinguishable by catalog flags from one a DBA is building right now, so an unscoped sweep could sabotage a live build");
ok(/DROP INDEX CONCURRENTLY IF EXISTS/.test(optCode),
  "…and the drop is itself CONCURRENTLY, so it does not take an ACCESS EXCLUSIVE lock on a hot table at startup");
ok(/const reclaimed = await dropInvalidManagedIndexes\(stmts\);[\s\S]{0,300}?for \(const stmt of stmts\)/.test(optCode),
  "…and it runs BEFORE the create loop, which is the only ordering that repairs anything");
ok(!/!err\.message\?\.includes\("CONCURRENTLY"\)/.test(optCode),
  "the apply loop no longer discards every error mentioning CONCURRENTLY — that was the one error class with a lasting cost, and it was the one class nobody heard about");
ok(/leaves an INVALID index behind/.test(opt),
  "…and such a failure now says what it left behind and that the next startup reclaims it");

console.log("\n=== a probe that failed does not report ok ===");
// Membership, not the exact spelling of the union. Pinning the literal is the
// same mistake the `status: "unknown"` count made one section below — it went
// red the moment a legitimate member was added ("not_verified", for a capability
// expected here that has never been demonstrated) while the property it was
// named for still held.
{
  const union = /type Status =([^;]+);/.exec(maintCode)?.[1] ?? "";
  const members = new Set([...union.matchAll(/"([a-z_]+)"/g)].map((m) => m[1]));
  ok(["ok", "warning", "critical", "disabled", "unknown"].every((m) => members.has(m)),
    `there is an \`unknown\` status distinct from both \`ok\` (verified healthy) and \`disabled\` (intentionally off)  [${[...members].join(" | ")}]`);
}
// This was `(match(/status: "unknown"/g)).length === 5` — a pinned copy of the
// count, not the invariant. It went red the moment a probe legitimately gained
// a SIXTH `unknown` (the ingestion probe reporting a platform that has never
// received an event), which is the same class of condition this section exists
// to protect. Read the catch blocks instead: what matters is that no probe
// answers `ok` when its own check threw, however many probes there are.
{
  const probes = maintCode.slice(maintCode.indexOf("const PROBES: Probe[] = ["), maintCode.indexOf("\n];"));
  // Each `} catch (e: any) {` inside PROBES, up to the end of its return.
  const catchBodies = probes.split(/\}\s*catch \(e: any\) \{/).slice(1);
  const firstStatus = catchBodies.map((b) => (b.match(/status:\s*"(\w+)"/) || [])[1]);
  ok(catchBodies.length >= 5, `every probe's failure path is inspected  [${catchBodies.length} catch blocks in PROBES]`);
  ok(firstStatus.every((s) => s === "unknown" || s === "critical"),
    `no probe answers ok from its own catch block — a probe that could not run is not evidence of health  [${firstStatus.join(", ")}]`);
  ok(firstStatus.filter((s) => s === "unknown").length >= 5,
    "…and the five that used to return a green `probe error: …` answer `unknown`");
}
ok(!/status: "ok", title: "Disk", message: `statfs unavailable/.test(maintCode),
  "the disk probe no longer reports green when it cannot measure — disk exhaustion is a top cause of ingest outage, and a blind probe is not evidence the disk is fine");
ok(/r0\.status === "unknown" \? \{ \.\.\.r0, status: "warning"/.test(maintCode),
  "…and `unknown` is ALERTING, persisted at warning severity so the existing health page renders it rather than leaving the condition invisible");
ok((maint.match(/check failed/gi) || []).length >= 5,
  "…each titled '… check failed', so an operator can tell 'this is unhealthy' from 'we cannot tell whether this is healthy'");

// ── Live Postgres: the two claims the fix rests on ────────────────────────
if (!process.env.DATABASE_URL) {
  console.log("\n=== live Postgres checks: SKIPPED (no DATABASE_URL) ===");
} else {
  console.log("\n=== live Postgres: what a failed CONCURRENTLY build really leaves ===");
  const { db } = await import("../server/db.ts");
  const { sql } = await import("drizzle-orm");
  const T = "invalid_idx_selftest";
  const IDX = "idx_invalid_idx_selftest_v";
  try {
    await db.execute(sql.raw(`DROP TABLE IF EXISTS ${T} CASCADE`));
    await db.execute(sql.raw(`CREATE TABLE ${T} (id int, v text)`));
    await db.execute(sql.raw(`INSERT INTO ${T} VALUES (1,'dup'),(2,'dup')`));
    let built = true;
    try {
      await db.execute(sql.raw(`CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS ${IDX} ON ${T} (v)`));
    } catch { built = false; }
    ok(!built, "a UNIQUE CONCURRENTLY build over duplicate keys fails, as the scenario requires");

    const invalidNow = async () => {
      const r: any = await db.execute(sql`
        SELECT x.indisvalid FROM pg_index x JOIN pg_class i ON i.oid = x.indexrelid WHERE i.relname = ${IDX}`);
      const rows = r.rows ?? r ?? [];
      return rows.length > 0 && rows[0].indisvalid === false;
    };
    ok(await invalidNow(), "…and leaves the index behind marked indisvalid = false — the planner will never use it, every write still maintains it");

    // The claim that makes it permanent.
    await db.execute(sql.raw(`DELETE FROM ${T} WHERE id = 2`));
    await db.execute(sql.raw(`CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS ${IDX} ON ${T} (v)`));
    ok(await invalidNow(),
      "…and re-running the SAME `IF NOT EXISTS` statement does NOT repair it — it sees the name, skips, and the index stays invalid forever. This is why the sweep has to exist");

    // The sweep's own query must actually find it.
    const found: any = await db.execute(sql`
      SELECT i.relname AS name FROM pg_index x
      JOIN pg_class i ON i.oid = x.indexrelid
      JOIN pg_namespace n ON n.oid = i.relnamespace
      WHERE NOT x.indisvalid AND n.nspname = ANY (current_schemas(false))`);
    const names = (found.rows ?? found ?? []).map((r: any) => String(r.name));
    ok(names.includes(IDX), "the sweep's catalog query finds it");

    await db.execute(sql.raw(`DROP INDEX CONCURRENTLY IF EXISTS ${IDX}`));
    await db.execute(sql.raw(`CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS ${IDX} ON ${T} (v)`));
    ok(!(await invalidNow()), "…and drop-then-recreate is what actually restores a VALID index, which is exactly what the sweep does");
  } finally {
    await db.execute(sql.raw(`DROP TABLE IF EXISTS ${T} CASCADE`)).catch(() => {});
  }
}

console.log(`\nhealth-and-index-integrity: ${passed} passed, ${failed} failed`);
if (failed) { console.log("FAILURES:\n - " + failures.join("\n - ")); process.exit(1); }
console.log("Nothing here reports health it has not established.");
process.exit(0);
}

main().catch((e) => { console.error(e); process.exit(1); });
