/**
 * A fresh install's first critical offense gets its case.
 *
 * The six case tables are created by server/caseRoutes.ts, not by the schema
 * push (drizzle.config.ts lists them as boot-created so the push will not drop
 * them). registerCaseRoutes fires that CREATE at registration, fire-and-forget,
 * on the primary worker only. autoCreateCaseForOffense — fired from offense
 * creation, the offense-escalate route, UEBA and alert stitching — touched
 * `cases` directly, so anything that reached it before that CREATE landed,
 * or from a test against a freshly pushed schema, failed with "relation cases does not exist", was caught, logged, and
 * forgotten: the offense got no case. tests/api-ingest-search-correlate-offense-e2e
 * reproduced it on its first run against a fresh schema, and
 * tests/case-auto-create-race — the one live test of this function — created
 * the table itself before calling it, which is precisely the step those
 * callers never get. (The commit that hoisted ensureCaseTables described this
 * as every fresh install's first offenses; on a booted primary the
 * registration-time CREATE had in fact already run. tests/runtime-tables-exist-
 * after-boot is the gate that established that by booting.)
 *
 * So this gate does what a fresh install does: with the case tables ABSENT, it
 * creates a tenant and a critical offense and calls autoCreateCaseForOffense
 * with nothing else having run first. The case must exist afterwards. Then it
 * drops the tables again and fires the SOAR entry points, which must also
 * bring the tables into being rather than throw.
 *
 * Wholly live. Runs in db-simulation; requireLiveDb makes a missing database
 * in CI a failure rather than a skip.
 *
 * Run:
 *   DATABASE_URL=… npx tsx tests/case-tables-created-before-first-offense.test.ts
 */
import { requireLiveDb } from "./_require-live-db";
if (!requireLiveDb("case tables created before the first offense")) process.exit(0);
process.env.SESSION_SECRET ||= "case-tables-gate-0123456789abcdef0123456789";
process.env.EXSIEM_OFFLINE ||= "true";

import { randomUUID } from "crypto";

// Dynamic, after the guard: a static import is hoisted above it.
const { db } = await import("../server/db");
const { sql, eq } = await import("drizzle-orm");
const { tenants, offenses } = await import("@shared/schema");
const { autoCreateCaseForOffense, createCaseFromSoarAction, resolveCaseIdForSoarTrigger, _resetCaseTablesForTests } = await import("../server/caseRoutes");

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) { if (cond) passed++; else { failed++; fails.push(msg); console.log("  ❌ " + msg); } }

const CASE_TABLES = ["case_info_requests", "case_attachments", "case_deletions", "case_evidence", "case_activities", "cases"];

async function dropCaseTables() {
  for (const t of CASE_TABLES) await db.execute(sql.raw(`DROP TABLE IF EXISTS ${t} CASCADE`));
  // ensureCaseTables memoises "already created" for the life of the process —
  // correct in production, where nothing drops tables under a running server.
  // This gate does, so it forgets too, or every section after the first would
  // be testing a warm memo rather than a cold entry point.
  _resetCaseTablesForTests();
}
async function tableExists(name: string): Promise<boolean> {
  const r: any = await db.execute(sql`SELECT to_regclass(${name}) AS t`);
  return !!(r.rows?.[0]?.t);
}
async function caseCountFor(offenseId: string): Promise<number> {
  const r: any = await db.execute(sql`SELECT count(*)::int AS n FROM cases WHERE offense_id = ${offenseId}`);
  return Number(r.rows?.[0]?.n ?? 0);
}
async function seed(): Promise<{ tenantId: string; offenseId: string }> {
  const tenantId = randomUUID();
  const offenseId = randomUUID();
  await db.insert(tenants).values({ id: tenantId, name: "fresh-install-t", contactEmail: "f@f.io" } as any);
  await db.insert(offenses).values({
    id: offenseId, tenantId, title: "Critical intrusion", description: "first offense on a fresh install",
    severity: "critical", status: "open", category: "intrusion", source: "test",
  } as any);
  return { tenantId, offenseId };
}
async function cleanup(tenantId: string) {
  try { await db.execute(sql`DELETE FROM cases WHERE tenant_id = ${tenantId}`); } catch { /* table may be gone */ }
  await db.delete(offenses).where(eq(offenses.tenantId, tenantId));
  await db.delete(tenants).where(eq(tenants.id, tenantId));
}

// ───────────────────────── 1. the fresh-install path
console.log("\n1. a critical offense on a schema with NO case tables");
{
  // Sanity: the tables really are absent from a plain schema push. If this
  // ever starts passing because the push began creating them, the gate should
  // say so rather than quietly prove nothing.
  await dropCaseTables();
  ok(!(await tableExists("cases")), "with the tables dropped, `cases` is absent (the fresh-install state)");

  const { tenantId, offenseId } = await seed();
  try {
    // AWAITED, unlike the production call sites, so the outcome is observable
    // here. The function swallows and logs its own errors, which is exactly why
    // this defect was invisible: the return value looked the same either way.
    await autoCreateCaseForOffense(offenseId, tenantId, "critical");
    ok(await tableExists("cases"), "autoCreateCaseForOffense brings the case tables into being itself");
    ok((await caseCountFor(offenseId)) === 1, "…and the first critical offense on the install gets exactly one case");

    // Idempotent: a second call finds the case, creates nothing, throws nothing.
    await autoCreateCaseForOffense(offenseId, tenantId, "critical");
    ok((await caseCountFor(offenseId)) === 1, "a second call on the same offense creates no duplicate");
  } finally { await cleanup(tenantId); }
}

// ───────────────────────── 2. the SOAR entry points
console.log("\n2. the SOAR entry points on a schema with NO case tables");
{
  await dropCaseTables();
  const { tenantId, offenseId } = await seed();
  try {
    const resolved = await resolveCaseIdForSoarTrigger(tenantId, "offense", offenseId);
    ok(resolved === null, "resolving a case for an offense that has none returns null rather than throwing on a missing table");
    ok(await tableExists("cases"), "…and leaves the tables in place behind it");

    await dropCaseTables();
    const made = await createCaseFromSoarAction({
      tenantId, offenseId, title: "SOAR-created case", description: null, severity: "high",
      executionId: randomUUID(), playbookName: "gate",
    });
    ok(!!made && made.created === true, `a playbook can create a case on a fresh install (got ${JSON.stringify(made)})`);
    ok((await caseCountFor(offenseId)) === 1, "…and it is attached to the offense");
  } finally { await cleanup(tenantId); }
}

// ───────────────────────── 3. leave the database as CI's other steps expect it
await (await import("../server/caseRoutes")).ensureCaseTables();
ok(await tableExists("cases") && await tableExists("case_activities"), "the tables are re-created for whatever runs next");

console.log(`\n${failed === 0 ? "✅" : "❌"} case-tables-created-before-first-offense: ${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFailures:\n" + fails.map((f) => "  - " + f).join("\n")); process.exit(1); }
process.exit(0);
