// Report leaked test tenants and what they are costing.
//
// A leaked test tenant is NOT inert. `seedOutOfBoxRules` tops EVERY tenant up on
// boot, so each one collects the full out-of-box rule set again on every server
// start. docs/LIVE_VERIFICATION.md records the lesson ("a few leaks compound into
// ~100k correlation_rules") and the verify:live tools were built around it — but
// the wider suite was not: 65 test files create tenants and most never delete
// them.
//
// Measured on a development database after running the DB-backed suites:
//
//     43 tenants · 172,678 correlation_rules · 2,236 soar_playbooks · 322 MB
//
// It is not only disk. Every boot re-seeds every leaked tenant, so the leak makes
// the very tests that created it slower and flakier — the ingest-node acceptance
// gate was failing intermittently at 400/600 events delivered until its own
// residue was cleared.
//
// This is a REPORT, not a cleaner: it never deletes anything, because deciding
// which tenants are disposable is the operator's call. Point it at a development
// or CI database, look at the top of the list, and give those tests the shared
// teardown in tests/_tenant-cleanup.ts.
//
// `--gate` makes it a CI check as well as a report: it exits non-zero when a
// tenant outside the declared baseline is present, so a suite that leaks fails
// the build instead of quietly handing the next run a bigger database. Still no
// deletions — failing loudly and letting a human look is the point.
//
// The baseline is `default` plus EXSIEM_BASELINE_TENANTS (comma-separated), so a
// deployment with real tenants can declare its own rather than be told its
// customers are leaks.
//
// Usage: DATABASE_URL=... node tools/leaked-test-tenants.mjs [--gate]
import pg from "pg";

if (!process.env.DATABASE_URL) {
  console.error("✗ DATABASE_URL is not set.");
  process.exit(2);
}

const client = new pg.Client({ connectionString: process.env.DATABASE_URL });
try {
  await client.connect();
} catch (e) {
  console.error(`✗ Cannot reach DATABASE_URL (${e?.message ?? e}).`);
  process.exit(2);
}

const { rows } = await client.query(`
  SELECT t.id,
         (SELECT count(*) FROM correlation_rules r WHERE r.tenant_id = t.id) AS rules,
         (SELECT count(*) FROM soar_playbooks  p WHERE p.tenant_id = t.id)   AS playbooks,
         (SELECT count(*) FROM security_logs   l WHERE l.tenant_id = t.id)   AS logs
  FROM tenants t
  ORDER BY rules DESC, logs DESC`);

const totals = await client.query(`
  SELECT (SELECT count(*) FROM tenants)           AS tenants,
         (SELECT count(*) FROM correlation_rules) AS rules,
         (SELECT count(*) FROM soar_playbooks)    AS playbooks,
         pg_size_pretty(pg_database_size(current_database())) AS size`);
const t = totals.rows[0];

console.log("\n  tenant                                        rules  playbooks     logs");
console.log("  ─────────────────────────────────────────  ────────  ─────────  ───────");
for (const r of rows.slice(0, 25)) {
  console.log(
    `  ${String(r.id).slice(0, 41).padEnd(41)}  ${String(r.rules).padStart(8)}  ${String(r.playbooks).padStart(9)}  ${String(r.logs).padStart(7)}`,
  );
}
if (rows.length > 25) console.log(`  … and ${rows.length - 25} more`);

console.log(`\n  ${t.tenants} tenants · ${t.rules} correlation_rules · ${t.playbooks} soar_playbooks · ${t.size}`);
const BASELINE = new Set(
  ["default", ...(process.env.EXSIEM_BASELINE_TENANTS ?? "").split(",")]
    .map((s) => s.trim()).filter(Boolean),
);
const leaked = rows.filter((r) => !BASELINE.has(String(r.id)));

if (!process.argv.includes("--gate")) {
  console.log("\n  Boot-time seeding now skips tenants whose content is already current, so a");
  console.log("  leak no longer re-seeds on every start — but it is still a tenant nobody");
  console.log("  meant to keep, holding a full rule library and skewing later tests.");
  console.log("  Give the tests that create these the shared teardown:\n");
  console.log("      import { purgeTenant, tenantResidue } from \"./_tenant-cleanup\";");
  console.log("      await purgeTenant(client, TENANT);");
  console.log("      ok((await tenantResidue(client, TENANT)).total === 0, \"no residue\");\n");
  await client.end();
  process.exit(0);
}

// ── Gate mode ───────────────────────────────────────────────────────────────
await client.end();
if (leaked.length === 0) {
  console.log(`\n✅ No tenant outside the declared baseline (${[...BASELINE].join(", ")}).\n`);
  process.exit(0);
}
console.log(`\n❌ ${leaked.length} tenant(s) outside the baseline (${[...BASELINE].join(", ")}):\n`);
for (const r of leaked.slice(0, 40)) {
  console.log(`   ${String(r.id).padEnd(45)} ${String(r.rules).padStart(7)} rules  ${String(r.logs).padStart(7)} logs`);
}
if (leaked.length > 40) console.log(`   … and ${leaked.length - 40} more`);
console.log("\n   A test that creates a tenant owns removing it. Add the shared teardown:\n");
console.log("      import { purgeTenant, tenantResidue } from \"./_tenant-cleanup\";");
console.log("      await purgeTenant(client, TENANT);");
console.log("      ok((await tenantResidue(client, TENANT)).total === 0, \"no residue\");\n");
console.log("   `node tools/run-tests.cjs` purges and ATTRIBUTES leaks per test file —");
console.log("   run it to find which test left these behind.");
console.log("   If these are real tenants, declare them: EXSIEM_BASELINE_TENANTS=a,b,c\n");
process.exit(1);
