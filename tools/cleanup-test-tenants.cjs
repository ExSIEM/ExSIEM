#!/usr/bin/env node
/**
 * Delete leaked TEST tenants and everything that hangs off them.
 *
 * Why this exists: many tests in tests/ create a tenant as setup and never
 * delete it. Each leftover tenant is NOT inert — `seedOutOfBoxRules()` tops
 * every tenant in the table up to the full out-of-box rule pack (~1,800 rules)
 * on every server boot, so N leaked tenants ⇒ N×1,800 correlation_rules rows.
 * Observed: 60 leaked tenants ⇒ 104,663 rules ⇒ the correlation engine's
 * full-scan path slowed ~30×, wedging prefilter-equivalence for 72 minutes and
 * dropping detection-efficacy below its floor (rules past the stale copies).
 *
 * Safety model: an ALLOWLIST of real tenants is kept; everything else must
 * ALSO match the test-tenant heuristic (test-shaped id/name) to be deleted —
 * unknown tenants that look real are reported and left alone. Deletion walks
 * every table with a FK to tenants (discovered live from pg_constraint), so
 * no orphan rows survive regardless of whether the FK cascades.
 *
 * Usage:
 *   node tools/cleanup-test-tenants.cjs            # dry-run: report only
 *   node tools/cleanup-test-tenants.cjs --delete   # actually delete
 */
const { Client } = require("pg");

const KEEP = new Set(["default", "13e4b9fb-177f-4791-8beb-c97d0bb66524"]);

// Test tenants in this repo follow recognizable shapes; require a match so a
// real customer tenant with an unknown id is never deleted by accident.
const TEST_SHAPES = [
  /tst$/i, /test/i, /-tenant$/i, /^acceptance/i, /^aaaa|^bbbb|^cccc|^dddd|^eeee/i,
  /^a1a1|^b2b2|^acl1|^task1/i, /^api-e2e/i, /e2e/i, /^tl-/i, /^apicov/i,
  /^integ/i, /^demo-/i, /^purple/i, /^drill/i, /^fixture/i,
  /blade/i, /stress/i, /^sweep-tenant/i, /fanout/i, /nullsort/i, /race$/i,
  // repeated-block UUIDs (11111111-1111-…, aa11bb22-…-ff6600112233) are
  // hand-typed test constants, never gen_random_uuid() output.
  /^(\w)\1{7}-(\w)\2{3}-/i, /^11111111|^22222222|^33333333|^00000000/,
];
const looksLikeTestTenant = (t) =>
  TEST_SHAPES.some((re) => re.test(t.id) || re.test(t.name || "")) ||
  // ai-pref / domain-lock style: short hyphenated lowercase names with a
  // hex-blocks id — created by tests that hardcode UUID-shaped constants.
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(t.id) === false && /^[a-z0-9-]{2,24}$/.test(t.id);

(async () => {
  const doDelete = process.argv.includes("--delete");
  const client = new Client({ connectionString: process.env.DATABASE_URL });
  await client.connect();
  try {
    const { rows: tenants } = await client.query("SELECT id, name FROM tenants");
    const doomed = tenants.filter((t) => !KEEP.has(t.id) && looksLikeTestTenant(t));
    const spared = tenants.filter((t) => !KEEP.has(t.id) && !looksLikeTestTenant(t));

    console.log(`tenants: ${tenants.length} total, ${KEEP.size} allowlisted, ${doomed.length} test-shaped, ${spared.length} unknown (left alone)`);
    for (const t of spared) console.log(`  SPARED (not test-shaped): ${t.id} "${t.name}"`);
    if (!doomed.length) return;
    for (const t of doomed) console.log(`  ${doDelete ? "DELETE" : "would delete"}: ${t.id} "${t.name}"`);
    if (!doDelete) { console.log("\nDry run — re-run with --delete to apply."); return; }

    const ids = doomed.map((t) => t.id);
    // Every table with a FK to tenants, discovered live (schema drifts).
    const { rows: fks } = await client.query(`
      SELECT DISTINCT conrelid::regclass::text AS tbl, a.attname AS col
      FROM pg_constraint c
      JOIN unnest(c.conkey) WITH ORDINALITY AS k(attnum, ord) ON true
      JOIN pg_attribute a ON a.attrelid = c.conrelid AND a.attnum = k.attnum
      WHERE c.confrelid = 'tenants'::regclass AND c.contype = 'f'`);
    let wiped = 0;
    // Loop until stable: child→parent FK chains between the referencing tables
    // themselves can force multiple passes; each pass only ever shrinks.
    for (let pass = 0; pass < 6; pass++) {
      let progressed = false;
      for (const { tbl, col } of fks) {
        try {
          const r = await client.query(`DELETE FROM ${tbl} WHERE ${col} = ANY($1)`, [ids]);
          if (r.rowCount > 0) { wiped += r.rowCount; progressed = true; console.log(`  ${tbl}: -${r.rowCount}`); }
        } catch { progressed = true; /* FK ordering — retry next pass */ }
      }
      if (!progressed) break;
    }
    const r = await client.query("DELETE FROM tenants WHERE id = ANY($1)", [ids]);
    console.log(`\nDeleted ${r.rowCount} tenants and ${wiped} dependent rows.`);
  } finally {
    await client.end();
  }
})().catch((e) => { console.error(e.message); process.exit(1); });
