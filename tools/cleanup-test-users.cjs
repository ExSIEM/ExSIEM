#!/usr/bin/env node
/**
 * Delete leaked TEST users and detach/clean everything that references them.
 *
 * Why this exists: several tests self-provision a user as setup and never delete
 * it (integration-http's rbac-admin/rbac-analyst, api-coverage's apicov,
 * integration@local.test). Unlike leaked tenants these do NOT trigger the
 * rule-seeding blowup, so they are low-risk — but they accumulate forever and
 * clutter the users table / RBAC surface, and a stale admin account is its own
 * small liability. This is the users companion to cleanup-test-tenants.cjs.
 *
 * Safety model: a hard ALLOWLIST of accounts that must never be deleted (the
 * shared tooling admin + the built-in system user), AND the target must match a
 * test-email heuristic. A user that is neither allowlisted nor test-shaped is
 * reported and left alone — deletion never happens on a guess.
 *
 * Referential integrity: every FK to users is discovered live from pg_constraint
 * with its nullability. NOT NULL references (e.g. offense_notes.author_id) have
 * their child rows DELETED; nullable references (audit/ownership columns) are set
 * NULL so real data authored under a test account is detached, not destroyed.
 * Both run in passes until stable to absorb FK ordering between child tables.
 *
 * Usage:
 *   node tools/cleanup-test-users.cjs            # dry-run: report only
 *   node tools/cleanup-test-users.cjs --delete   # actually delete
 */
const { Client } = require("pg");

// Never delete these, regardless of how test-shaped the address looks:
//   loadadmin@test.local — the shared admin the e2e/ui tools authenticate as
//   system@exsiem.local  — the built-in system account
const KEEP = new Set(["loadadmin@test.local", "system@exsiem.local"]);

// Emails these tests mint. Require a match so a real user is never deleted.
const TEST_EMAIL_SHAPES = [
  /^rbac-(admin|analyst|evil)-\d+@test\.com$/i, // integration-http RBAC probes
  /^apicov@local\.test$/i,                      // api-coverage self-provision
  /^integration@local\.test$/i,                 // integration-http self-provision
  /@test\.local$/i, /@local\.test$/i, /@test\.com$/i, // generic test domains
  /^e2e-/i, /^apitest/i, /^probe/i,
];
const looksLikeTestUser = (u) =>
  !!u.email && TEST_EMAIL_SHAPES.some((re) => re.test(u.email));

(async () => {
  const doDelete = process.argv.includes("--delete");
  const client = new Client({ connectionString: process.env.DATABASE_URL });
  await client.connect();
  try {
    const { rows: users } = await client.query("SELECT id, email, role FROM users");
    const doomed = users.filter((u) => !KEEP.has(u.email) && looksLikeTestUser(u));
    const spared = users.filter((u) => !KEEP.has(u.email) && !looksLikeTestUser(u));

    console.log(`users: ${users.length} total, ${KEEP.size} allowlisted, ${doomed.length} test-shaped, ${spared.length} other (left alone)`);
    for (const u of spared) console.log(`  SPARED (not test-shaped): ${u.email} [${u.role}]`);
    if (!doomed.length) { console.log("Nothing to delete."); return; }
    for (const u of doomed) console.log(`  ${doDelete ? "DELETE" : "would delete"}: ${u.email} [${u.role}]`);
    if (!doDelete) { console.log("\nDry run — re-run with --delete to apply."); return; }

    const ids = doomed.map((u) => u.id);
    // Every FK to users, with nullability, discovered live (schema drifts).
    const { rows: fks } = await client.query(`
      SELECT DISTINCT conrelid::regclass::text AS tbl, a.attname AS col, a.attnotnull AS notnull
      FROM pg_constraint c
      JOIN unnest(c.conkey) WITH ORDINALITY AS k(attnum, ord) ON true
      JOIN pg_attribute a ON a.attrelid = c.conrelid AND a.attnum = k.attnum
      WHERE c.confrelid = 'users'::regclass AND c.contype = 'f'`);

    let detached = 0, wiped = 0;
    for (let pass = 0; pass < 6; pass++) {
      let progressed = false;
      for (const { tbl, col, notnull } of fks) {
        try {
          if (notnull) {
            // Can't null a NOT NULL column — the referencing row must go.
            const r = await client.query(`DELETE FROM ${tbl} WHERE ${col} = ANY($1)`, [ids]);
            if (r.rowCount > 0) { wiped += r.rowCount; progressed = true; console.log(`  ${tbl}.${col}: deleted ${r.rowCount}`); }
          } else {
            // Nullable ownership/audit column — detach, preserving the real row.
            const r = await client.query(`UPDATE ${tbl} SET ${col} = NULL WHERE ${col} = ANY($1)`, [ids]);
            if (r.rowCount > 0) { detached += r.rowCount; progressed = true; console.log(`  ${tbl}.${col}: detached ${r.rowCount}`); }
          }
        } catch { progressed = true; /* FK ordering between child tables — retry next pass */ }
      }
      if (!progressed) break;
    }
    const r = await client.query("DELETE FROM users WHERE id = ANY($1)", [ids]);
    console.log(`\nDeleted ${r.rowCount} users (${wiped} dependent rows removed, ${detached} references detached).`);
  } finally {
    await client.end();
  }
})().catch((e) => { console.error(e.message); process.exit(1); });
