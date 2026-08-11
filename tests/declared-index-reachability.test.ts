/**
 * Twenty-one declared indexes had never existed in any database.
 *
 * `drizzle-kit push` reads `shared/schema.ts` and nothing else. A `pgTable`
 * declared in `server/*.ts` is therefore invisible to it, and the `index(...)`
 * clauses attached to that table are applied by NOTHING. Each such module creates
 * its own table with hand-written `CREATE TABLE IF NOT EXISTS` DDL, and seven of
 * them created the table without the indexes they had declared two screens above.
 *
 * Measured against a live database: 21 of the 50 indexes declared in `server/*.ts`
 * did not exist. `zero_trust_assessments`, `supply_chain_scans` and
 * `system_metrics` had nothing but their primary key, so every tenant-scoped read
 * was a sequential scan — and the first two carry `tenant_id … ON DELETE CASCADE`,
 * so deleting a tenant scanned the whole child table to find rows to cascade.
 *
 * The declaration is the failure. It reads as a promise the database kept, which
 * is why nobody checked: a reviewer seeing `index("idx_threat_hunts_tenant")` has
 * no reason to suspect the index is decorative.
 *
 * This file is a STATIC check on purpose. The live-database proof was run by hand
 * (all 20 present, `tools/pg-index-audit.mjs` clean for the first time), but a
 * test that needs a migrated Postgres would be skipped in exactly the CI where a
 * regression lands. What is checked here holds without a database: every index
 * declared on a `server/`-side `pgTable` must ALSO appear in that module's own
 * DDL, because that DDL is the only thing that will ever create it.
 *
 * Run:  npx tsx tests/declared-index-reachability.test.ts
 */
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@localhost:5432/t";
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-16-chars-long";

import { readFileSync, readdirSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: any, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

const here = dirname(fileURLToPath(import.meta.url));
const serverDir = join(here, "..", "server");

/** Index names declared via index("x") / uniqueIndex("x") in a source file. */
function declaredIndexes(src: string): string[] {
  return [...src.matchAll(/\b(?:unique)?[Ii]ndex\("([a-z0-9_]+)"\)/g)].map((m) => m[1]);
}
/** Index names this file's own DDL creates. */
function createdIndexes(src: string): Set<string> {
  return new Set(
    [...src.matchAll(/CREATE\s+(?:UNIQUE\s+)?INDEX\s+(?:CONCURRENTLY\s+)?IF\s+NOT\s+EXISTS\s+([a-z0-9_]+)/gi)]
      .map((m) => m[1].toLowerCase()),
  );
}

async function main() {
  // dbOptimize runs at every boot and creates indexes by name for tables it
  // knows about, so an index created there is genuinely reachable even if the
  // declaring module's own DDL omits it. Same for the SQL migrations.
  const alsoCreated = new Set<string>();
  for (const extra of ["dbOptimize.ts"]) {
    for (const n of createdIndexes(readFileSync(join(serverDir, extra), "utf8"))) alsoCreated.add(n);
  }
  for (const f of readdirSync(join(here, "..", "migrations")).filter((f) => f.endsWith(".sql"))) {
    for (const n of createdIndexes(readFileSync(join(here, "..", "migrations", f), "utf8"))) alsoCreated.add(n);
  }
  ok(alsoCreated.size > 50,
    `the boot-time / migration index inventory parsed (${alsoCreated.size} names) — if this were empty every assertion below would pass vacuously`);

  console.log("\n=== every index declared in server/*.ts is created by something ===");
  const files = readdirSync(serverDir).filter((f) => f.endsWith(".ts"));
  let totalDeclared = 0;
  const orphans: Array<[string, string]> = [];

  for (const f of files) {
    const src = readFileSync(join(serverDir, f), "utf8");
    if (!src.includes('pgTable("')) continue;
    const declared = declaredIndexes(src);
    if (declared.length === 0) continue;
    const created = createdIndexes(src);
    for (const name of declared) {
      totalDeclared++;
      if (!created.has(name.toLowerCase()) && !alsoCreated.has(name.toLowerCase())) {
        orphans.push([f, name]);
      }
    }
  }

  ok(totalDeclared >= 40,
    `${totalDeclared} indexes are declared across server/*.ts pgTables — the scan found the declarations it is meant to police`);
  ok(orphans.length === 0,
    orphans.length === 0
      ? "every one of them is created by its own module's DDL, by dbOptimize, or by a migration — nothing is declared-only"
      : `${orphans.length} declared index(es) are created by NOTHING and will never exist: ` +
        orphans.map(([f, n]) => `${f}:${n}`).join(", "));

  console.log("\n=== the specific tables that had nothing but a primary key ===");
  // Named individually because these three carried the real cost: a sequential
  // scan on every tenant-scoped read, and (for the two CASCADE ones) a full child
  // scan on tenant deletion.
  const MUST: Array<[string, string, string]> = [
    ["zeroTrustEngine.ts", "idx_zero_trust_assessments_tenant", "tenant_id is ON DELETE CASCADE and the table had only its primary key — deleting a tenant scanned all of it"],
    ["supplyChainMonitor.ts", "idx_supply_chain_scans_tenant", "same shape: CASCADE onto a child with no index on the referencing column"],
    ["threatHuntingRoutes.ts", "idx_threat_hunts_tenant", "every hunt list is tenant-scoped"],
    ["breachCalculator.ts", "idx_breach_assessments_tenant", "same"],
    ["attackChainPredictor.ts", "idx_attack_chains_status", "the predictor sweeps by status"],
  ];
  for (const [file, idx, why] of MUST) {
    const src = readFileSync(join(serverDir, file), "utf8");
    ok(createdIndexes(src).has(idx) || alsoCreated.has(idx), `${file} creates ${idx} — ${why}`);
  }

  console.log("\n=== system_metrics is indexed on the column its only query filters ===");
  const schema = readFileSync(join(here, "..", "shared", "schema.ts"), "utf8");
  ok(/idx_system_metrics_tenant_recorded/.test(schema),
    "declared in shared/schema.ts, so a fresh drizzle push creates it");
  ok(createdIndexes(readFileSync(join(serverDir, "dbOptimize.ts"), "utf8")).has("idx_system_metrics_tenant_recorded"),
    "…and ALSO in dbOptimize's boot list, because push runs against a fresh schema while that list is what every existing install applies");

  console.log("\n=== a declaration we deliberately do not create was removed, not left dangling ===");
  // The honest counterpart: three soc_* indexes were declared, never created, and
  // should NOT be created — two are leading-column prefixes of an existing UNIQUE
  // index, one is on a three-value column. Leaving the declaration while knowingly
  // not creating it would be the same defect with a comment attached.
  const soc = readFileSync(join(serverDir, "socGamificationRoutes.ts"), "utf8");
  for (const dead of ["idx_soc_metrics_tenant", "idx_soc_metrics_period_type", "idx_soc_achievements_tenant"]) {
    ok(!new RegExp(`index\\("${dead}"\\)`).test(soc),
      `${dead} is no longer declared — it is redundant with a UNIQUE index that already leads on that column, so creating it would have manufactured the very duplication this audit reports`);
  }
  ok(/index\("idx_soc_metrics_user"\)/.test(soc) && /idx_soc_metrics_user ON soc_analyst_metrics/.test(soc),
    "…while the ones that DO answer a query the composite cannot are both declared and created");

  console.log(`\ndeclared-index-reachability: ${passed} passed, ${failed} failed`);
  if (failed) { console.log("FAILURES:\n - " + failures.join("\n - ")); process.exit(1); }
  console.log("A declared index now means an index that exists.");
  process.exit(0);
}

main().catch((e) => { console.error(e); process.exit(1); });
