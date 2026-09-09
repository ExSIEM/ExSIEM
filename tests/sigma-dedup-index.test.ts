/**
 * The Sigma importer's duplicate check must not sequentially scan every rule.
 *
 * `sigmaImporter` pre-fetches existing rule ids with
 *   WHERE tenant_id = $1 AND rule_logic->>'sigmaId' = ANY($2)
 * which filters on a JSONB expression. No plain column index can serve that, so
 * every import batch fell back to a parallel sequential scan of the whole
 * correlation_rules table. Measured on a seeded install (97,608 rules):
 * 10,760 shared buffers (~84 MB) and ~28 ms per call, and one seeding run took
 * 7,743 such scans reading 432 million tuples. The detection-content hub polls
 * hourly, so this recurs for the life of the install.
 *
 * With the expression index: 9 buffers, 0.085 ms.
 *
 * Run: npx tsx tests/sigma-dedup-index.test.ts   (plan check needs DATABASE_URL)
 */
import { readFileSync } from "fs";
import { resolve } from "path";

let passed = 0, failed = 0;
const ok = (c: boolean, msg: string) => { if (c) { passed++; console.log(`  ✅ ${msg}`); } else { failed++; console.log(`  ❌ ${msg}`); } };
const read = (p: string) => readFileSync(resolve(process.cwd(), p), "utf8");

async function main() {
  const opt = read("server/dbOptimize.ts");
  const imp = read("server/sigmaImporter.ts");

  console.log("\n── the index exists and matches the query's shape ──");
  ok(/idx_correlation_rules_sigma_id ON correlation_rules \(tenant_id, \(rule_logic->>'sigmaId'\)\)/.test(opt),
    "an expression index on (tenant_id, rule_logic->>'sigmaId') is ensured");
  ok(!/idx_correlation_rules_sigma_id[^`]*WHERE/.test(opt),
    "…and is NOT partial: a `WHERE rule_logic ? 'sigmaId'` predicate cannot be proven from the query, so the planner ignored it");
  ok(/CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_correlation_rules_sigma_id/.test(opt),
    "…created CONCURRENTLY, so ensuring it cannot lock out writers on a large table");
  ok(/inArray\(sql`\$\{correlationRules\.ruleLogic\}->>'sigmaId'`, sigmaIds\)/.test(imp),
    "the importer still filters on exactly that expression (index and query cannot drift apart)");

  console.log("\n── live: the planner actually uses it ──");
  if (!process.env.DATABASE_URL) {
    console.log("  (skipped — no DATABASE_URL)");
  } else {
    const { db } = await import("../server/db");
    const { sql } = await import("drizzle-orm");
    await db.execute(sql`CREATE INDEX IF NOT EXISTS idx_correlation_rules_sigma_id ON correlation_rules (tenant_id, (rule_logic->>'sigmaId'))`);
    const res: any = await db.execute(sql`EXPLAIN (FORMAT JSON) SELECT rule_logic->>'sigmaId' FROM correlation_rules WHERE tenant_id = 'default' AND rule_logic->>'sigmaId' = ANY(ARRAY['probe-a','probe-b']::text[])`);
    const plan = JSON.stringify((res.rows ?? res)[0]);
    const rowCount: any = await db.execute(sql`SELECT count(*)::int AS n FROM correlation_rules`);
    const n = Number((rowCount.rows ?? rowCount)[0]?.n ?? 0);
    if (n < 200) {
      console.log(`  (plan assertion skipped — only ${n} rules present, the planner prefers a scan on a tiny table)`);
    } else {
      ok(/idx_correlation_rules_sigma_id/.test(plan),
        `the duplicate check is an index scan, not a sequential scan (${n} rules present)`);
      ok(!/"Node Type": "Seq Scan"/.test(plan) && !/Parallel Seq Scan/.test(plan),
        "…with no sequential scan anywhere in the plan");
    }
  }

  console.log(`\nSigma dedup index: ${passed} passed, ${failed} failed`);
  process.exit(failed ? 1 : 0);
}
main().catch((e) => { console.error(e); process.exit(1); });
