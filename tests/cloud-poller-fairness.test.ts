/**
 * Cloud API poller must schedule due sources fairly (cloud-poller audit: LOW).
 *
 * The due-sources query capped at 50 rows with NO ORDER BY, so a tenant that
 * registers hundreds of enabled cloud_api sources could consume the 50-slot budget
 * every 60s cycle (arbitrary Postgres row order) and starve other tenants' ingestion.
 * Adding `ORDER BY last_polled_at ASC NULLS FIRST` drains never/least-recently-polled
 * sources first, giving round-robin fairness across tenants over cycles.
 *
 * Source-invariant (DB/scheduler bound). Usage:
 *   npx tsx tests/cloud-poller-fairness.test.ts
 */
import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";

const __dirname = dirname(fileURLToPath(import.meta.url));
let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const src = readFileSync(join(__dirname, "..", "server", "cloudApiPoller.ts"), "utf8");
const dueBlock = src.slice(src.indexOf("const dueSources = await db.select()"), src.indexOf(".limit(50)") + 20);

console.log("\n=== due-sources selection is ordered fairly ===");
ok(dueBlock.length > 30, "the due-sources query is present");
ok(/\.orderBy\(sql`\$\{logIngestionSources\.lastPolledAt\} ASC NULLS FIRST`\)/.test(dueBlock),
  "due sources are ordered by lastPolledAt ASC NULLS FIRST (never/oldest first)");
ok(dueBlock.indexOf(".orderBy(") < dueBlock.indexOf(".limit(50)"),
  "the ORDER BY is applied before the 50-row LIMIT (so the cap picks the fairest set)");

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);
