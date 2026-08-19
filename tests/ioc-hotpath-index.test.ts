/**
 * The IOC detection-count bump must not sequentially scan ioc_entries.
 *
 * realtimePipeline bumps a matched indicator with
 *   UPDATE ioc_entries SET detection_count = ... , last_seen = NOW()
 *   WHERE tenant_id = $1 AND lower(value) = $2 AND is_active = true
 *
 * `lower(value)` cannot use idx_ioc_entries_value — that index is on the raw
 * column — so every IOC match scanned the whole table. This ran per matched
 * event during ingest.
 *
 * Measured on PostgreSQL 16 with 17,025 indicators (a field install's scale):
 *   without the index   Seq Scan, 17,025 rows removed by filter   5.105 ms/update
 *   with the index      Index Scan                                0.008 ms/update
 * — 638x. The field consequence was a saturated database: COPY security_logs
 * taking 56 SECONDS, 1,637 slow IOC updates in one log, and every page in the
 * UI queuing behind ingest.
 *
 * Usage: npx tsx tests/ioc-hotpath-index.test.ts
 */
import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";

const __dirname = dirname(fileURLToPath(import.meta.url));
const OPT  = readFileSync(join(__dirname, "../server/dbOptimize.ts"), "utf8");
const PIPE = readFileSync(join(__dirname, "../server/realtimePipeline.ts"), "utf8");

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

console.log("\nIOC hot-path index\n");

const idx = OPT.match(/CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_ioc_entries_tenant_lower_value_active[^`]*/)?.[0] ?? "";
ok(idx !== "", "the index is created at boot");
ok(/ON ioc_entries \(tenant_id, lower\(value\)\)/.test(idx),
   "it indexes the EXPRESSION lower(value), not the raw column");
ok(/WHERE is_active/.test(idx),
   "it is partial on is_active, matching the query's predicate");
ok(/CONCURRENTLY/.test(idx),
   "created CONCURRENTLY so an upgrade does not lock ingest out of the table");

// The index only helps while the query keeps this exact shape. The tenant
// predicate scopes by the MATCHED row (B41 P2-01: `tenant_id = matched` for
// tenant IOCs, `tenant_id IS NULL` for global ones — the old event-tenant
// predicate could never satisfy a NULL-tenant row); since the coalescing
// refactor the matched row's tenant/value are captured at enqueue and the
// flush's UPDATE carries them as `b.tenantId`/`b.value`. Both branches are
// still served by the btree on (tenant_id, lower(value)): NULL keys are
// indexed.
const bump = PIPE.slice(PIPE.indexOf("UPDATE ioc_entries"), PIPE.indexOf("UPDATE ioc_entries") + 400);
ok(/tenant_id = \$\{b\.tenantId\}/.test(bump) && /tenant_id IS NULL/.test(bump)
   && /lower\(value\) = /.test(bump) && /is_active = true/.test(bump),
   "the hot-path UPDATE still filters on (tenant_id, lower(value), is_active) — the shape the index serves");

console.log(`\n  ${passed} passed, ${failed} failed\n`);
process.exit(failed === 0 ? 0 : 1);
