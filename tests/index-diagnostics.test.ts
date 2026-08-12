/**
 * Index diagnostics must be interpretable, not just present.
 *
 * A field bundle reported 12 zero-scan indexes on security_logs — 1461MB of
 * index against 1373MB of table, one of them 154MB, every one of them updated
 * on each ingested row. That is the largest remaining write-throughput cost on
 * the install, and it could not be acted on, because the same list showed
 * idx_scan = 0 for ioc_entries_pkey. A primary key does not earn a zero
 * honestly, so either the statistics had been reset recently or access was
 * insert-only — and without knowing which, "unused" could not be distinguished
 * from "not yet measured". Dropping an index on that reading is how a read path
 * silently loses its index.
 *
 * The counts now travel with the age of the statistics that produced them, and
 * with the flags that identify a key, so the reading can be trusted or
 * discarded on evidence. index-weight adds the ratio that explains ingest cost
 * directly: on the highest-write table in a SIEM, every index is a per-row write.
 *
 * Both queries verified against PostgreSQL 16; index-weight reproduced the field
 * shape locally (security_logs: indexes 151% of table across 29 indexes).
 *
 * Usage: npx tsx tests/index-diagnostics.test.ts
 */
import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";

const __dirname = dirname(fileURLToPath(import.meta.url));
const SB = readFileSync(join(__dirname, "../tools/support-bundle.mjs"), "utf8");

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

console.log("\nIndex diagnostics\n");

const usage = SB.slice(SB.indexOf('{ name: "index-usage"'), SB.indexOf('{ name: "seq-scans"'));
ok(usage.includes("stats_reset"),
   "index-usage carries stats_reset — a zero on fresh stats means 'not measured', not 'not needed'");
ok(/stats_age_days/.test(usage),
   "it reports the age in days, so the reading needs no arithmetic to judge");
ok(/i\.indisprimary AS is_primary/.test(usage) && /i\.indisunique AS is_unique/.test(usage),
   "keys are flagged — a zero-scan PRIMARY KEY is the tell that the stats are untrustworthy");
ok(/JOIN pg_index i ON i\.indexrelid = s\.indexrelid/.test(usage),
   "the flags come from pg_index, joined on indexrelid");

const weight = SB.slice(SB.indexOf('{ name: "index-weight"'), SB.indexOf('{ name: "seq-scans"'));
ok(weight.length > 0, "index-weight is collected");
ok(/pg_indexes_size\(relid\)/.test(weight) && /pg_relation_size\(relid\)/.test(weight),
   "it compares index bytes against heap bytes");
ok(/index_pct_of_table/.test(weight) && /index_count/.test(weight),
   "it reports the ratio and the index count — the two numbers that explain ingest cost");
ok(/pg_relation_size\(relid\) > 10485760/.test(weight),
   "small tables are excluded, so the list stays about tables where it matters");

console.log(`\n  ${passed} passed, ${failed} failed\n`);
process.exit(failed === 0 ? 0 : 1);
