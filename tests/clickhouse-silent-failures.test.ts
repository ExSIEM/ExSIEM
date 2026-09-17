/**
 * Failures that reported success.
 *
 * Four ClickHouse-side paths shared one shape: something did not work, and
 * nothing anywhere said so. None of them threw, none logged at error, and each
 * produced output that was indistinguishable from the healthy case:
 *
 *   • `ALTER TABLE … DELETE` is a MUTATION. `command()` resolves on SUBMISSION,
 *     not completion, so the retention purge reported "deleted" on the strength
 *     of an acknowledgement. A mutation that later failed recorded
 *     `latest_fail_reason` in `system.mutations` and appeared nowhere else — the
 *     rows an operator was told were erased stayed queryable.
 *   • `getStorageTierBreakdown` caught its own failure and returned `[]`, which
 *     the route served as a 200. An empty storage-tier panel reads as "nothing
 *     has aged onto S3", which is a conclusion about the data drawn from a fact
 *     about the connection.
 *   • Both `system.parts` queries filtered on `table` alone, which matches that
 *     table in EVERY database on the server. On a shared ClickHouse the storage
 *     figures summed unrelated installs, and the partition list driving
 *     `MOVE PARTITION` — an unqualified statement that hits the CURRENT database
 *     — was contaminated by them.
 *   • A failed ClickHouse dual-write fell back to Postgres CORRECTLY, losing
 *     nothing, and was counted by nothing. A ClickHouse down for a week produced
 *     no alert and no metric while the fan-out answered 90-day searches from a
 *     7-day window.
 *
 * Run:  npx tsx tests/clickhouse-silent-failures.test.ts
 */
import { readFileSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";
// The route corpus (routes.ts + server/routes/*.ts), not routes.ts alone: the
// handlers this file pins can move to a split module without warning.
import { readRouteSource } from "./_route-source";

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: any, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

const here = dirname(fileURLToPath(import.meta.url));
const read = (...p: string[]) => readFileSync(join(here, "..", ...p), "utf8");
const strip = (t: string) => t.replace(/\/\*[\s\S]*?\*\//g, "").replace(/^\s*\/\/.*$/gm, "");

const ch = read("server", "clickhouseClient.ts");
const chCode = strip(ch);
const retention = read("server", "retentionEngine.ts");
const retentionCode = strip(retention);
const writer = read("server", "batchLogWriter.ts");
const writerCode = strip(writer);
const routes = readRouteSource();
const metrics = read("server", "routes", "metrics.ts");

console.log("\n=== an asynchronous DELETE is verified, not assumed ===");
ok(/getMutationHealth/.test(chCode),
  "the client can read system.mutations — ALTER … DELETE resolves on submission, so the only proof it RAN lives there");
ok(/table = 'security_logs' AND is_done = 0/.test(chCode),
  "…and it looks at un-finished mutations specifically");
ok(/latest_fail_reason AS reason/.test(chCode),
  "…and reads latest_fail_reason, which is the ONLY record that an accepted mutation later failed");
ok(/export async function reportClickHouseMutationHealth/.test(retentionCode),
  "the retention engine acts on it rather than leaving it a library function nobody calls");
ok(/runRetentionEnforcement\(\);[\s\S]{0,600}?reportClickHouseMutationHealth\(\)/.test(retentionCode),
  "…on the retention cadence and AFTER the purge that submits the mutations — checking before them would check the previous cycle's");
ok(/retention_clickhouse_mutation_failed/.test(retentionCode) && /severity: "critical"/.test(retention),
  "a FAILED mutation raises a critical audit event: rows the operator was told were erased are still queryable, which is a compliance event, not a log line");
ok(/rlog\.info\(`ClickHouse retention: \$\{health\.pending\}/.test(retention),
  "…while a merely PENDING mutation is logged at info — normal on a busy table, and escalating it would train operators to ignore the alert");
// The check must not become the thing that breaks the caller.
ok(/const empty = \{ pending: 0, failed: 0/.test(chCode) && /catch \(err: any\) \{[\s\S]{0,200}?return empty;/.test(chCode),
  "the probe itself never throws — it is a diagnostic, and a diagnostic that can abort the retention cycle is worse than no diagnostic");

console.log("\n=== a failed probe is not reported as an empty result ===");
ok(!/getStorageTierBreakdown failed[\s\S]{0,120}?return \[\];/.test(chCode),
  "getStorageTierBreakdown no longer swallows its failure into an empty array");
ok(/getStorageTierBreakdown failed[\s\S]{0,200}?throw err;/.test(chCode),
  "…it throws, so the caller can distinguish 'the query failed' from 'no parts on any disk'");
ok(/storage-tiers query failed", detail:/.test(routes),
  "…and the route turns that into a 500 with the reason, instead of a 200 carrying an empty list");

console.log("\n=== system.parts is scoped to this database ===");
ok((chCode.match(/database = currentDatabase\(\) AND table = 'security_logs'/g) || []).length === 3,
  "all three system.* reads (storage breakdown, partition move, mutation health) filter on currentDatabase() — `table =` alone spans every database on the server");
ok(!/FROM system\.parts\s+WHERE table = 'security_logs'/.test(chCode) &&
   !/FROM system\.parts\s*\n\s*WHERE table = 'security_logs'/.test(chCode),
  "…and no unscoped system.parts read survives: the MOVE PARTITION it feeds is unqualified and hits the CURRENT database, so a contaminated list moved the wrong partitions");

console.log("\n=== a ClickHouse write failure is counted, not merely logged ===");
ok(/clickhouseWriteFailures: number;/.test(writer) && /clickhouseLastFailureAt: number;/.test(writer),
  "the writer's stats carry a ClickHouse failure count and a last-failure timestamp");
ok(/this\.stats\.clickhouseWriteFailures\+\+;/.test(writerCode),
  "…incremented on the fallback path — which is CORRECT and loses nothing, and is exactly why the failure was invisible");
ok(/clickhouseWriteFailures: 0,/.test(writerCode),
  "…and initialised, so the counter starts at a number rather than undefined");
ok(/exsiem_clickhouse_write_failures_total/.test(metrics),
  "it reaches Prometheus: a counter nothing scrapes is a variable");
ok(/scope="worker"/.test(metrics),
  "…labelled scope=worker, because unlike the ingest counters there is no fleet aggregation for it and an unlabelled series would imply a node-wide total it is not");

console.log(`\nclickhouse-silent-failures: ${passed} passed, ${failed} failed`);
if (failed) { console.log("FAILURES:\n - " + failures.join("\n - ")); process.exit(1); }
console.log("Every one of these failed loudly enough to be noticed.");
process.exit(0);
