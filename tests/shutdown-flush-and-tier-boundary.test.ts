/**
 * Shutdown-drain and tier-boundary regressions.
 *
 * Pins fixes:
 *  1. flushAll() must WAIT OUT a lane's in-flight timer flush and loop until
 *     the buffer is empty. The single-flight guard's "rows stay queued for the
 *     next tick" is false at shutdown — there is no next tick, and with the
 *     spool disabled (the default) a skipped lane's buffer was simply lost.
 *  2. flushSourceHealth() must await its UPDATEs — gracefulShutdown calls
 *     process.exit right after flushAll, so a fire-and-forget Promise.all lost
 *     up to a full coalescing window of eventsReceived on a CLEAN shutdown.
 *  3. getWarmRetentionDays must resolve through the same default-policy row the
 *     tiering cycle uses. Falling back to the hard-coded 7d while the cycle
 *     deleted warm PG rows at the default policy's (shorter) window made
 *     queries into the gap PG-only — silently incomplete results.
 *  4. Cold parquet read failures must be attributed to the tier that failed
 *     (remote objects staged to tmp vs local files), like the ndjson branch.
 *
 * Usage: npx tsx tests/shutdown-flush-and-tier-boundary.test.ts
 */
import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";
const __dirname = dirname(fileURLToPath(import.meta.url));
const read = (p: string) => readFileSync(join(__dirname, "..", p), "utf8");

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

console.log("\n=== flushAll drains, not skips ===");
const writer = read("server/batchLogWriter.ts");
const flushAllBody = writer.slice(writer.indexOf("async flushAll()"), writer.indexOf("async flushAll()") + 2000);
ok(/while \(\(lane\.flushing \|\| lane\.buffer\.length > 0\)/.test(flushAllBody),
  "flushAll loops until the lane is idle AND empty");
ok(/lane\.flushing/.test(flushAllBody) && /setTimeout\(r, 25\)/.test(flushAllBody),
  "…waiting out an in-flight timer flush instead of silently skipping the lane");
ok(/deadline/.test(flushAllBody),
  "…bounded by a deadline so a wedged database cannot hang shutdown forever");

console.log("\n=== flushSourceHealth is actually awaited ===");
const fshIdx = writer.indexOf("private async flushSourceHealth");
const fshBody = writer.slice(fshIdx, fshIdx + 6000);
ok(/await Promise\.all\(/.test(fshBody),
  "the source-health UPDATE fan-out is awaited (was fire-and-forget before process.exit)");

console.log("\n=== warm boundary agrees with the tiering cycle ===");
const tier = read("server/storageTieringEngine.ts");
const warmFn = tier.slice(tier.indexOf("export async function getWarmRetentionDays"), tier.indexOf("export async function getWarmRetentionDays") + 2000);
ok(/retentionPolicies\.isDefault, true/.test(warmFn),
  "getWarmRetentionDays resolves the governing default-policy row");
ok(/getTierConfig\(tenantId, defaultPolicy\)/.test(warmFn),
  "…and passes it into getTierConfig, matching runTieringCycle's resolution");

console.log("\n=== cold parquet failures attributed per tier ===");
const cold = read("server/coldTierQuery.ts");
ok(/const pqFail = \{ count: 0, paths: \[\] as string\[\] \}/.test(cold),
  "parquet failures collect the failing paths");
ok(/remoteByPath\.get\(p\)\) remoteFailed\+\+; else localFailed\+\+/.test(cold),
  "…and each failed file is attributed to remote or local by its ref's storageBackend");
const reader = read("server/parquetColdReader.ts");
ok(/failures\?: \{ count: number; paths\?: string\[\] \}/.test(reader),
  "parquetColdReader reports failed paths through both the in-process and worker-pool paths");

console.log(`\n=== shutdown-flush-and-tier-boundary: ${passed} passed, ${failed} failed ===`);
if (failed > 0) { console.log("FAILURES"); process.exit(1); }
