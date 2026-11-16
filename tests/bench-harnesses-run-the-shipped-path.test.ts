/** ExSIEM — release regression test. */
/**
 * The benchmark harnesses measure the shipped path, not a convenient subset of it.
 *
 * The 2026-10-13 campaign produced three numbers that were artefacts of the
 * harness rather than measurements of the product:
 *
 *  - `bench-cluster.ts` spawned four nodes that never declared
 *    DB_CLUSTER_NODE_COUNT, so each claimed the whole 85% of a stock
 *    100-connection server (4 × 70 = 280 slots). The capacity run died of
 *    "sorry, too many clients already" with the drain timing out — the outage
 *    the setting exists to prevent, and a topology docs/HA_AND_RECOVERY.md §9
 *    tells operators not to run. The runbook's multi-node block did not list the
 *    setting either.
 *  - `bench-ingest-worker.ts` under SYSLOG_STAGING_TABLE=true reported 43,100
 *    EPS with all 100,000 rows as silent loss: it never started the staging
 *    flusher that only server/index.ts starts, so every row sat in
 *    security_logs_staging and nothing reached security_logs.
 *  - `bench-case-analysts.ts` logged a failed analyst credit on every resolve
 *    because soc_analyst_metrics is created by registerSOCGamificationRoutes at
 *    boot, which the harness (registerRoutes + registerCaseRoutes) never calls.
 *
 * Pins, in order: the cluster drill declares the fleet size to every node and
 * the runbook prescribes it; a four-node fleet that declares itself fits a
 * 97-slot server while four undeclared nodes do not (the pure resolver from
 * server/db.ts, driven with the harness's own per-node shape); the ingest
 * worker starts the flusher in staging mode and counts rows only after staging
 * drains; the case bench creates the gamification tables before load.
 *
 * Run: npx tsx tests/bench-harnesses-run-the-shipped-path.test.ts
 */
import { readFileSync } from "fs";
import { randomBytes } from "crypto";
import { join, dirname } from "path";
import { fileURLToPath } from "url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: boolean, label: string) {
  if (cond) { passed++; console.log(`  ✅ ${label}`); }
  else { failed++; fails.push(label); console.log(`  ❌ ${label}`); }
}

console.log("=== the cluster drill declares its topology ===");
{
  const src = read("tools/bench-cluster.ts");
  const fnStart = src.indexOf("function nodeEnv(");
  const fnEnd = src.indexOf("\n}\n", fnStart);
  const body = fnStart >= 0 && fnEnd > fnStart ? src.slice(fnStart, fnEnd) : "";
  ok(body.length > 0, "tools/bench-cluster.ts still builds each node's environment in nodeEnv()");
  ok(/DB_CLUSTER_NODE_COUNT:\s*process\.env\.DB_CLUSTER_NODE_COUNT\s*\?\?\s*String\(FLEET_NODES\)/.test(body),
    "nodeEnv() declares DB_CLUSTER_NODE_COUNT as the fleet size unless the environment already says");
  ok(/FLEET_NODES\s*=\s*Math\.max\(1,\s*NODES\)/.test(src),
    "main() records the fleet size before the first node is spawned");

  const ha = read("docs/HA_AND_RECOVERY.md");
  const multi = ha.slice(ha.indexOf("**Multi-node HA cluster**"), ha.indexOf("**Air-gapped**"));
  ok(/^DB_CLUSTER_NODE_COUNT=/m.test(multi),
    "docs/HA_AND_RECOVERY.md §9 multi-node block lists DB_CLUSTER_NODE_COUNT");
}

console.log("=== four declared nodes fit a stock server; four undeclared ones do not ===");
{
  if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgresql://placeholder@127.0.0.1:1/placeholder";
  if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = randomBytes(48).toString("hex");
  const { resolveClusterPoolShares } = await import("../server/db");
  // The harness's per-node shape: CLUSTER_WORKERS=1, shipped pool defaults
  // (DB_POOL_MAX=50 → 50/worker, COPY 16, interactive 4), no replica. The bench
  // box's PostgreSQL 16 reports 100 max_connections, 97 usable.
  const shape = { poolPerWorker: 50, copyPoolSize: 16, interactivePoolSize: 4, workers: 1, usableCeiling: 97, replicaFactor: 1 };
  const declared = resolveClusterPoolShares({ ...shape, nodeCount: 4 });
  const undeclared = resolveClusterPoolShares({ ...shape, nodeCount: 1 });
  ok(declared.fits && declared.resolvedNodeTotal * 4 <= 97,
    `four nodes declaring DB_CLUSTER_NODE_COUNT=4 fit: ${declared.resolvedNodeTotal}/node × 4 = ${declared.resolvedNodeTotal * 4} ≤ 97`);
  ok(undeclared.resolvedNodeTotal * 4 > 97,
    `four nodes that do not declare it oversubscribe: ${undeclared.resolvedNodeTotal}/node × 4 = ${undeclared.resolvedNodeTotal * 4} > 97`);
}

console.log("=== the ingest worker measures staging mode end to end ===");
{
  const src = read("tools/bench-ingest-worker.ts");
  ok(/import \{ startStagingFlusher, stopStagingFlusher \} from "\.\.\/server\/stagingFlusher"/.test(src),
    "imports the shipped staging flusher");
  ok(/if \(STAGING\) \{[\s\S]*?startStagingFlusher\(\);/.test(src),
    "starts the flusher before the timed run when SYSLOG_STAGING_TABLE=true");
  ok(/if \(STAGING\) await ensureDurableStagingTable\(true\);/.test(src) && !/CREATE UNLOGGED TABLE/.test(src),
    "creates the staging table the way the server does — write-ahead logged, through ensureDurableStagingTable");
  const flushIdx = src.lastIndexOf("await batchLogWriter.flushAll();");
  const drainIdx = src.indexOf("await awaitStagingDrained(tenant", flushIdx);
  const countIdx = src.indexOf("const persisted = (await count()) - before;", flushIdx);
  ok(flushIdx >= 0 && drainIdx > flushIdx && countIdx > drainIdx,
    "waits for staging to drain after the last COPY and before counting persisted rows");
  ok(/FROM security_logs_staging WHERE tenant_id = \$\{t\}/.test(src),
    "the drain wait reads the staging backlog for the tenant under test");
}

console.log("=== the case bench creates the tables the resolve path writes ===");
{
  const src = read("tools/bench-case-analysts.ts");
  const ensureIdx = src.indexOf("await ensureSocGamificationTables();");
  const seedIdx = src.indexOf("registerCaseRoutes(app as any);");
  ok(/ensureTables: ensureSocGamificationTables \} = await import\("\.\.\/server\/socGamificationRoutes"\)/.test(src),
    "imports ensureTables from socGamificationRoutes");
  ok(ensureIdx >= 0 && seedIdx > ensureIdx,
    "creates soc_analyst_metrics before the routes that credit into it are mounted");
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed) { for (const f of fails) console.log(`  - ${f}`); process.exit(1); }
process.exit(0);
