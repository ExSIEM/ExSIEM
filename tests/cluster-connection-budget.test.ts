/**
 * B39-P1-01 — the connection budget must be DEPLOYMENT-global, not node-local.
 *
 * The Build 39 live audit ran two application nodes against one PostgreSQL 16
 * server (97 usable slots). Each node's F-001 clamp independently sized its
 * pools against the WHOLE 85% budget — the clamp divides by this process's
 * workers, never by the number of NODES — so the combined deployment
 * oversubscribed the server: "sorry, too many clients already", 19 ingest
 * batches answered 5xx with no per-event disposition, and threshold checks
 * starved. Accepted events still persisted exactly (no silent loss); the
 * defect is availability and the retry contract at the topology boundary.
 *
 * The fix: DB_CLUSTER_NODE_COUNT declares how many application nodes share the
 * database; each node fits inside ceiling × 0.85 ÷ nodes. This suite drives
 * the pure resolver with the audit's exact topology, proves the declared
 * two-node deployment can no longer oversubscribe, boots the REAL db module
 * under DB_CLUSTER_NODE_COUNT=2 to confirm the resolved deployment total fits
 * the measured ceiling, and proves an explicitly declared unfittable topology
 * REFUSES to start in production.
 *
 * Run: npx tsx tests/cluster-connection-budget.test.ts   (needs DATABASE_URL)
 */
import { spawnSync } from "child_process";
import { randomBytes } from "crypto";
import { writeFileSync, unlinkSync, readFileSync } from "fs";
import { join } from "path";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: boolean, label: string) {
  if (cond) { passed++; console.log(`  ✅ ${label}`); }
  else { failed++; fails.push(label); console.log(`  ❌ ${label}`); }
}

// ── Part 1: pure resolver — no DB needed ────────────────────────────────────
if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgresql://placeholder@127.0.0.1:1/placeholder";
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = randomBytes(48).toString("hex");
const { resolveClusterPoolShares, maxSupportableWorkers } = await import("../server/db");

console.log("=== the audit's topology: 97 usable slots, node A (2 workers) + node B (1 worker) ===");
{
  // Defaults as shipped: DB_POOL_MAX=50 → 25/worker at 2 workers, 50 at 1;
  // COPY_POOL_SIZE=16 split across workers; interactive 4/worker.
  const nodeA = resolveClusterPoolShares({
    poolPerWorker: 25, copyPoolSize: 8, interactivePoolSize: 4,
    workers: 2, nodeCount: 1, usableCeiling: 97, replicaFactor: 1,
  });
  const nodeB = resolveClusterPoolShares({
    poolPerWorker: 50, copyPoolSize: 16, interactivePoolSize: 4,
    workers: 1, nodeCount: 1, usableCeiling: 97, replicaFactor: 1,
  });
  // The defect, reproduced in miniature: each node fits ITS OWN budget, and the
  // deployment still oversubscribes the server.
  ok(nodeA.fits && nodeB.fits && nodeA.resolvedNodeTotal + nodeB.resolvedNodeTotal > 97,
    `nodeCount=1 (the old behavior): each node "fits" alone yet A(${nodeA.resolvedNodeTotal}) + B(${nodeB.resolvedNodeTotal}) oversubscribes 97 — the audit's failure`);

  const nodeA2 = resolveClusterPoolShares({
    poolPerWorker: 25, copyPoolSize: 8, interactivePoolSize: 4,
    workers: 2, nodeCount: 2, usableCeiling: 97, replicaFactor: 1,
  });
  const nodeB2 = resolveClusterPoolShares({
    poolPerWorker: 50, copyPoolSize: 16, interactivePoolSize: 4,
    workers: 1, nodeCount: 2, usableCeiling: 97, replicaFactor: 1,
  });
  ok(nodeA2.fits && nodeB2.fits,
    `nodeCount=2: both nodes fit their slice (A=${nodeA2.resolvedNodeTotal}, B=${nodeB2.resolvedNodeTotal}, slice=${nodeA2.nodeBudget})`);
  ok(nodeA2.resolvedNodeTotal + nodeB2.resolvedNodeTotal <= 97,
    `…and the DEPLOYMENT total ${nodeA2.resolvedNodeTotal + nodeB2.resolvedNodeTotal} fits the 97-slot server`);
  ok(nodeA2.nodeBudget === Math.floor((97 * 0.85) / 2),
    "each node's slice is ceiling × 0.85 ÷ nodes");
}

console.log("\n=== resolver properties ===");
{
  // Floors win → fits:false, honestly reported, never scaled below the minimums.
  const squeezed = resolveClusterPoolShares({
    poolPerWorker: 25, copyPoolSize: 8, interactivePoolSize: 4,
    workers: 8, nodeCount: 16, usableCeiling: 97, replicaFactor: 1,
  });
  ok(!squeezed.fits, "an unfittable topology reports fits:false instead of pretending");
  ok(squeezed.main >= 1 && squeezed.copy >= 1 && squeezed.interactive >= 2,
    "floors hold: main/copy never below 1, interactive never below 2");
  ok(squeezed.maxWorkers === maxSupportableWorkers(squeezed.nodeBudget, 1),
    "maxWorkers advice is computed from the per-node slice");
  // nodeCount ≤ 0 / NaN degrade to 1, never divide-by-zero or a negative budget.
  const degenerate = resolveClusterPoolShares({
    poolPerWorker: 10, copyPoolSize: 4, interactivePoolSize: 2,
    workers: 1, nodeCount: 0, usableCeiling: 97, replicaFactor: 1,
  });
  ok(degenerate.nodeBudget === Math.floor(97 * 0.85), "nodeCount=0 degrades to 1 node");
  // Replica factor doubles the main share in the fit computation.
  const withReplica = resolveClusterPoolShares({
    poolPerWorker: 20, copyPoolSize: 8, interactivePoolSize: 4,
    workers: 2, nodeCount: 1, usableCeiling: 97, replicaFactor: 2,
  });
  ok(withReplica.resolvedNodeTotal === (withReplica.main * 2 + withReplica.copy + withReplica.interactive) * 2,
    "replica factor is included in the resolved total");
}

console.log("\n=== source: settings that cannot become NaN, and a replica sized from the clamped share ===");
{
  const src = readFileSync(new URL("../server/db.ts", import.meta.url), "utf8").replace(/\/\/[^\n]*/g, "");
  ok(/parseInt\(process\.env\.DB_POOL_MAX\s*\?\?\s*"50",\s*10\)\s*\|\|\s*50/.test(src),
    "DB_POOL_MAX falls back to 50 when it does not parse (NaN sized every pool and passed every comparison as false)");
  ok(/parseInt\(process\.env\.DB_MAX_CONNECTIONS\s*\?\?\s*"100",\s*10\)\s*\|\|\s*100/.test(src),
    "DB_MAX_CONNECTIONS falls back to 100 likewise");
  ok(/const REPLICA_POOL_MAX = Math\.max\(1, POOL_PER_WORKER\);/.test(src) && !/REPLICA_POOL_MAX = Math\.max\(2, Math\.floor\(POOL_TOTAL_MAX/.test(src),
    "the replica pool is sized from the CLAMPED per-worker main share (what replicaFactor models and the budget line reports), not raw DB_POOL_MAX / workers");
}

// ── Part 2: the real module, booted with a declared 2-node topology ─────────
const PROBE = join(process.cwd(), "tests", ".cluster-budget-probe.ts");
writeFileSync(PROBE, `
await import("../server/db");
console.log("BOOTED");
process.exit(0);
`, "utf8");

function boot(env: Record<string, string>): { out: string; status: number | null } {
  const r = spawnSync("npx", ["tsx", PROBE], {
    env: { ...process.env, ...env },
    encoding: "utf8", timeout: 180_000, stdio: ["ignore", "pipe", "pipe"],
  });
  return { out: String(r.stdout ?? "") + String(r.stderr ?? ""), status: r.status };
}

const HAS_REAL_DB = !String(process.env.DATABASE_URL).includes("placeholder");
if (HAS_REAL_DB) {
  console.log("\n=== live boot: DB_CLUSTER_NODE_COUNT=2 fits the measured ceiling ===");
  {
    const r = boot({ DB_CLUSTER_NODE_COUNT: "2" });
    ok(r.out.includes("BOOTED"), "db module boots with a declared 2-node topology");
    const m = /=\s*(\d+)\s*max\/node\s*×\s*2 nodes\s*=\s*(\d+)\s*deployment max/.exec(r.out);
    ok(!!m, "budget line reports both the per-node and the deployment totals");
    if (m) {
      const ceiling = /max_connections measured:\s*(\d+)\s*usable/.exec(r.out)?.[1]
        ?? /usable\s*(\d+)\)\s*is BELOW/.exec(r.out)?.[1];
      const deployment = Number(m[2]);
      ok(Number(m[1]) * 2 === deployment, "deployment total = per-node total × nodes");
      if (ceiling) {
        ok(deployment <= Number(ceiling),
          `deployment total ${deployment} fits the measured usable ceiling ${ceiling} — two of these nodes can no longer exhaust the server`);
      } else {
        ok(!r.out.includes("EXCEEDS DB_MAX_CONNECTIONS"),
          "no deployment-budget-exceeds error at the default assumed ceiling");
      }
    }
  }

  console.log("\n=== live boot: a declared unfittable topology REFUSES to start in production ===");
  {
    const r = boot({ DB_CLUSTER_NODE_COUNT: "64", NODE_ENV: "production" });
    ok(!r.out.includes("BOOTED") && r.status === 1,
      `64 declared nodes on a ~100-slot server exits 1 before serving (status=${r.status})`);
    ok(r.out.includes("refusing to start"), "…and says why");
  }

  console.log("\n=== live boot: the implicit single-node default still boots (dev must limp, not die) ===");
  {
    const r = boot({ DB_CLUSTER_NODE_COUNT: "", NODE_ENV: "production" });
    ok(r.out.includes("BOOTED"), "no declared topology → no startup refusal");
  }

  console.log("\n=== live boot: an unparseable pool setting boots at the default, not as NaN ===");
  {
    const r = boot({ DB_POOL_MAX: "fifty", DB_MAX_CONNECTIONS: "auto" });
    ok(r.out.includes("BOOTED") && !/NaN/.test(r.out), `DB_POOL_MAX=fifty DB_MAX_CONNECTIONS=auto boots with no NaN in any budget line (status=${r.status})`);
    ok(/pool 50\/worker|main 50 \+/.test(r.out), "…and the main pool is the documented default of 50");
  }
} else {
  console.log("\n⚠️  DATABASE_URL not set — live boot assertions skipped (pure resolver still verified).");
}
try { unlinkSync(PROBE); } catch { /* best effort */ }

// ── Part 3: the operator can find the knob ──────────────────────────────────
console.log("\n=== documentation names the knob and the pooler escape hatch ===");
{
  const cfg = readFileSync(new URL("../docs/CONFIGURATION.md", import.meta.url), "utf8");
  const dep = readFileSync(new URL("../docs/DEPLOYMENT.md", import.meta.url), "utf8");
  ok(cfg.includes("DB_CLUSTER_NODE_COUNT"), "CONFIGURATION.md documents DB_CLUSTER_NODE_COUNT");
  ok(dep.includes("DB_CLUSTER_NODE_COUNT") && /PgBouncer/i.test(dep),
    "DEPLOYMENT.md documents the multi-node budget and PgBouncer beyond the validated topology");
}

console.log(`\n=== cluster-connection-budget: ${passed} passed, ${failed} failed ===`);
if (failed) { console.log("FAILURES:\n - " + fails.join("\n - ")); process.exit(1); }
process.exit(0);
