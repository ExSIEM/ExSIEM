/**
 * Cluster leader election (Tier 2 HA) — the cluster-wide singleton engines run on
 * exactly ONE process, fixing the multi-node duplicate-write hazard where every
 * node's worker-1 ran UEBA / retention / tiering / community-sync.
 *
 * The DEFAULT (election off) path is the behavior-preserving one and is tested
 * live here: isClusterLeader() must equal the historical per-node worker gate, and
 * onBecomeLeader() must fire immediately on the leader worker (so single-node
 * deployments start their engines exactly as before). The advisory-lock path
 * (multi-node) is pinned by source invariants — its correctness (one lock holder,
 * auto-failover on session loss) is a Postgres guarantee exercised across
 * processes, not in a single-process unit test.
 */
if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgres://ci:ci@127.0.0.1:5432/ci_novalue";

import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";

const __dirname = dirname(fileURLToPath(import.meta.url));
const read = (rel: string) => readFileSync(join(__dirname, "..", rel), "utf8");

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

// Election disabled is the default — assert it before importing the module.
delete process.env.CLUSTER_LEADER_ELECTION;
const { isClusterLeader, onBecomeLeader, startLeaderElection, getLeaderStatus, stopLeaderElection } =
  await import("../server/leaderElection.ts");
const { workerId } = await import("../server/cluster.ts");

console.log("\n=== disabled (default): falls back to the per-node worker gate ===");
{
  const status = getLeaderStatus();
  ok(status.enabled === false, "CLUSTER_LEADER_ELECTION defaults OFF");
  // In a plain (non-cluster) process workerId() is 0 ⇒ this process is the leader,
  // exactly as the historical `workerId() <= 1` gate decided.
  ok(isClusterLeader() === (workerId() <= 1), "isClusterLeader() === (workerId() <= 1) when election is off");

  // startLeaderElection resolves immediately as a no-op when disabled.
  let resolved = false;
  await startLeaderElection().then(() => { resolved = true; });
  ok(resolved, "startLeaderElection() is a no-op that resolves when disabled");
}

console.log("\n=== onBecomeLeader fires immediately for the leader worker ===");
{
  let fired = 0;
  onBecomeLeader(() => { fired++; });
  ok(fired === 1, "callback fires immediately (synchronously) when already leader");

  // A second registration also fires immediately (already elected) — and the
  // singleton startup is therefore never skipped on a single node.
  let fired2 = 0;
  onBecomeLeader(() => { fired2++; });
  ok(fired2 === 1, "a later registration also fires (leadership already held)");

  // Idempotent stop is safe even when we never acquired a real lock.
  let threw = false;
  try { stopLeaderElection(); } catch { threw = true; }
  ok(!threw, "stopLeaderElection() is safe when disabled / no lock held");
}

console.log("\n=== leaderElection.ts source invariants (advisory-lock path) ===");
{
  const src = read("server/leaderElection.ts");
  ok(/pg_try_advisory_lock\(\$1, \$2\)/.test(src), "acquires a Postgres SESSION advisory lock");
  ok(/_client = client;\s*\/\/ PIN/.test(src), "pins the winning connection (never released while leader → lock held)");
  ok(/pg_advisory_unlock\(\$1, \$2\)/.test(src), "explicitly unlocks on graceful stop (fast peer failover)");
  ok(/SELECT 1[\s\S]*relinquishing leadership/.test(src), "detects a lost leader session and relinquishes (enables failover)");
  ok(/setInterval\(\(\) => \{ void tryAcquire\(\); \}, POLL_MS\)/.test(src), "polls to acquire on failover / re-check");
  ok(/CLUSTER_LEADER_ELECTION === "true"/.test(src), "gated on CLUSTER_LEADER_ELECTION (default off)");
  ok(/return workerId\(\) <= 1;/.test(src), "disabled fallback is the historical per-node worker gate");
}

console.log("\n=== index.ts wiring: singleton block gated on leadership ===");
{
  const idx = read("server/index.ts");
  ok(/startLeaderElection\(\)\.catch/.test(idx), "index.ts starts leader election (one participant per node)");
  const blk = idx.slice(idx.indexOf("onBecomeLeader(() => {"), idx.indexOf("Start EDR / cloud pull"));
  ok(/startUebaEngine\(\)/.test(blk) && /startStorageTiering\(\)/.test(blk) && /startRetentionEnforcement\(\)/.test(blk) && /startCommunitySyncCycle\(\)/.test(blk),
    "the heavy duplicate-write engines (UEBA/tiering/retention/community-sync) run inside onBecomeLeader");
  ok(/stopLeaderElection\(\)/.test(idx), "index.ts releases leadership on graceful shutdown");
  // Per-NODE engines must NOT be leader-gated — every node drains the queue.
  ok(/if \(workerId\(\) <= 1\) \{\s*startIngestQueueDrain\(\);/.test(idx),
    "the per-node ingest-queue drain stays on the worker gate (all nodes drain)");

  // Cluster-wide singleton SCHEDULERS are leader-gated too (not just the heavy engines).
  ok(/onBecomeLeader\(\(\) => startPartitionScheduler\(\)\)/.test(idx), "partition scheduler is leader-gated");
  ok(/onBecomeLeader\(\(\) => startRollupRefresher\(\)\)/.test(idx), "rollup refresher is leader-gated");
  ok(/onBecomeLeader\(\(\) => startDistinctRollupRefresher\(\)\)/.test(idx), "HLL distinct rollup is leader-gated");
  // Block form too: the init's rejection is routed to the log inside the
  // callback (a floating promise there was a silent skip), so the arrow body
  // is `{ initReportScheduler().catch(…) }` rather than a bare expression.
  ok(/onBecomeLeader\(\(\) =>\s*\{?\s*initReportScheduler\(\)/.test(idx), "report scheduler init is leader-gated");
  // A demoted ex-leader must stop the CAS-less shared-aggregate writers (split-brain).
  ok(/stopRollupRefresher\?\.\(\)/.test(idx) && /stopDistinctRollupRefresher\?\.\(\)/.test(idx),
    "rollup refreshers are stopped on leadership loss (no double-write of shared aggregates)");
}

console.log(`\n=== leader-election: ${passed} passed, ${failed} failed ===`);
if (failed > 0) { console.log("❌ FAILURES"); process.exit(1); }
console.log("✅ Single leader for cluster-wide engines; per-node work stays per-node; single-node behavior preserved.");
process.exit(0);
