/**
 * The one-time-artifact guard FAILS CLOSED when the shared store cannot answer.
 *
 * Audit L-01: on any database error claimOnce() fell back to a per-process Map.
 * The failure that matters is not a full outage (the user load beside it fails
 * too) but this one statement failing — a missing grant on auth_replay_guard,
 * a dropped table, a pool that answers reads and times out on writes — while
 * logins otherwise proceed. Under that failure every worker and every node
 * kept its own map, so a captured SAML assertion, TOTP code or OIDC jti was
 * accepted once PER PROCESS.
 *
 * Now the artifact is refused unless the process is provably alone: exactly
 * one worker (cluster.ts's resolved count), EXSIEM_MODE standalone, and no
 * declared multi-node database topology. Only there is the in-process map the
 * whole truth, and only there does the fallback remain. There is no env
 * override — a replay store failing on a multi-worker install is an incident
 * to fix, not a switch to flip.
 *
 * DB-free: DATABASE_URL points at a closed loopback port, so every statement
 * fails the way the audit describes, and the topology is pinned through the
 * test seam so both branches run in one process.
 *
 * RED-PROOF: in server/authReplayGuard.ts make the catch always
 * `return localClaim(...)` and the multi-worker case goes red (first use is
 * accepted); make isVerifiedSingleWorker return true and the manager-mode
 * case goes red.
 *
 * Usage: npx tsx tests/auth-replay-guard-fail-closed.test.ts
 */
process.env.DATABASE_URL = "postgresql://gate:gate@127.0.0.1:1/replay_guard_gate_unreachable";
process.env.SESSION_SECRET ||= "f3a9c1e7b2d4068a5c7e9f1b3d5a7c9e1f3b5d7a9c1e3f5b7d9a1c3e5f7b9d1a";
process.env.EXSIEM_OFFLINE = "true";
process.env.LOG_LEVEL ||= "error"; // the unreachable placeholder database logs every failed statement; only the verdicts matter here

import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
let passed = 0, failed = 0;
const ok = (c: any, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; console.log(`  ✗ FAIL: ${m}`); } };

const {
  claimOnce, isVerifiedSingleWorker, currentReplayGuardTopology, _setReplayGuardTopologyForTests, _resetLocalReplayState,
} = await import("../server/authReplayGuard");

const single = { workerCount: 1, mode: "standalone", declaredNodeCount: 1 };

console.log("\n=== the predicate ===");
{
  ok(isVerifiedSingleWorker(single) === true, "1 worker, standalone, 1 node → verified single-worker");
  ok(isVerifiedSingleWorker({ ...single, workerCount: 2 }) === false, "2 workers → not verified");
  ok(isVerifiedSingleWorker({ ...single, workerCount: 8 }) === false, "8 workers (production auto-scale) → not verified");
  ok(isVerifiedSingleWorker({ ...single, mode: "manager" }) === false, "manager node → not verified (the fleet shares the session store)");
  ok(isVerifiedSingleWorker({ ...single, mode: "ingest" }) === false, "ingest node → not verified");
  ok(isVerifiedSingleWorker({ ...single, declaredNodeCount: 2 }) === false, "DB_CLUSTER_NODE_COUNT=2 → not verified");
  const live = currentReplayGuardTopology({ EXSIEM_MODE: " Manager ", DB_CLUSTER_NODE_COUNT: "3" } as any);
  ok(live.mode === "manager" && live.declaredNodeCount === 3, "topology reads EXSIEM_MODE (normalised) and DB_CLUSTER_NODE_COUNT");
  ok(currentReplayGuardTopology({} as any).mode === "standalone" && currentReplayGuardTopology({} as any).declaredNodeCount === 1, "defaults: standalone, one node");
  ok(Number.isInteger(currentReplayGuardTopology().workerCount) && currentReplayGuardTopology().workerCount >= 1, `worker count comes from cluster.ts (${currentReplayGuardTopology().workerCount} here)`);
}

const key = (s: string) => `totp:gate-${process.pid}-${s}:123456`;

console.log("\n=== shared store failing, multi-worker: refuse ===");
{
  _resetLocalReplayState();
  _setReplayGuardTopologyForTests({ workerCount: 4, mode: "standalone", declaredNodeCount: 1 });
  const first = await claimOnce(key("multi"), 60_000);
  ok(first === false, "first presentation is REFUSED (a per-process map cannot vouch for three siblings)");
  ok((await claimOnce(key("multi"), 60_000)) === false, "…and so is the second");
  ok((await claimOnce(key("multi-other"), 60_000)) === false, "…and any other artifact while the store is down");
}

console.log("\n=== shared store failing, manager / multi-node: refuse ===");
{
  _resetLocalReplayState();
  _setReplayGuardTopologyForTests({ workerCount: 1, mode: "manager", declaredNodeCount: 1 });
  ok((await claimOnce(key("mgr"), 60_000)) === false, "one worker but a manager node → refused");
  _setReplayGuardTopologyForTests({ workerCount: 1, mode: "standalone", declaredNodeCount: 2 });
  ok((await claimOnce(key("nodes"), 60_000)) === false, "one worker but two declared DB nodes → refused");
}

console.log("\n=== shared store failing, verified single-worker: the local map is the whole truth ===");
{
  _resetLocalReplayState();
  _setReplayGuardTopologyForTests(single);
  ok((await claimOnce(key("single"), 60_000)) === true, "first presentation is accepted");
  ok((await claimOnce(key("single"), 60_000)) === false, "the same artifact again is a replay");
  ok((await claimOnce(key("single-2"), 60_000)) === true, "a different artifact is accepted");
  _resetLocalReplayState();
  ok((await claimOnce(key("single"), 60_000)) === true, "(seam) a cold map accepts it again — which is exactly why this branch is confined to a process that is alone");
}
_setReplayGuardTopologyForTests(null);

console.log("\n=== source: no override, callers unchanged ===");
{
  const src = readFileSync(join(ROOT, "server/authReplayGuard.ts"), "utf8").replace(/\/\/[^\n]*/g, "").replace(/\/\*[\s\S]*?\*\//g, "");
  ok(!/process\.env\.[A-Z_]*(REPLAY|FAIL_OPEN)[A-Z_]*/.test(src), "no environment escape hatch reopens the fallback");
  ok(/if \(isVerifiedSingleWorker\(topology\)\) \{[\s\S]*?return localClaim\(key, ttlMs, nowMs\);/.test(src), "localClaim is reachable only behind isVerifiedSingleWorker");
  ok(/const accepted = rows\.length > 0;\s*if \(accepted\) localRecord\(key, nowMs \+ ttlMs\);\s*return accepted;/.test(src),
    "a claim the SHARED store accepts is recorded locally too — the fallback map is a superset of what this process accepted, not only what it accepted during the outage (tests/auth-replay-guard-outage-after-success.test.ts proves it live)");
  ok(/function localRecord\(key: string, expiresMs: number\): void \{[\s\S]*?if \(_local\.size > LOCAL_MAX\)/.test(src),
    "…under the same bound as localClaim");
  ok(/return false;\s*\}\s*\}/.test(src), "the not-verified path returns false (refuse)");
  ok((src.match(/return localClaim\(/g) ?? []).length === 1, "exactly one fallback site");
  for (const f of ["server/localAuth.ts", "server/samlAuth.ts", "server/ssoLogin.ts"]) {
    ok(/claimOnce\(/.test(readFileSync(join(ROOT, f), "utf8")), `${f} still claims through the shared guard`);
  }
}

console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
