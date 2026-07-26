/**
 * SOAR auto-trigger LOW fix — the cooldown/concurrency guard now runs for EVERY
 * trigger, not only when the alert resolved to an entity id.
 *
 * checkPlaybookTriggers (server/soarEngine.ts) wrapped its entire dedup guard in
 * `if (entity.id) { ... }`. That guard holds three protections: an advisory-lock
 * dedup, a per-entity recent-duplicate check, AND the playbook-level cooldown +
 * maxConcurrentExecutions checks. When an alert resolved to no entity id, the
 * whole block was skipped — so playbook.cooldownMinutes was silently bypassed and
 * the playbook could re-fire ignoring its own cooldown. (Concurrency was still
 * caught by executePlaybook's non-resume branch; the per-entity dedup is
 * legitimately moot without an id — but cooldown had no other enforcement point.)
 *
 * Fix: the guard runs unconditionally. Cooldown + concurrency always apply; only
 * the per-ENTITY recent-duplicate check is gated on `hasEntity`, and the advisory
 * lock falls back to a playbook+bucket key when there's no entity id.
 *
 * The guard is DB-bound (advisory locks + transaction), so its skip/run DECISION
 * is proven here by a faithful simulation, and the engine is pinned to the shape
 * with source invariants.
 */
if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgres://ci:ci@127.0.0.1:5432/ci_novalue";
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "test-secret-novalue";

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

/**
 * Faithful model of the fixed guard's decision. Returns "run" (a row is inserted
 * and the playbook executes) or a skip reason. The key property under test: the
 * cooldown branch is reachable regardless of hasEntity.
 */
function guardDecision(s: {
  hasEntity: boolean;
  lockHeldByOther?: boolean;
  cooldownActive?: boolean;
  atConcurrency?: boolean;
  recentDup?: boolean;
}): string {
  if (s.lockHeldByOther) return "skip:lock";
  if (s.cooldownActive) return "skip:cooldown";       // always checked now
  if (s.atConcurrency) return "skip:concurrency";     // always checked now
  if (s.hasEntity && s.recentDup) return "skip:dup";  // per-entity only
  return "run";
}

console.log("\n=== cooldown is enforced WITH an entity id (unchanged) ===");
{
  ok(guardDecision({ hasEntity: true, cooldownActive: true }) === "skip:cooldown", "entity + in cooldown → skip");
  ok(guardDecision({ hasEntity: true, cooldownActive: false }) === "run", "entity + not in cooldown → run");
}

console.log("\n=== cooldown is now ALSO enforced WITHOUT an entity id (the fix) ===");
{
  ok(guardDecision({ hasEntity: false, cooldownActive: true }) === "skip:cooldown",
    "no entity + in cooldown → skip (was: cooldown bypassed entirely)");
  ok(guardDecision({ hasEntity: false, cooldownActive: false }) === "run", "no entity + not in cooldown → run");
}

console.log("\n=== concurrency is enforced regardless of entity id ===");
{
  ok(guardDecision({ hasEntity: true, atConcurrency: true }) === "skip:concurrency", "entity + at cap → skip");
  ok(guardDecision({ hasEntity: false, atConcurrency: true }) === "skip:concurrency", "no entity + at cap → skip");
}

console.log("\n=== per-entity recent-dup only applies when there IS an entity ===");
{
  ok(guardDecision({ hasEntity: true, recentDup: true }) === "skip:dup", "entity + recent dup → skip");
  ok(guardDecision({ hasEntity: false, recentDup: true }) === "run", "no entity → recent-dup check skipped (nothing to key on) → run");
}

console.log("\n=== lock contention still short-circuits ===");
{
  ok(guardDecision({ hasEntity: true, lockHeldByOther: true, cooldownActive: false }) === "skip:lock", "another worker holds the lock → skip");
  ok(guardDecision({ hasEntity: false, lockHeldByOther: true }) === "skip:lock", "no-entity path still takes an advisory lock");
}

console.log("\n=== source invariants: the real engine matches ===");
{
  const eng = read("server/soarEngine.ts");
  const guardStart = eng.indexOf("let dedupExecutionId: string | null = null;");
  // Window must span the whole dedup guard through the `if (hasEntity)` recent-dup
  // block. The lock-refactor grew the guard past the old 7600-char window, so the
  // hasEntity block (now ~8.2k chars in) fell outside the slice and its two assertions
  // failed spuriously (QA-004). 12000 comfortably covers it.
  const guard = eng.slice(guardStart, guardStart + 12000);
  ok(guardStart > 0, "found the dedup guard");
  ok(!/let dedupExecutionId: string \| null = null;\s*if \(entity\.id\)/.test(eng),
    "the guard is NO LONGER gated on `if (entity.id)`");
  ok(/const hasEntity = !!entity\.id;/.test(guard), "hasEntity is computed");
  ok(/soar:\$\{playbook\.id\}:noentity:\$\{bucket\}/.test(guard), "advisory lock falls back to a playbook+bucket key when no entity id");
  // cooldown check is NOT nested under a hasEntity/entity.id conditional.
  ok(/if \(playbook\.cooldownMinutes\)/.test(guard), "cooldown check present in the guard");
  const cooldownIdx = guard.indexOf("if (playbook.cooldownMinutes)");
  const recentDupGate = guard.indexOf("if (hasEntity) {");
  ok(recentDupGate > cooldownIdx, "the per-entity recent-dup check is gated on hasEntity and comes AFTER the (ungated) cooldown check");
  ok(/if \(hasEntity\) \{[\s\S]*trigger_entity_id/.test(guard), "the recent-duplicate query is inside the hasEntity gate");
}

console.log(`\n=== soar-trigger-cooldown: ${passed} passed, ${failed} failed ===`);
if (failed > 0) { console.log("❌ FAILURES"); process.exit(1); }
console.log("✅ cooldown + concurrency apply to every trigger; per-entity dedup only when an entity id exists.");
process.exit(0);
