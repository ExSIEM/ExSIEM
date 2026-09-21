/**
 * The threshold scheduler's wait must be bounded, aged and fair.
 *
 * Every correlation match schedules a threshold check keyed by (rule|group).
 * At most 12 run at once — that protects the database pool. But every NEW
 * distinct key that arrived while 12 were in flight did this:
 *
 *     return new Promise<void>((resolve) => { _checkWaiters.push(resolve); });
 *
 * A plain array. No global cap, no per-tenant cap, no age, and coalescing only
 * folds a key into ITSELF, so high-cardinality matching traffic — a port scan
 * sweeping thousands of source addresses against a per-source rule, one
 * tenant's password spray — grew the array without limit, each entry pinning
 * its rule and its log. Heap grew with cardinality; a check enqueued behind ten
 * thousand others ran minutes after its event; and one tenant's flood delayed
 * every other tenant's detections behind it. (M-12.)
 *
 * This gate drives scheduleThresholdCheck with the check runner replaced by a
 * stub that blocks until released, so slots can be held open and the overflow
 * policy observed directly:
 *   • global and per-tenant caps refuse the ARRIVING key, counted per tenant;
 *   • freed slots rotate across tenants' FIFOs;
 *   • a refused key is not remembered — its next event schedules afresh;
 *   • a waiter older than the age bound is discarded at the front, not run;
 *   • the stats say all of it.
 *
 * Run: npx tsx tests/threshold-scheduler-bounds.test.ts
 */
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@localhost:5432/t";
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-32-chars-long";
process.env.FIELD_ENCRYPTION_KEY = process.env.FIELD_ENCRYPTION_KEY || "0".repeat(64);
// Small caps so the policy is reachable without thousands of keys. Read at import.
process.env.THRESHOLD_WAITERS_MAX = "6";
process.env.THRESHOLD_WAITERS_PER_TENANT_MAX = "4";
process.env.THRESHOLD_WAITER_MAX_AGE_MS = "60000";
// The dirty-recount queue OFF, on purpose. Overload policy now defers a refused
// key and redrives it until it is evaluated (M-04, tests/threshold-recount-
// obligation.test.ts) — and with the obligation queue disabled it degrades to
// exactly the reject-new policy this file was written to pin. Keeping the
// degraded path covered here keeps the two contracts independent: the BOUNDS
// below hold whether or not anything catches what they refuse.
process.env.THRESHOLD_DEFERRED_MAX = "0";

import { readFileSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}
const here = dirname(fileURLToPath(import.meta.url));

const pipe: any = await import("../server/realtimePipeline.ts");

// ── A check runner that blocks until told otherwise ─────────────────────────
const blocked = new Map<string, () => void>();
const ran: string[] = [];
const keyOf = (rule: any, log: any) => `${rule.id}|${log.sourceIp ?? ""}`;
pipe._setThresholdRunnerForTests(async (rule: any, log: any) => {
  const key = keyOf(rule, log);
  ran.push(key);
  await new Promise<void>((r) => blocked.set(key, r));
});
const tick = async (n = 3) => { for (let i = 0; i < n; i++) await new Promise((r) => setImmediate(r)); };
function schedule(tenant: string, ruleId: string, group: string) {
  const rule = { id: ruleId, timeWindowMs: 60_000, threshold: 3, conditions: [] };
  const log = { tenantId: tenant, sourceIp: group, timestamp: new Date() };
  pipe._scheduleThresholdCheckForTests(`${ruleId}|${group}`, rule, log);
  return `${ruleId}|${group}`;
}
async function release(key: string) {
  const r = blocked.get(key);
  blocked.delete(key);
  r?.();
  await tick();
}
const stats = () => pipe.getThresholdSchedulerStats();

pipe._resetThresholdSchedulerForTests();
ran.length = 0;

console.log("\n── 1. Fill the 12 slots, then hit the per-tenant and global caps ──");
const active: string[] = [];
for (let i = 0; i < 12; i++) active.push(schedule("tenant-A", "rule-1", `10.0.0.${i}`));
await tick();
ok(ran.length === 12 && stats().active === 12 && stats().waiting === 0, `12 checks run at once (active ${stats().active}, waiting ${stats().waiting})`);

const aWait = [0, 1, 2, 3].map((i) => schedule("tenant-A", "rule-2", `A-w${i}`));
await tick();
ok(stats().waiting === 4 && stats().waitingByTenant["tenant-A"] === 4 && ran.length === 12, "4 more keys for tenant A wait (none run — the slots are full)");

schedule("tenant-A", "rule-2", "A-w4");
await tick();
ok(stats().waiting === 4 && stats().droppedTotal === 1 && stats().droppedByTenant["tenant-A"] === 1,
  "a 5th waiting key for tenant A is REFUSED by THRESHOLD_WAITERS_PER_TENANT_MAX=4 — counted globally and for the tenant");

const bWait = [0, 1].map((i) => schedule("tenant-B", "rule-2", `B-w${i}`));
await tick();
ok(stats().waiting === 6 && stats().waitingByTenant["tenant-B"] === 2, "tenant B's 2 keys wait — the per-tenant cap is per tenant, and the global cap (6) is now reached");

schedule("tenant-C", "rule-2", "C-w0");
schedule("tenant-B", "rule-2", "B-w2");
await tick();
ok(stats().waiting === 6 && stats().droppedTotal === 3 && stats().droppedByTenant["tenant-C"] === 1 && stats().droppedByTenant["tenant-B"] === 1,
  "with 6 waiting, a new key for tenant C AND another for tenant B are refused by THRESHOLD_WAITERS_MAX=6 (dropped 3: A 1, B 1, C 1)");
ok(stats().active === 12 && ran.length === 12, "nothing was admitted past the caps");
ok(typeof stats().oldestWaitMs === "number" && stats().oldestWaitMs >= 0 && stats().oldestWaitMs < 5_000, `oldestWaitMs is measured (${stats().oldestWaitMs} ms)`);
{
  const p = pipe.getPipelineStats();
  ok(p.thresholdChecksActive === 12 && p.thresholdChecksWaiting === 6 && p.thresholdWaitersDropped === 3 && typeof p.thresholdOldestWaitMs === "number",
    "getPipelineStats() carries the flat gauges (thresholdChecksActive/Waiting, thresholdWaitersDropped, thresholdOldestWaitMs) for /api/system-status");
  ok(stats().deferredPending === 0 && stats().deferredTotal === 0,
    "…and with THRESHOLD_DEFERRED_MAX=0 nothing is deferred, so every refusal is a counted loss — the policy this file pins");
}

console.log("\n── 2. Freed slots rotate across tenants: A, B, A, B, A, A ──");
const before = ran.length;
for (let i = 0; i < 6; i++) await release(active[i]);
const handed = ran.slice(before);
ok(JSON.stringify(handed) === JSON.stringify([aWait[0], bWait[0], aWait[1], bWait[1], aWait[2], aWait[3]]),
  `hand-out order is round-robin across tenants, FIFO within one: ${handed.map((k) => k.split("|")[1]).join(", ")}`);
ok(stats().waiting === 0 && stats().active === 12, "all six waiters are now running; nothing is left waiting");

console.log("\n── 3. A refused key is not remembered (with the obligation queue off) ──");
const cKey = schedule("tenant-C", "rule-2", "C-w0");
await tick();
ok(stats().waiting === 1 && stats().waitingByTenant["tenant-C"] === 1, "the key refused in step 1 is admitted when it arrives again with room in the queue");
await release(active[6]);
ok(ran[ran.length - 1] === cKey, "…and runs once a slot frees");
// Drain everything that is running so the next scenario starts clean.
for (const k of Array.from(blocked.keys())) await release(k);
ok(stats().active === 0 && stats().waiting === 0 && blocked.size === 0, "all checks released: active 0, waiting 0");

console.log("\n── 4. A waiter past THRESHOLD_WAITER_MAX_AGE_MS is discarded at the front, not run ──");
const active2: string[] = [];
for (let i = 0; i < 12; i++) active2.push(schedule("tenant-A", "rule-3", `10.1.0.${i}`));
await tick();
const oldKey = schedule("tenant-A", "rule-3", "old");
await tick();
ok(stats().waiting === 1, "one key is waiting");
pipe._ageThresholdWaitersForTests(61_000);
ok(stats().oldestWaitMs >= 61_000, `…and is now older than the bound (${stats().oldestWaitMs} ms)`);
const droppedBefore = stats().droppedTotal;
const ranBefore = ran.length;
await release(active2[0]);
ok(ran.length === ranBefore && !ran.slice(ranBefore).includes(oldKey), "the freed slot did NOT run the stale waiter");
ok(stats().droppedTotal === droppedBefore + 1 && stats().droppedByTenant["tenant-A"] === 2, "…it was discarded and counted (per tenant too)");
ok(stats().waiting === 0 && stats().active === 11, `…and the slot was returned (active ${stats().active}, waiting ${stats().waiting})`);
schedule("tenant-A", "rule-3", "old");
await tick();
ok(ran[ran.length - 1] === oldKey && stats().active === 12, "the discarded key was forgotten: its next event schedules afresh and runs (it would have coalesced into nothing had the key been kept)");

console.log("\n── 5. Coalescing into a WAITING key still works and is not a drop ──");
const wKey = schedule("tenant-B", "rule-3", "coalesce");
await tick();
const w1 = stats().waiting, d1 = stats().droppedTotal;
schedule("tenant-B", "rule-3", "coalesce");
await tick();
ok(stats().waiting === w1 && stats().droppedTotal === d1, "a second event for a key that is already waiting coalesces (no new waiter, no drop)");
await release(active2[1]);
ok(ran[ran.length - 1] === wKey, "…and the key runs when a slot frees");
await release(wKey);
ok(ran[ran.length - 1] === wKey && ran.filter((k) => k === wKey).length === 2, "…with the coalesced event as a trailing re-check, as before");
for (const k of Array.from(blocked.keys())) await release(k);
for (const k of Array.from(blocked.keys())) await release(k);
ok(stats().active === 0 && stats().waiting === 0, "clean: active 0, waiting 0");

console.log("\n── 6. The unbounded array is gone; the knobs are documented ──");
{
  const src = readFileSync(join(here, "..", "server", "realtimePipeline.ts"), "utf8");
  const code = src.replace(/\/\*[\s\S]*?\*\//g, "").replace(/^\s*\/\/.*$/gm, "");
  ok(!/_checkWaiters/.test(code), "the `_checkWaiters` resolver array no longer exists");
  ok(/THRESHOLD_WAITERS_MAX\b/.test(code) && /THRESHOLD_WAITERS_PER_TENANT_MAX\b/.test(code) && /THRESHOLD_WAITER_MAX_AGE_MS\b/.test(code), "the three bounds are read from the environment");
  ok(/process\.env\.THRESHOLD_WAITERS_MAX \?\? "5000"/.test(code) && /process\.env\.THRESHOLD_WAITERS_PER_TENANT_MAX \?\? "1000"/.test(code) && /process\.env\.THRESHOLD_WAITER_MAX_AGE_MS \?\? "60000"/.test(code),
    "…with defaults 5000 / 1000 / 60000");
  ok(/_waitQueues = new Map<string, ThresholdWaiter\[\]>\(\)/.test(code), "waiters live in per-tenant FIFOs");
  const cfg = readFileSync(join(here, "..", "docs", "CONFIGURATION.md"), "utf8");
  ok(/\| `THRESHOLD_WAITERS_MAX` \| `5000` \|/.test(cfg) && /\| `THRESHOLD_WAITERS_PER_TENANT_MAX` \| `1000` \|/.test(cfg) && /\| `THRESHOLD_WAITER_MAX_AGE_MS` \| `60000` \|/.test(cfg),
    "docs/CONFIGURATION.md documents all three with their defaults");
}

pipe._setThresholdRunnerForTests(null);
pipe._resetThresholdSchedulerForTests();

console.log("\n═══════════════════════════════════════════════════");
console.log(`  Threshold scheduler bounds gate: ${passed} passed, ${failed} failed`);
console.log("═══════════════════════════════════════════════════\n");

if (failed > 0) {
  console.log("❌ The threshold scheduler's wait can still grow without bound, age without limit, or starve a tenant.");
  process.exit(1);
}
console.log("✅ Threshold waiters are capped globally and per tenant, served round-robin, aged out, and counted.");
process.exit(0);
