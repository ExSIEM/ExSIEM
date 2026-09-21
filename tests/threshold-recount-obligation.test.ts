/**
 * Overload may delay a threshold check. It may not silently cancel one.
 *
 * The scheduler's bounds are right and stay: 12 concurrent checks, a capped
 * tenant-fair waiter queue, an age bound on the wait. What was wrong was what
 * happened at the edge of those bounds. A key refused at a cap was "not
 * admitted, not remembered", on the reasoning that the NEXT matching event
 * would schedule it afresh. For a rule that keeps matching that is true, and
 * for the case detection cannot afford to lose it is false: the last event of a
 * window, a one-off, the final burst of an exfiltration — there is no next
 * event. The recount that would have crossed the threshold never ran, the
 * offense was never raised, and the only trace was a counter (audit M-04). A
 * waiter that aged out at the front of the queue was discarded the same way.
 *
 * The fix keeps every bound and adds a DIRTY RECOUNT OBLIGATION behind it: the
 * key is remembered (deduplicated, bounded globally and per tenant, holding the
 * latest event as its window anchor) and re-offered to the scheduler on a timer
 * until it is evaluated. Loss is now only possible when the obligation queue
 * ITSELF is full or an obligation ages past its own much longer bound — and
 * those, and only those, move `droppedTotal`, which is therefore a
 * detection-completeness SLO counter.
 *
 * Run: npx tsx tests/threshold-recount-obligation.test.ts
 */
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://unused:unused@127.0.0.1:1/unused";
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-32-chars-long";
process.env.FIELD_ENCRYPTION_KEY = process.env.FIELD_ENCRYPTION_KEY || "0".repeat(64);
process.env.EXSIEM_OFFLINE = "true";
// Small caps so the edge is reachable without thousands of keys. Read at import.
process.env.THRESHOLD_WAITERS_MAX = "2";
process.env.THRESHOLD_WAITERS_PER_TENANT_MAX = "1";
process.env.THRESHOLD_WAITER_MAX_AGE_MS = "60000";
process.env.THRESHOLD_DEFERRED_MAX = "4";
process.env.THRESHOLD_DEFERRED_PER_TENANT_MAX = "2";
process.env.THRESHOLD_DEFERRED_MAX_AGE_MS = "900000";

import { readFileSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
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
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
function schedule(tenant: string, ruleId: string, group: string, at?: Date) {
  const rule = { id: ruleId, timeWindowMs: 60_000, threshold: 3, conditions: [] };
  const log = { tenantId: tenant, sourceIp: group, timestamp: at ?? new Date() };
  pipe._scheduleThresholdCheckForTests(`${ruleId}|${group}`, rule, log);
  return `${ruleId}|${group}`;
}
async function release(key: string) {
  const r = blocked.get(key);
  blocked.delete(key);
  r?.();
  await tick();
}
async function releaseAll() {
  for (const k of Array.from(blocked.keys())) await release(k);
}
const stats = () => pipe.getThresholdSchedulerStats();
const reset = async () => { pipe._resetThresholdSchedulerForTests(); await tick(); ran.length = 0; blocked.clear(); };

// Fill every slot and every waiter seat, so the NEXT key is refused.
async function saturate(tenant = "tenant-A"): Promise<string[]> {
  const held: string[] = [];
  for (let i = 0; i < 12; i++) held.push(schedule(tenant, "rule-fill", `10.0.0.${i}`));
  await tick();
  held.push(schedule(tenant, "rule-fill", "wait-A"));   // fills tenant-A's 1 waiter seat
  held.push(schedule("tenant-Z", "rule-fill", "wait-Z")); // fills the global cap of 2
  await tick();
  return held;
}

await reset();

// ── 1. The one-off event: refused, then evaluated anyway ────────────────────
console.log("\n── 1. A key refused at the cap is owed a recount, not discarded ──");
{
  await saturate();
  ok(stats().active === 12 && stats().waiting === 2, `slots and waiter seats are full  [active ${stats().active}, waiting ${stats().waiting}]`);

  const lost = schedule("tenant-A", "rule-oneoff", "198.51.100.7");
  await tick();
  ok(!ran.includes(lost), "the refused key did not run — the bound was enforced, as designed");
  ok(stats().droppedTotal === 0, `…and NOTHING was counted as lost  [droppedTotal ${stats().droppedTotal}]`);
  ok(stats().deferredPending === 1 && stats().deferredPendingByTenant["tenant-A"] === 1,
    `…it became a dirty recount, owed to its tenant  [pending ${stats().deferredPending}]`);
  ok(stats().oldestDeferredMs >= 0 && typeof stats().oldestDeferredMs === "number",
    `…and how long it has been owed is measurable  [${stats().oldestDeferredMs} ms]`);

  // No further event for this key — ever. This is the case the old policy lost.
  await releaseAll();
  pipe._redriveDeferredThresholdsForTests();
  await tick();
  ok(ran.includes(lost),
    "the check RUNS once there is room, with no further matching event to carry it — the one-off is no longer lost");
  ok(stats().deferredPending === 0, "…and the obligation is discharged, not left behind");
  ok(stats().redrivenTotal >= 1 && stats().droppedTotal === 0,
    `…counted as a redrive, never as a loss  [redriven ${stats().redrivenTotal}, lost ${stats().droppedTotal}]`);
  await releaseAll();
}

// ── 2. The redrive happens on its own, not only when traffic returns ────────
console.log("\n── 2. The redrive is a timer, so an idle pipeline still discharges its debt ──");
{
  await reset();
  const held = await saturate();
  const owed = schedule("tenant-A", "rule-idle", "203.0.113.4");
  await tick();
  ok(stats().deferredPending === 1, "one obligation outstanding");
  await releaseAll();
  ok(!ran.includes(owed), "…and it has not run yet");
  // Nothing is scheduled, nothing is released, nothing touches the scheduler.
  await sleep(900);
  ok(ran.includes(owed), `the obligation was redriven by the scheduler's own timer (${stats().redriveMs} ms), with no new traffic at all`);
  ok(stats().deferredPending === 0, "…leaving nothing owed");
  void held;
  await releaseAll();
}

// ── 3. Dedup: a flood of events for one key is ONE obligation ───────────────
console.log("\n── 3. One obligation per key, anchored on the latest event ──");
{
  await reset();
  await saturate();
  const t0 = new Date(Date.now() - 60_000);
  const t1 = new Date(Date.now() - 30_000);
  const t2 = new Date();
  schedule("tenant-A", "rule-dedup", "10.9.9.9", t0);
  await tick();
  const pendingAfterFirst = stats().deferredPending;
  for (let i = 0; i < 50; i++) schedule("tenant-A", "rule-dedup", "10.9.9.9", i === 25 ? t2 : t1);
  await tick();
  ok(stats().deferredPending === pendingAfterFirst,
    `50 further events for the same key add NO memory  [pending ${stats().deferredPending}]`);
  ok(stats().deferredTotal >= 51, `…though every one of them is counted  [deferredTotal ${stats().deferredTotal}]`);

  let anchor: Date | null = null;
  pipe._setThresholdRunnerForTests(async (rule: any, log: any) => {
    ran.push(keyOf(rule, log));
    if (rule.id === "rule-dedup") anchor = log.timestamp;
    await new Promise<void>((r) => blocked.set(keyOf(rule, log), r));
  });
  await releaseAll();
  pipe._redriveDeferredThresholdsForTests();
  await tick();
  ok(anchor !== null && (anchor as any as Date).getTime() === t2.getTime(),
    "…and the recount is anchored on the LATEST event, so its window covers everything that arrived while it waited");
  await releaseAll();
}

// ── 4. Tenant fairness: the redrive rotates, it does not drain one tenant ───
console.log("\n── 4. Obligations are redriven tenant-fair ──");
{
  await reset();
  await saturate();
  schedule("tenant-A", "rule-fair", "A1"); await tick();
  schedule("tenant-B", "rule-fair", "B1"); await tick();
  schedule("tenant-A", "rule-fair", "A2"); await tick();
  schedule("tenant-B", "rule-fair", "B2"); await tick();
  ok(stats().deferredPending === 4 && stats().deferredPendingByTenant["tenant-A"] === 2 && stats().deferredPendingByTenant["tenant-B"] === 2,
    `two tenants owe two recounts each  [${JSON.stringify(stats().deferredPendingByTenant)}]`);
  await releaseAll();
  const before = ran.length;
  pipe._redriveDeferredThresholdsForTests();
  await tick();
  const order = ran.slice(before).filter((k) => k.startsWith("rule-fair|")).map((k) => k.split("|")[1]);
  ok(order.length === 4, `all four were redriven  [${order.join(", ")}]`);
  ok(order[0]?.[0] !== order[1]?.[0] && order[1]?.[0] !== order[2]?.[0],
    `…alternating across tenants rather than draining one first  [${order.join(", ")}]`);
  await releaseAll();
}

// ── 5. The bound is still a bound ───────────────────────────────────────────
console.log("\n── 5. The obligation queue is capped too — and the cap is the loss ──");
{
  await reset();
  await saturate();
  // THRESHOLD_DEFERRED_PER_TENANT_MAX = 2, THRESHOLD_DEFERRED_MAX = 4.
  for (let i = 0; i < 6; i++) { schedule("tenant-A", "rule-cap", `A-${i}`); await tick(); }
  ok(stats().deferredPendingByTenant["tenant-A"] === 2,
    `one tenant cannot owe more than THRESHOLD_DEFERRED_PER_TENANT_MAX  [${stats().deferredPendingByTenant["tenant-A"]}]`);
  ok(stats().droppedTotal === 4,
    `…and the keys past that cap ARE lost, and counted as lost  [droppedTotal ${stats().droppedTotal}]`);
  ok(stats().droppedByTenant["tenant-A"] === 4, "…per tenant, so an operator knows whose detections went missing");

  for (let i = 0; i < 4; i++) { schedule(`tenant-${i}`, "rule-cap", `x-${i}`); await tick(); }
  ok(stats().deferredPending === 4,
    `and the GLOBAL cap holds across tenants  [pending ${stats().deferredPending} = THRESHOLD_DEFERRED_MAX]`);
  ok(stats().droppedTotal > 4, `…with the overflow counted  [droppedTotal ${stats().droppedTotal}]`);
  {
    const p = pipe.getPipelineStats();
    ok(p.thresholdRecountsPending === stats().deferredPending && p.thresholdWaitersDropped === stats().droppedTotal
      && typeof p.thresholdRecountsRedriven === "number" && typeof p.thresholdOldestRecountMs === "number",
      "getPipelineStats() carries the flat gauges a dashboard and an SLO alert read");
  }
  await releaseAll();
}

// ── 6. An obligation that can never be served is abandoned LOUDLY ───────────
console.log("\n── 6. Abandonment past the age bound is a counted loss, not a silence ──");
{
  await reset();
  await saturate();
  schedule("tenant-A", "rule-old", "1.2.3.4");
  await tick();
  ok(stats().deferredPending === 1 && stats().droppedTotal === 0, "one obligation, nothing lost yet");
  pipe._ageDeferredThresholdsForTests(15 * 60_000 + 1);
  ok(stats().oldestDeferredMs > 15 * 60_000, `…now older than THRESHOLD_DEFERRED_MAX_AGE_MS  [${Math.round(stats().oldestDeferredMs / 1000)}s]`);
  await releaseAll();
  const before = ran.length;
  pipe._redriveDeferredThresholdsForTests();
  await tick();
  ok(ran.length === before, "the redrive does NOT run a recount that stale");
  ok(stats().expiredTotal === 1 && stats().droppedTotal === 1,
    `…it abandons it and counts it as a detection lost  [expired ${stats().expiredTotal}, lost ${stats().droppedTotal}]`);
  ok(stats().deferredPending === 0, "…and the queue is clear again");
  await releaseAll();
}

// ── 7. Nothing is owed when nothing is refused ──────────────────────────────
console.log("\n── 7. The normal path is untouched ──");
{
  await reset();
  const k = schedule("tenant-A", "rule-normal", "10.0.0.1");
  await tick();
  ok(ran.includes(k) && stats().deferredPending === 0 && stats().deferredTotal === 0 && stats().droppedTotal === 0,
    "an uncontended check runs immediately and creates no obligation");
  await releaseAll();
  ok(stats().active === 0 && stats().waiting === 0 && stats().deferredPending === 0, "…and leaves the scheduler empty");
}

// ── 8. The knobs are real and documented ────────────────────────────────────
console.log("\n── 8. Bounds, redrive and documentation ──");
{
  const src = readFileSync(join(here, "..", "server", "realtimePipeline.ts"), "utf8");
  const code = src.replace(/\/\*[\s\S]*?\*\//g, "").replace(/^\s*\/\/.*$/gm, "");
  ok(/THRESHOLD_DEFERRED_MAX\b/.test(code) && /THRESHOLD_DEFERRED_PER_TENANT_MAX\b/.test(code) && /THRESHOLD_DEFERRED_MAX_AGE_MS\b/.test(code),
    "the three obligation bounds are read from the environment");
  ok(stats().deferredMax === 4 && stats().deferredPerTenantMax === 2 && stats().deferredMaxAgeMs === 900_000,
    `…and this run proves they are honoured, not just parsed  [${stats().deferredMax}/${stats().deferredPerTenantMax}/${stats().deferredMaxAgeMs}]`);
  ok(/setInterval\(/.test(code) && /_redriveDeferredChecks/.test(code), "the redrive runs on its own timer");
  ok(/unref\?\.\(\)/.test(code.slice(code.indexOf("_ensureRedriveTimer"), code.indexOf("_stopRedriveTimerIfIdle"))),
    "…which is unref'd, so an owed recount cannot hold a one-shot process open");

  const cfg = readFileSync(join(here, "..", "docs", "CONFIGURATION.md"), "utf8");
  ok(/\| `THRESHOLD_DEFERRED_MAX` \| `10000` \|/.test(cfg)
    && /\| `THRESHOLD_DEFERRED_PER_TENANT_MAX` \| `2000` \|/.test(cfg)
    && /\| `THRESHOLD_DEFERRED_MAX_AGE_MS` \| `900000` \|/.test(cfg),
    "docs/CONFIGURATION.md documents all three with their defaults");
}

pipe._setThresholdRunnerForTests(null);
pipe._resetThresholdSchedulerForTests();

console.log("\n═══════════════════════════════════════════════════");
console.log(`  Threshold recount-obligation gate: ${passed} passed, ${failed} failed`);
console.log("═══════════════════════════════════════════════════\n");
if (failed > 0) {
  console.log("❌ Overload can still cancel a threshold evaluation outright.");
  console.log("Failures:\n  - " + fails.join("\n  - "));
  process.exit(1);
}
console.log("✅ Overload defers detection work and redrives it; only a full queue or an abandoned recount is a loss, and both are counted.");
process.exit(0);
