/**
 * Regression: the correlation-rule ReDoS execution-budget probe must not permanently
 * disable a BENIGN shipped rule because of a transient, one-pass CPU spike.
 *
 * withinExecutionBudget() times each adversarial probe input with process.cpuUsage().
 * That measurement is PROCESS-WIDE and includes stop-the-world GC: a multi-core major-GC
 * pause is charged, in full, to whichever synchronous window is open. During boot (every
 * worker compiling ~1,700 rules while seeding runs — a heavy-allocation storm) a GC pause
 * regularly lands INSIDE one probe's re.test(), inflating a ~0.3 ms benign regex past the
 * 25 ms budget. The pre-fix single-pass probe then CACHED that transient spike as a
 * PERMANENT rejection (regex undefined -> `rx?.test() ?? false` -> the rule never fires
 * for the life of the worker) — a silent detection blackout. A live boot of this repo
 * dropped ~16 benign shipped rules (atom-bombing, HTTP-flood DDoS, bootkit, DNS-exfil, …)
 * this exact way, while a clean-process re-measure of every one of them passed.
 *
 * The fix re-measures: a GC pause does not recur inside the same probe across independent
 * passes, so the FIRST clean pass proves a pattern benign; a genuinely catastrophic pattern
 * (over budget on EVERY pass) is still rejected. Re-measuring can only remove a false
 * positive, never create a false negative (GC only ADDS time).
 *
 * This test models the mechanism deterministically with a fake RegExp whose .test() burns
 * >budget CPU on the first probe pass only (a transient spike landing in one pass), then is
 * instant — exactly the shape of a GC pause hitting pass 1. It also pins that a
 * PERSISTENTLY slow pattern is still rejected, and that real shipped patterns are unaffected.
 *
 * Usage: npx tsx tests/correlation-regex-budget-gc-misattribution.test.ts
 */
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@localhost:5432/t";
process.env.FIELD_ENCRYPTION_KEY = process.env.FIELD_ENCRYPTION_KEY || "0".repeat(64);
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-16-chars";

const { withinExecutionBudget, REDOS_PROBE_BUDGET_MS } = await import("../server/realtimePipeline");

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

// Busy-spin until `ms` of CPU time has been consumed on THIS (main) thread — the same
// user-space CPU a stop-the-world GC pause would add to a cpuUsage() window.
function burnCpuMs(ms: number): void {
  const start = process.cpuUsage();
  let x = 0;
  // eslint-disable-next-line no-constant-condition
  while (((process.cpuUsage(start).user + process.cpuUsage(start).system) / 1000) < ms) {
    for (let i = 0; i < 5000; i++) x += Math.sqrt(i * 2.71 + x) % 7;
  }
  if (x === -1) console.log(x); // keep the work observable / un-eliminated
}

const SPIKE_MS = REDOS_PROBE_BUDGET_MS * 2; // safely over budget in a single window

// A fake RegExp: withinExecutionBudget only ever calls re.test(input). `behavior`
// receives the 0-based index of the .test() call across the WHOLE probe (all passes).
function fakeRegex(behavior: (callIndex: number) => void): RegExp {
  let i = 0;
  return { test(_s: string) { behavior(i++); return false; } } as unknown as RegExp;
}

console.log("\nBenign rule with a transient one-pass spike (models a GC pause in pass 1):");
{
  // The first .test() call (pass 1, input 0) burns > budget, then every later call is
  // instant. Pass 1 aborts over-budget; the fix's re-measure runs a clean pass 2 -> accept.
  let firstPassCalls = 0;
  const re = fakeRegex((idx) => { if (idx === 0) { firstPassCalls++; burnCpuMs(SPIKE_MS); } });
  const accepted = withinExecutionBudget(re, `benign-transient-${Date.now()}-${Math.random()}`);
  ok(accepted, "a benign rule that spiked on ONE pass is ACCEPTED (not permanently disabled)");
  ok(firstPassCalls === 1, "the spike was applied to exactly the first probe window");
}

console.log("\nGenuinely catastrophic rule (over budget on EVERY pass):");
{
  // Every .test() call burns > budget -> every pass aborts over-budget -> rejected.
  const re = fakeRegex(() => burnCpuMs(SPIKE_MS));
  const accepted = withinExecutionBudget(re, `catastrophic-${Date.now()}-${Math.random()}`);
  ok(!accepted, "a persistently over-budget pattern is still REJECTED (no false negative)");
}

console.log("\nFast benign rule (no spike) is accepted:");
{
  const re = fakeRegex(() => { /* instant */ });
  const accepted = withinExecutionBudget(re, `fast-${Date.now()}-${Math.random()}`);
  ok(accepted, "a fast benign rule is accepted");
}

console.log("\nReal shipped patterns are unaffected by the fix:");
{
  // The exact benign patterns a live boot falsely dropped; each must be accepted.
  const shipped = [
    "(atom.*bomb.*inject|GlobalAddAtom.*malicious|NtQueueApcThread.*atom.*inject|AtomBombing.*technique|atom.*table.*code.*inject)",
    "(HTTP.*flood.*DDoS|Layer.*7.*HTTP.*attack|application.*DDoS.*flood|web.*request.*flood.*rate|HTTP.*GET.*flood.*rate.*high)",
    "(bootkit.*detect|MBR.*modify.*malicious|VBR.*overwrite.*detect|boot.*sector.*infect|TDL.*rootkit|Necurs.*bootkit|bootkit.*install)",
  ];
  for (const p of shipped) {
    const accepted = withinExecutionBudget(new RegExp(p, "i"), `shipped-${p}`);
    ok(accepted, `shipped benign pattern accepted: ${p.slice(0, 44)}…`);
  }
  // The real ~22 s-class catastrophic pattern (polynomial, clears the shape gate) is rejected.
  const catastrophic = "[0-9]+.*ports.*scanned.*version";
  ok(!withinExecutionBudget(new RegExp(catastrophic, "i"), `real-catastrophic-${Date.now()}`),
    "the real 22 s-class pattern is still rejected");
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);
process.exit(0);
