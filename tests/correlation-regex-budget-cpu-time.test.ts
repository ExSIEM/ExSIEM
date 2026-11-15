/**
 * The correlation-rule ReDoS execution-budget probe must charge CPU time, not
 * wall-clock time.
 *
 * Root cause this pins (found by booting the real server): the probe
 * (server/realtimePipeline.ts `withinExecutionBudget`) originally timed each
 * `re.test()` with process.hrtime — WALL-CLOCK time. Wall-clock includes time
 * the process spent DESCHEDULED by the OS. During boot every cluster worker
 * compiles ~1,700 correlation-rule regexes while ingest runs, so the box is
 * under heavy CPU contention; a perfectly benign 0.3 ms regex could wall-clock
 * PAST the 25 ms budget purely because a context switch landed mid-test. The
 * transient false spike was then CACHED as a PERMANENT rejection, so a
 * legitimate shipped rule (observed live: "Logistics Supply Chain Tracking
 * Manipulation") had its regex compiled to `undefined` → `rx?.test() ?? false`
 * → the rule NEVER fired for the life of the worker — a silent detection
 * blackout that flipped with scheduling luck.
 *
 * The fix measures CPU time (process.cpuUsage), which is immune to preemption:
 *   - genuinely catastrophic backtracking is CPU-bound and is STILL caught,
 *   - benign work descheduled by the OS is NO LONGER falsely condemned.
 *
 * The distinguishing test injects a "regex" whose .test() spends WALL time
 * without CPU time (a futex sleep via Atomics.wait — exactly what a descheduled
 * process looks like from wall-clock's point of view). withinExecutionBudget
 * only calls `re.test(input)`, so a duck-typed object satisfies it.
 *   - CPU-time probe  (the fix):  ~0 ms charged  → ACCEPTED.
 *   - wall-clock probe (reverted): >25 ms charged → REJECTED  → this test fails.
 *
 * Run: npx tsx tests/correlation-regex-budget-cpu-time.test.ts
 */
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://exsiem:exsiem@localhost:5432/exsiem";
process.env.FIELD_ENCRYPTION_KEY = process.env.FIELD_ENCRYPTION_KEY || "0".repeat(64);
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-32-chars-long";

const { withinExecutionBudget, REDOS_PROBE_BUDGET_MS } =
  await import("../server/realtimePipeline");

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

// A futex sleep burns WALL time but ~0 CPU — the signature of a descheduled
// process, and the exact case wall-clock timing mis-charges to the regex.
const _sab = new Int32Array(new SharedArrayBuffer(4));
function sleepMs(ms: number): void { Atomics.wait(_sab, 0, 0, ms); }

// ── 1. Wall-time-only cost is NOT charged (the regression) ─────────────────────
// A regex that "takes" (budget+15) ms of WALL clock but no CPU must be ACCEPTED.
// Under the reverted wall-clock probe this exceeds the budget and is rejected.
console.log("A probe that sleeps (wall time, no CPU) is not falsely rejected:");
const sleepy = { test: (_s: string) => { sleepMs(REDOS_PROBE_BUDGET_MS + 15); return false; } } as unknown as RegExp;
ok(withinExecutionBudget(sleepy, "sleepy-no-cpu|" + Date.now()),
   `a ${REDOS_PROBE_BUDGET_MS + 15} ms WALL-only sleep stays within the CPU budget (fails under the reverted process.hrtime probe)`);

// ── 2. Genuine CPU burn is STILL rejected (guard integrity) ────────────────────
console.log("\nGenuine CPU-bound work is still rejected:");
const burner = { test: (_s: string) => {
  const end = process.hrtime.bigint() + BigInt((REDOS_PROBE_BUDGET_MS + 30) * 1_000_000);
  let x = 0; while (process.hrtime.bigint() < end) { x++; } return x < 0;
} } as unknown as RegExp;
ok(!withinExecutionBudget(burner, "cpu-burner|" + Date.now()),
   `a ${REDOS_PROBE_BUDGET_MS + 30} ms CPU busy-loop still exceeds the budget and is rejected`);

// ── 3. Real patterns: catastrophic rejected, shipped rule accepted ─────────────
console.log("\nReal shipped patterns behave correctly under CPU-time measurement:");
const compile = (p: string) => new RegExp(p.replace(/^\(\?[imsx]+\)/i, ""), "i");
// The ~22 s-class pattern (multi-anchor greedy) — must be rejected.
const CATASTROPHIC = "([0-9]+.*ports.*scanned.*version)";
ok(!withinExecutionBudget(compile(CATASTROPHIC), CATASTROPHIC + "|probe"),
   "the multi-anchor greedy 22 s-class pattern is rejected (CPU cost ~140 ms at 512 chars)");
// The live-observed benign rule that was being silently killed — must be accepted.
const LOGISTICS = "(?i)(shipment.*tracking.*tamper|logistics.*data.*modified.*unauthorized|package.*status.*altered.*anomaly|supply.*chain.*tracking.*injection|waybill.*unauthorized.*update|freight.*system.*unauthorized.*modify)";
ok(withinExecutionBudget(compile(LOGISTICS), LOGISTICS + "|probe"),
   "a long benign alternation — the regex of the since-withdrawn 'Logistics Supply Chain Tracking Manipulation' rule, which first showed this — is accepted (CPU cost <1 ms)");

console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed === 0 ? 0 : 1);
