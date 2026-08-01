/**
 * The ReDoS execution-budget probe must TERMINATE on an exponential pattern.
 *
 * Root cause this pins: `withinExecutionBudget` (server/realtimePipeline.ts)
 * measures cost by running the regex to completion and checking the budget
 * AFTERWARDS:
 *
 *     const c0 = process.cpuUsage();
 *     try { re.test(input); } catch {}          // <-- no timeout, no abort
 *     if (totalMs > REDOS_PROBE_BUDGET_MS) return false;   // only AFTER it returns
 *
 * That can only reject a pattern that finishes. A genuinely exponential one
 * never returns, so the check is never reached and the worker hangs forever.
 * The probe originally ran a flat battery of 512-char inputs, which made this
 * reachable: `(a{1,4})+b` measures ~10 s at 32 chars, i.e. effectively infinite
 * at 512. Because correlation rules are PERSISTED and compiled on every worker
 * at boot, one such rule took the whole node down and kept it down across
 * restarts — a stored, self-reinfecting DoS.
 *
 * The file's own design note conceded this and leaned on the static shape gate
 * (`isSafeRegexShape`) to reject exponential patterns before the probe ever saw
 * them. That gate was provably incomplete — it accepted `(.{1,50}){1,50}`,
 * measured at ~4 s for a 28-char input — so the probe was the last net and it
 * had a hole in it.
 *
 * The fix orders the battery SHORT-INPUT-FIRST (REDOS_PROBE_LENGTHS), so a
 * pattern whose cost explodes with input length trips the budget while the
 * input is still tiny. The probe's worst case becomes the first length that
 * trips it instead of the 512-char run.
 *
 * This test calls withinExecutionBudget DIRECTLY, deliberately bypassing the
 * static shape gate — the whole point is that the probe must be safe on its own
 * for any pattern that ever slips past that gate.
 *
 * Reverting to a flat 512-char battery makes this test hang (and time out)
 * rather than fail fast — which is precisely the production symptom.
 *
 * Run: npx tsx tests/correlation-regex-budget-terminates.test.ts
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

// Generous ceiling: the point is "bounded, not infinite", not a precise number.
// The measured cost after the fix is ~200-300 ms; a flat 512-char battery would
// never reach the assertion at all.
const TERMINATION_CEILING_MS = 5_000;

console.log("\n── Exponential patterns: probe must reject, and must TERMINATE ──");

// Both are exponential ON THE PROBE'S OWN INPUTS (homogeneous fills), which is
// what makes them the probe's responsibility:
//   `(a{1,4})+b`          — bounded inner under an unbounded outer, ambiguous.
//   `(.{1,50}){1,50}ZZZZ` — the pattern that slipped the old static shape gate.
// Deliberately NOT included: `(a+)+$`. The textbook evil regex is catastrophic
// only on input it FAILS to match ("aaaa…X"); against the probe's all-'a' fill it
// matches immediately and measures ~1 ms, so the probe correctly accepts it. That
// is not a hole — it is the layering: the static shape gate rejects `(a+)+$` on
// sight (asserted at the end of this file), and the probe exists to catch the
// slow-but-finishing patterns a shape check cannot see. Asserting the probe
// alone rejects it would encode a false expectation of what this layer does.
for (const pattern of ["(a{1,4})+b", "(.{1,50}){1,50}ZZZZ"]) {
  const t0 = Date.now();
  // Unique cache key per run so the memo never masks the measurement.
  const accepted = withinExecutionBudget(new RegExp(pattern), `${pattern}|terminates-${Date.now()}-${Math.random()}`);
  const elapsed = Date.now() - t0;
  ok(!accepted, `rejected as over-budget: /${pattern}/`);
  ok(elapsed < TERMINATION_CEILING_MS,
    `terminated in ${elapsed}ms (< ${TERMINATION_CEILING_MS}ms ceiling): /${pattern}/`);
}

console.log("\n── Benign patterns must still be accepted, and stay cheap ──");

// Short-first escalation must not condemn ordinary detection content, and must
// not make the common path expensive (this runs at rule-compile time for every
// shipped rule on every worker).
for (const pattern of [
  "^\\w+@\\w+\\.\\w{2,}$",          // email
  "(\\d{1,3}\\.){3}\\d{1,3}",       // IPv4 — bounded nesting, legitimately linear
  "user=(\\S+) ip=(\\S+)",          // key=value extraction
  "^[a-f0-9]{32}$",                 // md5
  "(GET|POST|PUT) /\\S+",           // alternation + unbounded
]) {
  const t0 = Date.now();
  const accepted = withinExecutionBudget(new RegExp(pattern), `${pattern}|benign-${Date.now()}-${Math.random()}`);
  const elapsed = Date.now() - t0;
  ok(accepted, `accepted: /${pattern}/`);
  ok(elapsed < 1_000, `cheap (${elapsed}ms): /${pattern}/`);
}

console.log("\n── The other half of the layering: the static gate ──");

// The probe cannot see a pattern that is catastrophic only on non-matching input,
// because its battery is homogeneous fills the pattern happily matches. That case
// belongs to the static shape gate, and the two layers together are what make the
// system safe — so pin it here, next to the probe's half, rather than letting the
// division of labour live only in prose.
const { isSafeRegex } = await import("../server/customParserEngine");
for (const pattern of ["(a+)+$", "(a|a)+$", "(.{1,50}){1,50}ZZZZ"]) {
  ok(!isSafeRegex(pattern), `static shape gate rejects: /${pattern}/`);
}
ok(isSafeRegex("(\\d{1,3}\\.){3}\\d{1,3}"), "static shape gate still allows the IPv4 form");

console.log(`\n  probe budget: ${REDOS_PROBE_BUDGET_MS}ms`);
console.log("\n═══════════════════════════════════════════════════");
console.log(`  ReDoS probe termination gate: ${passed} passed, ${failed} failed`);
console.log("═══════════════════════════════════════════════════\n");

if (failed > 0) {
  console.log("❌ The probe either accepted an exponential pattern or took too long to decide.");
  process.exit(1);
}
console.log("✅ The probe terminates on exponential input and stays cheap on benign input!");
