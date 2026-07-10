/**
 * breachLikelihoodEngine.estimateBreachWindow — dead-branch defect fix.
 *
 * The analyst-facing "estimated breach window" gated its two most-urgent tiers on
 * p1h, but p1h = p4h × 0.4 (computeScores) maxes near 0.40, so "p1h >= 0.6 →
 * within 1 hour" could NEVER fire: a near-certain imminent breach was labelled
 * only "within 2 hours". The window is now derived from p4h (the model's actual
 * sigmoid output) so every tier is reachable and monotonic in imminence.
 */
if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgres://ci:ci@127.0.0.1:5432/ci_novalue";

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const { estimateBreachWindow } = await import("../server/breachLikelihoodEngine.ts");

// p1h is a fixed 0.4× scaling of p4h, capped by the sigmoid — model it so the
// test drives realistic (p1h, p4h) pairs, exactly as computeScores produces them.
const p1hFor = (p4h: number) => Math.min(1, p4h * 0.4);
const windowFor = (p4h: number) => estimateBreachWindow(p1hFor(p4h), p4h);

console.log("\n=== every tier is reachable from a realistic p4h ===");
{
  ok(windowFor(0.99) === "within 1 hour", "near-certain p4h → 'within 1 hour' (was UNREACHABLE before the fix)");
  ok(windowFor(0.80) === "within 2 hours", "p4h 0.80 → 'within 2 hours'");
  ok(windowFor(0.65) === "within 4 hours", "p4h 0.65 → 'within 4 hours'");
  ok(windowFor(0.40) === "within 6 hours", "p4h 0.40 → 'within 6 hours'");
  ok(windowFor(0.20) === null, "low p4h → no imminent window (null)");
}

console.log("\n=== the old p1h-gated 'within 1 hour' branch really was dead ===");
{
  // The max p1h computeScores can emit (sigmoid caps ~0.9955, ×0.4).
  const maxP1h = p1hFor(0.9955);
  ok(maxP1h < 0.6, `max achievable p1h is ${maxP1h.toFixed(3)} (< 0.6) — the old threshold was unsatisfiable`);
  // And now the most urgent window fires precisely at high p4h regardless of p1h.
  ok(estimateBreachWindow(maxP1h, 0.9955) === "within 1 hour", "at max model output → 'within 1 hour'");
}

console.log("\n=== monotonic in imminence: higher p4h is never less urgent ===");
{
  const rank: Record<string, number> = {
    "within 1 hour": 4, "within 2 hours": 3, "within 4 hours": 2, "within 6 hours": 1,
  };
  const urgency = (w: string | null) => (w == null ? 0 : rank[w] ?? 0);
  let prev = 0, monotonic = true, boundaryOk = true;
  for (let p = 0; p <= 1.0001; p += 0.01) {
    const u = urgency(windowFor(Math.min(1, p)));
    if (u < prev) monotonic = false;
    prev = u;
  }
  ok(monotonic, "urgency never decreases as p4h rises across [0,1]");
  // Boundary sanity: exactly at each threshold the higher tier applies.
  boundaryOk = windowFor(0.90) === "within 1 hour" && windowFor(0.75) === "within 2 hours"
    && windowFor(0.60) === "within 4 hours" && windowFor(0.35) === "within 6 hours";
  ok(boundaryOk, "thresholds are inclusive lower bounds (>=), higher tier wins at the boundary");
}

console.log(`\n=== breach-window: ${passed} passed, ${failed} failed ===`);
if (failed > 0) { console.log("❌ FAILURES"); process.exit(1); }
console.log("✅ Every breach-window tier is reachable, monotonic, and the 'within 1 hour' dead branch is fixed.");
process.exit(0);
