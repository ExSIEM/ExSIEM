/**
 * API performance percentile must use the correct nearest-rank index.
 *
 * PerformanceMonitor.getAPIPerformanceAnalytics() reports p50/p90/p95/p99 latency
 * per endpoint for the ops performance dashboard. getPercentile() used
 * `Math.floor(n * percentile)` for the 0-based sample index, which overshoots the
 * nearest-rank (PERCENTILE_DISC) position by one:
 *
 *   - p90 over 10 samples resolved to index 9 — the MAXIMUM — instead of index 8,
 *     so p90 == the worst single request.
 *   - p50 over 10 samples resolved to the 6th value instead of the 5th.
 *   - p95 over 100 samples read 96 instead of 95, p99 read 100 instead of 99.
 *
 * Every percentile was inflated by (roughly) one rank, overstating tail latency
 * on the dashboard. The correct 0-based index is ceil(p*n) - 1, clamped to
 * [0, n-1]. This test pins the exact percentile values for two hand-computable
 * datasets; it FAILS on the pre-fix `Math.floor(n * percentile)` implementation.
 *
 *   DATABASE_URL=... SESSION_SECRET=<high-entropy> npx tsx tests/api-perf-percentile-rank.test.ts
 */
import { PerformanceMonitor } from "../server/middleware/performance-monitoring";

let passed = 0, failed = 0;
function eq(actual: number, expected: number, msg: string) {
  if (actual === expected) { passed++; console.log(`  ✓ ${msg} (= ${expected})`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg} — expected ${expected}, got ${actual}`); }
}

// apiMetrics is a private static Map keyed by "<METHOD> <route>" → number[] of
// response-time samples. TS `private` is compile-time only; seed it directly so
// the percentile math is exercised deterministically (no timers / hrtime).
const PM: any = PerformanceMonitor as any;

// ── Dataset A: 10 samples [10,20,…,100] ──────────────────────────────────────
// Nearest-rank (PERCENTILE_DISC) expectations:
//   p50 → ceil(10*0.50)-1 = 4 → 50   (floor bug → index 5 → 60)
//   p90 → ceil(10*0.90)-1 = 8 → 90   (floor bug → index 9 → 100, the MAX)
//   p95 → ceil(10*0.95)-1 = 9 → 100
//   p99 → ceil(10*0.99)-1 = 9 → 100
PM.apiMetrics.set("GET /perc-a", [10, 20, 30, 40, 50, 60, 70, 80, 90, 100]);

// ── Dataset B: 100 samples [1..100] ──────────────────────────────────────────
//   p50 → 50  (floor bug → 51)
//   p90 → 90  (floor bug → 91)
//   p95 → 95  (floor bug → 96)
//   p99 → 99  (floor bug → 100)
PM.apiMetrics.set("GET /perc-b", Array.from({ length: 100 }, (_, i) => i + 1));

const analytics = PerformanceMonitor.getAPIPerformanceAnalytics();
const a = analytics.get("GET /perc-a")!;
const b = analytics.get("GET /perc-b")!;

console.log("\n=== Dataset A: [10..100] step 10 (n=10) ===");
eq(a.p50, 50, "p50 is the 5th value, not the 6th");
eq(a.p90, 90, "p90 is the 90th-percentile value, NOT the maximum");
eq(a.p95, 100, "p95");
eq(a.p99, 100, "p99");
// Guard: p90 must never collapse onto the maximum for this dataset.
eq(a.maxResponseTime, 100, "max is 100 (sanity)");
if (a.p90 === a.maxResponseTime) { failed++; console.log("  ✗ FAIL: p90 must be strictly below the max here"); }
else { passed++; console.log("  ✓ p90 (90) is strictly below the max (100)"); }

console.log("\n=== Dataset B: [1..100] (n=100) ===");
eq(b.p50, 50, "p50");
eq(b.p90, 90, "p90");
eq(b.p95, 95, "p95");
eq(b.p99, 99, "p99");

console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed === 0 ? 0 : 1);
