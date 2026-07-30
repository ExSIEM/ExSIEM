/**
 * Regression: SmartScore timeCompression factor must span its full documented band.
 *
 * calculateSmartScore documents timeCompression as a [0,1]-normalized factor
 * (SmartScoreFactors interface) contributing "0-5 points" and clamps its
 * contribution with Math.min(5, …). For a maximally time-compressed incident
 * (timeCompression = 1 — an aggressive burst of alerts in a short window, exactly
 * what this factor is meant to surface) the contribution must reach the full 5
 * points. The buggy multiplier (× 2.5) capped it at 2.5, so rapid burst attacks
 * were scored at HALF the intended weight and the Math.min(5, …) clamp was
 * unreachable dead code — a systematic under-scoring of fast-moving incidents.
 *
 * Isolation: two calls identical except timeCompression 0 vs 1. The delta is the
 * factor's full contribution and must equal exactly 5. Base factors are chosen so
 * every other term is an exact integer and the total never hits the 100 cap, so
 * the rounded totals isolate this factor cleanly.
 *
 * Fails on revert: with × 2.5 the delta is round(38.5) − 36 = 3 (≠ 5).
 *
 * Run: npx tsx tests/smartscore-timecompression-band.test.ts
 */
import { calculateSmartScore } from "../server/alertStitchingEngine";

let failures = 0;
let assertions = 0;
function assertEq(actual: unknown, expected: unknown, msg: string) {
  assertions++;
  if (actual !== expected) {
    failures++;
    console.error(`  FAIL: ${msg}\n    expected ${expected}, got ${actual}`);
  } else {
    console.log(`  ok: ${msg}`);
  }
}

// Base factors: severityWeight 1.0 → 30, alertCount 3 → log2(4)*3 = 6, everything
// else 0. Total (tc=0) = 36 exactly (integer, well under the 100 cap).
const base = {
  severityWeight: 1.0,
  alertCount: 3,
  uniqueSources: 0,
  mitreProgression: 0,
  iocDensity: 0,
  timeCompression: 0,
  affectedAssets: 1,
  hasCredentialAccess: false,
  hasLateralMovement: false,
  hasExfiltration: false,
};

const withoutTc = calculateSmartScore({ ...base, timeCompression: 0 });
const withTc = calculateSmartScore({ ...base, timeCompression: 1 });

console.log(`SmartScore timeCompression band: tc=0 -> ${withoutTc}, tc=1 -> ${withTc}, delta ${withTc - withoutTc}`);

// Sanity: base term is the exact integer we designed for, so the delta is purely
// the timeCompression contribution.
assertEq(withoutTc, 36, "base score (tc=0) is 36 exactly");

// The core invariant: a maximally time-compressed incident earns the FULL 5-point
// band. On revert (× 2.5) this delta is 3 and the assertion fails.
assertEq(withTc - withoutTc, 5, "timeCompression=1 contributes the full 5-point band");
assertEq(withTc, 41, "tc=1 total reaches base + full band (36 + 5)");

if (failures > 0) {
  console.error(`\n${failures} assertion(s) failed out of ${assertions}`);
  process.exit(1);
}
console.log(`\nAll ${assertions} assertions passed.`);
