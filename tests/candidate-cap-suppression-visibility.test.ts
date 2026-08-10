/**
 * A rule that CANNOT fire must not look like a rule that had nothing to say.
 *
 * `fireIfThresholdMet` fetches a bounded candidate window and evaluates the full
 * rule in memory. If that window is truncated at THRESHOLD_CANDIDATE_CAP AND the
 * threshold was not already met on the bounded set, it fails closed:
 *
 *     if (capHit && !thresholdMet) { ...; return; }
 *
 * The DECISION is right — an approximate count must never fire an offense. The
 * silence about it was not. This branch means a rule did not fire and will not
 * while its window stays that busy, so the busiest rules on the busiest tenants
 * — which is to say the conditions during an actual incident — are exactly the
 * ones that go quiet. It was a warn line per occurrence with nothing aggregated,
 * so a permanently-blind rule was indistinguishable from a quiet one.
 *
 * Same class as the backpressure drop fixed in 2.900.0, in the adjacent branch
 * of the same function.
 *
 * Run:  npx tsx tests/candidate-cap-suppression-visibility.test.ts
 */
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@localhost:5432/t";
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-16-chars-long";

import { readFileSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: any, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}
const here = dirname(fileURLToPath(import.meta.url));

async function main() {
  const pipe: any = await import("../server/realtimePipeline.ts");
  const src = readFileSync(join(here, "..", "server", "realtimePipeline.ts"), "utf8");
  const code = src.replace(/\/\*[\s\S]*?\*\//g, "").replace(/^\s*\/\/.*$/gm, "");

  console.log("\n=== failing closed is still what happens ===");
  // The fix must not have traded correctness for visibility. An approximate
  // count firing an offense would be far worse than a missed one.
  ok(/if \(capHit && !thresholdMet\) \{[\s\S]{0,240}?return;/.test(code),
    "a truncated window with an unmet threshold still returns WITHOUT firing — an approximate count must never raise an offense");
  ok(/const capHit = rows\.length >= THRESHOLD_CANDIDATE_CAP;/.test(code),
    "…and truncation is still detected from the row count meeting the cap");

  console.log("\n=== the suppression is counted ===");
  ok(/_candidateCapSuppressions\+\+/.test(code),
    "each suppression increments a counter — a warn line per occurrence aggregates to nothing");
  ok(typeof pipe.getCandidateCapSuppressions === "function",
    "…and the count is exposed");
  const st = pipe.getCandidateCapSuppressions?.();
  ok(st && typeof st.count === "number" && typeof st.lastRuleId === "string",
    "…as a count plus the last rule id, so an operator knows WHICH rule went blind, not merely that something did");

  console.log("\n=== and it is loud, and reaches Prometheus ===");
  ok(/plog\.error\(/.test(code.slice(code.indexOf("_maybeWarnCandidateCap"))) ||
     /_maybeWarnCandidateCap[\s\S]{0,600}?plog\.error\(/.test(code),
    "it logs at ERROR — 'this rule cannot fire' is not a warning-level condition");
  ok(/DID NOT FIRE/.test(src),
    "…and the message says the consequence in those words, rather than describing a cap being hit");
  ok(/_lastCandidateCapWarnAt/.test(code) && /30_000/.test(code),
    "…rate-limited, so a busy rule does not turn a detection outage into a log outage");

  const met = readFileSync(join(here, "..", "server", "routes", "metrics.ts"), "utf8");
  ok(/exsiem_correlation_candidate_cap_suppressions_total/.test(met),
    "the suppression reaches Prometheus");
  ok(/exsiem_correlation_checks_dropped_total/.test(met),
    "…as a SEPARATE series from the backpressure drop: that one is concurrency (fixed by capacity), this one is a rule too wide for its window (fixed by narrowing it or raising the cap) — conflating them sends an operator to the wrong remedy");

  console.log("\n=== the cap is tunable, and cannot be set uselessly low ===");
  ok(/THRESHOLD_CANDIDATE_CAP = Math\.max\(1000,/.test(code),
    "the cap is env-tunable with a floor — the remedy the error message suggests has to actually be available, and a cap of 0 would suppress every multi-event rule");

  console.log(`\ncandidate-cap-suppression-visibility: ${passed} passed, ${failed} failed`);
  if (failed) { console.log("FAILURES:\n - " + failures.join("\n - ")); process.exit(1); }
  console.log("A rule that cannot fire says so.");
  process.exit(0);
}
main().catch((e) => { console.error(e); process.exit(1); });
