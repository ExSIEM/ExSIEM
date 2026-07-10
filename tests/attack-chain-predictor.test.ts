/**
 * attackChainPredictor — first tests for the kill-chain prediction engine.
 *
 * Pins the pure logic: mapping alerts → MITRE tactics, kill-chain progress
 * (max-order / 14), confidence scoring (clamped), and next-move prediction
 * (successor probabilities, up to 2 steps ahead, skipping observed tactics).
 */
if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgres://ci:ci@127.0.0.1:5432/ci_novalue";

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const {
  predictNextMoves, mapAlertToTactics, calculateConfidence, calculateKillChainProgress,
} = await import("../server/attackChainPredictor.ts");

console.log("\n=== mapAlertToTactics ===");
{
  ok(JSON.stringify(mapAlertToTactics({ mitreTechniqueIds: ["T1190"] })) === JSON.stringify(["TA0001"]),
    "technique T1190 → Initial Access (TA0001)");
  ok(mapAlertToTactics({ mitreTechniqueIds: ["T1059.001"] })[0] === "TA0002",
    "sub-technique T1059.001 strips to base T1059 → Execution (TA0002)");
  const both = mapAlertToTactics({ mitreTechniqueIds: ["T1003"], category: "malware" });
  ok(both.includes("TA0006") && both.includes("TA0002") && both.includes("TA0003") && both.includes("TA0005"),
    "technique + category tactics are unioned");
  ok(mapAlertToTactics({ mitreTechniqueIds: ["T1190", "T1190"] }).length === 1, "duplicate tactics deduped");
  ok(mapAlertToTactics({ mitreTechniqueIds: ["T9999"] }).length === 0, "unknown technique → no tactic");
  ok(mapAlertToTactics({}).length === 0, "empty alert → no tactics (no throw)");
}

console.log("\n=== calculateKillChainProgress ===");
{
  ok(calculateKillChainProgress([]) === 0, "no tactics → 0%");
  ok(calculateKillChainProgress(["TA0043"]) === Math.round((1 / 14) * 100), "Reconnaissance (order 1) → ~7%");
  ok(calculateKillChainProgress(["TA0040"]) === 100, "Impact (order 14) → 100%");
  // Progress reflects the FURTHEST tactic, regardless of order/gaps.
  ok(calculateKillChainProgress(["TA0002", "TA0043", "TA0006"]) === calculateKillChainProgress(["TA0006"]),
    "progress = furthest tactic (Credential Access, order 8), not the count");
  ok(calculateKillChainProgress(["ZZZ_unknown"]) === 0, "unknown tactic → order 0 → 0%");
}

console.log("\n=== calculateConfidence ===");
{
  ok(calculateConfidence(0, 0, 0, 100) === 0, "no evidence → 0");
  // Components: alerts≤40 + sources≤15 + tactics≤25 + tightness≤15 = 95 max, so
  // confidence tops out at 95% ("never fully certain"); the Math.min(100) guard
  // is defensive and never binds.
  ok(calculateConfidence(100, 100, 100, 0.5) === 95, "saturated evidence tops out at 95 (never fully certain)");
  ok(calculateConfidence(100, 100, 100, 0.5) <= 100, "confidence never exceeds the 100 clamp");
  ok(calculateConfidence(1, 1, 1, 0.5) > calculateConfidence(1, 1, 1, 48),
    "a tight time window scores higher than a spread-out one");
  ok(calculateConfidence(8, 1, 1, 48) > calculateConfidence(1, 1, 1, 48),
    "more alerts → more confidence");
  ok(calculateConfidence(1, 5, 1, 48) >= calculateConfidence(1, 1, 1, 48),
    "more distinct sources never lowers confidence");
  const c = calculateConfidence(3, 2, 2, 3);
  ok(Number.isInteger(c) && c >= 0 && c <= 100, "confidence is an integer in [0,100]");
}

console.log("\n=== predictNextMoves ===");
{
  const chain = (tactics: string[]) => ({ observedTactics: tactics }) as any;

  ok(predictNextMoves(chain([])).length === 0, "no observed tactics → no predictions");

  const afterIA = predictNextMoves(chain(["TA0001"])); // Initial Access, order 3
  ok(afterIA.length === 2, "predicts exactly 2 moves (up to 2 steps ahead — the fixed cap)");
  ok(afterIA[0].tacticId === "TA0002", "direct successor is Execution (order 4)");
  ok(afterIA[1].tacticId === "TA0003", "two-ahead is Persistence (order 5)");
  ok(afterIA[0].probability > afterIA[1].probability, "direct successor is more probable than two-ahead");
  ok(afterIA[0].probability >= 75 && afterIA[0].probability <= 90, "successor probability in the documented 75–90 band");

  // Observed tactics are never re-predicted; progression anchors to the FURTHEST.
  const skip = predictNextMoves(chain(["TA0001", "TA0002"])); // orders 3,4 → maxOrder 4
  ok(!skip.some((p) => p.tacticId === "TA0002"), "an already-observed tactic is not predicted");
  ok(skip[0].tacticId === "TA0003", "prediction follows the furthest observed tactic (order 4 → 5)");

  // Campaign bonus: more observed tactics → higher successor probability.
  const oneTac = predictNextMoves(chain(["TA0001"]))[0].probability;
  const manyTac = predictNextMoves(chain(["TA0043", "TA0001", "TA0002"]))[0].probability;
  ok(manyTac >= oneTac, "a broader campaign raises the successor probability (bonus)");

  // Terminal tactic: nothing follows Impact (order 14).
  ok(predictNextMoves(chain(["TA0040"])).length === 0, "no moves predicted past Impact (end of chain)");

  // Every prediction carries defensive guidance.
  ok(afterIA.every((p) => Array.isArray(p.defenseRecommendations)), "each move includes defenseRecommendations[]");
}

console.log(`\n=== attack-chain-predictor: ${passed} passed, ${failed} failed ===`);
if (failed > 0) { console.log("❌ FAILURES"); process.exit(1); }
console.log("✅ Kill-chain mapping, progress, confidence, and next-move prediction pinned.");
process.exit(0);
