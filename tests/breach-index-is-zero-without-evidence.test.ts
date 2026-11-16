/** ExSIEM — release regression test. */
/**
 * With no indicator present the breach risk index is zero — and the screen
 * calls it an index.
 *
 * WHERE THIS CAME FROM. The SOC command center on an install with no logs, no
 * alerts and no offenses: "Breach Risk 24h — 10% — minimal", and three gauges,
 * 1 Hour 2%, 4 Hours 5%, 24 Hours 10%.
 *
 *   - The model is a weighted sum of ten indicators passed through
 *     sigmoid(6x − 3). That curve is 4.7% at x = 0, so "nothing observed"
 *     scored 4.7% — and 10.4% once multiplied up for the 24-hour figure.
 *   - The 1-hour and 24-hour figures are 0.4× and 2.2× the 4-hour one. Three
 *     gauges showed one number.
 *   - Nothing calibrates the score against breach outcomes, so "%" and
 *     "probability" claimed more than it is.
 *
 * WHAT IT HOLDS.
 *   1. No indicator → 0 at every horizon, signalsPresent 0.
 *   2. The curve is otherwise the one it was: rising with every indicator,
 *      0.5 at half saturation, 1 at full.
 *   3. The screen shows one figure, out of 100, says it is an index and not a
 *      calibrated probability, and says so when no indicator is present.
 *
 * Shown to fail: put the bare sigmoid back in computeScores.
 *
 * Run: npx tsx tests/breach-index-is-zero-without-evidence.test.ts
 */
import fs from "node:fs";
import path from "node:path";

process.env.DATABASE_URL ??= "postgres://unused:unused@127.0.0.1:1/unused";
process.env.SESSION_SECRET ??= "x".repeat(48);
process.env.FIELD_ENCRYPTION_KEY ??= "x".repeat(64);

let passed = 0, failed = 0;
const ok = (cond: unknown, msg: string) => {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
};

const { _breachScoresForTest: score } = await import("../server/breachLikelihoodEngine");

console.log("\n── nothing observed ──");
const none = score({});
ok(none.probability4h === 0 && none.probability1h === 0 && none.probability24h === 0, `no indicator scores 0 at every horizon  [${none.probability1h}, ${none.probability4h}, ${none.probability24h}]`);
ok(none.signalsPresent === 0, "and reports that none of the ten indicators is present");

console.log("\n── the curve is otherwise what it was ──");
const one = score({ criticalOffenseCount: 1 });
const three = score({ criticalOffenseCount: 3 });
ok(one.probability4h > 0 && three.probability4h > one.probability4h && one.signalsPresent === 1, `it rises with the evidence  [1 critical offense ${one.probability4h.toFixed(3)}, 3 → ${three.probability4h.toFixed(3)}]`);
const all = score({ criticalOffenseCount: 5, chainKillChainScore: 1, chainCount: 5, dwellTimeHours: 48, lateralMovementTargets: 10, iocMatchRate: 1, aiConfidenceAvg: 1, escalationRate: 1, defenseEvasionCount: 5, dataStagingCount: 5, c2Count: 3 });
ok(all.probability4h > 0.999 && all.signalsPresent === 10, `every indicator saturated reaches the top  [${all.probability4h.toFixed(4)}, ${all.signalsPresent} of 10]`);
// Half of the weighted ceiling: search for it along one axis that can express any fraction.
{
  let lo = 0, hi = 1;
  // Scale every indicator by t: t = 1 is full saturation; find the t whose pre-curve score is 0.5.
  const at = (t: number) => score({ criticalOffenseCount: 5 * t, chainKillChainScore: t, chainCount: 5, dwellTimeHours: 4 * t, lateralMovementTargets: 3 * t, iocMatchRate: t, aiConfidenceAvg: t, escalationRate: t, defenseEvasionCount: 5 * t, dataStagingCount: 5 * t, c2Count: 3 * t }).probability4h;
  for (let i = 0; i < 40; i++) { const mid = (lo + hi) / 2; if (at(mid) < 0.5) lo = mid; else hi = mid; }
  ok(Math.abs(at(lo) - 0.5) < 1e-6, "it is continuous through one half (no step where the floor was removed)");
  let mono = true, prev = -1;
  for (let t = 0; t <= 1.0001; t += 0.01) { const v = at(t); if (v < prev - 1e-12) mono = false; prev = v; }
  ok(mono, "and never falls as the evidence grows");
}
ok(Math.abs(one.probability1h - one.probability4h * 0.4) < 1e-9 && Math.abs(Math.min(1, one.probability4h * 2.2) - one.probability24h) < 1e-9, "the 1-hour and 24-hour figures are the fixed multiples the API reference says they are");

console.log("\n── the screen ──");
const ROOT = path.resolve(import.meta.dirname, "..");
const page = fs.readFileSync(path.join(ROOT, "client/src/pages/soc-command-center.tsx"), "utf8").replace(/\{\/\*[\s\S]*?\*\/\}/g, "").replace(/\/\*[\s\S]*?\*\//g, "").replace(/^\s*\/\/.*$/gm, "");
ok((page.match(/<BreachGauge /g) ?? []).length === 1 && !/label="1 Hour"|label="24 Hours"|Breach Risk 24h/.test(page), "one gauge — not three horizons, two of which were multiples of the third");
ok(/title="Breach Risk Index"/.test(page) && /\$\{breachIndex\.toFixed\(0\)\} \/ 100/.test(page) && !/breachIndex\.toFixed\(0\)\}%/.test(page), "the figure is shown out of 100, not as a percentage");
ok(/It is an index, not a calibrated probability of a breach\./.test(page), "the panel says what the figure is");
ok(/signalsPresent === 0/.test(page) && /None of the ten indicators is present, so there is nothing to score\./.test(page) && /"no indicators present"/.test(page), "and says so when no indicator is present");
// Same screen, same fault in miniature: the response panel printed "0%" success
// when no playbook had run (the server sends 0 for "none ran").
ok(/\(soarMetrics\?\.totalExecutions \?\? 0\) > 0 \? `\$\{soarMetrics\?\.successRate \?\? 0\}%` : "—"/.test(page), "the response success rate is a dash until a playbook has run, not 0%");
const api = fs.readFileSync(path.join(ROOT, "docs/API.md"), "utf8");
ok(/it is \*\*0 when none of the ten is\s+present\*\*/.test(api) && /not a probability/.test(api) && /fixed multiples of it \(0\.4× and 2\.2×/.test(api), "the API reference says the same");

console.log(`\n${failed === 0 ? "✅" : "❌"} breach-index-is-zero-without-evidence: ${passed} passed, ${failed} failed`);
process.exit(failed === 0 ? 0 : 1);
