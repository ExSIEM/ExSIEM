/**
 * The asset risk score must actually rank assets by risk.
 *
 * It did not. The score was
 *
 *     alertScore = critical*10 + high*7 + medium*3 + low*1     // raw LOG counts
 *     riskScore  = min(100, round(criticality * alertScore * exposure / 5))
 *
 * over `security_logs` rows for the asset's IP in the last 30 days, bucketed by
 * the log `level` column — where `low` is the COALESCE default, so every routine
 * `info`/`debug` line landed there and scored 1 point.
 *
 * Two measured consequences:
 *
 *   - 498 informational lines in 30 days pegs the score at 100/"critical". That
 *     is 16.6 lines per day; an idle workstation clears it. So in any real
 *     deployment EVERY asset scores 100 and the ranking carries no information —
 *     while being presented, sorted, as though it does.
 *   - It was not merely uninformative, it was INVERTED. A host with 20 genuine
 *     critical events and little other traffic scored 40 ("medium"); a silent box
 *     that merely logs scored 100 ("critical"). The quantity being measured was
 *     chattiness, and the sort put the quiet compromised host below the noisy
 *     healthy one.
 *
 * The fix: informational volume no longer scores at all, and the response to
 * severity-bearing events is logarithmic rather than linear so the full 0-100
 * band stays in use instead of saturating at the first handful of events.
 *
 * These assertions are about PROPERTIES — discrimination, monotonicity,
 * ordering, immunity to noise — not about the specific constants, which are a
 * tuning choice and are expected to move.
 *
 * Usage: npx tsx tests/asset-risk-scoring.test.ts
 */
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgres://u:p@localhost:5432/db";
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "x".repeat(40);

import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";
// The route corpus (routes.ts + server/routes/*.ts): the code this file pins
// moved into a split module and a read of routes.ts alone could not see it.
import { readRouteSource } from "./_route-source";

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const mod: any = await import("../server/assetRiskEngine");

/** The formula as it shipped before, for direct comparison. */
const oldScore = (c: number, h: number, m: number, l: number, w = 1, e = 1) =>
  Math.min(100, Math.round(w * (c * 10 + h * 7 + m * 3 + l) * e / 5));

// Reverting the fix removes the export entirely. Fall back to the OLD formula so
// the assertions below still RUN and report which property broke, rather than
// dying on an undefined call and reporting nothing.
const computeAssetRiskScore: (b: { critical: number; high: number; medium: number; low: number }, w: number, e: number) => number =
  typeof mod.computeAssetRiskScore === "function"
    ? mod.computeAssetRiskScore
    : (b, w, e) => oldScore(b.critical, b.high, b.medium, b.low, w, e);
const RISK_SATURATION_POINTS: number = mod.RISK_SATURATION_POINTS ?? 0;

/** score(critical, high, medium, info, criticalityWeight, exposure) */
const score = (c: number, h: number, m: number, l: number, w = 1, e = 1) =>
  computeAssetRiskScore({ critical: c, high: h, medium: m, low: l }, w, e);

console.log("\n=== informational log volume is not risk ===");
ok(oldScore(0, 0, 0, 498) === 100,
  "REGRESSION WITNESS: 498 info lines in 30 days (16.6/day) used to score 100/critical");
ok(score(0, 0, 0, 498) === 0, "…it now scores 0");
ok(score(0, 0, 0, 50_000) === 0, "a web server with 50k info lines and no severity events scores 0");
ok(score(0, 0, 0, 5_000_000) === 0, "…and so does one with five million: volume alone is never risk");
ok(score(2, 0, 0, 0) === score(2, 0, 0, 5_000_000),
  "adding five million info lines to a real finding does not change its score");

console.log("\n=== the ranking is no longer inverted ===");
{
  const attackedOld = oldScore(20, 0, 0, 0);     // 20 critical events, quiet host
  const chattyOld = oldScore(0, 0, 0, 50_000);   // no findings at all, noisy host
  ok(attackedOld < chattyOld,
    `REGRESSION WITNESS: a host with 20 critical events (${attackedOld}) used to rank BELOW a host with none (${chattyOld})`);

  const attacked = score(20, 0, 0, 0);
  const chatty = score(0, 0, 0, 50_000);
  ok(attacked > chatty, `now ${attacked} > ${chatty} — the compromised host sorts above the noisy one`);
}

console.log("\n=== the score discriminates instead of saturating ===");
{
  // A realistic spread of assets must not all collapse into one category.
  const fleet = [
    score(0, 0, 0, 40_000),   // quiet-but-chatty file server
    score(0, 0, 2, 9_000),    // a couple of warnings
    score(0, 3, 1, 1_200),    // some errors
    score(4, 6, 20, 3_000),   // a genuinely noisy-with-findings host
    score(60, 30, 100, 800),  // a host in real trouble
  ];
  const oldFleet = [
    oldScore(0, 0, 0, 40_000), oldScore(0, 0, 2, 9_000), oldScore(0, 3, 1, 1_200),
    oldScore(4, 6, 20, 3_000), oldScore(60, 30, 100, 800),
  ];
  ok(new Set(oldFleet).size === 1 && oldFleet[0] === 100,
    "REGRESSION WITNESS: all five assets used to score exactly 100 — the sort was meaningless");
  ok(new Set(fleet).size === fleet.length, `now all five are distinct: ${fleet.join(", ")}`);
  for (let i = 1; i < fleet.length; i++) {
    ok(fleet[i] > fleet[i - 1], `…and strictly increasing with severity (${fleet[i - 1]} < ${fleet[i]})`);
  }
  ok(fleet[0] === 0 && fleet[fleet.length - 1] < 100,
    "…spanning the band without pinning either end");
}

console.log("\n=== monotonic in every severity, and severity-ordered ===");
{
  let prev = -1, monotonic = true;
  for (const n of [0, 1, 2, 5, 10, 25, 50, 100, 250, 1000]) {
    const s = score(n, 0, 0, 0);
    if (s < prev) monotonic = false;
    prev = s;
  }
  ok(monotonic, "more critical events never lowers the score");
  ok(score(1, 0, 0, 0) > 0, "a single critical event moves the score off zero");
  ok(score(10, 0, 0, 0) > score(0, 10, 0, 0) && score(0, 10, 0, 0) > score(0, 0, 10, 0),
    "critical outranks high outranks medium for the same event count");
  ok(score(1, 0, 0, 0) > score(0, 0, 1, 0), "one critical outranks one medium");
}

console.log("\n=== business context still shifts the score, without swamping it ===");
{
  const base = score(20, 0, 0, 0, 1.0, 1.0);
  const criticalAsset = score(20, 0, 0, 0, 4.0, 1.0);
  const publicAsset = score(20, 0, 0, 0, 1.0, 2.0);
  const both = score(20, 0, 0, 0, 4.0, 2.0);
  ok(criticalAsset > base, "a business-critical asset scores higher than an ordinary one for the same events");
  ok(publicAsset > base, "…and so does an internet-facing one");
  ok(both > criticalAsset && both > publicAsset, "…and both together higher still");
  ok(both - base < 40,
    `context shifts the score (${base} → ${both}) without dominating the evidence, as the old multiplicative form did`);
  ok(score(0, 0, 0, 99_999, 4.0, 2.0) === 0,
    "the multipliers cannot manufacture risk from an asset with no findings");
}

console.log("\n=== bounds ===");
ok(score(0, 0, 0, 0) === 0, "an asset with nothing recorded scores 0");
ok(score(1e9, 1e9, 1e9, 1e9) === 100, "an absurd count saturates at exactly 100, never above");
ok(score(1e9, 0, 0, 0, 4, 2) <= 100, "…including with both multipliers applied");
{
  const all = [0, 1, 3, 9, 40, 200, 5000].flatMap(n =>
    [score(n, 0, 0, 0), score(0, n, 0, 0), score(0, 0, n, 0), score(n, n, n, n, 4, 2)]);
  ok(all.every(s => Number.isInteger(s) && s >= 0 && s <= 100),
    "every score is an integer within 0-100");
}

console.log("\n=== both code paths share one formula ===");
{
  // The single-asset and batch paths each carried their own copy of the
  // expression — the batch one had already drifted (it wrote `breakdown.low`
  // where the other wrote `breakdown.low * 1`), and nothing would have caught a
  // real divergence.
  const src = readFileSync(join(root, "server", "assetRiskEngine.ts"), "utf8");
  const code = src.replace(/^\s*\/\/.*$/gm, "").replace(/\/\*[\s\S]*?\*\//g, "");
  ok((code.match(/computeAssetRiskScore\(breakdown, criticalityWeight, exposureMultiplier\)/g) || []).length === 2,
    "both the single-asset and batch paths call the shared function");
  ok(!/Math\.min\(100, Math\.round\(rawScore \/ 5\)\)/.test(code),
    "the old linear expression is gone from both");
  ok(!/breakdown\.low \* 1|breakdown\.medium \* 3 \+ breakdown\.low/.test(code),
    "no path still adds informational volume into the score");
  ok(/export const RISK_SATURATION_POINTS/.test(code) && RISK_SATURATION_POINTS > 0,
    "the saturation point is a single named, exported constant rather than a magic divisor");
}

console.log("\n=== the UI reads the score on the scale it is actually on ===");
{
  // /api/network-assets joins asset_risk_scores onto each asset, so riskScore
  // reaches the client as 0-100. network-hierarchy.tsx read it as 0-10 in four
  // places — `riskScore > 7` for "high risk" (twice), a "High Risk Assets" count,
  // and a `Risk: {n}/10` label. With the old saturated scoring EVERY asset was
  // 100, so every badge was red and the count was "all of them"; with the fixed
  // scoring it would still call anything above 7/100 high risk.
  const nh = readFileSync(join(root, "client", "src", "pages", "network-hierarchy.tsx"), "utf8");
  const routes = readRouteSource();

  ok(/riskScore: score\.riskScore, riskCategory: score\.riskCategory/.test(routes),
    "the server really does attach riskScore/riskCategory to /api/network-assets (so this is live UI, not dead code)");
  const nhCode = nh.replace(/^\s*\/\/.*$/gm, "").replace(/\/\*[\s\S]*?\*\//g, "");
  ok(!/riskScore > 7|riskScore > 4/.test(nhCode),
    "no 0-10 threshold survives in network-hierarchy.tsx");
  ok(/`riskScore > 7`/.test(nh),
    "…and a comment records the old misreading, so the scale is stated where it is used");
  ok(!/\/10/.test(nh.slice(nh.indexOf("Risk "), nh.indexOf("Risk ") + 200)),
    "…and the badge no longer labels a 0-100 value as out of 10");
  ok(/function isHighRiskAsset\(a: NetworkAsset\): boolean \{[\s\S]{0,200}riskCategory === "critical" \|\| a\.riskCategory === "high"/.test(nh),
    "high risk is decided by the engine's own riskCategory banding, in one shared predicate");
  ok((nh.match(/isHighRiskAsset/g) || []).length >= 5,
    "…used by both badges, the summary count and the filter (no site left re-deriving a threshold)");
  ok(/riskCategory\?: "critical" \| "high" \| "medium" \| "low" \| "minimal";/.test(nh),
    "the client type carries riskCategory, so the banding is type-checked rather than stringly-guessed");

  const assetsPage = readFileSync(join(root, "client", "src", "pages", "assets.tsx"), "utf8");
  ok(!/criticalityWeight × alertScore × exposureMultiplier/.test(assetsPage),
    "the Assets page tooltip no longer states the removed linear formula");
  ok(/Informational log volume does not count/.test(assetsPage),
    "…and says what actually drives the number");
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);
