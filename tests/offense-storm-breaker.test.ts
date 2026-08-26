/**
 * The offense storm breaker, and the wiring that makes it real.
 *
 * A live estate was throttled to ~15 EPS (benchmarked capacity ~19k) by an
 * offense storm: 6,890 offenses in 30 minutes. The AI insight path was the
 * only automated offense creator with no dedup at all — every qualifying
 * AI-flagged log minted a fresh offense — and each offense fans out into case
 * auto-creation, an AI narrative job, WebSocket broadcasts and notifications,
 * while the correlation flush loop AWAITS offense stitching. The flood made
 * the open-offense set huge, the dedup probes slow, the flush loop stalled,
 * and ingest and the UI starved together.
 *
 * Two independent protections came out of that incident, and this gate pins
 * both:
 *
 *  1. server/offenseStormBreaker.ts — a per-tenant, cluster-wide cap on
 *     AUTOMATED offense creation (OFFENSE_RATE_MAX_PER_MIN, default 60).
 *     Unit-tested below with fixed clocks.
 *
 *  2. The wiring: every automated offense creator must ask the breaker before
 *     INSERTing a NEW offense row, and the AI insight path must carry the
 *     advisory-locked find-or-reuse dedup the other engines already had. A
 *     breaker nobody calls is decoration, so the wiring is asserted from
 *     source — remove any call site and this file goes red.
 *
 * Run: npx tsx tests/offense-storm-breaker.test.ts
 */
import { readFileSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";
import {
  offenseCreationAllowed, getOffenseStormStats, offenseRateMaxPerMin,
  aiInsightBroadcastAllowed, aiInsightBroadcastMaxPerMin, getAiInsightBroadcastsSuppressed,
  _resetOffenseStormBreaker,
} from "../server/offenseStormBreaker";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: any, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

// Fixed clock, aligned to a window start so every admission lands in one window.
const T0 = 1_700_000_040_000 - (1_700_000_040_000 % 60_000);

console.log("\n=== the breaker admits up to the cap, then refuses ===");
{
  process.env.OFFENSE_RATE_MAX_PER_MIN = "5";
  _resetOffenseStormBreaker();
  const results: boolean[] = [];
  for (let i = 0; i < 7; i++) results.push(offenseCreationAllowed("tenant-a", "unit_test", T0 + i));
  ok(results.slice(0, 5).every(Boolean), "first 5 creations in the window are admitted (cap 5)");
  ok(results.slice(5).every((r) => r === false), "creations 6 and 7 are refused");
  ok(getOffenseStormStats().suppressedTotal === 2, "each refusal is counted (2 suppressed)");
  ok(getOffenseStormStats().bySource["unit_test"] === 2, "…with a per-source breakdown");
}

console.log("\n=== tenants are capped independently ===");
{
  _resetOffenseStormBreaker();
  for (let i = 0; i < 5; i++) offenseCreationAllowed("tenant-a", "unit_test", T0 + i);
  ok(offenseCreationAllowed("tenant-a", "unit_test", T0 + 10) === false, "tenant-a is over its cap");
  ok(offenseCreationAllowed("tenant-b", "unit_test", T0 + 10) === true, "tenant-b is unaffected by tenant-a's storm");
}

console.log("\n=== the window rolls and creation resumes ===");
{
  _resetOffenseStormBreaker();
  for (let i = 0; i < 6; i++) offenseCreationAllowed("tenant-a", "unit_test", T0 + i);
  ok(offenseCreationAllowed("tenant-a", "unit_test", T0 + 59_999) === false, "still refused at the end of the window");
  ok(offenseCreationAllowed("tenant-a", "unit_test", T0 + 60_000) === true, "the very next window admits again — suppression is temporary by construction");
}

console.log("\n=== 0 disables the breaker; the default is 60 ===");
{
  process.env.OFFENSE_RATE_MAX_PER_MIN = "0";
  _resetOffenseStormBreaker();
  const all = Array.from({ length: 200 }, (_, i) => offenseCreationAllowed("tenant-a", "unit_test", T0 + i));
  ok(all.every(Boolean), "OFFENSE_RATE_MAX_PER_MIN=0 admits everything (operator opt-out)");
  ok(getOffenseStormStats().suppressedTotal === 0, "…and counts nothing as suppressed");
  delete process.env.OFFENSE_RATE_MAX_PER_MIN;
  ok(offenseRateMaxPerMin() === 60, "unset env falls back to the documented default of 60/min");
  process.env.OFFENSE_RATE_MAX_PER_MIN = "not-a-number";
  ok(offenseRateMaxPerMin() === 60, "garbage env falls back to the default rather than disabling the valve");
  delete process.env.OFFENSE_RATE_MAX_PER_MIN;
}

console.log("\n=== the breaker is cluster-wide, not per-worker ===");
{
  const src = readFileSync(join(ROOT, "server", "offenseStormBreaker.ts"), "utf8");
  ok(/from "\.\/clusterRateLimiter"/.test(src) && /new ClusterRateLimiter\(/.test(src),
    "the cap rides ClusterRateLimiter — a module-local Map would multiply the cap by the worker count");
}

console.log("\n=== every automated creator asks the breaker before a NEW offense INSERT ===");
{
  // (file, expected source tag, a string that anchors that file's NEW-offense
  // INSERT). The gate call must exist AND appear BEFORE the insert anchor, so
  // a gate moved below the insert — dead code — also fails.
  // Three creators gate via offenseCreationAllowed() directly (their creation
  // lives inside a larger transaction); three go through the universal
  // exact-title stitch helper, which itself asks the breaker before any NEW
  // insert (pinned below and in tests/offense-title-stitch.test.ts). Either
  // way the gate must exist AND appear BEFORE the insert/call it protects.
  const sites: Array<[string, string, string, string]> = [
    ["server/realtimePipeline.ts", "offenseCreationAllowed", '"correlation_engine"', "title: `Auto: ${alert.title}`"],
    ["server/realtimePipeline.ts", "findOrCreateOffenseByTitle", '"ai_batch"', "saveAIInsight offense find-or-create error"],
    ["server/alertStitchingEngine.ts", "offenseCreationAllowed", '"alert_stitching"', "const [newOffense] = await tx.insert(offenses)"],
    ["server/uebaEngine.ts", "offenseCreationAllowed", '"blade_engine"', 'source: "blade_engine"'],
    ["server/soarEngine.ts", "findOrCreateOffenseByTitle", '"soar_playbook"', 'source: "soar_playbook"'],
    ["server/agenticAI.ts", "findOrCreateOffenseByTitle", '"ai-analyst"', 'category: "ai_investigation"'],
  ];
  for (const [file, gateFn, tag, anchor] of sites) {
    const src = readFileSync(join(ROOT, file), "utf8");
    // Find the gate call whose vicinity carries this tag (helper calls pass
    // the tag as breakerSource in the options object).
    const re = new RegExp(`${gateFn}\\([\\s\\S]{0,600}?${tag.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}`);
    const m = re.exec(src);
    const gateForTag = m ? m.index : -1;
    const anchorIdx = src.indexOf(anchor);
    ok(gateForTag >= 0, `${file} gates its ${tag} creation via ${gateFn}()`);
    ok(anchorIdx >= 0, `${file} still contains its NEW-offense anchor (${anchor.slice(0, 40)}…) — update this gate if the creator moved`);
    ok(gateForTag >= 0 && anchorIdx >= 0 && gateForTag < anchorIdx,
      `${file}: the ${tag} gate appears BEFORE the insert it protects`);
  }
  const stitchSrc = readFileSync(join(ROOT, "server", "offenseTitleStitch.ts"), "utf8");
  const stitchGate = stitchSrc.indexOf("offenseCreationAllowed(");
  const stitchInsert = stitchSrc.indexOf("tx.insert(offenses)");
  ok(stitchGate >= 0 && stitchInsert >= 0 && stitchGate < stitchInsert,
    "offenseTitleStitch.ts (the shared helper) asks the breaker BEFORE its NEW-offense insert, so helper users inherit the cap");
}

console.log("\n=== the AI insight path carries the dedup the other engines already had ===");
{
  const src = readFileSync(join(ROOT, "server", "realtimePipeline.ts"), "utf8");
  ok(/findOrCreateOffenseByTitle\(tenantId, row\.title, row/.test(src),
    "find-or-reuse goes through the universal exact-title stitch (advisory-locked, breaker-gated) — see tests/offense-title-stitch.test.ts");
  ok(/batchTitles/.test(src),
    "within-batch duplicate titles collapse to one offense row before the DB is ever asked");
}

console.log("\n=== the ai_insight broadcast throttle sheds the push, not the data ===");
{
  process.env.AI_INSIGHT_BROADCAST_MAX_PER_MIN = "3";
  _resetOffenseStormBreaker();
  const sent = Array.from({ length: 5 }, (_, i) => aiInsightBroadcastAllowed("tenant-a", T0 + i));
  ok(sent.slice(0, 3).every(Boolean) && sent.slice(3).every((r) => r === false),
    "first 3 pushes in the window go out; 4 and 5 are shed (cap 3)");
  ok(getAiInsightBroadcastsSuppressed() === 2, "each shed push is counted");
  ok(aiInsightBroadcastAllowed("tenant-b", T0 + 10) === true, "another tenant's feed is unaffected");
  ok(aiInsightBroadcastAllowed("tenant-a", T0 + 60_000) === true, "the next window pushes again");
  delete process.env.AI_INSIGHT_BROADCAST_MAX_PER_MIN;
  ok(aiInsightBroadcastMaxPerMin() === 120, "unset env falls back to the documented default of 120/min");
  const rp = readFileSync(join(ROOT, "server", "realtimePipeline.ts"), "utf8");
  const gateIdx = rp.indexOf("aiInsightBroadcastAllowed(");
  const pushIdx = rp.indexOf('broadcastToTenant(tenantId, "ai_insight"');
  ok(gateIdx >= 0 && pushIdx >= 0 && gateIdx < pushIdx,
    "saveAIInsights consults the throttle BEFORE the ai_insight push it protects");
}

console.log("\n=== suppressions are observable, not silent ===");
{
  const metrics = readFileSync(join(ROOT, "server", "routes", "metrics.ts"), "utf8");
  ok(metrics.includes("exsiem_offenses_rate_limited_total") && metrics.includes("getOffenseStormStats"),
    "/metrics exposes exsiem_offenses_rate_limited_total from the breaker's counter");
  ok(metrics.includes("exsiem_ai_insight_broadcasts_suppressed_total") && metrics.includes("getAiInsightBroadcastsSuppressed"),
    "/metrics exposes exsiem_ai_insight_broadcasts_suppressed_total from the throttle's counter");
}

console.log(`\n${failed === 0 ? "✅" : "❌"} ${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFailures:"); failures.forEach((f) => console.log(`  • ${f}`)); }
process.exit(failed === 0 ? 0 : 1);
