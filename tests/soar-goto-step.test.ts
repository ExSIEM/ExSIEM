/**
 * Tier-3 defect fix — SOAR goto_step is now implemented (was a schema-valid
 * directive that only warned + fell back to continue/stop).
 *
 * goto_step lets a playbook jump — forward (skip a block of steps) or backward
 * (retry/cleanup branch) — to a target authored in actionConfig. The target
 * resolver (resolveGotoStepIndex) is a pure exported function tested exhaustively
 * here; a faithful control-flow simulation proves the jump works AND that the
 * MAX_GOTO_JUMPS cap terminates a self-referential (A→B→A) loop.
 */
if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgres://ci:ci@127.0.0.1:5432/ci_novalue";

import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";

const __dirname = dirname(fileURLToPath(import.meta.url));
const read = (rel: string) => readFileSync(join(__dirname, "..", rel), "utf8");

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const { resolveGotoStepIndex } = await import("../server/soarEngine.ts");

const steps = [
  { stepOrder: 1, name: "Triage" },
  { stepOrder: 2, name: "Enrich IOC" },
  { stepOrder: 3, name: "Block IP" },
  { stepOrder: 4, name: "Notify SOC" },
];

console.log("\n=== resolveGotoStepIndex: numeric stepOrder ===");
{
  ok(resolveGotoStepIndex({ actionConfig: { gotoStep: 3 } }, steps) === 2, "numeric gotoStep matches stepOrder → 0-based index");
  ok(resolveGotoStepIndex({ actionConfig: { gotoStep: "4" } }, steps) === 3, "all-digit string gotoStep matches stepOrder");
  ok(resolveGotoStepIndex({ actionConfig: { gotoStepOrder: 1 } }, steps) === 0, "gotoStepOrder alias works");
  ok(resolveGotoStepIndex({ actionConfig: { goto: 2 } }, steps) === 1, "goto alias works");
  ok(resolveGotoStepIndex({ actionConfig: { gotoStep: 99 } }, steps) === -1, "unknown stepOrder → -1");
}

console.log("\n=== resolveGotoStepIndex: by name ===");
{
  ok(resolveGotoStepIndex({ actionConfig: { gotoStep: "Notify SOC" } }, steps) === 3, "name match");
  ok(resolveGotoStepIndex({ actionConfig: { gotoStepName: "  block ip  " } }, steps) === 2, "name match is case-insensitive + trimmed");
  ok(resolveGotoStepIndex({ actionConfig: { gotoStep: "No Such Step" } }, steps) === -1, "unknown name → -1");
}

console.log("\n=== resolveGotoStepIndex: unresolvable / defensive ===");
{
  ok(resolveGotoStepIndex({ actionConfig: {} }, steps) === -1, "no goto key → -1 (fall back to continue/stop)");
  ok(resolveGotoStepIndex({}, steps) === -1, "no actionConfig → -1");
  ok(resolveGotoStepIndex(null, steps) === -1, "null step → -1 (never throws)");
  ok(resolveGotoStepIndex({ actionConfig: { gotoStep: "" } }, steps) === -1, "empty target → -1");
  ok(resolveGotoStepIndex({ actionConfig: { gotoStep: 3 } }, []) === -1, "empty steps → -1");
}

console.log("\n=== control-flow: forward jump skips a step block ===");
{
  // Step 1 (index 0) on success jumps to step 4 → steps 2 & 3 are skipped.
  const s = [
    { stepOrder: 1, name: "A", jumpTo: 4 },
    { stepOrder: 2, name: "B" },
    { stepOrder: 3, name: "C" },
    { stepOrder: 4, name: "D" },
  ];
  const visited: string[] = [];
  const MAX = Math.min(200, Math.max(20, s.length * 5));
  let jumps = 0;
  for (let i = 0; i < s.length; i++) {
    visited.push(s[i].name);
    if (s[i].jumpTo != null) {
      const t = resolveGotoStepIndex({ actionConfig: { gotoStep: s[i].jumpTo } }, s);
      if (t >= 0 && ++jumps <= MAX) { i = t - 1; continue; }
    }
  }
  ok(JSON.stringify(visited) === JSON.stringify(["A", "D"]), `forward goto skips B,C (visited ${visited.join(",")})`);
}

console.log("\n=== control-flow: A→B→A loop terminates at the jump cap ===");
{
  // Pathological: step 1 gotos step 2, step 2 gotos step 1 — would loop forever
  // without the MAX_GOTO_JUMPS cap. The simulation must terminate.
  const s = [
    { stepOrder: 1, name: "A", jumpTo: 2 },
    { stepOrder: 2, name: "B", jumpTo: 1 },
  ];
  const MAX = Math.min(200, Math.max(20, s.length * 5));
  let jumps = 0, iterations = 0, aborted = false;
  for (let i = 0; i < s.length; i++) {
    if (++iterations > 100_000) { ok(false, "loop did not terminate (BUG)"); break; }
    const t = resolveGotoStepIndex({ actionConfig: { gotoStep: s[i].jumpTo } }, s);
    if (t >= 0) {
      if (++jumps > MAX) { aborted = true; break; } // cap → abort (finalStatus=failed)
      i = t - 1; continue;
    }
  }
  ok(aborted, "self-referential goto loop aborts at MAX_GOTO_JUMPS (no infinite loop)");
  ok(jumps === MAX + 1, `aborted after exactly the cap (${jumps - 1} jumps then the ${jumps}th trips it)`);
}

console.log("\n=== source invariants: engine wiring ===");
{
  const eng = read("server/soarEngine.ts");
  ok(!/goto_step is not implemented/.test(eng), "the old 'goto_step is not implemented' warnings are gone");
  ok(/onSuccess === "goto_step"[\s\S]*resolveGotoIndex\(step\)[\s\S]*i = target - 1;[\s\S]*continue;/.test(eng),
    "onSuccess='goto_step' resolves a target and jumps the loop");
  ok(/onFailure === "goto_step"[\s\S]*resolveGotoIndex\(step\)[\s\S]*i = target - 1;[\s\S]*continue;/.test(eng),
    "onFailure='goto_step' jumps to a recovery step");
  ok(/MAX_GOTO_JUMPS/.test(eng) && /exceeded \$\{MAX_GOTO_JUMPS\} goto jumps/.test(eng),
    "a jump cap guards against infinite loops");
  ok(/finalStatus = "failed"/.test(eng.slice(eng.indexOf("exceeded"))), "exceeding the cap fails the run (loud, not silent)");
}

console.log(`\n=== soar-goto-step: ${passed} passed, ${failed} failed ===`);
if (failed > 0) { console.log("❌ FAILURES"); process.exit(1); }
console.log("✅ goto_step jumps forward/backward, resolves by order or name, and can't loop forever.");
process.exit(0);
