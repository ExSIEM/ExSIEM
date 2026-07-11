/**
 * On-device SEQUENCE correlation (Tier 5) — durable, joined multi-step detection.
 *
 * A sequence rule fires when an ORDERED set of sub-matches occurs within a window,
 * tied by a shared entity key (pid/user/ip). State lives in the engine (survives
 * across evals) and is bounded. Pins the pure state machine, rule validation, the
 * shared ReDoS guard, and full end-to-end firing with a controllable clock.
 */
import { createRequire } from "module";
import { fileURLToPath } from "url";
import { dirname, join } from "path";

const __dirname = dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);
const pd = require(join(__dirname, "..", "agent", "exsiem-predetect.js"));
const { createPreDetect, validateSequenceRule, sequenceAdvance, isCatastrophicRegex } = pd;

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

console.log("\n=== sequenceAdvance: pure state machine ===");
{
  const W = 60_000, N = 2;
  // Fresh key, step 0 matches → partial at step 1 (not fired for a 2-step rule).
  let r = sequenceAdvance(null, true, 1000, W, N);
  ok(r.state && r.state.step === 1 && !r.fired, "step 0 match on a fresh key → advance to step 1");
  // Fresh key, event doesn't match expected → no state, no fire.
  ok(sequenceAdvance(null, false, 1000, W, N).state === null, "no match on a fresh key → nothing");
  // Partial at step 1, expected (step 1) matches within window → FIRE + reset.
  r = sequenceAdvance({ step: 1, startedAt: 1000 }, true, 5000, W, N);
  ok(r.fired && r.state === null, "final step match within window → fire + reset key");
  // Partial at step 1, expected doesn't match → keep the (valid) partial.
  r = sequenceAdvance({ step: 1, startedAt: 1000 }, false, 5000, W, N);
  ok(r.state && r.state.step === 1 && !r.fired, "non-matching event leaves the partial intact");
  // Expired partial: a match restarts at step 0 (advance to 1), not fires.
  r = sequenceAdvance({ step: 1, startedAt: 1000 }, true, 1000 + W + 1, W, N);
  ok(r.state && r.state.step === 1 && !r.fired, "expired partial + step-0 match → restart at step 0");
  // 3-step: two advances then fire.
  const a = sequenceAdvance(null, true, 0, W, 3);
  const b = sequenceAdvance(a.state, true, 1, W, 3);
  const c = sequenceAdvance(b.state, true, 2, W, 3);
  ok(a.state.step === 1 && b.state.step === 2 && c.fired && c.state === null, "3-step sequence fires only on the 3rd match");
}

console.log("\n=== validateSequenceRule ===");
{
  const good = { id: "s1", name: "PS→C2", sequence: { join: "pid", withinSecs: 60, steps: [
    { target: "process", match: { any: [{ field: "cmd", contains: "powershell" }] } },
    { target: "connection", match: { any: [{ field: "remotePort", equals: "4444" }] } },
  ] } };
  ok(validateSequenceRule(good).ok, "a well-formed 2-step sequence is valid");
  ok(!validateSequenceRule({ ...good, sequence: { ...good.sequence, steps: [good.sequence.steps[0]] } }).ok, "a 1-step sequence is rejected");
  ok(!validateSequenceRule({ ...good, sequence: { ...good.sequence, join: "" } }).ok, "missing join is rejected");
  ok(!validateSequenceRule({ ...good, sequence: { ...good.sequence, withinSecs: 0 } }).ok, "withinSecs<=0 rejected");
  ok(!validateSequenceRule({ ...good, sequence: { join: "pid", withinSecs: 60, steps: [
    { target: "not-a-target", match: { any: [{ field: "cmd", contains: "x" }] } },
    good.sequence.steps[1],
  ] } }).ok, "an invalid step target is rejected");
  ok(!validateSequenceRule({ ...good, sequence: { join: "pid", withinSecs: 60, steps: [
    { target: "process", match: { any: [{ field: "cmd", regex: "(a+)+$" }] } },
    good.sequence.steps[1],
  ] } }).ok, "a catastrophic-backtracking step regex is rejected (ReDoS)");
}

console.log("\n=== isCatastrophicRegex (shared guard) ===");
{
  ok(isCatastrophicRegex("(a+)+$") === true, "(a+)+$ flagged");
  ok(isCatastrophicRegex("(a|a)+") === true, "(a|a)+ flagged");
  ok(isCatastrophicRegex("powershell.*-enc") === false, "a normal pattern is fine");
}

console.log("\n=== end-to-end: joined firing with a controllable clock ===");
{
  let clock = 1_000_000;
  const eng = createPreDetect({ log: () => {}, now: () => clock });
  eng.load({ includeDefaults: false, rules: [{
    id: "ps-then-c2", name: "Encoded PS then C2", severity: "critical", mitre: "T1059.001", response: "block",
    sequence: { join: "pid", withinSecs: 60, steps: [
      { target: "process", match: { any: [{ field: "cmd", regex: "powershell.*-enc", nocase: true }] } },
      { target: "connection", match: { any: [{ field: "remotePort", equals: "4444" }] } },
    ] },
  }] });

  // Step 0 for pid 100 — no fire yet.
  ok(eng.evalProcess({ pid: 100, cmd: "powershell -enc SQBFAFgA" }).length === 0, "step 0 alone does not fire");
  // A DIFFERENT pid completing step 1 must NOT fire (join isolation).
  ok(eng.evalConnection({ pid: 999, remotePort: 4444 }).length === 0, "step 1 on a different pid does not fire");
  // Same pid 100 completes step 1 within the window → FIRE.
  clock += 5_000;
  const fired = eng.evalConnection({ pid: 100, remotePort: 4444 });
  ok(fired.length === 1, "same pid completing step 1 within window fires");
  ok(fired[0].metadata.correlation === "sequence" && fired[0].metadata.ruleId === "ps-then-c2", "event is tagged as a sequence detection");
  ok(fired[0].metadata.joinValue === "100" && fired[0].metadata.mitre === "T1059.001", "carries join value + MITRE");
  ok(fired[0].metadata.response === "block", "sequence rules honor the inline-prevention response field");

  // Out-of-window: step 0, then step 1 AFTER the window → no fire.
  eng.evalProcess({ pid: 200, cmd: "powershell -enc AAAA" });
  clock += 61_000;
  ok(eng.evalConnection({ pid: 200, remotePort: 4444 }).length === 0, "step 1 after the window expires does not fire");

  // Out-of-order: step 1 before step 0 → no fire.
  ok(eng.evalConnection({ pid: 300, remotePort: 4444 }).length === 0, "step 1 before step 0 does not fire");
  ok(eng.evalProcess({ pid: 300, cmd: "powershell -enc BBBB" }).length === 0, "then step 0 alone still does not fire");
}

console.log(`\n=== agent-sequence-correlation: ${passed} passed, ${failed} failed ===`);
if (failed > 0) { console.log("❌ FAILURES"); process.exit(1); }
console.log("✅ On-device sequence correlation: ordered, windowed, join-isolated, bounded.");
process.exit(0);
