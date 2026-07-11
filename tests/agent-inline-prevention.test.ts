/**
 * Inline prevention (Tier 1) — the on-device block-decision layer.
 *
 * A detection rule may request a response (block/quarantine/kill), but the agent
 * escalates past logging ONLY when explicitly armed (preventionMode="enforce").
 * Detect-only is the default and the fail-safe for every unknown/absent value.
 * This proves the pure decision, rule-schema validation, and that the resolved
 * `enforcement` rides on the detection event.
 */
import { createRequire } from "module";
import { fileURLToPath } from "url";
import { dirname, join } from "path";

const __dirname = dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);
const pd = require(join(__dirname, "..", "agent", "exsiem-predetect.js"));
const { resolveEnforcement, validateDetectionRule, createPreDetect, PREVENTION_ACTIONS } = pd;

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

console.log("\n=== resolveEnforcement: hard gate closed by default ===");
{
  // Detect mode (default) → NEVER enforce, whatever the rule asks.
  for (const r of ["block", "quarantine", "kill", "detect", undefined]) {
    ok(resolveEnforcement(r, "detect") === "detect", `mode=detect, response=${r} → detect (gate closed)`);
  }
  ok(resolveEnforcement("block", undefined) === "detect", "no mode → detect (default gate closed)");
  ok(resolveEnforcement("block", "garbage") === "detect", "unknown mode → detect (fail safe)");
}

console.log("\n=== resolveEnforcement: armed enforce honors valid responses ===");
{
  ok(resolveEnforcement("block", "enforce") === "block", "enforce + block → block");
  ok(resolveEnforcement("quarantine", "enforce") === "quarantine", "enforce + quarantine → quarantine");
  ok(resolveEnforcement("kill", "enforce") === "kill", "enforce + kill → kill");
  ok(resolveEnforcement("detect", "enforce") === "detect", "enforce + detect → detect");
  ok(resolveEnforcement(undefined, "enforce") === "detect", "enforce + no response → detect (opt-in required)");
  ok(resolveEnforcement("nuke", "enforce") === "detect", "enforce + unknown response → detect (fail safe)");
  ok(resolveEnforcement("BLOCK", "ENFORCE") === "block", "case-insensitive");
}

console.log("\n=== PREVENTION_ACTIONS surface ===");
{
  for (const a of ["detect", "block", "quarantine", "kill"]) ok(PREVENTION_ACTIONS.has(a), `${a} is a valid action`);
  ok(!PREVENTION_ACTIONS.has("delete"), "arbitrary actions are not accepted");
}

console.log("\n=== rule schema: response validation ===");
{
  const base = { id: "r1", name: "R1", target: "log", match: { any: [{ field: "line", contains: "x" }] } };
  ok(validateDetectionRule(base).ok, "a rule with no response is valid (defaults to detect)");
  ok(validateDetectionRule({ ...base, response: "block" }).ok, "response=block is valid");
  ok(validateDetectionRule({ ...base, response: "kill" }).ok, "response=kill is valid");
  ok(!validateDetectionRule({ ...base, response: "explode" }).ok, "response=explode is rejected");
  ok(!validateDetectionRule({ ...base, response: 5 as any }).ok, "non-string response is rejected");
}

console.log("\n=== end-to-end: enforcement rides on the detection event ===");
{
  const rule = { id: "op-block", name: "Block miner", target: "process", response: "block", mitre: "T1496",
    match: { any: [{ field: "cmd", regex: "xmrig", nocase: true }] } };
  const proc = { pid: 42, cmd: "/tmp/xmrig --pool p:4444" };

  // Armed → enforcement is the requested action.
  const armed = createPreDetect({ log: () => {}, preventionMode: "enforce" });
  armed.load({ rules: [rule] });
  const de = armed.evalProcess(proc);
  ok(de.length === 1, "rule matches");
  ok(de[0].metadata.response === "block", "metadata.response = requested block");
  ok(de[0].metadata.enforcement === "block", "armed engine → metadata.enforcement = block");

  // Default (detect) → same rule, but enforcement stays detect-only.
  const safe = createPreDetect({ log: () => {} }); // no preventionMode
  safe.load({ rules: [rule] });
  const ds = safe.evalProcess(proc);
  ok(ds[0].metadata.enforcement === "detect", "unarmed engine → metadata.enforcement = detect (log only)");
  ok(ds[0].metadata.response === "block", "the rule's requested response is still recorded");

  // A rule with no response never enforces even when armed.
  const rule2 = { ...rule, id: "op-detect", response: undefined };
  const armed2 = createPreDetect({ log: () => {}, preventionMode: "enforce" });
  armed2.load({ rules: [rule2] });
  ok(armed2.evalProcess(proc)[0].metadata.enforcement === "detect", "armed + no rule response → detect (opt-in)");
}

console.log(`\n=== agent-inline-prevention: ${passed} passed, ${failed} failed ===`);
if (failed > 0) { console.log("❌ FAILURES"); process.exit(1); }
console.log("✅ Inline prevention is detect-only by default, fail-safe, and only enforces when armed + opted in.");
process.exit(0);
