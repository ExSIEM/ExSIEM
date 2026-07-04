/**
 * Out-of-Box Agent Detection Rules Tests (Wave 13)
 *
 * Validates the curated endpoint detection-rule content pack in
 * server/outOfBoxAgentRules.ts against the SAME validator the agent engine and
 * admin API use (server/predetect.ts). A rule that fails validation is silently
 * dropped by assembleDetectionRuleBlock, so a bad rule = dead content — this
 * test is the guard against that.
 *
 * Asserts:
 *  - every rule's definition passes validateDetectionRule (prints the failure)
 *  - names + ids are unique
 *  - every rule has a valid MITRE id, target ∈ VALID_TARGETS, severity ∈ VALID_SEVERITIES
 *  - the row (name/severity/target/mitre) matches its embedded definition
 *  - count ≥ 35
 *  - each of the four targets has at least one rule
 *  - a couple of behavioral regex spot-checks
 *
 * Standalone style, matching tests/agent-predetect.test.ts.
 */

let passed = 0;
let failed = 0;
const failures: string[] = [];

function assert(cond: boolean, name: string) {
  if (cond) { passed++; process.stdout.write(`  ✅ ${name}\n`); }
  else { failed++; failures.push(name); process.stdout.write(`  ❌ ${name}\n`); }
}
function section(n: string) { console.log(`\n── ${n} ──`); }

async function main() {
  const { validateDetectionRule, VALID_TARGETS, VALID_SEVERITIES } = await import("../server/predetect");
  const { OUT_OF_BOX_AGENT_RULES } = await import("../server/outOfBoxAgentRules");

  // ── Every rule validates against the real agent engine grammar ──────────────
  section("Every rule passes validateDetectionRule");
  let allValid = true;
  for (const r of OUT_OF_BOX_AGENT_RULES) {
    const res = validateDetectionRule(r.definition);
    if (!res.ok) {
      allValid = false;
      process.stdout.write(`     ↳ INVALID: '${r.name}' (${r.definition.id}) — ${res.reason}\n`);
    }
  }
  assert(allValid, `all ${OUT_OF_BOX_AGENT_RULES.length} rules pass validateDetectionRule`);

  // ── Uniqueness ──────────────────────────────────────────────────────────────
  section("Uniqueness of names + ids");
  const names = OUT_OF_BOX_AGENT_RULES.map(r => r.name);
  const ids = OUT_OF_BOX_AGENT_RULES.map(r => r.definition.id);
  assert(new Set(names).size === names.length, "rule names are unique");
  assert(new Set(ids).size === ids.length, "rule ids are unique");

  // ── Field-level invariants ──────────────────────────────────────────────────
  section("Per-rule invariants");
  const mitreRe = /^T\d{4}(\.\d{3})?$/;
  let mitreOk = true, targetOk = true, sevOk = true, consistentOk = true;
  for (const r of OUT_OF_BOX_AGENT_RULES) {
    if (!mitreRe.test(r.mitre)) { mitreOk = false; process.stdout.write(`     ↳ bad mitre on '${r.name}': ${r.mitre}\n`); }
    if (!VALID_TARGETS.has(r.target)) { targetOk = false; process.stdout.write(`     ↳ bad target on '${r.name}': ${r.target}\n`); }
    if (!VALID_SEVERITIES.has(r.severity)) { sevOk = false; process.stdout.write(`     ↳ bad severity on '${r.name}': ${r.severity}\n`); }
    const d = r.definition;
    if (d.name !== r.name || d.severity !== r.severity || d.target !== r.target || d.mitre !== r.mitre) {
      consistentOk = false;
      process.stdout.write(`     ↳ row/definition mismatch on '${r.name}'\n`);
    }
  }
  assert(mitreOk, "every rule has a MITRE technique id matching /^T\\d{4}(\\.\\d{3})?$/");
  assert(targetOk, "every rule target ∈ VALID_TARGETS");
  assert(sevOk, "every rule severity ∈ VALID_SEVERITIES");
  assert(consistentOk, "row fields match embedded definition (name/severity/target/mitre)");
  assert(OUT_OF_BOX_AGENT_RULES.every(r => r.source === "exsiem-builtin-pack"), "every rule carries the builtin-pack provenance");

  // ── Size + coverage ─────────────────────────────────────────────────────────
  section("Size + target coverage");
  assert(OUT_OF_BOX_AGENT_RULES.length >= 35, `at least 35 rules (have ${OUT_OF_BOX_AGENT_RULES.length})`);
  const byTarget: Record<string, number> = {};
  for (const r of OUT_OF_BOX_AGENT_RULES) byTarget[r.target] = (byTarget[r.target] ?? 0) + 1;
  for (const t of ["process", "log", "connection", "container"]) {
    assert((byTarget[t] ?? 0) >= 1, `coverage for target '${t}' (${byTarget[t] ?? 0} rule(s))`);
  }
  console.log(`   per-target breakdown: ${JSON.stringify(byTarget)}`);

  // ── Behavioral regex spot-checks ────────────────────────────────────────────
  section("Regex spot-checks");
  const byId = new Map(OUT_OF_BOX_AGENT_RULES.map(r => [r.definition.id, r]));

  // Office-spawns-shell: parentName + cmd must BOTH match (all).
  {
    const rr = byId.get("oob-office-spawns-shell")!;
    const conds = rr.definition.match.all!;
    const parent = conds.find(c => c.field === "parentName")!;
    const cmd = conds.find(c => c.field === "cmd")!;
    const parentRe = new RegExp(parent.regex!, parent.nocase ? "i" : "");
    const cmdRe = new RegExp(cmd.regex!, cmd.nocase ? "i" : "");
    assert(parentRe.test("WINWORD.EXE") && cmdRe.test("powershell -nop -w hidden"), "office-spawns-shell matches winword→powershell");
    assert(!parentRe.test("chrome.exe"), "office-spawns-shell parent does not match chrome.exe");
  }

  // LSASS comsvcs minidump.
  {
    const rr = byId.get("oob-lsass-comsvcs-minidump")!;
    const c = rr.definition.match.any![0];
    const re = new RegExp(c.regex!, c.nocase ? "i" : "");
    assert(re.test("rundll32.exe C:\\Windows\\System32\\comsvcs.dll, MiniDump 624 out.dmp full"), "lsass rule matches comsvcs MiniDump");
    assert(!re.test("rundll32.exe shell32.dll,Control_RunDLL"), "lsass rule ignores benign rundll32");
  }

  // C2 port 4444 equals matcher (values arrive stringified from the agent).
  {
    const rr = byId.get("oob-c2-port-4444")!;
    const port = rr.definition.match.all!.find(c => c.field === "remotePort")!;
    assert(port.equals === "4444", "c2-4444 uses equals '4444' (matches stringified port)");
  }

  // Privileged container equals "true".
  {
    const rr = byId.get("oob-container-privileged")!;
    assert(rr.definition.match.any![0].equals === "true", "privileged-container uses equals 'true'");
  }

  // SSH brute-force threshold.
  {
    const rr = byId.get("oob-ssh-brute-force")!;
    assert(rr.definition.threshold?.count === 5 && rr.definition.threshold?.windowSecs === 300, "ssh brute-force has threshold {5, 300}");
    const c = rr.definition.match.any![0];
    assert(new RegExp(c.regex!).test("Failed password for invalid user root from 1.2.3.4 port 22 ssh2"), "ssh brute-force matches a Failed password line");
  }

  // ── Summary ─────────────────────────────────────────────────────────────────
  console.log(`\n${failed === 0 ? "✅ ALL PASSED" : "❌ FAILURES"} — ${passed} passed, ${failed} failed`);
  if (failed > 0) {
    console.log("Failed assertions:\n  - " + failures.join("\n  - "));
    process.exit(1);
  }
}

main().catch((e) => { console.error(e); process.exit(1); });
