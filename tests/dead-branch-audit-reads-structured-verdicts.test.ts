/** ExSIEM — release regression test. */
/**
 * The dead-branch audit (tools/rule-dead-branch-audit.mjs) tells a vendor's
 * structured verdict field from a verdict word in prose.
 *
 * The audit fails the build on a rule whose every branch needs the log to
 * state a conclusion ("malicious", "detected", …) — a rule no device's plain
 * description of an event can fire. It judged branches by their literal text
 * alone, so Mimecast's own TTP URL field `"scanResult":"malicious"` read as a
 * product describing itself in a sentence, and "Mimecast URL Protect Blocked a
 * Malicious Link Click" — whose vendor fixture (tests/detection-efficacy.scenarios.ts)
 * carries exactly that field — failed the audit on main (exit 1).
 *
 * Pinned here against the judgement the audit imports
 * (tools/lib/dead-branch-judgement.mjs):
 *   - a verdict word that is the whole value of a named key, JSON or key=value, is live;
 *   - prose stays dead: a key with a space, a sentence-valued field, a bare phrase;
 *   - the shipped Mimecast rule has a live branch, and the vendor's fixture line matches that branch.
 *
 * Shown to fail: with the old judgement (VERDICT over the literal text, no
 * structured-field exemption) the Mimecast rule has 0 live branches and the
 * JSON/key=value cases read dead.
 */
import { branchNeedsVerdictWord, ruleBranches } from "../tools/lib/dead-branch-judgement.mjs";
import { RULES_PACK02 } from "../server/rules/pack02-cloud-security-rules";
import { SCENARIOS } from "./detection-efficacy.scenarios";

let passed = 0, failed = 0;
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); } else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

console.log("\n=== a vendor's structured verdict field is live ===");
for (const b of [`"scanResult"\\s*:\\s*"malicious"`, `"verdict":"suspicious"`, `\\bscanResult=malicious`, `threat_status="detected"`]) {
  ok(!branchNeedsVerdictWord(b), `live: ${b}`);
}

console.log("\n=== prose stays dead ===");
for (const b of [`URL Protect: malicious`, `"msg"\\s*:\\s*"malicious file blocked"`, `credential.*harvest.*page.*detect`, `regasm\\.exe.*malicious.*exec`, `scan result=malicious activity`]) {
  ok(branchNeedsVerdictWord(b), `dead: ${b}`);
}

console.log("\n=== the shipped Mimecast rule ===");
{
  const rule = RULES_PACK02.find((r: any) => r.name === "Mimecast URL Protect Blocked a Malicious Link Click") as any;
  const cond = rule?.conditions?.find((c: any) => c.field === "message" && c.operator === "regex");
  const bs = cond ? ruleBranches(cond.value) : [];
  const live = bs.filter((b: string) => !branchNeedsVerdictWord(b));
  ok(bs.length === 2 && live.length >= 1, `it has a branch that fires without prose (${live.length} of ${bs.length} live: ${JSON.stringify(live)})`);
  const fixture = (SCENARIOS as any[]).find((s) => /Mimecast TTP URL log/.test(s.desc));
  const re = live[0] ? new RegExp(live[0], "i") : null;
  ok(!!fixture && !!re && re.test(fixture.line), "…and the vendor's own record matches that branch");
}

console.log(`\n${failed ? "❌" : "✅"} dead-branch-audit-reads-structured-verdicts: ${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
