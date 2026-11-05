/** ExSIEM — release regression test. */
/**
 * Agent detection-rule regexes refuse the "same atom quantified twice" shape.
 *
 * isCatastrophicRegex (agent/exsiem-predetect.js, mirrored in
 * server/predetect.ts) caught nested quantifiers, alternation quantifiers,
 * adjacent quantifier characters and greedy degree ≥ 3 — but not `\w+\w+!`,
 * `\d+\d+x` or `[a-z]+[a-z]+!`: no nesting, no `+*` pair, nothing broad. On
 * V8 `\w+\w+!` against one 3,000-character command line held the event loop
 * for 14 s, and predetect conditions run synchronously against command lines,
 * log lines and connections on the agent's only loop. The pipeline-rule guard
 * in exsiem-logpipe.js already refused the shape; predetect did not. Found in
 * the Semgrep triage (detect-non-literal-regexp, docs/SEMGREP_TRIAGE.md).
 *
 * Both sides are pinned: the server refuses to store such a rule, and the
 * agent refuses to compile one pushed to it. The shipped rule set is checked
 * to still validate, so the stricter guard cannot silently drop a detection.
 *
 * Run: npx tsx tests/predetect-adjacent-quantifier-redos.test.ts
 */
import { createRequire } from "node:module";
import { validateDetectionRule as serverValidate } from "../server/predetect";

const require2 = createRequire(import.meta.url);
const agent = require2("../agent/exsiem-predetect.js");

let passed = 0, failed = 0;
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const rule = (regex: string) => ({
  id: "t-redos", name: "t", target: "process", severity: "high",
  match: { any: [{ field: "cmd", regex }] },
});

for (const bad of ["\\w+\\w+!", "\\d+\\d+x", "[a-z]+[a-z]+!", "\\S+\\S+x", "\\s*\\s*y"]) {
  ok(agent.isCatastrophicRegex(bad) === true, `agent isCatastrophicRegex refuses ${bad}`);
  const a = agent.validateDetectionRule(rule(bad));
  ok(a.ok === false && /catastrophic/.test(a.reason), `agent validateDetectionRule refuses ${bad} as catastrophic (${a.reason})`);
  const s = serverValidate(rule(bad));
  ok(s.ok === false && /catastrophic/.test(s.reason ?? ""), `server validateDetectionRule refuses ${bad} as catastrophic (${s.reason})`);
}

// Ordinary shapes the shipped rules use are still accepted on both sides.
for (const good of ["\\w+\\s+\\w+", "powershell.*-enc", "(?:curl|wget)\\s+http", "\\bncat\\s+-e\\s", "[a-z]+-[a-z]+"]) {
  ok(agent.isCatastrophicRegex(good) === false, `agent accepts ${good}`);
  ok(agent.validateDetectionRule(rule(good)).ok === true, `agent validateDetectionRule accepts ${good}`);
  const s = serverValidate(rule(good));
  ok(s.ok === true, `server accepts ${good}${s.ok ? "" : ` (${s.reason})`}`);
}

// Every built-in agent rule still validates — the guard drops no shipped detection.
const defaults: any[] = agent.DEFAULT_PROCESS_RULES;
const refused = defaults.filter((r) => !agent.validateDetectionRule(r).ok).map((r) => r.id);
ok(refused.length === 0, `all ${defaults.length} built-in agent rules validate${refused.length ? ` (refused: ${refused.join(", ")})` : ""}`);

console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
