/**
 * A regex the safety gate REFUSED must never become a match. V89-003 gate.
 *
 * `safeRegex()` returns `undefined` when a pattern fails the shape or
 * execution-budget check — that part worked. What the rule layer then did with
 * the undefined was the defect:
 *
 *     case "not_regex": return !regexTest(cond.regex, value);
 *
 * `regexTest(undefined, …)` is false, and the negation inverted it. So an
 * ENABLED exclusion whose pattern had been refused evaluated TRUE for every
 * value it saw — the safety gate turned into an alert on the entire scoped
 * stream. Confirmed in both evaluators: the compiled matcher and the interpreted
 * threshold recount (V89-003).
 *
 * "The value did not match a valid regex" and "there is no usable regex" are
 * different answers, and only the first may be inverted. So:
 *
 *   1. Both runtime evaluators — compiled and interpreted — return FALSE for an
 *      absent regex, whatever the operator's polarity.
 *   2. Save and enable REFUSE a rule carrying such a condition, naming the
 *      condition index, so an unusable rule is not stored looking like coverage.
 *   3. An enabled rule that already carries one is disabled at load with an
 *      audit event, rather than run as a broad match or left silently inert.
 *   4. The shipped rule library contains none.
 *   5. Valid regex and not_regex still work — the half that stops the fix from
 *      becoming a detection outage.
 *
 * Only section 4 reads the seed corpus; nothing here needs a live database.
 *
 * Run: npx tsx tests/rejected-regex-fails-closed.test.ts
 */
process.env.NODE_ENV ||= "test";
process.env.SESSION_SECRET ||= "rejected-regex-gate-secret-at-least-32-chars";
process.env.DATABASE_URL ||= "postgresql://unused:unused@127.0.0.1:1/unused";
process.env.EXSIEM_OFFLINE ||= "true";

import { readFileSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (rel: string) => readFileSync(join(root, rel), "utf8");

let passed = 0, failed = 0;
const fails: string[] = [];
const ok = (cond: any, msg: string) => {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
};

const {
  compileRule, rejectedRegexConditions, rejectedCompiledRegexConditions,
  _compileRuleRegexForTests, _evaluateConditionForTests,
} = await import("../server/realtimePipeline") as any;

/** Patterns the gate refuses, one per rejection reason the report names. */
const REJECTED: [string, string][] = [
  ["invalid syntax", "([a-z"],
  ["shape / catastrophic backtracking", "(a+)+$"],
  // Passes the catastrophic-SHAPE gate and is refused by the empirical
  // execution-budget probe — the third rejection reason the report names, and a
  // different code path from the two above.
  ["execution budget", "^[\\s\\S]*[\\s\\S]*[\\s\\S]*[\\s\\S]*[\\s\\S]*zzz$"],
  ["empty", ""],
];
/** A pattern the gate accepts, for the must-not-regress half. */
const ACCEPTED = "healthcheck|kube-probe";

const logOf = (message: string): any => ({
  message, source: "probe", level: "info", category: "general",
  sourceIp: null, destinationIp: null, user: null, action: null,
});

// ───────────────────────────────────────────────────────────────────────────
console.log("\n── 0. The gate really does refuse these, and accept the control ──");
for (const [why, pattern] of REJECTED) {
  ok(_compileRuleRegexForTests(pattern) === undefined, `refused (${why}): ${JSON.stringify(pattern.slice(0, 34))}`);
}
ok(_compileRuleRegexForTests(ACCEPTED) instanceof RegExp, `accepted: ${JSON.stringify(ACCEPTED)}`);

// ───────────────────────────────────────────────────────────────────────────
console.log("\n── 1. The COMPILED matcher fails closed in both polarities ──");
for (const [why, pattern] of REJECTED) {
  for (const operator of ["regex", "not_regex"]) {
    const rule: any = {
      id: `probe-${operator}`, name: "probe", tenantId: "t", severity: "medium",
      conditions: [{ field: "message", operator, value: pattern, regex: _compileRuleRegexForTests(pattern) }],
      timeWindowMs: 60_000, threshold: 1, groupByField: null, uniqueField: null,
      outputCategory: null, mitreTechniqueIds: null, enabled: true,
    };
    const match = compileRule(rule);
    const hits = ["anything at all", "", "aaaaaaaaaaaaaaaaaaaaaaaa", "healthcheck"]
      .filter((m) => match(logOf(m), {}));
    ok(hits.length === 0,
      `${operator.padEnd(9)} ${why.padEnd(34)} matches nothing (matched ${hits.length}/4)`);
  }
}

// ───────────────────────────────────────────────────────────────────────────
console.log("\n── 2. The INTERPRETED evaluator (threshold recount) fails closed too ──");
{
  // The recount runs its own switch; the defect was present in both, so a fix in
  // one alone would still storm on the other.
  if (typeof _evaluateConditionForTests !== "function") {
    // Fall back to pinning the source shape when the helper is not exported.
    const src = read("server/realtimePipeline.ts");
    const i = src.indexOf('case "not_regex":');
    const j = src.indexOf('case "not_regex":', i + 1);
    const interpreted = j >= 0 ? src.slice(j, j + 220) : src.slice(i, i + 220);
    ok(/cond\.regex\s*\?/.test(interpreted),
      "the interpreted not_regex branch guards on cond.regex before inverting");
    const positive = src.indexOf('case "regex":', src.indexOf("function evaluateCondition"));
    ok(/cond\.regex\s*\?/.test(src.slice(positive, positive + 220)),
      "…and so does the interpreted regex branch");
    ok(!/return\s+!regexTest\(cond\.regex,/.test(src),
      "no evaluator inverts regexTest on a possibly-absent regex any more");
  } else {
    for (const [why, pattern] of REJECTED) {
      for (const operator of ["regex", "not_regex"]) {
        const cond: any = { field: "message", operator, value: pattern, regex: _compileRuleRegexForTests(pattern) };
        ok(_evaluateConditionForTests(logOf("anything at all"), cond) === false,
          `${operator.padEnd(9)} ${why.padEnd(34)} evaluates false in the recount`);
      }
    }
  }
}

// ───────────────────────────────────────────────────────────────────────────
console.log("\n── 3. Save/enable refuses a rule carrying one ──");
{
  for (const [why, pattern] of REJECTED) {
    const bad = rejectedRegexConditions([
      { field: "message", operator: "contains", value: "ok" },
      { field: "message", operator: "not_regex", value: pattern },
    ]);
    ok(bad.length === 1 && bad[0].index === 1 && bad[0].operator === "not_regex",
      `${why.padEnd(34)} is reported at its condition INDEX (${JSON.stringify(bad)})`);
  }
  ok(rejectedRegexConditions([{ field: "message", operator: "regex", value: ACCEPTED }]).length === 0,
    "a valid regex condition is not reported");
  ok(rejectedRegexConditions([{ field: "message", operator: "contains", value: "(a+)+$" }]).length === 0,
    "a non-regex operator carrying regex-looking text is not reported");
  ok(rejectedRegexConditions(undefined).length === 0 && rejectedRegexConditions("nope" as any).length === 0,
    "a missing or malformed condition list is handled without throwing");

  // The routes have to actually call it, on create AND on update — a rule that
  // cannot be created can still be edited into the same state. Correlation
  // rules reach it through unsupportedRuleRefusal() in
  // server/correlationRuleValidation.ts, the one block the create, PATCH and
  // restore handlers share (it used to be copied into each); detection rules
  // still call it inline.
  {
    const validator = read("server/correlationRuleValidation.ts");
    ok(/export function unsupportedRuleRefusal\([\s\S]{0,300}rejectedRegexConditions\(/.test(validator),
      "correlation rules: the shared save validator runs the regex safety gate first");
    ok(/rejectedRegex: badRe/.test(validator),
      "correlation rules: the validator's refusal carries the offending conditions");
    const ps = read("server/routes/productionSiem.ts");
    const routeBody = (head: string) => {
      const at = ps.indexOf(head);
      if (at < 0) return "";
      const next = ps.slice(at + 1).search(/\nrouter\.(get|post|put|patch|delete)\(/);
      return ps.slice(at, next < 0 ? ps.length : at + 1 + next);
    };
    for (const [label, head] of [["create", 'router.post("/correlation-rules",'],
                                 ["update", 'router.patch("/correlation-rules/:id",'],
                                 ["restore", 'router.post("/correlation-rules/:id/versions/:version/restore",']] as const) {
      // The create route hands its body to prepareCorrelationRuleInsert
      // (server/correlationRuleCreate.ts, shared with content-pack import) and
      // answers with what it returns — so for create, the gate and the 400 are
      // read there, together with the route's call and its relay of the refusal.
      const routeText = routeBody(head);
      const viaPrepare = label === "create" && /const prepared = prepareCorrelationRuleInsert\(req\.body\);\s+if \(!prepared\.ok\) return res\.status\(prepared\.status\)\.json\(prepared\.body\);/.test(routeText);
      const body = viaPrepare
        ? read("server/correlationRuleCreate.ts").replace(/if \(refusal\) return \{ ok: false, status: 400, body: refusal \};/, "if (refusal) return res.status(400).json(refusal);")
        : routeText;
      ok(body.includes("unsupportedRuleRefusal(") || body.includes("rejectedRegexConditions("),
        `correlation rules: the ${label} path runs the regex safety gate`);
      ok(/status\(400\)\.json\((refusal|\{[\s\S]{0,600}rejectedRegex)/.test(body),
        `correlation rules: the ${label} path's refusal is a 400 carrying the offending conditions`);
    }
  }
  {
    const src = read("server/routes.ts");
    const calls = (src.match(/rejectedRegexConditions\(/g) ?? []).length;
    ok(calls >= 2, `detection rules: both the create and the update path check (${calls} call sites)`);
    ok(/status\(400\)[\s\S]{0,400}rejectedRegex/.test(src),
      "detection rules: the refusal is a 400 carrying the offending conditions");
  }
}

// ───────────────────────────────────────────────────────────────────────────
console.log("\n── 4. An already-enabled rule carrying one is disabled at load ──");
{
  const src = read("server/realtimePipeline.ts");
  const i = src.indexOf("async function refreshCorrelationRules");
  const refresh = src.slice(i, src.indexOf("\n}", src.indexOf("rulesLastRefreshed = Date.now()", i)));
  // BEHAVIOURAL first. An earlier version of this section matched the detection
  // helper's source text, and survived that detection being replaced by an empty
  // array — a gate that could not fail, which is the one thing this repo says a
  // gate must never be. So: drive the real function.
  const compiledRule = (ops: Array<[string, string]>) => ({
    conditions: ops.map(([operator, value]) => ({
      field: "message", operator, value,
      regex: (operator === "regex" || operator === "not_regex") ? _compileRuleRegexForTests(value) : undefined,
    })),
  });
  const flaggedBad = rejectedCompiledRegexConditions(compiledRule([["contains", "ok"], ["not_regex", "(a+)+$"]]));
  ok(flaggedBad.length === 1 && flaggedBad[0].index === 1 && flaggedBad[0].operator === "not_regex",
    `a compiled rule whose regex was refused is identified, at its index (${JSON.stringify(flaggedBad)})`);
  ok(rejectedCompiledRegexConditions(compiledRule([["regex", ACCEPTED], ["not_regex", ACCEPTED]])).length === 0,
    "…and a rule whose regexes all compiled is not");
  ok(rejectedCompiledRegexConditions(compiledRule([["contains", "(a+)+$"], ["equals", "x"]])).length === 0,
    "…nor is a rule with no regex operators at all");

  // Then the wiring: the refresh must actually filter through it.
  ok(/nextRules\.filter\(\(r\) => rejectedCompiledRegexConditions\(r\)\.length > 0\)/.test(refresh),
    "the refresh identifies unusable rules by running that function over the compiled set");
  // And must NOT re-run the compile-from-scratch sibling on its 120s timer:
  // measured at 809 ms of blocked event loop per cold pass over 1,282 rules,
  // which stalled the server and took the 94-route walk from green to 87/94.
  ok(!/rejectedRegexConditions\(/.test(refresh),
    "…and does not re-run the regex safety gate a second time per refresh");
  ok(/isEnabled:\s*false/.test(refresh),
    "…disables them, so they stop listing as coverage that does not exist");
  ok(/correlation_rule_disabled/.test(refresh),
    "…with an audit event an administrator can find");
  ok(/usableRules/.test(refresh) && /compiledRules\s*=\s*usableRules/.test(refresh),
    "…and the compiled set for this cycle excludes them");
}

// ───────────────────────────────────────────────────────────────────────────
console.log("\n── 5. The shipped rule library contains none ──");
{
  const { OUT_OF_BOX_RULES } = await import("../server/outOfBoxRules") as any;
  const offenders: string[] = [];
  for (const r of OUT_OF_BOX_RULES as any[]) {
    const conds = (r.conditions?.length ? r.conditions : (r.ruleLogic?.conditions ?? []));
    const bad = rejectedRegexConditions(conds);
    if (bad.length) offenders.push(`${r.name} ${JSON.stringify(bad)}`);
  }
  ok(OUT_OF_BOX_RULES.length > 500, `the corpus is the real one (${OUT_OF_BOX_RULES.length} rules)`);
  ok(offenders.length === 0,
    `no seeded rule carries a refused regex${offenders.length ? ` — ${offenders.slice(0, 3).join("; ")}` : ""}`);
}

// ───────────────────────────────────────────────────────────────────────────
console.log("\n── 6. Valid exclusions still exclude, and valid matches still match ──");
{
  const mk = (operator: string, value: string) => compileRule({
    id: "probe", name: "probe", tenantId: "t", severity: "medium",
    conditions: [{ field: "message", operator, value, regex: _compileRuleRegexForTests(value) }],
    timeWindowMs: 60_000, threshold: 1, groupByField: null, uniqueField: null,
    outputCategory: null, mitreTechniqueIds: null, enabled: true,
  } as any);

  const pos = mk("regex", ACCEPTED);
  ok(pos(logOf("GET /healthcheck 200"), {}) === true, "a valid regex still matches what it should");
  ok(pos(logOf("GET /admin 200"), {}) === false, "…and not what it should not");

  const neg = mk("not_regex", ACCEPTED);
  ok(neg(logOf("GET /admin 200"), {}) === true, "a valid not_regex still admits the non-excluded value");
  ok(neg(logOf("GET /healthcheck 200"), {}) === false, "…and still excludes the matching one");
}

console.log(`\nrejected-regex-fails-closed: ${passed} passed, ${failed} failed`);
if (failed > 0) {
  console.log("\nFailures:");
  for (const f of fails) console.log("  - " + f);
  process.exit(1);
}
console.log("A refused pattern matches nothing, in either polarity, in both evaluators.");
process.exit(0);
