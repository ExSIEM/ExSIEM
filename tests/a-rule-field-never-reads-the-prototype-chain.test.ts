/** ExSIEM — release regression test. */
/**
 * A rule condition on a prototype-chain name threw inside the matcher, on every
 * event, and took every rule after it with it.
 *
 * `buildLowerCache` returns a plain `{}` and a BatchLogEntry is a plain object,
 * so `lc[field]` and `log[field]` both walk Object.prototype. A condition whose
 * field is one of the seven inherited member names — `__proto__`,
 * `constructor`, `toString`, `valueOf`, `hasOwnProperty`, `isPrototypeOf`,
 * `propertyIsEnumerable` — therefore read the inherited FUNCTION and handed it
 * to a string operator. `contains` and `not_contains` then threw
 *
 *     TypeError: lcSearch(...).includes is not a function
 *     TypeError: lcVal(...).includes is not a function
 *
 * from inside the compiled closure. 14 combinations, measured. Both callers of
 * evaluateLogImmediate wrap it in try/catch and log a warning, so the process
 * survives — and the loop abandons the remaining single-event rules FOR THAT
 * EVENT, which the loop's own comment calls unrecoverable. One such rule
 * silently suppresses detections for every other rule, on every event, behind a
 * log line nobody reads.
 *
 * The same hazard was already guarded twice in this file — the rawPayload tier
 * and the group-key resolver both use `ownGet` and say why ("a rule authored
 * with groupBy/uniqueField 'constructor' resolved to the INHERITED function and
 * stringified it into a group key — collapsing every event of the tenant into
 * one bogus group"). The CONDITION path was the read site the rule had not
 * reached. The realistic author of such a rule is someone hunting prototype
 * pollution with `__proto__ contains` — a rule that broke the pipeline instead
 * of detecting anything.
 *
 * This gate drives the REAL compiled matcher and the real group-key resolver,
 * over every inherited name × every string operator, and requires that each
 * returns an answer rather than throwing, and that the answer is the one an
 * absent field deserves.
 *
 * Run: npx tsx tests/a-rule-field-never-reads-the-prototype-chain.test.ts
 */
import { randomBytes } from "crypto";

process.env.SESSION_SECRET ||= randomBytes(48).toString("hex");
process.env.FIELD_ENCRYPTION_KEY ||= randomBytes(32).toString("hex");
process.env.EXSIEM_OFFLINE ||= "true";
process.env.DATABASE_URL ||= "postgresql://unused:unused@127.0.0.1:1/unused";

let passed = 0, failed = 0;
const fails: string[] = [];
const ok = (c: any, m: string) => {
  if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; fails.push(m); console.log(`  ✗ FAIL: ${m}`); }
};

const rtp: any = await import("../server/realtimePipeline");
const { compileRule, resolveGroupKey, buildLowerCache, _evaluateRuleForTests } = rtp;

/** Every name a plain object inherits and nothing in ExSIEM ever writes. */
const INHERITED = ["__proto__", "constructor", "toString", "valueOf",
                   "hasOwnProperty", "isPrototypeOf", "propertyIsEnumerable"];
/** The operators that coerce the resolved value to a string. */
const STRING_OPS = ["contains", "not_contains", "equals", "not_equals", "startswith",
                    "endswith", "regex", "not_regex", "in", "not_in", "ilike", "not_ilike"];

const entry = () => ({
  id: "proto-probe", tenantId: "t-proto", source: "gate", level: "info",
  category: "gate", message: "a quiet line", normalizedPayload: {}, rawPayload: {},
});

console.log("\n── 1. the inherited names are really inherited (the premise) ──");
{
  const lc = buildLowerCache(entry());
  const leaked = INHERITED.filter((n) => (lc as any)[n] !== undefined);
  ok(leaked.length === INHERITED.length,
    `a plain lowered cache still exposes all ${INHERITED.length} of them through its prototype (${leaked.length})`);
  const own = INHERITED.filter((n) => Object.prototype.hasOwnProperty.call(lc, n));
  ok(own.length === 0, "…and owns none of them, so an own-property read is the fix");
}

console.log("\n── 2. no condition on an inherited name throws in the matcher ──");
{
  const threw: string[] = [];
  const matched: string[] = [];
  for (const field of INHERITED) for (const operator of STRING_OPS) {
    const rule = { id: "r", tenantId: "t-proto", conditions: [{ field, operator, value: "o" }] };
    let m: boolean | null = null;
    try { m = compileRule(rule)(entry(), {}); } catch (e: any) {
      threw.push(`${field} ${operator}: ${String(e?.message ?? e).slice(0, 44)}`);
    }
    // A positive operator on a field the event does not carry must not match.
    if (m === true && !operator.startsWith("not_")) matched.push(`${field} ${operator}`);
  }
  ok(threw.length === 0,
    `all ${INHERITED.length * STRING_OPS.length} inherited-name conditions return an answer${threw.length ? ` — ${threw.length} THREW: ${threw.slice(0, 4).join(" | ")}` : ""}`);
  ok(matched.length === 0,
    `…and a positive operator on an absent field never matches${matched.length ? ` — MATCHED: ${matched.slice(0, 6).join(", ")}` : ""}`);

  // The invariant, stated the way it survives the engine's per-operator
  // conventions: an inherited name must behave EXACTLY like a field name
  // nothing could ever provide. Comparing against a control rather than against
  // a hard-coded expectation matters — `not_regex` answers false on a plainly
  // absent field too (measured), which is the engine's own uniform convention
  // and not this defect; an assertion that demanded `true` there would have
  // been red on correct code.
  //
  // It also catches the QUIET half. The negation path has its own direct read
  // (negationValue), and a stringified inherited function ("function Object() {
  // [native code] }") contains most letters, so `not_contains o` came back
  // FALSE — a negation that should have passed suppressed the alert instead.
  const CONTROL = "no_such_field_this_event_could_ever_carry";
  const diverged: string[] = [];
  const NEGATIONS: Array<[string, string]> = [["not_contains", "o"], ["not_equals", "o"],
    ["not_regex", "nativ"], ["not_ilike", "%o%"], ["not_in", "o,p"]];
  for (const field of INHERITED) for (const [operator, value] of NEGATIONS) {
    const run = (f: string) => {
      try { return compileRule({ id: "r", tenantId: "t-proto", conditions: [{ field: f, operator, value }] })(entry(), {}); }
      catch (e: any) { return `THREW ${String(e?.message ?? e).slice(0, 36)}`; }
    };
    const got = run(field), want = run(CONTROL);
    if (got !== want) diverged.push(`${field} ${operator} "${value}": ${got} vs ${want} for an absent field`);
  }
  ok(diverged.length === 0,
    `a negation reads an inherited name exactly as it reads an absent one${diverged.length ? ` — DIVERGED: ${diverged.slice(0, 5).join(" | ")}` : ""}`);
}

console.log("\n── 3. the interpreted evaluator agrees (the threshold recount path) ──");
{
  const threw: string[] = [];
  for (const field of INHERITED) for (const operator of ["contains", "not_contains", "equals"]) {
    try { _evaluateRuleForTests(entry(), { id: "r", tenantId: "t-proto", conditions: [{ field, operator, value: "o" }] }); }
    catch (e: any) { threw.push(`${field} ${operator}: ${String(e?.message ?? e).slice(0, 40)}`); }
  }
  ok(threw.length === 0,
    `the recount matcher returns an answer too${threw.length ? ` — ${threw.length} THREW: ${threw.slice(0, 3).join(" | ")}` : ""}`);
}

console.log("\n── 4. and an inherited name is never a group key ──");
{
  const bad = INHERITED.filter((n) => resolveGroupKey(entry(), n) !== "");
  ok(bad.length === 0,
    `groupBy/uniqueField on an inherited name resolves to nothing${bad.length ? ` — ${bad.map((n) => `${n}=${String(resolveGroupKey(entry(), n)).slice(0, 24)}`).join(", ")}` : ""}`);
}

console.log("\n── 5. a field the event DOES own still resolves (no over-correction) ──");
{
  // The fix must not turn own-property reads off: the direct-column tier is how
  // `message`, `level` and `source` are read on every event in the pipeline.
  const e: any = entry();
  ok(resolveGroupKey(e, "source") === "gate", "an owned top-level field still resolves (source)");
  ok(resolveGroupKey(e, "level") === "info", "…and level");
  ok(compileRule({ id: "r", tenantId: "t-proto", conditions: [{ field: "message", operator: "contains", value: "quiet" }] })(e, {}) === true,
    "…and a positive contains on message still matches");
  // An event that genuinely carries a key shadowing a prototype name is read
  // from its OWN property, which is what hasOwnProperty admits.
  const owned: any = entry();
  owned.rawPayload = { toString: "a literal string value" };
  ok(compileRule({ id: "r", tenantId: "t-proto", conditions: [{ field: "toString", operator: "contains", value: "literal" }] })(owned, {}) === true,
    "…and an OWN key named toString is read as the string it is");
}

console.log(`\n  Rule fields never read the prototype chain: ${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFAILURES:\n - " + fails.join("\n - ")); process.exit(1); }
console.log("✅ No rule condition, recount or group key reads an inherited member.");
