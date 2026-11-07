/** ExSIEM — release regression test. */
/**
 * The threshold recount counts exactly what the trigger matched.
 * Assessment 110 detection findings DET-07, DET-08, DET-09, DET-10, DET-39.
 *
 * A threshold rule fires on the compiled matcher (compileRule) and then
 * recounts its window with evaluateRule over hydrated rows. The recount was a
 * second implementation and had drifted:
 *
 *   DET-07  positive `message` conditions searched message + raw line when
 *           compiled, message only when recounted — a token only in the raw
 *           line matched once and counted zero (Okta INVALID_OTP_CODE).
 *   DET-08  in/not_in_referenceset read the RULE owner's set when compiled
 *           and the EVENT tenant's set when recounted, so an inherited rule
 *           decided differently on the two paths.
 *   DET-09  a JSON-array `in` list was comma-split for catalogued array
 *           fields, so `related.ip in ["192.0.2.10","192.0.2.11"]` failed.
 *   DET-10  `contains ""` failed closed compiled and matched everything in
 *           the recount.
 *   DET-39  the 256-member cap counted kept scalars, not inspected members.
 *
 * Each section asserts the compiled verdict, the recount verdict and the
 * interpreted (never-compiled) verdict agree, with positive and near-miss
 * controls. Run: npx tsx tests/the-recount-counts-what-the-trigger-matched.test.ts
 */
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@localhost:5432/t";
process.env.FIELD_ENCRYPTION_KEY = process.env.FIELD_ENCRYPTION_KEY || "0".repeat(64);
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-16-chars";

const rp = await import("../server/realtimePipeline");
const { compileRuleBody } = await import("../server/ruleEvaluator");

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

const entry = (message: string, extra: Record<string, unknown> = {}): any => ({
  id: "e", tenantId: "child", source: "s", level: "info", category: "auth", message, timestamp: new Date(), ...extra,
});
const rule = (conditions: any[], tenantId = "child", extra: Record<string, unknown> = {}) => {
  const r: any = compileRuleBody({ id: "r", name: "r", tenantId, conditions, ruleLogic: { threshold: 2 }, timeWindowMinutes: 5 });
  Object.assign(r, extra);
  return r;
};
/** compiled, recount (evaluateRule — what fireIfThresholdMet calls), interpreted (no closure). */
const verdicts = (r: any, e: any) => {
  const compiled = r.match(e, rp.buildLowerCache(e));
  const recount = rp._evaluateRuleForTests(e, r);
  const interp = rp._evaluateRuleForTests(e, { ...r, match: undefined });
  return { compiled, recount, interp, agree: compiled === recount && recount === interp };
};

console.log("\n=== DET-07 a raw-line match is counted in the window ===");
{
  const r = rule([{ field: "message", operator: "contains", value: "INVALID_OTP_CODE" }]);
  const e = entry("vendor summary", { rawPayload: { raw: "Okta user.mfa.factor.verify INVALID_OTP_CODE" } });
  const v = verdicts(r, e);
  ok(v.compiled && v.recount && v.interp, `token only in the raw line: compiled/recount/interpreted all match (${JSON.stringify(v)})`);
  const rx = rule([{ field: "message", operator: "regex", value: "INVALID_OTP_CODE" }]);
  const vx = verdicts(rx, e);
  ok(vx.compiled && vx.recount && vx.interp, `…the same for a regex condition (${JSON.stringify(vx)})`);
  const n = verdicts(r, entry("vendor summary", { rawPayload: { raw: "Okta user.mfa.factor.verify SUCCESS" } }));
  ok(!n.compiled && !n.recount && !n.interp, "near-miss: a raw line without the token matches on no path");
  const neg = rule([{ field: "message", operator: "contains", value: "verify" }, { field: "message", operator: "not_regex", value: "INVALID_OTP_CODE" }]);
  const vn = verdicts(neg, e);
  ok(vn.agree && vn.compiled === false, `a not_regex reads the same surface on every path (${JSON.stringify(vn)})`);
}

console.log("\n=== DET-08 an inherited rule reads one reference-set policy ===");
{
  rp.__setReferenceSetCacheForTests(new Map([
    ["parent", new Map([["blocked", new Set(["198.51.100.1"])], ["allowed-sources", new Set(["192.0.2.99"])]])],
    ["child", new Map([["allowed-sources", new Set(["192.0.2.10"])], ["blocked", new Set(["198.51.100.2"])]])],
  ]));
  const excl = rule([{ field: "sourceIp", operator: "not_in_referenceset", value: "allowed-sources" }], "parent", { childTenants: new Set(["child"]) });
  excl.match = rp.compileRule(excl);
  const v1 = verdicts(excl, entry("x", { sourceIp: "192.0.2.10" }));
  ok(v1.agree, `parent exclusion vs a child-listed address: all paths agree (${JSON.stringify(v1)}) — the assessor's fixture`);
  ok(v1.compiled === true, "…and a child's own list does not exempt it from the owner's rule");
  const v2 = verdicts(excl, entry("x", { sourceIp: "192.0.2.99" }));
  ok(v2.agree && v2.compiled === false, "positive exclusion: the owner's listed address is excluded on every path");
  const incl = rule([{ field: "sourceIp", operator: "in_referenceset", value: "blocked" }], "parent", { childTenants: new Set(["child"]) });
  incl.match = rp.compileRule(incl);
  const v3 = verdicts(incl, entry("x", { sourceIp: "198.51.100.1" }));
  const v4 = verdicts(incl, entry("x", { sourceIp: "198.51.100.2" }));
  const v5 = verdicts(incl, entry("x", { sourceIp: "198.51.100.3" }));
  ok(v3.agree && v3.compiled, "membership in the owner's set matches on every path");
  ok(v4.agree && v4.compiled, "membership in the executing child's own set matches on every path (positives widen)");
  ok(v5.agree && !v5.compiled, "near-miss: an address in neither set matches nowhere");
  ok(rp.referenceSetMember("parent", "child", "allowed-sources", "192.0.2.10", "negative") === false
    && rp.referenceSetMember("parent", "child", "blocked", "198.51.100.2", "positive") === true,
    "referenceSetMember states the semantics: exclusions are the owner's, memberships widen to the executing tenant");
}

console.log("\n=== DET-09 a JSON value list works on catalogued array fields ===");
{
  const r = rule([{ field: "related.ip", operator: "in", value: '["192.0.2.10","192.0.2.11"]' }]);
  const v = verdicts(r, entry("event", { normalizedPayload: { related: { ip: ["192.0.2.10"] } } }));
  ok(v.compiled && v.recount && v.interp, `related.ip in a JSON list: matched on every path (${JSON.stringify(v)})`);
  const c = rule([{ field: "related.ip", operator: "in", value: "192.0.2.10, 192.0.2.11" }]);
  const vc = verdicts(c, entry("event", { normalizedPayload: { related: { ip: ["192.0.2.11"] } } }));
  ok(vc.compiled && vc.recount, "a comma list still works");
  const vn = verdicts(r, entry("event", { normalizedPayload: { related: { ip: ["192.0.2.12"] } } }));
  ok(!vn.compiled && !vn.recount && !vn.interp, "near-miss: a member outside the list matches nowhere");
  const scalar = rule([{ field: "sourceIp", operator: "in", value: '["192.0.2.10","192.0.2.11"]' }]);
  const vs = verdicts(scalar, entry("event", { sourceIp: "192.0.2.10" }));
  ok(vs.compiled && vs.recount && vs.interp, "the scalar path agrees with the array path on the same list");
}

console.log("\n=== DET-10 an empty contains fails closed everywhere ===");
{
  const r = rule([{ field: "message", operator: "contains", value: "" }]);
  const v = verdicts(r, entry("event"));
  ok(!v.compiled && !v.recount && !v.interp, `contains "" matches on no path (${JSON.stringify(v)})`);
  const cond: any = { field: "message", operator: "contains", value: "" };
  ok(rp._evaluateConditionForTests(entry("event"), cond) === false, "…including the interpreted condition itself");
  const p = rule([{ field: "message", operator: "contains", value: "ev" }]);
  ok(verdicts(p, entry("event")).compiled && verdicts(p, entry("event")).interp, "positive control: a non-empty needle still matches");
}

console.log("\n=== DET-39 the member cap bounds members inspected ===");
{
  const r = rule([{ field: "related.ip", operator: "equals", value: "192.0.2.77" }]);
  const prefix = Array.from({ length: 300 }, () => ({ nested: true }));
  const late = verdicts(r, entry("event", { normalizedPayload: { related: { ip: [...prefix, "192.0.2.77"] } } }));
  ok(!late.compiled && !late.recount && !late.interp, "a member past 256 non-scalar entries is not reached (the walk stopped at 256 inspected)");
  const early = verdicts(r, entry("event", { normalizedPayload: { related: { ip: [...prefix.slice(0, 10), "192.0.2.77"] } } }));
  ok(early.compiled && early.recount && early.interp, "positive control: a member inside the cap still matches");
}

console.log(`\n${failed === 0 ? "✅" : "❌"} the-recount-counts-what-the-trigger-matched: ${passed} passed, ${failed} failed`);
if (failed) { console.log("FAILURES:\n - " + failures.join("\n - ")); process.exit(1); }
process.exit(0);
