/**
 * Every catalogued dotted field is an OPERATIONAL rule field — V86-001 gate.
 *
 * The v86 external validation proved the defect this pins: all 983 new catalog
 * names passed ExQL validation, yet 0/983 resolved in a live correlation-rule
 * condition and 0/983 resolved as a threshold groupBy/uniqueField. An analyst
 * could author and enable a rule on `aws.cloudtrail.event_version` (the audit's
 * CloudTrail control), watch the editor accept it — and the rule could never
 * fire, because resolveEntryField consulted only the hand-maintained
 * PAYLOAD_FIELD_PATHS alias map and never tried the literal dotted catalogue
 * path against normalizedPayload. ExQL execution routes these same names to
 * `normalized_payload #>> '{…}'` (normalizeField → np.<path>); the rule engine
 * must resolve the identical surface or the catalog advertises detections that
 * silently cannot exist.
 *
 * For EVERY scalar-typed dotted field in BUILT_IN_DATA_FIELDS this gate injects
 * a known scalar at the field's literal path in normalizedPayload and asserts,
 * through the engine's own production surfaces (compileRule / resolveGroupKey —
 * no convenience lookups):
 *   1. an `equals` rule condition matches the injected event,
 *   2. a non-matching control event does NOT match (no green-washing),
 *   3. the field resolves as a groupBy/threshold key,
 *   4. the field resolves as a uniqueField (distinct-count) key.
 *
 * The whitelist boundary is pinned too: a dotted path outside the catalog's
 * families must NOT resolve — the fix is catalog-driven, not unrestricted
 * caller-text path traversal — and prototype-chain names must never resolve.
 *
 * Usage: npx tsx tests/catalog-fields-rule-resolution.test.ts
 */
import { randomBytes } from "crypto";

process.env.SESSION_SECRET ||= randomBytes(48).toString("hex");
process.env.FIELD_ENCRYPTION_KEY ||= randomBytes(32).toString("hex");
process.env.EXSIEM_OFFLINE ||= "true";
process.env.DATABASE_URL ||= "postgresql://unused:unused@127.0.0.1:1/unused";

let passed = 0, failed = 0;
const ok = (cond: any, msg: string) => {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
};

const { BUILT_IN_DATA_FIELDS } = await import("../server/dataFieldCatalog");
const rtp: any = await import("../server/realtimePipeline");
const { resolveGroupKey, compileRule, _evaluateRuleForTests } = rtp;

// Scalar catalogue entries only: an object/array can't be an entity key or an
// equals operand (scalarKey rejects non-scalars by design).
const SCALAR_TYPES = new Set(["string", "integer", "float", "boolean", "datetime", "ip", "duration", "port", "bytes"]);
const dottedScalars = BUILT_IN_DATA_FIELDS.filter(
  (f) => f.fieldName.includes(".") && !f.fieldName.startsWith("@") && SCALAR_TYPES.has(f.dataType),
);

const PROBE = "v86-probe-8f3a1c";
function entryWith(field: string, value: string): any {
  const np: any = {};
  const segs = field.split(".");
  let node = np;
  for (let i = 0; i < segs.length - 1; i++) node = node[segs[i]] = {};
  node[segs[segs.length - 1]] = value;
  return {
    id: "probe", tenantId: "t-gate", source: "gate", level: "info",
    category: "gate", message: "catalog probe",
    normalizedPayload: np,
    // Deliberately empty: the rawPayload/labels tiers resolve arbitrary flat
    // keys, which would green-wash a resolver that never reads the ECS tree.
    rawPayload: {},
  };
}

function equalsMatches(field: string, entry: any, value: string): boolean {
  const match = compileRule({
    id: "gate-rule", tenantId: "t-gate",
    conditions: [{ field, operator: "equals", value }],
  });
  return match(entry, {});
}

// The interpreted matcher runs the threshold-window RECOUNT (fireIfThresholdMet
// → evaluateRule): if it disagrees with compileRule, a threshold>1 rule on a
// catalog field triggers and then counts zero survivors — permanently below
// threshold, which is V86-001 wearing a different hat.
function interpretedMatches(field: string, entry: any, value: string): boolean {
  return _evaluateRuleForTests(entry, {
    id: "gate-rule", tenantId: "t-gate",
    conditions: [{ field, operator: "equals", value }],
  });
}

console.log(`\n=== catalog scalar dotted fields: ${dottedScalars.length} under test ===`);
ok(dottedScalars.length > 900, `the catalogue carries the expanded field set  [${dottedScalars.length} scalar dotted fields]`);

const condFails: string[] = [];
const negFails: string[] = [];
const recountFails: string[] = [];
const groupFails: string[] = [];
const uniqueFails: string[] = [];
for (const f of dottedScalars) {
  const entry = entryWith(f.fieldName, PROBE);
  if (!equalsMatches(f.fieldName, entry, PROBE)) condFails.push(f.fieldName);
  if (equalsMatches(f.fieldName, entry, "other-value")) negFails.push(f.fieldName);
  if (!interpretedMatches(f.fieldName, entry, PROBE) || interpretedMatches(f.fieldName, entry, "other-value"))
    recountFails.push(f.fieldName);
  if (resolveGroupKey(entry, f.fieldName) !== PROBE) groupFails.push(f.fieldName);
  // uniqueField resolution IS resolveGroupKey over candidates (new Set(map(…)));
  // assert two distinct injected values yield two distinct keys.
  const other = entryWith(f.fieldName, PROBE + "-b");
  if (resolveGroupKey(entry, f.fieldName) === resolveGroupKey(other, f.fieldName)) uniqueFails.push(f.fieldName);
}
const show = (a: string[]) => a.slice(0, 8).join(", ") + (a.length > 8 ? `, … (${a.length} total)` : "");
ok(condFails.length === 0, `every field matches an equals rule condition on its own path${condFails.length ? ` — FAILING: ${show(condFails)}` : ""}`);
ok(negFails.length === 0, `no field matches a non-matching control value${negFails.length ? ` — FAILING: ${show(negFails)}` : ""}`);
ok(recountFails.length === 0, `the interpreted recount matcher agrees with the compiled matcher${recountFails.length ? ` — FAILING: ${show(recountFails)}` : ""}`);
ok(groupFails.length === 0, `every field resolves as a groupBy/threshold key${groupFails.length ? ` — FAILING: ${show(groupFails)}` : ""}`);
ok(uniqueFails.length === 0, `every field yields distinct uniqueField keys for distinct values${uniqueFails.length ? ` — FAILING: ${show(uniqueFails)}` : ""}`);

console.log("\n=== the audit's CloudTrail control, end to end in the engine ===");
{
  const field = "aws.cloudtrail.event_version";
  const pos = entryWith(field, "1.08");
  const neg = entryWith(field, "1.05");
  ok(equalsMatches(field, pos, "1.08"), "the enabled-rule condition from the v86 report now matches its event");
  ok(!equalsMatches(field, neg, "1.08"), "…and does not match the negative control event");
  ok(resolveGroupKey(pos, field) === "1.08", "…and the same field groups by its value");
}

console.log("\n=== whitelist boundary: this is catalog resolution, not path traversal ===");
{
  const entry = entryWith("cloud.account.id", PROBE);
  (entry.normalizedPayload as any).notafamily = { secret: "x" };
  ok(resolveGroupKey(entry, "notafamily.secret") === "",
    "a dotted path outside the catalogue's families does not resolve");
  ok(resolveGroupKey(entry, "cloud.__proto__.toString") === "",
    "prototype-chain segments never resolve");
  ok(resolveGroupKey(entry, "cloud.constructor") === "",
    "inherited constructor never becomes a group key");
  ok(resolveGroupKey({ ...entry, normalizedPayload: undefined }, "cloud.account.id") === "",
    "a missing payload fails closed (empty key, caller does not fire)");
}

console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed > 0 ? 1 : 0);
