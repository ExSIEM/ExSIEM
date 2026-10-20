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
const { resolveGroupKey, compileRule, _evaluateRuleForTests, normalizeGroupByField } = rtp;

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

// A handful of catalogued names are ALSO backed by a real security_logs column
// (2.1390.0 routed every spelling of such a field to its column, so that `user`
// and `user.name` cannot give two answers for one row and so the long-range
// tiers, which only have the column, agree with the live engine). For those the
// column out-ranks the ECS tree by design, so the literal-path contract below
// does not apply to them — the column contract in its own section does, and it
// is the stricter of the two.
//
// Which fields those are is MEASURED, not listed: a list here would go stale the
// first time a column is added, and the whole point of this gate is that the
// catalogue and the engine are compared rather than described.
const COL_SENTINEL = "v86-column-4d2e";
const columnBackedFields = dottedScalars.filter((f) => {
  const mapped = normalizeGroupByField(f.fieldName) ?? f.fieldName;
  if (mapped === f.fieldName) return false;
  const e = entryWith(f.fieldName, PROBE);   // the ECS path holds the probe…
  e[mapped] = COL_SENTINEL;                  // …and the column holds something else
  return resolveGroupKey(e, f.fieldName) === COL_SENTINEL;
});
const columnBackedNames = new Set(columnBackedFields.map((f) => f.fieldName));
ok(columnBackedNames.size > 0 && columnBackedNames.size <= 8,
  `${columnBackedNames.size} catalogued field(s) are column-backed and read their column: ${[...columnBackedNames].join(", ")}`);

const literalPathFields = dottedScalars.filter((f) => !columnBackedNames.has(f.fieldName));
ok(literalPathFields.length === dottedScalars.length - columnBackedNames.size,
  `${literalPathFields.length} fields are held to the literal-path contract`);

const condFails: string[] = [];
const negFails: string[] = [];
const recountFails: string[] = [];
const groupFails: string[] = [];
const uniqueFails: string[] = [];
for (const f of literalPathFields) {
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

console.log("\n=== the column-backed names: the column contract, which is the stricter one ===");
{
  // Excluding these from the literal-path contract above would WEAKEN this gate
  // unless the contract they do follow is pinned here. It has three parts, and
  // part two is the defect this section was written for.
  const SPOOF = "v86-spoof-from-the-log-line";
  const winsWhenSet: string[] = [];
  const ecsWhenColumnEmpty: string[] = [];
  const spoofBeatsColumn: string[] = [];
  const refusesSpoofOnEmpty: string[] = [];
  for (const f of columnBackedFields) {
    const field = f.fieldName;
    const mapped = normalizeGroupByField(field) ?? field;

    // 1. A POPULATED column answers, even when the ECS tree says otherwise —
    //    so `user` and `user.name` cannot give two answers for one row, and the
    //    live engine agrees with the long-range tiers, which only have columns.
    const a = entryWith(field, PROBE);
    a[mapped] = COL_SENTINEL;
    if (resolveGroupKey(a, field) !== COL_SENTINEL) winsWhenSet.push(field);

    // 2. An EMPTY column is NOT an answer: the parser-chosen ECS path answers.
    //    This tier used to `return ""` on an empty column, which short-circuited
    //    every tier below it. When 2.1390.0 routed the canonical names here it
    //    took four of the most common fields in the product with it — an agent,
    //    OTLP or webhook event carrying its value only at
    //    `normalizedPayload.source.ip` resolved `source.ip` to "", so a rule on
    //    it could not fire, and the same for destination.ip, user.name and
    //    log.level. Measured, not argued: this gate read 13/0 before that
    //    change and 9/4 after it.
    const b = entryWith(field, PROBE);
    delete b[mapped];
    if (resolveGroupKey(b, field) !== PROBE) ecsWhenColumnEmpty.push(field);

    // 3. A key in the vendor-controlled log line never beats a populated
    //    column — `user=spoofed` in rawPayload must not redirect the grouping
    //    of a real `user` column.
    const c = entryWith(field, PROBE);
    c[mapped] = COL_SENTINEL;
    c.rawPayload = { [field]: SPOOF, [mapped]: SPOOF };
    if (resolveGroupKey(c, field) !== COL_SENTINEL) spoofBeatsColumn.push(field);

    // …and for the identity fields the SQL narrowing reads, not even an empty
    // column opens that door. Measured rather than listed: the set is printed.
    const d = entryWith(field, "");
    delete d[mapped];
    d.normalizedPayload = {};
    d.rawPayload = { [field]: SPOOF, [mapped]: SPOOF };
    if (resolveGroupKey(d, field) === "") refusesSpoofOnEmpty.push(field);
  }
  const show = (a: string[]) => a.slice(0, 8).join(", ");
  ok(winsWhenSet.length === 0,
    `a populated column answers for every spelling of it${winsWhenSet.length ? ` — FAILING: ${show(winsWhenSet)}` : ""}`);
  ok(ecsWhenColumnEmpty.length === 0,
    `an EMPTY column falls through to the parser-chosen ECS path${ecsWhenColumnEmpty.length ? ` — FAILING: ${show(ecsWhenColumnEmpty)}` : ""}`);
  ok(spoofBeatsColumn.length === 0,
    `a rawPayload key of the same name never beats a populated column${spoofBeatsColumn.length ? ` — SHADOWED: ${show(spoofBeatsColumn)}` : ""}`);
  ok(refusesSpoofOnEmpty.length > 0,
    `${refusesSpoofOnEmpty.length} of ${columnBackedFields.length} refuse a rawPayload key even on an empty column: ${show(refusesSpoofOnEmpty)}`);
}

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
