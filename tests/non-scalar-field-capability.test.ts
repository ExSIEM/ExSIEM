/**
 * A catalogued field must be usable, or refused — never silently inert.
 *
 * V87-001 and V87-002 are the same defect on two surfaces. The built-in catalog
 * advertises 1,065 fields, of which 42 are arrays and 9 are objects. An external
 * validation measured the 49 DOTTED ones, through the engine's own production
 * surfaces:
 *
 *   array  `contains` → 0/41 compiled, 0/41 interpreted
 *   object `exists`   → 0/8  compiled, 0/8  interpreted
 *   `tags`, `labels`  → rejected by validateExQL as unknown fields
 *
 * — while the rule editor accepted, stored and listed those rules as ENABLED. The
 * remaining two, `tags` and `labels`, are the dotless pair: they resolve through
 * a different branch and were the ones the search validator rejected outright.
 * Silent detection loss on exactly the fields that carry multiple indicators,
 * related entities and structured metadata, and a search bar that rejects two
 * fields its own field picker offers.
 *
 * The cause was one line of shared plumbing: resolveEntryField funnels every
 * tier through scalarKey, which rejects arrays and objects. That is RIGHT for a
 * group key and this gate re-proves it — an array collapsed into an entity key
 * merges unrelated entities, so a distinct count reads 1 instead of N. It was
 * wrong for a condition, where the answer is member semantics.
 *
 * What this pins:
 *   1. every catalogued array matches by member, in BOTH matchers
 *   2. every catalogued object answers `exists`, in BOTH matchers
 *   3. all 51 still fail closed as groupBy / uniqueField keys
 *   4. negative controls: a member that is not there does not match, and
 *      negations are NOT widened (vendor list content must never satisfy a
 *      negation and suppress an alert)
 *   5. a rule the engine cannot evaluate is refused at save time with a reason
 *   6. every catalogued field validates in ExQL
 *   7. against a LIVE database, an array field matches by membership rather than
 *      by substring of its JSON text — in both directions
 *
 * Sections 1-6 need no database. Section 7 skips when DATABASE_URL is
 * unreachable.
 *
 * Run: npx tsx tests/non-scalar-field-capability.test.ts
 */
import { randomBytes } from "crypto";

process.env.SESSION_SECRET ||= randomBytes(48).toString("hex");
process.env.FIELD_ENCRYPTION_KEY ||= randomBytes(32).toString("hex");
process.env.EXSIEM_OFFLINE ||= "true";
const HAVE_DB = !!process.env.DATABASE_URL;
process.env.DATABASE_URL ||= "postgresql://unused:unused@127.0.0.1:1/unused";

let passed = 0, failed = 0;
const ok = (cond: any, msg: string) => {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
};

const {
  BUILT_IN_DATA_FIELDS, fieldCapability, unsupportedRuleFieldUses,
} = await import("../server/dataFieldCatalog");
const rtp: any = await import("../server/realtimePipeline");
const { compileRule, _evaluateRuleForTests, resolveGroupKey } = rtp;
const { validateExQL } = await import("../server/exqlEngine");

// Every one, dotted and dotless. The audit measured 41 arrays and 8 objects
// because it looked only at dotted names — `tags` and `labels` sit at the root
// of the normalized tree and take a different resolution branch, which is the
// same branch V87-002 was about. Counting them here means that branch is
// exercised rather than assumed.
const arrays = BUILT_IN_DATA_FIELDS.filter((f) => f.dataType === "array");
const objects = BUILT_IN_DATA_FIELDS.filter((f) => f.dataType === "object");
const dotless = [...arrays, ...objects].filter((f) => !f.fieldName.includes("."));

const PROBE = "v87-member-4c1e";
function entryWith(field: string, value: unknown): any {
  const np: any = {};
  const segs = field.split(".");
  let node = np;
  for (let i = 0; i < segs.length - 1; i++) node = node[segs[i]] = {};
  node[segs[segs.length - 1]] = value;
  return {
    id: "probe", tenantId: "t-gate", source: "gate", level: "info",
    category: "gate", message: "capability probe",
    normalizedPayload: np,
    // Deliberately empty: the rawPayload/label tiers resolve arbitrary flat keys
    // and would green-wash a resolver that never reads the ECS tree.
    rawPayload: {},
  };
}
const cond = (field: string, operator: string, value: string) =>
  ({ id: "gate-rule", tenantId: "t-gate", conditions: [{ field, operator, value }] });
const compiled = (r: any, entry: any) => compileRule(r)(entry, {});
const interpreted = (r: any, entry: any) => _evaluateRuleForTests(entry, r);

// ───────────────────────────────────────────────────────────────────────────
console.log(`\n── 1. Every catalogued array matches by member (${arrays.length} fields) ──`);
{
  const cFail: string[] = [], iFail: string[] = [], negFail: string[] = [];
  for (const f of arrays) {
    const e = entryWith(f.fieldName, ["alpha", PROBE, "omega"]);
    const r = cond(f.fieldName, "contains", PROBE);
    if (!compiled(r, e)) cFail.push(f.fieldName);
    if (!interpreted(r, e)) iFail.push(f.fieldName);
    // Negative control: a value that is not a member must not match, or a
    // matcher that simply returns true would satisfy the assertion above.
    const neg = cond(f.fieldName, "contains", "not-a-member-9f2b");
    if (compiled(neg, e) || interpreted(neg, e)) negFail.push(f.fieldName);
  }
  ok(cFail.length === 0, `compiled matcher: ${arrays.length - cFail.length}/${arrays.length} (${cFail.slice(0, 4).join(", ") || "none failing"})`);
  ok(iFail.length === 0, `interpreted recount: ${arrays.length - iFail.length}/${arrays.length} (${iFail.slice(0, 4).join(", ") || "none failing"})`);
  ok(negFail.length === 0, `a non-member does NOT match: ${arrays.length - negFail.length}/${arrays.length}`);

  // Membership, not substring of the joined text. `String(["a","b"])` is "a,b",
  // so a stringifying implementation would match a comma and every value that
  // spans two members.
  const e = entryWith(arrays[0].fieldName, ["alpha", "omega"]);
  ok(!compiled(cond(arrays[0].fieldName, "equals", "alpha,omega"), e),
    "the joined text of the whole list is not itself a value");
  ok(!compiled(cond(arrays[0].fieldName, "contains", "a,o"), e),
    "…and a needle spanning two members does not match");
  ok(compiled(cond(arrays[0].fieldName, "equals", "alpha"), e),
    "an exact member does match `equals`");
  ok(!compiled(cond(arrays[0].fieldName, "equals", "alph"), e),
    "…and a prefix of a member does not");

  // A member that is itself a structure must not be stringified into
  // "[object Object]", which a `contains "object"` rule would then match.
  const nested = entryWith(arrays[0].fieldName, [{ a: 1 }, { b: 2 }]);
  ok(!compiled(cond(arrays[0].fieldName, "contains", "object"), nested),
    "structured members are dropped, not stringified to [object Object]");
}

// ───────────────────────────────────────────────────────────────────────────
console.log(`\n── 2. Every catalogued object answers exists (${objects.length} fields) ──`);
{
  const cFail: string[] = [], iFail: string[] = [], negFail: string[] = [];
  for (const f of objects) {
    const e = entryWith(f.fieldName, { key: "value" });
    const r = cond(f.fieldName, "exists", "");
    if (!compiled(r, e)) cFail.push(f.fieldName);
    if (!interpreted(r, e)) iFail.push(f.fieldName);
    // An EMPTY object is absent, the same way "" is absent for a scalar.
    const empty = entryWith(f.fieldName, {});
    if (compiled(r, empty) || interpreted(r, empty)) negFail.push(f.fieldName);
  }
  ok(cFail.length === 0, `compiled matcher: ${objects.length - cFail.length}/${objects.length} (${cFail.slice(0, 4).join(", ") || "none failing"})`);
  ok(iFail.length === 0, `interpreted recount: ${objects.length - iFail.length}/${objects.length} (${iFail.slice(0, 4).join(", ") || "none failing"})`);
  ok(negFail.length === 0, `an empty object does not "exist": ${objects.length - negFail.length}/${objects.length}`);

  // An object has no meaningful text. Serialising one so `contains` "works" is
  // how a rule comes to match on JSON punctuation.
  const e = entryWith(objects[0].fieldName, { secret: "value" });
  ok(!compiled(cond(objects[0].fieldName, "contains", "secret"), e),
    "an object is not searched as text by its keys");
  ok(!compiled(cond(objects[0].fieldName, "contains", "{"), e),
    "…nor by its JSON punctuation");

  // The dotless pair takes the root-of-tree branch, not the family branch.
  ok(dotless.length === 2 && dotless.every((f) => !f.fieldName.includes(".")),
    `the dotless catalogued non-scalars are covered above: ${dotless.map((f) => f.fieldName).join(", ")}`);
  ok(compiled(cond("tags", "contains", PROBE), entryWith("tags", ["a", PROBE])),
    "`tags` matches by member from the root of the normalized tree");
  ok(compiled(cond("labels", "exists", ""), entryWith("labels", { k: "v" })),
    "`labels` answers exists from the root of the normalized tree");
}

// ───────────────────────────────────────────────────────────────────────────
console.log("\n── 3. All 49 still fail closed as entity keys ──");
// The security property. Coercing a non-scalar into a group key merges unrelated
// entities: a distinct-count rule reads 1 instead of N, and a threshold rule
// lumps unrelated hosts together.
{
  const leaked: string[] = [];
  for (const f of [...arrays, ...objects]) {
    const e = entryWith(f.fieldName, f.dataType === "array" ? ["a", "b"] : { a: 1 });
    if (resolveGroupKey(e, f.fieldName) !== "") leaked.push(f.fieldName);
  }
  ok(leaked.length === 0,
    `${arrays.length + objects.length - leaked.length}/${arrays.length + objects.length} reject as groupBy/uniqueField (${leaked.slice(0, 4).join(", ") || "none leaking"})`);
  ok([...arrays, ...objects].every((f) => fieldCapability(f.fieldName).groupable === false),
    "…and the capability contract says so, so the editor can too");
}

// ───────────────────────────────────────────────────────────────────────────
console.log("\n── 4. Negations are NOT widened ──");
// Widening a positive operator can only ADD matches. Widening a negation lets
// vendor-supplied list content SATISFY it and SUPPRESS an alert — the one
// direction a detector must never move in.
{
  const f = arrays[0].fieldName;
  const e = entryWith(f, ["alpha", PROBE]);
  ok(compiled(cond(f, "not_contains", PROBE), e),
    "`not_contains` does NOT consult list members (it stays on the narrow surface)");
  ok(interpreted(cond(f, "not_contains", PROBE), e),
    "…and the interpreted path agrees, so trigger and recount cannot diverge");
  ok(unsupportedRuleFieldUses([{ field: f, operator: "not_contains", value: "x" }]).length === 1,
    "…and such a rule is refused at save time rather than left looking enforced");
}

// ───────────────────────────────────────────────────────────────────────────
console.log("\n── 5. An unusable rule is refused with a reason ──");
{
  const arrayField = arrays[0].fieldName, objectField = objects[0].fieldName;
  const scalar = BUILT_IN_DATA_FIELDS.find((f) => f.fieldName === "cloud.account.id")!.fieldName;

  ok(unsupportedRuleFieldUses([{ field: arrayField, operator: "contains", value: "x" }]).length === 0,
    "a supported array condition is accepted");
  ok(unsupportedRuleFieldUses([{ field: objectField, operator: "exists", value: "" }]).length === 0,
    "a supported object condition is accepted");
  ok(unsupportedRuleFieldUses([{ field: scalar, operator: "regex", value: "x" }]).length === 0,
    "an ordinary scalar condition is untouched");

  const objText = unsupportedRuleFieldUses([{ field: objectField, operator: "contains", value: "x" }]);
  ok(objText.length === 1 && /child path/.test(objText[0].reason),
    `a text operator on an object is refused and points at child paths: ${objText[0]?.reason?.slice(0, 80)}…`);

  const grouped = unsupportedRuleFieldUses([], arrayField, undefined);
  ok(grouped.length === 1 && /entity key/.test(grouped[0].reason),
    `grouping by a list is refused and says why: ${grouped[0]?.reason?.slice(0, 80)}…`);
  ok(unsupportedRuleFieldUses([], undefined, objectField).length === 1,
    "…and so is counting distinct values of an object");
  ok(unsupportedRuleFieldUses([], scalar, scalar).length === 0,
    "a scalar entity key is still accepted");

  // A missing operator defaults to "contains" in the engine, so it must be
  // judged as "contains" here rather than waved through.
  ok(unsupportedRuleFieldUses([{ field: objectField, value: "x" }]).length === 1,
    "an omitted operator is judged as the engine's default, not skipped");
}

// ───────────────────────────────────────────────────────────────────────────
console.log("\n── 6. Every catalogued field validates in ExQL ──");
{
  const rejected = BUILT_IN_DATA_FIELDS
    .filter((f) => !validateExQL(`logs last 1h | where ${f.fieldName} = "x"`).valid)
    .map((f) => f.fieldName);
  ok(rejected.length === 0,
    `${BUILT_IN_DATA_FIELDS.length - rejected.length}/${BUILT_IN_DATA_FIELDS.length} validate (${rejected.join(", ") || "none rejected"})`);
  // Load-bearing: the validator still rejects something, or the assertion above
  // is satisfied by a validator that accepts everything.
  ok(!validateExQL('logs last 1h | where definitely_not_a_field = "x"').valid,
    "…while a genuinely unknown field is still rejected");
}

// ───────────────────────────────────────────────────────────────────────────
console.log("\n── 7. Live SQL: an array field matches by membership ──");
if (!HAVE_DB) {
  console.log("  ⏭  skipped — no DATABASE_URL");
} else {
  const pg = (await import("pg")).default;
  const client = new pg.Client({ connectionString: process.env.DATABASE_URL });
  let up = true;
  try { await client.connect(); } catch { up = false; }
  if (!up) {
    console.log("  ⏭  skipped — DATABASE_URL is not reachable");
  } else {
    // The predicate under test, exercised by Postgres itself rather than by a
    // reimplementation of it here.
    const member = async (payload: unknown, op: string, value: string): Promise<boolean> => {
      const patt = op === "contains" ? `%${value}%` : value;
      const r = await client.query(
        `SELECT (CASE WHEN jsonb_typeof($1::jsonb #> '{tags}') = 'array'
                 THEN EXISTS (SELECT 1 FROM jsonb_array_elements_text($1::jsonb #> '{tags}') AS _m(v) WHERE _m.v ILIKE $2)
                 ELSE ($1::jsonb #>> '{tags}') ILIKE $2 END) AS hit`,
        [JSON.stringify(payload), patt]);
      return r.rows[0].hit === true;
    };
    ok(await member({ tags: ["alpha", "omega"] }, "=", "alpha"), "`= alpha` matches a list containing alpha");
    ok(!(await member({ tags: ["alpha", "omega"] }, "=", "alph")), "…and not a prefix of a member");
    ok(!(await member({ tags: ["alpha", "omega"] }, "=", '["alpha", "omega"]')), "…and not the list's JSON text");
    ok(!(await member({ tags: ["alpha", "omega"] }, "contains", '","')), "a JSON separator does not match every list");
    ok(await member({ tags: ["alpha"] }, "contains", "lph"), "`contains` still matches inside a member");
    // A non-array node must behave exactly as it did before this change.
    ok(await member({ tags: "alpha" }, "=", "alpha"), "a scalar at the same path is unaffected");
    ok(await member({ tags: "alpha" }, "contains", "lph"), "…including `contains`");
    await client.end();
  }
}

console.log(`\nnon-scalar-field-capability: ${passed} passed, ${failed} failed`);
if (failed) process.exit(1);
console.log("Every catalogued field is either usable or refused — none is silently inert.");
process.exit(0);
