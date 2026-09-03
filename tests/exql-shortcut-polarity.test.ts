/**
 * A shortcut's polarity belongs to the TOKEN, not to the field — V88-002 gate.
 *
 * Every shortcut family derived ONE boolean for the whole field —
 * `/\bNOT\s+user:/i.test(baseSegment)` — and then merged every value it found
 * into a single list. A query mixing polarities therefore collapsed:
 *
 *     user:alice NOT user:bob   →   user NOT IN (alice, bob)   →   0 rows
 *
 * The analyst asked for alice-but-not-bob and got neither. Not an error, not a
 * warning: an empty result, which in a hunt reads as "nothing to see". Measured
 * end to end on all four families the validation exercised — one matching
 * record expected, zero returned, every time (V88-002).
 *
 * THE FIX this gate pins: each token carries its own polarity, so a mixed query
 * emits a positive filter AND a negative filter, which the caller ANDs. OR is
 * preserved within a polarity group, AND between groups.
 *
 * Section 2 is the half that stops a fix from becoming a regression: pure
 * positive and pure negative forms — the overwhelming majority of real queries,
 * and the shapes several earlier fixes were written for — must be untouched.
 *
 * No database required: this asserts the compiled filter shapes the executor
 * receives, which is where the defect lived.
 *
 * Run: npx tsx tests/exql-shortcut-polarity.test.ts
 */
process.env.DATABASE_URL ||= "postgres://unused:unused@127.0.0.1:1/unused";
process.env.SESSION_SECRET ||= "exql-polarity-gate-secret-at-least-32-chars";

let passed = 0, failed = 0;
const ok = (cond: any, msg: string) => {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
};

const { parseExQLQuery } = await import("../server/exqlEngine");

/** The filters a query compiles to, as "field operator value" strings. */
function filtersOf(query: string): string[] {
  const parsed: any = parseExQLQuery(query);
  return (parsed.filters ?? []).map((f: any) =>
    `${f.field} ${f.operator} ${f.value}${f.value2 !== undefined ? `-${f.value2}` : ""}`);
}
const has = (query: string, expected: string) => filtersOf(query).includes(expected);

// ───────────────────────────────────────────────────────────────────────────
console.log("\n── 1. Mixed polarity emits BOTH clauses ──");
// The four families the validation reproduced, each expecting one record and
// receiving zero.
{
  const cases: [string, string, string][] = [
    ["logs user:alice NOT user:bob",        "user = alice",          "user != bob"],
    ["logs port:80 NOT port:443",           "port = 80",             "port != 443"],
    ["logs proto:tcp NOT proto:udp",        "protocol = tcp",        "protocol != udp"],
    ["logs action:allow NOT action:deny",   "action = allow",        "action != deny"],
  ];
  for (const [q, pos, neg] of cases) {
    const f = filtersOf(q);
    ok(f.includes(pos) && f.includes(neg), `${q}  →  ${f.join(" AND ") || "(none)"}`);
    // The precise defect: one merged NOT IN carrying both values.
    ok(!f.some((x) => /not_in/.test(x) && /alice|80|tcp|allow/.test(x)),
      "…and the positive value is NOT swept into a negative list");
  }
}

// ───────────────────────────────────────────────────────────────────────────
console.log("\n── 2. Pure forms are unchanged ──");
// Several of these shapes are themselves earlier fixes (a bare `NOT user:svc`
// once returned ONLY svc's rows). Re-proving them here means this change cannot
// quietly undo them.
{
  const cases: [string, string][] = [
    ["logs user:alice",              "user = alice"],
    ["logs NOT user:bob",            "user != bob"],
    ["logs user:alice,carol",        "user in alice,carol"],
    ["logs NOT user:bob,dave",       "user not_in bob,dave"],
    ["logs port:443",                "port = 443"],
    ["logs NOT port:443",            "port != 443"],
    ["logs port:80-90",              "port between 80-90"],
    ["logs NOT port:80-90",          "port not_between 80-90"],
    ["logs proto:tcp",               "protocol = tcp"],
    ["logs NOT proto:udp",           "protocol != udp"],
    ["logs severity:high",           "severity = high"],
    ["logs NOT severity:low",        "severity != low"],
    ["logs level:error",             "level = error"],
    ["logs action:block",            "action = block"],
  ];
  for (const [q, expected] of cases) {
    ok(has(q, expected), `${q}  →  ${expected}  (got ${filtersOf(q).join(" AND ") || "none"})`);
  }
}

// ───────────────────────────────────────────────────────────────────────────
console.log("\n── 3. OR within a group, AND between groups ──");
{
  const q1 = "logs user:alice,carol NOT user:bob,dave";
  ok(has(q1, "user in alice,carol") && has(q1, "user not_in bob,dave"),
    `${q1}  →  ${filtersOf(q1).join(" AND ")}`);

  const q2 = "logs port:80,8080 NOT port:443";
  ok(has(q2, "port in_numeric 80,8080") && has(q2, "port != 443"),
    `${q2}  →  ${filtersOf(q2).join(" AND ")}`);

  // A positive range combined with a negative singleton — called out explicitly
  // in the remediation because ranges take a different merge path.
  const q3 = "logs port:80-90 NOT port:443";
  ok(has(q3, "port between 80-90") && has(q3, "port != 443"),
    `${q3}  →  ${filtersOf(q3).join(" AND ")}`);
}

// ───────────────────────────────────────────────────────────────────────────
console.log("\n── 4. The other families share the fix ──");
// severity, category and level were built the same way and were not part of the
// reported reproduction. Fixing only what was reported would leave three known
// instances of the same defect in place.
{
  const q1 = "logs severity:high NOT severity:low";
  ok(has(q1, "severity = high") && has(q1, "severity != low"),
    `${q1}  →  ${filtersOf(q1).join(" AND ")}`);

  const q2 = "logs level:error NOT level:info";
  ok(has(q2, "level = error") && has(q2, "level != info"),
    `${q2}  →  ${filtersOf(q2).join(" AND ")}`);

  // Category keeps partial-match semantics (cat:auth matches "authentication").
  const q3 = "logs category:malware NOT category:test";
  ok(has(q3, "category contains malware") && has(q3, "category not_contains test"),
    `${q3}  →  ${filtersOf(q3).join(" AND ")}`);
}

// ───────────────────────────────────────────────────────────────────────────
console.log("\n── 5. Aliases and case folding ──");
{
  ok(has("logs protocol:tcp NOT protocol:udp", "protocol = tcp"),
    "the `protocol:` alias behaves as `proto:`");
  ok(has("logs proto:tcp not proto:udp", "protocol != udp"),
    "a lower-case `not` negates the same way");
  ok(has("logs user:alice NOT user:bob", "user != bob") &&
     has("logs NOT user:bob user:alice", "user = alice"),
    "token order does not change the outcome");
}

console.log(`\nexql-shortcut-polarity: ${passed} passed, ${failed} failed`);
if (failed) process.exit(1);
console.log("A mixed shortcut query asks for what it says, and gets it.");
process.exit(0);
