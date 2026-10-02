/**
 * CC-02 / M-101-01 (Hotfix Bug Assessment, 2026-10-01, severity Medium,
 * evidence grade live-reproduced) — quoted message values were reinterpreted
 * as shortcuts.
 *
 * Every colon-keyed shortcut scan (applyShortcut() for the EXQL_SHORTCUT_SPECS
 * registry, plus the ad hoc ip:/level:/user:/category:/action:/score:/…
 * scans) ran against the FULL raw query text, with no concept of a span
 * already claimed by another field's quoted value. A query like
 *
 *     logs message:"source:evilhost"
 *
 * asked for exactly one predicate — message contains "source:evilhost" — and
 * got a SECOND, uninvited one: source = evilhost, because the source:
 * shortcut rescanned the literal text sitting inside message's own quotes.
 * The direction is a silent narrowing (fewer rows than the literal message
 * search alone would return), the opposite of HNA-001's "0 instead of 412",
 * but just as much a case of the compiled query not matching what the
 * analyst actually typed.
 *
 * THE FIX (server/exqlEngine.ts): every key:"value" / key:'value' token in
 * the raw query is located once (maskForeignQuotedSpans' span table). Each
 * shortcut scan then runs against a copy of the segment with every OTHER
 * key's quoted content blanked to spaces — its own quoted values (and
 * everything outside anyone's quotes) are untouched, so legitimate quoting
 * (`source:"Windows Security"`) still resolves exactly as before.
 *
 * This drives the real parser (parseExQLQuery, no mock) — no database
 * required, so it is reproducible and verifiable in any sandbox.
 *
 * Run: npx tsx tests/exql-quoted-literals-not-reinterpreted.test.ts
 */
process.env.DATABASE_URL ||= "postgres://unused:unused@127.0.0.1:1/unused";
process.env.SESSION_SECRET ||= "exql-quoted-literals-regression-gate-secret-32c";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: boolean, label: string) {
  if (cond) { passed++; console.log(`  ✓ ${label}`); }
  else { failed++; fails.push(label); console.log(`  ✗ FAIL: ${label}`); }
}

const { parseExQLQuery } = await import("../server/exqlEngine");

function filtersOf(query: string): { field: string; operator: string; value: string }[] {
  const parsed: any = parseExQLQuery(query);
  return (parsed.filters ?? []).map((f: any) => ({ field: f.field, operator: f.operator, value: f.value }));
}

console.log("=== CC-02: the six cited keys (source/level/user/ip/category/action), each hidden inside a message quote ===");
{
  const cases: { text: string; query: string }[] = [
    { text: "source:evilhost", query: `logs message:"source:evilhost"` },
    { text: "level:error", query: `logs message:"level:error"` },
    { text: "user:admin", query: `logs message:"user:admin"` },
    { text: "ip:10.0.0.1", query: `logs message:"ip:10.0.0.1"` },
    { text: "category:malware", query: `logs message:"category:malware"` },
    { text: "action:blocked", query: `logs message:"action:blocked"` },
  ];
  for (const { text, query } of cases) {
    const f = filtersOf(query);
    ok(f.length === 1, `message:"${text}" compiles to exactly one filter (got ${f.length}: ${JSON.stringify(f)})`);
    ok(f[0]?.field === "message" && f[0]?.operator === "contains" && f[0]?.value === text,
      `message:"${text}" → the one filter is message contains "${text}", full literal text`);
  }
}

console.log("\n=== also-vulnerable ad hoc scans not explicitly cited: net/port/proto/sev/score/since/before/tenant ===");
{
  const extra: { text: string; query: string }[] = [
    { text: "net:10.0.0.0/24", query: `logs message:"net:10.0.0.0/24"` },
    { text: "port:8080", query: `logs message:"port:8080"` },
    { text: "proto:tcp", query: `logs message:"proto:tcp"` },
    { text: "sev:critical", query: `logs message:"sev:critical"` },
    { text: "score:90", query: `logs message:"score:90"` },
  ];
  for (const { text, query } of extra) {
    const f = filtersOf(query);
    ok(f.length === 1 && f[0].field === "message" && f[0].value === text,
      `message:"${text}" → one message-contains filter, not an incidental ${text.split(":")[0]} filter`);
  }
}

console.log("\n=== legitimate quoting is unaffected: a shortcut's OWN quoted value still resolves ===");
{
  const f1 = filtersOf(`logs source:"Windows Security"`);
  ok(f1.length === 1 && f1[0].field === "source" && f1[0].operator === "contains" && f1[0].value === "Windows Security",
    'source:"Windows Security" still resolves to one source-contains filter');

  const f2 = filtersOf(`logs message:"brute force" user:alice`);
  ok(f2.some((f) => f.field === "user" && f.value === "alice"),
    'message:"brute force" user:alice — the TOP-LEVEL user: token (outside anyone\'s quotes) still resolves');
  ok(f2.some((f) => f.field === "message" && f.operator === "contains" && f.value === "brute force"),
    "…alongside the full, untruncated message filter");
  ok(f2.length === 2, `…and nothing else is emitted (got ${f2.length}: ${JSON.stringify(f2)})`);

  // A quoted value containing a DIFFERENT shortcut's syntax must not suppress
  // that shortcut when it also appears for real, outside the quotes.
  const f3 = filtersOf(`logs message:"source:evilhost" source:realhost`);
  ok(f3.some((f) => f.field === "source" && f.value === "realhost"),
    "a real, top-level source: token still resolves even when another source:-shaped string sits inside message's quotes");
  ok(f3.some((f) => f.field === "message" && f.value === "source:evilhost"),
    "…and the message filter keeps its full literal text");
  ok(f3.length === 2, `…exactly two filters, no incidental third (got ${f3.length}: ${JSON.stringify(f3)})`);
}

console.log("\n=== negation outside the quotes still works (polarity detection reads real offsets into the unmasked segment) ===");
{
  const f = filtersOf(`logs NOT user:bob message:"source:evilhost"`);
  ok(f.some((x) => x.field === "user" && x.operator === "!=" && x.value === "bob"),
    "NOT user:bob (outside any quotes) still negates correctly after masking");
  ok(f.some((x) => x.field === "message" && x.value === "source:evilhost"),
    "…alongside the untouched message filter");
}

console.log(`\n=== exql-quoted-literals-not-reinterpreted: ${passed} passed, ${failed} failed ===`);
if (failed) { console.log("FAILURES:\n - " + fails.join("\n - ")); process.exit(1); }
process.exit(0);
