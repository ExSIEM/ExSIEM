/**
 * Does every shipped rule actually COMPILE?
 *
 * A detection rule that fails to compile does not error, does not warn, and does
 * not show up as disabled. The engine builds its condition, the regex constructor
 * or the ReDoS shape gate says no, the condition ends up with no compiled matcher,
 * and the rule sits in the console looking healthy and matching nothing. It is the
 * worst failure mode a SIEM has: the customer believes they are covered.
 *
 * Three ways in, all of them observed in this library:
 *
 *   1. THE SHAPE GATE, for a reason that is not obvious from the pattern.
 *      `\d{1,3}(?:\.\d{1,3}){3}` — the textbook way to write an IPv4 address —
 *      is rejected inside an alternation. Not because of the nesting: the gate's
 *      "alternation group followed by a quantifier" check is a TEXTUAL heuristic
 *      that scans from `(` to the FIRST `)`. The inner group's closing `){3}` is
 *      that first `)`, so the whole outer alternation reads as quantified. Writing
 *      the same thing flat (`\d[\d.]{6,14}`) has no `){` in it and passes. The
 *      gate is conservative on purpose and must not be loosened to accommodate a
 *      rule — the rule gets rewritten.
 *
 *   2. THE 500-CHARACTER CAP. Joining alternatives with `|` is the natural way to
 *      broaden a rule, and it is easy to cross the cap by one alternative. The
 *      rule that was broadened is then narrower than before — it matches nothing.
 *
 *   3. AN INVALID PATTERN. An unbalanced group or a bad escape.
 *
 * This gate reads the library the way the seeder does — through resolveRuleLibrary,
 * so merged and generated-variant rules are covered too, which matters because a
 * MERGE is where the cap is most likely to be crossed: each input pattern is fine
 * and their union is not.
 *
 * Usage: npx tsx tests/shipped-rules-compile.test.ts
 */
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@localhost:5432/t";
process.env.FIELD_ENCRYPTION_KEY = process.env.FIELD_ENCRYPTION_KEY || "0".repeat(64);
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-16-chars-long";

const { isSafeRegexShape } = await import("../server/customParserEngine");
const { OUT_OF_BOX_RULES, resolveRuleLibrary } = await import("../server/outOfBoxRules");

let passed = 0;
const failures: string[] = [];
const ok = (cond: boolean, msg: string) => { if (cond) passed++; else failures.push(msg); };

// The seeder's view: duplicates resolved, unions computed, variants named. A raw
// read of OUT_OF_BOX_RULES would miss the merged patterns entirely.
const RESOLVED = resolveRuleLibrary(OUT_OF_BOX_RULES as any, isSafeRegexShape);

// The engine strips a leading inline-flag group before compiling, exactly as
// safeRegex does; checking the raw string would mis-measure length by 4.
const strip = (p: string) => p.replace(/^\(\?[imsx]+\)/i, "");

let regexConditions = 0;
for (const rule of RESOLVED as any[]) {
  for (const c of rule.conditions ?? []) {
    if (c.operator !== "regex" || typeof c.value !== "string") continue;
    regexConditions++;
    const body = strip(c.value);

    ok(isSafeRegexShape(body),
      `"${rule.name}" has a regex the shape gate REJECTS — it ships enabled and dead. ` +
      `len=${body.length}${body.length > 500 ? " (over the 500-char cap)" : " (nested quantifier)"}: ` +
      `${body.slice(0, 120)}`);

    let compiles = true;
    try { new RegExp(body, "i"); } catch { compiles = false; }
    ok(compiles, `"${rule.name}" has a regex JavaScript cannot compile: ${body.slice(0, 120)}`);
  }
}

// A guard on the guard. If resolveRuleLibrary ever returns an empty array, or the
// conditions stop being regex-shaped, every assertion above vacuously passes and
// this file reports success while checking nothing.
ok(RESOLVED.length > 1000, `expected the resolved library to hold >1000 rules, got ${RESOLVED.length}`);
ok(regexConditions > 1000, `expected >1000 regex conditions to check, got ${regexConditions}`);

// Positive controls: the EXACT pair that was found shipping dead, in full. Not a
// reduced snippet — the first attempt at these controls used one, and both failed,
// because the rejection depends on the surrounding alternation. A minimised
// "equivalent" would have made this file pass while guarding nothing.
const _DEAD = "(tor[^\\n]{0,20}exit[^\\n]{0,20}node|torbrowser|torproject\\.org|\\btor2web\\b|" +
  "(?:\\d{1,3}(?:\\.\\d{1,3}){3}[:\\/]|:|->|\\b(?:d(?:e?st)?_?port|port|dpt)\\s*[=: ]\\s*)(?:9001|9050|9150)\\b)";
const _LIVE = _DEAD.replace("\\d{1,3}(?:\\.\\d{1,3}){3}", "\\d[\\d.]{6,14}");
ok(!isSafeRegexShape(_DEAD),
  "positive control: the `){3}` IPv4 form must still be REJECTED — if this passes, the gate " +
  "was loosened and the whole class this file guards became invisible again");
ok(isSafeRegexShape(_LIVE),
  "positive control: the flattened IPv4 form must still be ACCEPTED — if this fails, the gate " +
  "tightened and the shipped Tor rule is dead right now");

console.log("═══════════════════════════════════════════════════");
console.log(`  Shipped rules compile: ${passed} passed, ${failures.length} failed`);
console.log(`  (${RESOLVED.length} resolved rules, ${regexConditions} regex conditions)`);
console.log("═══════════════════════════════════════════════════");
if (failures.length) {
  for (const f of failures) console.error(`  ✗ ${f}`);
  console.error("\n❌ At least one shipped rule cannot compile. It is enabled in the console and matches nothing.");
  process.exit(1);
}
console.log("\n✅ Every shipped rule regex compiles and passes the runtime shape gate");
