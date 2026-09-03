/**
 * An exclusion must be able to see the value it excludes — V88-003 gate.
 *
 * Positive rule operators resolve a field through four tiers: first-class
 * column → curated ECS alias path → catalogued dotted normalized path →
 * rawPayload key → vendor labels. Negations resolved through NONE of them; they
 * read the flat top-level column alone. So an exclusion written against a
 * structured field saw nothing, concluded the value must be different, and
 * matched. Measured on a log carrying Windows event id 4625 only at its
 * normalized path:
 *
 *   eventId not_equals   4625  → true   (should be false)
 *   eventId not_contains 4625  → true   (should be false)
 *   eventId not_regex    4625  → true   (should be false)
 *
 * A suppression that cannot suppress is worse than no suppression: it produces
 * a permanent false-positive stream that looks like it was already ruled out,
 * and the analyst who wrote the exclusion has no reason to doubt it.
 *
 * WHY IT WAS WRITTEN THAT WAY, and what is preserved. The last resolution tier
 * is a residual key/value sweep of whatever the vendor line contained, so an
 * attacker who can get `user=...` into a log line can invent a key that was
 * never meant to fill that field. Letting that satisfy a negation would let log
 * CONTENT SUPPRESS AN ALERT — the one direction a detector must never move in.
 * That reasoning was right; the blanket refusal was too broad.
 *
 * THE FIX this gate pins: the split is by TIER, not by polarity. Columns and the
 * catalogued normalized tree — where the PARSER, not the line, decides which
 * path a value lands at — serve both polarities. rawPayload and labels stay
 * positive-only. Section 3 is the load-bearing half: it proves an attacker's
 * label still cannot suppress anything.
 *
 * No database required.
 *
 * Run: npx tsx tests/structured-negation-resolution.test.ts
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

const rtp: any = await import("../server/realtimePipeline");
const { compileRule, _evaluateRuleForTests } = rtp;

function entry(np: any, rp: any = {}): any {
  return {
    id: "probe", tenantId: "t-gate", source: "gate", level: "info",
    category: "gate", message: "logon failure", normalizedPayload: np, rawPayload: rp,
  };
}
function rule(field: string, operator: string, value: string): any {
  const c: any = { field, operator, value };
  if (operator === "not_regex" || operator === "regex") c.regex = new RegExp(value);
  return { id: "gate-rule", tenantId: "t-gate", conditions: [c] };
}
/** Both production matchers must agree — the compiled one fires the trigger and
 *  the interpreted one recounts the threshold window. */
function both(r: any, e: any): { compiled: boolean; interpreted: boolean; agree: boolean } {
  const compiled = compileRule(r)(e, {});
  const interpreted = _evaluateRuleForTests(e, r);
  return { compiled, interpreted, agree: compiled === interpreted };
}

const NEGATIONS = ["not_equals", "not_contains", "not_regex"] as const;

// ───────────────────────────────────────────────────────────────────────────
console.log("\n── 1. A structured value the rule excludes is SEEN ──");
// The reported case: the value exists only at the normalized path.
{
  const e = entry({ winlog: { event_id: "4625" }, event: { code: "4625" } });
  for (const op of NEGATIONS) {
    const r = both(rule("eventId", op, "4625"), e);
    ok(r.compiled === false && r.interpreted === false,
      `eventId ${op} 4625 does NOT match an event that IS 4625 (compiled=${r.compiled}, interpreted=${r.interpreted})`);
  }
}

// ───────────────────────────────────────────────────────────────────────────
console.log("\n── 2. …and a value it does NOT exclude still matches ──");
// Without this, a resolver that simply returned false for every negation would
// satisfy section 1 — and would silently disable every exclusion in the library.
{
  const e = entry({ winlog: { event_id: "4625" }, event: { code: "4625" } });
  for (const op of NEGATIONS) {
    const r = both(rule("eventId", op, "4624"), e);
    ok(r.compiled === true && r.interpreted === true,
      `eventId ${op} 4624 still matches an event that is 4625 (compiled=${r.compiled}, interpreted=${r.interpreted})`);
  }
  // Absence keeps its meaning: a log with no such field genuinely is not the
  // excluded value. Changing that would stop ~1,750 shipped rules whose
  // negations sit beside positive conditions that already scope them.
  const bare = entry({});
  ok(both(rule("eventId", "not_equals", "4625"), bare).compiled === true,
    "a log with no eventId at all still satisfies the exclusion (absence is not the excluded value)");
}

// ───────────────────────────────────────────────────────────────────────────
console.log("\n── 3. LOAD-BEARING: vendor-controlled content cannot suppress ──");
// The reason negations were narrow in the first place. An attacker who can put
// text into a log line must never be able to satisfy an exclusion and cancel
// the alert about themselves.
{
  const viaLabels = entry({ labels: { eventId: "4625", user: "root" } });
  const viaRaw = entry({}, { eventId: "4625", user: "root" });
  for (const [name, e] of [["labels", viaLabels], ["rawPayload", viaRaw]] as const) {
    for (const op of ["not_equals", "not_contains"] as const) {
      const r = both(rule("eventId", op, "4625"), e);
      ok(r.compiled === true && r.interpreted === true,
        `a ${name} value does NOT satisfy ${op} — it cannot suppress the alert (compiled=${r.compiled})`);
    }
  }
  // The positive direction still reads those tiers, which is what makes the
  // asymmetry deliberate rather than an oversight.
  ok(both(rule("eventId", "equals", "4625"), viaLabels).compiled === true,
    "…while a POSITIVE match still resolves through labels, as it always did");
}

// ───────────────────────────────────────────────────────────────────────────
console.log("\n── 4. Not just Windows aliases — the catalogued ECS tree ──");
// The alias table covers a handful of Windows spellings. The defect was in the
// shared resolver, so the fix has to hold for any catalogued dotted path.
{
  const cases: [string, any, string][] = [
    ["cloud.account.id", { cloud: { account: { id: "9911" } } }, "9911"],
    ["dns.question.name", { dns: { question: { name: "evil.test" } } }, "evil.test"],
    ["process.name", { process: { name: "mimikatz.exe" } }, "mimikatz.exe"],
    ["vulnerability.id", { vulnerability: { id: "CVE-2024-3094" } }, "CVE-2024-3094"],
  ];
  for (const [field, np, value] of cases) {
    const e = entry(np);
    const excluded = both(rule(field, "not_equals", value), e);
    const other = both(rule(field, "not_equals", `${value}-other`), e);
    ok(excluded.compiled === false && excluded.interpreted === false,
      `${field} not_equals its own value does not match`);
    ok(other.compiled === true && other.interpreted === true,
      `…and ${field} not_equals a different value still does`);
  }
}

// ───────────────────────────────────────────────────────────────────────────
console.log("\n── 5. The two matchers agree ──");
// A divergence here is the failure this repository has shipped twice: the rule
// matches once at trigger time, then counts zero survivors in the recount, so a
// threshold rule sits permanently below its threshold.
{
  const e = entry({ winlog: { event_id: "4625" } }, { eventId: "4625" });
  let disagreements = 0;
  for (const op of ["not_equals", "not_contains", "not_regex", "not_in", "not_contains_any", "not_exists"]) {
    for (const value of ["4625", "4624"]) {
      if (!both(rule("eventId", op, value), e).agree) disagreements++;
    }
  }
  ok(disagreements === 0, `compiled and interpreted agree on every negation form (${disagreements} disagreements)`);
}

console.log(`\nstructured-negation-resolution: ${passed} passed, ${failed} failed`);
if (failed) process.exit(1);
console.log("An exclusion sees what the parser resolved, and never what the vendor line invented.");
process.exit(0);
