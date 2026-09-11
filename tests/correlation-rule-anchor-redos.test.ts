/**
 * Shipped correlation rules must stay cheap on input built from THEIR OWN anchors.
 *
 * `tests/correlation-regex-execution-budget.test.ts` already pins that a regex is
 * MEASURED before reaching the ingest hot path, and that the one known 22-second
 * pattern is rejected. This gate covers the hole that sat underneath it.
 *
 * The probe's battery was six homogeneous fills — "a".repeat(n), "0".repeat(n),
 * "/".repeat(n), a couple of fixed mixes. None of them contains a rule's literal
 * anchors, so against a MULTI-ANCHOR greedy pattern (`a.*b.*c`, the shape the
 * shape gate deliberately permits and leaves to the probe) the engine fails at the
 * first literal and returns immediately, measuring ~0 ms. The probe was therefore
 * blind to the exact class it existed to catch. The one pathological rule it did
 * catch was caught by luck: `[0-9]+.*ports.*scanned.*version` begins with `[0-9]+`,
 * which the "0".repeat fill happens to satisfy.
 *
 * Measured with anchors present, 53 shipped conditions ran over the engine's own
 * 25 ms budget, the worst at 6.8 SECONDS — inside the 4 KB cap that ingest applies,
 * so reachable by any log source that can put a long path, URL or user-agent into a
 * line. A single 3.6 KB SMB open of a deep path froze one rule for 10 seconds.
 *
 * Two things had to change together, and this file pins both:
 *   - the rules, so their gaps are bounded (each at the TIGHTEST bound that loses
 *     nothing on the corpus — see the ratchets below), and
 *   - the probe, which now also builds inputs from the pattern's own literals.
 *
 * Fixing only the probe would have traded a stall for a blackout: an over-budget
 * regex compiles to `undefined` and `rx?.test() ?? false` means the rule never
 * fires. Assertion 4 is what keeps that trade honest.
 *
 * Usage: npx tsx tests/correlation-rule-anchor-redos.test.ts
 */
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@localhost:5432/t";
process.env.FIELD_ENCRYPTION_KEY = process.env.FIELD_ENCRYPTION_KEY || "0".repeat(64);
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-16-chars";

const { OUT_OF_BOX_RULES } = await import("../server/outOfBoxRules");
const { withinExecutionBudget, _compileRuleRegexForTests, REDOS_PROBE_BUDGET_MS } =
  await import("../server/realtimePipeline");

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; }
  else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

// The cap realtimePipeline applies before running a rule regex (`s.slice(0, 4096)`
// at every regex/not_regex site). Measuring at anything shorter would understate
// what ingest actually hands the engine.
const MATCH_CAP = 4096;

function compile(v: string): RegExp | null {
  const body = v.startsWith("(?i)") ? v.slice(4) : v;
  try { return new RegExp(body, v.startsWith("(?i)") ? "i" : ""); } catch { return null; }
}

/**
 * Input built from the pattern's OWN literal runs, repeated to the match cap.
 * This is what makes `a.*b.*c` backtrack: every gap has many viable split points
 * and the ordering is never quite satisfiable, so the engine walks the product of
 * them. Digits and runs under three characters are excluded, which also tends to
 * leave a numeric anchor (`14`, `4663`, `7045`) unsatisfied so the search runs to
 * exhaustion instead of matching early and returning fast.
 */
function anchorInputs(v: string): string[] {
  const lits = [...new Set((v.match(/[A-Za-z]{3,}/g) ?? []).map((w) => w.toLowerCase()))].slice(0, 8);
  if (lits.length < 2) return [];
  return ["/", " ", ".", "-"].map((sep) => {
    const unit = lits.join(sep) + sep;
    return unit.repeat(Math.ceil(MATCH_CAP / unit.length)).slice(0, MATCH_CAP);
  });
}

function worstMs(re: RegExp, inputs: string[], abortMs = 1500): number {
  let worst = 0;
  for (const input of inputs) {
    const t0 = process.hrtime.bigint();
    try { re.test(input); } catch { /* engine error is a correctness issue, not a timing one */ }
    const ms = Number(process.hrtime.bigint() - t0) / 1e6;
    if (ms > worst) worst = ms;
    if (worst > abortMs) break;   // already catastrophic; don't burn the CI clock
  }
  return worst;
}

console.log("\ncorrelation-rule anchor ReDoS\n");

// ── 1 + 2. The shipped library, measured against its own anchors ──────────────
//
// Ceilings, not equalities: these are wall-clock measurements and CI hardware
// varies. They are set far below the defect (6778 ms worst / 24.4 s total) and
// far above what the library now costs (16.5 ms worst / 0.46 s total), so load
// noise cannot trip them and a returning pattern cannot hide under them.
const PER_CONDITION_CEILING_MS = 300;
const LIBRARY_TOTAL_CEILING_MS = 4000;

let total = 0, measured = 0, worstMsSeen = 0, worstRule = "";
const overBudget: string[] = [];
for (const rule of OUT_OF_BOX_RULES) {
  for (const cond of (rule.conditions ?? []) as Array<{ operator?: string; value?: unknown }>) {
    if (cond.operator !== "regex" && cond.operator !== "not_regex") continue;
    const v = String(cond.value ?? "");
    const inputs = anchorInputs(v);
    if (!inputs.length) continue;
    const re = compile(v);
    if (!re) continue;
    const ms = worstMs(re, inputs);
    measured++; total += ms;
    if (ms > worstMsSeen) { worstMsSeen = ms; worstRule = rule.name; }
    if (ms > PER_CONDITION_CEILING_MS) overBudget.push(`${rule.name} (${ms.toFixed(0)}ms)`);
  }
}
console.log(`  measured ${measured} regex conditions at the ${MATCH_CAP}-char match cap`);
console.log(`  worst single: ${worstMsSeen.toFixed(1)}ms (${worstRule})`);
console.log(`  library total: ${(total / 1000).toFixed(2)}s`);

ok(overBudget.length === 0,
  `1: no shipped condition exceeds ${PER_CONDITION_CEILING_MS}ms on its own anchors — ` +
  `each one that does freezes the synchronous ingest loop for every tenant ` +
  `(over: ${overBudget.slice(0, 6).join(", ")})`);
ok(total <= LIBRARY_TOTAL_CEILING_MS,
  `2: one crafted log line costs the whole library ${(total / 1000).toFixed(2)}s <= ` +
  `${LIBRARY_TOTAL_CEILING_MS / 1000}s (was 24.4s before the gaps were bounded)`);

// ── 3. The probe sees this class at all ──────────────────────────────────────
//
// The pre-fix spelling of a shipped rule, kept verbatim. Assertion 3a is the one
// that makes the probe change load-bearing rather than decoration: the STATIC
// battery alone measures this pattern at roughly nothing, so a probe built only
// from those fills passes it. 3b is the probe as it now stands.
const PRE_FIX_PATTERN =
  "(?i)(SSL.*certificate.*expire.*14.*days|TLS.*cert.*expiry.*critical.*soon|" +
  "certificate.*expiration.*warning.*14|PKI.*cert.*renewal.*overdue|SSL.*cert.*expire.*production)";
const preFixRe = compile(PRE_FIX_PATTERN)!;

const STATIC_FILLS = [
  (n: number) => "0".repeat(n),
  (n: number) => "a".repeat(n),
  (n: number) => " ".repeat(n),
  (n: number) => "/".repeat(n),
  (n: number) => ("0a. /".repeat(n)).slice(0, n),
  (n: number) => ("A1_-".repeat(n)).slice(0, n),
];
const staticOnly = [16, 24, 32, 48, 64, 128, 256, 512, 1024, 2048]
  .flatMap((n) => STATIC_FILLS.map((f) => f(n)));

const staticMs = worstMs(preFixRe, staticOnly);
const anchorMs = worstMs(preFixRe, anchorInputs(PRE_FIX_PATTERN));
console.log(`  pre-fix pattern: ${staticMs.toFixed(2)}ms on static fills, ${anchorMs.toFixed(0)}ms on its own anchors`);

ok(staticMs < REDOS_PROBE_BUDGET_MS,
  `3a: the static fills alone measure the pre-fix pattern at ${staticMs.toFixed(2)}ms, under the ` +
  `${REDOS_PROBE_BUDGET_MS}ms budget — this is WHY the probe needed literal-derived input, and if ` +
  `this ever fails the rest of assertion 3 proves nothing`);
ok(anchorMs > REDOS_PROBE_BUDGET_MS * 10,
  `3b: the same pattern costs ${anchorMs.toFixed(0)}ms once its anchors are present ` +
  `(that gap is the whole defect)`);
ok(withinExecutionBudget(compile(PRE_FIX_PATTERN)!, PRE_FIX_PATTERN) === false,
  `3c: the probe now REJECTS the pre-fix pattern, so this class cannot ship again`);

// ── 4. …without taking the library down with it ──────────────────────────────
//
// A regex the gate refuses compiles to undefined, and `rx?.test() ?? false` makes
// the condition unmatchable while the rule still stores and lists as enabled —
// the silent detection blackout that made the strict gate unusable here. A
// stricter probe is only safe if the shipped library clears it.
const refused: string[] = [];
for (const rule of OUT_OF_BOX_RULES) {
  for (const cond of (rule.conditions ?? []) as Array<{ operator?: string; value?: unknown }>) {
    if (cond.operator !== "regex" && cond.operator !== "not_regex") continue;
    if (!_compileRuleRegexForTests(String(cond.value ?? ""))) refused.push(rule.name);
  }
}
ok(refused.length === 0,
  `4: the stricter probe refuses NO shipped condition — each refusal is a rule that ` +
  `lists as enabled and can never fire (refused: ${refused.slice(0, 6).join(", ")})`);

// There is deliberately NO structural ratchet here — no "count the chained `.*`".
// It was written, measured, and dropped: 482 of the 1,373 conditions carry three
// or more chained unbounded dot-quantifiers in a single alternation branch, while
// only 53 were ever measurably slow. The shape is a bad predictor of the cost, so
// a ceiling on it would fail on 429 harmless rules and still say nothing about the
// one that matters. Assertions 1 and 2 read the real thing instead.

console.log(`\n${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFailures:"); fails.forEach((f) => console.log(`  - ${f}`)); process.exit(1); }
console.log("\n✅ shipped rules stay cheap on their own anchors, and the probe can see when they do not");
