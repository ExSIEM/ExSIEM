/** ExSIEM — release regression test. */
/**
 * No shipped rule's regex sits near the execution budget.
 *
 * WHY. A rule whose regex exceeds the regex safety budget is switched off at
 * load. The budget is MEASURED (CPU time over an adversarial battery, best of
 * three passes), so a pattern close to the line passes on one machine or one
 * load and fails on the next — and a rule that is switched off raises nothing.
 * That happened to a draft during a rule rewrite: one alternative prepended to
 * a shipped pattern (`LD_PRELOAD=[^\s]{0,80}(/tmp/|…)`) took the pattern from 0%
 * of the literal-battery budget to somewhere between 82% and 263% (two runs on
 * one machine), and the engine accepted it on one load and refused it on the
 * next. It was caught by chance, before it shipped.
 *
 * The shipped library is nowhere near that: measured across all ~1,400 shipped
 * patterns, the most expensive one costs 8% of either budget. This gate keeps
 * it there. The existing budget tests ask whether a pattern is OVER the line;
 * none asked how close the library sits to it.
 *
 * WHAT THIS PINS. Every regex in a shipped rule costs under 30% of each
 * battery's budget (best of three passes) — more than three times the present
 * worst case, to leave room for a slower machine. And the measure is shown to
 * discriminate: the draft pattern above measures over that ceiling.
 *
 * Run: npx tsx tests/shipped-rule-regexes-keep-budget-headroom.test.ts
 */
process.env.DATABASE_URL ||= "postgresql://t:t@localhost:5432/t";
process.env.FIELD_ENCRYPTION_KEY ||= "0".repeat(64);
process.env.SESSION_SECRET ||= "test-session-secret-at-least-16-chars";

import { readdirSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const { REDOS_PROBE_INPUTS, REDOS_PROBE_BUDGET_MS, REDOS_LITERAL_BUDGET_MS, literalDerivedInputs } =
  await import("../server/realtimePipeline");

let passed = 0, failed = 0;
function ok(cond: unknown, msg: string) { if (cond) { passed++; console.log("  ✓ " + msg); } else { failed++; console.log("  ✗ " + msg); } }

const CEILING = 0.30;

/** CPU milliseconds for one pass over `inputs`; the best of three, as the engine judges it. */
function cost(re: RegExp, inputs: readonly string[]): number {
  let best = Infinity;
  for (let pass = 0; pass < 3; pass++) {
    let total = 0;
    for (const input of inputs) {
      const c0 = process.cpuUsage();
      try { re.test(input); } catch { /* an engine error is not a timing result */ }
      const c = process.cpuUsage(c0);
      total += (c.user + c.system) / 1000;
    }
    best = Math.min(best, total);
  }
  return best;
}
function share(body: string): { stat: number; lit: number } | null {
  let re: RegExp;
  try { re = new RegExp(body, "i"); } catch { return null; }
  return {
    stat: cost(re, REDOS_PROBE_INPUTS) / REDOS_PROBE_BUDGET_MS,
    lit: cost(re, literalDerivedInputs(body)) / REDOS_LITERAL_BUDGET_MS,
  };
}

// The shipped patterns, read from the rule sources the way the budget gate reads them.
const VALUE_RE = [
  /operator:\s*["']regex["']\s*,\s*value:\s*"((?:[^"\\]|\\.)*)"/g,
  /value:\s*"((?:[^"\\]|\\.)*)"\s*,\s*operator:\s*["']regex["']/g,
];
const seen = new Set<string>();
for (const dir of ["server", "server/rules"]) {
  for (const f of readdirSync(join(ROOT, dir)).filter((n) => n.endsWith(".ts"))) {
    const src = readFileSync(join(ROOT, dir, f), "utf8");
    for (const rx of VALUE_RE) {
      rx.lastIndex = 0;
      let m: RegExpExecArray | null;
      while ((m = rx.exec(src))) seen.add(m[1].replace(/\\"/g, '"').replace(/\\\\/g, "\\"));
    }
  }
}
const patterns = [...seen];
ok(patterns.length > 1000, `the shipped rule patterns were found  [${patterns.length}]`);

const measured = patterns.map((v) => ({ v, s: share(v.replace(/^\(\?[imsx]+\)/i, "")) })).filter((r) => r.s);
const worst = measured.reduce((a, r) => Math.max(a, r.s!.stat, r.s!.lit), 0);
const near = measured.filter((r) => Math.max(r.s!.stat, r.s!.lit) > CEILING)
  .sort((a, b) => Math.max(b.s!.stat, b.s!.lit) - Math.max(a.s!.stat, a.s!.lit));
ok(near.length === 0,
  `no shipped rule regex costs more than ${CEILING * 100}% of either budget  [worst ${(worst * 100).toFixed(0)}%` +
  (near.length ? `; ${near.length} over: ${near.slice(0, 3).map((r) => `${(Math.max(r.s!.stat, r.s!.lit) * 100).toFixed(0)}% ${r.v.slice(0, 70)}`).join(" | ")}` : "") + "]");

// The measure can tell a pattern near the line from one far from it.
const draft = share(String.raw`(LD_PRELOAD=[^\s]{0,80}(/tmp/|/dev/shm/|/var/tmp/)|env.*variable.*code.*inject|PATH.*hijack.*malicious.*binary|LD_PRELOAD.*malicious.*lib|PYTHONPATH.*inject.*malicious|env.*injection.*exec)`)!;
ok(Math.max(draft.stat, draft.lit) > CEILING,
  `the draft that the engine accepted and then refused measures over the ceiling  [${(Math.max(draft.stat, draft.lit) * 100).toFixed(0)}%]`);
const shippedNow = share(String.raw`LD_PRELOAD=(/tmp/|/dev/shm/|/var/tmp/)`)!;
ok(Math.max(shippedNow.stat, shippedNow.lit) < 0.05,
  `…and the pattern that shipped in its place is far under it  [${(Math.max(shippedNow.stat, shippedNow.lit) * 100).toFixed(0)}%]`);

// Headroom is one of the two things the engine checks. The other is the SHAPE
// of the pattern, and a pattern it refuses on shape costs nothing to run — so
// the measure above passes it — while the rule is switched off at load. Three
// drafts in one tranche went that way (an optional group ahead of an
// alternation, as in `ngrok(?:\.exe)? (?:tcp|http)`); the ledger reported them
// DEAD. This asks the engine's own gate about every pattern that ships.
const { safeRegex } = await import("../server/realtimePipeline");
const refused = patterns.filter((v) => safeRegex(v) === undefined);
ok(refused.length === 0,
  `the engine's own gate accepts every shipped rule regex  [${refused.length} refused` +
  (refused.length ? `: ${refused.slice(0, 3).map((v) => v.slice(-70)).join(" | ")}` : "") + "]");
ok(safeRegex(String.raw`(?i)(ngrok.*tunnel.*corp|cmd=[^\n]{0,60}\bngrok(?:\.exe)? (?:tcp|http|tls|start)\b)`) === undefined,
  "…and it does refuse the draft that was switched off");

console.log(`\n  shipped-rule-regexes-keep-budget-headroom: ${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
