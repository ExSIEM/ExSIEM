/**
 * The benchmark ratchets may not record a measurement that never happened.
 *
 * WHAT WENT WRONG. tools/bench-false-positives.ts takes an optional
 * events-per-template count as its first POSITIONAL argument and also takes
 * the `--update-baseline` flag, and it read the count off `process.argv[2]` by
 * position. So `--update-baseline` WAS the count: `parseInt("--update-baseline",
 * 10)` is NaN, `i < NaN` is false on the first test, the per-template loop ran
 * zero times, and the bench printed a 0.00% false-positive rate — the
 * empty-corpus answer, since with no events there is nothing for a rule to fire
 * on — and wrote it out. That is how 925e5f45 replaced a baseline of 5,900
 * clean events with `"cleanEvents": 0`, and every gate run afterwards compared
 * the library against a measurement of nothing.
 *
 * A zeroed baseline is worse than no baseline: `existsSync` is satisfied, the
 * ratchet prints its comparison, and the run goes green because 0.00% is not
 * above 0% — a gate that cannot fail.
 *
 * WHAT IS CHECKED HERE.
 *   1. The argument parsing, by running the tool: a flag is never read as the
 *      count, a non-numeric count is refused, and a second positional is
 *      refused. All three exit before the tool reaches a database, so this
 *      section needs no infrastructure.
 *   2. Every committed benchmark baseline records a measurement that HAPPENED:
 *      a positive denominator, and a headline number that recomputes from the
 *      counts beside it. A baseline of zeros, or one hand-edited so its parts
 *      no longer agree, fails here rather than passing quietly for a month.
 *
 * NOT checked here: the refusal branches inside each bench's write path (a
 * zero-event `--update-baseline`, a coverage drop in the multiplicity bench)
 * run after the rule library is loaded from a live database, which this file
 * deliberately does not require. They were exercised against a live instance
 * when they were written.
 *
 * Run: npx tsx tests/bench-baseline-guards.test.ts
 *
 * #StumpIndustriesLLC;)
 */
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const FP_BENCH = join(ROOT, "tools", "bench-false-positives.ts");
const TSX = join(ROOT, "node_modules", "tsx", "dist", "cli.mjs");

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}
const readJson = (p: string): Record<string, unknown> =>
  JSON.parse(readFileSync(join(ROOT, "tests", "fixtures", p), "utf8"));
const num = (o: Record<string, unknown>, k: string): number =>
  typeof o[k] === "number" ? (o[k] as number) : NaN;

console.log("\n=== 1. the false-positive bench never reads a flag as its event count ===");
{
  // Every case below is refused before the bench opens anything, so none of
  // them can run the benchmark or touch the committed baseline.
  const bench = (...args: string[]) =>
    spawnSync(process.execPath, [TSX, FP_BENCH, ...args], { cwd: ROOT, encoding: "utf8", timeout: 120_000 });

  const flagThenBad = bench("--update-baseline", "nope");
  const ftbOut = flagThenBad.stdout + flagThenBad.stderr;
  ok(flagThenBad.status === 2, `--update-baseline nope → exit 2 (got ${flagThenBad.status})`);
  ok(/"nope"/.test(ftbOut), "…naming the argument it could not read as a count, not the flag");
  ok(!/"--update-baseline"/.test(ftbOut), "…and not mistaking the flag for the count");

  const bad = bench("notanumber");
  ok(bad.status === 2, `a non-numeric count → exit 2 rather than NaN events (got ${bad.status})`);

  const zero = bench("0");
  ok(zero.status === 2, `an explicit 0 events per template → exit 2 (got ${zero.status})`);

  const two = bench("100", "200");
  const twoOut = two.stdout + two.stderr;
  ok(two.status === 2, `two positional arguments → exit 2 (got ${two.status})`);
  ok(/at most one argument/.test(twoOut), "…saying only one is taken");
}

console.log("\n=== 2. every committed benchmark baseline measured something ===");
{
  const fp = readJson("false-positive-baseline.json");
  const clean = num(fp, "cleanEvents");
  const fps = num(fp, "cleanFpEvents");
  ok(Number.isInteger(clean) && clean > 0, `false-positive-baseline.json: cleanEvents is a positive count (${clean})`);
  ok(Number.isInteger(fps) && fps >= 0 && fps <= clean, `…cleanFpEvents is between 0 and that (${fps})`);
  // The headline rate has to recompute from the two counts beside it. A
  // hand-edited number, or a rate carried over from a different run, fails.
  const rate = clean > 0 ? Number(((fps / clean) * 100).toFixed(2)) : NaN;
  ok(num(fp, "falsePositiveRatePct") === rate,
    `…and falsePositiveRatePct is exactly ${fps}/${clean} = ${rate}% (recorded ${num(fp, "falsePositiveRatePct")})`);
  ok(Array.isArray(fp.noisyRules), "…noisyRules is a list");

  const mult = readJson("alert-multiplicity-baseline.json");
  const detected = num(mult, "detected");
  const alerts = num(mult, "alertsTotal");
  ok(Number.isInteger(detected) && detected > 0, `alert-multiplicity-baseline.json: detected is a positive count (${detected})`);
  ok(Number.isInteger(alerts) && alerts >= detected, `…alertsTotal is at least that (${alerts})`);
  const mean = detected > 0 ? Number((alerts / detected).toFixed(2)) : NaN;
  ok(num(mult, "meanAlertsPerEvent") === mean,
    `…and meanAlertsPerEvent is exactly ${alerts}/${detected} = ${mean} (recorded ${num(mult, "meanAlertsPerEvent")})`);
  ok(num(mult, "maxAlertsOnOneEvent") >= 1, `…worst case is at least one alert (${num(mult, "maxAlertsOnOneEvent")})`);

  const thr = readJson("threshold-fp-baseline.json");
  ok(num(thr, "thresholdRules") > 0, `threshold-fp-baseline.json: the run saw threshold rules (${num(thr, "thresholdRules")})`);
  ok(num(thr, "exercisedRules") > 0, `…and exercised some of them (${num(thr, "exercisedRules")})`);
  ok(num(thr, "eventsPerHour") > 0 && num(thr, "windowHours") > 0,
    `…at a real rate (${num(thr, "eventsPerHour")}/h over ${num(thr, "windowHours")}h)`);
  ok(num(thr, "firedRules") === (Array.isArray(thr.rules) ? (thr.rules as unknown[]).length : -1),
    `…and firedRules matches the list of names beside it (${num(thr, "firedRules")})`);
}

console.log(`\n${failed === 0 ? "✅" : "❌"} bench-baseline-guards: ${passed} passed, ${failed} failed`);
if (failed > 0) { for (const f of failures) console.log(`   - ${f}`); process.exit(1); }
