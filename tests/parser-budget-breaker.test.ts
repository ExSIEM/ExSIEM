/**
 * D-13 — parser evaluation cost is bounded per source.
 *
 * A JS worker cannot interrupt a synchronous parse, so the only honest ceiling
 * is: measure every evaluation, and when a source's lines keep exceeding the
 * budget, stop sending that source through the 4,000-parser chain for a
 * cooldown. This gate drives the breaker through its test hooks — no genuinely
 * slow line is needed to prove the mechanism — and separately reports the
 * slowest evaluation it can provoke with adversarial input, as information.
 *
 * Usage: npx tsx tests/parser-budget-breaker.test.ts
 */
import {
  parseLogLine, parseBudgetStats,
  _recordParseCostForTest, _parseBreakerOpenForTest, _resetParseBudgetForTest, _PARSE_BUDGET_FOR_TEST as B,
} from "../server/logParsers";

let passed = 0, failed = 0; const fails: string[] = [];
const ok = (c: any, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; fails.push(m); console.log(`  ✗ FAIL: ${m}`); } };

const line = "Sep 16 12:00:00 host1 sshd[123]: Accepted publickey for root from 10.0.0.1 port 22 ssh2";
// sourceKey is `${tenantId}<NUL>${source}` — the same shape logGate builds.
const NUL = String.fromCharCode(0);
const KEY = "tenant-a" + NUL + "noisy-source";
const OTHER = "tenant-a" + NUL + "quiet-source";

console.log("\n-- the breaker opens only after repeated over-budget evaluations --");
{
  _resetParseBudgetForTest();
  const t0 = 1_000_000;
  _recordParseCostForTest(KEY, B.budgetMs + 1, t0);
  _recordParseCostForTest(KEY, B.budgetMs + 1, t0 + 10);
  ok(!_parseBreakerOpenForTest(KEY, t0 + 20), `${B.trips - 1} slow evaluations do not open it (one slow line is not a pathological source)`);
  _recordParseCostForTest(KEY, B.budgetMs + 1, t0 + 20);
  ok(_parseBreakerOpenForTest(KEY, t0 + 30), `the ${B.trips}rd opens it`);
  ok(parseBudgetStats.breakerOpens === 1 && parseBudgetStats.overBudget === 3, `stats: overBudget=3, breakerOpens=1 (got ${parseBudgetStats.overBudget}/${parseBudgetStats.breakerOpens})`);
  ok(!_parseBreakerOpenForTest(OTHER, t0 + 30), "a different source on the same tenant is unaffected");
  _resetParseBudgetForTest();
  _recordParseCostForTest(KEY, B.budgetMs, t0);
  _recordParseCostForTest(KEY, B.budgetMs, t0 + 1);
  _recordParseCostForTest(KEY, B.budgetMs, t0 + 2);
  ok(!_parseBreakerOpenForTest(KEY, t0 + 3) && parseBudgetStats.overBudget === 0, "an evaluation AT the budget is not over it — the budget is a ceiling, not a target");
}

console.log("\n-- slow evaluations must be close together --");
{
  _resetParseBudgetForTest();
  const t0 = 2_000_000;
  _recordParseCostForTest(KEY, B.budgetMs + 1, t0);
  _recordParseCostForTest(KEY, B.budgetMs + 1, t0 + B.windowMs + 1);   // the first has aged out
  _recordParseCostForTest(KEY, B.budgetMs + 1, t0 + B.windowMs + 2);
  ok(!_parseBreakerOpenForTest(KEY, t0 + B.windowMs + 3), `three slow evaluations spread beyond the ${B.windowMs / 1000}s window do not trip it`);
}

console.log("\n-- a tripped source is short-circuited to the raw path, then recovers --");
{
  _resetParseBudgetForTest();
  const t0 = Date.now();
  for (let i = 0; i < B.trips; i++) _recordParseCostForTest(KEY, B.budgetMs + 1, t0);
  ok(_parseBreakerOpenForTest(KEY), "precondition: open");
  const r = parseLogLine(line, "tenant-a", KEY);
  ok(r.parserUsed === "raw-budget-breaker" && r.category === "raw" && r.message === line,
    `parseLogLine for that source returns the raw shape without entering the parser chain (parserUsed=${r.parserUsed})`);
  ok(r.sourceIp === "10.0.0.1" && r.level === "info", "...the linear fallback still lifts an IP and a level from the line");
  ok(parseBudgetStats.shortCircuited === 1, "stats: shortCircuited counts it");
  const q = parseLogLine(line, "tenant-a", OTHER);
  ok(q.parserUsed !== "raw-budget-breaker" && q.parserUsed !== "raw", `the quiet source still gets a real parser (parserUsed=${q.parserUsed})`);
  ok(!_parseBreakerOpenForTest(KEY, t0 + B.cooldownMs + 1), `after the ${B.cooldownMs / 1000}s cooldown the source is parsed normally again`);
  ok(parseBudgetStats.evaluations >= 1, `stats: normal evaluations are counted (got ${parseBudgetStats.evaluations})`);
}

console.log("\n-- no source key: nothing to trip, nothing short-circuited --");
{
  _resetParseBudgetForTest();
  for (let i = 0; i < B.trips + 1; i++) _recordParseCostForTest(undefined as any, B.budgetMs + 1);
  const r = parseLogLine(line);
  ok(r.parserUsed !== "raw-budget-breaker" && parseBudgetStats.breakerOpens === 0, "a keyless evaluation is measured but can never open a breaker (nothing to attribute the cost to)");
}

console.log("\n-- information, not assertion: slowest adversarial evaluation --");
{
  _resetParseBudgetForTest();
  const adversarial = [
    "a".repeat(60_000),
    ("key=value ").repeat(6_000),
    "{" + "\"a\":{".repeat(2_000) + "1" + "}".repeat(2_000) + "}",
    "<" + "x".repeat(30_000) + ">",
    ("10.0.0.1 ").repeat(5_000),
    "CEF:0|" + "|".repeat(20_000),
  ];
  let slowest = 0, which = "";
  for (const l of adversarial) { const t0 = performance.now(); parseLogLine(l, "t", "t" + NUL + "adv"); const dt = performance.now() - t0; if (dt > slowest) { slowest = dt; which = l.slice(0, 24) + "..."; } }
  console.log(`  i slowest of ${adversarial.length} adversarial lines: ${slowest.toFixed(1)} ms (${JSON.stringify(which)}); budget is ${B.budgetMs} ms`);
  ok(slowest < 2_000, `no adversarial line pins the worker for seconds (slowest ${slowest.toFixed(0)} ms)`);
}

console.log(`\n${"=".repeat(58)}`);
console.log(`  Parser budget breaker: ${passed} passed, ${failed} failed`);
console.log(`${"=".repeat(58)}`);
if (failed) { console.log("\nFailures:"); for (const f of fails) console.log(`  - ${f}`); }
process.exit(failed ? 1 : 0);
