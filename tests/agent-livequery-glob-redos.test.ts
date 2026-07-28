/**
 * Live-query `find_file` globs must match in LINEAR time — the old regex was a
 * one-request, fleet-wide EDR-blinding primitive.
 *
 * `globToRegExp` compiled each `*` of a caller-supplied `namePattern` into
 * `[^/\\]*`, so N stars produced N adjacent unbounded quantifiers over an
 * overlapping character class:
 *
 *     ^[^/\\]*[^/\\]*…[^/\\]*z$
 *
 * — the textbook catastrophic-backtracking construction. `namePattern` allows up
 * to **256** characters and `*` was in the charset, with no cap on how many, on
 * BOTH sides (`server/liveQuery.ts` namePatternSchema and the agent's
 * `isSafeNamePattern`).
 *
 * Measured on the real exported function, ONE `rx.test()` against a single
 * NON-matching filename (growth is C(m+n, n)):
 *
 *     12 stars, 14-char name ->      228 ms
 *     16 stars, 18-char name ->   10,791 ms
 *     20 stars, 14-char name ->   44,563 ms
 *
 * That test ran against EVERY filename encountered in the directory walk, inside
 * an agent that runs as ROOT on a single event loop. V8 regex execution is
 * synchronous and non-preemptible, so `findTimeBudgetMs` — checked once per
 * directory pop, before the entry loop — could not interrupt it. And the
 * `wallClockMs` the module header advertised ("each query has a wall-clock
 * budget") was declared and then referenced NOWHERE: the guarantee did not exist.
 *
 * One `POST /api/agents/queries/broadcast` fans out to `MAX_BROADCAST_TARGETS`
 * = 1000 agents. Each wedges its event loop permanently — FIM, process/network
 * monitoring, heartbeats, log shipping and **active-response intake** all stop, so
 * the fleet cannot even be sent `isolate_host` afterwards. The query never returns,
 * so it never reports `failed`; the server just watches it expire while the fleet
 * silently goes dark.
 *
 * Fixed at the root: the glob is matched by a two-pointer greedy matcher with
 * backtrack-to-last-star — worst case O(pattern x name), no regex engine involved.
 * Runs of `*` collapse to one, so `**` is harmless by construction. Both
 * validators additionally cap wildcards at 8, `globToRegExp` is kept only as a
 * `.test()` shim over the linear matcher so the name cannot reintroduce the
 * construction, the budget is now checked per ENTRY as well as per directory, and
 * `wallClockMs` is finally wired into `execute()`.
 *
 * Usage: npx tsx tests/agent-livequery-glob-redos.test.ts
 */
import { createRequire } from "module";
import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";

const __dirname = dirname(fileURLToPath(import.meta.url));
const root = join(__dirname, "..");
const requireCjs = createRequire(import.meta.url);
const lq: any = requireCjs("../agent/exsiem-livequery.js");

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

// A single match must never take meaningfully long. The old construction took
// 44.5 SECONDS for the 20-star case below; anything above this is a regression.
const BUDGET_MS = 250;
const timed = (fn: () => void): number => {
  const t0 = process.hrtime.bigint();
  fn();
  return Number(process.hrtime.bigint() - t0) / 1e6;
};

console.log("\n=== the catastrophic payloads now match in microseconds ===");
for (const stars of [12, 16, 20, 40, 128, 255]) {
  const pat = "*".repeat(stars) + "z";
  const match = lq.globToMatcher(pat);
  // NON-matching name — a matching one returns early and never backtracks, which
  // is exactly why the original calibration had to use a non-matching tail.
  const name = "a".repeat(40);
  const ms = timed(() => match(name));
  ok(ms < BUDGET_MS, `${stars} wildcards vs a 40-char non-matching name: ${ms.toFixed(3)} ms (was 44,563 ms at 20)`);
}
{
  // The worst case for the matcher: many wildcards AND a long name.
  const match = lq.globToMatcher("*".repeat(255));
  const ms = timed(() => match("b".repeat(255)));
  ok(ms < BUDGET_MS, `255 wildcards vs a 255-char name: ${ms.toFixed(3)} ms`);
}

console.log("\n=== glob semantics are preserved exactly ===");
const cases: Array<[string, string, boolean]> = [
  ["*.conf", "app.conf", true],
  ["*.conf", "app.txt", false],
  ["a?.log", "ab.log", true],
  ["a?.log", "abc.log", false],
  ["*", "anything", true],
  ["exact", "exact", true],
  ["exact", "exacty", false],
  ["exact", "xexact", false],
  ["*.tar.gz", "archive.tar.gz", true],
  ["*.tar.gz", "archive.tar", false],
  ["pre*post", "preXYZpost", true],
  ["pre*post", "prepost", true],
  ["pre*post", "preXYZpos", false],
  ["*abc*", "xxabcyy", true],
  ["*abc*", "xxabyy", false],
  ["?", "a", true],
  ["?", "ab", false],
  ["a*b*c", "aXbYc", true],
  ["a*b*c", "aXbY", false],
  ["**.log", "x.log", true],          // collapsed run of stars
  ["shadow", "shadow", true],
  ["id_rsa*", "id_rsa.pub", true],
];
for (const [pat, name, want] of cases) {
  ok(lq.globToMatcher(pat)(name) === want, `"${pat}" vs "${name}" -> ${want}`);
}
ok(lq.globToMatcher("*")("") === true, "an empty name matches '*'");
ok(lq.globToMatcher("")("") === true, "an empty pattern matches an empty name");
ok(lq.globToMatcher("")("a") === false, "an empty pattern does not match a non-empty name");

console.log("\n=== wildcards never cross a path separator (unchanged semantics) ===");
ok(lq.globToMatcher("*")("a/b") === false, "'*' does not match across '/'");
ok(lq.globToMatcher("*")("a\\b") === false, "'*' does not match across '\\\\'");
ok(lq.globToMatcher("?")("/") === false, "'?' does not match '/'");

console.log("\n=== both validators cap the wildcard count ===");
ok(lq.isSafeNamePattern("*.conf") === true, "an ordinary glob is accepted");
ok(lq.isSafeNamePattern("a?b*c?d*e") === true, "up to 8 wildcards is accepted");
ok(lq.isSafeNamePattern("*".repeat(9)) === false, "9 wildcards is rejected by the agent");
ok(lq.isSafeNamePattern("*".repeat(20) + "z") === false, "the 20-star payload is rejected outright");
ok(lq.isSafeNamePattern("?".repeat(9)) === false, "the cap counts '?' as well as '*'");
ok(lq.isSafeNamePattern("../etc/passwd") === false, "path separators are still rejected");
ok(lq.isSafeNamePattern("") === false, "empty is still rejected");
ok(lq.isSafeNamePattern("a".repeat(257)) === false, "over-length is still rejected");

const server = readFileSync(join(root, "server", "liveQuery.ts"), "utf8");
ok(/MAX_NAME_PATTERN_WILDCARDS = 8/.test(server) &&
   /\.refine\(\(p\) => \(p\.match\(\/\[\*\?\]\/g\) \|\| \[\]\)\.length <= MAX_NAME_PATTERN_WILDCARDS/.test(server),
  "the SERVER schema caps wildcards too, so the payload is rejected at the door");

console.log("\n=== the exponential construction is gone from the module ===");
const agentSrc = readFileSync(join(root, "agent", "exsiem-livequery.js"), "utf8");
ok(!/re \+= "\[\^\/\\\\\\\\\]\*"/.test(agentSrc),
  "no '*' is compiled into an unbounded regex quantifier any more");
ok(!/new RegExp\(re \+ "\$"\)/.test(agentSrc), "the glob no longer builds a RegExp at all");
ok(/function globToMatcher\(pattern\)/.test(agentSrc), "a linear two-pointer matcher replaces it");
ok(/const matchName = globToMatcher\(String\(params\.namePattern\)\);/.test(agentSrc) &&
   /if \(isFile && matchName\(ent\.name\)\)/.test(agentSrc),
  "find_file uses the linear matcher on every entry");
ok(/replace\(\/\\\*\{2,\}\/g, "\*"\)/.test(agentSrc),
  "runs of '*' collapse to one, so '**' is harmless by construction");
// The old name must survive only as a shim, never as a RegExp factory.
ok(/function globToRegExp\(pattern\) \{[\s\S]{0,200}globToMatcher\(pattern\)/.test(agentSrc),
  "globToRegExp is kept only as a .test() shim over the linear matcher");
ok(lq.globToRegExp("*.conf").test("app.conf") === true && lq.globToRegExp("*.conf").test("app.txt") === false,
  "…and the shim still behaves like the old RegExp for existing callers/tests");

console.log("\n=== the documented wall-clock budget now actually exists ===");
ok(/const deadline = started \+ wallClockMs;/.test(agentSrc),
  "execute() computes a deadline from wallClockMs (it was declared and never referenced)");
ok(/if \(now\(\) > deadline\)/.test(agentSrc), "…and checks it");
ok(/exceeded wallClockMs=/.test(agentSrc), "…reporting the overrun rather than hiding it");
ok(/const budgetMs = Math\.min\(findTimeBudgetMs, wallClockMs\);/.test(agentSrc),
  "find_file's own budget can never outlive the query's wall clock");
{
  const findFn = agentSrc.slice(agentSrc.indexOf("function runFindFile"), agentSrc.indexOf("function runServiceStatus"));
  ok((findFn.match(/now\(\) - started >= budgetMs/g) || []).length >= 2,
    "the budget is checked per ENTRY as well as per directory (a single directory can hold hundreds of thousands of files)");
}

console.log("\n=== end to end: a hostile pattern is refused, an ordinary one still works ===");
{
  const now = () => Date.now();
  const lqi = lq.createLiveQuery({ log: () => {}, now });
  const mk = (namePattern: string) => ({
    id: "q1", queryType: "find_file", params: { dir: "/tmp", namePattern },
    createdAt: new Date().toISOString(), ttlSecs: 300,
  });
  const hostile = lqi.execute(mk("*".repeat(20) + "z"));
  ok(hostile.status === "failed", "the 20-star payload is refused by structural validation, not executed");
  ok(/namePattern|params/i.test(String(hostile.error)), `…with a reason naming the parameter (${hostile.error})`);

  const t0 = process.hrtime.bigint();
  const benign = lqi.execute(mk("*.conf"));
  const ms = Number(process.hrtime.bigint() - t0) / 1e6;
  ok(benign.status === "completed", "an ordinary glob still executes normally");
  ok(ms < 10_000, `…and returns promptly (${ms.toFixed(0)} ms)`);
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);
