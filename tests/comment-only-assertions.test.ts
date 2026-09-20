/**
 * A gate whose truth condition is a sentence in a comment verifies nothing.
 *
 * Much of this suite pins invariants no runtime test reaches cheaply by
 * grepping the source that implements them. That is legitimate, and it has one
 * failure mode: the pattern gets matched by the explanatory comment beside the
 * code instead of by the code. CLAUDE.md names the shape — "an assertion scoped
 * file-wide still matched after the behaviour it pinned was deleted".
 *
 * PROVEN, not theorised. server/sourceConfigCache.ts had:
 *
 *     ok(/keep serving the previous snapshot/i.test(scc),
 *        "sourceConfigCache: refresh failure must fail-open (never drop traffic
 *         over a config read)");
 *
 * That sentence appears in the file exactly once, in a comment. Replacing the
 * catch body with `_byIp = new Map(); _cidrs = []; throw err;` — failing CLOSED
 * and discarding the snapshot, the precise thing the gate forbids — left
 * tests/security-regression.test.ts at 11933 passed, 0 failed. It is now
 * anchored on code and goes red on that same mutation.
 *
 * Comments carry no behaviour, so the suite must pass unchanged when they are
 * removed from the product source. tools/comment-only-assertions.mjs runs that
 * experiment; this file holds the result to a ratchet.
 *
 * WHAT THE NUMBER IS AND IS NOT. It counts assertions whose truth DEPENDS on
 * comment text. Some of those fail closed anyway — a slice anchored on a
 * comment goes red if the code it brackets is deleted too — so the count is an
 * upper bound on the vacuous ones, not a defect list. It is still the right
 * thing to ratchet: an assertion that a comment edit can flip is not pinning
 * behaviour, whichever way it flips.
 */
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { execFileSync } from "node:child_process";
import { strip } from "../tools/strip-comments.mjs";

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}
const ROOT = join(import.meta.dirname, "..");
const BASELINE = join(ROOT, "tests/fixtures/comment-only-assertions-baseline.json");

console.log("\n=== the stripper removes comments and nothing else ===");
{
  // Unit-level, because every finding downstream is only as honest as this.
  const cases: Array<[string, string, string]> = [
    ["a line comment goes", `const a = 1; // gone\nconst b = 2;`, `const a = 1; \nconst b = 2;`],
    ["a // inside a string stays", `const u = "https://x/y"; // gone`, `const u = "https://x/y"; `],
    ["a // inside a regex stays", `const r = /^https?:\\/\\//; // gone`, `const r = /^https?:\\/\\//; `],
    ["a regex after return is not division", `function f() { return /a\\/\\/b/.test(s); } // gone`, `function f() { return /a\\/\\/b/.test(s); } `],
    ["a block comment between tokens leaves a space", `const/* x */a = 1;`, `const a = 1;`],
    ["a multi-line block comment leaves its newlines", `a;/* one\ntwo */b;`, `a;\nb;`],
  ];
  for (const [name, input, want] of cases) {
    const got = strip(input);
    ok(got === want, `${name} (got ${JSON.stringify(got)})`);
  }
  // The property that matters: stripping is idempotent.
  const once = strip(`const a = 1; // x\n/* y */ const b = /a\\/\\/b/;`);
  ok(strip(once) === once, "stripping twice changes nothing the second time");
}

console.log("\n=== the ratchet ===");
const baseline = JSON.parse(readFileSync(BASELINE, "utf8")) as { measured: Record<string, number> };
const files = Object.keys(baseline.measured);
ok(files.length > 0, `${files.length} test file(s) are measured by the baseline`);

// The tool copies the WORKING TREE, strips comments from server/, shared/ and
// client/src, proves per file that only comments went (transpile before/after
// under minifyWhitespace), then runs each test in both trees. ~35s for one file.
// security-regression.test.ts imports server/db.ts, which THROWS unless
// DATABASE_URL is set — it never connects. ci.yml gives its own step a dummy
// for exactly that reason, and this gate needs the same one: without it every
// child crashed, the scan measured nothing, and the ratchet below read the
// missing count as 0 and passed. That is the defect this whole file is about,
// and it was in this file.
const DUMMY_DB = process.env.DATABASE_URL || "postgres://ci:ci@127.0.0.1:5432/ci_import_only";
let out: string;
let scanExit = 0;
try {
  out = execFileSync("node", [join(ROOT, "tools/comment-only-assertions.mjs"), "--files", files.join(",")],
    { cwd: ROOT, encoding: "utf8", timeout: 1_800_000, maxBuffer: 128 * 1024 * 1024,
      env: { ...process.env, DATABASE_URL: DUMMY_DB } });
} catch (e: any) {
  out = `${e.stdout ?? ""}${e.stderr ?? ""}`;
  scanExit = e.status ?? -1;
}
ok(/mirrored \d+ working-tree file\(s\)/.test(out),
  "the scan compares the working tree against itself — an earlier version archived HEAD and compared two different programs");
ok(/stripped \d+\/\d+ source file\(s\)/.test(out), "…and it stripped a real corpus rather than nothing");

// UNMEASURED is not zero. A file the scan could not run is reported here as a
// failure, never silently counted as clean — and the scan itself exits
// non-zero, which this checks rather than trusting the printed counts alone.
const unmeasured = new Set<string>();
for (const m of out.matchAll(/^UNMEASURED\s+(\S+\.test\.ts)/gm)) unmeasured.add(m[1]);
const measuredLine = /(\d+) of (\d+) requested file\(s\) MEASURED/.exec(out);
ok(!!measuredLine && measuredLine[1] === measuredLine[2],
  measuredLine
    ? `the scan measured ${measuredLine[1]} of ${measuredLine[2]} requested file(s)`
    : "the scan reported how many files it actually measured");
ok(scanExit === 0 && unmeasured.size === 0,
  unmeasured.size === 0 && scanExit === 0
    ? "…and exited clean, so the counts below come from runs that happened"
    : `the scan could not measure ${[...unmeasured].join(", ") || "(see output)"} (exit ${scanExit}) — a missing count is NOT a count of zero`);

const counts = new Map<string, number>();
for (const m of out.matchAll(/^(\S+\.test\.ts): (\d+) behaviour claim\(s\) verified by a COMMENT/gm)) counts.set(m[1], parseInt(m[2], 10));
for (const f of files) {
  const allowed = baseline.measured[f];
  if (unmeasured.has(f) || !counts.has(f)) {
    ok(false, `${f}: no measurement was produced, so its baseline of ${allowed} is unverified — this file must not be reported as clean`);
    continue;
  }
  const got = counts.get(f)!;
  ok(got <= allowed,
    got <= allowed
      ? `${f}: ${got} behaviour claim(s) verified by a comment, baseline ${allowed}${got < allowed ? " — lower it" : ""}`
      : `${f}: ${got} behaviour claim(s) verified by a comment, baseline ${allowed} — ${got - allowed} new one(s). A gate that claims a behaviour and is satisfied by prose is not pinning it; anchor it on code.`);
}
// Anything the tool reports that the baseline does not name is new debt.
for (const [f, n] of counts) if (!(f in baseline.measured))
  ok(false, `${f}: ${n} comment-only assertion(s) and no baseline entry — add the fix, not the number`);

console.log("\n=== the baseline is honest about what it did not measure ===");
{
  const raw = readFileSync(BASELINE, "utf8");
  ok(/_measured/.test(raw) && /not\s+zero/i.test(raw),
    "the fixture says the unlisted files are UNMEASURED rather than clean — 645 test files read product source");
  const tool = readFileSync(join(ROOT, "tools/comment-only-assertions.mjs"), "utf8");
  ok(/NOT COVERED|NOT covered/.test(tool) && /uncovered\.push/.test(tool),
    "a source file the stripper cannot prove it handled is reported as uncovered, not silently treated as clean");
  ok(/minifyWhitespace/.test(tool),
    "…and 'only comments changed' is proved by transpiling both ways, not assumed");
}

console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed > 0 ? 1 : 0);
