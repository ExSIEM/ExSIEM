/**
 * A test file that no lane runs verifies nothing, and nothing says so.
 *
 * CI reaches the suite three ways: a workflow step names a file, the
 * `unwired-gates` lane runs everything no step names (`run-tests.cjs
 * --unwired`), and `destructive-gates` runs the files that DROP core tables
 * (`--destructive --isolate`). Between them they are supposed to cover
 * tests/*.test.ts exactly once.
 *
 * `--unwired` decided "no step names this file" with `referenced.includes(f)`,
 * a bare substring test. So a file whose name is a SUFFIX of another test's
 * name read as wired because the longer name appeared:
 *
 *     tests/memory-bounds.test.ts          ⊂  tests/distinct-rollup-memory-bounds.test.ts
 *
 * ci.yml names only the second. No step ran the first, and the catch-all lane
 * excluded it for the same reason — so it had never executed in CI since it was
 * written. It guards the two unbounded in-memory structures behind the
 * "runs fine for hours then every page goes blank" outage: a per-endpoint
 * metrics Map with no key-space cap, and an uncapped AI-enrichment queue. Both
 * fixes were shipped with a gate that then sat dark.
 *
 * This file does the accounting from ground truth — it ASKS the runner what
 * each mode selects rather than reimplementing the selectors — and requires
 * every test file to land in exactly one lane.
 *
 * It also checks that each list ARRIVED WHOLE. The runner prints a count
 * before the names, and the two must agree. They did not once: on a loaded
 * machine `--unwired --list` wrote 215 filenames through console.log and
 * exited, 171 reached this process, and the accounting below reported the
 * missing 44 as test files that run nowhere — a confident, precise, wrong
 * answer. (Node buffers a piped stdout asynchronously and process.exit()
 * drops what has not been flushed; run-tests.cjs now writes synchronously.)
 * A short read is no longer indistinguishable from an unrun test.
 */
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { execFileSync } from "node:child_process";

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}
const ROOT = join(import.meta.dirname, "..");
const TESTS = join(ROOT, "tests");
const all = readdirSync(TESTS).filter((f) => f.endsWith(".test.ts")).sort();

/** What CI text actually says, comments stripped — the same input --unwired reads. */
const wfDir = join(ROOT, ".github", "workflows");
const ciText =
  readdirSync(wfDir).filter((f) => /\.ya?ml$/.test(f))
    .map((f) => readFileSync(join(wfDir, f), "utf8").split("\n").filter((l) => !/^\s*#/.test(l)).join("\n"))
    .join("\n") + "\n" + readFileSync(join(ROOT, "package.json"), "utf8");

const esc = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
/** Named as its own path, not as the tail of a longer filename. */
const namedInCi = (f: string) => new RegExp(`(?:^|[^A-Za-z0-9_.-])${esc(f)}(?![A-Za-z0-9_.-])`).test(ciText);

/**
 * Ask the runner what a mode selects. The runner announces the size of the
 * selection before listing it, so a truncated pipe is caught here instead of
 * being read as a smaller lane — see the note at the top of this file.
 */
function listMode(...args: string[]): string[] {
  const out = execFileSync("node", [join(ROOT, "tools/run-tests.cjs"), ...args, "--list"],
    { cwd: ROOT, encoding: "utf8", timeout: 300_000, maxBuffer: 64 * 1024 * 1024,
      env: { ...process.env, DATABASE_URL: process.env.DATABASE_URL || "postgres://x:x@127.0.0.1:1/x" } });
  // A BARE filename on its own line. `endsWith(".test.ts")` also swallowed the
  // runner's own prose — "…excluded from this SHARED run: a.test.ts, b.test.ts"
  // ends in .test.ts too — so the selection read one entry longer than the
  // runner said it was, which is the first thing the count check below caught.
  const files = out.split("\n").map((l) => l.trim()).filter((l) => /^[A-Za-z0-9._-]+\.test\.ts$/.test(l));
  const announced = /^\[run-tests\] --[a-z-]+: (\d+) test file\(s\)/m.exec(out);
  ok(announced !== null, `${args.join(" ")} --list announces how many it selected`);
  if (announced) {
    ok(Number(announced[1]) === files.length,
      `…and all ${announced[1]} name(s) arrived (read ${files.length})`);
  }
  return files;
}

console.log("\n=== the three lanes, as the runner itself reports them ===");
const unwired = listMode("--unwired");
const destructive = listMode("--destructive");
const named = all.filter(namedInCi);
ok(all.length > 400, `${all.length} test files on disk`);
ok(unwired.length > 0, `--unwired selects ${unwired.length}`);
ok(destructive.length > 0, `--destructive selects ${destructive.length}`);
ok(named.length > 0, `${named.length} are named as their own path by a workflow step or package.json script`);

console.log("\n=== every test file lands in exactly one lane ===");
{
  const lanes = (f: string) =>
    [named.includes(f) && "named", unwired.includes(f) && "unwired", destructive.includes(f) && "destructive"]
      .filter(Boolean) as string[];
  const orphans = all.filter((f) => lanes(f).length === 0);
  ok(orphans.length === 0,
    orphans.length === 0
      ? "no test file is left unrun by every lane"
      : `these files run NOWHERE — no step names them, and no catch-all lane selects them: ${orphans.join(", ")}`);
  const doubled = all.filter((f) => lanes(f).length > 1);
  ok(doubled.length === 0,
    doubled.length === 0
      ? "…and none is claimed by two lanes, so the accounting is a partition"
      : `claimed by more than one lane: ${doubled.map((f) => `${f} (${lanes(f).join("+")})`).join(", ")}`);
}

console.log("\n=== the suffix hazard that hid one for weeks ===");
{
  // Every pair where one test's name is the tail of another's. These are the
  // only files a substring check can misread, so each one is named explicitly.
  const pairs = all.flatMap((a) => all.filter((b) => b !== a && b.endsWith(a)).map((b) => [a, b] as const));
  ok(pairs.length > 0, `${pairs.length} filename pair(s) where one name is the tail of another (e.g. ${pairs[0]?.join(" ⊂ ")})`);
  const hidden = pairs
    .filter(([a]) => !namedInCi(a))
    .filter(([a]) => !unwired.includes(a) && !destructive.includes(a));
  ok(hidden.length === 0,
    hidden.length === 0
      ? "…and not one of the shorter names is excluded by its longer twin"
      : `excluded by a longer twin and run nowhere: ${hidden.map(([a, b]) => `${a} (hidden by ${b})`).join(", ")}`);
  // The specific regression, by name.
  ok(namedInCi("memory-bounds.test.ts") || unwired.includes("memory-bounds.test.ts") || destructive.includes("memory-bounds.test.ts"),
    "memory-bounds.test.ts runs somewhere — the file this gate exists for");
}

console.log("\n=== browser e2e and shell tests, which no catch-all lane selects ===");
{
  // The catch-all lane and the runner select *.test.ts only, so a *.e2e.ts or
  // *.test.sh runs only if a step names it. Two did not (2026-11-11):
  // offense-queue-respond-inline.e2e.ts, written with the feature it drives,
  // and validate-install-db-resolution.test.sh. Both passed when finally run.
  // Benchmarks and live-cluster tools (*.bench.mjs, cluster-rate-live.mjs) are
  // manual by design and are not tests of a build, so they are not counted.
  const byName = readdirSync(TESTS).filter((f) => /\.(e2e\.ts|test\.sh)$/.test(f)).sort();
  ok(byName.length >= 2, `${byName.length} browser e2e / shell test file(s) on disk`);
  const unrun = byName.filter((f) => !namedInCi(f));
  ok(unrun.length === 0,
    unrun.length === 0
      ? "every one is named by a workflow step"
      : `these run NOWHERE — no step names them and no lane selects them: ${unrun.join(", ")}`);
}

console.log("\n=== the runner decides it by boundary, not substring ===");
{
  const runner = readFileSync(join(ROOT, "tools/run-tests.cjs"), "utf8");
  ok(/namedInCi|\[\^A-Za-z0-9_\.-\]/.test(runner),
    "--unwired matches a filename at a boundary rather than anywhere in the text");
  ok(!/files = files\.filter\(\(f\) => !referenced\.includes\(f\)\);/.test(runner),
    "…and the bare `referenced.includes(f)` that produced the gap is gone");
}

console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed > 0 ? 1 : 0);
