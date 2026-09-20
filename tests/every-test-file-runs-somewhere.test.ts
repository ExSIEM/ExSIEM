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

function listMode(...args: string[]): string[] {
  const out = execFileSync("node", [join(ROOT, "tools/run-tests.cjs"), ...args, "--list"],
    { cwd: ROOT, encoding: "utf8", timeout: 300_000,
      env: { ...process.env, DATABASE_URL: process.env.DATABASE_URL || "postgres://x:x@127.0.0.1:1/x" } });
  return out.split("\n").map((l) => l.trim()).filter((l) => l.endsWith(".test.ts"));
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
