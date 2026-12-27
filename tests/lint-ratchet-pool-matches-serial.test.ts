/** ExSIEM — release regression test. */
// @needs-seconds 300 — longer than a short per-file limit; the runner honours this (tools/lib/test-time-limit.cjs).
/**
 * tools/lint-ratchet.mjs runs its eslint chunks through a process pool
 * (LINT_RATCHET_JOBS). That is only allowed because it cannot change the
 * answer: same chunks, same one process per chunk, results joined in CHUNK
 * order. This holds the pool to that on a tree small enough to lint in seconds:
 *
 *   1. LINT_RATCHET_JOBS=1 and LINT_RATCHET_JOBS=4 produce byte-identical
 *      --json-out and the same green verdict against the same baseline;
 *   2. with one violation seeded, both go red, naming the same file and rule;
 *   3. the join is in chunk order even when the FIRST chunk finishes LAST — it
 *      holds a file large enough to be the slowest chunk, so joining in
 *      completion order puts its file at the end of the JSON and fails (1).
 *
 * The tree is synthetic (its own eslint.config.js, plain JS, no type
 * information): what is under test is the pool and the join, not the rules.
 * The real-tree equivalence was measured when the pool was introduced: 2378
 * files, identical JSON, identical verdict, serial and pooled.
 *
 * Run: npx tsx tests/lint-ratchet-pool-matches-serial.test.ts
 */
import { spawnSync } from "node:child_process";
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
let passed = 0, failed = 0;
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); } else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const tree = mkdtempSync(join(tmpdir(), "lint-pool-"));
try {
  mkdirSync(join(tree, "tools", "lib"), { recursive: true });
  mkdirSync(join(tree, "tests", "fixtures"), { recursive: true });
  mkdirSync(join(tree, "src"), { recursive: true });
  copyFileSync(join(ROOT, "tools", "lint-ratchet.mjs"), join(tree, "tools", "lint-ratchet.mjs"));
  copyFileSync(join(ROOT, "tools", "lib", "memory-headroom.mjs"), join(tree, "tools", "lib", "memory-headroom.mjs"));
  symlinkSync(join(ROOT, "node_modules"), join(tree, "node_modules"));
  writeFileSync(join(tree, "eslint.config.js"),
    `export const LINT_ROOTS = ["src"];\n` +
    `export default [{ files: ["**/*.js"], languageOptions: { sourceType: "module" }, rules: { "no-var": "error", "eqeqeq": "error" } }];\n`);
  writeFileSync(join(tree, "package.json"), `{ "type": "module" }\n`);
  // a00 sorts first, so it is in chunk 1 — and it is by far the biggest file,
  // so chunk 1 is the last to finish when four run at once.
  writeFileSync(join(tree, "src", "a00.js"),
    Array.from({ length: 40_000 }, (_, i) => `export const v${i} = (globalThis.x == ${i});`).join("\n") + "\n");
  for (let i = 1; i <= 9; i++) {
    writeFileSync(join(tree, "src", `f${String(i).padStart(2, "0")}.js`),
      `export function f${i}(a, b) { return a ${i % 3 === 0 ? "==" : "==="} b; }\n`);
  }

  const lint = (jobs: number, ...args: string[]) => spawnSync(process.execPath, [join(tree, "tools", "lint-ratchet.mjs"), ...args], {
    cwd: tree, encoding: "utf8", maxBuffer: 256 * 1024 * 1024,
    env: { ...process.env, LINT_RATCHET_JOBS: String(jobs), LINT_RATCHET_CHUNK: "2", LINT_RATCHET_HEAP_MB: "1024" },
  });
  const files = (p: string) => (JSON.parse(readFileSync(p, "utf8")) as Array<{ filePath: string }>).map((f) => f.filePath.slice(tree.length + 1));

  const w = lint(1, "--write");
  ok(w.status === 0, `a serial --write records the baseline (exit ${w.status})`);

  console.log("\n=== 1. pooled and serial: same JSON, same green verdict ===");
  const s1 = lint(1, "--json-out", join(tree, "serial.json"));
  const p4 = lint(4, "--json-out", join(tree, "pooled.json"));
  ok(/1 chunk\(s\) at a time/.test(s1.stdout) && /4 chunk\(s\) at a time/.test(p4.stdout),
    "the two runs really were serial and pooled (the tool says how many chunks ran at once)");
  ok(s1.status === 0 && p4.status === 0, `both are green against the baseline (serial ${s1.status}, pooled ${p4.status})`);
  ok(readFileSync(join(tree, "serial.json"), "utf8") === readFileSync(join(tree, "pooled.json"), "utf8"),
    "the pooled --json-out is byte-identical to the serial one");
  const order = files(join(tree, "pooled.json"));
  ok(order[0] === "src/a00.js" && order.length === 10,
    `results are joined in chunk order, though chunk 1 is the slowest (first file: ${order[0]}, ${order.length} files)`);

  console.log("\n=== 2. a seeded violation: both red, naming the same file and rule ===");
  writeFileSync(join(tree, "src", "f01.js"), readFileSync(join(tree, "src", "f01.js"), "utf8") + "var seeded = 1; export { seeded };\n");
  const s2 = lint(1), p2 = lint(4);
  ok(s2.status === 1 && p2.status === 1, `both exit 1 (serial ${s2.status}, pooled ${p2.status})`);
  for (const [name, r] of [["serial", s2], ["pooled", p2]] as const) {
    ok(/src\/f01\.js: 1 > 0/.test(r.stdout) && /no-var: 1 > 0/.test(r.stdout), `${name}: names src/f01.js and no-var`);
  }
  const verdict = (out: string) => out.split("\n").filter((l) => /^\s+\S.*: \d+ > \d+/.test(l)).join("\n");
  ok(verdict(s2.stdout) === verdict(p2.stdout) && verdict(s2.stdout) !== "", "…and print the same regression lines");
} finally {
  rmSync(tree, { recursive: true, force: true });
}

console.log(`\n${failed === 0 ? "✅" : "❌"} ${passed} passed, ${failed} failed`);
process.exit(failed === 0 ? 0 : 1);
