/**
 * The typecheck needs more heap than Node gives it by default.
 *
 * `tsc` over this project peaks above 2 GB of JS heap, which is roughly what a
 * 64-bit Node picks when nothing says otherwise. On a GitHub runner the pnpm
 * clean-install lane died at 2.1372.0 with "FATAL ERROR: Reached heap limit
 * Allocation failed — JavaScript heap out of memory" while the npm lane, which
 * had been running the very same `tsc` with a few hundred MB to spare, stayed
 * green; locally a 2 GB cap reproduces it and 4 GB passes. The headroom lives in
 * ONE place — package.json's `check` script — and every lane must typecheck
 * through it, or the next lane to invoke tsc bare inherits the cliff.
 *
 * Shown to fail by restoring `"check": "tsc"` (two assertions) and by putting a
 * bare `npx tsc --noEmit` back into ci.yml (one).
 */
import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: unknown, msg: string) {
  if (cond) { passed++; console.log("  ✓ " + msg); }
  else { failed++; fails.push(msg); console.log("  ✗ FAIL: " + msg); }
}

const MIN_HEAP_MB = 4096;

console.log("\n=== package.json's check script sets the heap ===");
const pkg = JSON.parse(read("package.json")) as { scripts?: Record<string, string> };
const check = pkg.scripts?.check ?? "";
const heap = /--max-old-space-size=(\d+)/.exec(check);
ok(heap !== null && Number(heap[1]) >= MIN_HEAP_MB,
  `scripts.check runs node with --max-old-space-size of at least ${MIN_HEAP_MB} MB (is: ${JSON.stringify(check)})`);
ok(/node\b[^&|;]*typescript\/bin\/tsc/.test(check),
  "scripts.check invokes typescript's own tsc entry point through node, so the flag reaches the compiler");
const tsconfig = read("tsconfig.json");
ok(/"noEmit":\s*true/.test(tsconfig), "tsconfig.json keeps noEmit, so `check` type-checks without writing files");

console.log("\n=== every CI lane typechecks through it ===");
const ci = read(".github/workflows/ci.yml");
const bare = ci.split("\n")
  .map((l, i) => ({ l, n: i + 1 }))
  .filter(({ l }) => !/^\s*#/.test(l) && /\b(npx|pnpm exec|pnpm|yarn)\s+tsc\b/.test(l));
ok(bare.length === 0,
  `ci.yml invokes no bare tsc — every typecheck is \`npm run check\` / \`pnpm check\`${bare.length ? " — found: " + bare.map((b) => `line ${b.n}: ${b.l.trim()}`).join("; ") : ""}`);
ok(/run: npm run check\b/.test(ci) && /pnpm check\b/.test(ci),
  "both the npm and the pnpm lanes run the check script");

console.log(`\ntypecheck-has-headroom: ${passed} passed, ${failed} failed`);
if (failed) { console.log("Failures:\n" + fails.map((f) => "  - " + f).join("\n")); process.exitCode = 1; }
