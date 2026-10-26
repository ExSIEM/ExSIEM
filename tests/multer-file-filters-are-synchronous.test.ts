/** ExSIEM — release regression test. */
/**
 * GHSA-q7qp-rjg7-q26m (EXSIEM-109-004): while a multer below 2.5.0 is locked,
 * every upload's fileFilter must answer synchronously.
 *
 * multer 2.0.0–2.4.0 can be crashed by one unauthenticated request IF a
 * fileFilter is asynchronous: when the request is torn down while a filter
 * callback is still pending, the late callback resumes a parser multer has
 * already destroyed and the resulting stream error has no listener. The advisory
 * is explicit that "uploads using a synchronous fileFilter are not affected", and
 * its workaround is exactly that. The fix, multer 2.5.0, was published
 * 2026-10-22T11:58:46Z and is inside this repository's seven-day release-age
 * window until 2026-10-29T11:58:46Z, so the advisory is a recorded exception
 * (security/advisory-exceptions.json) whose mitigation is the precondition this
 * file enforces: ExSIEM's three upload paths (security-log import, offense-note
 * attachments, case evidence attachments) all decide in the same tick.
 *
 * WHAT IT CHECKS, from source: every `multer({ … })` under server/ has a
 * fileFilter written INLINE (a reference to a function defined elsewhere cannot
 * be read here, so it fails rather than being assumed fine), not `async`, and
 * with nothing in its body that defers the callback — await, .then(, timers,
 * nextTick, queueMicrotask, a Promise. And it refuses to pass on an empty scan:
 * the number of multer() call sites found is checked against the import count.
 *
 * WHEN IT RETIRES. Once both lockfiles resolve multer >= 2.5.0 this requirement
 * is no longer load-bearing; the file says so and passes, and
 * tests/production-advisories-are-fixed-or-excepted.test.ts fails on the
 * now-stale exception until it is removed — delete this file in the same change.
 *
 * Run: npx tsx tests/multer-file-filters-are-synchronous.test.ts   (no database)
 */
import { readFileSync, readdirSync, statSync } from "node:fs";
import { dirname, join, relative } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

const ver = (v: string) => v.split(".").map((n) => Number.parseInt(n, 10));
const below = (v: string, floor: string) => { const a = ver(v), b = ver(floor); for (let i = 0; i < 3; i++) if (a[i] !== b[i]) return a[i] < b[i]; return false; };

// ── Which multer is locked, in each lockfile ────────────────────────────────
const npmLock = JSON.parse(readFileSync(join(ROOT, "package-lock.json"), "utf8"));
const npmMulter: string | undefined = npmLock.packages?.["node_modules/multer"]?.version;
const pnpmLock = readFileSync(join(ROOT, "pnpm-lock.yaml"), "utf8");
// `packages:` and `snapshots:` both key the entry; one version is one version.
const pnpmMulters = [...new Set([...pnpmLock.matchAll(/^ {2}multer@(\d+\.\d+\.\d+):$/gm)].map((m) => m[1]))];
console.log(`\n(multer locked: npm ${npmMulter ?? "absent"}, pnpm ${pnpmMulters.join(", ") || "absent"})`);
ok(!!npmMulter && pnpmMulters.length > 0, "multer was found in both lockfiles (a scan that finds nothing must not pass)");
const vulnerableLocked = [npmMulter, ...pnpmMulters].filter((v): v is string => !!v && !below(v, "2.0.0") && below(v, "2.5.0"));

// ── Find every multer() call site ───────────────────────────────────────────
function walk(dir: string, out: string[] = []): string[] {
  for (const name of readdirSync(dir)) {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) walk(p, out);
    else if (/\.(ts|tsx|js|mjs|cjs)$/.test(name)) out.push(p);
  }
  return out;
}
/** The balanced `{ … }` / `( … )` span starting at `open`. Strings are skipped so a brace inside one cannot unbalance it. */
function balanced(src: string, open: number): string {
  const pairs: Record<string, string> = { "{": "}", "(": ")", "[": "]" };
  const stack: string[] = [];
  for (let i = open; i < src.length; i++) {
    const c = src[i];
    if (c === "'" || c === '"' || c === "`") {
      for (i++; i < src.length && src[i] !== c; i++) if (src[i] === "\\") i++;
      continue;
    }
    if (pairs[c]) stack.push(pairs[c]);
    else if (c === stack[stack.length - 1]) { stack.pop(); if (!stack.length) return src.slice(open, i + 1); }
  }
  throw new Error(`unbalanced span at ${open}`);
}
const stripComments = (s: string) => s.replace(/\/\*[\s\S]*?\*\//g, "").replace(/(^|[^:"'`])\/\/.*$/gm, "$1");

const sites: Array<{ file: string; options: string }> = [];
let importingFiles = 0;
for (const file of walk(join(ROOT, "server"))) {
  const src = stripComments(readFileSync(file, "utf8"));
  if (/from\s+["']multer["']|require\(\s*["']multer["']\s*\)/.test(src)) importingFiles++;
  for (const m of src.matchAll(/\bmulter\(\s*\{/g)) {
    sites.push({ file: relative(ROOT, file), options: balanced(src, m.index! + m[0].length - 1) });
  }
}

console.log("\n=== every multer() fileFilter decides in the same tick ===");
ok(sites.length >= importingFiles && sites.length >= 1,
  `found ${sites.length} multer({…}) call site(s) across ${importingFiles} importing file(s)`);

const DEFERS: Array<[RegExp, string]> = [
  [/\bawait\b/, "await"], [/\.then\s*\(/, ".then("], [/\bsetTimeout\s*\(/, "setTimeout"],
  [/\bsetImmediate\s*\(/, "setImmediate"], [/\bnextTick\s*\(/, "process.nextTick"],
  [/\bqueueMicrotask\s*\(/, "queueMicrotask"], [/\bPromise\b/, "Promise"],
];
for (const { file, options } of sites) {
  const at = /\bfileFilter\s*:\s*/.exec(options);
  if (!at) {
    // No filter: multer accepts every file synchronously, which is not the
    // vulnerable shape — but every upload here is meant to have one.
    ok(false, `${file}: multer({…}) declares a fileFilter (none found — every ExSIEM upload restricts its types)`);
    continue;
  }
  const rest = options.slice(at.index + at[0].length);
  const inline = /^(async\s+)?(\([^)]*\)|[A-Za-z_$][\w$]*)\s*=>\s*\{|^(async\s+)?function\b/.exec(rest);
  ok(!!inline, `${file}: the fileFilter is written inline, so it can be read here (got: ${rest.slice(0, 40).replace(/\s+/g, " ")}…)`);
  if (!inline) continue;
  ok(!inline[1] && !inline[3], `${file}: the fileFilter is not declared async`);
  const body = balanced(rest, rest.indexOf("{"));
  const deferrals = DEFERS.filter(([re]) => re.test(body)).map(([, name]) => name);
  if (vulnerableLocked.length) {
    ok(deferrals.length === 0,
      `${file}: nothing in the fileFilter defers its callback${deferrals.length ? ` — found ${deferrals.join(", ")}: multer ${vulnerableLocked.join("/")} crashes on a torn-down request with a pending async filter (GHSA-q7qp-rjg7-q26m)` : ""}`);
  } else {
    console.log(`  · ${file}: ${deferrals.length ? `defers via ${deferrals.join(", ")}` : "synchronous"} (no vulnerable multer locked — not enforced)`);
  }
}

if (!vulnerableLocked.length) {
  console.log("\n  Both lockfiles resolve multer >= 2.5.0: the synchronous-filter requirement is no longer load-bearing.");
  console.log("  Remove the GHSA-q7qp-rjg7-q26m exception and this file together.");
}

console.log(`\n${failed === 0 ? "✅" : "❌"} multer-file-filters-are-synchronous: ${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFailures:"); failures.forEach((f) => console.log(`  • ${f}`)); }
process.exit(failed === 0 ? 0 : 1);
