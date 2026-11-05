/** ExSIEM — release regression test. */
/**
 * A file-watch glob is matched in linear time, with the same meaning as before.
 *
 * The tailer's discovery walk tested every path under the glob's base with
 * globToRegExp(glob) — `*` → `[^/]*`, `**` → `[^\0]*` — and V8 backtracks, so a
 * glob with k stars in one segment is a degree-k polynomial in the name's
 * length. A tenant admin's `/var/log/journal/*0*0*0*0*0*0*0*x` against the
 * hex-heavy journal file names stalls the shared event loop for minutes, for
 * every tenant, at each 30-second discovery tick (a degree-5 glob took 71 s on
 * one 250-character name here). Found in the Semgrep triage
 * (detect-non-literal-regexp, docs/SEMGREP_TRIAGE.md).
 *
 * The walk now uses globMatcher — the same grammar compiled to an NFA and
 * simulated, no backtracking. This gate:
 *   1. times the adversarial shapes against long names (must be fast), and
 *      requires that the walk itself goes through the linear matcher;
 *   2. checks globMatcher against globToRegExp — the reference for what a glob
 *      means — on fixed cases and on thousands of generated short globs/paths
 *      (short enough that the backtracking reference stays fast).
 *
 * Run: npx tsx tests/file-tailer-glob-linear-time.test.ts
 */
import { readFileSync, mkdtempSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

// fileTailer imports the db and auth modules, which only need these set to load.
process.env.DATABASE_URL ??= "postgresql://unused:unused@127.0.0.1:1/unused";
process.env.SESSION_SECRET ??= "glob-linear-time-test-session-secret-0123456789";
// The walk only reads under FILE_WATCH_ALLOWED_ROOTS, read once at module load.
const root = mkdtempSync(join(tmpdir(), "exsiem-glob-"));
process.env.FILE_WATCH_ALLOWED_ROOTS = root;
const { _globMatcherForTest: globMatcher, _globToRegExpForTest: globToRegExp, validateFileWatchConfig } = await import("../server/fileTailer");

let passed = 0, failed = 0;
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

// ── 1. adversarial globs are linear ──
const cases: Array<[string, string]> = [
  ["/var/log/*a*a*a*a*a*a*a*b", "/var/log/" + "a".repeat(250)],
  ["/var/log/journal/*0*0*0*0*0*0*0*x", "/var/log/journal/" + "0".repeat(32) + "/system@" + "0".repeat(200) + ".journal"],
  ["/var/log/**a**a**a**a**a**b", "/var/log/" + ("a".repeat(60) + "/").repeat(8) + "a"],
  ["/var/log/{*a,*a}{*a,*a}{*a,*a}{*a,*a}*b", "/var/log/" + "a".repeat(250)],
];
for (const [glob, path] of cases) {
  const m = globMatcher(glob);
  const t0 = process.hrtime.bigint();
  const got = m.test(path);
  const ms = Number(process.hrtime.bigint() - t0) / 1e6;
  ok(!got && ms < 250, `${glob} vs a ${path.length}-char path: no match in ${ms.toFixed(1)} ms (< 250 ms)`);
}
// The real discovery walk (validateFileWatchConfig → expandGlob) over a directory
// holding one long hex-like name: the glob has five stars in one segment.
writeFileSync(join(root, "0".repeat(130) + ".journal"), "");
writeFileSync(join(root, "app-0.log"), "");
{
  const t0 = process.hrtime.bigint();
  const r = await validateFileWatchConfig({ pathGlob: `${root}/*0*0*0*0*0*x` });
  const ms = Number(process.hrtime.bigint() - t0) / 1e6;
  ok(r.ok && r.matchedFiles.length === 0 && ms < 1000,
    `the discovery walk with a five-star glob over a 138-char name returns in ${ms.toFixed(0)} ms (< 1000 ms)`);
  const r2 = await validateFileWatchConfig({ pathGlob: `${root}/app-*.log` });
  ok(r2.ok && r2.matchedFiles.length === 1 && r2.matchedFiles[0].endsWith("/app-0.log"), "and an ordinary glob still finds its file");
}
rmSync(root, { recursive: true, force: true });

const src = readFileSync(new URL("../server/fileTailer.ts", import.meta.url), "utf8");
const walk = src.slice(src.indexOf("async function expandGlob("), src.indexOf("async function expandGlob(") + 1200);
ok(/const re = globMatcher\(glob\)/.test(walk) && /globMatcher\(excludeGlob\)/.test(walk) && !/globToRegExp\(/.test(walk),
  "expandGlob matches include and exclude globs with globMatcher, not the backtracking regex");

// ── 2. same meaning as the reference regex ──
const fixed: Array<[string, string, boolean]> = [
  ["/var/log/*.log", "/var/log/syslog.log", true],
  ["/var/log/*.log", "/var/log/a/b.log", false],
  ["/var/log/**/*.log", "/var/log/b.log", true],
  ["/var/log/**/*.log", "/var/log/x/y/b.log", true],
  ["/var/log/**.log", "/var/log/x/y/b.log", true],
  ["/var/log/app-?.log", "/var/log/app-1.log", true],
  ["/var/log/app-?.log", "/var/log/app-12.log", false],
  ["/var/log/[ab]*.log", "/var/log/b1.log", true],
  ["/var/log/[!ab]*.log", "/var/log/b1.log", false],
  ["/var/log/{nginx,apache2}/*.log", "/var/log/apache2/access.log", true],
  ["/var/log/{nginx,apache2}/*.log", "/var/log/httpd/access.log", false],
  ["/var/log/{a,{b,c}}x", "/var/log/cx", true],
  ["/var/log/{a,b", "/var/log/b", true],
  ["/var/log/a}b,c", "/var/log/a}b,c", true],
  ["/var/log/[", "/var/log/[", true],
  ["/var/log/a.b(c)+$", "/var/log/a.b(c)+$", true],
  ["/var/log/a.b", "/var/log/aXb", false],
];
for (const [g, p, want] of fixed) {
  const ref = globToRegExp(g).test(p);
  const got = globMatcher(g).test(p);
  ok(got === want && ref === want, `${g} ${want ? "matches" : "does not match"} ${p} (matcher ${got}, reference ${ref})`);
}

// Deterministic generator (mulberry32) so a failure reproduces.
let seed = 0x5eed1234;
const rnd = () => { seed |= 0; seed = (seed + 0x6d2b79f5) | 0; let t = Math.imul(seed ^ (seed >>> 15), 1 | seed); t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t; return ((t ^ (t >>> 14)) >>> 0) / 4294967296; };
const pick = <T,>(a: readonly T[]): T => a[Math.floor(rnd() * a.length)];
const GLOB_ATOMS = ["a", "b", "/", ".", "*", "**", "**/", "?", "[ab]", "[!a]", "[a-c]", "{a,b}", "{a,*}", "{", "}", ",", "\\", "(", "+"];
const PATH_CHARS = ["a", "b", "c", "/", ".", "(", "+", ",", "{", "}", "\\", "[", "]"];
let mismatches = 0, positives = 0;
const N = 6000;
for (let n = 0; n < N; n++) {
  let g = "";
  const parts = 1 + Math.floor(rnd() * 6);
  for (let k = 0; k < parts; k++) g += pick(GLOB_ATOMS);
  let ref: RegExp;
  try { ref = globToRegExp(g); } catch { continue; } // the reference refuses it; so does the walk
  for (let q = 0; q < 6; q++) {
    let p = "";
    const len = Math.floor(rnd() * 9);
    for (let k = 0; k < len; k++) p += pick(PATH_CHARS);
    const want = ref.test(p);
    if (want) positives++;
    const got = globMatcher(g).test(p);
    if (want !== got) {
      if (mismatches < 10) console.log(`      mismatch: glob ${JSON.stringify(g)} path ${JSON.stringify(p)} reference ${want} matcher ${got}`);
      mismatches++;
    }
  }
}
ok(mismatches === 0, `globMatcher agrees with globToRegExp on ${N} generated globs × 6 paths (${mismatches} mismatches)`);
ok(positives > 500, `the generated corpus is not vacuous: ${positives} pairs match`);

console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
