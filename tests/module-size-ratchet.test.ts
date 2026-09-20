/**
 * The largest modules may only get smaller.
 *
 * The 2.1313.0 audit's M-15: server/routes.ts at 22,000+ lines, logParsers.ts
 * at 16,000+, exqlEngine.ts at 10,000+, storage.ts at 9,000+ and
 * routes/productionSiem.ts at 7,000+ — modules where a security review has to
 * hold half a product in its head, where three parallel sessions collide on the
 * same file, and where a one-line regression has the blast radius of the whole
 * route layer. The same finding was EX-ARCH-004 in the assessment before it.
 * Nobody disputed it either time; it simply never became anyone's job, because
 * every change to one of those files is individually reasonable and there was
 * nothing that said "not here".
 *
 * This is the thing that says it. Same shape as the lint ratchet
 * (tools/lint-ratchet.mjs): a committed baseline that may only tighten.
 *
 *   • A source file over THRESHOLD lines must be in the baseline, at or below
 *     its recorded size. New code that lands in one of the five has to take at
 *     least as many lines out with it — or, better, land in a bounded module.
 *   • A file NOT in the baseline that crosses THRESHOLD fails outright: no
 *     sixth monolith.
 *   • A baselined file that shrank is a notice to run `--write`, which records
 *     the lower number and refuses to record a higher one.
 *
 * Line counts are a blunt instrument, deliberately: they cannot be gamed by
 * reformatting without it showing in the diff, and the number the auditor
 * quoted is the number this pins.
 *
 * Usage: npx tsx tests/module-size-ratchet.test.ts          # gate
 *        npx tsx tests/module-size-ratchet.test.ts --write  # tighten the baseline
 */
import { readFileSync, writeFileSync, readdirSync, statSync, existsSync } from "fs";
import { dirname, join, relative } from "path";
import { fileURLToPath } from "url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const BASELINE = join(ROOT, "tests", "fixtures", "module-size-baseline.json");
/**
 * A file this long is a module-boundary problem whoever wrote it. 6,000 pins
 * exactly the five modules the audit named and nothing that is really data:
 * the parser packs and the out-of-box content sit between 3,000 and 5,500
 * lines because they are tables written as code, and a ratchet that fired on
 * adding a parser would be worked around, not honoured.
 */
const THRESHOLD = 6000;
const SCAN_ROOTS = ["server", "shared", "client/src"];
const EXTENSIONS = new Set([".ts", ".tsx", ".js", ".cjs", ".mjs"]);

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: any, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

function* walk(dir: string): Generator<string> {
  for (const name of readdirSync(dir)) {
    if (name === "node_modules" || name === "dist" || name.startsWith(".")) continue;
    const p = join(dir, name);
    const st = statSync(p);
    if (st.isDirectory()) yield* walk(p);
    else if ([...EXTENSIONS].some((e) => name.endsWith(e)) && !/\.(test|spec)\.[cm]?[jt]sx?$/.test(name) && !name.endsWith(".d.ts")) yield p;
  }
}

function lineCount(p: string): number {
  const text = readFileSync(p, "utf8");
  if (text.length === 0) return 0;
  return text.split("\n").length - (text.endsWith("\n") ? 1 : 0);
}

type Baseline = { threshold: number; note: string; files: Record<string, number> };

const measured = new Map<string, number>();
for (const root of SCAN_ROOTS) {
  const abs = join(ROOT, root);
  if (!existsSync(abs)) continue;
  for (const p of walk(abs)) measured.set(relative(ROOT, p).split("\\").join("/"), lineCount(p));
}
const oversized = [...measured.entries()].filter(([, n]) => n > THRESHOLD).sort((a, b) => b[1] - a[1]);

if (process.argv.includes("--write")) {
  const prior: Baseline | null = existsSync(BASELINE) ? JSON.parse(readFileSync(BASELINE, "utf8")) : null;
  const files: Record<string, number> = {};
  const raised: string[] = [];
  for (const [f, n] of oversized) {
    const before = prior?.files?.[f];
    if (before !== undefined && n > before && !process.argv.includes("--force")) raised.push(`${f}: ${before} → ${n}`);
    files[f] = n;
  }
  if (raised.length) {
    console.error(`--write refuses to record a LARGER module than the committed baseline (the baseline tightens; it does not loosen):\n  ${raised.join("\n  ")}\nTake the lines back out, or move the code to a bounded module.`);
    process.exit(1);
  }
  const out: Baseline = {
    threshold: THRESHOLD,
    note: "Written by tests/module-size-ratchet.test.ts --write. Every file here is over the threshold; each number may only go down.",
    files,
  };
  writeFileSync(BASELINE, JSON.stringify(out, null, 2) + "\n");
  console.log(`Wrote ${relative(ROOT, BASELINE)}: ${oversized.length} file(s) over ${THRESHOLD} lines.`);
  process.exit(0);
}

console.log(`\n=== module size ratchet (${measured.size} source files scanned, threshold ${THRESHOLD} lines) ===`);
ok(existsSync(BASELINE), `baseline exists at ${relative(ROOT, BASELINE)} (run with --write to create it)`);
if (!existsSync(BASELINE)) { console.log(`\n❌ module-size-ratchet: ${passed} passed, ${failed} failed`); process.exit(1); }
const baseline: Baseline = JSON.parse(readFileSync(BASELINE, "utf8"));
ok(baseline.threshold === THRESHOLD, `the baseline was written for this threshold (${baseline.threshold})`);

let shrank = 0;
for (const [f, n] of oversized) {
  const cap = baseline.files[f];
  if (cap === undefined) {
    ok(false, `${f} is ${n} lines and NOT in the baseline — a new module over ${THRESHOLD} lines; split it rather than baseline it`);
    continue;
  }
  ok(n <= cap, `${f}: ${n} lines, baseline ${cap}${n > cap ? ` — grew by ${n - cap}; take at least that many out, or put the change in a bounded module` : ""}`);
  if (n < cap) shrank++;
}
for (const f of Object.keys(baseline.files)) {
  if (!measured.has(f)) ok(false, `${f} is in the baseline but no longer exists — run --write to drop it`);
  else if ((measured.get(f) ?? 0) <= THRESHOLD) { ok(true, `${f} has dropped below the threshold — run --write to retire its entry`); shrank++; }
}
if (shrank > 0) console.log(`\n  ${shrank} baselined file(s) got smaller — run \`npx tsx tests/module-size-ratchet.test.ts --write\` to lock the gain in.`);

console.log(`\n${failed === 0 ? "✅" : "❌"} module-size-ratchet: ${passed} passed, ${failed} failed`);
if (failed) console.log("FAILURES:\n - " + failures.join("\n - "));
process.exit(failed === 0 ? 0 : 1);
