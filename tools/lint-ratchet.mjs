#!/usr/bin/env node
/**
 * Lint ratchet — ESLint against a committed baseline that may only tighten.
 *
 * WHY A RATCHET. eslint.config.js turned on type-aware correctness rules
 * (no-floating-promises above all) over ~670k lines that had never been
 * linted. Thousands of pre-existing findings, and fixing them wholesale is
 * neither safe nor the point. A plain `eslint` that exits 1 on any of them is
 * a gate nobody can pass, which is the same as no gate. So the count is
 * recorded, per rule and per file, in tests/fixtures/lint-baseline.json, and
 * this tool fails when EITHER goes up. New code is held to the rules; old
 * code is held to not getting worse; and a file you clean up stays clean,
 * because its baseline entry is the number you left it at.
 *
 * THE CONTRACT.
 *   • Any rule whose count exceeds its baseline → fail, naming the rule.
 *   • Any file whose count exceeds its baseline → fail, naming the file and
 *     printing its findings. A file not in the baseline has a baseline of 0.
 *   • Total below the baseline → a notice to run `npm run lint:baseline`, so
 *     the ratchet tightens to what you fixed. Not a failure.
 *   • `--write` refuses to record a HIGHER total than the committed one. The
 *     baseline goes down when someone fixes something; it does not go up to
 *     make a red run green. (`--allow-increase` exists for adding a rule or a
 *     directory to scope, and says so on the run that uses it.)
 *
 *   node tools/lint-ratchet.mjs                 # npm run lint:ratchet
 *   node tools/lint-ratchet.mjs --write         # npm run lint:baseline
 *   node tools/lint-ratchet.mjs --changed       # npm run lint (changed files, readable output)
 *   node tools/lint-ratchet.mjs --json-out FILE # keep the raw eslint json
 *   LINT_RATCHET_CHUNK=150 node tools/lint-ratchet.mjs  # files per eslint process (see the full run:
 *                                                # one process over the whole tree loses findings)
 *   node tools/lint-ratchet.mjs --from-json FILE # compare a saved eslint json instead of running
 *                                                # eslint (tests/lint-ratchet.test.ts proves the
 *                                                # comparison goes red with it)
 *
 * Exit codes: 0 clean, 1 new violations (or eslint errors in --changed),
 * 2 eslint itself failed (config error, crash).
 *
 * #StumpIndustriesLLC;)
 */
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { tmpdir } from "node:os";
import { dirname, join, relative, sep } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const BASELINE = join(ROOT, "tests", "fixtures", "lint-baseline.json");
const ESLINT_BIN = join(ROOT, "node_modules", "eslint", "bin", "eslint.js");
const LINTABLE = /\.(?:[cm]?[jt]s|tsx)$/;

const argv = process.argv.slice(2);
const has = (f) => argv.includes(f);
const flag = (f) => { const i = argv.indexOf(f); return i === -1 ? null : argv[i + 1]; };
const write = has("--write");
const changed = has("--changed");
const allowIncrease = has("--allow-increase");
const jsonOut = flag("--json-out");
const fromJson = flag("--from-json");

// The scope lives in one place — the config — so the ratchet and `eslint .`
// cannot disagree about what is linted.
const { LINT_ROOTS } = await import(pathToFileURL(join(ROOT, "eslint.config.js")).href);

const posix = (p) => p.split(sep).join("/");
const rel = (abs) => posix(relative(ROOT, abs));

/** Run eslint with the JSON formatter; returns the parsed result array. */
function lintToJson(targets, extraArgs = []) {
  const dir = mkdtempSync(join(tmpdir(), "lint-ratchet-"));
  const out = join(dir, "eslint.json");
  try {
    // Type-aware linting holds the whole TypeScript program in memory — the
    // 13.7k-line parser file and 4,000 parsers alone — and on a 7 GB CI runner
    // eslint died with FatalProcessOutOfMemory after 151 s, which the gate
    // correctly reported as a tool failure, not a lint result. Give the child
    // an explicit heap; the default (~2–4 GB depending on the host) is not
    // enough for this tree. Overridable for smaller/larger hosts.
    const heapMb = parseInt(process.env.LINT_RATCHET_HEAP_MB ?? "", 10) || 6144;
    const r = spawnSync(process.execPath, [`--max-old-space-size=${heapMb}`, ESLINT_BIN, "--format", "json", "-o", out, ...extraArgs, ...targets], {
      cwd: ROOT,
      stdio: ["ignore", "pipe", "pipe"],
      maxBuffer: 64 * 1024 * 1024,
    });
    // 0: no errors, 1: lint errors — both produce a result file.
    // 2: eslint itself failed (bad config, crash, unparseable invocation).
    if (r.status !== 0 && r.status !== 1) {
      process.stderr.write(r.stdout ?? "");
      process.stderr.write(r.stderr ?? "");
      console.error(`\n✗ eslint exited ${r.status ?? "on signal " + r.signal} — that is a tool failure, not a lint result.`);
      process.exit(2);
    }
    if (!existsSync(out)) {
      process.stderr.write(r.stderr ?? "");
      console.error("\n✗ eslint produced no JSON output.");
      process.exit(2);
    }
    return JSON.parse(readFileSync(out, "utf8"));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

/**
 * Every file eslint would lint under the roots, decided the way eslint decides
 * it (the config's own ignores, through the ESLint API) — so chunking the run
 * cannot lint a file `eslint .` would skip, or skip one it would lint.
 */
async function enumerateTargets(roots) {
  const { ESLint } = await import("eslint");
  const eslint = new ESLint({ cwd: ROOT });
  const found = [];
  const walk = (dir) => {
    for (const e of readdirSync(dir, { withFileTypes: true })) {
      if (e.name === "node_modules" || e.name.startsWith(".")) continue;
      const p = join(dir, e.name);
      if (e.isDirectory()) walk(p);
      else if (LINTABLE.test(e.name)) found.push(p);
    }
  };
  for (const r of roots) if (existsSync(join(ROOT, r))) walk(join(ROOT, r));
  const kept = [];
  for (const f of found) if (!(await eslint.isPathIgnored(f))) kept.push(rel(f));
  return kept.sort();
}

/**
 * Count ERRORS per rule and per file. Warnings are not counted: no rule in
 * eslint.config.js is at "warn", so the only warnings are unused
 * eslint-disable directives, which are worth seeing in `npm run lint` output
 * and not worth a baseline entry. A parse failure counts as its own "rule".
 */
function tally(results) {
  const byRule = {};
  const byFile = {};
  let total = 0;
  for (const f of results) {
    if (f.messages.length === 0) continue;
    const file = rel(f.filePath);
    for (const m of f.messages) {
      if (m.severity !== 2) continue;
      const rule = m.fatal ? "(parse error)" : (m.ruleId ?? "(eslint)");
      byRule[rule] = (byRule[rule] ?? 0) + 1;
      byFile[file] = (byFile[file] ?? 0) + 1;
      total++;
    }
  }
  const sorted = (o) => Object.fromEntries(Object.entries(o).sort(([a], [b]) => a.localeCompare(b)));
  return { total, byRule: sorted(byRule), byFile: sorted(byFile) };
}

function readBaseline() {
  if (!existsSync(BASELINE)) return null;
  const b = JSON.parse(readFileSync(BASELINE, "utf8"));
  if (typeof b.total !== "number" || typeof b.byRule !== "object" || typeof b.byFile !== "object") {
    console.error(`✗ ${rel(BASELINE)} is not a { total, byRule, byFile } baseline.`);
    process.exit(2);
  }
  return b;
}

// ── --changed: lint what this branch touched, human-readable ────────────────
if (changed) {
  const git = (...a) => {
    const r = spawnSync("git", a, { cwd: ROOT, encoding: "utf8" });
    return r.status === 0 ? r.stdout : null;
  };
  // Base: LINT_BASE, else the merge-base with origin/main, else main, else
  // just the working tree against HEAD.
  let base = process.env.LINT_BASE ?? null;
  if (!base) for (const ref of ["origin/main", "main"]) {
    const mb = git("merge-base", "HEAD", ref);
    if (mb) { base = mb.trim(); break; }
  }
  const lists = [
    base ? git("diff", "--name-only", "--diff-filter=ACMR", base, "HEAD") : null,
    git("diff", "--name-only", "--diff-filter=ACMR", "HEAD"),
    git("ls-files", "--others", "--exclude-standard"),
  ];
  const files = [...new Set(lists.filter(Boolean).join("\n").split("\n").map((s) => s.trim()).filter(Boolean))]
    .filter((f) => LINTABLE.test(f))
    .filter((f) => LINT_ROOTS.some((r) => f === r || f.startsWith(r + "/")))
    .filter((f) => existsSync(join(ROOT, f)))
    .sort();
  console.log(`[lint] ${files.length} changed file(s) in scope${base ? ` (since ${base.slice(0, 12)})` : " (working tree)"}`);
  if (files.length === 0) process.exit(0);
  const heapMb = parseInt(process.env.LINT_RATCHET_HEAP_MB ?? "", 10) || 6144;
  const r = spawnSync(process.execPath, [`--max-old-space-size=${heapMb}`, ESLINT_BIN, "--no-warn-ignored", ...files], { cwd: ROOT, stdio: "inherit" });
  if (r.status !== 0) {
    console.log("\n[lint] findings above are in files this branch touched. Fix them, or — if one is a" +
      " deliberate fire-and-forget — `void promise; // reason`. The ratchet (npm run lint:ratchet)" +
      " will fail on any of these that is new.");
  }
  process.exit(r.status ?? 2);
}

// ── Full run ────────────────────────────────────────────────────────────────
const t0 = Date.now();
let results;
if (fromJson) {
  console.log(`[lint-ratchet] comparing saved eslint output ${fromJson} (eslint not run)`);
  results = JSON.parse(readFileSync(fromJson, "utf8"));
} else {
  const concurrency = process.env.LINT_CONCURRENCY ?? "off";
  // ONE eslint process per chunk of files, never one over the whole tree.
  //
  // Measured on this tree (typescript-eslint 8.69, eslint 10, TS 5.6): a single
  // invocation over ~250 files or more silently loses the TYPE-AWARE findings
  // for the files it reaches later — no error, no parse failure, the file just
  // comes back with its syntactic findings only. server/routes.ts reported 54
  // findings inside the whole-tree run and 771 linted on its own; ssoLogin.ts 0
  // and 5; the per-rule total for no-misused-promises read 290 across the repo
  // when routes.ts alone carries 718. Every subset of ≤251 files kept its
  // counts; 300 lost them; which files were in the batch did not matter. The
  // ratchet had been comparing against a baseline that recorded a fraction of
  // what is there. Chunks stay well under the cliff, and
  // tests/lint-ratchet.test.ts holds the tool to it: a file's count in the
  // ratchet run must equal its count linted alone.
  const chunk = parseInt(process.env.LINT_RATCHET_CHUNK ?? "", 10) || 150;
  const targets = await enumerateTargets(LINT_ROOTS);
  const parts = Math.ceil(targets.length / chunk);
  console.log(`[lint-ratchet] eslint over ${LINT_ROOTS.join(", ")}: ${targets.length} files in ${parts} chunk(s) of ≤${chunk} (concurrency ${concurrency}) …`);
  results = [];
  for (let i = 0; i < targets.length; i += chunk) {
    const part = targets.slice(i, i + chunk);
    const tc = Date.now();
    results.push(...lintToJson(part, ["--concurrency", concurrency]));
    console.log(`[lint-ratchet]   chunk ${i / chunk + 1}/${parts}: ${part.length} files, ${((Date.now() - tc) / 1000).toFixed(1)}s`);
  }
  if (jsonOut) writeFileSync(jsonOut, JSON.stringify(results, null, 2));
}
const actual = tally(results);
const secs = ((Date.now() - t0) / 1000).toFixed(1);
console.log(`[lint-ratchet] ${results.length} files, ${actual.total} finding(s) in ${Object.keys(actual.byFile).length} file(s), ${secs}s`);

const baseline = readBaseline();

if (write) {
  if (baseline && actual.total > baseline.total && !allowIncrease) {
    console.error(`\n✗ Refusing to write a baseline of ${actual.total}: the committed one is ${baseline.total}.`);
    console.error("  The baseline records what has been FIXED; it does not go up to make a red run green.");
    console.error("  Fix the new findings (npm run lint shows the ones in files you touched), or — only when the");
    console.error("  increase is a new rule or a new directory brought into scope — rerun with --allow-increase.");
    process.exit(1);
  }
  if (baseline && actual.total > baseline.total) {
    console.log(`\n⚠ --allow-increase: baseline rises ${baseline.total} → ${actual.total}. Say why in the commit.`);
  }
  writeFileSync(BASELINE, JSON.stringify(actual, null, 2) + "\n");
  console.log(`\n✅ wrote ${rel(BASELINE)}: total ${actual.total}, ${Object.keys(actual.byRule).length} rule(s), ${Object.keys(actual.byFile).length} file(s)`);
  process.exit(0);
}

if (!baseline) {
  console.error(`\n✗ no baseline at ${rel(BASELINE)} — run \`npm run lint:baseline\` once and commit it.`);
  process.exit(2);
}

// ── Compare ─────────────────────────────────────────────────────────────────
const ruleRegressions = Object.entries(actual.byRule)
  .map(([rule, n]) => ({ rule, n, base: baseline.byRule[rule] ?? 0 }))
  .filter((r) => r.n > r.base);
const fileRegressions = Object.entries(actual.byFile)
  .map(([file, n]) => ({ file, n, base: baseline.byFile[file] ?? 0 }))
  .filter((r) => r.n > r.base);

if (ruleRegressions.length === 0 && fileRegressions.length === 0) {
  console.log(`\n✅ no rule and no file is above its baseline (total ${actual.total}, baseline ${baseline.total}).`);
  if (actual.total < baseline.total) {
    console.log(`\n  ↓ ${baseline.total - actual.total} fewer finding(s) than the baseline records. Tighten it so they stay fixed:`);
    console.log("      npm run lint:baseline");
  }
  process.exit(0);
}

console.log("\n❌ new lint findings — the baseline allows fewer than this run produced.\n");
if (ruleRegressions.length) {
  console.log("  By rule (actual > baseline):");
  for (const r of ruleRegressions) console.log(`    ${r.rule}: ${r.n} > ${r.base}  (+${r.n - r.base})`);
}
if (fileRegressions.length) {
  console.log(`\n  By file (actual > baseline)${ruleRegressions.length ? "" : " — the totals per rule did not rise, so something moved between files"}:`);
  const byPath = new Map(results.map((f) => [rel(f.filePath), f]));
  for (const r of fileRegressions) {
    console.log(`    ${r.file}: ${r.n} > ${r.base}  (+${r.n - r.base})`);
    const msgs = byPath.get(r.file)?.messages ?? [];
    const shown = msgs.slice(0, 12);
    for (const m of shown) console.log(`        ${m.line}:${m.column}  ${m.ruleId ?? "parse error"}  ${m.message}`);
    if (msgs.length > shown.length) console.log(`        … ${msgs.length - shown.length} more — npx eslint ${r.file}`);
  }
}
console.log("\n  The findings above are the file's current total; the ones you added are among them.");
console.log("  Fix them (or `void promise; // reason` for a deliberate fire-and-forget). The baseline only goes down.");
process.exit(1);
