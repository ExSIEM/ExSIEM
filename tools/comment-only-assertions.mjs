#!/usr/bin/env node
/**
 * Which assertions are satisfied by a COMMENT rather than by code?
 *
 * A large part of this suite pins behaviour by grepping the source that
 * implements it — `ok(/aiRecordUsage\(/.test(routeSrc), "usage is recorded on
 * the real-model path")`. That is a legitimate technique for invariants no
 * runtime test can reach cheaply, and it has one failure mode: the pattern can
 * be matched by the explanatory comment sitting next to the code instead of by
 * the code. Delete the implementation, keep the comment, and the gate stays
 * green. CLAUDE.md names this exact shape — "an assertion scoped file-wide
 * still matched after the behaviour it pinned was deleted".
 *
 * Comments carry no behaviour. So the whole suite must pass unchanged when
 * every comment is removed from the product source, and any assertion that
 * flips to red under that transformation was verifying prose.
 *
 * WHAT IT DOES
 *   1. Copies the WORKING TREE (tracked + untracked-not-ignored) into a scratch
 *      directory and symlinks node_modules. Both runs must be the same program.
 *   2. Deletes every comment in server/, shared/ and client/src. Deleted, not
 *      blanked: the suite's own stripComments() deletes too, and a
 *      distance-bounded assertion (`[\s\S]{0,400}`) reads differently against a
 *      tree where the comment is still occupying space.
 *   3. Proves per file that ONLY comments went, by transpiling before and after
 *      with minifyWhitespace (which discards comments and normalises spacing)
 *      and requiring byte-identical output, so any other difference shows up. A stripper that mis-lexes deletes real code
 *      and makes the whole experiment a fiction — the first draft of this tool
 *      did exactly that to the tail of `return /^https?:\/\//`. Files that fail
 *      the proof are reverted and reported as NOT COVERED rather than silently
 *      producing findings.
 *   4. Runs the named tests in both trees and reports every assertion that
 *      passes at HEAD and fails with comments gone.
 *
 * USAGE
 *   node tools/comment-only-assertions.mjs --files a.test.ts,b.test.ts
 *   node tools/comment-only-assertions.mjs --all        # every source-reading test
 *   node tools/comment-only-assertions.mjs --list       # print that set and exit
 *   node tools/comment-only-assertions.mjs --files x.test.ts --json out.json
 *   node tools/comment-only-assertions.mjs --keep       # keep the scratch tree
 */
import { readFileSync, writeFileSync, readdirSync, statSync, existsSync, mkdtempSync, mkdirSync, copyFileSync, rmSync, symlinkSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { execFileSync, spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { tmpdir } from "node:os";
import { strip } from "./strip-comments.mjs";
import esbuild from "esbuild";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const argv = process.argv.slice(2);
const flag = (n, d) => { const i = argv.indexOf(n); return i === -1 ? d : argv[i + 1]; };
const has = (n) => argv.includes(n);
const SOURCE_ROOTS = ["server", "shared", "client/src"];

/** Tests worth running: the ones that read product source at all. */
function sourceReadingTests() {
  const dir = join(ROOT, "tests");
  return readdirSync(dir).filter((f) => f.endsWith(".test.ts")).filter((f) => {
    const src = readFileSync(join(dir, f), "utf8");
    return /["'`](?:\.\.\/)?(?:server|shared|client\/src)\//.test(src) && /\bok\s*\(/.test(src);
  }).sort();
}

const wanted = flag("--files", null);
const files = wanted ? wanted.split(",").map((s) => s.trim()).filter(Boolean) : sourceReadingTests();
if (has("--list")) { console.log(`${files.length} source-reading test file(s)`); for (const f of files) console.log(f); process.exit(0); }

// ── 1. the scratch tree ─────────────────────────────────────────────────────
// The scratch tree mirrors the WORKING TREE, not HEAD. The two runs have to be
// the same code differing only in comments; an earlier version archived HEAD
// while running the baseline from the working tree, so an uncommitted fix made
// the tool compare two different programs and report the assertion it had just
// replaced. Tracked files plus untracked-not-ignored ones (a gate written but
// not yet committed is exactly what you want measured).
const scratch = mkdtempSync(join(process.env.COMMENT_SCAN_TMP ?? tmpdir(), "no-comments-"));
process.on("exit", () => { if (!has("--keep")) rmSync(scratch, { recursive: true, force: true }); });
const tracked = execFileSync("git", ["-C", ROOT, "ls-files", "-co", "--exclude-standard"], { encoding: "utf8", maxBuffer: 64 * 1024 * 1024 })
  .split("\n").filter(Boolean);
for (const rel of tracked) {
  const from = join(ROOT, rel);
  if (!existsSync(from) || statSync(from).isDirectory()) continue;
  mkdirSync(dirname(join(scratch, rel)), { recursive: true });
  copyFileSync(from, join(scratch, rel));
}
symlinkSync(join(ROOT, "node_modules"), join(scratch, "node_modules"));
console.log(`[comment-scan] mirrored ${tracked.length} working-tree file(s) into the scratch copy`);

// ── 2 + 3. strip, verified file by file ─────────────────────────────────────
const sources = [];
const walk = (d) => { for (const e of readdirSync(join(scratch, d))) {
  const rel = `${d}/${e}`;
  if (statSync(join(scratch, rel)).isDirectory()) walk(rel);
  else if (/\.(ts|tsx)$/.test(e) && !/\.d\.ts$/.test(e)) sources.push(rel); } };
for (const r of SOURCE_ROOTS) if (existsSync(join(scratch, r))) walk(r);

let stripped = 0, blanked = 0; const uncovered = [];
for (const rel of sources) {
  const p = join(scratch, rel);
  const src = readFileSync(p, "utf8");
  const out = strip(src);
  if (out === src) continue;
  // PROOF that only comments went: transpile both with minifyWhitespace, which
  // discards comments and normalises spacing, and require byte-identical
  // output. Anything the stripper touched beyond a comment survives into that
  // output and fails the file.
  //
  // minifyWhitespace, NOT a plain transform: esbuild's transform KEEPS comments
  // (checked — server/auth.ts round-trips with its `// connect-pg-simple
  // expects seconds` intact), so a plain comparison marks every commented file
  // as broken. It reported 327 of 650 that way before this was corrected.
  const loader = rel.endsWith("tsx") ? "tsx" : "ts";
  const opt = { loader, minifyWhitespace: true };
  let before, after;
  try { before = esbuild.transformSync(src, opt).code; }
  catch (e) { uncovered.push([rel, `original does not transpile: ${e.errors?.[0]?.text ?? e.message}`]); continue; }
  try { after = esbuild.transformSync(out, opt).code; }
  catch (e) { uncovered.push([rel, `does not parse after stripping: ${e.errors?.[0]?.text ?? e.message}`]); continue; }
  if (before !== after) { uncovered.push([rel, "transpiled output changed — the stripper removed more than comments"]); continue; }
  stripped++; blanked += src.length - out.length;
  writeFileSync(p, out);
}
console.log(`[comment-scan] stripped ${stripped}/${sources.length} source file(s), ${blanked} comment chars removed`);
if (uncovered.length) {
  console.log(`[comment-scan] ${uncovered.length} file(s) NOT stripped — assertions against them are NOT covered by this run:`);
  for (const [f, why] of uncovered) console.log(`[comment-scan]   ${f}: ${why}`);
}

// ── 4. run both trees and diff the failures ─────────────────────────────────
// auth.ts rejects a short or low-entropy secret, so generate a real one rather
// than letting every auth-touching import fail for an avoidable reason.
const env = { ...process.env, SESSION_SECRET: process.env.SESSION_SECRET || randomBytes(48).toString("hex") };
const TIMEOUT = parseInt(flag("--timeout", "1800000"), 10) || 1_800_000;

// The import-only DATABASE_URL, applied ONLY on a retry (see below).
//
// SCOPE, precisely: the CI gate (tests/comment-only-assertions.test.ts) already
// passes this dummy down when it invokes this tool, so the ratcheted lane has
// always measured security-regression.test.ts correctly. What did NOT work is
// the USAGE block at the top of this file — running the tool straight from a
// shell with no DATABASE_URL exported, which is how anyone investigating a
// finding runs it. The largest source-assertion suite in the repo then reported
// UNMEASURED, and the note further down named the cause without acting on it.
//
// Deliberately not in the base env. A DATABASE_URL that is merely SET makes
// requireLiveDb() answer "there is a database here", so a genuinely DB-backed
// test would stop skipping and start failing against a server that is not
// listening. Those files would go from measured-and-clean to UNMEASURED, which
// is a silent loss of coverage. Applying it only to a child that already died
// asking for it keeps both behaviours — and leaves an exported DATABASE_URL
// (a real one, on a developer's machine) entirely alone.
const IMPORT_ONLY_DB_URL = "postgres://ci:ci@localhost:5432/ci_import_only";
const NEEDS_DB_URL = /DATABASE_URL must be set/;
const retryEnv = { ...env, DATABASE_URL: IMPORT_ONLY_DB_URL };
/** Which files needed the dummy, so the report can say so rather than imply a plain run. */
const neededDbUrl = new Set();

/** Failure messages a run reported, as a Set. Tests print "  ❌ msg", "✗ FAIL: msg" or "  FAIL msg". */
function failuresOf(cwd, file) {
  let r = spawnSync("npx", ["tsx", join("tests", file)], { cwd, env, encoding: "utf8", timeout: TIMEOUT, maxBuffer: 256 * 1024 * 1024 });
  // Without this, a direct CLI run recorded security-regression.test.ts as
  // "crashes at HEAD" and measured nothing — while the gate that calls this
  // tool measured it fine, because IT supplies the dummy. Two ways to run the
  // same scan that disagree about whether the biggest suite is measurable.
  if (r.status !== 0 && NEEDS_DB_URL.test(`${r.stdout ?? ""}${r.stderr ?? ""}`) && !process.env.DATABASE_URL) {
    neededDbUrl.add(file);
    r = spawnSync("npx", ["tsx", join("tests", file)], { cwd, env: retryEnv, encoding: "utf8", timeout: TIMEOUT, maxBuffer: 256 * 1024 * 1024 });
  }
  const text = `${r.stdout ?? ""}${r.stderr ?? ""}`;
  const msgs = new Set();
  for (const ln of text.split("\n")) {
    const m = /^\s*(?:❌|✗\s*FAIL:?|FAIL:)\s*(.+?)\s*$/.exec(ln);
    if (m) msgs.add(m[1]);
  }
  return { msgs, code: r.status, crashed: r.status !== 0 && msgs.size === 0, tail: text.slice(-1500) };
}

// A file this run could not measure is UNMEASURED, never zero. The first
// version of this tool printed "0 comment-only assertion(s)" as its headline
// while a SKIP line above said it had compared nothing, and the ratchet gate
// read that 0 as a pass — the exact defect this tool exists to find, in the
// tool itself. security-regression.test.ts needs DATABASE_URL to be SET (it
// imports server/db.ts and never connects), so without the step-level dummy
// that ci.yml gives its own step, every child crashed and every run was empty.
/** An assertion whose own message says it is pinning an explanation rather than
 *  a behaviour. Those are legitimate: the comment is what is under test. */
const DOC_GATE = /\b(document(s|ed|ing)?|recorded?|records|written down|says why|say why|noted?|explains?|explained|spelled out|is named at|named at the|rationale|reason(?:ing)? is|so it is not (?:re-)?derived|not left for|states? (?:why|that|the)|left to be rediscovered)\b/i;

const report = [];
const unmeasured = [];
for (const f of files) {
  const base = failuresOf(ROOT, f);
  if (base.crashed) {
    unmeasured.push({ file: f, why: `crashes at HEAD (exit ${base.code}) before any comparison`, tail: base.tail.split("\n").slice(-8).join("\n") });
    console.log(`UNMEASURED  ${f} — crashes at HEAD (exit ${base.code}); NOTHING was compared:\n${base.tail.split("\n").slice(-6).join("\n")}`);
    continue;
  }
  const cut = failuresOf(scratch, f);
  if (cut.crashed) {
    unmeasured.push({ file: f, why: `crashes with comments stripped (exit ${cut.code})`, tail: cut.tail.split("\n").slice(-8).join("\n") });
    console.log(`UNMEASURED  ${f} — crashed with comments stripped (exit ${cut.code}); NOTHING was compared:\n${cut.tail.split("\n").slice(-6).join("\n")}`);
    continue;
  }
  const onlyComments = [...cut.msgs].filter((m) => !base.msgs.has(m));
  if (onlyComments.length) {
    // Split by what the assertion CLAIMS. A gate whose own message says it is
    // pinning an explanation ("…is documented at the parser", "…and the
    // absence is recorded where the condition would go") is doing its job: the
    // comment IS the subject, and counting it as debt puts the ratchet at war
    // with legitimate documentation pins. A gate that claims a BEHAVIOUR and is
    // satisfied by prose is the defect.
    const doc = onlyComments.filter((m) => DOC_GATE.test(m));
    const behaviour = onlyComments.filter((m) => !DOC_GATE.test(m));
    console.log(`\n${f}: ${behaviour.length} behaviour claim(s) verified by a COMMENT, not by code` +
      ` (+ ${doc.length} documentation gate(s), which say so in their own message)`);
    for (const m of behaviour) console.log(`   • ${m}`);
    for (const m of doc) console.log(`   · (documentation) ${m}`);
    report.push({ file: f, count: behaviour.length, documentation: doc.length, assertions: behaviour, documentationAssertions: doc });
  } else {
    // The count line is printed for EVERY measured file, findings or not. It
    // used to appear only when there was something to report, so a caller
    // parsing the counts saw nothing for a clean file and could not tell it
    // apart from a file that never ran — which is the same conflation this
    // tool exists to stop, and it fired the moment six clean files were
    // pinned at 0.
    console.log(`\n${f}: 0 behaviour claim(s) verified by a COMMENT, not by code (+ 0 documentation gate(s), which say so in their own message)`);
    console.log(`OK    ${f} (${base.msgs.size ? `${base.msgs.size} pre-existing failure(s) ignored` : "clean"})`);
    report.push({ file: f, count: 0, documentation: 0, assertions: [], documentationAssertions: [] });
  }
}
const total = report.reduce((n, r) => n + r.count, 0);
const docTotal = report.reduce((n, r) => n + (r.documentation ?? 0), 0);
const measured = files.length - unmeasured.length;
console.log(`\n[comment-scan] ${total} behaviour claim(s) verified by a COMMENT across ${report.length} file(s)` +
  ` (+ ${docTotal} documentation gate(s), not counted as debt); ${measured} of ${files.length} requested file(s) MEASURED`);
if (unmeasured.length) {
  console.log(`[comment-scan] ${unmeasured.length} requested file(s) could NOT be measured — that is not a count of zero:`);
  for (const u of unmeasured) console.log(`[comment-scan]   ${u.file}: ${u.why}`);
}
const jsonOut = flag("--json", null);
if (jsonOut) {
  writeFileSync(jsonOut, JSON.stringify({
    total, documentation: docTotal, measured, requested: files.length,
    unmeasured, uncovered: uncovered.map(([f, w]) => ({ file: f, why: w })), files: report,
  }, null, 2) + "\n");
  console.log(`[comment-scan] wrote ${jsonOut}`);
}
// Non-zero when a requested file could not be measured: a caller that reads
// only the counts must not mistake "nothing ran" for "nothing found".
process.exit(unmeasured.length ? 2 : 0);
