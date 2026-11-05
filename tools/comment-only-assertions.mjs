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
 *   node tools/comment-only-assertions.mjs --jobs 1     # one child at a time (COMMENT_SCAN_JOBS)
 *
 * TIME. Each requested file is run twice (working tree, stripped copy), and the
 * two big suites dominate: parser-universe and security-regression are 70–125 s
 * a run on a 2-CPU host, every other file 1–7 s. One after the other that was
 * 385–480 s, past the 420 s an assessment gives a single gate, and it timed out
 * with no verdict. The runs are independent processes in two different trees,
 * so they go through a pool (--jobs / COMMENT_SCAN_JOBS, default: the CPUs),
 * slowest first, and the report is printed in request order once every run is
 * in. The working-tree runs start before the stripping, which they do not need.
 *
 * MEMORY, and why the verdict is still the serial one. security-regression's
 * live heap is under 2 GB, but with Node's default limit (8 GB on an 8 GB host)
 * it lazily grows to 4–5 GB resident — two such runs side by side were killed by
 * the OOM killer. So when more than one runs at a time, each child gets a heap
 * limit (COMMENT_SCAN_CHILD_HEAP_MB, default 2560: it forces GC, it does not
 * shrink what a test needs), and a new child starts only while that much memory
 * is free — host or cgroup, whichever is tighter (tools/lib/memory-headroom.mjs). A limit can only make a run fail or crash, never make a failing
 * assertion pass, so anything that is not a clean zero — a crash in either run,
 * a pre-existing failure at HEAD, a behaviour claim, a worse verdict — is run
 * AGAIN, both trees, one at a time, with no limit: exactly the serial scan.
 * What is reported for that file is the re-run. --jobs 1 is the serial scan.
 */
import { readFileSync, writeFileSync, readdirSync, statSync, existsSync, mkdtempSync, mkdirSync, copyFileSync, rmSync, symlinkSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { execFileSync, spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { tmpdir, availableParallelism } from "node:os";
import { strip } from "./strip-comments.mjs";
import { memoryHeadroom } from "./lib/memory-headroom.mjs";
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
//
// EXSIEM-106-011: `git ls-files` is how "the working tree, minus what is
// ignored" is enumerated, and it needs a repository. Unpacked from a release
// ZIP there is none, and the raw failure was an opaque git error on a tool whose
// job has nothing to do with version control — the 2.1374.0 retest spent a
// prerequisite round discovering that a temporary index fixed it. Say so
// instead. Deliberately NOT falling back to a directory walk: the set would
// differ from git's (build output, local scratch files, anything ignored), and a
// scan whose file set silently depends on how it was invoked is not a gate.
let tracked;
try {
  tracked = execFileSync("git", ["-C", ROOT, "ls-files", "-co", "--exclude-standard"],
    { encoding: "utf8", maxBuffer: 64 * 1024 * 1024, stdio: ["ignore", "pipe", "pipe"] })
    .split("\n").filter(Boolean);
} catch (err) {
  const why = String(err?.stderr ?? err?.message ?? err).trim().split("\n")[0];
  console.error(`[comment-scan] cannot list the working tree: ${why}`);
  console.error("[comment-scan]");
  console.error("[comment-scan] This scan mirrors the WORKING TREE minus ignored files, which it reads from");
  console.error("[comment-scan] `git ls-files -co --exclude-standard`. That needs a git repository — so run it");
  console.error(`[comment-scan] from a checkout, or give ${ROOT} a temporary index:`);
  console.error("[comment-scan]");
  console.error("[comment-scan]     git init -q && git add -A        # a local index; nothing is committed or pushed");
  console.error("[comment-scan]");
  console.error("[comment-scan] It is not falling back to a directory walk on purpose: that set would include");
  console.error("[comment-scan] build output and local scratch files, so the scan's file set would depend on how");
  console.error("[comment-scan] it was started.");
  process.exit(1);
}
for (const rel of tracked) {
  const from = join(ROOT, rel);
  if (!existsSync(from) || statSync(from).isDirectory()) continue;
  mkdirSync(dirname(join(scratch, rel)), { recursive: true });
  copyFileSync(from, join(scratch, rel));
}
symlinkSync(join(ROOT, "node_modules"), join(scratch, "node_modules"));
console.log(`[comment-scan] mirrored ${tracked.length} working-tree file(s) into the scratch copy`);

// ── the child runs: a bounded pool ──────────────────────────────────────────
// Defined before the stripping so the working-tree runs (which read ROOT, not
// the scratch copy) are already going while the main thread strips.
// auth.ts rejects a short or low-entropy secret, so generate a real one rather
// than letting every auth-touching import fail for an avoidable reason.
const env = { ...process.env, SESSION_SECRET: process.env.SESSION_SECRET || randomBytes(48).toString("hex") };
const TIMEOUT = parseInt(flag("--timeout", "1800000"), 10) || 1_800_000;
const JOBS = Math.max(1, parseInt(flag("--jobs", process.env.COMMENT_SCAN_JOBS ?? ""), 10) || availableParallelism());
const CHILD_HEAP_MB = parseInt(process.env.COMMENT_SCAN_CHILD_HEAP_MB ?? "", 10) || 2560;
/** A child may start beside others only while its heap limit plus headroom is free. */
const ADMIT_BYTES = (CHILD_HEAP_MB + 512) * 1024 * 1024;
const MAX_OUTPUT = 256 * 1024 * 1024;
/** The environment for a pooled (parallel) child: the same, plus the heap limit. */
const capped = (e) => JOBS > 1
  ? { ...e, NODE_OPTIONS: `${e.NODE_OPTIONS ? e.NODE_OPTIONS + " " : ""}--max-old-space-size=${CHILD_HEAP_MB}` }
  : e;

/** spawnSync's contract (status, stdout, stderr; status null on a kill), without blocking the pool. */
function runChild(cwd, file, childEnv) {
  return new Promise((resolve) => {
    const child = spawn("npx", ["tsx", join("tests", file)], { cwd, env: childEnv, stdio: ["ignore", "pipe", "pipe"] });
    const out = [], err = []; let size = 0, killedFor = null;
    const take = (bucket) => (chunk) => {
      size += chunk.length;
      if (size > MAX_OUTPUT && !killedFor) { killedFor = "maxBuffer"; child.kill("SIGTERM"); return; }
      bucket.push(chunk);
    };
    child.stdout.on("data", take(out));
    child.stderr.on("data", take(err));
    const timer = setTimeout(() => { killedFor = "timeout"; child.kill("SIGTERM"); }, TIMEOUT);
    const done = (status) => {
      clearTimeout(timer);
      resolve({ status: killedFor ? null : status, stdout: Buffer.concat(out).toString("utf8"), stderr: Buffer.concat(err).toString("utf8") });
    };
    child.on("error", () => done(null));
    child.on("close", (code) => done(code));
  });
}

let running = 0; const waiting = [];
/** Run fn when a slot is free. Heavier work is queued with a higher weight and starts first. */
function pooled(weight, fn) {
  return new Promise((resolve, reject) => {
    waiting.push({ weight, go: () => { running++; fn().then(resolve, reject).finally(() => { running--; next(); }); } });
    waiting.sort((a, b) => b.weight - a.weight);
    next();
  });
}
function next() {
  while (waiting.length && (running === 0 || (running < JOBS && memoryHeadroom() >= ADMIT_BYTES))) waiting.shift().go();
}
/** Bytes of the test file — a proxy for its run time that orders the big suites first. */
const weightOf = (f) => { try { return statSync(join(ROOT, "tests", f)).size; } catch { return 0; } };

// ── 4. run both trees and diff the failures ─────────────────────────────────
/** `… 27 passed, 1 failed` — a run's own verdict, whatever name precedes it. */
const SUMMARY_LINE = /\b(\d+)\s+passed,\s*(\d+)\s+failed\b/;
/** The LAST verdict a run printed, or null when it printed none. */
function verdictOf(text) {
  let last = null;
  for (const ln of text.split("\n")) {
    const m = SUMMARY_LINE.exec(ln);
    if (m) last = { passed: Number(m[1]), failed: Number(m[2]) };
  }
  return last;
}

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
async function failuresOf(cwd, file, pooledRun = true) {
  const base = pooledRun ? capped(env) : env;
  let r = await runChild(cwd, file, base);
  // Without this, a direct CLI run recorded security-regression.test.ts as
  // "crashes at HEAD" and measured nothing — while the gate that calls this
  // tool measured it fine, because IT supplies the dummy. Two ways to run the
  // same scan that disagree about whether the biggest suite is measurable.
  if (r.status !== 0 && NEEDS_DB_URL.test(`${r.stdout ?? ""}${r.stderr ?? ""}`) && !process.env.DATABASE_URL) {
    neededDbUrl.add(file);
    r = await runChild(cwd, file, pooledRun ? capped(retryEnv) : retryEnv);
  }
  const text = `${r.stdout ?? ""}${r.stderr ?? ""}`;
  const msgs = new Set();
  for (const ln of text.split("\n")) {
    const m = /^\s*(?:❌|✗\s*FAIL:?|FAIL:)\s*(.+?)\s*$/.exec(ln);
    // A suite's own verdict is not one of its findings. Nearly every suite here
    // ends with `${failed === 0 ? "✅" : "❌"} name: N passed, M failed`, and the
    // ❌ form matched the pattern above — so each file with a real finding was
    // reported with ONE EXTRA, its own summary line, present in the stripped run
    // and absent from the clean one. The debt number came out inflated (the safe
    // direction, but wrong), and anyone fixing a file would have chased a ghost
    // that only disappears when the LAST real finding does.
    if (m && !SUMMARY_LINE.test(m[1])) msgs.add(m[1]);
  }
  // `crashed` still keys on the RAW match set, not the filtered one: a run that
  // printed a verdict got far enough to have one, so it did not crash.
  const printedAnything = SUMMARY_LINE.test(text) || msgs.size > 0;
  return { msgs, verdict: verdictOf(text), code: r.status, crashed: r.status !== 0 && !printedAnything, tail: text.slice(-1500) };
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
// `documentation:` as an explicit opt-in prefix, because the heuristic below is
// a guess and an author saying outright "this assertion is about the comment" is
// not. Everything after it is the same word-list as before.
const DOC_GATE = /^\s*documentation:|\b(documentation|document(s|ed|ing)?|recorded?|records|written down|says why|say why|noted?|explains?|explained|spelled out|is named in|is named at|named at the|are named in|rationale|reason(?:ing)? is|so it is not (?:re-)?derived|not left for|states? (?:why|that|the)|left to be rediscovered)\b/i;

/**
 * Suites whose SUBJECT is the tree or the tooling, not the product — so a
 * comment-stripped copy is a different input by construction and any difference
 * is the experiment's, not a finding.
 *
 * "Comments carry no behaviour" is the premise of this whole tool, and for
 * product code it holds. It does NOT hold for tools that read the tree:
 *
 *   · lint-ratchet.test.ts runs ESLint over the stripped copy. `eslint-disable`
 *     comments are directives, not prose — deleting them changes what ESLint
 *     reports, so the ratchet's count differs and the suite fails for a reason
 *     that has nothing to do with an assertion being satisfied by a sentence.
 *   · route-scope-ratchet.test.ts compares an allowlist against what it finds in
 *     the tree; the stripped copy is not the tree the allowlist was written for.
 *
 * Both were reported as comment-only findings and are not. Naming them here,
 * with the reason, is the difference between a known limit and a ghost the next
 * session spends an hour chasing.
 */
const TREE_SENSITIVE = new Map([
  ["lint-ratchet.test.ts", "runs ESLint over the stripped copy, where eslint-disable DIRECTIVES are gone — a real change in input, not prose"],
  ["route-scope-ratchet.test.ts", "compares an allowlist against the tree it is scanning; the stripped copy is a different tree"],
]);

// The working-tree runs need nothing from the stripped copy, so they start now
// and run while the main thread strips. Each file's stripped run is queued as
// soon as the stripped copy exists. Every run is started whatever the other one
// does (a crash at HEAD is rare, and waiting for it would serialise the pair);
// what is REPORTED is decided below exactly as the serial loop decided it.
const measuredFiles = files.filter((f) => !TREE_SENSITIVE.has(f));
const baseRuns = new Map(measuredFiles.map((f) => [f, pooled(weightOf(f), () => failuresOf(ROOT, f))]));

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


const cutRuns = new Map(measuredFiles.map((f) => [f, pooled(weightOf(f), () => failuresOf(scratch, f))]));
console.log(`[comment-scan] running ${measuredFiles.length * 2} test run(s), ${JOBS} at a time`);
const baseOf = new Map(), cutOf = new Map();
for (const f of measuredFiles) { baseOf.set(f, await baseRuns.get(f)); cutOf.set(f, await cutRuns.get(f)); }

// Anything but a clean zero is measured again exactly as the serial scan
// measured it: both trees, one run at a time, no heap limit (see MEMORY above).
if (JOBS > 1) {
  // "Did not finish" counts as not clean: a run the heap limit stops after it
  // has printed some failures is not `crashed` by the definition below, and its
  // list is short (measured: security-regression's stripped run ended 3
  // documentation gates early under a limit).
  const unfinished = (r) => r.code === null || r.code >= 128 || !r.verdict ||
    /heap out of memory|Allocation failed/i.test(r.tail);
  const recheck = measuredFiles.filter((f) => {
    const b = baseOf.get(f), c = cutOf.get(f);
    return b.crashed || c.crashed || unfinished(b) || unfinished(c) || b.msgs.size > 0 ||
      [...c.msgs].some((m) => !DOC_GATE.test(m)) ||
      Boolean(b.verdict && c.verdict && c.verdict.failed > b.verdict.failed);
  });
  for (const f of recheck) {
    console.log(`[comment-scan] re-running ${f} alone, without a heap limit, before reporting it`);
    baseOf.set(f, await failuresOf(ROOT, f, false));
    cutOf.set(f, await failuresOf(scratch, f, false));
  }
}

const report = [];
const unmeasured = [];
for (const f of files) {
  if (TREE_SENSITIVE.has(f)) {
    unmeasured.push({ file: f, why: `not covered: ${TREE_SENSITIVE.get(f)}`, tail: "" });
    console.log(`NOT COVERED  ${f} — ${TREE_SENSITIVE.get(f)}`);
    continue;
  }
  const base = baseOf.get(f);
  if (base.crashed) {
    unmeasured.push({ file: f, why: `crashes at HEAD (exit ${base.code}) before any comparison`, tail: base.tail.split("\n").slice(-8).join("\n") });
    console.log(`UNMEASURED  ${f} — crashes at HEAD (exit ${base.code}); NOTHING was compared:\n${base.tail.split("\n").slice(-6).join("\n")}`);
    continue;
  }
  const cut = cutOf.get(f);
  if (cut.crashed) {
    unmeasured.push({ file: f, why: `crashes with comments stripped (exit ${cut.code})`, tail: cut.tail.split("\n").slice(-8).join("\n") });
    console.log(`UNMEASURED  ${f} — crashed with comments stripped (exit ${cut.code}); NOTHING was compared:\n${cut.tail.split("\n").slice(-6).join("\n")}`);
    continue;
  }
  const onlyComments = [...cut.msgs].filter((m) => !base.msgs.has(m));
  // A finding the tool cannot NAME is still a finding. Some suites print their
  // failures in a shape the pattern above does not match, so the only evidence
  // that stripping the comments broke something is the verdict itself getting
  // worse. reachability-check.test.ts is exactly that: 43/0 at HEAD, 42/1
  // stripped, and not one nameable line between them. Filtering the summary out
  // of the findings list (it is a verdict, not an assertion) would otherwise
  // have turned that file from "1 finding" into "clean" — trading an inflated
  // count for a hidden one, which is the worse error.
  const worse = base.verdict && cut.verdict && cut.verdict.failed > base.verdict.failed;
  if (!onlyComments.length && worse) {
    const n = cut.verdict.failed - base.verdict.failed;
    const msg = `${n} assertion(s) fail with comments stripped and the run does not name them (HEAD ${base.verdict.passed}/${base.verdict.failed}, stripped ${cut.verdict.passed}/${cut.verdict.failed}) — run it in the scratch tree to see which`;
    console.log(`\n${f}: 1 behaviour claim(s) verified by a COMMENT, not by code (+ 0 documentation gate(s), which say so in their own message)`);
    console.log(`   • ${msg}`);
    report.push({ file: f, count: 1, documentation: 0, assertions: [msg], documentationAssertions: [], unnamed: true });
    continue;
  }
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
