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
 *   • `--write` refuses to record a HIGHER count for the total, for any rule
 *     or for any file — the same three things the check reads. The baseline
 *     goes down when someone fixes something; it does not go up to make a red
 *     run green, and a fall in the total does not buy one file a higher cap.
 *     (`--allow-increase` exists for a new rule, a new directory in scope, or
 *     findings that MOVED when code was split out of one file into another,
 *     and says on the run which entries it let rise.)
 *
 *   node tools/lint-ratchet.mjs                 # npm run lint:ratchet
 *   node tools/lint-ratchet.mjs --write         # npm run lint:baseline
 *   node tools/lint-ratchet.mjs --changed       # npm run lint (changed files, readable output)
 *   node tools/lint-ratchet.mjs --json-out FILE # keep the raw eslint json
 *   LINT_RATCHET_CHUNK=60 node tools/lint-ratchet.mjs  # files per eslint process to START with; a
 *                                                # chunk that comes back under-counted is relinted
 *                                                # in halves until it does not (see lintChecked)
 *   LINT_RATCHET_JOBS=1 node tools/lint-ratchet.mjs   # eslint processes at once (default: CPUs,
 *                                                # capped at one per ~3 GB of RAM) — see "TIME" below
 *   node tools/lint-ratchet.mjs --from-json FILE # compare a saved eslint json instead of running
 *                                                # eslint (tests/lint-ratchet.test.ts proves the
 *                                                # comparison goes red with it)
 *
 * Exit codes: 0 clean, 1 new violations (or eslint errors in --changed),
 * 2 eslint itself failed (config error, crash).
 *
 * TIME. What a chunk costs is not its files: it is the TypeScript program the
 * project service builds before the first rule runs. Profiled: a chunk of 8 test
 * files takes 24 s, 15 of them in openClientFile → createProgram parsing the
 * whole project, 2 in the rules; a chunk of 60 takes 30 s. Forty chunks paid
 * that one after the other — 512 s on a CI runner, and past the 420 s an
 * assessment gives one gate, which timed out with no verdict at all.
 *
 * The chunks are independent processes over fixed, disjoint file lists, so they
 * run through a pool of LINT_RATCHET_JOBS processes and their results are
 * joined in chunk order. Nothing about a chunk changes — same files, same
 * boundaries, one process, eslint's own --concurrency still off — so the JSON,
 * the tally and the verdict are what the serial loop produced; only the wall
 * clock is shorter. The narrowing below goes through the same pool: a slot is
 * held only while an eslint process runs, never while waiting on another.
 *
 * #StumpIndustriesLLC;)
 */
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { spawn, spawnSync } from "node:child_process";
import { availableParallelism, tmpdir } from "node:os";
import { dirname, join, relative, sep } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { memoryHeadroom } from "./lib/memory-headroom.mjs";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const BASELINE = join(ROOT, "tests", "fixtures", "lint-baseline.json");
const ESLINT_BIN = join(ROOT, "node_modules", "eslint", "bin", "eslint.js");
const LINTABLE = /\.(?:[cm]?[jt]s|tsx)$/;

/**
 * How many files to re-lint at once when checking a suspected under-count.
 * Small enough that it has never lost type information on any host measured:
 * the smallest batch that ever did was 102 files.
 */
const VERIFY_BATCH = 8;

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

/**
 * eslint processes at once. Each holds a project's TypeScript program — 2.1–2.3
 * GB resident on this tree, measured — so the default is the CPU count capped at
 * one per 2.5 GB of memory available at start (the host's MemAvailable or this
 * cgroup's headroom, whichever is smaller — tools/lib/memory-headroom.mjs): 2 on
 * an idle 7 GB, 2-CPU runner, 1 on a host that is already busy.
 *
 * If the kernel kills a chunk anyway (SIGKILL: the OOM killer, on a host shared
 * with other work), the pool drops to one process and that chunk is linted
 * again — once. Same files, same single process, so the same answer; a second
 * kill is a tool failure, as before.
 */
const MEM_PER_JOB = 2.5 * 1024 ** 3;
let JOBS = Math.max(1, parseInt(process.env.LINT_RATCHET_JOBS ?? "", 10) ||
  Math.min(availableParallelism(), Math.max(1, Math.floor(memoryHeadroom() / MEM_PER_JOB))));
let running = 0; const waiting = [];
function slot() {
  return new Promise((resolve) => { waiting.push(resolve); drain(); });
}
function drain() { while (running < JOBS && waiting.length) { running++; waiting.shift()(); } }
function release() { running--; drain(); }

/** spawnSync's result shape, without blocking the event loop the pool runs on. */
function spawnAsync(cmd, args, opts) {
  return new Promise((resolve) => {
    const child = spawn(cmd, args, { ...opts, stdio: ["ignore", "pipe", "pipe"] });
    const out = [], err = [];
    child.stdout.on("data", (c) => out.push(c));
    child.stderr.on("data", (c) => err.push(c));
    child.on("error", (e) => resolve({ status: null, signal: null, stdout: "", stderr: String(e) }));
    child.on("close", (status, signal) => resolve({
      status, signal, stdout: Buffer.concat(out).toString("utf8"), stderr: Buffer.concat(err).toString("utf8"),
    }));
  });
}

/** Run eslint with the JSON formatter; returns the parsed result array. */
async function lintToJson(targets, extraArgs = [], retried = false) {
  const dir = mkdtempSync(join(tmpdir(), "lint-ratchet-"));
  const out = join(dir, "eslint.json");
  await slot();
  try {
    // Type-aware linting holds the whole TypeScript program in memory — the
    // 13.7k-line parser file and 4,000 parsers alone — and on a 7 GB CI runner
    // eslint died with FatalProcessOutOfMemory after 151 s, which the gate
    // correctly reported as a tool failure, not a lint result. Give the child
    // an explicit heap; the default (~2–4 GB depending on the host) is not
    // enough for this tree. Overridable for smaller/larger hosts.
    const heapMb = parseInt(process.env.LINT_RATCHET_HEAP_MB ?? "", 10) || 6144;
    const r = await spawnAsync(process.execPath, [`--max-old-space-size=${heapMb}`, ESLINT_BIN, "--format", "json", "-o", out, ...extraArgs, ...targets], {
      cwd: ROOT,
    });
    if (r.signal === "SIGKILL" && !retried) {
      if (JOBS > 1) {
        JOBS = 1;
        console.log("[lint-ratchet]   \u26a0 an eslint process was killed (SIGKILL — out of memory?); continuing one process at a time");
      }
      return null;
    }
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
    release();
    rmSync(dir, { recursive: true, force: true });
  }
}
/** lintToJson, with the one re-run after a SIGKILL described at JOBS. */
async function lintOnce(targets, extraArgs = []) {
  return (await lintToJson(targets, extraArgs)) ?? (await lintToJson(targets, extraArgs, true));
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
 * Lint a batch, then prove the batch actually had type information — narrowing
 * it until it does.
 *
 * typescript-eslint's type-aware rules go quiet — no error, no warning, no
 * parse failure — once a single eslint process is given more files than the
 * host can hold a program for. The file comes back with its syntactic findings
 * only. The ratchet then reads the smaller number as PROGRESS ("6 fewer
 * findings — tighten the baseline") and `--write` records the fraction, which
 * is how server/netflowRoutes.ts came to read 2 in a full run and 8 alone: its
 * six no-misused-promises had vanished and nothing said so.
 *
 * The limit is not a constant. It sat above 251 files when this tool was
 * written and had fallen below 102 by the time the tree reached 1,616 files,
 * with no single file to blame — only the cumulative weight. A fixed chunk size
 * is a number that silently rots, so the chunk is a starting point and THIS is
 * the check.
 *
 * WHAT IT CHECKS, AND WHY IT IS THE BASELINE RATHER THAN A FIXTURE. A planted
 * sentinel file was tried first and does not work: eslint's project service
 * assigns each file to its NEAREST tsconfig, so a fixture under tests/ lives in
 * the tests project and stays perfectly healthy while the root project — the
 * one holding server/ and client/src — is the one that lost its types. Measured,
 * not reasoned: at a 150-file chunk the fixture reported both its findings while
 * netflowRoutes.ts, in the same eslint process, reported 2 of 8.
 *
 * So the check reads ground truth instead. A file whose count came in BELOW the
 * baseline either got fixed or got lost, and those two look identical from
 * here. Each one is relinted in a batch of VERIFY_BATCH — far below any size
 * that has ever lost anything — and if the smaller batch finds more than the
 * chunk did, the chunk was degraded and is relinted in halves. A drop the small
 * batch agrees with is a real fix and costs one tiny lint.
 *
 * Its blind spot, stated plainly: a file the baseline holds at zero cannot drop
 * below it, so a NEW file whose findings are lost in a degraded chunk is not
 * caught here. `npm run lint` (--changed) lints exactly the files a branch
 * touched, in a batch of a handful, which is where new code is read.
 */
let narrowed = 0;
async function lintChecked(files, extraArgs, label, baseline) {
  const raw = await lintOnce(files, extraArgs);
  if (!baseline) return raw;

  const errs = (f) => f.messages.filter((m) => m.severity === 2).length;
  const seen = new Map(raw.map((f) => [rel(f.filePath), errs(f)]));
  const suspects = [];
  for (const [file, n] of seen) {
    const base = baseline.byFile[file] ?? 0;
    if (base > 0 && n < base) suspects.push(file);
  }
  if (suspects.length === 0) return raw;

  const verified = new Map();
  const batches = [];
  for (let i = 0; i < suspects.length; i += VERIFY_BATCH) batches.push(lintOnce(suspects.slice(i, i + VERIFY_BATCH), extraArgs));
  for (const batch of await Promise.all(batches)) for (const f of batch) verified.set(rel(f.filePath), errs(f));
  const lost = suspects
    .map((f) => ({ file: f, chunk: seen.get(f) ?? 0, alone: verified.get(f) ?? 0 }))
    .filter((d) => d.alone > d.chunk);
  if (lost.length === 0) return raw;

  // Nothing left to halve. At one file the batch IS the verification lint, so
  // the two disagreeing means eslint answered differently about the same file
  // twice — not a batch too big, which is the one thing narrowing can fix.
  if (files.length <= 1) {
    console.error(`\n\u2717 ${label}: ${lost[0].file} linted alone reported ${lost[0].chunk} finding(s) once and`
      + ` ${lost[0].alone} the next time.`);
    console.error("  eslint is not answering deterministically on this host, so every count it produces is a");
    console.error("  floor rather than a total, and a smaller batch cannot help. That is a tool failure, not a");
    console.error("  lint result. Give the child more heap (LINT_RATCHET_HEAP_MB, currently"
      + ` ${process.env.LINT_RATCHET_HEAP_MB ?? 6144}) and check the install:`);
    console.error(`      npx eslint ${lost[0].file}`);
    process.exit(2);
  }
  narrowed++;
  const mid = Math.ceil(files.length / 2);
  console.log(`[lint-ratchet]   \u26a0 ${label}: ${lost.length} file(s) under-counted — ${lost[0].file} read`
    + ` ${lost[0].chunk} here and ${lost[0].alone} in a batch of ${VERIFY_BATCH}. ${files.length} files is past this`
    + ` host's type-aware limit; relinting as ${mid} + ${files.length - mid}`);
  const [a, b] = await Promise.all([
    lintChecked(files.slice(0, mid), extraArgs, `${label}a`, baseline),
    lintChecked(files.slice(mid), extraArgs, `${label}b`, baseline),
  ]);
  return [...a, ...b];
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
// The baseline is read BEFORE the run, not after: lintChecked compares each
// chunk's counts against it to tell a fix from a lost checker, and a malformed
// baseline should fail in a second rather than ten minutes.
const baseline = readBaseline();
// eslint's worker concurrency is OFF on purpose. Workers each hold a smaller
// program, so `--concurrency auto` happens to dodge the type-loss below (the
// 150-file chunk that lost 18 findings single-process reported all of them
// across 4 workers, and faster) — but it splits the batch by a rule this tool
// does not control and by however many cores the runner has, so the same
// commit can be measured differently on two machines and the narrowing has no
// fixed unit to narrow. A gate whose accuracy varies with the host is not a
// gate. One process per batch, one answer.
const concurrency = process.env.LINT_CONCURRENCY ?? "off";
let results;
if (fromJson) {
  console.log(`[lint-ratchet] comparing saved eslint output ${fromJson} (eslint not run)`);
  results = JSON.parse(readFileSync(fromJson, "utf8"));
} else {
  // ONE eslint process per chunk of files, never one over the whole tree, and
  // every chunk is checked against the baseline so a chunk that lost its types
  // says so instead of reporting a smaller number (see lintChecked).
  //
  // Measured on this tree (typescript-eslint 8.69, eslint 10, TS 5.6): a single
  // invocation past the host's limit silently loses the TYPE-AWARE findings for
  // the files it reaches later — no error, no parse failure, the file just
  // comes back with its syntactic findings only. server/routes.ts reported 54
  // findings inside the whole-tree run and 771 linted on its own; ssoLogin.ts 0
  // and 5; the per-rule total for no-misused-promises read 290 across the repo
  // when routes.ts alone carries 718.
  //
  // That limit MOVES. It sat above 251 files when this tool was written; at
  // 1,616 files in scope, a 150-file chunk lost server/netflowRoutes.ts's six
  // no-misused-promises (2 in the run, 8 alone) while a 52-file batch of the
  // same files kept them — and bisecting showed no single file to blame, only
  // the cumulative weight. So the chunk size below is a STARTING POINT, not the
  // guarantee: lintChecked halves any chunk whose counts a small batch
  // disagrees with, and tests/lint-ratchet.test.ts holds the whole thing to the
  // only definition that matters — a file's count in the ratchet run equals its
  // count linted alone.
  const chunk = parseInt(process.env.LINT_RATCHET_CHUNK ?? "", 10) || 60;
  const targets = await enumerateTargets(LINT_ROOTS);
  const parts = Math.ceil(targets.length / chunk);
  console.log(`[lint-ratchet] eslint over ${LINT_ROOTS.join(", ")}: ${targets.length} files in ${parts} chunk(s) of ≤${chunk} (concurrency ${concurrency}, ${JOBS} chunk(s) at a time) …`);
  const runs = [];
  for (let i = 0; i < targets.length; i += chunk) {
    const part = targets.slice(i, i + chunk);
    const n = i / chunk + 1;
    runs.push(lintChecked(part, ["--concurrency", concurrency], `chunk ${n}/${parts}`, baseline).then((r) => {
      console.log(`[lint-ratchet]   chunk ${n}/${parts}: ${part.length} files, done at ${((Date.now() - t0) / 1000).toFixed(1)}s`);
      return r;
    }));
  }
  // Joined in chunk order, whatever order they finished in.
  results = (await Promise.all(runs)).flat();
  if (narrowed) console.log(`[lint-ratchet] ${narrowed} chunk(s) were relinted in halves after coming back under-counted.`);
  if (jsonOut) writeFileSync(jsonOut, JSON.stringify(results, null, 2));
}
const actual = tally(results);
const secs = ((Date.now() - t0) / 1000).toFixed(1);
console.log(`[lint-ratchet] ${results.length} files, ${actual.total} finding(s) in ${Object.keys(actual.byFile).length} file(s), ${secs}s`);

if (write) {
  // --write may record only what a CHECK run would accept, and the check below
  // fails on any RULE and any FILE above its baseline — the total is a notice,
  // never the verdict. This guard used to compare the total alone, which let
  // the strict half of the contract be written away: a change that adds
  // findings to one file and fixes more elsewhere LOWERS the total, so
  // `npm run lint:baseline` recorded it without a word and that file's cap
  // stayed higher for good. It happened. 2009b3a8 wrote first-time caps of 3,
  // 5 and 1 for three new route modules while the total fell 1430 → 1412;
  // three more route-split commits did the same with the total unchanged; and
  // f9ff57c6 raised prefer-const 64 → 65 while the total fell by 4. Every one
  // of those is a run the check path calls red.
  const risen = (kind, now, before) => Object.entries(now)
    .map(([name, n]) => ({ kind, name, n, base: before[name] ?? 0 }))
    .filter((r) => r.n > r.base);
  const raised = baseline
    ? [...risen("rule", actual.byRule, baseline.byRule), ...risen("file", actual.byFile, baseline.byFile)]
    : [];
  const totalRose = Boolean(baseline) && actual.total > baseline.total;
  if ((totalRose || raised.length) && !allowIncrease) {
    console.error("\n✗ Refusing to write this baseline — it raises a cap rather than lowering one:");
    if (totalRose) console.error(`    total: ${actual.total} > ${baseline.total}  (+${actual.total - baseline.total})`);
    for (const r of raised.slice(0, 25)) console.error(`    ${r.kind} ${r.name}: ${r.n} > ${r.base}  (+${r.n - r.base})`);
    if (raised.length > 25) console.error(`    … and ${raised.length - 25} more`);
    console.error("\n  The baseline records what has been FIXED; it does not go up to make a red run green,");
    console.error("  and that holds per rule and per file, not only for the sum: a total that fell does not buy");
    console.error("  one file a higher cap, and `npm run lint:ratchet` fails on the entries above regardless.");
    console.error("  Fix the new findings (npm run lint shows the ones in files you touched), or — when the rise");
    console.error("  is real and intended: a new rule, a new directory brought into scope, or findings that MOVED");
    console.error("  to a file that had none because code was split out of another — rerun with --allow-increase");
    console.error("  and say which of those it is in the commit message.");
    process.exit(1);
  }
  if (totalRose || raised.length) {
    const said = [];
    if (totalRose) said.push(`total ${baseline.total} → ${actual.total}`);
    if (raised.length) {
      const shown = raised.slice(0, 3).map((r) => `${r.name} ${r.base}→${r.n}`).join(", ");
      said.push(`${raised.length} ${raised.length === 1 ? "entry" : "entries"} raised (${shown}${raised.length > 3 ? ", …" : ""})`);
    }
    console.log(`\n⚠ --allow-increase: ${said.join("; ")}. Say why in the commit.`);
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
