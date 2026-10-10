/**
 * A DB-backed gate must never report a pass for a live exercise it skipped.
 *
 * The V67 external verification made the cost concrete. It ran
 * tests/offense-delete-detaches-case.test.ts with no DATABASE_URL, got exit 0,
 * and correctly refused to read that as end-to-end proof — the run had
 * executed only the source pins and printed "skipping the live exercise
 * (CI runs it)" on its way to a green exit. Exit code 0 meant two different
 * things and nothing downstream could tell them apart. The same review found
 * tests/tiering-drain-tie-ordering.test.ts printing the same WARN — and that
 * one was not wired into ci.yml at all, so "CI runs it" was simply false.
 *
 * The fix is tests/_require-live-db.ts. This gate keeps it honest on both
 * halves, because a helper nobody adopts protects nothing:
 *
 *   • STRUCTURAL — every test a DATABASE_URL-bearing CI job invokes, if it
 *     branches on DATABASE_URL at all, routes that branch through
 *     requireLiveDb. This reads ci.yml and the test sources rather than a
 *     hand-kept list, so a new DB gate added to those jobs is covered the day
 *     it lands.
 *   • BEHAVIORAL — requireLiveDb is actually run in all three modes as a
 *     child process, asserting the CI-with-no-database case exits NON-ZERO.
 *     A structural check alone would have passed against the old silent skip.
 *
 * Usage: npx tsx tests/db-gates-fail-closed.test.ts     (needs no database)
 */
import { readFileSync, existsSync, writeFileSync, unlinkSync } from "fs";
import { execFileSync } from "child_process";
import { fileURLToPath } from "url";
import { dirname, join } from "path";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

/**
 * Split ci.yml into jobs (two-space keys under `jobs:`) and keep the ones that
 * declare a job-level DATABASE_URL — those are the jobs where a skipped live
 * half is a silent hole rather than a documented local convenience.
 */
function dbBearingJobs(ci: string): Map<string, string> {
  const lines = ci.split("\n");
  const jobs = new Map<string, string>();
  let current: string | null = null;
  let buf: string[] = [];
  let inJobs = false;
  for (const line of lines) {
    if (/^jobs:\s*$/.test(line)) { inJobs = true; continue; }
    if (!inJobs) continue;
    const header = line.match(/^  ([A-Za-z0-9_-]+):\s*$/);
    if (header) {
      if (current) jobs.set(current, buf.join("\n"));
      current = header[1];
      buf = [];
      continue;
    }
    if (current) buf.push(line);
  }
  if (current) jobs.set(current, buf.join("\n"));

  const dbJobs = new Map<string, string>();
  for (const [name, body] of jobs) {
    if (/^ {6}DATABASE_URL:/m.test(body)) dbJobs.set(name, body);
  }
  return dbJobs;
}

/** Every job, DB-bearing or not — the scan below needs the ones that are NOT. */
function allJobs(ci: string): Map<string, string> {
  const lines = ci.split("\n");
  const jobs = new Map<string, string>();
  let current: string | null = null;
  let buf: string[] = [];
  let inJobs = false;
  for (const line of lines) {
    if (/^jobs:\s*$/.test(line)) { inJobs = true; continue; }
    if (!inJobs) continue;
    const header = line.match(/^  ([A-Za-z0-9_-]+):\s*$/);
    if (header) {
      if (current) jobs.set(current, buf.join("\n"));
      current = header[1];
      buf = [];
      continue;
    }
    if (current) buf.push(line);
  }
  if (current) jobs.set(current, buf.join("\n"));
  return jobs;
}

/**
 * A guard is a SILENT SKIP only if it can leave the process green having not
 * run the live half. Three shapes are deliberately NOT offenders:
 *   • `if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "…"` — that
 *     assigns a placeholder so the import graph loads; it skips nothing.
 *   • a guard that already exits non-zero (`process.exit(2)`) — already closed.
 *   • `return false` out of a boolean helper — that is a value, not a skip.
 * What is left is a bare `return;`, an exit that can be zero, or `skip(…)`: a
 * green exit standing in for an exercise that never ran.
 *
 * TWO HOLES THIS USED TO HAVE, both found by a file it DID catch. It matched
 * only the literal `process.env.DATABASE_URL` spelling, and only the literal
 * exits `process.exit(0)` and `process.exit(<1-9>)`. So:
 *
 *   • `process.exit(failed > 0 ? 1 : 0)` — the idiom this repo's own tests use
 *     to end a partial run — matched neither the zero nor the non-zero branch,
 *     and passed. Seven db-simulation tests were skipping silently through
 *     exactly that gap, plus two I had just written.
 *   • `const DATABASE_URL = process.env.DATABASE_URL; if (!DATABASE_URL) …` —
 *     one variable of indirection and the guard was invisible.
 *
 * Evading a pattern is not the same as satisfying the invariant, and a detector
 * that only recognises one spelling teaches people the spelling. So the guard
 * is now found through any alias ACTUALLY ASSIGNED from the env (never a bare
 * `if (!url)`, which would flag unrelated code), and an exit counts as closed
 * only when it is a positive integer LITERAL — anything computed could be zero.
 */

/** Local names that hold process.env.DATABASE_URL, so a guard on them counts. */
function dbEnvAliases(src: string): string[] {
  const names = new Set<string>();
  for (const m of src.matchAll(/(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*process\.env\.DATABASE_URL\b/g)) {
    names.add(m[1]);
  }
  // `const { DATABASE_URL } = process.env`
  if (/(?:const|let|var)\s*\{[^}]*\bDATABASE_URL\b[^}]*\}\s*=\s*process\.env\b/.test(src)) {
    names.add("DATABASE_URL");
  }
  return [...names];
}

function silentlySkips(src: string): boolean {
  const guards: RegExp[] = [
    /if\s*\(\s*!\s*process\.env\.DATABASE_URL\s*\)/g,
    /if\s*\(\s*process\.env\.DATABASE_URL\s*===?\s*undefined\s*\)/g,
    ...dbEnvAliases(src).map((n) => new RegExp(`if\\s*\\(\\s*!\\s*${n}\\s*\\)`, "g")),
  ];
  for (const re of guards) {
    for (const m of src.matchAll(re)) {
      const blk = src.slice(m.index! + m[0].length, m.index! + m[0].length + 400);
      // Assigning a placeholder skips nothing.
      if (/^\s*\{?\s*(?:process\.env\.)?DATABASE_URL\s*=/.test(blk)) continue;
      // Already fails closed: a throw, or an exit on a positive integer LITERAL.
      if (/\bthrow\b/.test(blk.slice(0, 200))) continue;
      if (/process\.exit\(\s*[1-9]\d*\s*\)/.test(blk)) continue;
      // Anything else that ends the run can end it green.
      if (/\breturn\s*;|process\.exit\(|\bskip\(/.test(blk)) return true;
    }
  }
  return connectFailureSkips(src);
}

/**
 * The second question, which this detector could not see for months.
 *
 * The guards above all ask "is DATABASE_URL set". Fourteen gates asked whether
 * connecting WORKS, and answered a refusal with
 *
 *     try { await client.connect(); } catch (e) {
 *       console.log("⏭  SKIP — no reachable Postgres …"); process.exit(0);
 *     }
 *
 * There is no missing environment variable anywhere in that, so every pattern
 * above misses it — and the result is the same unearned green. It surfaced
 * because tests/ticket-two-way-sync.test.ts printed that SKIP on a sandbox
 * whose Postgres had stopped, while sitting in a CI lane that starts one.
 *
 * In a DB-bearing lane a refused connection means the job is broken — Postgres
 * did not start, the role is wrong, the port is taken — and none of those are a
 * reason to report that the gate passed. requireLiveDbConnection() is the
 * fix: non-zero under CI, NOT VERIFIED locally.
 */
function connectFailureSkips(src: string): boolean {
  const lines = src.split("\n");
  for (let i = 0; i < lines.length; i++) {
    if (!/process\.exit\(\s*0\s*\)/.test(lines[i])) continue;
    const back = lines.slice(Math.max(0, i - 10), i).join("\n");
    const far = lines.slice(Math.max(0, i - 40), i).join("\n");
    if (!/\bcatch\s*(?:\([^)]*\))?\s*\{/.test(back)) continue;
    if (!/\.connect\(\)|new pg\.Client|createPool|pool\.connect/.test(far)) continue;
    // requireLiveDbConnection's own exit(0) is the fail-open half of the helper
    // and is reached only off CI, so it is not a silent skip.
    if (/requireLiveDbConnection/.test(back)) continue;
    return true;
  }
  // A catch that merely LOGS a connection failure and lets the run continue is
  // the same thing without the exit: the live assertions never execute and the
  // summary reports whatever else passed.
  for (const m of src.matchAll(/catch\s*(?:\([^)]*\))?\s*\{\s*console\.log\([^\n]*(?:unreachable|no reachable|skipped|SKIP)[^\n]*\);?\s*\}/gi)) {
    if (!/requireLiveDbConnection/.test(m[0])) return true;
  }
  return false;
}

/**
 * The files a job runs WITHOUT naming them.
 *
 * Both scans below find their candidates by regexing `tests/<name>.test.ts`
 * out of a job body, which is every file ci.yml names in a run-line. The
 * `unwired-gates` lane names almost none: its run-line is
 * `node tools/run-tests.cjs --unwired`, and the 248 files it executes are
 * computed at run time from "every test file no step and no npm script names".
 *
 * So the largest DB-bearing job in the workflow contributed nothing to the
 * scan, and a gate in it that skipped silently was invisible here — which is
 * the same shape as the two holes documented above silentlySkips(): the
 * detector recognised one spelling, and the spelling was "named in ci.yml".
 * A test is covered the day it lands only if "what CI runs" is asked of the
 * thing that decides it.
 *
 * Asked of the runner itself, with the same flags the lane uses, so the two
 * cannot disagree. `--list` touches no database.
 */
function unwiredFiles(): string[] {
  try {
    const out = execFileSync(process.execPath, [join(root, "tools", "run-tests.cjs"), "--unwired", "--list"], {
      cwd: root, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], timeout: 180_000,
    });
    return out.split("\n").map((l) => l.trim()).filter((l) => /^[A-Za-z0-9._-]+\.test\.ts$/.test(l));
  } catch {
    return [];
  }
}

function main() {
  const ciPath = join(root, ".github", "workflows", "ci.yml");
  const ci = readFileSync(ciPath, "utf8");

  console.log("\n=== ci.yml still has jobs that carry a database ===");
  const dbJobs = dbBearingJobs(ci);
  ok(dbJobs.size > 0,
    `ci.yml declares ${dbJobs.size} job(s) with a job-level DATABASE_URL — the parse still finds them`);

  console.log("\n=== every DB-backed gate those jobs run fails closed, never skips silently ===");
  const seen = new Set<string>();
  const offenders: string[] = [];
  let checked = 0;
  const unwired = unwiredFiles();
  ok(unwired.length > 100,
    `tools/run-tests.cjs --unwired names ${unwired.length} file(s) that no step does — the lane's real set is readable`);
  for (const [jobName, body] of dbJobs) {
    const named = [...body.matchAll(/tests\/([A-Za-z0-9._-]+\.test\.ts)/g)].map((m) => m[1]);
    // The unwired lane runs its computed set in ADDITION to the files it names.
    //
    // Decided on the job's RUN LINES, never on its prose. The job parser above
    // appends a job's leading comment block to the PREVIOUS job's body — the
    // paragraph explaining `unwired-gates` sits above its header, so
    // `run-tests.cjs --unwired` appears inside db-simulation's body and a prose
    // match attributed all 247 files to it. (Measured: db-simulation's body
    // mentions 89 test files, 88 of them on run lines and one only in a
    // comment, so the same flaw slightly inflates the named scan too.)
    const runsUnwired = body.split("\n")
      .filter((l) => /^\s*(?:run:|- )/.test(l) || /^\s{10,}\S/.test(l))
      .some((l) => /run-tests\.cjs --unwired(?! --list)/.test(l));
    const files = runsUnwired ? [...named, ...unwired] : named;
    for (const file of files) {
      const key = `${jobName}:${file}`;
      if (seen.has(key)) continue;
      seen.add(key);
      const abs = join(root, "tests", file);
      if (!existsSync(abs)) continue;
      const src = readFileSync(abs, "utf8");
      const usesHelper = /requireLiveDb\s*\(/.test(src);
      const skips = silentlySkips(src);
      if (!usesHelper && !skips) continue;   // does not gate on the database at all
      checked++;                              // in scope: it decides whether the live half runs
      if (!usesHelper) offenders.push(`${file} (run by job "${jobName}")`);
    }
  }
  ok(checked > 0,
    `${checked} database-gated test(s) run inside DB-bearing jobs — the scan has something to protect`);
  // ── The debt the widened scan found, as a ratchet that only shrinks ──────
  //
  // Extending the scan to the unwired lane took it from 57 files to 90 and
  // surfaced 26 that skip silently. They are not new: they have been running
  // in `unwired-gates`, which DOES provide a database, so in CI today they do
  // not skip. What the list records is which gates would go green having
  // verified nothing if that lane's database ever stopped being there — and
  // that is a demonstrated failure mode, not a hypothetical: the lane's own
  // comment in ci.yml says its first run on a bare schema failed nine files on
  // exactly that.
  //
  // Baselined rather than converted in one commit, the same shape as the lint,
  // env-reference, module-size and ExSIEM-label ratchets: a newly widened check
  // with pre-existing debt records it, refuses anything new, and only shrinks.
  // Converting one is a one-line change — `if (!requireLiveDb("…")) return;` —
  // and the list is the work queue.
  const BASELINE = join(root, "tests", "fixtures", "db-gates-fail-closed-baseline.json");
  const baseline: { note?: string; silentlySkip: string[] } = existsSync(BASELINE)
    ? JSON.parse(readFileSync(BASELINE, "utf8"))
    : { silentlySkip: [] };
  const excused = new Set(baseline.silentlySkip ?? []);
  const bare = offenders.map((o) => o.replace(/ \(run by job .*/, ""));
  const unexcused = [...new Set(bare.filter((f) => !excused.has(f)))].sort();
  const fixed = [...excused].filter((f) => !bare.includes(f)).sort();

  if (process.argv.includes("--write")) {
    // --write may only REMOVE entries. Rebuilding the list from whatever is
    // currently unexcused is how a ratchet becomes a rubber stamp, which this
    // repo has already paid for once (EXSIEM-106-006, the ExSIEM-label gate).
    if (unexcused.length > 0) {
      console.log(`\nRefusing to write ${BASELINE}.`);
      console.log("  A baseline may only shrink. These are NOT on it, so they cannot be excused by --write:");
      for (const f of unexcused) console.log(`    ${f}`);
      console.log("\n  Route the database branch through requireLiveDb instead:");
      console.log('      import { requireLiveDb } from "./_require-live-db";');
      console.log('      if (!requireLiveDb("what this gate proves")) return;   // or process.exit(0)');
      process.exit(1);
    }
    const kept = [...excused].filter((f) => bare.includes(f)).sort();
    writeFileSync(BASELINE, JSON.stringify({
      note: "Written by tests/db-gates-fail-closed.test.ts --write. Tests that gate on DATABASE_URL and can exit green without routing through requireLiveDb. This list may only SHRINK — --write refuses to add to it.",
      silentlySkip: kept,
    }, null, 2) + "\n");
    console.log(`\nWrote ${BASELINE}: ${kept.length} excused (${excused.size - kept.length} removed).`);
    process.exit(0);
  }

  ok(unexcused.length === 0,
    unexcused.length === 0
      ? `every database-gated test either routes through requireLiveDb or is on the shrink-only baseline (${excused.size} excused)`
      : `these skip silently and are NOT on the baseline: ${unexcused.join(", ")}`);
  ok(fixed.length === 0,
    fixed.length === 0
      ? "…and the baseline excuses nothing that has since been fixed"
      : `these no longer skip silently — run with --write to drop them: ${fixed.join(", ")}`);
  for (const f of [...excused].sort().slice(0, 3)) {
    ok(existsSync(join(root, "tests", f)), `baselined ${f} still exists, so the list cannot outlive what it excuses`);
  }

  // ── The hole this section closes ────────────────────────────────────────
  //
  // Everything above scans jobs that DECLARE a database. A test that skips
  // silently inside one of those is usually still fine in practice, because the
  // database is usually there. The worse case is the one that was invisible
  // here: a wholly-live suite invoked by a job with NO database at all. It can
  // never do anything, its step is green forever, and no amount of scanning
  // DB-bearing jobs will ever see it.
  //
  // Measured: tests/agent-baseline.test.ts and tests/agent-identity.test.ts sat
  // in typecheck-and-tests, which provisions no Postgres. Both printed one
  // warning line and exited 0. When agent-baseline was finally given a
  // database it came back 4-of-6 RED — three UEBA AI-agent detectors had been
  // dead code, and nothing had ever been in a position to notice.
  //
  // So: run each candidate as a real process with no DATABASE_URL and require
  // it to ASSERT SOMETHING. A step that reports nothing is a step that proves
  // nothing, whatever its exit code.
  console.log("\n=== a no-database job never runs a step that can only skip ===");
  {
    // Per STEP, not per job. A job whose body mentions DATABASE_URL anywhere is
    // not thereby a job with a database: ci.yml deliberately uses step-level
    // dummies (see the security-regression step's note), and treating one of
    // those as covering the whole job is what made the first version of this
    // scan find nothing at all.
    const dbJobNames = dbBearingJobs(ci);
    const candidates = new Map<string, string>();   // file -> job
    let stepsSeen = 0;
    for (const [jobName, body] of allJobs(ci)) {
      if (dbJobNames.has(jobName)) continue;         // the job provides one for every step
      // Steps start at `      - `; everything until the next one is that step.
      const steps = body.split(/\n(?=      - )/);
      for (const step of steps) {
        const stepHasDb = /^ {8,}DATABASE_URL:/m.test(step);
        if (stepHasDb) continue;
        for (const m of step.matchAll(/npx tsx (tests\/[A-Za-z0-9._-]+\.test\.ts)/g)) {
          const rel = m[1];
          const abs = join(root, rel);
          if (!existsSync(abs)) continue;
          stepsSeen++;
          // THIS file is not a candidate for itself. It writes a fixture that
          // calls requireLiveDb, so the predicate below matches its own source —
          // and running it as its own child recurses until the job times out.
          if (rel.endsWith("db-gates-fail-closed.test.ts")) continue;
          const src = readFileSync(abs, "utf8");
          // Only a suite that GATES on the database can be hollow for lack of
          // one. Merely mentioning DATABASE_URL is not gating — over 200 tests
          // mention it, most to assign an import-only placeholder — and booting
          // all of those would make this gate slower than everything it checks.
          // silentlySkips() is the same predicate the DB-bearing scan uses, so
          // both halves agree on what "gates on a database" means.
          if (!silentlySkips(src) && !/requireLiveDb\s*\(/.test(src)) continue;
          if (!candidates.has(rel)) candidates.set(rel, jobName);
        }
      }
    }
    // The sentinel is that the PARSE still works, not that offenders exist.
    // Zero candidates is the correct end state — it means no wholly-live suite
    // is sitting in a job that cannot run it — so asserting "> 0 candidates"
    // would turn the fixed state into a failure.
    ok(stepsSeen > 50,
      `${stepsSeen} test step(s) run in jobs with no database — the job/step parse still finds them`);
    console.log(`  · ${candidates.size} of those gate on a database and will be booted to check`);

    const hollow: string[] = [];
    for (const [rel, jobName] of candidates) {
      let out: string;
      try {
        out = execFileSync("npx", ["tsx", join(root, rel)], {
          cwd: root, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], timeout: 240_000,
          env: { ...process.env, DATABASE_URL: "", CI: "", GITHUB_ACTIONS: "" },
        });
      } catch (e: any) {
        out = `${e.stdout ?? ""}${e.stderr ?? ""}`;
      }
      // Did it assert anything at all? Any of this repo's result markers will do;
      // the point is that SOMETHING was checked, not which style was used.
      const asserted = /[✓✅✗❌]|\b\d+ passed\b|\bALL PASS\b/.test(out);
      if (!asserted) hollow.push(`${rel} (job "${jobName}") produced no assertion at all without a database`);
    }
    ok(hollow.length === 0,
      hollow.length === 0
        ? "…and every one of them still checks something — no step is green for doing nothing"
        : `these are permanently-green no-ops where CI runs them:\n      ${hollow.join("\n      ")}`);
  }

  console.log("\n=== the gate that started this is wired into a job that HAS a database ===");
  // tiering-drain-tie-ordering said "needs a live schema'd DB" and was in no
  // job at all; that is precisely the hole a source-only scan of tests misses.
  for (const file of ["offense-delete-detaches-case.test.ts", "tiering-drain-tie-ordering.test.ts"]) {
    const runners = [...dbJobs].filter(([, body]) => body.includes(`tests/${file}`)).map(([n]) => n);
    ok(runners.length > 0, `${file} is invoked by a DATABASE_URL-bearing job (${runners.join(", ") || "NONE"})`);
  }

  console.log("\n=== requireLiveDb behaves, exercised as a real process ===");
  const fixture = join(root, "tests", ".require-live-db.fixture.mts");
  writeFileSync(fixture,
    `import { requireLiveDb } from "./_require-live-db";\n` +
    `console.log("RESULT=" + requireLiveDb("the fixture exercise"));\n`);
  const run = (env: NodeJS.ProcessEnv) => {
    try {
      const out = execFileSync("npx", ["tsx", fixture], {
        cwd: root, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"],
        env: { ...process.env, ...env },
      });
      return { code: 0, out };
    } catch (e: any) {
      return { code: e.status ?? -1, out: `${e.stdout ?? ""}${e.stderr ?? ""}` };
    }
  };
  try {
    // A) CI, no database — the case the V67 review exposed. Must NOT be green.
    const ciNoDb = run({ DATABASE_URL: "", CI: "true", GITHUB_ACTIONS: "" });
    ok(ciNoDb.code !== 0,
      `CI with no DATABASE_URL exits NON-ZERO (got ${ciNoDb.code}) — a verification that never ran is not a pass`);
    ok(/needs a live database and CI provided none/.test(ciNoDb.out),
      "…and says why, naming the exercise that did not run");
    ok(!/RESULT=/.test(ciNoDb.out),
      "…and never returns to the caller, so no downstream assertion can report on unrun work");

    // GITHUB_ACTIONS alone is enough — a workflow that forgets `CI` is still CI.
    const ghNoDb = run({ DATABASE_URL: "", CI: "", GITHUB_ACTIONS: "true" });
    ok(ghNoDb.code !== 0, `GITHUB_ACTIONS=true with no DATABASE_URL also exits NON-ZERO (got ${ghNoDb.code})`);

    // B) Local, no database — the developer convenience survives, but loudly.
    const localNoDb = run({ DATABASE_URL: "", CI: "", GITHUB_ACTIONS: "" });
    ok(localNoDb.code === 0, "a laptop without Postgres still runs the source half (exit 0)");
    ok(/RESULT=false/.test(localNoDb.out), "…requireLiveDb returns false so the live half is skipped");
    ok(/NOT VERIFIED/.test(localNoDb.out) && /partial run, not a pass/.test(localNoDb.out),
      "…and the operator is told it is a partial run, not an unqualified pass");

    // C) A database present — the live half runs, wherever it runs.
    const withDb = run({ DATABASE_URL: "postgresql://unused/never-connected", CI: "true" });
    ok(withDb.code === 0 && /RESULT=true/.test(withDb.out),
      "with DATABASE_URL set it returns true — the helper gates, it does not connect");
  } finally {
    try { unlinkSync(fixture); } catch {}
  }

  console.log(`\n${passed} passed, ${failed} failed`);
  if (failed > 0) process.exit(1);
  console.log("✅ DB-backed gates fail closed — no green stands in for an unrun live exercise.");
}

main();
