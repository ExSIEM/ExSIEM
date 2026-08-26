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

/**
 * A guard is a SILENT SKIP only if it can leave the process green having not
 * run the live half. Three shapes are deliberately NOT offenders:
 *   • `if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "…"` — that
 *     assigns a placeholder so the import graph loads; it skips nothing.
 *   • a guard that already exits non-zero (`process.exit(2)`) — already closed.
 *   • `return false` out of a boolean helper — that is a value, not a skip.
 * What is left is a bare `return;`, `process.exit(0)` or `skip(…)`: a green
 * exit standing in for an exercise that never ran.
 */
function silentlySkips(src: string): boolean {
  for (const m of src.matchAll(/if\s*\(\s*!\s*process\.env\.DATABASE_URL\s*\)/g)) {
    const blk = src.slice(m.index! + m[0].length, m.index! + m[0].length + 300);
    if (/^\s*\{?\s*process\.env\.DATABASE_URL\s*=/.test(blk)) continue;
    if (/process\.exit\(\s*[1-9]/.test(blk)) continue;
    if (/\breturn\s*;|process\.exit\(\s*0|\bskip\(/.test(blk)) return true;
  }
  return false;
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
  for (const [jobName, body] of dbJobs) {
    for (const m of body.matchAll(/tests\/([A-Za-z0-9._-]+\.test\.ts)/g)) {
      const file = m[1];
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
  ok(offenders.length === 0,
    offenders.length === 0
      ? "…and every one of them routes its database branch through requireLiveDb"
      : `these skip silently instead of failing closed: ${offenders.join(", ")}`);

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
