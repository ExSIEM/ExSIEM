#!/usr/bin/env node
/**
 * Aggregate test runner for tests/*.test.ts.
 *
 * Why this exists: every file under tests/ is a standalone tsx script that
 * exits non-zero on failure, but `npm test` only ever ran tests/smoke.test.ts —
 * so there was no way to actually run the suite. This runs all of them and
 * reports a summary.
 *
 * Why SERIAL by default: the suite shares one Postgres database, and a number
 * of tests perform destructive DDL/TRUNCATE on shared tables as part of their
 * setup or cleanup. Running them concurrently lets one test drop or rewrite a
 * table another is mid-way through using, which produces failures that look
 * like product defects but are pure cross-talk (observed: `tenants` left with
 * 3 of its 12 columns after a parallel run). Correctness beats wall-clock here.
 * `--jobs N` is available for the DB-free subset, but is NOT safe in general.
 *
 * Usage:
 *   node tools/run-tests.cjs                 # all tests, serial
 *   node tools/run-tests.cjs --filter parser # only files matching a substring
 *   node tools/run-tests.cjs --jobs 4        # concurrent (UNSAFE for DB tests)
 *   node tools/run-tests.cjs --bail          # stop at first failure
 */
const { spawn } = require("node:child_process");
const fs = require("node:fs");
const path = require("node:path");

const argv = process.argv.slice(2);
const flag = (name, fallback) => {
  const i = argv.indexOf(name);
  return i === -1 ? fallback : argv[i + 1];
};
const has = (name) => argv.includes(name);

const TESTS_DIR = path.join(__dirname, "..", "tests");
const filter = flag("--filter", null);
const jobs = Math.max(1, parseInt(flag("--jobs", "1"), 10) || 1);
const bail = has("--bail");
const timeoutMs = parseInt(flag("--timeout", "300000"), 10) || 300_000;

if (!process.env.DATABASE_URL) {
  console.error("[run-tests] DATABASE_URL is not set — most tests need a live Postgres. Aborting.");
  process.exit(1);
}
if (!process.env.SESSION_SECRET) {
  // auth.ts rejects short/low-entropy secrets, so generate a real one rather
  // than letting every auth-touching test fail for an avoidable reason.
  process.env.SESSION_SECRET = require("node:crypto").randomBytes(48).toString("hex");
}

let files = fs.readdirSync(TESTS_DIR)
  .filter((f) => f.endsWith(".test.ts"))
  .sort();
if (filter) files = files.filter((f) => f.includes(filter));

if (files.length === 0) {
  console.error(`[run-tests] no test files matched${filter ? ` --filter ${filter}` : ""}.`);
  process.exit(1);
}

if (jobs > 1) {
  console.log(`[run-tests] WARNING: --jobs ${jobs} runs tests concurrently against a SHARED database.`);
  console.log("[run-tests] Tests that do destructive DDL will corrupt each other. Failures may be cross-talk, not real defects.");
}
console.log(`[run-tests] running ${files.length} test file(s), jobs=${jobs}\n`);

const results = [];
const started = Date.now();

function runOne(file) {
  return new Promise((resolve) => {
    const full = path.join(TESTS_DIR, file);
    const t0 = Date.now();
    // Spawn tsx directly (not via npx) and in its OWN PROCESS GROUP. `npx`
    // interposes a shell, so the old `child.kill()` on timeout killed only npx:
    // the real node process survived as a 100%-CPU orphan, and because it
    // inherited our stdio pipes, `close` never fired — the runner hung forever
    // on the very test the timeout existed to skip (observed: 71 minutes on a
    // wedged prefilter test). detached + kill(-pid) takes down the whole tree.
    const tsxBin = path.join(__dirname, "..", "node_modules", ".bin", "tsx");
    const child = spawn(tsxBin, [full], {
      env: process.env,
      stdio: ["ignore", "pipe", "pipe"],
      detached: true,
    });
    let out = "";
    let timedOut = false;
    child.stdout.on("data", (d) => { out += d; });
    child.stderr.on("data", (d) => { out += d; });

    const killGroup = () => {
      try { process.kill(-child.pid, "SIGKILL"); } catch { /* already gone */ }
      try { child.kill("SIGKILL"); } catch { /* already gone */ }
    };
    const killer = setTimeout(() => { timedOut = true; killGroup(); }, timeoutMs);

    let settled = false;
    const finish = (code) => {
      if (settled) return;
      settled = true;
      clearTimeout(killer);
      const ms = Date.now() - t0;
      const okRun = code === 0 && !timedOut;
      results.push({ file, code, ms, out });
      console.log(`${okRun ? "PASS" : "FAIL"}  ${file}  (${(ms / 1000).toFixed(1)}s)${okRun ? "" : timedOut ? "  TIMEOUT" : `  exit=${code}`}`);
      resolve(okRun);
    };
    child.on("close", (code) => finish(code));
    // Belt and braces: `exit` fires even if a leaked grandchild holds the pipes
    // open; give stragglers 2s to flush output, then settle.
    child.on("exit", (code) => setTimeout(() => finish(code ?? 1), 2000));
  });
}

(async () => {
  if (jobs === 1) {
    for (const f of files) {
      const okRun = await runOne(f);
      if (!okRun && bail) break;
    }
  } else {
    const queue = files.slice();
    const workers = Array.from({ length: jobs }, async () => {
      while (queue.length) {
        const f = queue.shift();
        if (f === undefined) break;
        const okRun = await runOne(f);
        if (!okRun && bail) { queue.length = 0; break; }
      }
    });
    await Promise.all(workers);
  }

  const failures = results.filter((r) => r.code !== 0);
  const secs = ((Date.now() - started) / 1000).toFixed(1);
  console.log(`\n${"=".repeat(60)}`);
  console.log(`  ${results.length - failures.length} passed, ${failures.length} failed  (${secs}s)`);
  console.log(`${"=".repeat(60)}`);

  if (failures.length) {
    console.log("\nFailing files:");
    for (const f of failures) console.log(`  - ${f.file} (exit ${f.code})`);
    console.log("\n--- output of first failure ---");
    console.log(failures[0].out.slice(-4000));
    process.exit(1);
  }
  process.exit(0);
})();
