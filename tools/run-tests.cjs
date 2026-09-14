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
 * TENANT TEARDOWN. 75 test files create tenants; 3 removed them. A leaked test
 * tenant is not inert — it holds a full out-of-box rule library, and the audit
 * database reached 68 tenants and 112,526 correlation_rules that way, at which
 * point later tests were sharing an inflated database and timing out (the
 * multi-node delivery gate was failing at 400/600 events until its residue was
 * cleared). B52-TEST-001.
 *
 * Asking 75 files to each remember a teardown is the arrangement that produced
 * those numbers, and it cannot cover a test that crashes before its cleanup
 * line. So the runner enforces it instead: it snapshots the tenant list around
 * every file, purges whatever appeared, and NAMES the file that left it. A test
 * still owns its cleanup — the per-test report is how you find the ones that
 * do not do it — but the database no longer depends on all 75 getting it right.
 *
 * Attribution needs serial execution; under --jobs the purge still runs at the
 * end of the suite but blames nobody, because it cannot honestly tell which of
 * the concurrent files created what.
 *
 * Usage:
 *   node tools/run-tests.cjs                 # all tests, serial
 *   node tools/run-tests.cjs --filter parser # only files matching a substring
 *   node tools/run-tests.cjs --jobs 4        # concurrent (UNSAFE for DB tests)
 *   node tools/run-tests.cjs --bail          # stop at first failure
 *   node tools/run-tests.cjs --no-purge      # report leaked tenants, keep them
 *   node tools/run-tests.cjs --unwired       # only files no workflow step names (CI's catch-all lane)
 *   node tools/run-tests.cjs --unwired --list # print that set and exit
 *   node tools/run-tests.cjs --db-free       # only files that never mention a database (no DATABASE_URL needed)
 *   node tools/run-tests.cjs --db-free --list # print that set and exit
 *   node tools/run-tests.cjs --tail 6000     # chars of output printed per failing file (default 2500)
 *
 * --db-free: the subset `npm run coverage` measures. A file is in it when its
 * source mentions neither `requireLiveDb` nor `DATABASE_URL` — a textual test,
 * deliberately: a file that stubs DATABASE_URL to import server modules (the
 * smoke test does) is excluded too, because "does not mention a database" is
 * a claim that can be checked by reading the file, and "does not need one" is
 * not. DATABASE_URL is not required in this mode, and no tenant tracking runs
 * because there is no database to track.
 *
 * --unwired: the CI workflow wires gates one step per file, and 213 of 839
 * files had never been wired — two of them red for weeks (a gate broken by a
 * hoist it was pinning, and one that a CI key policy would have refused)
 * without a run to say so. The `unwired-gates` job runs this mode, so a test
 * that nobody wires still runs; wiring one by name in ci.yml moves it out of
 * this set. Comment lines in the workflows do not count as a reference.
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
const TAIL_CHARS = parseInt(flag("--tail", "2500"), 10) || 2500;
const dbFree = has("--db-free");

if (!process.env.DATABASE_URL && !dbFree) {
  console.error("[run-tests] DATABASE_URL is not set — most tests need a live Postgres. Aborting.");
  console.error("[run-tests] (--db-free runs only the files that never mention one.)");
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

if (dbFree) {
  const DB_MARKERS = ["requireLiveDb", "DATABASE_URL"];
  files = files.filter((f) => {
    const src = fs.readFileSync(path.join(TESTS_DIR, f), "utf8");
    return !DB_MARKERS.some((m) => src.includes(m));
  });
  console.log(`[run-tests] --db-free: ${files.length} test file(s) mention neither ${DB_MARKERS.join(" nor ")}`);
  if (has("--list")) { for (const f of files) console.log(f); process.exit(0); }
}

const unwired = has("--unwired");
if (unwired) {
  const wfDir = path.join(__dirname, "..", ".github", "workflows");
  const stripComments = (yaml) => yaml.split("\n").filter((l) => !/^\s*#/.test(l)).join("\n");
  const referenced = fs.readdirSync(wfDir)
    .filter((f) => /\.ya?ml$/.test(f))
    .map((f) => stripComments(fs.readFileSync(path.join(wfDir, f), "utf8")))
    .join("\n") + "\n" + fs.readFileSync(path.join(__dirname, "..", "package.json"), "utf8");
  files = files.filter((f) => !referenced.includes(f));
  console.log(`[run-tests] --unwired: ${files.length} test file(s) that no workflow step or package.json script names by file`);
  if (has("--list")) { for (const f of files) console.log(f); process.exit(0); }
  if (files.length === 0) { console.log("[run-tests] every test file is wired by name — nothing to run here."); process.exit(0); }
}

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

// ── Tenant leak tracking ─────────────────────────────────────────────────────
const noPurge = has("--no-purge");
const BASELINE_TENANTS = new Set(
  ["default", ...(process.env.EXSIEM_BASELINE_TENANTS ?? "").split(",")]
    .map((s) => s.trim()).filter(Boolean),
);
const leaks = [];              // { file, tenants: string[] }
let tenantClient = null;

async function openTenantClient() {
  if (dbFree) return null; // nothing to track: these files never open a database
  try {
    const pg = require("pg");
    const c = new pg.Client({ connectionString: process.env.DATABASE_URL });
    await c.connect();
    return c;
  } catch (e) {
    console.log(`[run-tests] tenant leak tracking unavailable (${e?.message ?? e}) — continuing without it.`);
    return null;
  }
}

async function tenantIds() {
  if (!tenantClient) return null;
  try {
    const { rows } = await tenantClient.query("SELECT id FROM tenants");
    return new Set(rows.map((r) => String(r.id)));
  } catch { return null; }
}

// The catalog-driven delete from tests/_tenant-cleanup.ts. 153 public tables
// carry a tenant_id and a hand-written list goes stale the moment one is added,
// so the set comes from information_schema — but that returns them in no order,
// and they reference each other (alerts.offense_id → offenses.id). Each pass
// therefore skips whatever is still blocked and retries it next time round; a
// pass that clears nothing raises rather than reporting a purge that did not
// happen. Kept in step with the TypeScript copy, which this cannot import.
async function purgeTenant(id) {
  const lit = `'${String(id).replace(/'/g, "''")}'`;
  await tenantClient.query(
    `DO $$
     DECLARE
       t text;
       blocked text[] := ARRAY[]::text[];
       pending text[];
       pass int := 0;
     BEGIN
       SELECT array_agg(table_name::text)
         INTO pending
         FROM information_schema.columns
        WHERE table_schema = 'public' AND column_name = 'tenant_id';
       IF pending IS NULL THEN RETURN; END IF;

       WHILE array_length(pending, 1) > 0 LOOP
         pass := pass + 1;
         blocked := ARRAY[]::text[];
         FOREACH t IN ARRAY pending LOOP
           BEGIN
             EXECUTE format('DELETE FROM public.%I WHERE tenant_id = %L', t, ${lit});
           EXCEPTION WHEN foreign_key_violation THEN
             blocked := array_append(blocked, t);
           END;
         END LOOP;
         IF array_length(blocked, 1) = array_length(pending, 1) THEN
           RAISE EXCEPTION 'purgeTenant: % table(s) still blocked by foreign keys after % pass(es): %',
             array_length(blocked, 1), pass, array_to_string(blocked, ', ');
         END IF;
         pending := blocked;
       END LOOP;
     END $$;`,
  );
  await tenantClient.query("DELETE FROM tenants WHERE id = $1", [id]);
}

async function collectLeaks(file, before) {
  if (!tenantClient || !before) return;
  const after = await tenantIds();
  if (!after) return;
  const created = [...after].filter((id) => !before.has(id) && !BASELINE_TENANTS.has(id));
  if (created.length === 0) return;
  leaks.push({ file, tenants: created });
  if (noPurge) return;
  for (const id of created) {
    try { await purgeTenant(id); }
    catch (e) { console.log(`[run-tests] could not purge ${id} (${e?.message ?? e})`); }
  }
}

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
  tenantClient = await openTenantClient();
  const suiteBaseline = await tenantIds();

  if (jobs === 1) {
    for (const f of files) {
      const before = await tenantIds();
      const okRun = await runOne(f);
      await collectLeaks(f, before);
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

  // Under --jobs, no single file can be blamed for a tenant, so sweep once
  // against the suite baseline and say plainly that attribution is missing.
  if (jobs > 1) await collectLeaks("(concurrent run — file not attributable)", suiteBaseline);

  if (tenantClient) {
    if (leaks.length === 0) {
      console.log("\n[run-tests] no test left a tenant behind.");
    } else {
      const total = leaks.reduce((n, l) => n + l.tenants.length, 0);
      console.log(`\n[run-tests] ${total} tenant(s) left behind by ${leaks.length} file(s)` +
        `${noPurge ? " (--no-purge: NOT removed)" : " — purged"}:`);
      for (const l of leaks) {
        console.log(`  ${l.file}: ${l.tenants.slice(0, 6).join(", ")}${l.tenants.length > 6 ? ` … +${l.tenants.length - 6}` : ""}`);
      }
      console.log("\n  These files should remove what they create — the runner cleaning up after");
      console.log("  them keeps the database honest but hides the omission from the test itself:");
      console.log("      import { purgeTenant, tenantResidue } from \"./_tenant-cleanup\";");
      console.log("      await purgeTenant(client, TENANT);");
      console.log("      ok((await tenantResidue(client, TENANT)).total === 0, \"no residue\");");
    }
    try { await tenantClient.end(); } catch { /* closing is best effort */ }
  }

  const failures = results.filter((r) => r.code !== 0);
  const secs = ((Date.now() - started) / 1000).toFixed(1);
  console.log(`\n${"=".repeat(60)}`);
  console.log(`  ${results.length - failures.length} passed, ${failures.length} failed  (${secs}s)`);
  console.log(`${"=".repeat(60)}`);

  if (failures.length) {
    console.log("\nFailing files:");
    for (const f of failures) console.log(`  - ${f.file} (exit ${f.code})`);
    // Every failure's tail, not just the first: the unwired-gates lane's first
    // CI run listed ten failing files and showed the output of one, so the
    // other nine had to be reproduced locally to be read at all.
    for (const f of failures) {
      console.log(`\n--- ${f.file} (exit ${f.code}) — last ${TAIL_CHARS} chars ---`);
      console.log(f.out.slice(-TAIL_CHARS));
    }
    process.exit(1);
  }
  process.exit(0);
})();
