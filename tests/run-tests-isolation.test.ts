/**
 * The test runner's --isolate mode makes the DB-backed suite parallel-safe by
 * construction, and this proves it stays that way.
 *
 * WHY. tools/run-tests.cjs ran the suite serially because ~490 files share one
 * database and some of them TRUNCATE, DROP or replace the tables the others are
 * mid-way through using (observed: `tenants` left with 3 of its 12 columns
 * after a parallel run; 48 of 459 files failing in one serial run from a
 * single unguarded DROP TABLE). Serial-by-discipline holds only until someone
 * passes --jobs. --isolate holds regardless: every file gets CREATE DATABASE
 * <base>_r<run>_t<N> TEMPLATE <base>, runs with DATABASE_URL rewritten to that clone,
 * and the clone is dropped afterwards. Nothing a file does can reach another.
 *
 * WHAT IS PINNED, and how each pin can go red:
 *
 *   SOURCE (no database) — the runner still clones from TEMPLATE, still
 *   rewrites DATABASE_URL for the child (the ONLY handle a test or a server it
 *   boots has on the database — remove that one line and every "isolated"
 *   file silently runs against the shared template again), still terminates
 *   stray backends and drops WITH (FORCE), still serializes CREATE under an
 *   advisory lock on a maintenance connection that is not the template, and
 *   still warns when --jobs is used without --isolate. Comment lines are
 *   stripped before matching, so a comment describing the behaviour cannot
 *   satisfy a pin the code no longer meets.
 *
 *   BEHAVIOUR (no database) — the runner is run as a real process: --help
 *   documents the flags; --keep-failed without --isolate is refused; --jobs 2
 *   without --isolate prints the UNSAFE warning and still runs; --isolate with
 *   an unreachable server aborts non-zero rather than running anything against
 *   nothing.
 *
 *   LIVE (needs DATABASE_URL + CREATEDB; requireLiveDb) — two fixture files
 *   that BOTH TRUNCATE the same table and then write their own rows for ~2 s
 *   are run concurrently under --isolate --jobs 2. Both must pass, each must
 *   see only its own rows, each must report a different clone as
 *   current_database(), and no clone may survive the run. Two runner
 *   PROCESSES on one template each finish in a clone of their own. A later run
 *   sweeps a clone only when its runner's session is gone — not one in use,
 *   kept, unmarked, or with an old fixed name. Then --keep-failed keeps a
 *   failing file's clone (with the row it wrote in it) and no later run
 *   removes it, and a template with a session on it is
 *   refused loudly with the session listed. Finally the same pair is run
 *   WITHOUT --isolate: only the warning is asserted, never a failure — a
 *   shared-database race can pass by luck, and a gate must not depend on luck.
 *
 * Red-proof (done, then restored): make childEnv() stop rewriting DATABASE_URL.
 * The source pin goes red, and the live pair collides — both fixtures report
 * the template as current_database() and see each other's rows.
 *
 * Run:  npx tsx tests/run-tests-isolation.test.ts
 */
import { readFileSync, writeFileSync, unlinkSync, mkdtempSync, rmSync, existsSync } from "fs";
import { spawnSync, spawn } from "child_process";
import { dirname, join } from "path";
import { tmpdir } from "os";
import { fileURLToPath } from "url";
import { requireLiveDb } from "./_require-live-db";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const RUNNER = join(root, "tools", "run-tests.cjs");
const TESTS = join(root, "tests");

let passed = 0, failed = 0;
function ok(cond: unknown, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

/** Run the runner as a real process. `env` overrides are applied on top of ours. */
function runRunner(args: string[], env: Record<string, string> = {}, timeoutMs = 120_000) {
  const r = spawnSync(process.execPath, [RUNNER, ...args], {
    cwd: root, encoding: "utf8", timeout: timeoutMs,
    env: { ...process.env, ...env },
  });
  return { code: r.status ?? -1, out: `${r.stdout ?? ""}${r.stderr ?? ""}` };
}

/** The same, without blocking — so two runner processes can be alive at once. */
function startRunner(args: string[], env: Record<string, string> = {}, timeoutMs = 180_000): Promise<{ code: number; out: string }> {
  return new Promise((resolve) => {
    const c = spawn(process.execPath, [RUNNER, ...args], { cwd: root, env: { ...process.env, ...env } });
    let out = "";
    c.stdout.on("data", (d) => { out += String(d); });
    c.stderr.on("data", (d) => { out += String(d); });
    const t = setTimeout(() => c.kill("SIGKILL"), timeoutMs);
    c.on("close", (code) => { clearTimeout(t); resolve({ code: code ?? -1, out }); });
  });
}

const UNREACHABLE = "postgresql://nobody:nothing@127.0.0.1:1/never_connected";

// Fixtures live under tests/ because the runner only reads tests/*.test.ts.
// Dot-prefixed, distinct prefixes per step (so --filter picks exactly one set),
// always removed in `finally`.
const TRIVIAL = join(TESTS, ".isolation-trivial.test.ts");
const PAIR_A = join(TESTS, ".isolation-pair-a.test.ts");
const PAIR_B = join(TESTS, ".isolation-pair-b.test.ts");
const FAILER = join(TESTS, ".isolation-fail.test.ts");
const PROBE_TABLE = "run_tests_isolation_probe";

/** Both pair fixtures TRUNCATE the same table, then write 20 rows of their own
 *  over ~2 s (so two of them overlap), then check what the table holds. Each
 *  reports what it saw as JSON so the gate can read it back. */
function pairFixture(who: string): string {
  return `import pg from "pg";
import { writeFileSync } from "fs";
import { join } from "path";
const WHO = ${JSON.stringify(who)};
const N = 20;
const c = new pg.Client({ connectionString: process.env.DATABASE_URL, application_name: "isolation-pair-" + WHO });
await c.connect();
await c.query("TRUNCATE ${PROBE_TABLE}");
for (let i = 0; i < N; i++) {
  await c.query("INSERT INTO ${PROBE_TABLE} (who) VALUES ($1)", [WHO]);
  await new Promise((r) => setTimeout(r, 100));
}
const { rows } = await c.query("SELECT who FROM ${PROBE_TABLE} ORDER BY id");
const db = (await c.query("SELECT current_database() AS db")).rows[0].db;
await c.end();
const foreign = rows.filter((r) => r.who !== WHO).length;
writeFileSync(join(process.env.ISOLATION_PROBE_OUT, WHO + ".json"), JSON.stringify({ who: WHO, db, rows: rows.length, foreign }));
if (foreign > 0 || rows.length !== N) {
  console.log("  ✗ FAIL: " + WHO + " saw " + rows.length + " row(s), " + foreign + " written by another file, in " + db);
  process.exit(1);
}
console.log("  ✓ " + WHO + ": " + N + " own rows and nobody else's, in " + db);
`;
}

const FAIL_FIXTURE = `import pg from "pg";
const c = new pg.Client({ connectionString: process.env.DATABASE_URL });
await c.connect();
await c.query("INSERT INTO ${PROBE_TABLE} (who) VALUES ('kept-for-debugging')");
console.log("wrote one row into " + (await c.query("SELECT current_database() AS db")).rows[0].db + ", now failing on purpose");
await c.end();
process.exit(1);
`;

async function main() {
  // Pins match CODE, not prose: a comment that still says "TEMPLATE" after the
  // clone became a plain CREATE DATABASE must not keep this green.
  const src = readFileSync(RUNNER, "utf8");
  const code = src.split("\n").filter((l) => !/^\s*(\/\/|\*|\/\*)/.test(l)).join("\n");

  console.log("\n=== source: --isolate clones from TEMPLATE, rewrites DATABASE_URL, drops with FORCE ===");
  ok(/CREATE DATABASE \$\{qi\(db\)\} TEMPLATE \$\{qi\(templateDb\)\}/.test(code),
    "the clone is CREATE DATABASE <clone> TEMPLATE <base> — a file copy of the configured database, not an empty one");
  ok(/DATABASE_URL:\s*clone\.url/.test(code),
    "the child's DATABASE_URL is rewritten to the clone — the only handle a test (or a server it boots) has on the database");
  ok(/\.\.\.process\.env,\s*\n?\s*DATABASE_URL:\s*clone\.url/.test(code),
    "…on top of the runner's own environment, so everything else a test needs still reaches it");
  ok(/ALLOW_DESTRUCTIVE_DB_TESTS:\s*process\.env\.ALLOW_DESTRUCTIVE_DB_TESTS \?\? "1"/.test(code),
    "…and the clone is declared disposable to tests/_destructive-guard.ts unless the operator decided otherwise");
  ok(/pg_terminate_backend\(pid\) FROM pg_stat_activity WHERE datname = \$1 AND pid <> pg_backend_pid\(\)/.test(code),
    "stray backends on a clone are terminated before the drop");
  ok(/FROM pg_stat_activity WHERE datname = \$1 AND pid <> pg_backend_pid\(\) AND backend_type <> 'autovacuum worker'/.test(code),
    "the busy-template pre-check does not count autovacuum workers (PostgreSQL stops those itself for the clone; counting one aborted CI with a phantom second session)");
  ok(/DROP DATABASE IF EXISTS \$\{qi\(db\)\}\$\{force \? " WITH \(FORCE\)" : ""\}/.test(code) && /serverVersionNum >= 130000/.test(code),
    "…and the clone is dropped WITH (FORCE) on PG ≥ 13 (plain drop with retries below that)");
  ok(/for \(const maint of \["postgres", "template1"\]\)/.test(code) && /urlForDb\(process\.env\.DATABASE_URL, maint\)/.test(code),
    "the runner's own connection under --isolate goes to postgres/template1, never the template (a session on it would block every CREATE)");
  ok(/pg_advisory_lock\(\$1::bigint\)/.test(code) && /pg_advisory_unlock\(\$1::bigint\)/.test(code) && /return serialized\(async \(\) =>/.test(code),
    "CREATE statements are serialized: one maintenance connection, one JS mutex, one advisory lock across runner processes");
  ok(/e\?\.code === "55006"/.test(code) && /await templateBusy\(/.test(code) && /process\.exit\(1\)/.test(code),
    "a busy template (55006, or sessions still present after the grace) aborts the run loudly instead of being worked around");
  ok(/if \(!okRun && keepFailed\)/.test(code) && /keptClones\.push/.test(code),
    "--keep-failed keeps the clone of a failing file (and only a failing file)");
  ok(/jobs > 1 && !isolate/.test(code) && /WARNING: --jobs \$\{jobs\} runs tests concurrently against a SHARED database/.test(code),
    "--jobs without --isolate still prints the UNSAFE warning");
  ok(/!templateTenants\.has\(id\)/.test(code) && /leaks\.push\(\{ file, tenants: created \}\)/.test(code),
    "tenant attribution under --isolate diffs the clone against the template's tenants per file — exact, since the clone was private");
  ok(/ISOLATION \(--isolate\)/.test(src) && /--keep-failed/.test(src) && /--isolate --jobs 3/.test(src),
    "the header comment documents --isolate, --keep-failed and the safe parallel form");

  console.log("\n=== behaviour, no database: usage, refusals, the warning ===");
  const help = runRunner(["--help"]);
  ok(help.code === 0 && /--isolate/.test(help.out) && /--keep-failed/.test(help.out) && /--jobs/.test(help.out) && /TEMPLATE/.test(help.out),
    "--help exits 0 and documents --isolate, --keep-failed, --jobs and the TEMPLATE clone");
  const keepAlone = runRunner(["--keep-failed"], { DATABASE_URL: UNREACHABLE });
  ok(keepAlone.code === 1 && /--keep-failed only means something with --isolate/.test(keepAlone.out),
    "--keep-failed without --isolate is refused (there is no clone to keep)");

  writeFileSync(TRIVIAL, `console.log("trivial fixture ran");\n`);
  try {
    const warned = runRunner(["--jobs", "2", "--filter", ".isolation-trivial"], { DATABASE_URL: UNREACHABLE });
    ok(warned.code === 0 && /trivial fixture ran|PASS  \.isolation-trivial\.test\.ts/.test(warned.out),
      "--jobs 2 without --isolate still runs the files (a DB-free file passes with an unreachable DATABASE_URL)");
    ok(/WARNING: --jobs 2 runs tests concurrently against a SHARED database/.test(warned.out) && /Add --isolate/.test(warned.out),
      "…and prints the UNSAFE warning, pointing at --isolate");
    const isolatedNoDb = runRunner(["--isolate", "--filter", ".isolation-trivial"], { DATABASE_URL: UNREACHABLE });
    ok(isolatedNoDb.code === 1 && /--isolate needs a maintenance connection/.test(isolatedNoDb.out) && !/PASS  \.isolation-trivial/.test(isolatedNoDb.out),
      "--isolate with an unreachable server aborts non-zero before running anything");
  } finally {
    try { unlinkSync(TRIVIAL); } catch {}
  }

  console.log("\n=== live: two TRUNCATE-ing files under --isolate --jobs 2 each see only their own rows ===");
  if (!requireLiveDb("the --isolate collision check")) return finish();

  const pg = (await import("pg")).default;
  const baseUrl = process.env.DATABASE_URL!;
  const baseDb = decodeURIComponent(new URL(baseUrl).pathname.slice(1));
  const maintUrl = (() => { const u = new URL(baseUrl); u.pathname = "/postgres"; return u.href; })();
  const sql = async (url: string, text: string, values: unknown[] = []) => {
    const c = new pg.Client({ connectionString: url, application_name: "run-tests-isolation gate" });
    await c.connect();
    try { return (await c.query(text, values)).rows; } finally { await c.end(); }
  };
  // Every database a runner could have made from this template: the run-named
  // clones (<base>_r<run>_t<N>) and the old fixed names (<base>_t<N>).
  const cloneName = new RegExp(`^${baseDb.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}_(r[0-9a-f]{8}_)?t\\d+$`);
  const clonesNamed = async () => (await sql(maintUrl, "SELECT datname FROM pg_database ORDER BY datname")).map((r: any) => r.datname as string).filter((d) => cloneName.test(d));
  const dropDb = async (db: string) => { try { await sql(maintUrl, `DROP DATABASE IF EXISTS "${db.replace(/"/g, '""')}" WITH (FORCE)`); } catch {} };
  const readProbe = (dir: string, who: string) => JSON.parse(readFileSync(join(dir, `${who}.json`), "utf8")) as { who: string; db: string; rows: number; foreign: number };

  // The table both fixtures fight over is created in the template ONCE and
  // over a connection that is closed again before the runner starts (an open
  // session on the template blocks every CREATE … TEMPLATE, by design).
  await sql(baseUrl, `CREATE TABLE IF NOT EXISTS ${PROBE_TABLE} (id serial PRIMARY KEY, who text NOT NULL)`);
  const outDir = mkdtempSync(join(tmpdir(), "exsiem-isolation-"));
  writeFileSync(PAIR_A, pairFixture("a"));
  writeFileSync(PAIR_B, pairFixture("b"));
  try {
    const iso = runRunner(["--isolate", "--jobs", "2", "--filter", ".isolation-pair"], { ISOLATION_PROBE_OUT: outDir }, 180_000);
    ok(iso.code === 0 && /PASS  \.isolation-pair-a\.test\.ts/.test(iso.out) && /PASS  \.isolation-pair-b\.test\.ts/.test(iso.out),
      `both files pass under --isolate --jobs 2 (exit ${iso.code})`);
    ok(!/WARNING: --jobs 2 runs tests concurrently against a SHARED database/.test(iso.out) && /--jobs 2 is safe here/.test(iso.out),
      "…without the UNSAFE warning: the runner says this parallel mode is safe");
    const a = existsSync(join(outDir, "a.json")) ? readProbe(outDir, "a") : null;
    const b = existsSync(join(outDir, "b.json")) ? readProbe(outDir, "b") : null;
    ok(a !== null && b !== null, "both files reported what they saw");
    if (a && b) {
      ok(a.rows === 20 && a.foreign === 0 && b.rows === 20 && b.foreign === 0,
        `each saw exactly its own 20 rows and none of the other's (a: ${a.rows}/${a.foreign} foreign, b: ${b.rows}/${b.foreign} foreign)`);
      ok(a.db !== b.db && a.db !== baseDb && b.db !== baseDb && /_r[0-9a-f]{8}_t[12]$/.test(a.db) && /_r[0-9a-f]{8}_t[12]$/.test(b.db),
        `each ran in its own clone, neither in the template (a: ${a.db}, b: ${b.db}, template: ${baseDb})`);
    }
    ok(/--isolate: 2 clone\(s\) of "/.test(iso.out) && /create avg \d+ ms/.test(iso.out) && /drop avg \d+ ms/.test(iso.out),
      "the run reports the clone create/drop overhead");
    const after = await clonesNamed();
    ok(after.length === 0, `no clone survives the run (found: ${after.join(", ") || "none"})`);
    const tplRows = await sql(baseUrl, `SELECT count(*)::int AS n FROM ${PROBE_TABLE}`);
    ok(tplRows[0].n === 0, `the template itself was never written to (${tplRows[0].n} row(s) in its probe table)`);

    // Two runner PROCESSES on the same template, each with one file — so each
    // one's clone is its "first". They used to share the name <base>_t1: the
    // second runner found the first one's clone, called it left over from an
    // aborted run and force-dropped it under the test that was using it.
    console.log("\n=== live: two runner processes on one template never touch each other's clones ===");
    const out2 = mkdtempSync(join(tmpdir(), "exsiem-isolation-2-"));
    try {
      const first = startRunner(["--isolate", "--filter", ".isolation-pair-a"], { ISOLATION_PROBE_OUT: out2 });
      await new Promise((r) => setTimeout(r, 1500));
      const second = startRunner(["--isolate", "--filter", ".isolation-pair-b"], { ISOLATION_PROBE_OUT: out2 });
      const [r1, r2] = await Promise.all([first, second]);
      ok(r1.code === 0 && /PASS  \.isolation-pair-a\.test\.ts/.test(r1.out), `the first runner's file passes while a second runner starts on the same template (exit ${r1.code})`);
      ok(r2.code === 0 && /PASS  \.isolation-pair-b\.test\.ts/.test(r2.out), `…and so does the second runner's (exit ${r2.code})`);
      ok(!/dropping it/.test(r1.out) && !/dropping it/.test(r2.out), "neither runner dropped a clone it did not create");
      const a2 = existsSync(join(out2, "a.json")) ? readProbe(out2, "a") : null;
      const b2 = existsSync(join(out2, "b.json")) ? readProbe(out2, "b") : null;
      ok(a2 !== null && b2 !== null && a2.db !== b2.db && a2.rows === 20 && b2.rows === 20 && a2.foreign === 0 && b2.foreign === 0,
        `each ran to the end in a clone of its own (a: ${a2?.db ?? "no report"}, b: ${b2?.db ?? "no report"})`);
      ok((await clonesNamed()).length === 0, "…and both cleaned up after themselves");
    } finally {
      rmSync(out2, { recursive: true, force: true });
    }
  } finally {
    try { unlinkSync(PAIR_A); } catch {}
    try { unlinkSync(PAIR_B); } catch {}
  }

  // A clone is dropped by a run that did not make it only when the server says
  // the run that did is gone. Each case below is a database a naive "matches
  // my prefix" cleanup would have destroyed.
  console.log("\n=== live: only a clone whose runner is provably gone is swept ===");
  {
    const HELD = "4611686018000000001", FREE = "4611686018000000002";
    const inUse = `${baseDb}_r0a0a0a0a_t1`, abandoned = `${baseDb}_r0b0b0b0b_t1`, keptOne = `${baseDb}_r0c0c0c0c_t1`,
      otherMaint = `${baseDb}_r0d0d0d0d_t1`, unmarked = `${baseDb}_r0e0e0e0e_t1`, oldName = `${baseDb}_t7`;
    const holder = new pg.Client({ connectionString: maintUrl, application_name: "run-tests-isolation gate (a live runner)" });
    await holder.connect();
    writeFileSync(TRIVIAL, `console.log("trivial fixture ran");\n`);
    try {
      await holder.query("SELECT pg_advisory_lock($1::bigint)", [HELD]);
      for (const [db, note] of [
        [inUse, `exsiem run-tests clone run=0a0a0a0a lock=${HELD} maint=postgres`],
        [abandoned, `exsiem run-tests clone run=0b0b0b0b lock=${FREE} maint=postgres`],
        [keptOne, `exsiem run-tests clone run=0c0c0c0c lock=${FREE} maint=postgres kept=1`],
        [otherMaint, `exsiem run-tests clone run=0d0d0d0d lock=${FREE} maint=template1`],
        [unmarked, null],
        [oldName, null],
      ] as Array<[string, string | null]>) {
        await dropDb(db);
        await sql(maintUrl, `CREATE DATABASE "${db}"`);
        if (note) await sql(maintUrl, `COMMENT ON DATABASE "${db}" IS '${note}'`);
      }
      const sweep = runRunner(["--isolate", "--filter", ".isolation-trivial"], {}, 120_000);
      const left = await clonesNamed();
      ok(sweep.code === 0, `the run itself passes (exit ${sweep.code})`);
      ok(left.includes(inUse), "a clone whose runner still holds its run lock is left alone — it is in use");
      ok(!left.includes(abandoned) && sweep.out.includes(`${abandoned} belongs to run 0b0b0b0b, whose runner is gone — dropping it`),
        "a clone whose runner's session has ended is dropped, and the run says whose it was");
      ok(left.includes(keptOne), "a clone kept by --keep-failed is left for the operator");
      ok(left.includes(otherMaint), "a clone locked from another maintenance database is left alone (its lock cannot be judged from here)");
      ok(left.includes(unmarked), "a database that only LOOKS like a run clone, with no owner recorded, is left alone");
      ok(left.includes(oldName) && /old fixed clone names exist/.test(sweep.out) && sweep.out.includes(oldName),
        "a database with an old fixed clone name is reported and not dropped");
      await holder.query("SELECT pg_advisory_unlock($1::bigint)", [HELD]);
      const sweep2 = runRunner(["--isolate", "--filter", ".isolation-trivial"], {}, 120_000);
      ok(sweep2.code === 0 && !(await clonesNamed()).includes(inUse), "once that runner's lock is released, the next run sweeps its clone");
    } finally {
      try { await holder.end(); } catch {}
      try { unlinkSync(TRIVIAL); } catch {}
      for (const db of [inUse, abandoned, keptOne, otherMaint, unmarked, oldName]) await dropDb(db);
    }
  }

  console.log("\n=== live: --keep-failed keeps the failing file's clone, and no later run removes it ===");
  writeFileSync(FAILER, FAIL_FIXTURE);
  try {
    const kept = runRunner(["--isolate", "--keep-failed", "--filter", ".isolation-fail"], {}, 120_000);
    const keptDb = /→ {2}(\S+_r[0-9a-f]{8}_t1)\b/.exec(kept.out)?.[1] ?? "(the run named no kept clone)";
    ok(kept.code === 1 && /FAIL  \.isolation-fail\.test\.ts/.test(kept.out), `the failing file still fails the run (exit ${kept.code})`);
    ok(new RegExp(`--keep-failed: 1 clone\\(s\\) kept for debugging`).test(kept.out) && kept.out.includes(`→  ${keptDb}`) && /DROP DATABASE "/.test(kept.out),
      "…and the run names the kept clone and how to remove it");
    const present = (await clonesNamed()).includes(keptDb);
    ok(present, `${keptDb} still exists after the run`);
    if (present) {
      const u = new URL(baseUrl); u.pathname = `/${keptDb}`;
      const rows = await sql(u.href, `SELECT who FROM ${PROBE_TABLE}`);
      ok(rows.length === 1 && rows[0].who === "kept-for-debugging", "…with the row the failing file wrote, for the post-mortem");
    }
    unlinkSync(FAILER);
    writeFileSync(TRIVIAL, `console.log("trivial fixture ran");\n`);
    const reuse = runRunner(["--isolate", "--filter", ".isolation-trivial"], {}, 120_000);
    ok(reuse.code === 0 && !/dropping it/.test(reuse.out), `the next --isolate run passes without dropping anything (exit ${reuse.code})`);
    ok((await clonesNamed()).includes(keptDb), "…and the kept clone is still there: it is the operator's until they drop it");
  } finally {
    try { unlinkSync(FAILER); } catch {}
    try { unlinkSync(TRIVIAL); } catch {}
    for (const db of await clonesNamed()) {
      try { await sql(maintUrl, `DROP DATABASE "${db.replace(/"/g, '""')}" WITH (FORCE)`); } catch {}
    }
  }

  // ── EXSIEM-106-009 ────────────────────────────────────────────────────────
  // "The full regression runner is too slow for reliable release completion"
  // is not actionable from one wall-clock total, which is all the summary used
  // to print. Every file's duration was already measured and then thrown away,
  // so a release engineer whose run hit a time limit could not tell whether 400
  // files each cost a little or four cost nearly all of it — the per-file PASS
  // lines scroll past in the thousands.
  console.log("\n=== the summary says WHERE the time went, not just how much ===");
  {
    writeFileSync(TRIVIAL, `console.log("trivial fixture ran");\n`);
    const SLOW = join(TESTS, ".isolation-slow.test.ts");
    writeFileSync(SLOW, `await new Promise((r) => setTimeout(r, 2500));\nconsole.log("slow fixture ran");\n`);
    try {
      const run = runRunner(["--filter", ".isolation-"], {}, 120_000);
      ok(run.code === 0, `the two fixtures ran  [exit ${run.code}]`);
      ok(/^Slowest files \(\d+ of \d+, [\d.]+s = \d+% of [\d.]+s of file time\):$/m.test(run.out),
        `the summary names the slowest files and their share of the run  [${(run.out.split("\n").find((l) => l.startsWith("Slowest files")) ?? "absent").slice(0, 100)}]`);
      const slowLine = run.out.split("\n").find((l) => /\.isolation-slow\.test\.ts/.test(l) && /^\s+[\d.]+s\s/.test(l)) ?? "";
      const trivialLine = run.out.split("\n").find((l) => /\.isolation-trivial\.test\.ts/.test(l) && /^\s+[\d.]+s\s/.test(l)) ?? "";
      ok(slowLine !== "" && trivialLine !== "" && run.out.indexOf(slowLine) < run.out.indexOf(trivialLine),
        `…slowest first, so the file to look at is the first one listed  [${slowLine.trim()} before ${trivialLine.trim()}]`);
      ok(/the per-file kill timeout is \d+s \(--timeout\)/.test(run.out),
        "…and it names the per-file budget that is already enforced, so the number is not just advice");
    } finally {
      try { unlinkSync(SLOW); } catch {}
      try { unlinkSync(TRIVIAL); } catch {}
    }
  }

  console.log("\n=== live: a template with a session on it is refused, loudly, with the session listed ===");
  writeFileSync(TRIVIAL, `console.log("trivial fixture ran");\n`);
  const holder = new pg.Client({ connectionString: baseUrl, application_name: "isolation-gate-holder" });
  await holder.connect();
  try {
    const busy = runRunner(["--isolate", "--filter", ".isolation-trivial"], { RUN_TESTS_TEMPLATE_GRACE_MS: "1500" }, 60_000);
    const refusal = busy.out.split("\n").filter((l) => /cannot clone|^\[run-tests\]\s+pid /.test(l)).join(" | ");
    ok(busy.code === 1 && new RegExp(`cannot clone "${baseDb}" — it has 1 other session\\(s\\)`).test(busy.out),
      `a template with another session is refused non-zero (exit ${busy.code}; ${refusal || "no refusal line printed"})`);
    ok(/app=isolation-gate-holder/.test(busy.out) && /pg_terminate_backend/.test(busy.out),
      "…naming the session and how to clear it");
    ok(!/PASS  \.isolation-trivial/.test(busy.out), "…and nothing ran against a template it could not clone");
  } finally {
    await holder.end();
    try { unlinkSync(TRIVIAL); } catch {}
  }

  console.log("\n=== live: the same pair WITHOUT --isolate is only warned about (a race can pass by luck — not asserted) ===");
  writeFileSync(PAIR_A, pairFixture("a"));
  writeFileSync(PAIR_B, pairFixture("b"));
  try {
    const shared = runRunner(["--jobs", "2", "--filter", ".isolation-pair"], { ISOLATION_PROBE_OUT: outDir }, 180_000);
    ok(/WARNING: --jobs 2 runs tests concurrently against a SHARED database/.test(shared.out),
      `the shared-database run prints the UNSAFE warning (it exited ${shared.code}; whether it collided this time is luck, and not asserted)`);
  } finally {
    try { unlinkSync(PAIR_A); } catch {}
    try { unlinkSync(PAIR_B); } catch {}
    try { rmSync(outDir, { recursive: true, force: true }); } catch {}
    await sql(baseUrl, `DROP TABLE IF EXISTS ${PROBE_TABLE}`);
  }

  console.log("\n=== the gate is wired where a database exists ===");
  const ci = readFileSync(join(root, ".github", "workflows", "ci.yml"), "utf8");
  const dbSim = ci.slice(ci.indexOf("\n  db-simulation:"), ci.indexOf("\n  detection-gates:"));
  ok(dbSim.includes("tests/run-tests-isolation.test.ts"), "ci.yml runs this file in db-simulation, which has a database and CREATEDB");

  finish();
}

function finish() {
  console.log(`\n${passed} passed, ${failed} failed`);
  if (failed > 0) process.exit(1);
  console.log("✅ --isolate gives every test file a private database; --jobs without it still warns.");
}

main().catch((e) => { console.error(e); process.exit(2); });
