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
 * `--jobs N` on its own is available for the DB-free subset, but is NOT safe in
 * general. `--jobs N --isolate` is the safe parallel mode — see ISOLATION.
 *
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
 * Attribution needs serial execution or --isolate; under plain --jobs the purge
 * still runs at the end of the suite but blames nobody, because it cannot
 * honestly tell which of the concurrent files created what.
 *
 * ISOLATION (--isolate). The serial rule above is discipline, and discipline
 * is what a parallel run breaks. --isolate makes the suite parallel-safe by
 * construction instead: every file gets a private database and nothing it does
 * — TRUNCATE, DROP TABLE, a table replaced by a stub, a tenant left behind —
 * can reach any other file. Concretely, for the N-th file in the run:
 *
 *   1. CREATE DATABASE <base>_r<run>_t<N> TEMPLATE <base>, where <base> is the
 *      database DATABASE_URL names. A file copy, not a dump/restore: ~0.2 s
 *      for the 30 MB database the suite is written against, extensions and
 *      boot-created tables included. Postgres refuses TEMPLATE while the
 *      template has ANY other session, so the runner never holds one on it
 *      under --isolate (its own connections go to `postgres`/`template1` and
 *      to the clones), the CREATE statements are serialized through that one
 *      maintenance connection under a session advisory lock (so two runners
 *      on one server cannot race the same template either), and a template
 *      that is still busy after a 10 s grace — a server someone left running,
 *      a psql in another terminal — is reported with its sessions and the run
 *      is aborted. It is never worked around. (Autovacuum workers are not
 *      "busy": PostgreSQL stops them itself for the clone.)
 *   2. The file is spawned with DATABASE_URL rewritten to the clone. That is
 *      the only handle any test, or any server a test boots, has on the
 *      database: the server-booting tests pass `...process.env` to their child
 *      and server/db.ts reads process.env.DATABASE_URL, so the real server
 *      lands in the clone too. The requireLiveDb helper
 *      (tests/_require-live-db.ts) only asks whether DATABASE_URL is set, so
 *      a gate's live half runs, against the clone. ALLOW_DESTRUCTIVE_DB_TESTS=1
 *      is set for the child unless the operator set it themselves: the clone
 *      IS the disposable database that tests/_destructive-guard.ts asks for,
 *      so the six guarded files that skip against a shared database actually
 *      run here.
 *   3. Stray backends are terminated and the clone is dropped — DROP DATABASE
 *      … WITH (FORCE) on PG ≥ 13, terminate-then-drop with retries below that.
 *      --keep-failed keeps the clone of a failing file for a post-mortem and
 *      prints how to reach and remove it. Nothing removes it for you: clone
 *      names carry the run's id (<base>_r<run>_t<N>), so no later run wants
 *      that name, and a kept clone is marked so the sweep below skips it.
 *      A clone whose runner was KILLED is dropped by the next run — only once
 *      the server confirms that runner's session is gone (see
 *      sweepAbandonedClones). A runner never drops a clone it cannot prove is
 *      abandoned, and never one that another live runner is using.
 *
 * Tenant attribution under --isolate is trivially exact: the clone was private
 * to the file, so every tenant in it that the template did not carry was made
 * by that file — and the purge is the DROP. The report still names the file,
 * because the omission is the test's, and it is what would leak in a shared
 * database.
 *
 * Measured against a 30 MB template on a shared 4-vCPU box: clone create
 * ≈ 0.1–0.3 s, drop ≈ 0.1–0.7 s per file. The 12-file serial-vs-isolated
 * comparison is in CONTRIBUTING.md, "Running the suite".
 *
 * Usage:
 *   node tools/run-tests.cjs                    # all tests, serial, against DATABASE_URL
 *   node tools/run-tests.cjs --filter parser    # only files whose name contains a substring
 *   node tools/run-tests.cjs --files a.test.ts,b.test.ts   # exactly these files, in this order
 *   node tools/run-tests.cjs --isolate          # each file in a private CREATE DATABASE … TEMPLATE clone
 *   node tools/run-tests.cjs --isolate --jobs 3 # the SAFE parallel mode (private clones cannot cross-talk)
 *   node tools/run-tests.cjs --jobs 4           # concurrent against ONE shared database — UNSAFE for DB tests
 *   node tools/run-tests.cjs --isolate --keep-failed   # keep the clone of every failing file for debugging
 *   node tools/run-tests.cjs --bail             # stop at first failure
 *   node tools/run-tests.cjs --timeout 300000   # per-file kill timeout in ms (default 300000)
 *                                               # a file that declares `@needs-seconds N` in its leading comment gets N s when that is longer
 *   node tools/run-tests.cjs --no-purge         # report leaked tenants, keep them (shared mode)
 *   node tools/run-tests.cjs --unwired          # only files no workflow step names (CI's catch-all lane)
 *   node tools/run-tests.cjs --unwired --list   # print that set and exit
 *   node tools/run-tests.cjs --db-free          # only files that never mention a database (no DATABASE_URL needed)
 *   node tools/run-tests.cjs --db-free --list   # print that set and exit
 *   node tools/run-tests.cjs --db-free --why    # each file left OUT of it, and the import chain that reaches the database
 *   node tools/run-tests.cjs --tail 6000        # chars of output printed per failing file (default 2500)
 *   node tools/run-tests.cjs --help             # this list
 *
 * --db-free: the subset `npm run coverage` measures. A file is in it when its
 * source mentions neither `requireLiveDb` nor `DATABASE_URL` (so a file that
 * stubs DATABASE_URL to import server modules, as the smoke test does, is
 * excluded) AND nothing it imports loads server/db.ts. The second half was
 * added after the first alone let in 44 files that failed with no database:
 * the test never said the word, its imports did. tools/lib/db-free-selection.cjs
 * follows them; `--why` prints the chain for each file left out.
 * DATABASE_URL is not required in this mode, and no tenant tracking runs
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

// ── Output that survives process.exit() ─────────────────────────────────────
// This runner's stdout is READ BY MACHINES: the `unwired-gates` and
// `destructive-gates` steps in ci.yml take `--list` as their lane definition,
// and tests/every-test-file-runs-somewhere.test.ts parses all three lists to
// prove no test file runs nowhere. Whenever stdout is a pipe — any of those —
// Node buffers it ASYNCHRONOUSLY, and `process.exit()` discards whatever libuv
// has not yet handed to the kernel.
//
// Measured on this host: 20,000 lines written through console.log and an
// immediate process.exit(0), piped to `wc -l` → 2,834 lines arrived. It is
// usually invisible for a short list because it fits the pipe buffer in one
// go, which is exactly what makes it dangerous: `--unwired --list` wrote 215
// filenames on a loaded machine and 171 arrived, so the lane-coverage gate
// read the missing 44 as test files that run nowhere. The header line said 215
// the whole time. A gate cannot be built on output that silently shortens.
//
// fs.writeSync goes at the descriptor and blocks until the bytes are gone, so
// an exit on the next line cannot outrun them, and nothing can be reordered
// against a queue that no longer exists. EAGAIN means the pipe is momentarily
// full (libuv may leave a pipe non-blocking), not an error.
function writeAll(fd, text) {
  const buf = Buffer.from(String(text), "utf8");
  for (let off = 0; off < buf.length; ) {
    try { off += fs.writeSync(fd, buf, off, buf.length - off); }
    catch (e) {
      if (e.code === "EAGAIN") continue;
      if (e.code === "EPIPE") return;   // the reader went away; nothing to do
      throw e;
    }
  }
}
/** console.log, minus the buffering. Every line this tool prints goes here. */
const say = (line) => writeAll(1, `${line}\n`);
/** console.error, minus the buffering. */
const sayErr = (line) => writeAll(2, `${line}\n`);
/** Print a machine-read selection and stop. The bytes are out before the exit. */
const listAndExit = (files) => { if (files.length) say(files.join("\n")); process.exit(0); };
const path = require("node:path");

const USAGE = `Usage:
  node tools/run-tests.cjs                    # all tests, serial, against DATABASE_URL
  node tools/run-tests.cjs --filter parser    # only files whose name contains a substring
  node tools/run-tests.cjs --files a.test.ts,b.test.ts   # exactly these files, in this order
  node tools/run-tests.cjs --isolate          # each file in a private CREATE DATABASE … TEMPLATE clone
  node tools/run-tests.cjs --isolate --jobs 3 # the SAFE parallel mode (private clones cannot cross-talk)
  node tools/run-tests.cjs --jobs 4           # concurrent against ONE shared database — UNSAFE for DB tests
  node tools/run-tests.cjs --isolate --keep-failed   # keep the clone of every failing file for debugging
  node tools/run-tests.cjs --bail             # stop at first failure
  node tools/run-tests.cjs --timeout 300000   # per-file kill timeout in ms (default 300000)
  node tools/run-tests.cjs --no-purge         # report leaked tenants, keep them (shared mode)
  node tools/run-tests.cjs --unwired          # only files no workflow step names (CI's catch-all lane)
  node tools/run-tests.cjs --unwired --list   # print that set and exit
  node tools/run-tests.cjs --db-free          # only files that never mention a database (no DATABASE_URL needed)
  node tools/run-tests.cjs --db-free --list   # print that set and exit
  node tools/run-tests.cjs --db-free --why    # each file left out of it, and the import chain that reaches the database
  node tools/run-tests.cjs --destructive --isolate  # only the files that DROP/TRUNCATE shared tables (requires --isolate)
  node tools/run-tests.cjs --destructive --list     # print that set and exit
  node tools/run-tests.cjs --tail 6000        # chars of output printed per failing file (default 2500)
  node tools/run-tests.cjs --help             # this list

--isolate clones the database DATABASE_URL names once per file (CREATE DATABASE
<base>_r<run>_t<N> TEMPLATE <base>), runs the file with DATABASE_URL pointed at the
clone, and drops the clone afterwards (DROP DATABASE … WITH (FORCE)). The role
needs CREATEDB and the template must be idle. ALLOW_DESTRUCTIVE_DB_TESTS=1 is
set for the child unless you set it yourself — the clone is disposable.
`;

const argv = process.argv.slice(2);
const flag = (name, fallback) => {
  const i = argv.indexOf(name);
  return i === -1 ? fallback : argv[i + 1];
};
const has = (name) => argv.includes(name);

if (has("--help") || has("-h")) {
  process.stdout.write(USAGE);
  process.exit(0);
}

const TESTS_DIR = path.join(__dirname, "..", "tests");
const filter = flag("--filter", null);
const jobs = Math.max(1, parseInt(flag("--jobs", "1"), 10) || 1);
const bail = has("--bail");
const isolate = has("--isolate");
const keepFailed = has("--keep-failed");
const timeoutMs = parseInt(flag("--timeout", "300000"), 10) || 300_000;
const TAIL_CHARS = parseInt(flag("--tail", "2500"), 10) || 2500;
const dbFree = has("--db-free");
const destructive = has("--destructive");

// --destructive without --isolate is the destructive act itself: these files
// DROP core tables and recreate minimal stubs, so a shared database is left
// with `tenants` holding 2 of its 12 columns and every later file failing on a
// missing column. The only safe way to run them is one private clone each.
if (destructive && !isolate && !has("--list")) {
  sayErr("[run-tests] --destructive needs --isolate: these files DROP and replace core tables, so they may only run against a private clone.");
  sayErr("[run-tests] (--destructive --list prints the set without running anything.)");
  process.exit(1);
}

if (keepFailed && !isolate) {
  sayErr("[run-tests] --keep-failed only means something with --isolate: without it there is no clone to keep.");
  process.exit(1);
}
// --db-free selects the files that never mention a database, so it is the one
// mode that legitimately runs with no DATABASE_URL (npm run coverage uses it).
// --list prints a selection and runs nothing, so it needs no database either.
if (!process.env.DATABASE_URL && !dbFree && !has("--list")) {
  sayErr("[run-tests] DATABASE_URL is not set — most tests need a live Postgres. Aborting.");
  sayErr("[run-tests] (--db-free runs only the files that never mention one; --list prints a selection without running it.)");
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
// --files a.test.ts,b.test.ts: an exact set, in the order given — what a
// like-for-like comparison of two modes over the same files needs.
const explicitFiles = flag("--files", null);
if (explicitFiles) {
  const wanted = explicitFiles.split(",").map((s) => path.basename(s.trim())).filter(Boolean);
  const missing = wanted.filter((f) => !fs.existsSync(path.join(TESTS_DIR, f)));
  if (missing.length) {
    sayErr(`[run-tests] --files names test(s) that do not exist under tests/: ${missing.join(", ")}`);
    process.exit(1);
  }
  files = wanted;
}

if (dbFree) {
  // Not the test's own text alone: 44 files that never say DATABASE_URL import
  // a module that imports server/db.ts, and failed when this set was run with
  // no database (release report on 2.1406.0). tools/lib/db-free-selection.cjs
  // follows the imports.
  const { makeSelector, DB_MARKERS } = require("./lib/db-free-selection.cjs");
  const selector = makeSelector(path.resolve(TESTS_DIR, ".."));
  const why = new Map(files.map((f) => [f, selector.whyNeedsDatabase(path.join(TESTS_DIR, f))]));
  if (has("--why")) { for (const f of files) if (why.get(f)) say(`${f}  ← ${why.get(f)}`); process.exit(0); }
  files = files.filter((f) => !why.get(f));
  say(`[run-tests] --db-free: ${files.length} test file(s) mention neither ${DB_MARKERS.join(" nor ")} and import nothing that loads server/db.ts`);
  if (has("--list")) listAndExit(files);
}

// The destructive set is read from the tests themselves — a file is destructive
// exactly when it calls requireDisposableDatabase. Nothing has to remember to
// add a new one to a list in ci.yml; the lane picks it up the moment it is
// written. (tests/destructive-gates-run-for-real.test.ts pins that.)
const DESTRUCTIVE_MARKER = "requireDisposableDatabase";
// The DOCUMENTED call shape — the name, then `(`, then the test-name string
// literal — not a mention. Three files in tests/ name the guard without
// dropping anything, and each is excluded by a different part of this:
//   • review-round2-findings asserts on another file's call site, carrying the
//     name inside a regex literal (`requireDisposableDatabase\(` — a backslash
//     where `\s*\(` needs a paren, so it does not match);
//   • run-tests-isolation names the guard MODULE in an assertion message (no
//     call parenthesis at all);
//   • destructive-gates-run-for-real writes `…requireDisposableDatabase()` in
//     prose and reaches the export through a computed property (no opening
//     quote after the paren).
// A plain substring swept all three into a lane that assumes a file drops
// tables, and the last one selected ITSELF.
const DESTRUCTIVE_CALL = /\brequireDisposableDatabase\s*\(\s*["'`]/;
const isDestructive = (f) =>
  DESTRUCTIVE_CALL.test(fs.readFileSync(path.join(TESTS_DIR, f), "utf8"));

// A SHARED run never includes a destructive file. They DROP `alerts`,
// `offenses`, `tenants`, `honeypots` and recreate minimal stubs, and the runner
// hands every child it launches ALLOW_DESTRUCTIVE_DB_TESTS=1 — so in shared
// mode the guard does not stop them, it waves them through into the database
// every other file in the run is using. `npm run test:all` and the --unwired
// lane were both doing this. Under --isolate they are safe by construction, so
// the exclusion lifts there; --files names an exact set and is taken at its
// word; --destructive is the lane built for them.
if (!isolate && !destructive && !explicitFiles) {
  const swept = files.filter(isDestructive);
  if (swept.length) {
    files = files.filter((f) => !isDestructive(f));
    say(`[run-tests] ${swept.length} destructive file(s) excluded from this SHARED run — run them with --destructive --isolate: ${swept.join(", ")}`);
  }
}

if (destructive) {
  files = files.filter(isDestructive);
  say(`[run-tests] --destructive: ${files.length} test file(s) call ${DESTRUCTIVE_MARKER}()`);
  if (has("--list")) listAndExit(files);
  if (files.length === 0) {
    sayErr(`[run-tests] no test file calls ${DESTRUCTIVE_MARKER}() — the lane has nothing to run, which is not a pass.`);
    process.exit(1);
  }
}

const unwired = has("--unwired");
if (unwired) {
  const wfDir = path.join(__dirname, "..", ".github", "workflows");
  const stripComments = (yaml) => yaml.split("\n").filter((l) => !/^\s*#/.test(l)).join("\n");
  const referenced = fs.readdirSync(wfDir)
    .filter((f) => /\.ya?ml$/.test(f))
    .map((f) => stripComments(fs.readFileSync(path.join(wfDir, f), "utf8")))
    .join("\n") + "\n" + fs.readFileSync(path.join(__dirname, "..", "package.json"), "utf8");
  // A BOUNDARY match, not a bare substring. `referenced.includes(f)` counted a
  // file as wired when only a LONGER filename containing it appeared:
  // tests/memory-bounds.test.ts read as referenced because ci.yml names
  // tests/distinct-rollup-memory-bounds.test.ts. No step ran it and this lane
  // excluded it, so it had never executed in CI since it was written — a gate
  // for the unbounded-Map OOM crashloop, dark the whole time.
  const namedInCi = (f) => new RegExp(
    `(?:^|[^A-Za-z0-9_.-])${f.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}(?![A-Za-z0-9_.-])`,
  ).test(referenced);
  files = files.filter((f) => !namedInCi(f));
  say(`[run-tests] --unwired: ${files.length} test file(s) that no workflow step or package.json script names by file`);
  if (has("--list")) listAndExit(files);
  if (files.length === 0) { say("[run-tests] every test file is wired by name — nothing to run here."); process.exit(0); }
}

if (files.length === 0) {
  sayErr(`[run-tests] no test files matched${filter ? ` --filter ${filter}` : ""}.`);
  process.exit(1);
}

// ── --isolate: one private database clone per file ──────────────────────────
// Everything in this section talks to Postgres through ONE maintenance
// connection on a database that is not the template (CREATE DATABASE … TEMPLATE
// refuses while the template has other sessions, and ours would count).
const ISOLATE_LOCK_KEY = "7304671186513";   // arbitrary bigint: serializes CREATE across runner processes
// A just-killed process's backends exit within a second or so, so wait before
// calling the template busy. Overridable so a gate can prove the abort quickly.
const TEMPLATE_IDLE_GRACE_MS = parseInt(process.env.RUN_TESTS_TEMPLATE_GRACE_MS ?? "10000", 10) || 10_000;
let admin = null;
let serverVersionNum = 0;
const cloneStats = [];                      // { file, createMs, dropMs|null }
const keptClones = [];                      // { file, db, url }
const liveClones = new Map();               // db -> file, for cleanup on abort/signal
// One runner process = one run id. Clones are named <template>_r<run id>_t<N>,
// so two runners cloning the same template never want the same name. They used
// to: both called their first clone <template>_t1, and the runner that came
// second read the first one's clone — in use, its test still running — as "an
// aborted run left it" and force-dropped it. The create lock did not help: it
// is released as soon as the clone exists, long before the test finishes.
const RUN_ID = require("node:crypto").randomBytes(4).toString("hex");
// Held on the maintenance session for as long as this runner lives, and
// released by PostgreSQL itself the moment that session ends — however the
// runner died. Each clone records it, so "is this clone's owner still alive"
// is a question another runner can ask the server instead of guessing.
const RUN_LOCK_KEY = (require("node:crypto").randomBytes(8).readBigUInt64BE() >> 2n).toString();
let maintDb = null;                         // advisory locks are per database: only a runner on the same one can judge ours
const CLONE_NOTE = "exsiem run-tests clone";
function cloneNote(extra) { return `${CLONE_NOTE} run=${RUN_ID} lock=${RUN_LOCK_KEY} maint=${maintDb}${extra ? ` ${extra}` : ""}`; }
function parseCloneNote(note) {
  const m = /^exsiem run-tests clone run=([0-9a-f]{8}) lock=(\d{1,19}) maint=(\S+)( kept=1)?$/.exec(String(note ?? ""));
  return m ? { run: m[1], lock: m[2], maint: m[3], kept: Boolean(m[4]) } : null;
}
const reEscape = (t) => String(t).replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
let templateTenants = null;                 // tenant ids every clone starts with

function dbNameOf(url) {
  try { return decodeURIComponent(new URL(url).pathname.replace(/^\//, "")); } catch { return ""; }
}
function urlForDb(url, db) {
  const u = new URL(url);
  u.pathname = `/${encodeURIComponent(db)}`;
  return u.href;
}
function maskedUrl(url) {
  try { const u = new URL(url); if (u.password) u.password = "***"; return u.href; } catch { return url; }
}
const qi = (name) => `"${String(name).replace(/"/g, '""')}"`;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const templateDb = isolate ? dbNameOf(process.env.DATABASE_URL) : null;

if (jobs > 1 && !isolate) {
  say(`[run-tests] WARNING: --jobs ${jobs} runs tests concurrently against a SHARED database.`);
  say("[run-tests] Tests that do destructive DDL will corrupt each other. Failures may be cross-talk, not real defects.");
  say("[run-tests] Add --isolate to give every file a private clone of the database — that is the safe parallel mode.");
}
if (isolate) {
  say(`[run-tests] --isolate: each file runs in a private CREATE DATABASE … TEMPLATE clone of "${templateDb}"` +
    `${jobs > 1 ? ` — --jobs ${jobs} is safe here, the clones cannot cross-talk` : ""}.`);
}
say(`[run-tests] running ${files.length} test file(s), jobs=${jobs}\n`);

// Every statement on the maintenance connection goes through one queue. pg's
// Client accepts overlapping query() calls but has deprecated doing so (gone
// in pg@9, and it warned on the first --jobs 3 run) — under --jobs N one
// worker drops its clone while another is mid-CREATE, on the same connection.
let adminChain = Promise.resolve();
function adminQuery(text, values) {
  const p = adminChain.then(() => admin.query(text, values));
  adminChain = p.then(() => {}, () => {});
  return p;
}

// The create SEQUENCE (stale check → idle wait → CREATE) must not interleave
// with another worker's either: statements from a concurrent drop may land
// between its steps (harmless — a different database), but two creates must
// not, so the whole sequence runs under a second, coarser mutex.
let cloneChain = Promise.resolve();
function serialized(fn) {
  const p = cloneChain.then(fn);
  cloneChain = p.then(() => {}, () => {});
  return p;
}

async function abortIsolate(lines) {
  for (const l of lines) sayErr(`[run-tests] ${l}`);
  await dropAllLiveClones();
  process.exit(1);
}

async function openAdmin() {
  const pg = require("pg");
  if (!templateDb) await abortIsolate(["--isolate: DATABASE_URL names no database to clone."]);
  const tried = [];
  for (const maint of ["postgres", "template1"]) {
    const c = new pg.Client({ connectionString: urlForDb(process.env.DATABASE_URL, maint), application_name: "run-tests --isolate" });
    try { await c.connect(); admin = c; maintDb = maint; break; }
    catch (e) { tried.push(`${maint}: ${e?.message ?? e}`); }
  }
  if (!admin) {
    await abortIsolate([
      `--isolate needs a maintenance connection on the template's server, and neither worked (${tried.join("; ")}).`,
      "Clones are created from a database OTHER than the template, because CREATE DATABASE … TEMPLATE refuses while the template has sessions — ours included.",
    ]);
  }
  serverVersionNum = parseInt((await adminQuery("SHOW server_version_num")).rows[0].server_version_num, 10) || 0;
  const { rows: role } = await adminQuery("SELECT current_user AS who, (rolcreatedb OR rolsuper) AS can FROM pg_roles WHERE rolname = current_user");
  if (!role[0]?.can) {
    await abortIsolate([
      `--isolate: role "${role[0]?.who}" cannot CREATE DATABASE. Grant it once: ALTER ROLE ${qi(role[0]?.who)} CREATEDB (ci.yml does this for exsiem_ci).`,
    ]);
  }
  const { rows: tpl } = await adminQuery("SELECT 1 FROM pg_database WHERE datname = $1", [templateDb]);
  if (!tpl.length) await abortIsolate([`--isolate: template database "${templateDb}" does not exist on this server.`]);
  const longest = `${templateDb}_r${RUN_ID}_t${files.length}`;
  if (Buffer.byteLength(longest) > 63) {
    await abortIsolate([`--isolate: clone name "${longest}" exceeds Postgres's 63-byte identifier limit — use a shorter database name as the template.`]);
  }
  await adminQuery("SELECT pg_advisory_lock($1::bigint)", [RUN_LOCK_KEY]);
  await sweepAbandonedClones();
}

// Clones a runner left behind when it was killed. A clone is dropped here only
// when ALL of this is true, and is left alone — in silence — otherwise:
//   · its name is a run clone of THIS template (<template>_r<8 hex>_t<N>);
//   · it carries the note a runner writes on its own clones, naming the run's lock;
//   · that note was written from the same maintenance database (an advisory
//     lock taken in another database would look free from here);
//   · it is not marked kept (--keep-failed: the operator's, until they drop it);
//   · the current role owns it;
//   · and the run's lock can be TAKEN — its owner's session is gone.
// A database with one of the old fixed names (<template>_t<N>) carries no note,
// so it is reported and never dropped: nothing says whose it is.
async function sweepAbandonedClones() {
  const { rows } = await adminQuery(
    "SELECT d.datname AS db, shobj_description(d.oid, 'pg_database') AS note, (d.datdba = (SELECT oid FROM pg_roles WHERE rolname = current_user)) AS mine FROM pg_database d WHERE starts_with(d.datname, $1) ORDER BY 1",
    [`${templateDb}_`],
  );
  const runClone = new RegExp(`^${reEscape(templateDb)}_r[0-9a-f]{8}_t\\d+$`);
  const oldClone = new RegExp(`^${reEscape(templateDb)}_t\\d+$`);
  const unowned = rows.filter((r) => oldClone.test(r.db)).map((r) => r.db);
  if (unowned.length) {
    say(`[run-tests] --isolate: ${unowned.length} database(s) with the old fixed clone names exist (${unowned.slice(0, 5).join(", ")}${unowned.length > 5 ? ", …" : ""}). Nothing records who made them, so they are left alone — drop them yourself if they are yours.`);
  }
  for (const r of rows) {
    if (!runClone.test(r.db) || !r.mine) continue;
    const note = parseCloneNote(r.note);
    if (!note || note.kept || note.maint !== maintDb || note.run === RUN_ID) continue;
    const { rows: got } = await adminQuery("SELECT pg_try_advisory_lock($1::bigint) AS free", [note.lock]);
    if (!got[0]?.free) continue;            // its runner is alive: the clone is in use
    try {
      say(`[run-tests] --isolate: ${r.db} belongs to run ${note.run}, whose runner is gone — dropping it.`);
      await dropDatabase(r.db);
    } catch (e) {
      say(`[run-tests] --isolate: could not drop the abandoned clone ${r.db} (${e?.message ?? e}).`);
    } finally {
      await adminQuery("SELECT pg_advisory_unlock($1::bigint)", [note.lock]);
    }
  }
}

// Sessions that would make CREATE DATABASE … TEMPLATE fail. Autovacuum
// workers are excluded on purpose: PostgreSQL terminates them itself when it
// counts the template's backends (CountOtherDBBackends), so one that happens
// to be analysing a churned catalog is not a session an operator can or
// should clear — but it lingered past the grace often enough to abort a CI run
// with "1 other session(s)" that named the operator's own holder and it.
async function otherSessions(db) {
  const { rows } = await adminQuery(
    "SELECT pid, application_name, backend_type, state, backend_start, client_addr FROM pg_stat_activity WHERE datname = $1 AND pid <> pg_backend_pid() AND backend_type <> 'autovacuum worker' ORDER BY backend_start",
    [db],
  );
  return rows;
}

async function templateBusy(others) {
  await abortIsolate([
    `--isolate: cannot clone "${templateDb}" — it has ${others.length} other session(s), and CREATE DATABASE … TEMPLATE needs it idle:`,
    ...others.map((s) => `    pid ${s.pid}  app=${s.application_name || "-"}  type=${s.backend_type || "-"}  state=${s.state || "-"}  from=${s.client_addr || "local"}  since ${s.backend_start?.toISOString?.() ?? s.backend_start}`),
    ...(others.length ? [] : ["    (no client session is on it now — PostgreSQL refused the clone at that instant; re-run)"]),
    "A server left running? A psql open in another terminal? Stop it, or point DATABASE_URL at a template nobody is using.",
    `To clear them by hand: SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = '${templateDb.replace(/'/g, "''")}';`,
  ]);
}

async function createClone(file, idx) {
  return serialized(async () => {
    const db = `${templateDb}_r${RUN_ID}_t${idx}`;
    const t0 = Date.now();
    await adminQuery("SELECT pg_advisory_lock($1::bigint)", [ISOLATE_LOCK_KEY]);
    try {
      const { rows } = await adminQuery("SELECT 1 FROM pg_database WHERE datname = $1", [db]);
      if (rows.length) {
        // The name carries this run's id, so this run did not make it and
        // nothing else should have. It is not ours to drop.
        await abortIsolate([`--isolate: "${db}" already exists, and this run did not create it. It is left alone; re-run (the next run uses a new id).`]);
      }
      let others = await otherSessions(templateDb);
      const deadline = Date.now() + TEMPLATE_IDLE_GRACE_MS;
      while (others.length && Date.now() < deadline) {
        await sleep(500);
        others = await otherSessions(templateDb);
      }
      if (others.length) await templateBusy(others);
      try {
        await adminQuery(`CREATE DATABASE ${qi(db)} TEMPLATE ${qi(templateDb)}`);
      } catch (e) {
        if (e?.code === "55006") await templateBusy(await otherSessions(templateDb));
        throw e;
      }
      liveClones.set(db, file);
      await adminQuery(`COMMENT ON DATABASE ${qi(db)} IS '${cloneNote()}'`);
    } finally {
      await adminQuery("SELECT pg_advisory_unlock($1::bigint)", [ISOLATE_LOCK_KEY]);
    }
    liveClones.set(db, file);
    return { db, url: urlForDb(process.env.DATABASE_URL, db), createMs: Date.now() - t0 };
  });
}

async function dropDatabase(db) {
  const t0 = Date.now();
  const force = serverVersionNum >= 130000;   // DROP DATABASE … WITH (FORCE) is PG 13+
  let lastErr = null;
  for (let attempt = 0; attempt < 5; attempt++) {
    try {
      await adminQuery("SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = $1 AND pid <> pg_backend_pid()", [db]);
      await adminQuery(`DROP DATABASE IF EXISTS ${qi(db)}${force ? " WITH (FORCE)" : ""}`);
      liveClones.delete(db);
      return Date.now() - t0;
    } catch (e) {
      lastErr = e;
      await sleep(300);
    }
  }
  throw lastErr;
}

async function dropAllLiveClones() {
  if (!admin) return;
  for (const db of [...liveClones.keys()]) {
    try { await dropDatabase(db); }
    catch (e) { sayErr(`[run-tests] --isolate: could not drop ${db} (${e?.message ?? e}) — drop it by hand.`); }
  }
}

/** Tenant ids in a clone, over a connection that is closed before returning —
 *  the runner must hold nothing on a clone while the file runs, or a nested
 *  --isolate inside that file would find ITS template busy. */
async function tenantIdsAt(url) {
  const pg = require("pg");
  const c = new pg.Client({ connectionString: url, application_name: "run-tests tenant-check" });
  try {
    await c.connect();
    const { rows } = await c.query("SELECT id FROM tenants");
    return new Set(rows.map((r) => String(r.id)));
  } catch { return null; }
  finally { try { await c.end(); } catch { /* closing is best effort */ } }
}

/** The environment a test file runs with. Under --isolate this is the ONLY
 *  place the clone reaches the child: DATABASE_URL is rewritten, and every
 *  server a test boots inherits it through `...process.env`. */
function childEnv(clone) {
  if (!clone) return process.env;
  return {
    ...process.env,
    DATABASE_URL: clone.url,
    ALLOW_DESTRUCTIVE_DB_TESTS: process.env.ALLOW_DESTRUCTIVE_DB_TESTS ?? "1",
  };
}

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
    say(`[run-tests] tenant leak tracking unavailable (${e?.message ?? e}) — continuing without it.`);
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
    catch (e) { say(`[run-tests] could not purge ${id} (${e?.message ?? e})`); }
  }
}

const runningChildren = new Set();

function runOne(file, clone) {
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
      env: childEnv(clone),
      stdio: ["ignore", "pipe", "pipe"],
      detached: true,
    });
    runningChildren.add(child);
    let out = "";
    let timedOut = false;
    child.stdout.on("data", (d) => { out += d; });
    child.stderr.on("data", (d) => { out += d; });

    const killGroup = () => {
      try { process.kill(-child.pid, "SIGKILL"); } catch { /* already gone */ }
      try { child.kill("SIGKILL"); } catch { /* already gone */ }
    };
    // A file that declares `@needs-seconds N` gets that when it is longer than --timeout (tools/lib/test-time-limit.cjs).
    const killer = setTimeout(() => { timedOut = true; killGroup(); }, require("./lib/test-time-limit.cjs").timeLimitMs(full, timeoutMs));

    let settled = false;
    const finish = (code) => {
      if (settled) return;
      settled = true;
      clearTimeout(killer);
      runningChildren.delete(child);
      const ms = Date.now() - t0;
      const okRun = code === 0 && !timedOut;
      results.push({ file, code, ms, out });
      say(`${okRun ? "PASS" : "FAIL"}  ${file}  (${(ms / 1000).toFixed(1)}s)${okRun ? "" : timedOut ? "  TIMEOUT" : `  exit=${code}`}${clone ? `  [${clone.db}]` : ""}`);
      resolve(okRun);
    };
    child.on("close", (code) => finish(code));
    // Belt and braces: `exit` fires even if a leaked grandchild holds the pipes
    // open; give stragglers 2s to flush output, then settle.
    child.on("exit", (code) => setTimeout(() => finish(code ?? 1), 2000));
  });
}

/** Shared-database mode: the file runs against DATABASE_URL as given. */
async function runShared(file) {
  const before = jobs === 1 ? await tenantIds() : null;
  const okRun = await runOne(file, null);
  if (jobs === 1) await collectLeaks(file, before);
  return okRun;
}

/** --isolate: clone, run against the clone, attribute exactly, drop. */
async function runIsolated(file, idx) {
  const clone = await createClone(file, idx);
  if (templateTenants === null) templateTenants = (await tenantIdsAt(clone.url)) ?? new Set();
  const okRun = await runOne(file, clone);
  // Exact by construction: nothing but this file could write to this clone.
  const after = await tenantIdsAt(clone.url);
  if (after) {
    const created = [...after].filter((id) => !templateTenants.has(id) && !BASELINE_TENANTS.has(id));
    if (created.length) leaks.push({ file, tenants: created });
  }
  let dropMs = null;
  if (!okRun && keepFailed) {
    keptClones.push({ file, db: clone.db, url: clone.url });
    liveClones.delete(clone.db);
    // Marked, so no later run's sweep takes it for an abandoned clone.
    try { await adminQuery(`COMMENT ON DATABASE ${qi(clone.db)} IS '${cloneNote("kept=1")}'`); }
    catch (e) { say(`[run-tests] --isolate: could not mark ${clone.db} as kept (${e?.message ?? e}).`); }
  } else {
    try { dropMs = await dropDatabase(clone.db); }
    catch (e) { say(`[run-tests] --isolate: could not drop ${clone.db} (${e?.message ?? e}) — drop it by hand.`); }
  }
  cloneStats.push({ file, createMs: clone.createMs, dropMs });
  return okRun;
}

// Ctrl-C mid-run must not leave clones (or their backends) behind.
for (const sig of ["SIGINT", "SIGTERM"]) {
  process.on(sig, async () => {
    sayErr(`\n[run-tests] ${sig}: stopping ${runningChildren.size} running file(s)${liveClones.size ? ` and dropping ${liveClones.size} clone(s)` : ""}.`);
    for (const child of runningChildren) {
      try { process.kill(-child.pid, "SIGKILL"); } catch { /* already gone */ }
    }
    await Promise.race([dropAllLiveClones(), sleep(15_000)]);
    process.exit(130);
  });
}

(async () => {
  if (isolate) await openAdmin();
  else tenantClient = await openTenantClient();
  const suiteBaseline = isolate ? null : await tenantIds();
  const runFile = (f, idx) => (isolate ? runIsolated(f, idx) : runShared(f));

  if (jobs === 1) {
    for (const [i, f] of files.entries()) {
      const okRun = await runFile(f, i + 1);
      if (!okRun && bail) break;
    }
  } else {
    const queue = files.map((f, i) => [f, i + 1]);
    const workers = Array.from({ length: jobs }, async () => {
      while (queue.length) {
        const next = queue.shift();
        if (next === undefined) break;
        const okRun = await runFile(next[0], next[1]);
        if (!okRun && bail) { queue.length = 0; break; }
      }
    });
    await Promise.all(workers);
  }

  // Under plain --jobs, no single file can be blamed for a tenant, so sweep
  // once against the suite baseline and say plainly that attribution is missing.
  if (jobs > 1 && !isolate) await collectLeaks("(concurrent run — file not attributable)", suiteBaseline);

  if (tenantClient || isolate) {
    if (leaks.length === 0) {
      say("\n[run-tests] no test left a tenant behind.");
    } else {
      const total = leaks.reduce((n, l) => n + l.tenants.length, 0);
      const fate = isolate
        ? " — dropped with their clones (attribution exact: each clone was private to its file)"
        : noPurge ? " (--no-purge: NOT removed)" : " — purged";
      say(`\n[run-tests] ${total} tenant(s) left behind by ${leaks.length} file(s)${fate}:`);
      for (const l of leaks) {
        say(`  ${l.file}: ${l.tenants.slice(0, 6).join(", ")}${l.tenants.length > 6 ? ` … +${l.tenants.length - 6}` : ""}`);
      }
      say("\n  These files should remove what they create — the runner cleaning up after");
      say("  them keeps the database honest but hides the omission from the test itself:");
      say("      import { purgeTenant, tenantResidue } from \"./_tenant-cleanup\";");
      say("      await purgeTenant(client, TENANT);");
      say("      ok((await tenantResidue(client, TENANT)).total === 0, \"no residue\");");
    }
    if (tenantClient) { try { await tenantClient.end(); } catch { /* closing is best effort */ } }
  }

  if (isolate) {
    const creates = cloneStats.map((s) => s.createMs);
    const drops = cloneStats.filter((s) => s.dropMs !== null).map((s) => s.dropMs);
    const sum = (a) => a.reduce((n, x) => n + x, 0);
    const avg = (a) => (a.length ? Math.round(sum(a) / a.length) : 0);
    const max = (a) => (a.length ? Math.max(...a) : 0);
    say(`\n[run-tests] --isolate: ${cloneStats.length} clone(s) of "${templateDb}" — ` +
      `create avg ${avg(creates)} ms (max ${max(creates)}), drop avg ${avg(drops)} ms (max ${max(drops)}); ` +
      `${((sum(creates) + sum(drops)) / 1000).toFixed(1)} s of clone create/drop in total.`);
    if (keptClones.length) {
      say(`[run-tests] --keep-failed: ${keptClones.length} clone(s) kept for debugging — drop them yourself when done:`);
      for (const k of keptClones) {
        say(`  ${k.file}  →  ${k.db}`);
        say(`      DATABASE_URL='${maskedUrl(k.url)}' npx tsx tests/${k.file}`);
        say(`      DROP DATABASE ${qi(k.db)}${serverVersionNum >= 130000 ? " WITH (FORCE)" : ""};`);
      }
    }
    await dropAllLiveClones();
    try { await admin.end(); } catch { /* closing is best effort */ }
  }

  const failures = results.filter((r) => r.code !== 0);
  const secs = ((Date.now() - started) / 1000).toFixed(1);
  say(`\n${"=".repeat(60)}`);
  say(`  ${results.length - failures.length} passed, ${failures.length} failed  (${secs}s)`);
  say(`${"=".repeat(60)}`);

  // WHERE THE TIME WENT (EXSIEM-106-009).
  //
  // The 2.1374.0 assessment reports the full runner as "too slow for reliable
  // release completion", and the only thing this summary used to say about time
  // was one wall-clock total. A release engineer whose run is interrupted by a
  // time limit cannot act on that: they do not know whether 400 files each cost
  // a little or four cost almost all of it, and the per-file PASS lines scroll
  // past in the thousands. Every file's duration was already measured and then
  // discarded here.
  //
  // So: the slowest files, what share of the run they are, and — under --jobs —
  // the sum of file time against wall-clock, which is the only honest way to
  // read a parallel run's total.
  if (results.length > 1) {
    const byMs = [...results].sort((a, b) => b.ms - a.ms);
    const fileMs = results.reduce((n, r) => n + r.ms, 0);
    const show = byMs.slice(0, Math.min(15, byMs.length));
    const shown = show.reduce((n, r) => n + r.ms, 0);
    say(`\nSlowest files (${show.length} of ${results.length}, ${(shown / 1000).toFixed(1)}s = `
      + `${fileMs > 0 ? Math.round((shown / fileMs) * 100) : 0}% of ${(fileMs / 1000).toFixed(1)}s of file time):`);
    for (const r of show) {
      say(`  ${(r.ms / 1000).toFixed(1).padStart(7)}s  ${r.file}${r.code !== 0 ? `  (exit ${r.code})` : ""}`);
    }
    if (jobs > 1) {
      say(`  --jobs ${jobs}: ${(fileMs / 1000).toFixed(1)}s of file time in ${secs}s wall clock `
        + `(${(fileMs / Math.max(1, Date.now() - started)).toFixed(1)}× parallel). `
        + `The per-file kill timeout is ${(timeoutMs / 1000).toFixed(0)}s (--timeout).`);
    } else {
      say(`  One job: file time IS wall clock. --jobs N runs N at a time; `
        + `the per-file kill timeout is ${(timeoutMs / 1000).toFixed(0)}s (--timeout).`);
    }
  }

  if (failures.length) {
    say("\nFailing files:");
    for (const f of failures) say(`  - ${f.file} (exit ${f.code})`);
    // Every failure's tail, not just the first: the unwired-gates lane's first
    // CI run listed ten failing files and showed the output of one, so the
    // other nine had to be reproduced locally to be read at all.
    for (const f of failures) {
      say(`\n--- ${f.file} (exit ${f.code}) — last ${TAIL_CHARS} chars ---`);
      say(f.out.slice(-TAIL_CHARS));
    }
    process.exit(1);
  }
  process.exit(0);
})();
