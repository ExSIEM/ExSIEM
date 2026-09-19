/**
 * `npm run db:migrate` must not delete a column the server creates at boot.
 *
 * WHAT THIS REPRODUCES. Several server modules add columns at boot with
 * `ALTER TABLE ... ADD COLUMN IF NOT EXISTS`. drizzle-kit push diffs the live
 * database against shared/schema.ts alone, so a column that exists in the
 * database and not in that file is, to push, a column that has been REMOVED.
 * It proposes to drop it — and how that presents depends on something nobody
 * would guess, which is why a source-only check was not enough:
 *
 *   • the table HAS ROWS → a data-loss prompt, which needs a TTY. Unattended
 *     (the update helper, Docker migrate, CI) drizzle-kit exits without
 *     applying anything, so the service restarts new code on the OLD schema.
 *     Observed on a production install:
 *
 *       You're about to delete last_manual_scan_at column in
 *       credential_monitoring_domains table with 8 items
 *       THIS ACTION WILL CAUSE DATA LOSS AND CANNOT BE REVERTED
 *       Error: Interactive prompts require a TTY terminal
 *
 *   • the table is EMPTY → NO prompt and NO warning. push drops the column,
 *     exits 0, and the server silently re-adds it at the next boot. Every
 *     update churns the column, and anything in it goes without a word.
 *
 * The second case is the reason this test asserts on the DATABASE rather than
 * on the message: "no data-loss prompt appeared" would have passed the silent
 * drop, which is the half an operator never finds out about.
 *
 * WHY A LIVE DATABASE. tests/deploy-migration-lifecycle.test.ts pins the same
 * property from the source — every runtime ADD COLUMN on a schema-managed table
 * must be declared in shared/schema.ts — and that check is fast, runs
 * everywhere, and is where a regression gets NAMED. This one is the proof that
 * the source check is checking the right thing: it runs the real drizzle-kit
 * against a real Postgres and looks at what actually survived.
 *
 * SAFE BY CONSTRUCTION. It creates its own throwaway database and drops it at
 * the end. It never touches the database in DATABASE_URL; that connection is
 * used only to reach the `postgres` maintenance database.
 *
 * Run:
 *   DATABASE_URL=postgres://user:pass@localhost:5432/anything \
 *     npx tsx tests/db-push-drops-no-runtime-column.test.ts
 */
import { execFileSync } from "child_process";
import { readdirSync, readFileSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";
import { requireLiveDb } from "./_require-live-db";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: any, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

/** Every `ALTER TABLE x ADD COLUMN IF NOT EXISTS y` the server runs at boot. */
function runtimeColumns(): Array<{ table: string; col: string; file: string }> {
  const out: Array<{ table: string; col: string; file: string }> = [];
  const dir = join(ROOT, "server");
  for (const f of readdirSync(dir).filter((x) => x.endsWith(".ts"))) {
    // ClickHouse DDL is a different dialect; drizzle never diffs it.
    if (f === "clickhouseClient.ts") continue;
    const src = readFileSync(join(dir, f), "utf8");
    const re = /ALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?"?([a-z0-9_]+)"?\s+ADD\s+COLUMN\s+IF\s+NOT\s+EXISTS\s+"?([a-z0-9_]+)"?/gi;
    let m: RegExpExecArray | null;
    while ((m = re.exec(src))) out.push({ table: m[1], col: m[2], file: f });
  }
  return out;
}

const cols = runtimeColumns();
ok(cols.length > 20, `found ${cols.length} runtime ADD COLUMN statements to check`);

// Gated through requireLiveDb rather than a bare DATABASE_URL check: CI has a
// database, so a missing one there is a broken job, not a reason to report a
// pass for a live exercise that never ran. The previous form ended the run
// with `process.exit(failed > 0 ? 1 : 0)`, which tests/db-gates-fail-closed
// could not see — it looked only for a literal exit(0).
if (!requireLiveDb("the db:migrate column-preservation check")) {
  console.log(`\n${failed === 0 ? "✅" : "❌"} ${passed} passed, ${failed} failed`);
  process.exit(failed > 0 ? 1 : 0);
}

const { Client } = await import("pg");

const base = new URL(process.env.DATABASE_URL);
const dbName = `exsiem_pushguard_${process.pid}_${Date.now().toString(36)}`;
const adminUrl = new URL(base.toString());
adminUrl.pathname = "/postgres";
const targetUrl = new URL(base.toString());
targetUrl.pathname = `/${dbName}`;

async function sql(url: string, statements: string[], tolerant = false) {
  const c = new Client({ connectionString: url });
  await c.connect();
  try {
    for (const s of statements) {
      try { await c.query(s); }
      catch (e: any) { if (!tolerant) throw e; }
    }
  } finally { await c.end(); }
}

async function query<T = any>(url: string, text: string): Promise<T[]> {
  const c = new Client({ connectionString: url });
  await c.connect();
  try { return (await c.query(text)).rows as T[]; } finally { await c.end(); }
}

function drizzle(args: string[], url: string, stdinClosed = false) {
  return execFileSync("npx", args, {
    cwd: ROOT,
    env: { ...process.env, DATABASE_URL: url },
    encoding: "utf8",
    stdio: stdinClosed ? ["ignore", "pipe", "pipe"] : "pipe",
    timeout: 10 * 60_000,
  });
}

console.log(`\n=== building a throwaway replica of an installed database (${dbName}) ===`);
await sql(adminUrl.toString(), [`CREATE DATABASE ${dbName}`]);

let cleanUp = async () => {
  await sql(adminUrl.toString(), [
    `SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = '${dbName}'`,
    `DROP DATABASE IF EXISTS ${dbName}`,
  ], true);
};

try {
  await sql(targetUrl.toString(), [
    "CREATE EXTENSION IF NOT EXISTS pg_trgm",
    "CREATE EXTENSION IF NOT EXISTS pgcrypto",
  ]);
  // The schema as an installed server would have it.
  drizzle(["drizzle-kit", "push", "--force"], targetUrl.toString());
  ok(true, "shared/schema.ts pushes cleanly onto an empty database");

  // Now do what a running server does on boot.
  const applied: Array<{ table: string; col: string; file: string }> = [];
  for (const c of cols) {
    const exists = await query(targetUrl.toString(),
      `SELECT 1 FROM information_schema.tables WHERE table_name = '${c.table}'`);
    if (exists.length === 0) continue;  // boot-created table, excluded by tablesFilter
    await sql(targetUrl.toString(),
      [`ALTER TABLE ${c.table} ADD COLUMN IF NOT EXISTS ${c.col} TEXT`], true);
    const has = await query(targetUrl.toString(),
      `SELECT 1 FROM information_schema.columns WHERE table_name='${c.table}' AND column_name='${c.col}'`);
    if (has.length) applied.push(c);
  }
  ok(applied.length > 0,
    `${applied.length} runtime column(s) are on schema-managed tables and now exist in the replica`);

  // The update helper runs this with no TTY. Reproduce that exactly.
  console.log("\n=== running the real db:migrate against it, non-interactively ===");
  let pushOut = "";
  let pushThrew = false;
  try {
    pushOut = execFileSync("node", ["tools/db-push.cjs"], {
      cwd: ROOT,
      env: { ...process.env, DATABASE_URL: targetUrl.toString() },
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
      timeout: 10 * 60_000,
    });
  } catch (e: any) {
    pushThrew = true;
    pushOut = String(e?.stdout ?? "") + String(e?.stderr ?? "");
  }

  // THE ASSERTION THAT MATTERS. Not "was there a warning" — an empty table is
  // dropped with no warning at all — but "is the column still there".
  const dropped: string[] = [];
  for (const c of applied) {
    const has = await query(targetUrl.toString(),
      `SELECT 1 FROM information_schema.columns WHERE table_name='${c.table}' AND column_name='${c.col}'`);
    if (has.length === 0) dropped.push(`${c.table}.${c.col} (server/${c.file})`);
  }
  ok(dropped.length === 0,
    dropped.length
      ? `db:migrate DELETED ${dropped.length} column(s) the server creates at boot: ${dropped.join(", ")} — declare them in shared/schema.ts`
      : `db:migrate kept every one of the ${applied.length} runtime column(s)`);

  // And the loud half: it must not have needed a human.
  ok(!/data-loss statements/i.test(pushOut),
    "…without raising a data-loss prompt, which unattended means nothing is applied at all");
  ok(!/Interactive prompts require a TTY/i.test(pushOut),
    "…and without demanding a TTY the update helper does not have");
  ok(!pushThrew, "db:migrate exited successfully");
} finally {
  await cleanUp();
  console.log(`\n(dropped ${dbName})`);
}

console.log(`\n${failed === 0 ? "✅" : "❌"} ${passed} passed, ${failed} failed`);
if (failed > 0) {
  console.log("\nFailures:");
  for (const f of failures) console.log(`  - ${f}`);
  process.exit(1);
}
