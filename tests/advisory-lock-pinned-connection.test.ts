/**
 * Session-level advisory locks must be taken and released on a PINNED connection.
 *
 * `pg_advisory_lock()` binds the lock to the CONNECTION that took it, and only
 * that connection can release it. All three boot-time seeders took it through the
 * POOLED `db.execute()` helper:
 *
 *     await db.execute(sql.raw(`SELECT pg_advisory_lock(15204669)`));
 *     try { …seed… } finally {
 *       await db.execute(sql.raw(`SELECT pg_advisory_unlock(15204669)`));
 *     }
 *
 * The pool hands each statement whichever client is idle, and the seeding body
 * issues dozens of queries in between (plus whatever else the process is doing at
 * boot), so the unlock routinely lands on a DIFFERENT backend. It then returns
 * `false` — Postgres only warns — and the lock stays held by the original pooled
 * connection, which is never closed.
 *
 * The next caller of `pg_advisory_lock(<same key>)` — the next boot, another node,
 * another cluster worker — blocks FOREVER on a lock nothing will ever release.
 * Seeding silently never completes (it is fired with `.then()`, not awaited, so
 * boot itself continues), a pool slot is leaked on every attempt, and a tenant
 * never receives the ~1,800-rule library it is supposed to be topped up with.
 *
 * The correct idiom already existed in this repo — `storageTieringEngine`'s
 * `withColdTierLock` and `leaderElection` both `pool.connect()`, take the lock on
 * that client, release it on that same client, and `client.release()` in a
 * `finally`. The three seeders now do the same, and use `pg_try_advisory_lock`
 * rather than the blocking form: seeding is idempotent, so "another worker is
 * already doing it" is a reason to SKIP, which turns the worst case from an
 * indefinite hang into a clean no-op.
 *
 * Behavioural against a real Postgres (both the broken and the fixed shape are
 * executed and compared) + a repo-wide source invariant, since the defect is a
 * PATTERN and a helper nobody is obliged to use would not prevent the next one.
 *
 * Requires DATABASE_URL. Run:
 *   DATABASE_URL=... npx tsx tests/advisory-lock-pinned-connection.test.ts
 */
import { readFileSync, readdirSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";
import { requireLiveDb } from "./_require-live-db";

process.env.SESSION_SECRET = process.env.SESSION_SECRET || "K7x2mNp9vRt4wZs6yBc8dFg1hJl3nQ5aE0uY";
process.env.EXSIEM_OFFLINE = process.env.EXSIEM_OFFLINE || "true";

const __dirname = dirname(fileURLToPath(import.meta.url));
const root = join(__dirname, "..");

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const SEEDERS: Array<[string, number]> = [
  ["server/outOfBoxRules.ts", 15204669],
  ["server/outOfBoxAgentRules.ts", 15204670],
  ["server/outOfBoxPlaybooks.ts", 15204671],
];

console.log("\n=== every seeder holds its lock on a pinned client ===");
for (const [file, key] of SEEDERS) {
  const s = readFileSync(join(root, file), "utf8");
  ok(!new RegExp(`db\\.execute\\(sql\\.raw\\(\`SELECT pg_advisory_lock\\(${key}\\)`).test(s),
    `${file}: no longer takes the lock through the pooled db.execute()`);
  ok(!new RegExp(`db\\.execute\\(sql\\.raw\\(\`SELECT pg_advisory_unlock\\(${key}\\)`).test(s),
    `${file}: nor releases it there`);
  ok(/const _lockClient = await \(await import\("\.\/db"\)\)\.pool\.connect\(\);/.test(s),
    `${file}: pins a client for the lock`);
  ok(new RegExp(`_lockClient\\.query\\("SELECT pg_try_advisory_lock\\(\\$1\\) AS ok", \\[${key}\\]\\)`).test(s),
    `${file}: takes it with pg_TRY_advisory_lock on that client (skip, never block)`);
  ok(new RegExp(`_lockClient\\.query\\("SELECT pg_advisory_unlock\\(\\$1\\)", \\[${key}\\]\\)`).test(s),
    `${file}: releases it on the SAME client`);
  ok(/_lockClient\.release\(\);[\s\S]{0,200}\}/.test(s) && (s.match(/_lockClient\.release\(\)/g) || []).length >= 2,
    `${file}: hands the client back on both the busy path and the finally`);
  ok(/return \{ seeded: 0, skipped: 0 \};/.test(s),
    `${file}: a busy lock yields a clean no-op result, not a hang`);
}

console.log("\n=== repo-wide: no session advisory lock may go through the pool ===");
// The defect is a PATTERN. Ban the shape everywhere rather than trusting a helper.
{
  const offenders: string[] = [];
  const walk = (dir: string) => {
    for (const e of readdirSync(dir, { withFileTypes: true })) {
      const p = join(dir, e.name);
      if (e.isDirectory()) { walk(p); continue; }
      if (!e.name.endsWith(".ts")) continue;
      const src = readFileSync(p, "utf8");
      // A pooled execute (db.execute / readDb().execute) carrying a session-level
      // advisory lock. pg_advisory_XACT_lock is fine — it is released at
      // commit/rollback and the transaction pins the connection anyway.
      const re = /(?:db|readDb\(\))\.execute\([^)]*pg_advisory_(?:un)?lock\s*\(/g;
      if (re.test(src.replace(/pg_advisory_xact_lock/g, "SAFE"))) offenders.push(p.slice(root.length + 1));
    }
  };
  walk(join(root, "server"));
  ok(offenders.length === 0,
    `no server file takes a SESSION advisory lock through the pool (offenders: ${offenders.join(", ") || "none"})`);
}

console.log("\n=== the correct in-repo idiom is intact where it already existed ===");
{
  const tier = readFileSync(join(root, "server", "storageTieringEngine.ts"), "utf8");
  ok(/const client = await pool\.connect\(\);/.test(tier) &&
     /client\.query\("SELECT pg_try_advisory_lock\(\$1, hashtext\(\$2\)\) AS ok"/.test(tier) &&
     /client\.query\("SELECT pg_advisory_unlock\(\$1, hashtext\(\$2\)\)"/.test(tier),
    "storageTieringEngine.withColdTierLock still pins its client (the pattern these fixes copy)");
  const le = readFileSync(join(root, "server", "leaderElection.ts"), "utf8");
  ok(/c\.query\("SELECT pg_advisory_unlock\(\$1, \$2\)"/.test(le),
    "leaderElection still releases on its pinned connection");
}

// Gated through requireLiveDb rather than a bare DATABASE_URL check: CI has a
// database, so a missing one there is a broken job, not a reason to report a
// pass for a live exercise that never ran. The previous form ended the run
// with `process.exit(failed > 0 ? 1 : 0)`, which tests/db-gates-fail-closed
// could not see — it looked only for a literal exit(0).
if (!requireLiveDb("the advisory-lock pinning exercise")) {
  console.log(`\n${passed} passed, ${failed} failed`);
  process.exit(failed > 0 ? 1 : 0);
}

const pgmod = await import("pg");
const pg: any = (pgmod as any).default ?? pgmod;

const KEY = 987654321; // test-only key, distinct from every shipped one
const heldCount = async (p: any) =>
  Number((await p.query("SELECT count(*)::int AS n FROM pg_locks WHERE locktype='advisory' AND objid=$1", [KEY])).rows[0].n);

console.log("\n=== live: the OLD shape leaks the lock (control) ===");
{
  const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL, max: 10 });
  const lock = await pool.query("SELECT pg_backend_pid() AS p, pg_advisory_lock($1)", [KEY]);
  const lockPid = lock.rows[0].p;
  // Force the pool to hand out other clients, exactly as the seeding body does.
  await Promise.all(Array.from({ length: 8 }, () => pool.query("SELECT pg_sleep(0.05)")));
  for (let i = 0; i < 5; i++) await pool.query("SELECT 1");
  const un = await pool.query("SELECT pg_backend_pid() AS p, pg_advisory_unlock($1) AS ok", [KEY]);
  ok(un.rows[0].p !== lockPid,
    `the unlock ran on a DIFFERENT backend (${lockPid} → ${un.rows[0].p})`);
  ok(un.rows[0].ok === false,
    "…so pg_advisory_unlock returned FALSE — Postgres only warns, the caller sees nothing");
  ok(await heldCount(pool) === 1,
    "…and the lock is STILL HELD by the original pooled connection (this is the leak)");

  // The consequence: a blocking acquire on that key can never be satisfied.
  const other = new pg.Client({ connectionString: process.env.DATABASE_URL });
  await other.connect();
  const tryGot = await other.query("SELECT pg_try_advisory_lock($1) AS ok", [KEY]);
  ok(tryGot.rows[0].ok === false,
    "a later acquirer cannot take the key — the blocking pg_advisory_lock form would wait forever");
  await other.end();
  await pool.end(); // closing the pool is the ONLY thing that frees it
}

console.log("\n=== live: the FIXED shape releases cleanly ===");
{
  const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL, max: 10 });
  ok(await heldCount(pool) === 0, "the key starts free (the previous pool's close released it)");

  // Exactly the shipped shape: pin, try-lock, body on the pool, unlock on the pin.
  const client = await pool.connect();
  const got = await client.query("SELECT pg_try_advisory_lock($1) AS ok", [KEY]);
  ok(got.rows[0].ok === true, "the pinned client takes the lock");
  await Promise.all(Array.from({ length: 8 }, () => pool.query("SELECT pg_sleep(0.05)")));
  for (let i = 0; i < 5; i++) await pool.query("SELECT 1");

  // While held, a second acquirer is correctly refused — the lock still works.
  const rival = new pg.Client({ connectionString: process.env.DATABASE_URL });
  await rival.connect();
  ok((await rival.query("SELECT pg_try_advisory_lock($1) AS ok", [KEY])).rows[0].ok === false,
    "…and a rival worker is refused while it is held (mutual exclusion is preserved)");
  await rival.end();

  const un = await client.query("SELECT pg_advisory_unlock($1) AS ok", [KEY]);
  ok(un.rows[0].ok === true, "the unlock on the SAME client returns true");
  client.release();
  ok(await heldCount(pool) === 0, "…and the lock is genuinely released (nothing leaked)");

  // A fresh acquirer now succeeds — the next boot/node can seed.
  const next = await pool.connect();
  ok((await next.query("SELECT pg_try_advisory_lock($1) AS ok", [KEY])).rows[0].ok === true,
    "a later acquirer takes the key immediately — no hang on the next boot");
  await next.query("SELECT pg_advisory_unlock($1)", [KEY]);
  next.release();
  await pool.end();
}

console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed > 0 ? 1 : 0);
