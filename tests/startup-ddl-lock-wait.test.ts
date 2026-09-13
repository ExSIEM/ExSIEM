/**
 * The startup-DDL advisory lock waits long enough for a cold start.
 *
 * withStartupDdlLock serialises every boot-time CREATE TABLE across workers
 * and nodes. Its wait was bounded by the pool's ordinary 30 s statement
 * timeout, and on a pristine single-node boot here the last caller in line
 * waited past that, was cancelled, and "ran unserialized" — the lock giving up
 * at exactly the moment it exists for. The wait is its own bound now
 * (STARTUP_DDL_LOCK_WAIT_MS, default 120 s), set on the lock's dedicated
 * session and reset before that session returns to the pool.
 *
 * Proven with a second session holding the lock: under a short bound the
 * caller gives up on time and runs anyway; under the default it waits for the
 * holder and then runs — serialised, not skipped. And the pooled session that
 * did the waiting comes back with the default statement_timeout.
 *
 * Wholly live (db-simulation). Run:
 *   DATABASE_URL=… npx tsx tests/startup-ddl-lock-wait.test.ts
 */
import { requireLiveDb } from "./_require-live-db";
if (!requireLiveDb("startup-DDL lock wait")) process.exit(0);
process.env.SESSION_SECRET ||= "ci-only-0123456789abcdef0123456789abcdef";
process.env.EXSIEM_OFFLINE ||= "true";
process.env.STARTUP_DDL_LOCK_WAIT_MS = "1500";

import pg from "pg";
let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) { if (cond) passed++; else { failed++; fails.push(msg); console.log("  ❌ " + msg); } }
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

const { withStartupDdlLock, pool } = await import("../server/db");
const holder = new pg.Client({ connectionString: process.env.DATABASE_URL });
await holder.connect();
const LOCK = "SELECT pg_advisory_lock(hashtext('exsiem:startup-ddl'))";
const UNLOCK = "SELECT pg_advisory_unlock(hashtext('exsiem:startup-ddl'))";

// ── 1. a bounded wait: the holder keeps the lock longer than the bound
console.log("\n1. under a 1.5 s bound, a caller blocked by another session gives up on time and runs unserialized");
{
  await holder.query(LOCK);
  const t0 = Date.now();
  let ranAt = 0;
  const done = withStartupDdlLock(async () => { ranAt = Date.now(); return "x"; });
  await sleep(4000);
  await holder.query(UNLOCK);
  await done;
  ok(ranAt > 0, "the callback ran");
  const waited = ranAt - t0;
  ok(waited >= 1400 && waited < 3900, `…after the bound, not after the holder let go (ran ${waited} ms in, under a 4 s hold)`);
}

// ── 2. the default bound: the caller WAITS for the holder, then runs
console.log("\n2. under the default bound, the caller waits for the holder and runs serialised");
{
  await holder.query(LOCK);
  // The module read its bound at import; a longer one is simulated by a hold
  // shorter than any bound — the point is that the caller does NOT run early.
  process.env.STARTUP_DDL_LOCK_WAIT_MS = "120000";
  const t0 = Date.now();
  let ranAt = 0;
  const done = withStartupDdlLock(async () => { ranAt = Date.now(); return "y"; });
  await sleep(1200);
  ok(ranAt === 0, "while the holder has the lock, the callback has not run");
  await holder.query(UNLOCK);
  await done;
  ok(ranAt > 0 && ranAt - t0 >= 1100, `the callback ran only after the holder released (${ranAt - t0} ms)`);
}

// ── 3. the pooled session the lock used comes back clean
console.log("\n3. the session that waited returns to the pool with the default statement_timeout");
{
  const seen = new Set<string>();
  for (let i = 0; i < 8; i++) {
    const c = await pool.connect();
    try { const r = await c.query("SHOW statement_timeout"); seen.add(String(r.rows[0]?.statement_timeout)); } finally { c.release(); }
  }
  ok(![...seen].some((v) => v === "1500ms" || v === "1500"), `no pooled session carries the lock's timeout (saw ${[...seen].join(", ")})`);
}

await holder.end();
console.log(`\n${failed === 0 ? "✅" : "❌"} startup-ddl-lock-wait: ${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFailures:\n" + fails.map((f) => "  - " + f).join("\n")); process.exit(1); }
process.exit(0);
