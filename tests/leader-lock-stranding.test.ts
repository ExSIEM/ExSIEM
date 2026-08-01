/**
 * Losing the leader must never strand the leadership lock in the pool.
 *
 * Leader election pins a pooled Postgres connection and holds a SESSION
 * advisory lock on it for the leader's lifetime. Every poll, the leader probes
 * the pinned session with SELECT 1; on failure it demoted itself and called
 * `_client.release()` — returning the connection to the pool.
 *
 * That is the bug. A failed SELECT 1 does not prove the session is dead: a
 * statement timeout, a cancelled query, or a transient blip leaves the TCP
 * session alive — and a live session returned to the pool KEEPS ITS ADVISORY
 * LOCKS. From that moment:
 *
 *   - this process polls pg_try_advisory_lock → false (its own stranded session
 *     holds it);
 *   - every peer on every node polls → false;
 *   - the pool reuses the stranded session for ordinary queries (it is the COPY
 *     pool, so ingest traffic keeps it warm), so the idle reaper never ends it.
 *
 * The cluster is permanently LEADERLESS, silently: retention enforcement, UEBA,
 * storage tiering, alert stitching and the SOAR schedulers stop on every node
 * at once, and nothing logs an error — each process just believes a peer is
 * leading. This is the quiet twin of split-brain: instead of two leaders, none.
 *
 * The fix is `release(true)` — DESTROY the connection instead of pooling it.
 * Ending the session makes Postgres free the lock deterministically, whether or
 * not the session was really dead. Applied to all three paths that can hold or
 * half-hold the lock: the liveness-failure demotion, the acquisition error
 * path, and shutdown (where a failed explicit unlock would otherwise strand the
 * lock the same way).
 *
 * The mechanism is WITNESSED below against a real Postgres when DATABASE_URL is
 * set (the DB-backed CI jobs); the source pins run everywhere.
 *
 * Usage: npx tsx tests/leader-lock-stranding.test.ts
 *
 * #StumpIndustriesLLC;)
 */
import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";

let passed = 0, failed = 0, skipped = 0;
const fails: string[] = [];
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}
const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const src = readFileSync(join(ROOT, "server", "leaderElection.ts"), "utf8");
const code = src.replace(/^\s*\/\/.*$/gm, "").replace(/\/\*[\s\S]*?\*\//g, "");

console.log("\n=== every lock-adjacent connection is destroyed, never pooled ===");
{
  // The liveness-failure demotion — the path that stranded the lock.
  const demote = code.slice(code.indexOf("Leader session lost"), code.indexOf("const client = await copyPool.connect()"));
  ok(/_client\.release\(true\)/.test(demote),
    "liveness failure destroys the pinned session (release(true)) so PG frees the lock");
  ok(!/_client\.release\(\)/.test(demote),
    "…and the plain release() that stranded a live lock-holding session is gone");

  // The acquisition error path — an error between grant and result would
  // strand the lock identically.
  const acq = code.slice(code.indexOf("const client = await copyPool.connect()"), code.indexOf("export async function startLeaderElection"));
  ok(/catch \(e: any\) \{[\s\S]{0,400}?client\.release\(true\)/.test(acq),
    "an acquisition error destroys the connection rather than pooling a maybe-locked session");
  ok(/client\.release\(\);\s*\/\/ a peer holds the lock|client\.release\(\);/.test(acq.slice(acq.indexOf("} else {"))),
    "…while the clean not-the-leader path still returns its (lock-free) connection to the pool");

  // Shutdown: if the explicit unlock fails, plain release strands it too.
  const stop = code.slice(code.indexOf("export function stopLeaderElection"));
  ok(/finally\(\(\) => \{ try \{ c\.release\(true\); \} catch \{\} \}\)/.test(stop),
    "shutdown destroys the pinned connection whether or not the explicit unlock succeeded");
}

console.log("\n=== the witness: what release() vs release(true) does to the lock (real PG) ===");
const url = process.env.DATABASE_URL;
if (!url) {
  skipped++;
  console.log("  ⊘ DATABASE_URL not set — witness runs in the DB-backed jobs; source pins above still enforce the fix");
} else {
  const pg = (await import("pg")).default;
  const pool = new pg.Pool({ connectionString: url, max: 4, idleTimeoutMillis: 60_000 });
  const peer = new pg.Client({ connectionString: url });
  await peer.connect();
  const K1 = 0x4c454144 | 0; // test-only key, distinct from the production pair
  try {
    // The BUG, reproduced: acquire on a pooled client, then release() it while
    // the session is alive — exactly what the old liveness-failure path did.
    const k2a = 90_001;
    const leader = await pool.connect();
    const got = await leader.query("SELECT pg_try_advisory_lock($1,$2) AS ok", [K1, k2a]);
    ok(got.rows[0].ok === true, "a pooled client acquires the advisory lock");
    leader.release(); // plain release — session survives in the pool
    const peerTry = await peer.query("SELECT pg_try_advisory_lock($1,$2) AS ok", [K1, k2a]);
    ok(peerTry.rows[0].ok === false,
      "after plain release(), NO peer can acquire — the lock is stranded on an idle pooled session");
    // Pool activity keeps the stranded session alive — the reaper never saves you.
    const busy = await pool.connect(); await busy.query("SELECT 1"); busy.release();
    const again = await peer.query("SELECT pg_try_advisory_lock($1,$2) AS ok", [K1, k2a]);
    ok(again.rows[0].ok === false, "…and pool reuse keeps the stranded session (and the lock) alive");

    // The FIX, reproduced: destroy instead.
    const k2b = 90_002;
    const leader2 = await pool.connect();
    await leader2.query("SELECT pg_try_advisory_lock($1,$2)", [K1, k2b]);
    leader2.release(true); // destroy — session ends, PG frees the lock
    await new Promise((r) => setTimeout(r, 300));
    const freed = await peer.query("SELECT pg_try_advisory_lock($1,$2) AS ok", [K1, k2b]);
    ok(freed.rows[0].ok === true,
      "after release(true), a peer acquires immediately — failover proceeds");
    await peer.query("SELECT pg_advisory_unlock($1,$2)", [K1, k2b]);
  } finally {
    try { await peer.end(); } catch {}
    try { await pool.end(); } catch {}
  }
}

console.log("\n=== what still must be true around the fix ===");
{
  ok(/pg_try_advisory_lock/.test(code) && /_client = client;/.test(code),
    "the leader still pins the winning connection for its lifetime (session lock semantics)");
  ok(/fireLost\(\)/.test(code.slice(code.indexOf("Leader session lost"))),
    "…and demotion still stops the singleton engines before a peer starts its own");
  ok(/pg_advisory_unlock/.test(code),
    "…and graceful shutdown still unlocks explicitly so a peer promotes fast");
}

console.log(`\n${passed} passed, ${failed} failed${skipped ? `, ${skipped} skipped` : ""}`);
if (failed > 0) { console.log("\nFailures:\n  - " + fails.join("\n  - ")); process.exit(1); }
process.exit(0);
