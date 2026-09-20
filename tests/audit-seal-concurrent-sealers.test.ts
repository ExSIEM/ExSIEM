/**
 * Two concurrent sealers must produce ONE coherent checkpoint chain (V90-003).
 *
 * sealAuditLog() has two real callers that share no in-process state: the
 * leader's periodic timer, and POST /api/admin/audit/seal — which runs on
 * whichever cluster worker or node received the request. The only concurrency
 * guard was a per-process `sealing` flag, but the protocol itself spans many
 * statements: read the last checkpoint → clear stale marks → sample the
 * horizon → read the rows → write checkpoint + marks. Two callers interleaving
 * across that window both read the same `last`, both compute the same next
 * seq, and both write — two checkpoints with one seq, or a checkpoint whose
 * prev_hash points at a chain state that no longer exists. Verification then
 * answers 409 ("sequence gap" / "chain broken") on a trail NOBODY tampered
 * with — a false integrity alarm from the very control meant to be trusted,
 * the exact failure class the v90 external validation confirmed against the
 * periodic sealer (V90-003).
 *
 * This gate runs two child processes (two "nodes") sealing in a loop while
 * audit rows keep arriving, then requires: no duplicate seq, an unbroken
 * prev_hash chain, and a clean verification over the non-empty result.
 *
 * THE FIX it pins: the whole seal protocol runs inside ONE transaction holding
 * pg_advisory_xact_lock, so concurrent callers — across processes and nodes —
 * serialize, and each re-reads the chain head only after holding the lock.
 *
 * RED-PROOF: delete the `pg_advisory_xact_lock` statement from sealAuditLog()
 * and keep everything else (11 pass / 1 fail: a seal attempt errors during the
 * interleave). Reverting the WHOLE fix does NOT turn this gate red, because the
 * AUDIT_SEAL_TEST_STALL_MS hook that holds one sealer inside the race window
 * is part of the same change — without it the two children rarely interleave
 * and the old code passes by luck. The lock is the property; the hook is how
 * the gate reaches it.
 *
 * Requires a live Postgres. Skips (exit 0) when DATABASE_URL is unreachable.
 * TRUNCATES audit_checkpoints and deletes its own audit rows — point it only
 * at a disposable database.
 *
 * Run: DATABASE_URL=... npx tsx tests/audit-seal-concurrent-sealers.test.ts
 */
import { spawn } from "child_process";
import { join, dirname } from "path";
import { fileURLToPath } from "url";
import crypto from "crypto";
import pg from "pg";
import { requireLiveDbConnection } from "./_require-live-db";

process.env.FIELD_ENCRYPTION_KEY = process.env.FIELD_ENCRYPTION_KEY || "0".repeat(64);
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-32-chars-long";
process.env.AUDIT_SEAL_SETTLE_MS = "1";
const DATABASE_URL = process.env.DATABASE_URL || "postgresql://exsiem:exsiem@127.0.0.1:5432/exsiem";
process.env.DATABASE_URL = DATABASE_URL;

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const TENANT = `seal-race-${crypto.randomBytes(4).toString("hex")}`;

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const client = new pg.Client({ connectionString: DATABASE_URL });
try {
  await client.connect();
} catch (e: any) {
  requireLiveDbConnection("audit-seal-concurrent-sealers", e);
}

// The parent is itself the second sealer, so it must not inherit a stall.
process.env.AUDIT_SEAL_TEST_STALL_MS = "0";
const { sealAuditLog, verifyAuditLog } = await import("../server/auditSeal");

async function resetArena() {
  await client.query("DELETE FROM audit_checkpoints");
  await client.query("UPDATE security_audit_events SET sealed_seq = NULL WHERE sealed_seq IS NOT NULL");
  await client.query("DELETE FROM security_audit_events WHERE tenant_id = $1", [TENANT]);
}
async function insertSettled(n: number, ageSeconds = 0.05) {
  for (let i = 0; i < n; i++) {
    await client.query(
      `INSERT INTO security_audit_events (event_type, severity, source, description, tenant_id, outcome, created_at)
       VALUES ('config_change','low','gate','concurrent seal probe',$1,'success', LOCALTIMESTAMP - ($2 * INTERVAL '1 second'))`,
      [TENANT, ageSeconds]);
  }
}
async function chainState() {
  const dup = await client.query(
    "SELECT seq, COUNT(*)::int AS n FROM audit_checkpoints GROUP BY seq HAVING COUNT(*) > 1 ORDER BY seq");
  const seqs = await client.query("SELECT seq FROM audit_checkpoints ORDER BY seq ASC");
  const list: number[] = seqs.rows.map((r: any) => Number(r.seq));
  return { dup: dup.rows, list, contiguous: list.every((s, i) => s === i + 1) };
}

function runChild(env: Record<string, string>, onLine?: (line: string) => void): Promise<number> {
  return new Promise((resolve) => {
    const c = spawn(process.execPath, ["--import", "tsx", join(root, "tests", "_audit-seal-concurrent-child.ts")], {
      cwd: root,
      env: { ...process.env, ...env },
      stdio: ["ignore", "pipe", "pipe"],
    });
    for (const stream of [c.stdout!, c.stderr!]) {
      stream.on("data", (b) => {
        for (const line of String(b).split("\n")) if (line.trim()) onLine?.(line);
      });
    }
    c.on("exit", (code) => resolve(code ?? 1));
  });
}

// ── 1. The deterministic interleave the lock exists for ─────────────────────
// One sealer (the child) is held INSIDE the protocol — after it has read the
// chain head, before it writes — while this process runs the entire protocol
// and new rows arrive. Without serialization the child then publishes a second
// checkpoint under the same seq it derived from the stale head. This is the
// leader's periodic timer racing the admin seal route on another worker/node,
// compressed into two seconds.
console.log("\n── 1. A sealer stalled mid-protocol races a full seal ──");
{
  await resetArena();
  await insertSettled(3);

  let entered: (() => void) | null = null;
  const enteredP = new Promise<void>((r) => { entered = r; });
  const childLines: string[] = [];
  const childP = runChild(
    { SEAL_ROUNDS: "1", AUDIT_SEAL_TEST_STALL_MS: "2500" },
    (line) => { childLines.push(line); if (line.includes("seal round 0 starting")) entered!(); },
  );
  await enteredP;
  // The child has entered sealAuditLog; give it a beat to pass the chain-head
  // read and hit the stall (or, fixed, to be holding the advisory lock there).
  await new Promise((r) => setTimeout(r, 800));

  // The full protocol runs here while the child is stalled — and more rows
  // arrive, so the stalled child has something of its own to seal when it
  // wakes. Back-stamped well past the settle lag RELATIVE TO THE CHILD'S OWN
  // transaction start (LOCALTIMESTAMP is transaction-start time), the way any
  // row already waiting on a busy trail would be — otherwise the settle window
  // hides the race instead of the lock preventing it. (Under the fix this seal
  // BLOCKS on the advisory lock instead, and the child seals everything
  // itself; either way the chain must stay whole.)
  // Sequential on purpose: the racing rows must arrive AFTER this seal's own
  // row read, or this seal simply takes them and the stalled sealer wakes to
  // nothing. (Under the fix, this call blocks on the advisory lock until the
  // stalled sealer commits — then the rows below arrive after both seals,
  // which is equally fine: they are just the next unsealed tail.) Normal
  // settled rows, not back-stamped: the race under test is the duplicate seq,
  // and a deliberately ancient row would trip the SEPARATE back-dating alarm.
  const parentSeal = await sealAuditLog();
  await insertSettled(3);
  const childCode = await childP;
  ok(childCode === 0, `the stalled sealer completed (exit ${childCode})`);
  ok(parentSeal !== null || (await chainState()).list.length > 0,
    "at least one of the two sealers wrote a checkpoint");

  const st = await chainState();
  ok(st.dup.length === 0,
    `no seq was written twice (duplicates: ${JSON.stringify(st.dup)})`);
  ok(st.contiguous, `checkpoint seqs are contiguous from 1 (got ${JSON.stringify(st.list)})`);
  // Serialize CLEANLY, not by crashing the loser. Without the advisory lock
  // the stalled sealer publishes a duplicate seq: on a database carrying
  // idx_audit_checkpoints_seq that surfaces as "Audit seal failed: duplicate
  // key" — the seal aborts, the tail stays UNSEALED for another interval, and
  // the operator reads an error from the tamper-evidence engine; on a database
  // without the index both checkpoints commit and verification reports
  // tampering on an honest trail. Either outcome is this same assertion.
  const errored = childLines.filter((l) => l.includes("Audit seal failed"));
  ok(errored.length === 0,
    `no seal attempt errored during the interleave (${JSON.stringify(errored)})`);
  const v = await verifyAuditLog();
  ok(v.ok === true && v.checkpoints > 0,
    `the interleaved chain verifies clean and non-empty (ok=${v.ok}, ${v.checkpoints} checkpoints; first failure: ${JSON.stringify(v.failures[0] ?? null)})`);
}

// ── 2. Two unstalled nodes hammering the same trail ─────────────────────────
// Broader, timing-driven coverage: both children align on a wall-clock barrier
// each round so their windows overlap, while settled rows keep arriving.
console.log("\n── 2. Two nodes seal the same trail while rows keep arriving ──");
{
  await resetArena();
  let feeding = true;
  const feeder = (async () => {
    while (feeding) {
      await insertSettled(1);
      await new Promise((r) => setTimeout(r, 10));
    }
  })();

  const env = { SEAL_ROUNDS: "80", SEAL_SYNC_MS: "50" };
  const [codeA, codeB] = await Promise.all([runChild(env), runChild(env)]);
  feeding = false;
  await feeder;
  ok(codeA === 0 && codeB === 0, `both sealer processes completed (exit ${codeA}/${codeB})`);

  const st = await chainState();
  ok(st.dup.length === 0,
    `no seq was written twice (duplicates: ${JSON.stringify(st.dup)})`);
  ok(st.list.length > 0, `the run produced a non-empty chain (${st.list.length} checkpoints)`);
  ok(st.contiguous, `checkpoint seqs are contiguous from 1 (got ${JSON.stringify(st.list.slice(0, 20))}${st.list.length > 20 ? "…" : ""})`);

  const v = await verifyAuditLog();
  ok(v.ok === true,
    `verification is clean over the concurrently-built chain (ok=${v.ok}; first failure: ${JSON.stringify(v.failures[0] ?? null)})`);
  ok(v.checkpoints === st.list.length, `verification saw the whole chain (${v.checkpoints}/${st.list.length})`);
}

// ── Cleanup ─────────────────────────────────────────────────────────────────
await client.query("DELETE FROM audit_checkpoints");
await client.query("DELETE FROM security_audit_events WHERE tenant_id = $1", [TENANT]);
await client.end();

console.log("\n═══════════════════════════════════════════════════");
console.log(`  Concurrent-sealer gate: ${passed} passed, ${failed} failed`);
console.log("═══════════════════════════════════════════════════\n");
if (failed > 0) {
  console.log("❌ Concurrent sealers corrupt the checkpoint chain into a false tamper alarm (V90-003).");
  process.exit(1);
}
console.log("✅ The seal protocol is atomic: any number of callers build one coherent chain!");
process.exit(0);
