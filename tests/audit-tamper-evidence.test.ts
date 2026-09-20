/**
 * The audit trail must be able to prove it has not been rewritten.
 *
 * `security_audit_events` is the queryable record an auditor actually asks
 * about — user/role/tenant deletion, MFA disable, retention purge, data export.
 * It was an ordinary table. Anyone reaching the database directly (a stolen DSN,
 * a carelessly-restored backup, a compromised DBA account, an attacker who has
 * already escalated) could edit or delete the rows describing what they did, and
 * nothing anywhere would show it. NIST AU-9, PCI DSS 10.5.
 *
 * The subtlety this test is really about: a row hash-chain ALONE is not enough.
 * An attacker who can rewrite one row can recompute every hash after it, because
 * the chain needs no key. So the last case here is the load-bearing one — an
 * attacker who rewrites a row AND faithfully recomputes the chain root must
 * still fail, because the checkpoint is HMAC'd with a key that is not in the
 * database. Every case tampers with REAL rows in a REAL database and then asks
 * the real verifier.
 *
 * Requires a live Postgres. Skips (exit 0) when DATABASE_URL is unreachable.
 *
 * Run: DATABASE_URL=... npx tsx tests/audit-tamper-evidence.test.ts
 */
import crypto from "crypto";
import pg from "pg";
// The route corpus (routes.ts + server/routes/*.ts), not routes.ts alone: the
// handlers this file pins can move to a split module without warning.
import { readRouteSource } from "./_route-source";
import { requireLiveDbConnection } from "./_require-live-db";

process.env.FIELD_ENCRYPTION_KEY = process.env.FIELD_ENCRYPTION_KEY || "0".repeat(64);
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-32-chars-long";
const DATABASE_URL = process.env.DATABASE_URL || "postgresql://exsiem:exsiem@127.0.0.1:5432/exsiem";
process.env.DATABASE_URL = DATABASE_URL;

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const client = new pg.Client({ connectionString: DATABASE_URL });
try {
  await client.connect();
} catch (e: any) {
  // The comment here used to read "No database at all — the DB-free CI lane.
  // Skipping is correct here." It is not a DB-free lane: this file runs in
  // http-integration, which starts Postgres and sets DATABASE_URL. A refused
  // connection there is a broken job, and exiting 0 reported a pass for it.
  requireLiveDbConnection("audit-tamper-evidence", e);
}
try {
  await client.query("SELECT 1 FROM audit_checkpoints LIMIT 1");
} catch (e: any) {
  // A reachable database WITHOUT the table is a different thing entirely: the
  // migration did not run. Skipping there would turn a broken deployment into a
  // green tick — a tamper-evidence gate that quietly does nothing is worse than
  // no gate, because it is mistaken for protection. Fail loudly.
  console.log(`\n❌ audit_checkpoints is missing but the database IS reachable — the migration did not run.`);
  console.log(`   ${e?.message ?? e}\n`);
  process.exit(1);
}

const { sealAuditLog, verifyAuditLog, auditSealEnabled, chainRoot } = await import("../server/auditSeal");

const TENANT = `audit-tamper-${crypto.randomBytes(4).toString("hex")}`;

/**
 * Start from a clean slate.
 *
 * Sealing covers the WHOLE audit table, not one tenant — that is the point, a
 * per-tenant seal would let an attacker hide in another tenant's range. So a
 * leftover row from any other suite shifts the counts here, and the table has to
 * be cleared rather than filtered. This test therefore TRUNCATES the audit trail
 * and must only ever be pointed at a disposable database.
 */
async function reset(): Promise<void> {
  await client.query("DELETE FROM audit_checkpoints");
  await client.query("DELETE FROM security_audit_events");
  seedOffset = 0;
}

/**
 * Seed SETTLED history — rows older than AUDIT_SEAL_SETTLE_MS.
 *
 * The sealer deliberately refuses to seal right up to "now" (see auditSeal.ts):
 * row order is (created_at, id) with random UUIDs, so a row written a moment
 * later that ties the boundary microsecond sorts earlier half the time and lands
 * inside an already-sealed range — a false tamper alarm on an honest trail.
 * Back-dating the fixtures models history that has settled, which is what a
 * sealer actually operates on.
 *
 * The offset advances MONOTONICALLY across calls, including across reset(). Two
 * batches that restart from the same base overlap in time, so the second
 * checkpoint's range covers the first batch too and the row counts diverge —
 * which shows up as a spurious "events were deleted or inserted" failure that
 * masks whatever the test was actually trying to prove.
 */
let seedOffset = 0;
async function seedEvents(n: number, tag: string): Promise<void> {
  for (let i = 0; i < n; i++) {
    await client.query(
      `INSERT INTO security_audit_events
         (event_type, severity, source, description, user_id, tenant_id, ip_address, resource_type, resource_id, outcome, created_at)
       VALUES ($1,'high','api',$2,$3,$4,'10.0.0.5','user',$5,'success',
               LOCALTIMESTAMP - INTERVAL '10 minutes' + ($6 * INTERVAL '1 second'))`,
      [`user_deleted`, `${tag} deleted user ${i}`, `admin-${i}`, TENANT, `victim-${i}`, seedOffset++]);
  }
}

console.log("\n── 0. Tamper-evidence is actually in force ──");
ok(auditSealEnabled(), "sealing is enabled (a signing key is configured) — it does not silently no-op");

console.log("\n── 1. Seal a real audit range, then verify it ──");
await reset();
await seedEvents(25, "baseline");
const cp1 = await sealAuditLog();
ok(cp1 !== null && cp1.rowCount === 25, `sealed 25 audit events into checkpoint #${cp1?.seq} (got ${cp1?.rowCount})`);

let v = await verifyAuditLog();
ok(v.ok && v.checkpoints === 1 && v.eventsVerified === 25,
  `an untouched trail verifies clean (${v.checkpoints} checkpoint, ${v.eventsVerified} events, ${v.failures.length} failures)`);

// Sealing must be idempotent: a second pass with no new rows must not mint an
// empty checkpoint (which would break the range arithmetic on the next real one).
ok((await sealAuditLog()) === null, "re-sealing with nothing new is a no-op rather than an empty checkpoint");

console.log("\n── 2. MODIFYING a sealed event is detected ──");
await reset();
await seedEvents(20, "modify");
await sealAuditLog();
// The classic cover-up: flip a failed action to a successful one, or re-attribute it.
await client.query(
  `UPDATE security_audit_events SET outcome = 'failure', description = 'nothing happened here'
   WHERE tenant_id = $1 AND id = (SELECT id FROM security_audit_events WHERE tenant_id = $1 ORDER BY created_at LIMIT 1)`,
  [TENANT]);
v = await verifyAuditLog();
ok(!v.ok && v.failures.some((f) => /no longer hash to the sealed root/.test(f.reason)),
  `rewriting one sealed event is caught: ${v.failures[0]?.reason ?? "(no failure reported)"}`);

console.log("\n── 3. DELETING a sealed event is detected ──");
await reset();
await seedEvents(20, "delete");
await sealAuditLog();
await client.query(
  `DELETE FROM security_audit_events
   WHERE id = (SELECT id FROM security_audit_events WHERE tenant_id = $1 ORDER BY created_at OFFSET 5 LIMIT 1)`,
  [TENANT]);
v = await verifyAuditLog();
// Both wordings are accepted because both are the same finding under a different
// commitment. A v2 checkpoint re-read its (created_at, id) INTERVAL and said the
// range no longer holds the number of events it sealed; a v3 checkpoint reads
// the SET it sealed and says fewer rows still carry its seal. What must not
// change — and is what this asserts — is that a missing sealed event is a
// COUNT divergence, not merely some failure or other.
ok(!v.ok && v.failures.some((f) =>
     /events were deleted or inserted/.test(f.reason) ||
     /still carry its seal — events were deleted/.test(f.reason)),
  `deleting a sealed event is caught: ${v.failures[0]?.reason ?? "(no failure reported)"}`);

console.log("\n── 4. BACK-DATING a row into a sealed range is detected ──");
await reset();
await seedEvents(20, "backdate");
await sealAuditLog();
// Forging a "this was always authorised" record inside an already-sealed window.
await client.query(
  `INSERT INTO security_audit_events (event_type, severity, source, description, tenant_id, outcome, created_at)
   SELECT 'role_granted','low','api','retroactively authorised',$1::varchar,'success',
          (SELECT created_at + INTERVAL '1 millisecond' FROM security_audit_events WHERE tenant_id=$2::varchar ORDER BY created_at LIMIT 1)`,
  [TENANT, TENANT]);
v = await verifyAuditLog();
// Under v2 this was caught as a count divergence — the interval held one row
// more than the checkpoint sealed. That test could not tell a forgery from a
// transaction that merely committed late, and called both tampering. v3 tried to
// separate them with the row's xmin and could not: xmin records a transaction's
// first WRITE, not its start, so an ordinary read-then-write request looked
// identical to a forgery (V87-003).
//
// v4 separates them with the oldest transaction OPEN at seal time, which an
// honest late arrival cannot precede. Reading that needs pg_read_all_stats or
// superuser, so the verdict is capability-dependent and this asserts BOTH modes
// rather than only the one this database happens to allow — the missing branch
// is exactly how a gate comes to pass for the wrong reason.
const canConvict: boolean = (await client.query(
  `SELECT (pg_has_role(current_user, 'pg_read_all_stats', 'MEMBER')
           OR COALESCE((SELECT rolsuper FROM pg_roles WHERE rolname = current_user), false)) AS v`
)).rows[0].v === true;
if (canConvict) {
  ok(!v.ok && v.failures.some((f) => /older than the oldest transaction open when it was sealed/.test(f.reason)),
    `inserting a back-dated event into a sealed range is caught: ${v.failures[0]?.reason ?? "(no failure reported)"}`);
} else {
  // No bound could be recorded, so the trail genuinely cannot tell this from an
  // honest slow writer. It must SAY so — reported, not silently filed as clean,
  // and never failed, because an alarm that cannot tell them apart is the thing
  // v4 removes. Grant pg_read_all_stats to convict instead of report.
  ok(v.ok && v.unprovableLateArrivals >= 1,
    `without pg_read_all_stats a back-dated event is reported as unprovable, not judged (ok=${v.ok}, unprovable=${v.unprovableLateArrivals})`);
}

console.log("\n── 5. DELETING a checkpoint is detected (the chain, not just the rows) ──");
await reset();
await seedEvents(10, "cp-a");
await sealAuditLog();
await seedEvents(10, "cp-b");
await sealAuditLog();
await seedEvents(10, "cp-c");
await sealAuditLog();
const cpCount = await client.query("SELECT COUNT(*)::int c FROM audit_checkpoints");
ok(cpCount.rows[0].c === 3, `three sequential checkpoints exist (got ${cpCount.rows[0].c})`);
await client.query("DELETE FROM audit_checkpoints WHERE seq = 2");
v = await verifyAuditLog();
ok(!v.ok && v.failures.some((f) => /chain broken|sequence gap/.test(f.reason)),
  `removing a middle checkpoint breaks the linkage: ${v.failures.map((f) => f.reason)[0] ?? "(none)"}`);

console.log("\n── 6. The load-bearing case: recomputing the chain does NOT help without the key ──");
await reset();
await seedEvents(20, "forge");
await sealAuditLog();
// The sophisticated attacker: rewrite the row AND faithfully recompute the
// chain root, exactly as a keyless hash chain would allow. This is why the
// checkpoint is HMAC'd rather than merely hashed.
await client.query(
  `UPDATE security_audit_events SET outcome='success', description='approved by policy'
   WHERE id = (SELECT id FROM security_audit_events WHERE tenant_id=$1 ORDER BY created_at LIMIT 1)`,
  [TENANT]);
// The forgery must be FAITHFUL, or this proves nothing. That means rendering
// created_at exactly as the sealer does (Postgres-side, fixed format) — a
// sloppier attacker who hashes the driver's own timestamp value produces a
// mismatched root and gets caught by the chain check instead of the signature,
// which would make the assertion below pass for the wrong reason.
const rowsRes = await client.query(
  `SELECT id, to_char(created_at, 'YYYY-MM-DD"T"HH24:MI:SS.US') AS created_at_txt,
          event_type, severity, source, description, details,
          user_id, tenant_id, ip_address, user_agent, resource_type, resource_id, outcome
   FROM security_audit_events ORDER BY created_at ASC, id ASC`);
const honestRoot = chainRoot(rowsRes.rows);
await client.query("UPDATE audit_checkpoints SET chain_root = $1 WHERE seq = 1", [honestRoot]);

v = await verifyAuditLog();
ok(!v.ok && v.failures.some((f) => /signature invalid/.test(f.reason)),
  "an attacker who rewrites a row AND recomputes the chain root is STILL caught — the checkpoint signature needs a key that is not in the database");

// And prove the recomputation itself was faithful, so the failure above is
// genuinely the signature and not a sloppy forgery that would have failed anyway.
ok(!v.failures.some((f) => /no longer hash to the sealed root/.test(f.reason)),
  "…and the forged root really did match the tampered rows — the ONLY thing that caught it was the HMAC");

console.log("\n── 7. A wrong key cannot verify a genuine trail (the anchor is real) ──");
await reset();
await seedEvents(10, "keycheck");
await sealAuditLog();
const genuine = await verifyAuditLog();
ok(genuine.ok, "the trail verifies with the correct key");
// Re-import the module under a DIFFERENT signing key: same rows, same
// checkpoints, but the signature must no longer validate.
process.env.FIELD_ENCRYPTION_KEY = "f".repeat(64);
const other: any = await import(`../server/auditSeal.ts?wrongkey=1`);
const withWrongKey = await other.verifyAuditLog();
ok(!withWrongKey.ok && withWrongKey.failures.some((f: any) => /signature invalid/.test(f.reason)),
  "the same trail FAILS under a different key — the signature is doing real work, not decoration");

console.log("\n── 7b. An HONEST concurrent write must not raise a false alarm ──");
// The bug this replaced: the checkpoint upper bound was a bare timestamp, so a
// row written moments later that tied it fell INSIDE the verified range and the
// count diverged — reporting tampering on a completely clean trail. A tamper
// alarm that cries wolf is worse than none; it trains the operator to ignore it.
await reset();
await seedEvents(15, "honest");
await sealAuditLog();
ok((await verifyAuditLog()).ok, "settled history seals and verifies clean");
for (let i = 0; i < 5; i++) {
  await client.query(
    `INSERT INTO security_audit_events (event_type, severity, source, description, tenant_id, outcome)
     VALUES ('login','low','api','ordinary concurrent write',$1,'success')`, [TENANT]);
}
const honest = await verifyAuditLog();
ok(honest.ok,
  `ordinary NOW()-stamped writes arriving after a seal do NOT trip the alarm (${honest.failures.map((f) => f.reason).join("; ") || "no failures"})`);

// …and the un-sealed tail is picked up by the NEXT seal rather than skipped, once
// it has settled. The composite (created_at, id) resume is what guarantees this:
// a bare `created_at > to` skipped any row tying the boundary, forever.
await client.query(
  `UPDATE security_audit_events SET created_at = LOCALTIMESTAMP - INTERVAL '5 minutes'
   WHERE tenant_id = $1 AND event_type = 'login'`, [TENANT]);
const cp2 = await sealAuditLog();
ok(cp2 !== null && cp2.rowCount === 5,
  `the tail is sealed by the next checkpoint once settled — nothing is stranded unsealed (sealed ${cp2?.rowCount ?? 0} of 5)`);
ok((await verifyAuditLog()).ok, "and the whole two-checkpoint chain verifies");

console.log("\n── 8. The admin verification route is wired and gated ──");
{
  const routes = readRouteSource();
  ok(/app\.get\("\/api\/admin\/audit\/verify", apiLimiter, isAuthenticated, requireAdmin/.test(routes),
    "GET /api/admin/audit/verify exists and is authenticated + admin-gated");
  ok(/res\.status\(result\.ok \? 200 : 409\)/.test(routes),
    "…and returns 409 on tampering, so a status-code probe alarms instead of seeing a cheerful 200");
  ok(/app\.post\("\/api\/admin\/audit\/seal", apiLimiter, isAuthenticated, requireAdmin/.test(routes),
    "POST /api/admin/audit/seal exists, so the un-sealed tail can be flushed before a backup or handover");
  const idx = (await import("fs")).readFileSync("server/index.ts", "utf8");
  ok(/_stagger\(\(\) => startAuditSealer\(\)\)/.test(idx),
    "the sealer runs as a LEADER-gated singleton — two nodes sealing would race the watermark");
  ok(/stopAuditSealer\?\.\(\)/.test(idx),
    "…and stops on demotion, so an ex-leader cannot mint overlapping checkpoints");
}

await reset();
await client.end();

console.log("\n═══════════════════════════════════════════════════");
console.log(`  Audit tamper-evidence gate: ${passed} passed, ${failed} failed`);
console.log("═══════════════════════════════════════════════════\n");

if (failed > 0) {
  console.log("❌ The audit trail can be rewritten without detection.");
  process.exit(1);
}
console.log("✅ Audit-trail tampering is detectable — rows, checkpoints, and forged roots alike!");
process.exit(0);
