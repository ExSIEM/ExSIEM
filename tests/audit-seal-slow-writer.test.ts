/**
 * An honest slow transaction must not be reported as a forgery — V87-003 gate.
 *
 * v3 anchored back-dating detection on `xmin`, reasoning that an honest late
 * arrival came from a transaction that had already STARTED before the seal and a
 * forgery from one that started after, and that xmin is assigned by PostgreSQL
 * rather than by the writer.
 *
 * The second half is true. The first is not. PostgreSQL assigns a transaction
 * its xid when it first WRITES, not when it begins. The ordinary shape of a
 * request — open a transaction, read, write the audit event last — therefore
 * produces a row whose `created_at` is from before the seal (created_at defaults
 * to NOW(), which is transaction-START time) and whose xmin is from after it.
 * v3 called that row a back-dated event and failed verification on it.
 *
 * Measured, on identical inputs, before the fix:
 *
 *   honest slow writer  → ok:false  "…was WRITTEN after the checkpoint was
 *                                    sealed — a back-dated event"
 *   back-dated forgery  → ok:false  "…was WRITTEN after the checkpoint was
 *                                    sealed — a back-dated event"
 *
 * The same sentence for both, which is the whole defect: the test could not tell
 * them apart, so every busy system with a transaction outliving a seal answered
 * HTTP 409 on a clean, non-empty trail. Two consecutive external validations hit
 * it; the second measured one 409 on a chain nobody had touched.
 *
 * THE FIX this gate pins: a checkpoint records the oldest transaction still OPEN
 * when it was cut, and signs it. An honest late arrival must have come from a
 * transaction that was open then, so its created_at cannot precede that bound. A
 * row stamped before it could not have — the window had already closed.
 *
 * The bound is not always available, and the degraded path is pinned here too:
 * observing other backends needs pg_read_all_stats or superuser, and a
 * row-limited checkpoint leaves eligible rows inside its own range. In both
 * cases the checkpoint records NO bound, and verification must REPORT rather
 * than judge — a tamper alarm that cannot tell a slow writer from a forgery is
 * the thing being removed, so it must not come back through the degraded door.
 *
 * Requires a live Postgres. Skips (exit 0) when DATABASE_URL is unreachable.
 * TRUNCATES security_audit_events — point it only at a disposable database.
 *
 * Run: DATABASE_URL=... npx tsx tests/audit-seal-slow-writer.test.ts
 */
import crypto from "crypto";
import pg from "pg";
import { requireLiveDbConnection } from "./_require-live-db";

process.env.FIELD_ENCRYPTION_KEY = process.env.FIELD_ENCRYPTION_KEY || "0".repeat(64);
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-32-chars-long";
// The settle lag only decides how long a transaction must stay open to reproduce
// this; it does not change the mechanism. 1ms, not 0 — `parseInt("0") || 60000`
// is 60000, so "0" would silently restore the default.
process.env.AUDIT_SEAL_SETTLE_MS = "1";
// Section 5 needs a row-limited checkpoint, and MAX_ROWS_PER_CHECKPOINT has a
// floor of 100 — so the limit is set to its minimum here, before the module is
// imported and reads it. Every other section seals fewer than ten rows.
process.env.AUDIT_SEAL_MAX_ROWS = "100";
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
  requireLiveDbConnection("audit-seal-slow-writer", e);
}

const { sealAuditLog, verifyAuditLog } = await import("../server/auditSeal");
const TAG = `slow-writer-${crypto.randomBytes(4).toString("hex")}`;

async function reset(): Promise<void> {
  await client.query("DELETE FROM audit_checkpoints");
  // Every row, not just this suite's: the sealer takes ALL unsealed settled rows,
  // so a row left by another suite lands in this one's checkpoints and its
  // counts. TRUNCATES the table — point this gate only at a disposable database,
  // exactly as tests/audit-seal-late-arrival.test.ts does.
  await client.query("DELETE FROM security_audit_events");
}

/** Insert at an explicit instant, expressed relative to a base timestamp. */
async function insertAt(base: string, offsetSeconds: number, desc: string, c: pg.Client = client): Promise<void> {
  await c.query(
    `INSERT INTO security_audit_events
       (event_type, severity, source, description, tenant_id, outcome, created_at)
     VALUES ('user_deleted','high','api',$1,$2,'success', $3::timestamp + ($4 * INTERVAL '1 second'))`,
    [`${TAG} ${desc}`, TAG, base, offsetSeconds]);
}

/** Can this connection observe other backends' transaction start times? The
 *  bound is only recorded when it can — see the degraded-path section. */
const canObserve: boolean = (await client.query(
  `SELECT (pg_has_role(current_user, 'pg_read_all_stats', 'MEMBER')
           OR COALESCE((SELECT rolsuper FROM pg_roles WHERE rolname = current_user), false)) AS v`
)).rows[0].v === true;
console.log(`\n(sealer can observe other backends: ${canObserve})`);

// ───────────────────────────────────────────────────────────────────────────
console.log("\n── 1. An honest slow transaction verifies clean ──");
// The exact shape of an ordinary request: BEGIN, read, … , write the audit event
// last. No xid is assigned until that write, which is what defeated v3.
await reset();
{
  const slow = new pg.Client({ connectionString: DATABASE_URL });
  await slow.connect();
  await slow.query("BEGIN");
  await slow.query("SELECT 1");                       // reads only — still no xid
  // As TEXT. A JS Date round-trip truncates microseconds and re-renders the
  // value through the session timezone, which moved the bracket rows off the
  // instant this transaction is actually stamped with and made the range miss it.
  const tSlow = (await slow.query(
    `SELECT to_char(LOCALTIMESTAMP,'YYYY-MM-DD"T"HH24:MI:SS.US') AS t`)).rows[0].t;

  // Let the transaction age before the history is written, so that rows stamped
  // AFTER its start are still in the past and pass the settle lag. Without this
  // the upper brackets are in the future, the sealer skips them, and the sealed
  // range stops short of the instant the slow transaction carries.
  await new Promise((r) => setTimeout(r, 3000));

  // Settled history bracketing the slow transaction's start, so the sealed range
  // genuinely contains the instant that transaction is stamped with.
  for (let i = -2; i <= 2; i++) await insertAt(tSlow, i, `bracket ${i}`);

  const cp = await sealAuditLog();
  ok(cp !== null && cp.rowCount === 5, `sealed the 5 bracketing events (got ${cp?.rowCount})`);
  const clean = await verifyAuditLog();
  ok(clean.ok, `clean before the slow transaction commits (${JSON.stringify(clean.failures)})`);

  // The slow transaction finally writes, stamped with its OWN now() — which is
  // its start time, inside the range just sealed.
  await slow.query(
    `INSERT INTO security_audit_events
       (event_type, severity, source, description, tenant_id, outcome, created_at)
     VALUES ('mfa_disabled','high','api',$1,$2,'success', LOCALTIMESTAMP)`,
    [`${TAG} honest but slow`, TAG]);
  await slow.query("COMMIT");
  await slow.end();

  const v = await verifyAuditLog();
  // THE assertion. Before the fix this was ok:false with "…was WRITTEN after the
  // checkpoint was sealed — a back-dated event".
  ok(v.ok, `an honest slow writer does NOT fail verification (${JSON.stringify(v.failures.map((f) => f.reason))})`);
  ok(v.lateArrivals.length === 1, `it is reported as a late arrival (${v.lateArrivals.length})`);
  ok(v.lateArrivals[0]?.provenance === (canObserve ? "in-flight-at-seal" : "unprovable"),
    `and graded by what the trail can actually prove: ${v.lateArrivals[0]?.provenance}`);
  ok(v.lateArrivals[0]?.sealedBy === null,
    "…while it is still unsealed, which is what the next checkpoint fixes");

  // The next checkpoint takes it, and that must not turn it into a finding.
  const cp2 = await sealAuditLog();
  ok(cp2?.rowCount === 1, `the next checkpoint seals it (got ${cp2?.rowCount})`);
  const after = await verifyAuditLog();
  ok(after.ok, `and the trail still verifies clean afterwards (${JSON.stringify(after.failures.map((f) => f.reason))})`);
  const stored = (await client.query(
    "SELECT backdated_count FROM audit_checkpoints WHERE seq = $1", [cp2!.seq])).rows[0];
  ok(Number(stored.backdated_count) === 0,
    `the sealer records no back-dating finding for it (${stored.backdated_count})`);
}

// ───────────────────────────────────────────────────────────────────────────
console.log("\n── 2. A genuine back-dated write is still caught ──");
// Same surface, opposite verdict. Without this, section 1 is satisfied by a
// verifier that simply stopped looking.
await reset();
{
  const base = (await client.query(
    `SELECT to_char(LOCALTIMESTAMP - INTERVAL '5 minutes','YYYY-MM-DD"T"HH24:MI:SS.US') AS t`)).rows[0].t;
  for (let i = 0; i < 5; i++) await insertAt(base, i, `settled ${i}`);
  const cp = await sealAuditLog();
  ok(cp?.rowCount === 5, `sealed 5 settled events (got ${cp?.rowCount})`);
  ok((await verifyAuditLog()).ok, "clean before the forgery");

  const bounded = (await client.query(
    "SELECT oldest_open_xact IS NOT NULL AS b, format_version FROM audit_checkpoints WHERE seq = $1",
    [cp!.seq])).rows[0];
  // v5 (OPS-06) is v4's bound semantics with an injective row serialization.
  ok(Number(bounded.format_version) >= 4, `the checkpoint is written under a bounded format, v4 or later (got ${bounded.format_version})`);
  ok(bounded.b === canObserve,
    `it records a bound exactly when the sealer could observe backends (bound=${bounded.b}, canObserve=${canObserve})`);

  // Stamped five minutes back — before any transaction on this server was open.
  await insertAt(base, 2, "retroactively authorised");
  const v = await verifyAuditLog();
  if (canObserve) {
    ok(!v.ok && v.failures.some((f) => /older than the oldest transaction open when it was sealed/.test(f.reason)),
      `a back-dated insert is caught (${JSON.stringify(v.failures.map((f) => f.reason))})`);
    ok(v.lateArrivals.length === 0, "and it is NOT filed as an honest late arrival");
  } else {
    // Without the bound the trail genuinely cannot tell. Saying so is the point;
    // inventing a verdict is what this change removes.
    ok(v.ok && v.unprovableLateArrivals === 1,
      `without a bound it is reported as unprovable rather than judged (ok=${v.ok}, unprovable=${v.unprovableLateArrivals})`);
  }
}

// ───────────────────────────────────────────────────────────────────────────
console.log("\n── 3. The bound is signed, not merely stored ──");
// An attacker with database write access must not be able to move the bound to
// put their own insert on the honest side of it.
await reset();
if (canObserve) {
  const base = (await client.query(
    `SELECT to_char(LOCALTIMESTAMP - INTERVAL '5 minutes','YYYY-MM-DD"T"HH24:MI:SS.US') AS t`)).rows[0].t;
  for (let i = 0; i < 4; i++) await insertAt(base, i, `settled ${i}`);
  const cp = await sealAuditLog();
  ok((await verifyAuditLog()).ok, "clean before the edit");
  await client.query(
    "UPDATE audit_checkpoints SET oldest_open_xact = $1::timestamp - INTERVAL '1 day' WHERE seq = $2",
    [base, cp!.seq]);
  const v = await verifyAuditLog();
  ok(!v.ok && v.failures.some((f) => /signature invalid/.test(f.reason)),
    `moving the bound breaks the signature (${JSON.stringify(v.failures.map((f) => f.reason))})`);
} else {
  console.log("  ⏭  skipped — no bound is recorded when backends cannot be observed");
}

// ───────────────────────────────────────────────────────────────────────────
console.log("\n── 4. A v3 checkpoint's unsound finding is reported, never failed ──");
// History already written under v3 carries a backdated_count produced by the
// xmin test. Re-raising it would keep the false alarm alive on trails that
// cannot be re-derived, so it is surfaced as unprovable instead. The signature
// must still validate under v3 semantics — that is what proves this build did
// not simply stop reading old checkpoints.
await reset();
{
  const base = (await client.query(
    `SELECT to_char(LOCALTIMESTAMP - INTERVAL '5 minutes','YYYY-MM-DD"T"HH24:MI:SS.US') AS t`)).rows[0].t;
  for (let i = 0; i < 3; i++) await insertAt(base, i, `settled ${i}`);
  const cp = await sealAuditLog();
  ok(cp !== null, "sealed a checkpoint to rewrite as v3");

  // Re-sign the same checkpoint under v3's payload (which has no bound), exactly
  // as the previous build would have written it, with a non-zero finding.
  const row = (await client.query(
    `SELECT seq, to_char(from_created_at,'YYYY-MM-DD"T"HH24:MI:SS.US') AS f,
            from_id, to_char(to_created_at,'YYYY-MM-DD"T"HH24:MI:SS.US') AS t,
            to_id, row_count, chain_root, prev_hash, seal_xid
     FROM audit_checkpoints WHERE seq = $1`, [cp!.seq])).rows[0];
  const v3Body = [
    "EXSIEM-AUDIT-CHECKPOINT-v3", String(row.seq), row.f, row.from_id, row.t, row.to_id,
    String(row.row_count), row.chain_root, row.prev_hash, String(row.seal_xid ?? ""), "2",
  ].join("\x1f");
  const v3Sig = crypto.createHmac("sha256", process.env.FIELD_ENCRYPTION_KEY!).update(v3Body, "utf8").digest("base64");
  await client.query(
    `UPDATE audit_checkpoints SET format_version = 3, oldest_open_xact = NULL,
            backdated_count = 2, signature = $1 WHERE seq = $2`, [v3Sig, cp!.seq]);

  const v = await verifyAuditLog();
  ok(v.ok, `a v3 checkpoint with a non-zero xmin-era finding verifies clean (${JSON.stringify(v.failures.map((f) => f.reason))})`);
  ok(v.checkpoints === 1 && v.eventsVerified === 3,
    `it is still fully verified for modification and deletion (${v.checkpoints} cp, ${v.eventsVerified} events)`);
  ok(v.unprovableLateArrivals === 2,
    `and its finding is surfaced as unprovable rather than dropped (${v.unprovableLateArrivals})`);

  // Load-bearing: the v3 signature is genuinely being validated. If verification
  // had simply stopped checking old formats, this edit would go unnoticed.
  await client.query("UPDATE audit_checkpoints SET backdated_count = 0 WHERE seq = $1", [cp!.seq]);
  const v2 = await verifyAuditLog();
  ok(!v2.ok && v2.failures.some((f) => /signature invalid/.test(f.reason)),
    `editing that v3 checkpoint still breaks its signature (${JSON.stringify(v2.failures.map((f) => f.reason))})`);
}

// ───────────────────────────────────────────────────────────────────────────
console.log("\n── 5. A row-limited checkpoint records no bound ──");
// Its own range still contains eligible rows that merely did not fit. Judging
// back-dating against such a range would report every one of them.
await reset();
{
  const base = (await client.query(
    `SELECT to_char(LOCALTIMESTAMP - INTERVAL '5 minutes','YYYY-MM-DD"T"HH24:MI:SS.US') AS t`)).rows[0].t;
  for (let i = 0; i < 120; i++) await insertAt(base, i * 0.01, `settled ${i}`);
  const cp = await sealAuditLog();
  ok(cp?.rowCount === 100, `the checkpoint is capped at the 100-row limit (got ${cp?.rowCount})`);
  const bounded = (await client.query(
    "SELECT oldest_open_xact IS NOT NULL AS b FROM audit_checkpoints WHERE seq = $1", [cp!.seq])).rows[0];
  ok(bounded.b === false, "a row-limited checkpoint records no back-dating bound");
  const v = await verifyAuditLog();
  ok(v.ok, `and the 20 eligible rows left inside its range are not reported as tampering (${JSON.stringify(v.failures.map((f: any) => f.reason))})`);
}

await reset();
await client.end();
console.log(`\naudit-seal-slow-writer: ${passed} passed, ${failed} failed`);
if (failed) process.exit(1);
console.log("A slow writer is not a forgery, a forgery is still a forgery, and an unprovable case says so.");
// Importing server/auditSeal opens the shared pg pool, which keeps the event
// loop alive forever. Without this the suite passes and then hangs.
process.exit(0);
