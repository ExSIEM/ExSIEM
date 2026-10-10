/**
 * A slow transaction is not tampering.
 *
 * `security_audit_events.created_at` defaults to `NOW()`, and in PostgreSQL
 * `NOW()` is TRANSACTION-START time, not statement or commit time. A transaction
 * that opens at t0 and commits at t2 therefore writes a row stamped t0 that
 * becomes visible at t2 — and the sealer, running at t1 between them, cannot see
 * it. It seals a range whose upper bound is later than t0, and the row lands
 * inside an already-sealed range the moment it commits.
 *
 * Verification then re-read that range by `(created_at, id) BETWEEN from AND to`
 * and found one row more than the checkpoint had sealed:
 *
 *     sealed: seq=1 rows=13
 *     verify immediately after seal : {"ok":true,"eventsVerified":13,"failures":[]}
 *     verify after a late arrival   : {"ok":false,"eventsVerified":14,"failures":[{"seq":1,
 *       "reason":"sealed range holds 14 events but the checkpoint sealed 13 —
 *                 events were deleted or inserted"}]}
 *
 * — a tamper alarm on a completely honest audit trail, raised by exactly the
 * long transactions that write the highest-value audit events (a retention
 * purge, a bulk tenant deletion, a mass user removal). AUDIT_SEAL_SETTLE_MS
 * bounds this window but cannot close it: any transaction outstanding longer
 * than the settle lag reproduces it. The settle lag is 60s by default; a bulk
 * purge routinely exceeds that.
 *
 * The 0015 migration fixed the sibling case — a row TYING the boundary
 * microsecond — by making the boundary composite. That closed ties. It did not
 * close this: the late row is strictly inside the range, not on its edge.
 *
 * THE FIX this gate pins: a checkpoint commits to the SET OF ROWS it sealed
 * (`security_audit_events.sealed_seq`), not to "whatever currently lies in this
 * interval". A row that appears inside a sealed range afterwards was, by
 * construction, not in that set — so it is not a missing or extra sealed row. It
 * is an unsealed row, and the next checkpoint seals it.
 *
 * Section 3 is the load-bearing half. A verifier that always answers `ok` would
 * satisfy section 2 perfectly, so this gate also re-proves that real tampering —
 * modifying a sealed row, deleting one, forging a checkpoint — is still caught
 * under the new format. Section 4 pins the versioning: checkpoints signed under
 * the v2 format keep verifying under v2 semantics, so an upgrade does not raise
 * an alarm on history it cannot re-derive.
 *
 * Requires a live Postgres. Skips (exit 0) when DATABASE_URL is unreachable.
 * TRUNCATES security_audit_events — point it only at a disposable database.
 *
 * Run: DATABASE_URL=... npx tsx tests/audit-seal-late-arrival.test.ts
 */
import crypto from "crypto";
import pg from "pg";
import { requireLiveDbConnection } from "./_require-live-db";

process.env.FIELD_ENCRYPTION_KEY = process.env.FIELD_ENCRYPTION_KEY || "0".repeat(64);
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-32-chars-long";
// 1ms, not 0: `parseInt("0") || 60000` is 60000, so "0" would silently restore
// the default. The settle lag only bounds how long a transaction must stay open
// to reproduce this; it does not change the mechanism, so shortening it here
// buys a 3-second test instead of a 70-second one.
process.env.AUDIT_SEAL_SETTLE_MS = "1";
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
  requireLiveDbConnection("audit-seal-late-arrival", e);
}
try {
  await client.query("SELECT sealed_seq FROM security_audit_events LIMIT 1");
  await client.query("SELECT format_version FROM audit_checkpoints LIMIT 1");
} catch (e: any) {
  // A reachable database missing the columns is a migration that did not run,
  // not a reason to skip: a tamper-evidence gate that quietly does nothing is
  // worse than no gate, because it is mistaken for protection.
  console.log(`\n❌ the row-set commitment columns are missing but the database IS reachable — the migration did not run.`);
  console.log(`   ${e?.message ?? e}\n`);
  process.exit(1);
}

const { sealAuditLog, verifyAuditLog, auditSealEnabled, canObserveOtherBackends, BACKEND_OBSERVABILITY_SQL } =
  await import("../server/auditSeal");

// ── EXSIEM-106-010: the privilege this gate's load-bearing half needs ───────
//
// A checkpoint's back-dating bound is the oldest transaction open when it was
// cut, read from pg_stat_activity. A role without pg_read_all_stats (or
// superuser) sees every other backend's xact_start as NULL, so the sealer
// deliberately records NO bound and verification REPORTS rather than judges —
// the product's behaviour there is correct and weaker, and that is what
// server/auditSeal.ts's header says.
//
// What the gate used to do about it was nothing. Run as a plain application
// role, five assertions failed with messages that named the PRODUCT:
//
//     ✗ a back-dated insert is caught while it is still unsealed ([])
//     ✗ and it is NOT filed as an honest late arrival
//     ✗ the sealer recorded the finding it could still see (0)
//
// which reads as "ExSIEM does not detect back-dating", not as "this role cannot
// see other backends". The 2.1374.0 retest hit exactly this and had to spend a
// prerequisite-validation round to find out that a GRANT fixed it. So: ask the
// SAME predicate the sealer asks (one text, two readers), and when it is false
// say what cannot be proven and the one command that fixes it — once, instead of
// five misleading failures.
if (!(await canObserveOtherBackends())) {
  const role = (await client.query("SELECT current_user AS u")).rows[0].u;
  console.log(`\n❌ this role cannot observe other backends, so the back-dating half of this gate cannot run.`);
  console.log(`   A checkpoint's back-dating bound is the oldest transaction open at seal time, out of`);
  console.log(`   pg_stat_activity. Without pg_read_all_stats every other backend's xact_start reads NULL,`);
  console.log(`   the sealer records no bound (by design), and verification reports instead of judging.`);
  console.log(`   The product is behaving correctly; this gate simply cannot prove the detection here.\n`);
  console.log(`   Fix it with one statement, as a superuser:\n`);
  console.log(`       GRANT pg_read_all_stats TO ${role};\n`);
  console.log(`   CI's http-integration lane does exactly that; docs/CONFIGURATION.md says why a`);
  console.log(`   deployment should too. The predicate asked here is auditSeal's own:`);
  console.log(`       ${BACKEND_OBSERVABILITY_SQL}\n`);
  process.exit(1);
}

// …and the grant must not silently drop out of CI either. The lane that runs
// this file has to be the lane that grants the role, or this gate goes green in
// a job where its load-bearing half never ran (EXSIEM-106-010).
{
  const { readFileSync } = await import("node:fs");
  const ci = readFileSync(new URL("../.github/workflows/ci.yml", import.meta.url), "utf8");
  const stepAt = ci.indexOf("tests/audit-seal-late-arrival.test.ts");
  const laneStarts = [...ci.matchAll(/^ {2}[a-z0-9_-]+:$/gm)].map((m) => m.index ?? 0);
  const laneStart = Math.max(...laneStarts.filter((i) => i < stepAt), -1);
  const laneEnd = Math.min(...laneStarts.filter((i) => i > stepAt), ci.length);
  const lane = laneStart >= 0 ? ci.slice(laneStart, laneEnd) : "";
  ok(stepAt > 0 && lane.length > 500, `the CI lane running this gate was located  [${lane.length} chars]`);
  ok(/GRANT pg_read_all_stats TO/.test(lane),
    "…and that lane grants pg_read_all_stats, so the back-dating half actually runs in CI");
}

const TAG = `late-arrival-${crypto.randomBytes(4).toString("hex")}`;

async function reset(): Promise<void> {
  await client.query("DELETE FROM audit_checkpoints");
  await client.query("DELETE FROM security_audit_events");
}

/** Settled history: rows old enough that the sealer will take them. */
async function seedSettled(n: number, offsetSeconds: number): Promise<void> {
  for (let i = 0; i < n; i++) {
    await client.query(
      `INSERT INTO security_audit_events
         (event_type, severity, source, description, user_id, tenant_id, outcome, created_at)
       VALUES ('user_deleted','high','api',$1,$2,$3,'success',
               LOCALTIMESTAMP - ($4 * INTERVAL '1 second'))`,
      [`${TAG} settled ${i}`, `admin-${i}`, TAG, offsetSeconds - i]);
  }
}

/** Rows stamped with the CURRENT transaction's start time, committed immediately. */
async function insertNow(n: number, tag: string): Promise<void> {
  for (let i = 0; i < n; i++) {
    await client.query(
      `INSERT INTO security_audit_events
         (event_type, severity, source, description, user_id, tenant_id, outcome)
       VALUES ('mfa_disabled','high','api',$1,$2,$3,'success')`,
      [`${TAG} ${tag} ${i}`, `admin-now-${i}`, TAG]);
  }
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

console.log("\n── 0. Tamper-evidence is in force ──");
ok(auditSealEnabled(), "sealing is enabled (a signing key is configured) — it does not silently no-op");

// ───────────────────────────────────────────────────────────────────────────
console.log("\n── 1. A transaction that outlives the seal ──");
await reset();
// Settled history first, so the late row is not the oldest and cannot simply
// fall before the checkpoint's lower bound.
await seedSettled(10, 600);

// The slow writer. BEGIN plus one statement fixes its transaction-start clock;
// every NOW() it writes from here on is stamped with THIS instant.
const slow = new pg.Client({ connectionString: DATABASE_URL });
await slow.connect();
await slow.query("BEGIN");
await slow.query("SELECT 1");
const slowStart = (await slow.query("SELECT NOW() AS t")).rows[0].t;
await slow.query(
  `INSERT INTO security_audit_events
     (event_type, severity, source, description, user_id, tenant_id, outcome)
   VALUES ('retention_purge','critical','system',$1,'purge-job',$2,'success')`,
  [`${TAG} purge that outlived the seal`, TAG]);

// Time moves on, and ordinary audit writes land AFTER the slow transaction
// started. These are what push the checkpoint's upper bound past it.
await sleep(250);
await insertNow(3, "after");
await sleep(50);

const cp1 = await sealAuditLog();
ok(cp1 !== null && cp1.rowCount === 13,
  `sealed the 13 rows visible at seal time into checkpoint #${cp1?.seq} (got ${cp1?.rowCount})`);

let v = await verifyAuditLog();
ok(v.ok && v.eventsVerified === 13,
  `immediately after sealing, the trail verifies clean (${v.eventsVerified} events, ${v.failures.length} failures)`);

// The transaction commits. Its row is stamped with slowStart — strictly inside
// the range checkpoint #1 just sealed — and becomes visible only now.
await slow.query("COMMIT");
const inside = await client.query(
  `SELECT COUNT(*)::int c FROM security_audit_events e, audit_checkpoints c
   WHERE c.seq = 1 AND (e.created_at, e.id) > (c.from_created_at, c.from_id)
     AND (e.created_at, e.id) < (c.to_created_at, c.to_id) AND e.sealed_seq IS NULL`);
ok(inside.rows[0].c === 1,
  `the committed row landed strictly INSIDE the sealed range and unsealed (t=${new Date(slowStart).toISOString()})`);

v = await verifyAuditLog();
ok(v.ok,
  `a late-committing transaction is NOT reported as tampering ` +
  `(ok=${v.ok}${v.failures.length ? `, first failure: ${JSON.stringify(v.failures[0])}` : ""})`);
ok(v.eventsVerified === 13,
  `the checkpoint still verifies the 13 rows it sealed, not 14 (got ${v.eventsVerified})`);
ok(Array.isArray(v.lateArrivals) && v.lateArrivals.length === 1 && v.lateArrivals[0].seq === 1,
  `the arrival is REPORTED rather than hidden (${JSON.stringify(v.lateArrivals ?? null)})`);

// 0015's second failure mode: the row the alarm complained about was also the
// one row left permanently unprotected. It must get sealed by the next pass.
const cp2 = await sealAuditLog();
ok(cp2 !== null && cp2.rowCount === 1,
  `the late row is picked up by the NEXT checkpoint rather than left unsealed forever (#${cp2?.seq}, ${cp2?.rowCount} row)`);
v = await verifyAuditLog();
ok(v.ok && v.checkpoints === 2 && v.eventsVerified === 14,
  `both checkpoints verify and every event is now sealed (${v.checkpoints} checkpoints, ${v.eventsVerified} events)`);
// Sealing the row later does not erase the fact that it appeared inside an
// already-sealed range. The report is permanent and now names the checkpoint
// that took it, which is what an operator correlating an alarm actually needs.
ok((v.lateArrivals ?? []).length === 1 && v.lateArrivals[0].sealedBy === cp2?.seq,
  `the arrival stays on the record, now attributed to the checkpoint that sealed it (${JSON.stringify(v.lateArrivals)})`);
await slow.end();

// ───────────────────────────────────────────────────────────────────────────
console.log("\n── 2. The sealed set is the commitment, so overlap is not tampering ──");
// Two late arrivals at once, sealed out of timestamp order: checkpoint #3's
// range now OVERLAPS checkpoint #2's. Under a range commitment that is a
// contradiction; under a set commitment it is just bookkeeping.
await reset();
await seedSettled(6, 600);
const slowA = new pg.Client({ connectionString: DATABASE_URL });
const slowB = new pg.Client({ connectionString: DATABASE_URL });
await slowA.connect(); await slowB.connect();
for (const [c, who] of [[slowA, "A"], [slowB, "B"]] as [pg.Client, string][]) {
  await c.query("BEGIN"); await c.query("SELECT 1");
  await c.query(
    `INSERT INTO security_audit_events (event_type, severity, source, description, tenant_id, outcome)
     VALUES ('tenant_deleted','critical','api',$1,$2,'success')`,
    [`${TAG} slow ${who}`, TAG]);
}
await sleep(250);
await insertNow(2, "overlap");
await sleep(50);
const cpO = await sealAuditLog();
ok(cpO?.rowCount === 8, `sealed the 8 visible rows (got ${cpO?.rowCount})`);
await slowA.query("COMMIT"); await slowB.query("COMMIT");
await slowA.end(); await slowB.end();
v = await verifyAuditLog();
ok(v.ok, `two concurrent late commits are still not tampering (${JSON.stringify(v.failures)})`);
ok((v.lateArrivals ?? []).length === 2, `both are reported (${(v.lateArrivals ?? []).length})`);
await sleep(50);
const cpP = await sealAuditLog();
ok(cpP?.rowCount === 2, `the next checkpoint seals both late rows (got ${cpP?.rowCount})`);
v = await verifyAuditLog();
ok(v.ok && v.eventsVerified === 10,
  `overlapping checkpoint ranges both verify (${v.eventsVerified} events, ${JSON.stringify(v.failures)})`);

// ───────────────────────────────────────────────────────────────────────────
console.log("\n── 3. Real tampering is still caught (the gate's load-bearing half) ──");
// Everything above would pass against a verifier that always says ok. These
// cases fail if the fix bought quiet by going blind.
await reset();
await seedSettled(12, 600);
const cpT = await sealAuditLog();
ok(cpT?.rowCount === 12, `sealed 12 events (got ${cpT?.rowCount})`);

// 3a. Modify a sealed row. The chain root must diverge.
await client.query(
  `UPDATE security_audit_events SET outcome = 'failure'
   WHERE id = (SELECT id FROM security_audit_events WHERE sealed_seq = $1 ORDER BY created_at LIMIT 1)`,
  [cpT!.seq]);
v = await verifyAuditLog();
ok(!v.ok && v.failures.some((f) => /no longer hash to the sealed root/.test(f.reason)),
  `editing a sealed event is caught (${JSON.stringify(v.failures)})`);
await client.query(
  `UPDATE security_audit_events SET outcome = 'success' WHERE sealed_seq = $1 AND outcome = 'failure'`,
  [cpT!.seq]);
ok((await verifyAuditLog()).ok, "restoring the edited value verifies clean again");

// 3b. Delete a sealed row. The count must diverge.
const victim = (await client.query(
  `SELECT id FROM security_audit_events WHERE sealed_seq = $1 ORDER BY created_at DESC LIMIT 1`, [cpT!.seq])).rows[0].id;
// created_at is read as TEXT: node-postgres parses a timestamp into a JS Date,
// which is millisecond precision, so restoring the row from a Date would truncate
// the microseconds the chain root is computed over — the restored row would not
// hash back to the sealed root, and this section would "fail" for a reason that
// has nothing to do with tamper-evidence.
const victimRow = (await client.query(
  `SELECT *, to_char(created_at, 'YYYY-MM-DD"T"HH24:MI:SS.US') AS created_at_txt
   FROM security_audit_events WHERE id = $1`, [victim])).rows[0];
await client.query("DELETE FROM security_audit_events WHERE id = $1", [victim]);
v = await verifyAuditLog();
ok(!v.ok && v.failures.some((f) => /deleted/.test(f.reason)),
  `deleting a sealed event is caught (${JSON.stringify(v.failures)})`);

// 3c. Putting a DIFFERENT row in its place must not repair the count check.
await client.query(
  `INSERT INTO security_audit_events (id, event_type, severity, source, description, tenant_id, outcome, created_at, sealed_seq)
   VALUES ($1,'user_deleted','high','api',$2,$3,'success',$4::timestamp,$5)`,
  [crypto.randomUUID(), `${TAG} forged replacement`, TAG, victimRow.created_at_txt, cpT!.seq]);
v = await verifyAuditLog();
ok(!v.ok && v.failures.some((f) => /no longer hash to the sealed root/.test(f.reason)),
  `swapping in a forged row that restores the COUNT still fails the root (${JSON.stringify(v.failures)})`);

// 3d. Un-marking a sealed row hides it from the set — and must be caught.
await client.query("DELETE FROM security_audit_events WHERE description = $1", [`${TAG} forged replacement`]);
await client.query(
  `INSERT INTO security_audit_events (id, event_type, severity, source, description, details, user_id, tenant_id, ip_address, user_agent, resource_type, resource_id, outcome, created_at, sealed_seq)
   VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14::timestamp,$15)`,
  [victimRow.id, victimRow.event_type, victimRow.severity, victimRow.source, victimRow.description,
   victimRow.details, victimRow.user_id, victimRow.tenant_id, victimRow.ip_address, victimRow.user_agent,
   victimRow.resource_type, victimRow.resource_id, victimRow.outcome, victimRow.created_at_txt, cpT!.seq]);
ok((await verifyAuditLog()).ok, "restoring the deleted row verifies clean again");

await client.query("UPDATE security_audit_events SET sealed_seq = NULL WHERE id = $1", [victim]);
v = await verifyAuditLog();
ok(!v.ok && v.failures.length > 0,
  `clearing a row's seal mark to drop it from the sealed set is caught (${JSON.stringify(v.failures)})`);
await client.query("UPDATE security_audit_events SET sealed_seq = $1 WHERE id = $2", [cpT!.seq, victim]);

// 3e. Forging a checkpoint without the signing key must fail.
await client.query("UPDATE audit_checkpoints SET row_count = 11 WHERE seq = $1", [cpT!.seq]);
v = await verifyAuditLog();
ok(!v.ok && v.failures.some((f) => /signature invalid/.test(f.reason)),
  `editing the checkpoint itself fails the HMAC (${JSON.stringify(v.failures)})`);
await client.query("UPDATE audit_checkpoints SET row_count = 12 WHERE seq = $1", [cpT!.seq]);
ok((await verifyAuditLog()).ok, "and the untouched chain verifies clean");

// ───────────────────────────────────────────────────────────────────────────
console.log("\n── 4. A v2 checkpoint written before the upgrade still verifies ──");
// Signed with the v2 payload, verified with v2 range semantics. An upgrade must
// not raise an alarm on history it cannot re-derive.
await reset();
await seedSettled(5, 600);
const legacyRows = (await client.query(
  `SELECT id, to_char(created_at, 'YYYY-MM-DD"T"HH24:MI:SS.US') AS created_at_txt,
          event_type, severity, source, description, details, user_id, tenant_id,
          ip_address, user_agent, resource_type, resource_id, outcome
   FROM security_audit_events ORDER BY created_at ASC, id ASC`)).rows;

const GENESIS = crypto.createHash("sha256").update("EXSIEM-AUDIT-CHAIN-GENESIS").digest("hex");
const sha256 = (s: string) => crypto.createHash("sha256").update(s, "utf8").digest("hex");
// Deliberately re-implemented here rather than imported: a canonicalisation the
// test borrows from the module cannot detect the module changing it.
function canon(r: any): string {
  const details = r.details == null ? "" : (typeof r.details === "string" ? r.details : JSON.stringify(r.details));
  return [r.id, String(r.created_at_txt ?? ""), r.event_type, r.severity, r.source, r.description ?? "",
    details, r.user_id ?? "", r.tenant_id ?? "", r.ip_address ?? "", r.user_agent ?? "",
    r.resource_type ?? "", r.resource_id ?? "", r.outcome ?? ""]
    .map((x) => String(x ?? "").replace(/\x1f/g, " ")).join("\x1f");
}
let root = GENESIS;
for (const r of legacyRows) root = sha256(root + "\x1e" + canon(r));
const first = legacyRows[0], last = legacyRows[legacyRows.length - 1];
const v2Payload = ["EXSIEM-AUDIT-CHECKPOINT-v2", "1", first.created_at_txt, first.id,
  last.created_at_txt, last.id, String(legacyRows.length), root, GENESIS].join("\x1f");
const v2Sig = crypto.createHmac("sha256", process.env.FIELD_ENCRYPTION_KEY!).update(v2Payload, "utf8").digest("base64");
await client.query(
  `INSERT INTO audit_checkpoints (seq, from_created_at, from_id, to_created_at, to_id, row_count, chain_root, prev_hash, signature, format_version)
   VALUES (1,$1::timestamp,$2,$3::timestamp,$4,$5,$6,$7,$8,2)`,
  [first.created_at_txt, first.id, last.created_at_txt, last.id, legacyRows.length, root, GENESIS, v2Sig]);
// No sealed_seq was ever written for these rows — that is exactly the state an
// upgraded install is in.
v = await verifyAuditLog();
ok(v.ok && v.checkpoints === 1 && v.eventsVerified === 5,
  `a pre-upgrade v2 checkpoint verifies under v2 range semantics (${v.eventsVerified} events, ${JSON.stringify(v.failures)})`);

// And a v2 checkpoint is still tamper-evident.
await client.query("UPDATE security_audit_events SET severity = 'low' WHERE id = $1", [first.id]);
v = await verifyAuditLog();
ok(!v.ok, `a v2 checkpoint still catches an edited row (${JSON.stringify(v.failures)})`);
await client.query("UPDATE security_audit_events SET severity = $1 WHERE id = $2", [first.severity, first.id]);

// The next seal must not re-seal the rows the v2 checkpoint already covers, and
// must not skip anything after them.
await insertNow(3, "post-upgrade");
await sleep(50);
const cpAfter = await sealAuditLog();
ok(cpAfter?.rowCount === 3,
  `the first post-upgrade checkpoint seals only the 3 new rows, not the 5 the v2 checkpoint holds (got ${cpAfter?.rowCount})`);
v = await verifyAuditLog();
ok(v.ok && v.checkpoints === 2 && v.eventsVerified === 8,
  `a mixed v2/v3 chain verifies end to end (${v.checkpoints} checkpoints, ${v.eventsVerified} events, ${JSON.stringify(v.failures)})`);

// ───────────────────────────────────────────────────────────────────────────
console.log("\n── 5. A back-dated write is still caught, and the finding survives sealing ──");
// The whole risk of committing to a set instead of an interval: a row dropped
// into an already-sealed window stops being a count divergence. It must not
// stop being a finding.
//
// What separates it from section 1's honest late commit is NOT xmin. v3 assumed
// xmin recorded when the inserting transaction started; it records when that
// transaction first WROTE, so an ordinary request that reads before it writes
// its audit event looked identical to a forgery and was reported as one (V87-003
// — see tests/audit-seal-slow-writer.test.ts, which pins both sides). The
// separator is the checkpoint's recorded bound: the oldest transaction still
// open when it was sealed. This row is stamped a millisecond after the OLDEST
// row in the sealed range, minutes before any transaction was open, so no slow
// writer can account for it.
await reset();
await seedSettled(9, 600);
const cpB = await sealAuditLog();
ok(cpB?.rowCount === 9, `sealed 9 settled events (got ${cpB?.rowCount})`);
ok((await verifyAuditLog()).ok, "clean before the forgery");

await client.query(
  `INSERT INTO security_audit_events (event_type, severity, source, description, tenant_id, outcome, created_at)
   SELECT 'role_granted','low','api',$1,$2::varchar,'success', e.created_at + INTERVAL '1 millisecond'
   FROM security_audit_events e WHERE e.tenant_id = $2::varchar ORDER BY e.created_at LIMIT 1`,
  [`${TAG} retroactively authorised`, TAG]);
v = await verifyAuditLog();
ok(!v.ok && v.failures.some((f) => /older than the oldest transaction open when it was sealed/.test(f.reason)),
  `a back-dated insert is caught while it is still unsealed (${JSON.stringify(v.failures)})`);
ok((v.lateArrivals ?? []).length === 0,
  "and it is NOT filed as an honest late arrival");

// Sealing it marks the row. The finding has to outlive that — under v3 marking
// rewrote xmin and destroyed the evidence outright; under v4 created_at is not
// rewritten, but the count is still signed so that clearing the column is a
// signature break rather than a quiet retraction.
const cpB2 = await sealAuditLog();
ok(cpB2?.rowCount === 1, `the next checkpoint seals the back-dated row (got ${cpB2?.rowCount})`);
const stored = (await client.query("SELECT backdated_count FROM audit_checkpoints WHERE seq = $1", [cpB2!.seq])).rows[0];
ok(Number(stored.backdated_count) === 1, `the sealer recorded the finding it could still see (${stored.backdated_count})`);
v = await verifyAuditLog();
ok(!v.ok && v.failures.some((f) => /written into a window that had already closed/.test(f.reason)),
  `the finding survives the row being sealed (${JSON.stringify(v.failures)})`);

// Load-bearing: the finding is anchored by the HMAC, not by a column an
// attacker with database access can simply reset.
await client.query("UPDATE audit_checkpoints SET backdated_count = 0 WHERE seq = $1", [cpB2!.seq]);
v = await verifyAuditLog();
ok(!v.ok && v.failures.some((f) => /signature invalid/.test(f.reason)),
  `clearing the finding breaks the signature instead of the finding (${JSON.stringify(v.failures.map((f) => f.reason))})`);

// ───────────────────────────────────────────────────────────────────────────
console.log("\n── 6. A truncated checkpoint chain does not poison the next one ──");
// Wiping audit_checkpoints restarts seq at 1 while the rows still carry marks
// from the old chain. Checkpoint #1 would then verify against its own rows PLUS
// whatever still said 1 — a tamper report on its very first pass, on a trail
// nobody touched. Found by running the live wiring gate against a database that
// other suites had already sealed in.
await reset();
await seedSettled(7, 600);
const cpS1 = await sealAuditLog();
ok(cpS1?.rowCount === 7, `sealed 7 events (got ${cpS1?.rowCount})`);
await client.query("DELETE FROM audit_checkpoints");
const stillMarked = (await client.query(
  "SELECT COUNT(*)::int c FROM security_audit_events WHERE sealed_seq IS NOT NULL")).rows[0].c;
ok(stillMarked === 7, `the rows still carry marks from the chain that was wiped (${stillMarked})`);
// 8, not 7: clearing stale marks is itself recorded as a critical
// `audit_chain_truncated` event (a truncation must leave a durable trace, not
// just a log line), and that record is written before the new checkpoint closes
// — so the replacement chain seals the 7 original rows AND its own account of
// why it had to restart. Sealing 7 here would mean the truncation record had
// been left outside the chain.
const cpS2 = await sealAuditLog();
ok(cpS2?.seq === 1 && cpS2?.rowCount === 8,
  `the next seal restarts at #1 and re-seals all 7 rows plus the truncation record it wrote (#${cpS2?.seq}, ${cpS2?.rowCount})`);
const truncRecorded = (await client.query(
  "SELECT COUNT(*)::int c FROM security_audit_events WHERE event_type = 'audit_chain_truncated' AND sealed_seq = 1")).rows[0].c;
ok(truncRecorded === 1, `the truncation itself is inside the new chain, not outside it (${truncRecorded})`);
v = await verifyAuditLog();
ok(v.ok && v.eventsVerified === 8,
  `and the rebuilt chain verifies clean (${v.eventsVerified} events, ${JSON.stringify(v.failures)})`);

// A mark BELOW the next seq whose checkpoint is missing is NOT quietly cleared:
// that is evidence a checkpoint was removed, and the linkage check reports it.
// Silently re-sealing those rows would repair the trail's account of its own
// deletion.
await seedSettled(3, 500);
await sealAuditLog();
await client.query("DELETE FROM audit_checkpoints WHERE seq = 1");
v = await verifyAuditLog();
ok(!v.ok && v.failures.some((f) => /chain broken|sequence gap/.test(f.reason)),
  `removing a checkpoint is still reported rather than tidied away (${JSON.stringify(v.failures.map((f) => f.reason))})`);
const orphaned = (await client.query(
  "SELECT COUNT(*)::int c FROM security_audit_events WHERE sealed_seq = 1")).rows[0].c;
ok(orphaned === 8, `and its rows keep their marks as evidence (${orphaned})`);

await reset();
await client.end();
console.log(`\naudit-seal-late-arrival: ${passed} passed, ${failed} failed`);
if (failed) process.exit(1);
console.log("A transaction that outlives the seal is bookkeeping, not tampering — and tampering is still caught.");
// Explicit: importing server/auditSeal opens the shared pg pool, which keeps the
// event loop alive forever. Without this the suite passes and then hangs.
process.exit(0);
