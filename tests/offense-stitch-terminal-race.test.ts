/**
 * Live-Postgres regression: the correlation pipeline (createOffenseFromAlert) and
 * the alert-stitching engine must NEVER re-point a fresh alert into an offense
 * that has been closed/resolved between the stitch-candidate SELECT and the
 * severity roll-up UPDATE.
 *
 * Both engines find a stitch-candidate offense with a SELECT filtered to
 * status IN ('open','investigating'), then run a roll-up UPDATE (same status
 * filter) and re-point the incoming alert. The SELECT is not FOR UPDATE and a
 * concurrent close/resolve (a PATCH — which does NOT take the stitch advisory
 * lock) can settle the offense in the gap. The roll-up then updates 0 rows, but
 * the OLD code linked the alert anyway — burying a fresh detection (and its
 * source-log evidence) inside a CLOSED incident the analyst just settled, and
 * silently re-accreting evidence onto a terminal offense. The fix gates the
 * alert re-point on the roll-up's rowCount and, on 0 rows, opens a NEW offense.
 *
 * The race is made deterministic by holding an UNCOMMITTED close on a second
 * connection: createOffenseFromAlert's SELECT reads the still-open offense
 * (snapshot), its roll-up UPDATE blocks on the row lock, we COMMIT the close,
 * the roll-up unblocks and re-evaluates to 0 rows under READ COMMITTED.
 *
 * Requires DATABASE_URL. Run: DATABASE_URL=... npx tsx tests/offense-stitch-terminal-race.test.ts
 */
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "x".repeat(48);
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "x".repeat(64);
process.env.EXSIEM_OFFLINE = process.env.EXSIEM_OFFLINE || "true";

import { sql } from "drizzle-orm";
import { randomUUID } from "crypto";
import { purgeTenantVia } from "./_tenant-cleanup";

let db: any;
let pool: any;
let createOffenseFromAlert: (alert: any, tenantId: string, log: any) => Promise<void>;

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) { if (cond) passed++; else { failed++; fails.push(msg); console.log("  ❌ " + msg); } }

const T = "offstitch-race-tenant";
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

async function seedOpenOffense(): Promise<string> {
  const id = randomUUID();
  await db.execute(sql`INSERT INTO offenses (id, tenant_id, title, description, severity, status, category, source, created_by, last_updated, log_count)
    VALUES (${id}, ${T}, 'race offense', 'stitch-into-terminal regression', 'high', 'open', 'intrusion', 'correlation_engine', 'system', NOW(), 0)`);
  return id;
}

async function mkAlert(ruleId: string, logId: string, title: string, offenseId: string | null): Promise<any> {
  const r: any = await db.execute(sql`
    INSERT INTO alerts (tenant_id, title, description, severity, category, status, correlation_rule_id, source_log_ids, threat_score, fingerprint, duplicate_count, offense_id)
    VALUES (${T}, ${title}, ${title}, 'critical', 'other', 'new', ${ruleId}, ${sql`ARRAY[${logId}]::text[]`}, 9.0, ${randomUUID()}, 1, ${offenseId})
    RETURNING *`);
  return (r.rows ?? r)[0];
}

async function offenseIdOfAlert(alertId: string): Promise<string | null> {
  const r: any = await db.execute(sql`SELECT offense_id FROM alerts WHERE id = ${alertId}`);
  return (r.rows ?? r)[0]?.offense_id ?? null;
}
async function offenseStatus(id: string): Promise<string | null> {
  const r: any = await db.execute(sql`SELECT status FROM offenses WHERE id = ${id}`);
  return (r.rows ?? r)[0]?.status ?? null;
}

async function main() {
  if (!process.env.DATABASE_URL) { console.log("⚠️  DATABASE_URL not set — skipping."); return; }
  ({ db, pool } = await import("../server/db"));
  ({ createOffenseFromAlert } = await import("../server/realtimePipeline"));

  await db.execute(sql`INSERT INTO users (id, email, first_name, last_name, is_active)
    VALUES ('system', 'system@exsiem.local', 'ExSIEM', 'System', false) ON CONFLICT (id) DO NOTHING`);
  await db.execute(sql`INSERT INTO tenants (id, name, contact_email) VALUES (${T}, ${T}, ${T + "@local"}) ON CONFLICT (id) DO NOTHING`);

  async function cleanup() {
    await db.execute(sql`DELETE FROM log_offense_mapping WHERE offense_id IN (SELECT id FROM offenses WHERE tenant_id = ${T})`);
    await db.execute(sql`DELETE FROM alerts WHERE tenant_id = ${T}`);
    await db.execute(sql`DELETE FROM offenses WHERE tenant_id = ${T}`);
    await db.execute(sql`DELETE FROM correlation_rules WHERE tenant_id = ${T}`);
    await db.execute(sql`DELETE FROM security_logs WHERE tenant_id = ${T}`);
  }
  await cleanup();

  // ── Setup ─────────────────────────────────────────────────────────────────
  const logId = randomUUID();
  await db.execute(sql`INSERT INTO security_logs (id, tenant_id, source, level, category, message, timestamp)
    VALUES (${logId}, ${T}, 'host1', 'error', 'security', 'terminal race source log', NOW())`);
  const ruleId = randomUUID();
  await db.execute(sql`INSERT INTO correlation_rules (id, tenant_id, name, rule_type, conditions)
    VALUES (${ruleId}, ${T}, 'Race Rule', 'pattern_match', ${sql`'{}'::jsonb`})`);

  const offenseId = await seedOpenOffense();
  // Existing alert on the offense so the F-003 (source-log) EXISTS probe finds it.
  await mkAlert(ruleId, logId, "seed alert", offenseId);
  // The fresh, not-yet-linked alert that the pipeline will try to stitch.
  const freshAlert = await mkAlert(ruleId, logId, "fresh alert", null);
  const log = { id: logId, tenantId: T, source: "host1", message: "terminal race", sourceIp: "10.9.9.9" } as any;

  // ── Force the between-SELECT-and-UPDATE close deterministically ────────────
  // A dedicated connection opens a transaction that closes the offense but does
  // NOT commit yet — it holds the offense row lock. createOffenseFromAlert's
  // stitch SELECT (snapshot) still sees 'open' and picks the offense, then its
  // roll-up UPDATE blocks on this row lock.
  const client = await pool.connect();
  let callDone = false;
  try {
    await client.query("BEGIN");
    await client.query("UPDATE offenses SET status = 'closed' WHERE id = $1", [offenseId]);

    // Kick off the stitch WITHOUT awaiting — it will block at the roll-up UPDATE.
    const callP = createOffenseFromAlert(freshAlert, T, log).then(() => { callDone = true; });

    // Give it time to reach and block on the roll-up UPDATE.
    await sleep(1200);
    ok(!callDone, "createOffenseFromAlert should still be blocked on the closed offense's row lock");

    // Commit the close — the blocked roll-up now re-evaluates and matches 0 rows.
    await client.query("COMMIT");
    await callP;
  } finally {
    client.release();
  }

  // ── Assertions ─────────────────────────────────────────────────────────────
  const linkedTo = await offenseIdOfAlert(freshAlert.id);
  ok(linkedTo !== null, "fresh alert must be linked to SOME offense (detection not dropped)");
  ok(linkedTo !== offenseId,
    `fresh alert must NOT be stitched into the CLOSED offense (linked=${linkedTo === offenseId ? "closed offense" : "new offense"})`);
  ok((await offenseStatus(offenseId)) === "closed", "the settled offense must remain closed (no silent revival)");

  if (linkedTo && linkedTo !== offenseId) {
    ok((await offenseStatus(linkedTo)) === "open", "the fresh alert's new offense must be open");
  }
  // The closed offense must not have re-accreted the fresh alert's evidence.
  const closedMap: any = await db.execute(sql`SELECT count(*)::int n FROM alerts WHERE offense_id = ${offenseId} AND id = ${freshAlert.id}`);
  ok(Number((closedMap.rows ?? closedMap)[0]?.n) === 0, "closed offense must not carry the fresh alert");

  await cleanup();

  console.log(`\n${failed === 0 ? "✅" : "❌"} offense-stitch-terminal-race: ${passed} passed, ${failed} failed`);
  // Own the cleanup: the tenant row and every per-tenant row its creation seeded
  // (tools/run-tests.cjs named this file as leaving its tenant behind).
  await purgeTenantVia((stmt) => db.execute(sql.raw(stmt)), T);
  if (failed > 0) { console.log("  - " + fails.join("\n  - ")); process.exit(1); }
}

main().then(() => process.exit(0)).catch((e) => { console.error(e); process.exit(1); });
