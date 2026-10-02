/**
 * M-101-07 (Hotfix Bug Assessment, 2026-10-01) — agent_activity retention
 * never ran.
 *
 * pruneAgentActivity() called batchedDelete("agent_activity", ...), but
 * BATCHED_PURGE_TABLES omitted "agent_activity" — every cycle logged
 * `agent_activity prune failed: batchedDelete: table not allow-listed:
 * agent_activity` and deleted nothing. With AGENT_ACTIVITY_VERBOSE=true,
 * activity rows accumulated forever despite the advertised
 * AGENT_ACTIVITY_RETENTION_DAYS control.
 *
 * Fixing only the allowlist would have traded one failure for another: the
 * predicate referenced a column, created_at, that agent_activity does not
 * have (shared/schema.ts names it "timestamp") — the allowlist rejection
 * fired first, in application code, before Postgres ever saw the query, so
 * this second defect never surfaced in the assessment's own probe. Both are
 * fixed together here.
 *
 * H-102-01 (Differential Hotfix Assessment, 2026-10-01) — fixing those two
 * defects exposed a THIRD, more serious one: pruneAgentActivity() still ran
 * as a single unconditional global DELETE, with no awareness of per-tenant
 * retention policy at all. agent_activity has no tenant_id column of its
 * own — it reaches a tenant only transitively, via agent_id -> agents.id ->
 * agents.tenant_id — and the purge never joined through that path. Live
 * reproduction: a tenant under legal hold and a tenant with auto-delete
 * left off both had their agents' expired activity rows deleted anyway,
 * even though every other table this engine touches already honors that
 * same gate. Section 2 covers this: held and auto-delete-disabled tenants'
 * expired rows survive; an opted-in tenant's expired rows are deleted;
 * and a >5,000-row fixture proves the batch loop actually drains past one
 * batch for a real multi-tenant mix, not just a single small tenant.
 *
 * This drives the real exported function against a live Postgres.
 *
 * Run: DATABASE_URL=postgresql://exsiem:exsiem@localhost:5432/exsiem \
 *      SESSION_SECRET=test npx tsx tests/agent-activity-retention-purge.test.ts
 */
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "x".repeat(48);
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "x".repeat(64);

const DATABASE_URL = process.env.DATABASE_URL;
if (!DATABASE_URL) {
  console.error("DATABASE_URL must be set — this gate drives the real retention engine against a real database.");
  process.exit(1);
}

import { db } from "../server/db";
import { sql } from "drizzle-orm";
import { randomUUID } from "node:crypto";
import { pruneAgentActivity } from "../server/retentionEngine";
import { purgeTenant, tenantResidue } from "./_tenant-cleanup";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

const ago = (days: number) => new Date(Date.now() - days * 24 * 60 * 60 * 1000);

const pgClient: { query(text: string, values?: any[]): Promise<{ rows: any[] }> } = {
  query: async (text, values) => {
    const r: any = await db.execute(sql.raw(text.replace(/\$(\d+)/g, (_m, n) => {
      const v = values?.[Number(n) - 1];
      return typeof v === "string" ? `'${v.replace(/'/g, "''")}'` : String(v);
    })));
    return { rows: (r.rows ?? r) as any[] };
  },
};

const existsById = async (id: string) => {
  const r: any = await db.execute(sql`SELECT 1 FROM agent_activity WHERE id = ${id} LIMIT 1`);
  return ((r.rows ?? r) as any[]).length > 0;
};
const countByAgent = async (agentId: string) => {
  const r: any = await db.execute(sql`SELECT COUNT(*)::int AS n FROM agent_activity WHERE agent_id = ${agentId}`);
  return Number(((r.rows ?? r) as any[])[0]?.n ?? 0);
};

async function section1() {
  console.log("=== section 1: the base allowlist/column fix, an opted-in tenant ===");
  const tenantId = `ret-agent-activity-${randomUUID().slice(0, 8)}`;
  const agentId = randomUUID();
  const expiredId = randomUUID();
  const currentId = randomUUID();

  try {
    await db.execute(sql`INSERT INTO tenants (id, name, contact_email) VALUES (${tenantId}, ${"Agent Activity Retention"}, ${"ret-agent-activity@example.test"})`);
    // H-102-01: pruneAgentActivity now only touches tenants purgeableTenantIds()
    // allows (auto-delete explicitly on, no legal hold) — this tenant must opt
    // in explicitly, or its rows would correctly survive like every held tenant
    // below, not because the base fix regressed but because the default policy
    // itself has auto-delete OFF (the engine purges nothing unopted-in, by design).
    await db.execute(sql`
      INSERT INTO retention_policies (tenant_id, name, auto_delete_enabled, compliance_mode)
      VALUES (${tenantId}, 'eligible', true, null)
    `);
    await db.execute(sql`
      INSERT INTO agents (id, name, type, api_key_hash, tenant_id)
      VALUES (${agentId}, 'retention-test-agent', 'custom', 'unused-hash', ${tenantId})
    `);
    // Well past the default 30-day window.
    await db.execute(sql`
      INSERT INTO agent_activity (id, agent_id, activity_type, "timestamp", status)
      VALUES (${expiredId}, ${agentId}, 'heartbeat', ${ago(45)}, 'success')
    `);
    // Inside the window — must survive.
    await db.execute(sql`
      INSERT INTO agent_activity (id, agent_id, activity_type, "timestamp", status)
      VALUES (${currentId}, ${agentId}, 'heartbeat', ${ago(1)}, 'success')
    `);

    ok(await existsById(expiredId), "the expired row exists before pruning (sanity)");
    ok(await existsById(currentId), "the current row exists before pruning (sanity)");

    const deleted = await pruneAgentActivity();
    ok(deleted >= 1, `pruneAgentActivity() deleted at least 1 row (got ${deleted}) — it used to always throw before any row was touched`);
    ok(!(await existsById(expiredId)), "the 45-day-old row of an opted-in tenant is gone");
    ok(await existsById(currentId), "the 1-day-old row survives — pruning is scoped to the window, not a table wipe");
  } finally {
    await db.execute(sql`DELETE FROM agent_activity WHERE agent_id = ${agentId}`).catch(() => {});
    await purgeTenant(pgClient, tenantId).catch(() => {});
    const residue = await tenantResidue(pgClient, tenantId);
    ok(residue.total === 0, `section 1: no residue  [${JSON.stringify(residue.byTable)}]`);
  }
}

async function section2() {
  console.log("\n=== section 2 (H-102-01): legal-hold and auto-delete-disabled tenants are left alone ===");
  const S = randomUUID().slice(0, 8);
  const tHeld = `ret-held-${S}`;
  const tDisabled = `ret-disabled-${S}`;
  const tEligible = `ret-eligible-${S}`;
  const agentHeld = randomUUID();
  const agentDisabled = randomUUID();
  const agentEligible = randomUUID();
  const expiredHeld = randomUUID();
  const expiredDisabled = randomUUID();
  const expiredEligible = randomUUID();

  try {
    await db.execute(sql`
      INSERT INTO tenants (id, name, contact_email) VALUES
        (${tHeld}, ${"Held"}, ${`held-${S}@example.test`}),
        (${tDisabled}, ${"Disabled"}, ${`disabled-${S}@example.test`}),
        (${tEligible}, ${"Eligible"}, ${`eligible-${S}@example.test`})
    `);
    await db.execute(sql`
      INSERT INTO retention_policies (tenant_id, name, auto_delete_enabled, compliance_mode) VALUES
        (${tHeld}, 'held', true, 'legal_hold'),
        (${tDisabled}, 'disabled', false, null),
        (${tEligible}, 'eligible', true, null)
    `);
    await db.execute(sql`
      INSERT INTO agents (id, name, type, api_key_hash, tenant_id) VALUES
        (${agentHeld}, 'a-held', 'custom', 'unused-hash', ${tHeld}),
        (${agentDisabled}, 'a-disabled', 'custom', 'unused-hash', ${tDisabled}),
        (${agentEligible}, 'a-eligible', 'custom', 'unused-hash', ${tEligible})
    `);
    await db.execute(sql`
      INSERT INTO agent_activity (id, agent_id, activity_type, "timestamp", status) VALUES
        (${expiredHeld}, ${agentHeld}, 'heartbeat', ${ago(45)}, 'success'),
        (${expiredDisabled}, ${agentDisabled}, 'heartbeat', ${ago(45)}, 'success'),
        (${expiredEligible}, ${agentEligible}, 'heartbeat', ${ago(45)}, 'success')
    `);

    await pruneAgentActivity();

    ok(await existsById(expiredHeld), "a legal-hold tenant's expired agent_activity row SURVIVES the purge");
    ok(await existsById(expiredDisabled), "an auto-delete-disabled tenant's expired agent_activity row SURVIVES the purge");
    ok(!(await existsById(expiredEligible)), "an opted-in, non-held tenant's expired agent_activity row is still deleted");
  } finally {
    await db.execute(sql`DELETE FROM agent_activity WHERE agent_id IN (${agentHeld}, ${agentDisabled}, ${agentEligible})`).catch(() => {});
    for (const t of [tHeld, tDisabled, tEligible]) await purgeTenant(pgClient, t).catch(() => {});
    let residueTotal = 0;
    const byTable: Record<string, number> = {};
    for (const t of [tHeld, tDisabled, tEligible]) {
      const r = await tenantResidue(pgClient, t);
      residueTotal += r.total;
      for (const [k, v] of Object.entries(r.byTable)) byTable[k] = (byTable[k] ?? 0) + (v as number);
    }
    ok(residueTotal === 0, `section 2: no residue  [${JSON.stringify(byTable)}]`);
  }
}

async function section3() {
  console.log("\n=== section 3 (closure criteria): the batch loop drains past one 5,000-row batch ===");
  const S = randomUUID().slice(0, 8);
  const tenantId = `ret-batch-${S}`;
  const agentId = randomUUID();
  const ROWS = 5001; // > BATCH_SIZE (5000) — proves the while-loop continuation, not just one pass.

  try {
    await db.execute(sql`INSERT INTO tenants (id, name, contact_email) VALUES (${tenantId}, ${"Batch"}, ${`batch-${S}@example.test`})`);
    await db.execute(sql`INSERT INTO retention_policies (tenant_id, name, auto_delete_enabled, compliance_mode) VALUES (${tenantId}, 'batch', true, null)`);
    await db.execute(sql`INSERT INTO agents (id, name, type, api_key_hash, tenant_id) VALUES (${agentId}, 'a-batch', 'custom', 'unused-hash', ${tenantId})`);
    await db.execute(sql`
      INSERT INTO agent_activity (agent_id, activity_type, "timestamp", status)
      SELECT ${agentId}, 'heartbeat', NOW() - INTERVAL '45 days', 'success'
      FROM generate_series(1, ${ROWS}) g
    `);
    // One current row — must survive the drain.
    const currentId = randomUUID();
    await db.execute(sql`INSERT INTO agent_activity (id, agent_id, activity_type, "timestamp", status) VALUES (${currentId}, ${agentId}, 'heartbeat', ${ago(1)}, 'success')`);

    ok((await countByAgent(agentId)) === ROWS + 1, `sanity: ${ROWS} expired + 1 current row seeded`);
    const deleted = await pruneAgentActivity();
    ok(deleted >= ROWS, `all ${ROWS} expired rows drained in one call despite exceeding BATCH_SIZE (reported ${deleted} deleted)`);
    ok((await countByAgent(agentId)) === 1, "only the current row remains for this tenant's agent");
  } finally {
    await db.execute(sql`DELETE FROM agent_activity WHERE agent_id = ${agentId}`).catch(() => {});
    await purgeTenant(pgClient, tenantId).catch(() => {});
    const residue = await tenantResidue(pgClient, tenantId);
    ok(residue.total === 0, `section 3: no residue  [${JSON.stringify(residue.byTable)}]`);
  }
}

async function main() {
  await section1();
  await section2();
  await section3();

  console.log(`\n${passed} passed, ${failed} failed`);
  if (failed) console.log("FAILURES:\n - " + fails.join("\n - "));
  process.exit(failed > 0 ? 1 : 0);
}

main().catch((err) => { console.error(err); process.exit(1); });
