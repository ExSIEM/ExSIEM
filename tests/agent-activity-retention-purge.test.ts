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

async function main() {
  const tenantId = `ret-agent-activity-${randomUUID().slice(0, 8)}`;
  const agentId = randomUUID();
  const expiredId = randomUUID();
  const currentId = randomUUID();

  const pgClient: { query(text: string, values?: any[]): Promise<{ rows: any[] }> } = {
    query: async (text, values) => {
      const r: any = await db.execute(sql.raw(text.replace(/\$(\d+)/g, (_m, n) => {
        const v = values?.[Number(n) - 1];
        return typeof v === "string" ? `'${v.replace(/'/g, "''")}'` : String(v);
      })));
      return { rows: (r.rows ?? r) as any[] };
    },
  };

  try {
    console.log("=== setup: tenant, agent, one expired row, one current row ===");
    await db.execute(sql`INSERT INTO tenants (id, name, contact_email) VALUES (${tenantId}, ${"Agent Activity Retention"}, ${"ret-agent-activity@example.test"})`);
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

    const existsById = async (id: string) => {
      const r: any = await db.execute(sql`SELECT 1 FROM agent_activity WHERE id = ${id} LIMIT 1`);
      return ((r.rows ?? r) as any[]).length > 0;
    };
    ok(await existsById(expiredId), "the expired row exists before pruning (sanity)");
    ok(await existsById(currentId), "the current row exists before pruning (sanity)");

    console.log("\n=== pruneAgentActivity() ===");
    const deleted = await pruneAgentActivity();
    ok(deleted >= 1, `pruneAgentActivity() deleted at least 1 row (got ${deleted}) — it used to always throw before any row was touched`);
    ok(!(await existsById(expiredId)), "the 45-day-old row is gone");
    ok(await existsById(currentId), "the 1-day-old row survives — pruning is scoped to the window, not a table wipe");

    console.log("\n=== cleanup ===");
    await db.execute(sql`DELETE FROM agent_activity WHERE agent_id = ${agentId}`);
    await purgeTenant(pgClient, tenantId);
    const residue = await tenantResidue(pgClient, tenantId);
    ok(residue.total === 0, `no residue  [${JSON.stringify(residue.byTable)}]`);
  } finally {
    try { await db.execute(sql`DELETE FROM agent_activity WHERE agent_id = ${agentId}`); } catch { /* already clean */ }
    try { await db.execute(sql`DELETE FROM agents WHERE id = ${agentId}`); } catch { /* already clean */ }
    try { await db.execute(sql`DELETE FROM tenants WHERE id = ${tenantId}`); } catch { /* already clean */ }
  }

  console.log(`\n${passed} passed, ${failed} failed`);
  if (failed) console.log("FAILURES:\n - " + fails.join("\n - "));
  process.exit(failed > 0 ? 1 : 0);
}

main().catch((err) => { console.error(err); process.exit(1); });
