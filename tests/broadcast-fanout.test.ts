/**
 * Live-Postgres regression for the fleet live-query broadcast fan-out (v11 FIND-15).
 * The handler used to INSERT one agent_queries row + UPDATE one agent per target
 * in a serial loop (~2N round-trips); a single failure mid-loop left a PARTIAL
 * fan-out (batch row claimed totalTargets=N but only a prefix of agents had
 * queries). It now bulk-inserts all rows in one atomic statement and bumps
 * config_updated_at for the whole set in one UPDATE. This drives the real storage
 * methods against the real tables and asserts:
 *   1. createAgentQueries inserts every row in one call
 *   2. a failing bulk insert inserts ZERO rows (no partial fan-out)
 *   3. bumpAgentsConfig updates exactly the target set, tenant-scoped
 *
 * Requires DATABASE_URL. Run:  DATABASE_URL=... npx tsx tests/broadcast-fanout.test.ts
 */
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "x".repeat(48);
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "x".repeat(64);
process.env.EXSIEM_OFFLINE = process.env.EXSIEM_OFFLINE || "true";

import { randomUUID } from "crypto";
import { db } from "../server/db";
import { storage } from "../server/storage";
import { sql } from "drizzle-orm";
import { purgeTenantVia } from "./_tenant-cleanup";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) { if (cond) passed++; else { failed++; fails.push(msg); console.log("  ❌ " + msg); } }

const T = "broadcast-fanout-tenant";
const T2 = "broadcast-fanout-tenant-2";

async function batchCount(batchId: string): Promise<number> {
  const r: any = await db.execute(sql`SELECT COUNT(*)::int n FROM agent_queries WHERE query_batch_id = ${batchId}`);
  return Number((r.rows ?? r)[0].n);
}
async function configTs(agentId: string): Promise<number> {
  const r: any = await db.execute(sql`SELECT config_updated_at ts FROM agents WHERE id = ${agentId}`);
  const v = (r.rows ?? r)[0]?.ts;
  return v ? new Date(v).getTime() : 0;
}
function qrow(agentId: string, batchId: string) {
  return { tenantId: T, agentId, queryBatchId: batchId, queryType: "processes", params: {}, status: "pending", ttlSecs: 300, signature: "sig", createdAt: new Date() };
}

async function main() {
  if (!process.env.DATABASE_URL) { console.log("⚠️  DATABASE_URL not set — skipping."); return; }

  const a1 = randomUUID(), a2 = randomUUID(), a3 = randomUUID();
  // Tenants + agents (a1,a2 in T; a3 in T2). Clean slate first (cascade clears queries).
  for (const t of [T, T2]) await db.execute(sql`INSERT INTO tenants (id, name, contact_email) VALUES (${t}, ${t}, ${t + "@local"}) ON CONFLICT (id) DO NOTHING`);
  await db.execute(sql`DELETE FROM agents WHERE tenant_id IN (${T}, ${T2})`);
  for (const [id, t] of [[a1, T], [a2, T], [a3, T2]] as const) {
    await db.execute(sql`INSERT INTO agents (id, tenant_id, name, type, status, api_key_hash, auth_method, config_updated_at)
      VALUES (${id}, ${t}, ${"agent-" + id.slice(0, 6)}, 'endpoint', 'active', ${'h' + id}, 'bearer', ${new Date(Date.now() - 3600_000)})`);
  }

  // ── 1. Bulk insert creates every row in one call ──
  const B1 = randomUUID();
  const created = await storage.createAgentQueries([qrow(a1, B1), qrow(a2, B1)] as any);
  ok(created.length === 2, "createAgentQueries returns every inserted row");
  ok(await batchCount(B1) === 2, "bulk insert persisted all target rows");

  // ── 2. A failing bulk insert inserts ZERO rows (no partial fan-out) ──
  const B2 = randomUUID();
  let threw = false;
  try {
    // Second row references a non-existent agent → FK violation aborts the whole INSERT.
    await storage.createAgentQueries([qrow(a1, B2), qrow("no-such-agent-" + randomUUID(), B2)] as any);
  } catch { threw = true; }
  ok(threw, "a bad row makes the whole bulk insert throw");
  ok(await batchCount(B2) === 0, "atomicity: NO rows inserted on failure (no partial fan-out)");

  // ── 3. bumpAgentsConfig updates exactly the target set, tenant-scoped ──
  const before1 = await configTs(a1), before2 = await configTs(a2), before3 = await configTs(a3);
  await storage.bumpAgentsConfig(T, [a1, a2]);
  ok(await configTs(a1) > before1 && await configTs(a2) > before2, "bumpAgentsConfig advances config_updated_at for the target set");
  ok(await configTs(a3) === before3, "bumpAgentsConfig leaves non-target agents untouched");
  // Cross-tenant safety: bumping a3 under tenant T (a3 is in T2) must NOT update it.
  const b3 = await configTs(a3);
  await storage.bumpAgentsConfig(T, [a3]);
  ok(await configTs(a3) === b3, "bumpAgentsConfig is tenant-scoped (cannot bump another tenant's agent)");

  // Cleanup
  await db.execute(sql`DELETE FROM agents WHERE tenant_id IN (${T}, ${T2})`);
}

main().then(async () => {
  console.log("\n═══════════════════════════════════════════════════");
  console.log(`  broadcast fan-out: ${passed} passed, ${failed} failed`);
  console.log("═══════════════════════════════════════════════════");
  // Own the cleanup: the tenant row and every per-tenant row its creation seeded
  // (tools/run-tests.cjs named this file as leaving its tenant behind).
  await purgeTenantVia((stmt) => db.execute(sql.raw(stmt)), T);
  await purgeTenantVia((stmt) => db.execute(sql.raw(stmt)), T2);
  if (failed > 0) { console.log("\nFailures:\n  - " + fails.join("\n  - ")); process.exit(1); }
  console.log("✅ broadcast fan-out atomicity holds!");
  process.exit(0);
}).catch((e) => { console.error("crash:", e); process.exit(2); });
