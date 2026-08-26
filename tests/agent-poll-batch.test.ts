/**
 * Live-Postgres regression for the agent-poll batch storage helpers (v11 FIND-18/19).
 * The pending-actions/queries poll used to flip pending→sent one UPDATE per row, and
 * offense-notes enrichment resolved authors one getUser per id. These are now bulk:
 *   - markAgentActionsSent / markAgentQueriesSent: one guarded UPDATE (pending→sent)
 *   - getUsersByIds: one SELECT for many ids
 * Drives the real storage methods against the real tables.
 *
 * Requires DATABASE_URL. Run:  DATABASE_URL=... npx tsx tests/agent-poll-batch.test.ts
 */
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "x".repeat(48);
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "x".repeat(64);
process.env.EXSIEM_OFFLINE = process.env.EXSIEM_OFFLINE || "true";

import { randomUUID } from "crypto";
import { db } from "../server/db";
import { storage } from "../server/storage";
import { sql } from "drizzle-orm";

import { requireLiveDb } from "./_require-live-db";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) { if (cond) passed++; else { failed++; fails.push(msg); console.log("  ❌ " + msg); } }

const T = "agent-poll-batch-tenant";

async function statusOf(id: string): Promise<string> {
  const r: any = await db.execute(sql`SELECT status FROM agent_actions WHERE id = ${id}`);
  return (r.rows ?? r)[0]?.status;
}
async function sentAtOf(id: string): Promise<number> {
  const r: any = await db.execute(sql`SELECT sent_at ts FROM agent_actions WHERE id = ${id}`);
  const v = (r.rows ?? r)[0]?.ts; return v ? new Date(v).getTime() : 0;
}

async function main() {
  if (!requireLiveDb("the agent poll-batch exercise")) return;
  const agentId = randomUUID(), u1 = randomUUID(), u2 = randomUUID();
  const p1 = randomUUID(), p2 = randomUUID(), alreadySent = randomUUID();

  await db.execute(sql`INSERT INTO tenants (id, name, contact_email) VALUES (${T}, ${T}, ${T + "@local"}) ON CONFLICT (id) DO NOTHING`);
  await db.execute(sql`DELETE FROM agents WHERE tenant_id = ${T}`);
  await db.execute(sql`DELETE FROM users WHERE id IN (${u1}, ${u2})`);
  await db.execute(sql`INSERT INTO agents (id, tenant_id, name, type, status, api_key_hash, auth_method) VALUES (${agentId}, ${T}, 'a', 'endpoint', 'active', 'h', 'bearer')`);
  await db.execute(sql`INSERT INTO users (id, email, first_name, last_name, is_active) VALUES (${u1}, 'u1@local', 'Ada', 'Lovelace', true)`);
  await db.execute(sql`INSERT INTO users (id, email, is_active) VALUES (${u2}, 'u2@local', true)`);
  for (const [id, st] of [[p1, "pending"], [p2, "pending"], [alreadySent, "sent"]] as const) {
    await db.execute(sql`INSERT INTO agent_actions (id, tenant_id, agent_id, action_type, params, reason, status, ttl_secs)
      VALUES (${id}, ${T}, ${agentId}, 'isolate', '{}'::jsonb, 'test', ${st}, 300)`);
  }

  // ── markAgentActionsSent: pending → sent, already-sent untouched, sent_at set ──
  await storage.markAgentActionsSent([p1, p2, alreadySent]);
  ok(await statusOf(p1) === "sent" && await statusOf(p2) === "sent", "pending actions flipped to sent");
  ok(await sentAtOf(p1) > 0 && await sentAtOf(p2) > 0, "sent_at stamped on the flipped actions");
  const sentTs = await sentAtOf(alreadySent);
  ok(await statusOf(alreadySent) === "sent", "already-sent action stays sent");

  // ── idempotent re-call: no re-flip (guard is status='pending') ──
  await storage.markAgentActionsSent([p1, alreadySent]);
  ok(await sentAtOf(alreadySent) === sentTs, "idempotent: already-sent action's sent_at is not rewritten");

  // ── getUsersByIds: one query resolves many ids; missing id simply absent ──
  const users = await storage.getUsersByIds([u1, u2, "no-such-user-" + randomUUID()]);
  const ids = new Set(users.map((u: any) => u.id));
  ok(ids.has(u1) && ids.has(u2) && users.length === 2, "getUsersByIds returns exactly the existing users");
  ok(users.find((u: any) => u.id === u1)?.firstName === "Ada", "getUsersByIds carries the user fields");

  await db.execute(sql`DELETE FROM agents WHERE tenant_id = ${T}`);
  await db.execute(sql`DELETE FROM users WHERE id IN (${u1}, ${u2})`);
}

main().then(() => {
  console.log("\n═══════════════════════════════════════════════════");
  console.log(`  agent-poll batch helpers: ${passed} passed, ${failed} failed`);
  console.log("═══════════════════════════════════════════════════");
  if (failed > 0) { console.log("\nFailures:\n  - " + fails.join("\n  - ")); process.exit(1); }
  console.log("✅ agent-poll batch helpers hold!");
  process.exit(0);
}).catch((e) => { console.error("crash:", e); process.exit(2); });
