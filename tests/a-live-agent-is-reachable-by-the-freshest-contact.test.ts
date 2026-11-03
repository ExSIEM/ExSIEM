/** ExSIEM — release regression test. */
/**
 * A host-directed action (SOAR kill_process, dispatchContainment's agent path,
 * the AI investigator's isolate_host) reaches an agent only if the dispatcher
 * judges it LIVE. On 2026-11-03 the ubuntu-agent end-to-end lane enrolled a real
 * agent, watched it heartbeat, and then a kill_process step was refused with
 * "no live agent covers <host>" — while an isolate_host two minutes later, to
 * the same agent, succeeded. The liveness test read lastHeartbeatAt alone;
 * every heartbeat bumps lastSeen (updateAgentLastSeen), but lastHeartbeatAt is
 * stamped only inside the health-SLA block and lags, so a genuinely-live agent
 * looked dead for a window.
 *
 * findLiveAgentForTarget now takes the freshest of lastHeartbeatAt and lastSeen.
 *
 * Pins (live database, exercised through dispatchHostAgentAction — the only
 * thing it does is locate the agent and enqueue):
 *   1. an agent with a fresh lastSeen and a NULL lastHeartbeatAt is live — the
 *      kill_process is queued as a signed action;
 *   2. an agent with a fresh lastSeen and a STALE lastHeartbeatAt is live;
 *   3. an agent whose every contact is older than the window is not — refused;
 *   4. an inactive agent is never live, however fresh its contact.
 *
 * Shown to fail: restore the lastHeartbeatAt-only test in
 * server/containmentDispatch.ts — pins 1 and 2 go red (no live agent).
 *
 * Needs DATABASE_URL (the repo runner provides a private clone).
 */
import { randomUUID } from "node:crypto";
import { eq, sql } from "drizzle-orm";
import { requireLiveDb } from "./_require-live-db";

process.env.INGEST_QUEUE_MODE = "off";

let passed = 0, failed = 0;
function ok(cond: unknown, msg: string): void { if (cond) { passed++; console.log(`  ✅ ${msg}`); } else { failed++; console.log(`  ❌ ${msg}`); } }
if (!requireLiveDb("agent liveness by freshest contact")) { console.log("a-live-agent-is-reachable-by-the-freshest-contact: NOT VERIFIED (no database)"); process.exit(1); }

const { db } = await import("../server/db");
const { tenants, agents, agentActions } = await import("../shared/schema");
const { dispatchHostAgentAction } = await import("../server/containmentDispatch");

const TENANT = "agent-liveness-test";
const RUN = randomUUID().slice(0, 8);
const HOST = `liveness-host-${RUN}`;
async function cleanup(): Promise<void> {
  await db.delete(agentActions).where(eq(agentActions.tenantId, TENANT));
  await db.delete(agents).where(eq(agents.tenantId, TENANT));
  await db.execute(sql`DELETE FROM tenants WHERE id = ${TENANT}`);
}
await db.insert(tenants).values({ id: TENANT, name: "agent liveness", slug: TENANT, contactEmail: "t@example.com" } as any).onConflictDoNothing();
await cleanup().catch(() => undefined);
await db.insert(tenants).values({ id: TENANT, name: "agent liveness", slug: TENANT, contactEmail: "t@example.com" } as any).onConflictDoNothing();

const now = () => new Date();
const minsAgo = (m: number) => new Date(Date.now() - m * 60_000);
async function mkAgent(opts: { status: string; lastSeen: Date | null; lastHeartbeatAt: Date | null }): Promise<string> {
  const [a] = await db.insert(agents).values({
    tenantId: TENANT, name: `agent-${RUN}-${Math.random().toString(36).slice(2, 6)}`, hostname: HOST, type: "endpoint",
    apiKeyHash: "x", status: opts.status, lastSeen: opts.lastSeen, lastHeartbeatAt: opts.lastHeartbeatAt,
    config: { enableActiveResponse: true },
  } as any).returning({ id: agents.id });
  return a.id;
}
const kill = () => dispatchHostAgentAction(TENANT, HOST, "kill_process", { processName: "evil" }, { reason: "liveness gate" });
const clearAgents = async () => { await db.delete(agentActions).where(eq(agentActions.tenantId, TENANT)); await db.delete(agents).where(eq(agents.tenantId, TENANT)); };

console.log("\n── 1. fresh lastSeen, NULL lastHeartbeatAt → live (the lane's exact case) ──");
{
  const id = await mkAgent({ status: "active", lastSeen: now(), lastHeartbeatAt: null });
  const r = await kill();
  ok(r.effected === true && r.agentId === id, `the just-enrolled agent is reachable: ${r.detail}`);
  const acts = await db.select().from(agentActions).where(eq(agentActions.tenantId, TENANT));
  ok(acts.length === 1 && acts[0].actionType === "kill_process" && acts[0].status === "pending", "…and a signed kill_process action was queued for it");
  await clearAgents();
}

console.log("\n── 2. fresh lastSeen, STALE lastHeartbeatAt → live ──");
{
  await mkAgent({ status: "active", lastSeen: now(), lastHeartbeatAt: minsAgo(30) });
  const r = await kill();
  ok(r.effected === true, `a long-running agent whose health clock lagged is still reachable: ${r.detail}`);
  await clearAgents();
}

console.log("\n── 3. every contact older than the window → not live ──");
{
  await mkAgent({ status: "active", lastSeen: minsAgo(30), lastHeartbeatAt: minsAgo(30) });
  const r = await kill();
  ok(r.effected === false && /no live agent covers/.test(r.detail), `a silent agent is not reachable: ${r.detail}`);
  ok((await db.select().from(agentActions).where(eq(agentActions.tenantId, TENANT))).length === 0, "…and nothing was queued");
  await clearAgents();
}

console.log("\n── 4. an inactive agent is never live ──");
{
  await mkAgent({ status: "inactive", lastSeen: now(), lastHeartbeatAt: now() });
  const r = await kill();
  ok(r.effected === false && /no live agent covers/.test(r.detail), `fresh contact does not make an inactive agent reachable: ${r.detail}`);
  await clearAgents();
}

await cleanup();
console.log(`\n${failed ? "❌" : "✅"} a-live-agent-is-reachable-by-the-freshest-contact: ${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
