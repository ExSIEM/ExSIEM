/** ExSIEM — release regression test. */
/**
 * The AI investigator can ACT on the host behind an alert — under the controls
 * the platform already has for an acting agent (a capability grant bounded by
 * role, the zero-trust gateway, revocation, signed provenance, the MCP role
 * and side-effect switches):
 *
 *   isolate_host      — until 2026-11-03 this catalogue action only wrote an
 *                       alert titled "Host Isolation" and isolated nothing. It
 *                       is now the same effector as the SOAR step (the covering
 *                       agent, then an EDR connector; protected targets
 *                       refused) and is held on a LEASE — 60 minutes by
 *                       default, 24 hours at most — that lifts itself unless a
 *                       human extends it, so an AI-initiated isolation cannot
 *                       quietly become permanent;
 *   agent_live_query  — ask the host a live question through its agent and
 *                       read the answer into the investigation, over the same
 *                       signed, audited dispatch as the Fleet Query page.
 *
 * Pins (live database):
 *   1. both are side-effecting catalogue actions: refused by name on the
 *      read-only path, grantable only to an admin, covered by the capability
 *      vocabulary, and offered over MCP to an admin as destructive tools only;
 *   2. isolate_host with a covering agent queues a signed isolate_host action,
 *      records a lease at the requested bound (default 60 min, capped at 24 h),
 *      and raises the alert; a protected target is refused with no action and
 *      no lease; a missing reason is refused;
 *   3. agent_live_query dispatches one signed query to the host's agent with
 *      the investigator as the audit reason and carries the answer's rows back;
 *      no live agent → an honest failure.
 *
 * Shown to fail: make the isolate_host action write its alert without calling
 * dispatchContainment (the pre-2026-11-03 body) — pin 2 goes red.
 *
 * Needs DATABASE_URL (the repo runner provides a private clone).
 */
import { randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { and, eq, sql } from "drizzle-orm";
import { requireLiveDb } from "./_require-live-db";

process.env.INGEST_QUEUE_MODE = "off";
process.env.FIELD_ENCRYPTION_KEY = process.env.FIELD_ENCRYPTION_KEY || "x".repeat(64);

let passed = 0;
let failed = 0;
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✅ ${msg}`); } else { failed++; console.log(`  ❌ ${msg}`); }
}
if (!requireLiveDb("the AI investigator acting on the host")) {
  console.log("ai-investigator-acts-on-the-host: NOT VERIFIED (no database)");
  process.exit(1);
}
const here = dirname(fileURLToPath(import.meta.url));
const { db, pool } = await import("../server/db");
const { tenants, agents, agentActions, agentQueries, agentQueryBatches, alerts } = await import("../shared/schema");
const agentic = await import("../server/agenticAI");
const identity = await import("../server/aiAgentIdentity");
const mcp = await import("../server/mcpServer");

const TENANT = "ai-host-tools-test";
const RUN = randomUUID().slice(0, 8);
const HOST = `ai-host-${RUN}`;
async function cleanup(): Promise<void> {
  await pool.query(`DELETE FROM containment_leases WHERE tenant_id = $1`, [TENANT]).catch(() => undefined);
  await db.delete(alerts).where(eq(alerts.tenantId, TENANT));
  await db.delete(agentActions).where(eq(agentActions.tenantId, TENANT));
  await db.delete(agentQueries).where(eq(agentQueries.tenantId, TENANT));
  await db.delete(agentQueryBatches).where(eq(agentQueryBatches.tenantId, TENANT));
  await pool.query(`DELETE FROM agent_activity WHERE agent_id IN (SELECT id FROM agents WHERE tenant_id = $1)`, [TENANT]);
  await db.delete(agents).where(eq(agents.tenantId, TENANT));
  await db.execute(sql`DELETE FROM tenants WHERE id = ${TENANT}`);
}
await db.insert(tenants).values({ id: TENANT, name: "ai host tools test", slug: TENANT, contactEmail: "test@example.com" } as any).onConflictDoNothing();
await cleanup().catch(() => undefined);
await db.insert(tenants).values({ id: TENANT, name: "ai host tools test", slug: TENANT, contactEmail: "test@example.com" } as any).onConflictDoNothing();
const [agent] = await db.insert(agents).values({
  tenantId: TENANT, name: `agent-${RUN}`, hostname: HOST, type: "endpoint", apiKeyHash: "x", status: "active",
  lastSeen: new Date(), lastHeartbeatAt: new Date(), config: { enableActiveResponse: true, enableLiveQuery: true },
} as any).returning({ id: agents.id });
const ctx = { tenantId: TENANT, userId: undefined, agentRun: { runId: `run-${RUN}` } as any };

console.log("\n── 1. both are side-effecting, admin-only, covered, and MCP-destructive ──");
{
  const cat = agentic.actionCatalogWithEffects();
  const iso = cat.find((d) => d.name === "isolate_host"), live = cat.find((d) => d.name === "agent_live_query");
  ok(!!iso && iso.sideEffect && !!live && live.sideEffect, "isolate_host and agent_live_query are catalogue actions that change the world");
  ok(!agentic.readOnlyActionNames().includes("agent_live_query") && !agentic.readOnlyActionNames().includes("isolate_host"), "neither is offered as read-only");
  let threw = ""; try { await agentic.runReadOnlyAction("agent_live_query", { hostname: HOST, queryType: "processes", reason: "x" }, ctx); } catch (e: any) { threw = String(e?.message); }
  ok(/changes the world/.test(threw), `runReadOnlyAction("agent_live_query") is refused by name: ${threw.slice(0, 70)}`);
  const asAnalyst = identity.resolveGrantedCapabilities({ grantedActions: ["agent_live_query", "isolate_host"] }, "analyst");
  const asAdmin = identity.resolveGrantedCapabilities({ grantedActions: ["agent_live_query", "isolate_host"] }, "admin");
  ok(asAnalyst.granted.length === 0 && asAnalyst.refused.every((r) => /requires role admin/.test(r.reason)), "an analyst cannot be granted either (requires role admin)");
  ok(asAdmin.granted.join() === "agent_live_query,isolate_host", "an admin can be granted both");
  ok(identity.uncoveredSideEffectActions(readFileSync(join(here, "..", "server", "agenticAI.ts"), "utf8")).length === 0, "every side-effecting catalogue action is in the capability vocabulary");
  const forAdmin = mcp.buildMcpTools(cat, { sideEffects: true, role: "admin" });
  const t = forAdmin.find((x) => x.name === "agent_live_query");
  ok(!!t && t.kind === "act" && t.annotations.destructiveHint === true && !t.annotations.readOnlyHint, "over MCP an admin is offered agent_live_query as an acting, destructive tool");
  ok(!mcp.buildMcpTools(cat, { sideEffects: true, role: "analyst" }).some((x) => x.name === "agent_live_query" || x.name === "isolate_host"), "…and an analyst is offered neither");
  const schema = mcp.parametersToInputSchema(live!.parameters);
  ok(schema.additionalProperties !== true && Array.isArray(schema.required) && schema.required.includes("hostname") && schema.required.includes("queryType") && schema.required.includes("reason"), "agent_live_query's parameters parse into a schema (hostname, queryType, reason required)");
}

console.log("\n── 2. isolate_host is a real, leased containment ──");
{
  const r = await agentic.runCatalogAction("isolate_host", { hostname: HOST, reason: "C2 beaconing confirmed" }, ctx);
  ok(r.success === true && r.data?.effected === true && r.data?.via === "agent" && r.data?.leaseMinutes === 60, `isolated via the covering agent on a 60-minute lease: ${r.summary.slice(0, 100)}`);
  const acts = await db.select().from(agentActions).where(and(eq(agentActions.tenantId, TENANT), eq(agentActions.agentId, agent.id)));
  const a = acts.find((x) => x.id === r.data?.agentActionId);
  ok(acts.length === 1 && !!a && a.actionType === "isolate_host" && a.status === "pending" && String(a.signature ?? "").length > 20 && /AI investigator run run-/.test(String(a.reason)), `one signed, pending isolate_host action with the investigator run as the reason ("${a?.reason}")`);
  const lease = await pool.query(`SELECT verb, target, via, reason, expires_at, lifted_at FROM containment_leases WHERE tenant_id = $1 AND target = $2`, [TENANT, HOST]);
  const exp = lease.rows[0] ? new Date(lease.rows[0].expires_at).getTime() - Date.now() : 0;
  ok(lease.rows.length === 1 && lease.rows[0].verb === "isolate_host" && lease.rows[0].lifted_at === null && exp > 55 * 60_000 && exp <= 60 * 60_000, `a lease that lifts the isolation in ~60 min (${Math.round(exp / 60_000)} min)`);
  const al = await db.select().from(alerts).where(eq(alerts.tenantId, TENANT));
  ok(al.length === 1 && al[0].title === `Host Isolation: ${HOST}` && /lifts itself at/.test(String(al[0].description)), "…and the critical alert says so");

  const capped = await agentic.runCatalogAction("isolate_host", { hostname: HOST, reason: "re-isolate for a week", minutes: 99999 }, ctx);
  const lease2 = await pool.query(`SELECT expires_at FROM containment_leases WHERE tenant_id = $1 AND target = $2 ORDER BY created_at DESC LIMIT 1`, [TENANT, HOST]);
  const exp2 = new Date(lease2.rows[0].expires_at).getTime() - Date.now();
  ok(capped.data?.leaseMinutes === 1440 && exp2 <= 24 * 60 * 60_000 && exp2 > 23.9 * 60 * 60_000, "a requested week is capped at 24 hours");

  process.env.SOAR_PROTECTED_TARGETS = `${HOST}`;
  const refused = await agentic.runCatalogAction("isolate_host", { hostname: HOST, reason: "trying the SIEM host" }, ctx);
  delete process.env.SOAR_PROTECTED_TARGETS;
  const actsAfter = await db.select().from(agentActions).where(eq(agentActions.tenantId, TENANT));
  const leasesAfter = await pool.query(`SELECT count(*)::int AS n FROM containment_leases WHERE tenant_id = $1`, [TENANT]);
  ok(refused.success === false && /refused: target is listed in SOAR_PROTECTED_TARGETS/.test(refused.summary) && actsAfter.length === 2 && leasesAfter.rows[0].n === 2, `a protected target is refused, nothing queued, no lease: ${refused.summary.slice(0, 90)}`);
  const noReason = await agentic.runCatalogAction("isolate_host", { hostname: HOST, reason: "" }, ctx);
  ok(noReason.success === false && /reason/.test(noReason.summary), "a missing reason is refused");
}

console.log("\n── 3. agent_live_query asks the host and reads the answer ──");
{
  const asking = agentic.runCatalogAction("agent_live_query", { hostname: HOST, queryType: "processes", waitSecs: 20, reason: "what is beaconing" }, ctx);
  await new Promise((r) => setTimeout(r, 800));
  for (let i = 0; i < 30; i++) {
    const pend = await db.select().from(agentQueries).where(and(eq(agentQueries.tenantId, TENANT), eq(agentQueries.agentId, agent.id), eq(agentQueries.status, "pending")));
    if (pend.length) {
      await db.update(agentQueries).set({ status: "completed", result: { rows: [{ name: "sshd", pid: 100 }, { name: "ncat", pid: 300, user: "root" }] }, rowCount: 2, completedAt: new Date() } as any).where(eq(agentQueries.id, pend[0].id));
      break;
    }
    await new Promise((r) => setTimeout(r, 250));
  }
  const r = await asking;
  ok(r.success === true && r.data?.answered === true && r.data?.rowCount === 2 && Array.isArray(r.data?.rows) && r.data.rows.some((x: any) => x.name === "ncat"), `the host answered into the investigation: ${r.summary.slice(0, 90)}`);
  const qs = await db.select().from(agentQueries).where(and(eq(agentQueries.tenantId, TENANT), eq(agentQueries.queryBatchId, String(r.data?.batchId))));
  ok(qs.length === 1 && qs[0].queryType === "processes" && String((qs[0] as any).signature ?? "").length > 20, "one signed query for the host's agent");
  const act = await pool.query(`SELECT metadata FROM agent_activity WHERE agent_id = $1 AND metadata->>'batchId' = $2 LIMIT 1`, [agent.id, String(r.data?.batchId)]);
  ok(/AI investigator run run-/.test(String(act.rows[0]?.metadata?.reason ?? "")), `the audit activity names the investigator run ("${String(act.rows[0]?.metadata?.reason ?? "").slice(0, 70)}")`);
  const ghost = await agentic.runCatalogAction("agent_live_query", { hostname: `ghost-${RUN}`, queryType: "processes", reason: "x y z" }, ctx);
  ok(ghost.success === false && /No live agent covers ghost-/.test(ghost.summary), `no live agent is an honest failure: ${ghost.summary.slice(0, 80)}`);
}

await cleanup();
console.log(`\n${failed ? "❌" : "✅"} ai-investigator-acts-on-the-host: ${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
