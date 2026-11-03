/** ExSIEM — release regression test. */
/**
 * Two SOAR steps that reach the triggering HOST through its endpoint agent:
 *
 *   kill_process — the same signed, TTL-bound, audited agent action the Agent
 *                  Hub's manual action uses (server/containmentDispatch.ts,
 *                  dispatchHostAgentAction); pid or processName from the step
 *                  or the trigger; protected targets refused;
 *   agent_query  — a live query (processes, connections, listening ports, a
 *                  file's hash …) dispatched to the host's agent through the
 *                  shared fan-out, optionally waited for, its rows carried into
 *                  the run as step_N_output.rows.
 *
 * Pins (live database; executePlaybook end to end):
 *   1. kill_process by name queues one signed kill_process action for the
 *      covering agent with the run as its audit reason;
 *   2. a pid from the trigger wins over a name; a step with neither fails
 *      loudly; a host with no live agent fails unless allowManualFallback;
 *   3. a host on SOAR_PROTECTED_TARGETS is refused;
 *   4. agent_query dispatches one signed query to the host's agent (batch +
 *      pending row, reason audited) and reports the batch; with waitSecs it
 *      carries the answer's rows into the step output; no agent → fails.
 *
 * Shown to fail: drop the protectedTargetReason check from
 * dispatchHostAgentAction — pin 3 goes red.
 *
 * Needs DATABASE_URL (the repo runner provides a private clone).
 */
import { randomUUID } from "node:crypto";
import { and, eq, sql } from "drizzle-orm";
import { requireLiveDb } from "./_require-live-db";

process.env.INGEST_QUEUE_MODE = "off";
process.env.FIELD_ENCRYPTION_KEY = process.env.FIELD_ENCRYPTION_KEY || "x".repeat(64);

let passed = 0;
let failed = 0;
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✅ ${msg}`); } else { failed++; console.log(`  ❌ ${msg}`); }
}

if (!requireLiveDb("SOAR host steps")) {
  console.log("soar-host-steps-kill-process-and-agent-query: NOT VERIFIED (no database)");
  process.exit(1);
}

const { db, pool } = await import("../server/db");
const { tenants, agents, agentActions, agentQueries, agentQueryBatches, soarPlaybooks, soarPlaybookSteps, soarPlaybookExecutions } = await import("../shared/schema");
const { executePlaybook } = await import("../server/soarEngine");

const TENANT = "soar-host-steps-test";
const RUN = randomUUID().slice(0, 8);
const HOST = `soar-host-${RUN}`;
async function cleanup(): Promise<void> {
  await db.delete(soarPlaybookExecutions).where(eq(soarPlaybookExecutions.tenantId, TENANT));
  await db.delete(soarPlaybooks).where(eq(soarPlaybooks.tenantId, TENANT));
  await db.delete(agentActions).where(eq(agentActions.tenantId, TENANT));
  await db.delete(agentQueries).where(eq(agentQueries.tenantId, TENANT));
  await db.delete(agentQueryBatches).where(eq(agentQueryBatches.tenantId, TENANT));
  await pool.query(`DELETE FROM agent_activity WHERE agent_id IN (SELECT id FROM agents WHERE tenant_id = $1)`, [TENANT]);
  await pool.query(`DELETE FROM alerts WHERE tenant_id = $1`, [TENANT]);
  await db.delete(agents).where(eq(agents.tenantId, TENANT));
  await db.execute(sql`DELETE FROM tenants WHERE id = ${TENANT}`);
}
await db.insert(tenants).values({ id: TENANT, name: "soar host steps test", slug: TENANT, contactEmail: "test@example.com" } as any).onConflictDoNothing();
await cleanup().catch(() => undefined);
await db.insert(tenants).values({ id: TENANT, name: "soar host steps test", slug: TENANT, contactEmail: "test@example.com" } as any).onConflictDoNothing();
const [agent] = await db.insert(agents).values({
  tenantId: TENANT, name: `agent-${RUN}`, hostname: HOST, type: "endpoint", apiKeyHash: "x", status: "active",
  lastSeen: new Date(), lastHeartbeatAt: new Date(), config: { enableActiveResponse: true, enableLiveQuery: true },
} as any).returning({ id: agents.id });

async function runStep(label: string, actionType: string, actionConfig: Record<string, unknown>, triggerData: Record<string, unknown> = {}) {
  const [pb] = await db.insert(soarPlaybooks).values({
    tenantId: TENANT, name: `host-step ${label} ${RUN}`, description: label, category: "test", triggerType: "manual", isEnabled: true,
  } as any).returning();
  await db.insert(soarPlaybookSteps).values([{
    playbookId: pb.id, stepOrder: 1, name: label, actionType, actionConfig, onSuccess: "continue", onFailure: "stop", timeoutSeconds: 30,
  }] as any);
  const run = await executePlaybook(pb.id, null, "manual", undefined, undefined, triggerData);
  return { pb, run, step: run.log[0] as any };
}
const actionsFor = async () => db.select().from(agentActions).where(and(eq(agentActions.tenantId, TENANT), eq(agentActions.agentId, agent.id)));

console.log("\n── 1. kill_process by name queues a signed action for the covering agent ──");
{
  const { pb, step } = await runStep("kill-by-name", "kill_process", { hostname: HOST, processName: "ncat" });
  ok(step?.status === "success" && step.output?.action === "process_kill_queued" && step.output?.agentId === agent.id,
    `the step succeeded: ${step?.output?.message ?? step?.error}`);
  const acts = await actionsFor();
  const a = acts.find((x) => x.id === step?.output?.agentActionId);
  ok(acts.length === 1 && !!a && a.actionType === "kill_process" && JSON.stringify(a.params) === JSON.stringify({ processName: "ncat" }) && a.status === "pending",
    `one pending kill_process action for the agent with params ${JSON.stringify(a?.params)}`);
  ok(typeof a?.signature === "string" && a.signature.length > 20 && Number(a?.ttlSecs) > 0, "…signed and time-limited, as the manual route's");
  ok(String(a?.reason ?? "").includes(pb.name), `…with the run as its audit reason ("${a?.reason}")`);
}

console.log("\n── 2. pid from the trigger wins; neither fails; no agent fails unless allowed ──");
{
  const { step } = await runStep("kill-by-trigger-pid", "kill_process", {}, { hostname: HOST, pid: 4242, processName: "ignored" });
  const acts = await actionsFor();
  const a = acts.find((x) => x.id === step?.output?.agentActionId);
  ok(step?.status === "success" && JSON.stringify(a?.params) === JSON.stringify({ pid: 4242 }), `host and pid taken from the trigger: params ${JSON.stringify(a?.params)}`);
  const none = await runStep("kill-nothing", "kill_process", { hostname: HOST });
  ok(none.step?.status === "failed" && /No pid or processName specified for kill_process/.test(String(none.step?.error)), `no pid and no name: "${none.step?.error}"`);
  const ghost = await runStep("kill-no-agent", "kill_process", { hostname: `ghost-${RUN}`, processName: "ncat" });
  ok(ghost.step?.status === "failed" && /enforced nothing for ghost-/.test(String(ghost.step?.error)) && /no live agent covers/.test(String(ghost.step?.error)), `no live agent: "${String(ghost.step?.error).slice(0, 110)}"`);
  const manual = await runStep("kill-no-agent-manual", "kill_process", { hostname: `ghost-${RUN}`, processName: "ncat", allowManualFallback: true });
  ok(manual.step?.status === "success" && manual.step.output?.action === "process_kill_requested" && manual.step.output?.effected === false, "…unless allowManualFallback records it for manual action");
  ok((await actionsFor()).length === 2, "the failed and manual runs queued nothing");
}

console.log("\n── 3. a protected target is refused ──");
{
  process.env.SOAR_PROTECTED_TARGETS = `${HOST},db01`;
  const { step } = await runStep("kill-protected", "kill_process", { hostname: HOST, processName: "ncat" });
  delete process.env.SOAR_PROTECTED_TARGETS;
  ok(step?.status === "failed" && /refused: target is listed in SOAR_PROTECTED_TARGETS/.test(String(step?.error)), `refused: "${String(step?.error).slice(0, 120)}"`);
  ok((await actionsFor()).length === 2, "…and nothing was queued");
}

console.log("\n── 4. agent_query dispatches a signed live query and can carry the answer into the run ──");
{
  const { pb, step } = await runStep("ask-ports", "agent_query", { hostname: HOST, queryType: "listening_ports", waitSecs: 0 });
  ok(step?.status === "success" && step.output?.action === "agent_query_dispatched" && typeof step.output?.batchId === "string", `dispatched: ${step?.output?.message ?? step?.error}`);
  const qs = await db.select().from(agentQueries).where(and(eq(agentQueries.tenantId, TENANT), eq(agentQueries.queryBatchId, String(step?.output?.batchId))));
  ok(qs.length === 1 && qs[0].agentId === agent.id && qs[0].queryType === "listening_ports" && qs[0].status === "pending" && String((qs[0] as any).signature ?? "").length > 20,
    "one pending, signed listening_ports query for the host's agent");
  const act = await pool.query(`SELECT metadata FROM agent_activity WHERE agent_id = $1 AND metadata->>'batchId' = $2 LIMIT 1`, [agent.id, String(step?.output?.batchId)]);
  ok(String(act.rows[0]?.metadata?.reason ?? "").includes(pb.name), `the audit activity carries the run as the reason ("${String(act.rows[0]?.metadata?.reason ?? "").slice(0, 80)}")`);

  // With waitSecs the step polls for the answer; the "agent" answers 1 s in.
  const answering = runStep("ask-processes-wait", "agent_query", { hostname: HOST, queryType: "processes", waitSecs: 20 });
  await new Promise((r) => setTimeout(r, 1000));
  for (let i = 0; i < 20; i++) {
    const pend = await db.select().from(agentQueries).where(and(eq(agentQueries.tenantId, TENANT), eq(agentQueries.agentId, agent.id), eq(agentQueries.queryType, "processes"), eq(agentQueries.status, "pending")));
    if (pend.length) {
      await db.update(agentQueries).set({ status: "completed", result: { rows: [{ name: "sshd", pid: 100 }, { name: "ncat", pid: 300 }] }, rowCount: 2, completedAt: new Date() } as any).where(eq(agentQueries.id, pend[0].id));
      break;
    }
    await new Promise((r) => setTimeout(r, 250));
  }
  const waited = await answering;
  ok(waited.step?.status === "success" && waited.step.output?.action === "agent_query_answered" && waited.step.output?.rowCount === 2 && Array.isArray(waited.step.output?.rows) && waited.step.output.rows.some((r: any) => r.name === "ncat"),
    `waited for the answer: ${waited.step?.output?.message ?? waited.step?.error}`);
  const ghost = await runStep("ask-no-agent", "agent_query", { hostname: `ghost-${RUN}`, queryType: "processes" });
  ok(ghost.step?.status === "failed" && /No live agent covers ghost-/.test(String(ghost.step?.error)), `no live agent: "${String(ghost.step?.error).slice(0, 100)}"`);
}

await cleanup();
console.log(`\n${failed ? "❌" : "✅"} soar-host-steps-kill-process-and-agent-query: ${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
