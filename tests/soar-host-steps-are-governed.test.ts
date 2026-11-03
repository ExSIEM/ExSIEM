/** ExSIEM — release regression test. */
/**
 * kill_process and agent_query (SOAR host steps, commit 89aa899) reached the
 * engine without the governance the other host actions carry. This gate pins
 * that they now have it, the way isolate_host / run_script have it:
 *
 *   1. an execution surface. kill_process had none, so surfaceOf() fell to its
 *      fail-closed default "external_integration" — and a playbook whose
 *      persisted policy refused CONTAINMENT but allowed external calls still
 *      killed processes. Live: that run queues nothing and records policyBlocked.
 *   2. the approver's identity. Both steps dispatched with requestedBy: null, so
 *      the signed agent action / query named nobody even on an approved run.
 *      Live: an approved run's agent_action and agent_query batch carry the
 *      APPROVER's user id (context.actor, DET-02).
 *   3. cancellation. agent_query can wait up to 300 s for its answer; the wait
 *      ignored the step's abort signal, so a timed-out or cancelled run kept
 *      polling. Live: askAgent returns promptly once its signal aborts. Both
 *      steps check the signal right before dispatch, as isolate_host does
 *      (pinned in the step bodies — no await precedes the check that a test
 *      could interleave an abort with).
 *   4. role checks. Their only manual routes (POST /api/agents/:id/actions and
 *      /queries) are requireAdmin, so authoring, importing, arming and approving
 *      a playbook carrying either needs an admin — ADMIN_ONLY_STEP_ACTIONS, read
 *      by each of the six run_script gate sites, pinned per handler.
 *
 * Shown to fail: drop `kill_process` from ACTION_SURFACE (1 goes red); put
 * `requestedBy: null` back in either step (2); drop the signal from askAgent's
 * loop (3); drop agent_query from ADMIN_ONLY_STEP_ACTIONS or any one route's
 * check (4).
 *
 * Needs DATABASE_URL for 1–3 (the repo runner provides a private clone).
 * Run: npx tsx tests/soar-host-steps-are-governed.test.ts
 */
import { randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { and, eq, sql } from "drizzle-orm";
import { requireLiveDb } from "./_require-live-db";

process.env.INGEST_QUEUE_MODE = "off";
process.env.FIELD_ENCRYPTION_KEY = process.env.FIELD_ENCRYPTION_KEY || "x".repeat(64);

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
let passed = 0;
let failed = 0;
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✅ ${msg}`); } else { failed++; console.log(`  ❌ ${msg}`); }
}

const surf = await import("../server/soarExecutionSurface");

console.log("\n── 1a. both steps are classified, and kill_process is containment ──");
{
  ok(surf.ACTION_SURFACE.kill_process === "containment", `kill_process is containment (got ${surf.ACTION_SURFACE.kill_process})`);
  ok(surf.ACTION_SURFACE.agent_query === "local", `agent_query reads the estate and changes nothing: local, like the ai_agent agent_live_query grant (got ${surf.ACTION_SURFACE.agent_query})`);
  const noContainment = { allowExternalActions: true, allowNotifications: true, allowContainmentActions: false };
  ok(!surf.isActionAllowed("kill_process", noContainment), "a policy that refuses containment refuses kill_process even while it allows external calls");
  ok(surf.isActionAllowed("kill_process", surf.PERMISSIVE_POLICY), "…and the permissive policy still allows it");
  ok(surf.isActionAllowed("agent_query", surf.RESTRICTIVE_POLICY), "agent_query (an investigation read) survives a read-only policy");
}

console.log("\n── 4. authoring, importing, arming and approving need an admin ──");
{
  for (const a of ["run_script", "kill_process", "agent_query"]) ok(surf.ADMIN_ONLY_STEP_ACTIONS.has(a), `${a} is in ADMIN_ONLY_STEP_ACTIONS`);
  ok(surf.adminOnlyStepAction([{ actionType: "enrichment" }, { actionType: "agent_query" }]) === "agent_query", "adminOnlyStepAction finds one among the steps");
  ok(surf.adminOnlyStepAction([{ actionType: "isolate_host" }, { actionType: "enrichment" }]) === null, "…and nothing in a playbook without one");

  // Per handler, not file-wide: each route body must consult the shared list.
  const routes = readFileSync(join(ROOT, "server", "routes.ts"), "utf8");
  const handler = (sig: string): string => {
    const i = routes.indexOf(sig);
    if (i < 0) return "";
    const next = routes.indexOf("\n  app.", i + sig.length);
    return routes.slice(i, next < 0 ? undefined : next);
  };
  const sites: Array<[string, string, RegExp]> = [
    ["create playbook", `app.post("/api/soar/playbooks", `, /adminOnlyStepAction\(steps[^)]*\)[\s\S]{0,80}if \(adminOnly && !\["admin", "superadmin"\]\.includes\(userRole\)\)/],
    ["arm playbook (PATCH)", `app.patch("/api/soar/playbooks/:id", `, /adminOnlyStepAction\(existingSteps[^)]*\)[\s\S]{0,80}if \(adminOnly && !roleAtLeast\(effectiveRoleFor\(req\), "admin"\)\)/],
    ["add step", `app.post("/api/soar/playbooks/:id/steps", `, /ADMIN_ONLY_STEP_ACTIONS\.has\(String\(actionType\)\) && !\["admin", "superadmin"\]\.includes\(req\.user\?\.role\)/],
    ["edit step", `app.patch("/api/soar/playbooks/:id/steps/:stepId", `, /ADMIN_ONLY_STEP_ACTIONS\.has\(String\(effectiveActionType\)\) && !\["admin", "superadmin"\]\.includes\(req\.user\?\.role\)/],
    ["approve execution", `app.patch("/api/soar/executions/:id", `, /adminOnlyStepAction\(pendingSteps[^)]*\)[\s\S]{0,80}if \(adminOnly && !roleAtLeast\(effectiveRoleFor\(req\), "admin"\)\)/],
    ["import playbook", `app.post("/api/soar/playbooks/import", `, /adminOnlyStepAction\(stepsData[^)]*\)[\s\S]{0,80}if \(adminOnly && !\["admin", "superadmin"\]\.includes\(userRole\)\)/],
  ];
  for (const [label, sig, re] of sites) {
    const body = handler(sig);
    ok(body.length > 0 && re.test(body), `${label}: the handler refuses a non-admin for any ADMIN_ONLY_STEP_ACTIONS step`);
  }
}

console.log("\n── 3a. both steps check the abort signal right before dispatch ──");
{
  const se = readFileSync(join(ROOT, "server", "soarEngine.ts"), "utf8");
  const caseBody = (name: string): string => {
    const i = se.indexOf(`      case "${name}": {`);
    const j = se.indexOf("\n      case \"", i + 10);
    return i < 0 ? "" : se.slice(i, j);
  };
  const kp = caseBody("kill_process");
  ok(/assertNotAborted\(signal, "kill_process"\);\s*\n\s*const kp = await dispatchHostAgentAction\(/.test(kp), "kill_process: assertNotAborted immediately before dispatchHostAgentAction");
  const aq = caseBody("agent_query");
  ok(/assertNotAborted\(signal, "agent_query"\);\s*\n\s*const aq = await askAgent\(/.test(aq) && /\bsignal,\s*\n\s*\}\);/.test(aq), "agent_query: assertNotAborted before askAgent, and the signal is handed to its wait");
}

if (!requireLiveDb("SOAR host step governance")) {
  console.log(`\nsoar-host-steps-are-governed: ${passed} passed, ${failed} failed — live half NOT VERIFIED (no database)`);
  process.exit(1);
}

const { db, pool } = await import("../server/db");
const { tenants, users, agents, agentActions, agentQueries, agentQueryBatches, soarPlaybooks, soarPlaybookSteps, soarPlaybookExecutions } = await import("../shared/schema");
const { executePlaybook } = await import("../server/soarEngine");
const { askAgent } = await import("../server/agentQueryPacks");

const TENANT = "soar-host-governed-test";
const RUN = randomUUID().slice(0, 8);
const HOST = `gov-host-${RUN}`;
const ADMIN_ID = `gov-admin-${RUN}`;
async function cleanup(): Promise<void> {
  await db.delete(soarPlaybookExecutions).where(eq(soarPlaybookExecutions.tenantId, TENANT));
  await db.delete(soarPlaybooks).where(eq(soarPlaybooks.tenantId, TENANT));
  await db.delete(agentActions).where(eq(agentActions.tenantId, TENANT));
  await db.delete(agentQueries).where(eq(agentQueries.tenantId, TENANT));
  await db.delete(agentQueryBatches).where(eq(agentQueryBatches.tenantId, TENANT));
  await pool.query(`DELETE FROM agent_activity WHERE agent_id IN (SELECT id FROM agents WHERE tenant_id = $1)`, [TENANT]);
  await pool.query(`DELETE FROM alerts WHERE tenant_id = $1`, [TENANT]);
  await db.delete(agents).where(eq(agents.tenantId, TENANT));
  await pool.query(`DELETE FROM audit_logs WHERE user_id IN (SELECT id FROM users WHERE tenant_id = $1)`, [TENANT]).catch(() => undefined);
  await db.delete(users).where(eq(users.tenantId, TENANT));
  await db.execute(sql`DELETE FROM tenants WHERE id = ${TENANT}`);
}
await cleanup().catch(() => undefined);
await db.insert(tenants).values({ id: TENANT, name: "soar host governance test", slug: TENANT, contactEmail: "test@example.com" } as any).onConflictDoNothing();
await db.insert(users).values({ id: ADMIN_ID, email: `${ADMIN_ID}@example.com`, role: "admin", tenantId: TENANT, isActive: true } as any);
const [agent] = await db.insert(agents).values({
  tenantId: TENANT, name: `agent-${RUN}`, hostname: HOST, type: "endpoint", apiKeyHash: "x", status: "active",
  lastSeen: new Date(), lastHeartbeatAt: new Date(), config: { enableActiveResponse: true, enableLiveQuery: true },
} as any).returning({ id: agents.id });

async function playbook(label: string, actionType: string, actionConfig: Record<string, unknown>, extra: Record<string, unknown> = {}) {
  const [pb] = await db.insert(soarPlaybooks).values({
    tenantId: TENANT, name: `gov ${label} ${RUN}`, description: label, category: "test", triggerType: "manual", isEnabled: true, ...extra,
  } as any).returning();
  await db.insert(soarPlaybookSteps).values([{
    playbookId: pb.id, stepOrder: 1, name: label, actionType, actionConfig, onSuccess: "continue", onFailure: "stop", timeoutSeconds: 30,
  }] as any);
  return pb;
}
const actionsFor = async () => db.select().from(agentActions).where(and(eq(agentActions.tenantId, TENANT), eq(agentActions.agentId, agent.id)));

try {
  console.log("\n── 1b. live: a persisted no-containment policy stops kill_process ──");
  {
    const pb = await playbook("kill-under-policy", "kill_process", { hostname: HOST, processName: "ncat" },
      { executionPolicy: { allowExternalActions: true, allowNotifications: true, allowContainmentActions: false } });
    const run = await executePlaybook(pb.id, null, "manual", undefined, undefined, {});
    const step = run.log?.[0] as any;
    ok(step?.status === "skipped" && step?.output?.policyBlocked === true && step?.output?.surface === "containment",
      `the step is refused as containment (status ${step?.status}, surface ${step?.output?.surface}, ${step?.output?.reason ?? step?.error ?? ""})`);
    ok((await actionsFor()).length === 0, "…and no kill_process action was queued");
  }

  console.log("\n── 2. live: an approved run's host actions name the approver ──");
  for (const [label, actionType, cfg] of [
    ["kill-approved", "kill_process", { hostname: HOST, processName: "ncat" }],
    ["ask-approved", "agent_query", { hostname: HOST, queryType: "listening_ports", waitSecs: 0 }],
  ] as Array<[string, string, Record<string, unknown>]>) {
    const pb = await playbook(label, actionType, cfg, { requiresApproval: true });
    const queued = await executePlaybook(pb.id, null, "manual", undefined, undefined, {});
    ok(queued.status === "waiting_approval", `${actionType}: the approval-gated run waits (${queued.status})`);
    // What PATCH /api/soar/executions/:id writes on approval, then its resume call.
    await db.update(soarPlaybookExecutions).set({ status: "approved", approvedBy: ADMIN_ID, approvedAt: new Date() } as any)
      .where(eq(soarPlaybookExecutions.id, queued.executionId));
    const run = await executePlaybook(pb.id, ADMIN_ID, "manual_approval", undefined, undefined, {}, queued.executionId);
    const step = run.log?.[0] as any;
    ok(step?.status === "success", `${actionType}: the approved run's step succeeded (${step?.output?.message ?? step?.error})`);
    if (actionType === "kill_process") {
      const a = (await actionsFor()).find((x) => x.id === step?.output?.agentActionId);
      ok(!!a && (a as any).requestedBy === ADMIN_ID, `kill_process: the signed agent action is requested by the approver (requestedBy ${(a as any)?.requestedBy})`);
    } else {
      const [b] = await db.select().from(agentQueryBatches).where(eq(agentQueryBatches.id, String(step?.output?.batchId)));
      const qs = await db.select().from(agentQueries).where(eq(agentQueries.queryBatchId, String(step?.output?.batchId)));
      ok(!!b && (b as any).requestedBy === ADMIN_ID && qs.length === 1 && (qs[0] as any).requestedBy === ADMIN_ID,
        `agent_query: the batch and the signed query are requested by the approver (batch ${(b as any)?.requestedBy}, query ${(qs[0] as any)?.requestedBy})`);
    }
  }

  console.log("\n── 3b. live: askAgent's wait stops when its signal aborts ──");
  {
    const ac = new AbortController();
    const t0 = Date.now();
    setTimeout(() => ac.abort(), 300);
    const r = await Promise.race([
      askAgent({ tenantId: TENANT, agentId: agent.id, queryType: "processes", params: {}, reason: "governance test", waitSecs: 30, signal: ac.signal }),
      new Promise<"hung">((res) => setTimeout(() => res("hung"), 8000)),
    ]);
    const ms = Date.now() - t0;
    ok(r !== "hung" && ms < 5000 && (r as any).ok === true && (r as any).answered === false,
      `returned ${ms} ms after dispatch with no answer, not after its 30 s wait (${r === "hung" ? "still waiting at 8 s" : `answered=${(r as any).answered}`})`);
  }
} finally {
  await cleanup().catch((e) => console.log(`  (cleanup: ${e?.message ?? e})`));
}

console.log(`\n${failed === 0 ? "✅" : "❌"} soar-host-steps-are-governed: ${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
