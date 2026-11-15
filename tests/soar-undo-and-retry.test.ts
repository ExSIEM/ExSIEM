/** ExSIEM — release regression test. */
/**
 * A containment can be undone, and a failed run can be retried from where it failed.
 *
 * WHERE THIS CAME FROM.
 *   - There was no list of what ExSIEM had isolated or blocked, and no way to
 *     lift one from the product. Only a containment with an authored duration
 *     was recorded at all, and when such a lease on an AGENT-applied isolation
 *     expired, the "lift" went to the EDR tier — the agent was never told, so
 *     the host stayed cut off while the record said it had been released.
 *   - A run that failed at step 3 could only be run again from step 1, which
 *     repeats every side effect before it. So nobody re-ran.
 *
 * WHAT IT HOLDS.
 *   UNDO
 *   1. Every effected containment is recorded, with or without a duration; a
 *      lease sets the expiry on that same record rather than adding a second.
 *   2. Undo of an agent-applied isolation queues `unisolate_host` on THAT agent,
 *      closes the record with who lifted it, and a second undo is refused.
 *   3. An expired lease on an agent-applied isolation is lifted by the agent too.
 *   4. An undo that cannot take effect leaves the record open, with the reason.
 *   5. A disabled account cannot be "undone", only marked re-enabled — and that
 *      is not available for a reversible action.
 *   6. Another tenant can neither see nor undo it.
 *   RETRY
 *   7. The planner refuses a changed playbook, an earlier jump, and starting
 *      past a failed step; it never trusts results supplied by the caller.
 *   8. A retry does not re-run the earlier step that succeeded (its side effect
 *      happens once), reuses its recorded result, re-runs set_variable, and
 *      completes from the failed step.
 *   9. The ordinary execute route cannot be made to skip steps with `_retry`.
 *
 * Shown to fail: make liftContainment ignore `via === "agent"` → sections 2 and
 * 3 fail (nothing is queued for the agent); drop the reuse block from the engine
 * loop → section 8 fails (the first step's side effect happens twice).
 *
 * Run: npx tsx --env-file=.env tests/soar-undo-and-retry.test.ts
 */
import "../server/bootTimezone";
import { randomUUID, randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { requireLiveDb } from "./_require-live-db";

if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = randomBytes(48).toString("hex");
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = randomBytes(32).toString("base64");
process.env.EXSIEM_OFFLINE = process.env.EXSIEM_OFFLINE || "true";

let passed = 0, failed = 0;
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); } else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}
const here = dirname(fileURLToPath(import.meta.url));
const src = (rel: string) => readFileSync(join(here, "..", rel), "utf8");

const rt = await import("../server/soarRetry");

console.log("\n── 7. the retry planner ──");
{
  const steps = [
    { id: "a", name: "Notify", actionType: "send_notification" },
    { id: "b", name: "Remember", actionType: "set_variable" },
    { id: "c", name: "Block", actionType: "block_ip" },
    { id: "d", name: "Ticket", actionType: "create_ticket" },
  ];
  const log = [
    { stepId: "a", stepName: "Notify", status: "success", output: { sent: true } },
    { stepId: "b", stepName: "Remember", status: "success", output: { variable: "x" } },
    { stepId: "c", stepName: "Block", status: "failed", output: { error: "no firewall" } },
  ];
  ok(rt.firstFailedStepId(log) === "c" && rt.firstFailedStepId([]) === null && rt.firstFailedStepId("nope") === null, "the default starting point is the first step that failed");
  const p = rt.planRetry({ of: "run-1", fromStepId: "c" }, log, steps);
  ok(p.ok && p.plan.fromIndex === 2 && p.plan.prior.get("a")?.status === "success" && p.plan.of === "run-1", "a plan starts at the failed step and knows the earlier results");
  ok(rt.rerunsOnRetry("set_variable") && rt.rerunsOnRetry("condition") && rt.rerunsOnRetry("query_logs") && rt.rerunsOnRetry("collect_evidence")
    && !["send_notification", "block_ip", "isolate_host", "disable_user", "create_case", "create_ticket", "api_call", "run_script", "tag_entity", "add_to_watchlist", "ai_agent", "wait"].some(rt.rerunsOnRetry),
    "only pure and read-only steps run again — nothing that acts, notifies, writes or waits");
  {
    const ctx: Record<string, any> = {};
    rt.restoreStepContext("enrichment", { ioc: "203.0.113.9" }, ctx);
    rt.restoreStepContext("create_case", { caseId: "case-1" }, ctx);
    rt.restoreStepContext("create_case", { caseId: "case-2" }, ctx);
    rt.restoreStepContext("send_notification", { sent: true }, ctx);
    ok(ctx.enrichmentResult?.ioc === "203.0.113.9" && ctx.caseId === "case-1" && Object.keys(ctx).length === 2,
      "a reused step's named slot is refilled from its recorded result (the enrichment a block targets, the case later steps address) and nothing else is invented");
  }
  const changed = rt.planRetry({ of: "run-1", fromStepId: "c" }, log, steps.filter((s) => s.id !== "a"));
  ok(!changed.ok && /playbook changed since that run/.test(changed.reason), `a playbook whose earlier step is gone is refused  [${!changed.ok ? changed.reason.slice(0, 70) : ""}]`);
  const gone = rt.planRetry({ of: "run-1", fromStepId: "zzz" }, log, steps);
  ok(!gone.ok && /not in this playbook any more/.test(gone.reason), "a starting step that no longer exists is refused");
  const jump = rt.planRetry({ of: "run-1", fromStepId: "c" }, log, steps.map((s) => (s.id === "a" ? { ...s, onSuccess: "goto_step" } : s)));
  ok(!jump.ok && /jumps to another step/.test(jump.reason), "an earlier step that jumps is refused rather than guessed at");
  const past = rt.planRetry({ of: "run-1", fromStepId: "d" }, log, steps);
  ok(!past.ok && /start from it instead/.test(past.reason), "starting past the step that failed is refused — it would silently drop it");
  ok(!rt.planRetry({ of: "run-1", fromStepId: "c" }, [], steps).ok, "a run with no recorded steps cannot be continued");
  ok(rt.retryRequestOf({ _retry: { of: "r", fromStepId: "s" } })?.of === "r" && rt.retryRequestOf({ _retry: { of: 1 } }) === null && rt.retryRequestOf(null) === null, "a malformed retry marker is not a retry");
  const stripped = rt.stripRetryMarker({ a: 1, _retry: { of: "r", fromStepId: "s", prior: [{ stepId: "a", status: "success" }] } });
  ok(stripped.a === 1 && !("_retry" in stripped), "the marker is removed from input that did not come through the retry route");
  const routes = src("server/routes.ts");
  ok(/const inputData = stripRetryMarker\(req\.body\.inputData\);/.test(routes), "9: the ordinary execute route strips it");
  ok(/app\.post\("\/api\/soar\/executions\/:id\/retry", apiLimiter, isAuthenticated, enforceTenantIsolation, requirePermission\("playbooks:execute"\)/.test(src("server/routes/soarRetryRoute.ts")) && /registerSoarRetryRoute\(app\);/.test(routes),
    "the retry route needs the same permission as running the playbook, checked after tenant isolation");
  ok(/prior: Map<string, PriorResult>/.test(src("server/soarRetry.ts")) && !/_retry\??\.prior/.test(src("server/soarEngine.ts") + src("server/soarRetry.ts").replace(/\/\*[\s\S]*?\*\//g, "")),
    "…and earlier results are read from the stored run, never from the request");
  const rc = src("server/routes/responseCenterRoutes.ts");
  ok(/app\.post\("\/api\/soar\/containments\/:id\/undo", apiLimiter, isAuthenticated, requireAnalyst, enforceTenantIsolation/.test(rc), "undo is analyst-and-up and tenant-isolated");
  const card = src("client/src/components/response/ContainmentsCard.tsx"), run = src("client/src/pages/response-run.tsx");
  ok(/title: "Still in force"/.test(card) && /min-h-11/.test(card) && /button-retry-run/.test(run) && /text-run-retry-unavailable/.test(run), "the page says when an undo did not take effect, and why a retry is not offered");
}

if (!requireLiveDb("undo and retry")) { console.log(`\n${passed} passed, ${failed} failed (database part skipped)`); process.exit(failed ? 1 : 0); }

const { db } = await import("../server/db");
const { sql, eq, and } = await import("drizzle-orm");
const { tenants, agents, agentActions, soarPlaybooks, soarPlaybookSteps, soarPlaybookExecutions } = await import("../shared/schema");
const cd = await import("../server/containmentDispatch");
const { executePlaybook } = await import("../server/soarEngine");
const { buildRunDetail, buildResponseCenter } = await import("../server/soarResponseCenter");

const RUN = randomUUID().slice(0, 8);
const T = `ur-${RUN}`, OTHER = `ur-other-${RUN}`;
const HOST = `wks-${RUN}`;
const A = randomUUID();

async function cleanup() {
  for (const t of [T, OTHER]) {
    await db.execute(sql`DELETE FROM containment_leases WHERE tenant_id = ${t}`).catch(() => undefined);
    await db.execute(sql`DELETE FROM agent_actions WHERE tenant_id = ${t}`).catch(() => undefined);
    await db.execute(sql`UPDATE alerts SET playbook_execution_id = NULL WHERE tenant_id = ${t}`).catch(() => undefined);
    await db.execute(sql`DELETE FROM soar_playbook_executions WHERE tenant_id = ${t}`).catch(() => undefined);
    await db.execute(sql`DELETE FROM soar_playbooks WHERE tenant_id = ${t}`).catch(() => undefined);
    await db.execute(sql`DELETE FROM case_timeline WHERE case_id IN (SELECT id FROM cases WHERE tenant_id = ${t})`).catch(() => undefined);
    await db.execute(sql`DELETE FROM cases WHERE tenant_id = ${t}`).catch(() => undefined);
    await db.execute(sql`DELETE FROM alerts WHERE tenant_id = ${t}`).catch(() => undefined);
    await db.execute(sql`DELETE FROM agent_activity WHERE agent_id IN (SELECT id FROM agents WHERE tenant_id = ${t})`).catch(() => undefined);
    await db.execute(sql`DELETE FROM agents WHERE tenant_id = ${t}`).catch(() => undefined);
    await db.execute(sql`DELETE FROM audit_logs WHERE tenant_id = ${t}`).catch(() => undefined);
  }
  await db.execute(sql`DELETE FROM users WHERE id = ${A}`).catch(() => undefined);
  for (const t of [T, OTHER]) await db.execute(sql`DELETE FROM tenants WHERE id = ${t}`).catch(() => undefined);
}
await cd.ensureContainmentLeaseTable();
await cleanup();
for (const t of [T, OTHER]) await db.insert(tenants).values({ id: t, name: `undo retry test ${t}`, slug: t, contactEmail: "test@example.com" } as any).onConflictDoNothing();
await db.execute(sql`INSERT INTO users (id, email, first_name, last_name, role, tenant_id, is_active) VALUES (${A}, ${`${A}@example.test`}, 'Ana', 'Tester', 'analyst', ${T}, true)`);
const [agent] = await db.insert(agents).values({
  tenantId: T, name: `agent-${RUN}`, hostname: HOST, type: "endpoint", apiKeyHash: "x", status: "active",
  lastSeen: new Date(), lastHeartbeatAt: new Date(), config: { enableActiveResponse: true },
} as any).returning({ id: agents.id });
const queued = async () => db.select().from(agentActions).where(and(eq(agentActions.tenantId, T), eq(agentActions.agentId, agent.id)));
const records = async (t = T) => (await db.execute(sql`SELECT * FROM containment_leases WHERE tenant_id = ${t} ORDER BY created_at`) as any).rows as any[];

try {
  console.log("\n── 1. every effected containment is recorded ──");
  const iso = await cd.dispatchContainment(T, "isolate_host", HOST, { reason: "test isolate", requestedBy: A });
  let rows = await records();
  ok(iso.effected && iso.via === "agent" && iso.agentId === agent.id, `isolated by the covering agent (${iso.detail.slice(0, 60)})`);
  ok(rows.length === 1 && rows[0].verb === "isolate_host" && rows[0].expires_at === null && rows[0].agent_id === agent.id && rows[0].requested_by === A && rows[0].lifted_at === null,
    "…and recorded with no expiry, the agent that applied it and who asked — no duration needed");
  await cd.recordContainmentLease({ tenantId: T, verb: "isolate_host", target: HOST, via: "agent", reason: "test isolate", expiresAt: new Date(Date.now() + 3_600_000) });
  rows = await records();
  ok(rows.length === 1 && rows[0].expires_at !== null && rows[0].agent_id === agent.id, "a lease sets the expiry on that record instead of adding a second one");
  const miss = await cd.dispatchContainment(T, "isolate_host", `ghost-${RUN}`, { reason: "nothing covers it", requestedBy: A });
  ok(!miss.effected && (await records()).length === 1, "a containment that did not take effect is not recorded as one");
  const listed = await cd.listContainments(T);
  ok(listed.active.length === 1 && listed.active[0].target === HOST && listed.active[0].canUndo === true && (await cd.listContainments(OTHER)).active.length === 0, "it is listed as in force — for its own tenant only");

  console.log("\n── 2. undo goes back through the agent that applied it ──");
  const id = rows[0].id as string;
  const foreign = await cd.undoContainment({ tenantId: OTHER, id, userId: A });
  ok(!foreign.ok && foreign.status === 404, "another tenant cannot undo it");
  const anon = await cd.undoContainment({ tenantId: T, id, userId: undefined });
  ok(!anon.ok && anon.status === 401, "an undo needs a signed-in person");
  const wrongKind = await cd.undoContainment({ tenantId: T, id, userId: A, manual: true });
  ok(!wrongKind.ok && wrongKind.status === 400, "a reversible action cannot be merely 'marked' lifted");
  const undone = await cd.undoContainment({ tenantId: T, id, userId: A });
  const acts = await queued();
  const lift = acts.find((a) => a.actionType === "unisolate_host");
  ok(undone.ok && !!lift && lift.status === "pending" && String(lift.signature ?? "").length > 20 && /undone by/.test(String(lift.reason)),
    `undo queued a signed unisolate_host on the same agent: ${undone.ok ? undone.detail.slice(0, 70) : (undone as any).message}`);
  rows = await records();
  ok(rows[0].lifted_at !== null && rows[0].lifted_by === A && /queued unisolate_host/.test(String(rows[0].lift_detail)), "the record is closed, with who lifted it and how");
  const twice = await cd.undoContainment({ tenantId: T, id, userId: A });
  ok(!twice.ok && twice.status === 409 && (await queued()).filter((a) => a.actionType === "unisolate_host").length === 1, "a second undo is refused and queues nothing");
  const after = await cd.listContainments(T);
  ok(after.active.length === 0 && after.lifted.some((c) => c.id === id && c.liftedBy === A), "it moves from 'in force' to 'lifted'");

  console.log("\n── 3. an expired lease on an agent's isolation is lifted by the agent ──");
  await cd.dispatchContainment(T, "isolate_host", HOST, { reason: "second isolate", requestedBy: A });
  await cd.recordContainmentLease({ tenantId: T, verb: "isolate_host", target: HOST, via: "agent", expiresAt: new Date(Date.now() - 60_000) });
  const before3 = (await queued()).filter((a) => a.actionType === "unisolate_host").length;
  await cd.sweepExpiredContainments();
  const after3 = (await queued()).filter((a) => a.actionType === "unisolate_host").length;
  rows = await records();
  const swept = rows.find((r) => r.reason === "second isolate");
  ok(after3 === before3 + 1 && swept?.lifted_at !== null && /queued unisolate_host/.test(String(swept?.lift_detail)), "the sweep tells the agent to release the host, and only then records it as lifted");

  console.log("\n── 4. an undo that cannot take effect leaves it in force ──");
  await db.execute(sql`INSERT INTO containment_leases (tenant_id, verb, target, via, reason, requested_by) VALUES (${T}, 'block_ip', '203.0.113.50', 'fortigate:addrgrp-add', 'test block', ${A})`);
  const blockId = (await records()).find((r) => r.verb === "block_ip")!.id as string;
  const stuck = await cd.undoContainment({ tenantId: T, id: blockId, userId: A });
  const stuckRow = (await records()).find((r) => r.id === blockId)!;
  ok(!stuck.ok && stuck.status === 502 && /still in force/i.test(stuck.message), `no firewall is configured here, so the unblock cannot happen — and the answer says so  [${!stuck.ok ? stuck.message.slice(0, 80) : ""}]`);
  ok(stuckRow.lifted_at === null && stuckRow.lifted_by === null && String(stuckRow.lift_detail ?? "").length > 0, "…the record stays open, with the reason on it");

  console.log("\n── 5. a disabled account ──");
  await db.execute(sql`INSERT INTO containment_leases (tenant_id, verb, target, via, reason, requested_by) VALUES (${T}, 'disable_user', 'jrivera', 'okta', 'test disable', ${A})`);
  const userRow = (await records()).find((r) => r.verb === "disable_user")!;
  const noReverse = await cd.undoContainment({ tenantId: T, id: userRow.id, userId: A });
  ok(!noReverse.ok && noReverse.status === 409 && /cannot re-enable an account/.test(noReverse.message), "ExSIEM does not claim it can re-enable an account");
  const marked = await cd.undoContainment({ tenantId: T, id: userRow.id, userId: A, manual: true });
  ok(marked.ok && /done outside ExSIEM/.test(marked.detail) && (await cd.listContainments(T)).active.every((c) => c.verb !== "disable_user"), "it can be marked re-enabled, and the record says a person did it elsewhere");
  const center = await buildResponseCenter(T, A);
  ok(center.containments.some((c) => c.verb === "block_ip" && c.requestedByName === "Ana Tester" && !!c.liftDetail) && center.containmentsLifted.length >= 2 && (await buildResponseCenter(OTHER, A)).containments.length === 0,
    "the Response payload carries what is in force (with the failed-lift reason and who asked) and what was lifted");

  console.log("\n── 8. a retry does not repeat what already succeeded ──");
  const [pb] = await db.insert(soarPlaybooks).values({ tenantId: T, name: `Retry ${RUN}`, description: "test", category: "test", triggerType: "manual", isEnabled: true } as any).returning();
  const stepRows = await db.insert(soarPlaybookSteps).values([
    { playbookId: pb.id, stepOrder: 1, name: "Open a case", actionType: "create_case", actionConfig: { title: `Retry case ${RUN}` }, onSuccess: "continue", onFailure: "stop", timeoutSeconds: 30 },
    { playbookId: pb.id, stepOrder: 2, name: "Remember the verdict", actionType: "set_variable", actionConfig: { name: "verdict", value: "malicious" }, onSuccess: "continue", onFailure: "stop", timeoutSeconds: 30 },
    { playbookId: pb.id, stepOrder: 3, name: "Isolate", actionType: "isolate_host", actionConfig: { hostname: "{{triggerData.host}}" }, onSuccess: "continue", onFailure: "stop", timeoutSeconds: 30 },
    { playbookId: pb.id, stepOrder: 4, name: "Record it", actionType: "set_variable", actionConfig: { name: "done", value: "{{verdict}} in {{caseId}}" }, onSuccess: "continue", onFailure: "stop", timeoutSeconds: 30 },
  ] as any).returning();
  // First run: the host named by the trigger has no agent, so step 3 fails.
  const first = await executePlaybook(pb.id, A, "manual", undefined, undefined, { host: `ghost-${RUN}` });
  const firstLog = first.log as any[];
  ok(first.status === "failed" && firstLog[0]?.status === "success" && firstLog[1]?.status === "success" && firstLog[2]?.status === "failed" && firstLog.length === 3,
    `the first run did steps 1 and 2 and failed at step 3  [${firstLog.map((l) => l.status).join(", ")}]`);
  const casesNow = async () => Number(((await db.execute(sql`SELECT count(*)::int AS n FROM cases WHERE tenant_id = ${T}`)) as any).rows[0].n);
  const firstCaseId = firstLog[0]?.output?.caseId as string;
  ok(typeof firstCaseId === "string" && (await casesNow()) === 1, "…and step 1 opened one case");
  const detail = await buildRunDetail(first.executionId, T, A);
  ok(!!detail?.retry && "fromStepId" in detail.retry && detail.retry.fromStepId === stepRows[2].id && detail.retry.fromStepName === "Isolate" && detail.retry.reuses === 1,
    "the run offers a retry from 'Isolate' and says one earlier step will not run again");
  // The cause is fixed (the trigger host now has an agent) and the run is retried.
  await db.update(soarPlaybookExecutions).set({ inputData: { host: HOST } }).where(eq(soarPlaybookExecutions.id, first.executionId));
  const isolatesBefore = (await queued()).filter((a) => a.actionType === "isolate_host").length;
  const retried = await executePlaybook(pb.id, A, "manual", undefined, undefined, { host: HOST, _retry: { of: first.executionId, fromStepId: stepRows[2].id } });
  const log = retried.log as any[];
  ok(log[0]?.status === "skipped" && log[0]?.output?.reusedFromRun === first.executionId && /not run again/.test(String(log[0]?.output?.reason)),
    "step 1 was not run again — the log says its earlier result is reused");
  ok(log[1]?.status === "success" && log[2]?.status === "success" && log[3]?.status === "success" && retried.status === "completed",
    `set_variable ran again, and the run completed from the failed step  [${log.map((l) => l.status).join(", ")} → ${retried.status}]`);
  ok((await casesNow()) === 1, "…so there is still ONE case, not two");
  ok(log[3]?.output && JSON.stringify(log[3].output).includes(`malicious in ${firstCaseId}`), "the later step sees the variable step 2 set AND the case step 1 opened in the earlier run");
  ok((await queued()).filter((a) => a.actionType === "isolate_host").length === isolatesBefore + 1, "the step that had failed ran for real, once");
  const again = await buildRunDetail(retried.executionId, T, A);
  ok(again?.retryOf === first.executionId && again?.retry === null && again?.steps[0]?.state === "skipped" && /not run again/.test(String(again?.steps[0]?.note)),
    "the new run records which run it continues, shows the reused step as not run, and offers no retry of its own");

  // A retry naming a run of ANOTHER playbook, or one that did not fail, is refused by the engine.
  const [other] = await db.insert(soarPlaybooks).values({ tenantId: T, name: `Other ${RUN}`, description: "test", category: "test", triggerType: "manual", isEnabled: true } as any).returning();
  const [o1] = await db.insert(soarPlaybookSteps).values([{ playbookId: other.id, stepOrder: 1, name: "Only", actionType: "set_variable", actionConfig: { name: "a", value: "b" }, onSuccess: "continue", onFailure: "stop", timeoutSeconds: 30 }] as any).returning();
  const cross = await executePlaybook(other.id, A, "manual", undefined, undefined, { _retry: { of: first.executionId, fromStepId: o1.id } });
  ok(cross.status === "failed" && /Retry refused: the earlier run was not found for this playbook/.test(JSON.stringify(cross.log)), "a retry pointing at another playbook's run fails with the reason, and runs nothing");
  const notFailed = await executePlaybook(pb.id, A, "manual", undefined, undefined, { host: HOST, _retry: { of: retried.executionId, fromStepId: stepRows[2].id } });
  ok(notFailed.status === "failed" && /not a failed run/.test(JSON.stringify(notFailed.log)) && (await queued()).filter((a) => a.actionType === "isolate_host").length === isolatesBefore + 1,
    "…and so does one pointing at a run that completed — nothing is isolated again");
} finally {
  await cleanup();
}

console.log(`\n${failed === 0 ? "✅" : "❌"} soar-undo-and-retry: ${passed} passed, ${failed} failed`);
process.exit(failed === 0 ? 0 : 1);
