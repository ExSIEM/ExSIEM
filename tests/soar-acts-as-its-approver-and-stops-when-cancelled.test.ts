/** ExSIEM — release regression test. */
/**
 * SOAR automated response runs as, and is attributed to, a real principal;
 * an approval binds to its approver; a cancel stops pending side effects.
 * Assessment 110 detection findings DET-01..DET-06.
 *
 *   DET-01  A grant written as {{triggerData.grant}} passed the execution-
 *           policy gate as "local" (it was judged on the authored text) and
 *           resolved into block_ip at run time. Now: a templated grant is
 *           classified as containment, refused by the step, and the policy is
 *           re-applied to the RESOLVED config inside executeStep.
 *   DET-02  An approval-gated ai_agent step ran as a synthesised
 *           `{userId: null, role: "admin"}` whoever approved it. Now the run
 *           acts as its approver (users.role re-read at execution), the
 *           approval route requires the role the agent's grants need, and a
 *           run with no recorded approver runs read-only.
 *   DET-03  inputData.offenseId overrode the tenant-verified trigger entity
 *           and ai_triage wrote its note to that offense in any tenant. Now
 *           the hydrated identity keys win and the note insert is tenant-
 *           guarded on the offense.
 *   DET-04  An abort that landed during the model call still dispatched the
 *           tool the model named; an operator cancel was read only between
 *           steps. Now the runtime re-checks after every await and before the
 *           effect, and the engine watches the row while a step runs.
 *   DET-05  Triage confidence was rounded to 3 dp before the threshold
 *           compare (0.8496 → 0.85 → auto) and Number(true) = 1.
 *   DET-06  create_ticket with ticketSystem jira/servicenow was "local".
 *
 * Unit sections need nothing; the engine section needs DATABASE_URL.
 * Run: DATABASE_URL=… npx tsx tests/soar-acts-as-its-approver-and-stops-when-cancelled.test.ts
 */
import { randomBytes, randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { requireLiveDb } from "./_require-live-db";

if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = randomBytes(48).toString("hex");
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = randomBytes(32).toString("base64");
const LIVE = !!process.env.DATABASE_URL;
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@localhost:5432/t";
process.env.EXSIEM_OFFLINE = process.env.EXSIEM_OFFLINE || "true";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}
const section = (t: string) => console.log(`\n=== ${t} ===`);

const surface = await import("../server/soarExecutionSurface");
const steps = await import("../server/soarAiSteps");
const rt = await import("../server/aiAgentRuntime");
const identity = await import("../server/aiAgentIdentity");

// ── DET-01 / DET-06: the surface map ─────────────────────────────────────────
section("DET-01/06 a step is classified by what it can become, not by its text");
{
  const R = surface.RESTRICTIVE_POLICY;
  ok(surface.surfaceOf("ai_agent", { grant: "{{triggerData.grant}}" }) === "containment", "a templated grant (string) is containment");
  ok(surface.surfaceOf("ai_agent", { grantedActions: ["{{triggerData.g}}"] }) === "containment", "a templated grant (array member) is containment");
  ok(!surface.isActionAllowed("ai_agent", R, { goal: "x", grant: "{{triggerData.grant}}" }), "…so a local-only policy refuses it");
  ok(surface.surfaceOf("ai_agent", { grant: ["create_ticket"] }) === "local", "near-miss: a literal ticket-only grant stays local");
  ok(surface.surfaceOf("ai_agent", { goal: "{{triggerData.title}}" }) === "local", "near-miss: a template in the GOAL is not a grant");
  ok(surface.surfaceOf("create_ticket", { ticketSystem: "jira" }) === "external_integration", "create_ticket → Jira is external");
  ok(surface.surfaceOf("create_ticket", { ticketSystem: " ServiceNow " }) === "external_integration", "create_ticket → ServiceNow (any case/space) is external");
  ok(surface.surfaceOf("create_ticket", { ticketSystem: "{{triggerData.ts}}" }) === "external_integration", "a templated ticketSystem is external (fail closed)");
  ok(!surface.isActionAllowed("create_ticket", R, { ticketSystem: "jira" }), "…and a local-only policy refuses it");
  ok(surface.surfaceOf("create_ticket", { title: "t" }) === "local", "near-miss: an ExSIEM-only ticket stays local");
  ok(surface.surfaceOf("create_ticket", { ticketSystem: "" }) === "local", "near-miss: an empty ticketSystem stays local");
}

// ── DET-01 / DET-02: the agent step's principal ──────────────────────────────
section("DET-01/02 the agent step acts as its approver, with literal grants only");
{
  const ctxBase = { tenantId: "t-1", playbookName: "pb", executionId: "e-1", triggerEntityType: "alert", triggerEntityId: "a-1", triggerData: { grant: "block_ip" } };
  const captured: any[] = [];
  const fakeRun = async (spec: any, principal: any) => {
    captured.push({ spec, principal });
    const { granted, refused } = identity.resolveGrantedCapabilities({ grantedActions: spec.grantedActions }, principal.role);
    return { runId: "r", instanceId: null, status: "completed", stoppedBecause: null, result: null, steps: [], granted, refusedGrants: refused, toolsOffered: [], model: null, taskType: "agent_run", turns: 0, tokensApprox: 0, limits: rt.AGENT_LIMIT_DEFAULTS, limitWarnings: [], durationMs: 0 } as any;
  };
  const admin = { approvedBy: "u-admin", role: "admin", approvedAt: null };
  const analyst = { approvedBy: "u-analyst", role: "analyst", approvedAt: null };

  // The assessor's reproduction: authored {{triggerData.grant}}, resolved to block_ip.
  const authored = { goal: "Investigate", tools: "all", grant: "{{triggerData.grant}}" };
  const resolved = { goal: "Investigate", tools: "all", grant: "block_ip" };
  const t1 = await steps.runAiAgentStep({ ...ctxBase, playbookRequiresApproval: true, approval: admin }, resolved, { runAgent: fakeRun, authoredConfig: authored });
  ok(captured[0].spec.grantedActions.length === 0, "templated grant: nothing is granted even though it resolved to block_ip");
  ok(t1.refusedGrants.some((r: any) => /literal capability/.test(r.reason)), "…and the refusal says why");
  ok(captured[0].principal.role === null, "…and the run carries no role to act with");

  const t2 = await steps.runAiAgentStep({ ...ctxBase, playbookRequiresApproval: true, approval: analyst }, { goal: "g", grant: ["block_ip", "isolate_host", "run_playbook", "create_ticket"] }, { runAgent: fakeRun });
  ok(captured[1].principal.userId === "u-analyst" && captured[1].principal.role === "analyst", "an analyst's approval: the agent runs as that analyst, not as a synthesised admin");
  ok(t2.granted.join() === "create_ticket", "…so only the analyst-level capability survives");
  ok(["block_ip", "isolate_host", "run_playbook"].every((c) => t2.refusedGrants.some((r: any) => r.capability === c && /requires role admin/.test(r.reason))), "…and block_ip/isolate_host/run_playbook are refused for the role");

  const t3 = await steps.runAiAgentStep({ ...ctxBase, playbookRequiresApproval: true, approval: admin }, { goal: "g", grant: ["block_ip"] }, { runAgent: fakeRun });
  ok(captured[2].principal.userId === "u-admin" && captured[2].principal.role === "admin" && t3.granted.join() === "block_ip", "positive: an admin's approval grants block_ip, attributed to that admin");

  const t4 = await steps.runAiAgentStep({ ...ctxBase, playbookRequiresApproval: true }, { goal: "g", grant: ["block_ip"] }, { runAgent: fakeRun });
  ok(captured[3].spec.grantedActions.length === 0 && t4.refusedGrants.some((r: any) => /no recorded approver/.test(r.reason)), "an approval-gated playbook whose run has no recorded approver runs read-only");

  const t5 = await steps.runAiAgentStep({ ...ctxBase, playbookRequiresApproval: true, approval: { approvedBy: "u-gone", role: null, approvedAt: null } }, { goal: "g", grant: ["block_ip"] }, { runAgent: fakeRun });
  ok(captured[4].spec.grantedActions.length === 0 && t5.refusedGrants.some((r: any) => /no longer an active member/.test(r.reason)), "an approver who lost their membership carries no authority");

  await steps.runAiAgentStep({ ...ctxBase, playbookRequiresApproval: true, approval: admin }, { goal: "g", tools: "read_only", grant: ["create_ticket"] }, { runAgent: fakeRun, authoredConfig: { goal: "g", tools: "{{triggerData.tools}}", grant: ["create_ticket"] } });
  ok(captured[5].spec.tools === "read_only", "a templated toolset falls back to read-only");
}

// ── DET-04: abort during the model call ──────────────────────────────────────
section("DET-04 a cancel or deadline during an await stops the effect");
{
  const mkDeps = (opts: { onChat?: () => void; onVerify?: () => void; now?: () => number }) => {
    const calls = { effects: 0 };
    let n = 0;
    const deps: any = {
      now: opts.now ?? (() => 100), estimateTokens: () => 1,
      catalog: () => [{ name: "block_ip", description: "stub", parameters: "ip", sideEffect: true }],
      chat: async () => { n++; opts.onChat?.(); return n === 1 ? { content: JSON.stringify({ tool: "block_ip", params: { ip: "192.0.2.10" } }), modelUsed: "stub" } : { content: JSON.stringify({ finish: { summary: "done" } }), modelUsed: "stub" }; },
      identity: async () => ({ instanceId: "stub", verify: async () => { opts.onVerify?.(); return { allowed: true, reason: "ok", stage: "allow" }; }, release: async () => {} }),
      authorize: () => ({ allowed: true }), recordProvenance: async () => {},
      runSideEffect: async () => { calls.effects++; return { actionName: "block_ip", success: true, summary: "stub", data: null, duration: 0 }; },
      runReadOnly: async () => ({ actionName: "x", success: true, summary: "", data: null, duration: 0 }),
      audit: async () => {},
    };
    return { deps, calls };
  };
  const principal = { tenantId: "t-1", userId: "u-admin", role: "admin", source: "playbook" } as any;
  const spec = { goal: "probe", tools: "all", grantedActions: ["block_ip"] } as any;

  const ac1 = new AbortController();
  const a = mkDeps({ onChat: () => ac1.abort() });
  const r1 = await rt.runAgentTask(spec, principal, a.deps, ac1.signal);
  ok(a.calls.effects === 0, `abort during the model call: the named tool is not dispatched (effects ${a.calls.effects}) — the assessor's agent_abort_after_model`);
  ok(r1.status === "stopped", `…and the run reports stopped (got ${r1.status})`);

  const ac2 = new AbortController();
  const b = mkDeps({ onVerify: () => ac2.abort() });
  const r2 = await rt.runAgentTask(spec, principal, b.deps, ac2.signal);
  ok(b.calls.effects === 0 && r2.steps[0]?.outcome === "refused" && /cancelled/.test(r2.steps[0]?.summary ?? ""), "abort during gateway verification: refused before the effect");

  let clock = 0;
  const c = mkDeps({ now: () => clock, onChat: () => { clock = 10_000_000; } });
  const r3 = await rt.runAgentTask({ ...spec, limits: { maxSeconds: 30 } }, principal, c.deps);
  ok(c.calls.effects === 0 && r3.status === "limit_reached", `the time cap passing during the model call stops the run before the effect (effects ${c.calls.effects}, ${r3.status})`);

  const d = mkDeps({});
  const r4 = await rt.runAgentTask(spec, principal, d.deps);
  ok(d.calls.effects === 1 && r4.status === "completed", "positive control: with no cancel the granted, verified tool runs once");

  const { runCatalogAction } = await import("../server/agenticAI");
  const ac5 = new AbortController(); ac5.abort();
  const r5 = await runCatalogAction("block_ip", { ip: "192.0.2.10" }, { tenantId: "t-1", signal: ac5.signal } as any);
  ok(r5.success === false && r5.data?.cancelled === true, "runCatalogAction refuses to dispatch on an aborted signal");
}

// ── DET-05: triage confidence ────────────────────────────────────────────────
section("DET-05 confidence is a number, compared at full precision");
{
  const parse = (c: unknown) => steps.parseTriageVerdict(JSON.stringify({ verdict: "false_positive", confidence: c, summary: "s" }));
  const p1 = parse(0.8496);
  ok(p1.ok && steps.decideTriage((p1 as any).verdict, 0.85) === "human_review", "0.8496 under a 0.85 threshold is human review (was rounded to 0.85 → auto)");
  const p2 = parse(0.85);
  ok(p2.ok && steps.decideTriage((p2 as any).verdict, 0.85) === "auto_false_positive", "positive: 0.85 at a 0.85 threshold is automated");
  ok(p1.ok && (p1 as any).verdict.confidence === 0.8496, "the stored confidence keeps its precision");
  for (const bad of [true, false, null, "", "  ", "high", [0.9], { v: 1 }]) ok(!parse(bad).ok, `confidence ${JSON.stringify(bad)} is refused, not coerced`);
  const p3 = parse("0.9");
  ok(p3.ok && (p3 as any).verdict.confidence === 0.9, "a numeric string is accepted (documented)");
  const p4 = parse(85);
  ok(p4.ok && (p4 as any).verdict.confidence === 0.85, "0–100 scale still reads as a percentage");
}

// ── Source pins for the parts that run inside the HTTP route ─────────────────
section("approval route: the approver must hold the role the agent's grants need");
{
  const routes = readFileSync(join(ROOT, "server/routes.ts"), "utf8");
  const at = routes.indexOf('app.patch("/api/soar/executions/:id"');
  const body = routes.slice(at, at + 6000);
  ok(at > 0 && /actionType === "ai_agent"/.test(body) && /capabilityMinRole\(g\)/.test(body) && /roleAtLeast\(effectiveRoleFor\(req\), need\)/.test(body),
    "PATCH /api/soar/executions/:id checks ai_agent grants against capabilityMinRole before approving");
  ok(identity.capabilityMinRole("block_ip") === "admin" && identity.capabilityMinRole("create_ticket") === "analyst" && identity.capabilityMinRole("nope") === null, "capabilityMinRole reads the identity layer's own table");
}

// ── Live engine ──────────────────────────────────────────────────────────────
if (LIVE && requireLiveDb("the SOAR engine section")) {
  const { db } = await import("../server/db");
  const { sql } = await import("drizzle-orm");
  const { executePlaybook } = await import("../server/soarEngine");
  const T = `det-soar-${randomUUID().slice(0, 8)}`, T2 = `${T}-other`;
  const admin = randomUUID(), analyst = randomUUID(), requester = randomUUID();
  const q = async (s: any) => db.execute(s);
  const cleanup = async () => {
    for (const t of [T, T2]) {
      await q(sql`DELETE FROM offense_activities WHERE offense_id IN (SELECT id FROM offenses WHERE tenant_id = ${t})`).catch(() => {});
      await q(sql`DELETE FROM soar_playbook_executions WHERE tenant_id = ${t}`).catch(() => {});
      await q(sql`DELETE FROM soar_playbook_steps WHERE playbook_id IN (SELECT id FROM soar_playbooks WHERE tenant_id = ${t})`).catch(() => {});
      await q(sql`DELETE FROM soar_playbooks WHERE tenant_id = ${t}`).catch(() => {});
      await q(sql`DELETE FROM offenses WHERE tenant_id = ${t}`).catch(() => {});
    }
    await q(sql`DELETE FROM users WHERE id IN (${admin}, ${analyst}, ${requester})`).catch(() => {});
    for (const t of [T, T2]) await q(sql`DELETE FROM tenants WHERE id = ${t}`).catch(() => {});
  };
  try {
    for (const t of [T, T2]) await q(sql`INSERT INTO tenants (id, name, contact_email) VALUES (${t}, ${t}, ${t + "@x.test"})`);
    await q(sql`INSERT INTO users (id, email, tenant_id, role, is_active) VALUES (${admin}, ${admin + "@x.test"}, ${T}, 'admin', true), (${analyst}, ${analyst + "@x.test"}, ${T}, 'analyst', true), (${requester}, ${requester + "@x.test"}, ${T}, 'analyst', true)`);
    const own = randomUUID(), foreign = randomUUID();
    await q(sql`INSERT INTO offenses (id, title, description, severity, category, source, status, tenant_id) VALUES (${own}, 'own', 'd', 'high', 'test', 'test', 'open', ${T}), (${foreign}, 'foreign', 'd', 'high', 'test', 'test', 'open', ${T2})`);
    const mkPlaybook = async (stepsDef: Array<{ actionType: string; config: any; onFailure?: string }>, o: { approval?: boolean; policy?: any } = {}) => {
      const id = randomUUID();
      await q(sql`INSERT INTO soar_playbooks (id, name, category, trigger_type, is_enabled, requires_approval, cooldown_minutes, tenant_id, execution_policy)
                 VALUES (${id}, ${"det-" + id.slice(0, 6)}, 'test', 'manual', true, ${!!o.approval}, 0, ${T}, ${o.policy ? JSON.stringify(o.policy) : null}::jsonb)`);
      let n = 1;
      for (const s of stepsDef) await q(sql`INSERT INTO soar_playbook_steps (id, playbook_id, step_order, name, action_type, action_config, on_failure)
                 VALUES (${randomUUID()}, ${id}, ${n}, ${"s" + n++}, ${s.actionType}, ${JSON.stringify(s.config)}::jsonb, ${s.onFailure ?? "continue"})`);
      return id;
    };
    const approveAndRun = async (pb: string, approver: string, inputData?: any, entity?: { id: string; type: string }) => {
      const queued = await executePlaybook(pb, requester, "manual", entity?.id, entity?.type, inputData);
      // What PATCH /api/soar/executions/:id does on approval (CAS + approver).
      await q(sql`UPDATE soar_playbook_executions SET status = 'approved', approved_by = ${approver}, approved_at = NOW() WHERE id = ${queued.executionId} AND status = 'waiting_approval'`);
      const [row]: any = (await q(sql`SELECT input_data FROM soar_playbook_executions WHERE id = ${queued.executionId}`) as any).rows;
      return executePlaybook(pb, approver, "manual_approval", entity?.id, entity?.type, row.input_data, queued.executionId);
    };

    section("DET-02 (live) an approved run carries its approver from the execution row");
    {
      const pb = await mkPlaybook([{ actionType: "set_variable", config: { name: "who", value: "{{approval.approvedBy}}|{{approval.role}}|{{actor.userId}}" } }], { approval: true });
      const r1 = await approveAndRun(pb, admin);
      ok(r1.log?.[0]?.output?.value === `${admin}|admin|${admin}`, `the run's approval and actor are the admin who approved (got ${r1.log?.[0]?.output?.value})`);
      const r2 = await approveAndRun(pb, analyst);
      ok(r2.log?.[0]?.output?.value === `${analyst}|analyst|${analyst}`, `an analyst approver is carried as an analyst, not promoted (got ${r2.log?.[0]?.output?.value})`);
      const pbSpoof = await mkPlaybook([{ actionType: "set_variable", config: { name: "approval", value: "{{triggerData.x}}" } }]);
      const r3 = await executePlaybook(pbSpoof, requester, "manual", undefined, undefined, { x: "forged" });
      ok(r3.log?.[0]?.status === "failed" && /reserved context key/.test(r3.log?.[0]?.error ?? r3.log?.[0]?.output?.error ?? ""), `a step cannot overwrite the approval context key (got ${JSON.stringify(r3.log?.[0])})`);
    }

    section("DET-03 (live) the trigger entity cannot be redirected by inputData");
    {
      const pb = await mkPlaybook([{ actionType: "set_variable", config: { name: "o", value: "{{triggerData.offenseId}}" } }]);
      const r = await executePlaybook(pb, requester, "manual", own, "offense", { offenseId: foreign, title: "renamed" });
      ok(r.log?.[0]?.output?.value === own, `inputData.offenseId cannot replace the tenant-verified trigger offense (got ${r.log?.[0]?.output?.value === foreign ? "the FOREIGN offense" : r.log?.[0]?.output?.value})`);
      const deps = steps.defaultAiStepDeps();
      const wroteForeign = await deps.noteOnOffense(foreign, "probe", {}, T);
      const wroteOwn = await deps.noteOnOffense(own, "probe", {}, T);
      const nForeign = Number(((await q(sql`SELECT count(*) n FROM offense_activities WHERE offense_id = ${foreign}`)) as any).rows[0].n);
      const nOwn = Number(((await q(sql`SELECT count(*) n FROM offense_activities WHERE offense_id = ${own}`)) as any).rows[0].n);
      ok(wroteForeign === false && nForeign === 0, "the triage note refuses an offense of another tenant");
      ok(wroteOwn === true && nOwn === 1, "positive: the note lands on the tenant's own offense");
    }

    section("DET-04 (live) an operator cancel stops the running step");
    {
      const pb = await mkPlaybook([{ actionType: "wait", config: { seconds: 20 } }, { actionType: "set_variable", config: { name: "after", value: "ran" } }]);
      const t0 = Date.now();
      const run = executePlaybook(pb, requester, "manual");
      let execId: string | null = null;
      for (let i = 0; i < 50 && !execId; i++) {
        execId = ((await q(sql`SELECT id FROM soar_playbook_executions WHERE playbook_id = ${pb} AND status = 'running'`)) as any).rows?.[0]?.id ?? null;
        if (!execId) await new Promise((r) => setTimeout(r, 100));
      }
      await new Promise((r) => setTimeout(r, 500));
      if (execId) await q(sql`UPDATE soar_playbook_executions SET status = 'cancelled' WHERE id = ${execId}`);
      const r = await run;
      const secs = (Date.now() - t0) / 1000;
      ok(r.status === "cancelled", `the run ends cancelled (got ${r.status})`);
      ok(secs < 10, `the 20s step was stopped mid-step, not waited out (${secs.toFixed(1)}s)`);
      ok(r.log?.length === 1 && r.log[0].output?.cancelled === true, "the step is recorded as cancelled and the next step never ran");
    }

    section("DET-01/06 (live) the policy holds on what the step would reach");
    {
      const local = { allowExternalActions: false, allowNotifications: false, allowContainmentActions: false };
      const pb = await mkPlaybook([
        { actionType: "create_ticket", config: { title: "t", ticketSystem: "{{triggerData.ts}}" } },
        { actionType: "ai_agent", config: { goal: "g", grant: "{{triggerData.grant}}" } },
        { actionType: "set_variable", config: { name: "x", value: "local" } },
      ], { policy: local });
      const r = await executePlaybook(pb, requester, "manual", undefined, undefined, { ts: "jira", grant: "block_ip" });
      ok(r.log?.[0]?.status === "skipped" && r.log[0].output?.policyBlocked === true, "a templated ticketSystem is refused under a local-only policy");
      ok(r.log?.[1]?.status === "skipped" && r.log[1].output?.surface === "containment", "a templated agent grant is refused as containment under a local-only policy");
      ok(r.log?.[2]?.status === "success", "near-miss: the local step still runs");
    }
  } finally {
    await cleanup();
  }
}

console.log(`\n${failed === 0 ? "✅" : "❌"} soar-acts-as-its-approver-and-stops-when-cancelled: ${passed} passed, ${failed} failed`);
if (failed) { console.log("FAILURES:\n - " + failures.join("\n - ")); process.exit(1); }
process.exit(0);
