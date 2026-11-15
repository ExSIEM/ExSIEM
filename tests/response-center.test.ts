/** ExSIEM — release regression test. */
/**
 * The Response Center and the run view say what a person needs to decide.
 *
 * The SOAR page showed an approval as a playbook name and a status in a table
 * that analysts — the people who approve — could not open. Pinned here, through
 * the real route stack against a live Postgres, with real playbooks, real runs
 * queued by the real execute route, and the real engine resuming an approval:
 *
 *   1. an approval says what started it, which steps will run, which act on
 *      production, when it lapses, and whether THIS user may approve it
 *   2. running runs, the last day's counts, why runs failed, the kinds of
 *      alert no playbook answered, and how each action went — all from rows
 *   3. a run is its steps in order with what the engine recorded; a step's
 *      configuration is shown with its secrets masked
 *   4. approving (by someone other than the requester) runs it; the requester
 *      is refused; a denial ends it — and the views follow
 *   5. another tenant's runs appear nowhere; a viewer cannot read any of it
 *
 *   npx tsx --env-file=.env tests/response-center.test.ts
 */
import "../server/bootTimezone";
import express from "express";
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
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

console.log("\n=== the screens ===");
{
  const app = src("client/src/App.tsx"), nav = src("client/src/lib/navigation.ts");
  ok(/<Route path="\/response" component=\{ResponseCenter\}/.test(app) && /path="\/response\/runs\/:id"/.test(app), "Response and the run view are routed");
  ok(/label: "Response", href: "\/response", requires: "analyst"/.test(nav), "Response is in the navigation for analysts — the people who approve");
  const routes = src("server/routes/responseCenterRoutes.ts");
  ok(/app\.get\("\/api\/soar\/response-center", apiLimiter, isAuthenticated, requireAnalyst, enforceTenantIsolation/.test(routes)
    && /app\.get\("\/api\/soar\/executions\/:id\/detail", apiLimiter, isAuthenticated, requireAnalyst, enforceTenantIsolation/.test(routes), "both read routes are authenticated, analyst-and-up and tenant-isolated");
  const page = src("client/src/pages/response-center.tsx"), run = src("client/src/pages/response-run.tsx"), card = src("client/src/components/response/ApprovalCard.tsx");
  ok(/"\/api\/soar\/response-center"/.test(page) && /\/api\/soar\/executions\/\$\{id\}\/detail/.test(run), "each screen reads its own endpoint");
  ok(/apiJson\(`\/api\/soar\/executions\/\$\{id\}`, "PATCH"/.test(page) && /apiJson\(`\/api\/soar\/executions\/\$\{id\}`, "PATCH"/.test(run), "approve / deny / stop go through the existing transition route");
  ok(/min-h-11/.test(card) && /sm:grid-cols-3/.test(card), "the approval card has phone-sized targets and stacks on a narrow screen");
}

if (!requireLiveDb("the Response Center")) { console.log(`\n${passed} passed, ${failed} failed (database part skipped)`); process.exit(failed ? 1 : 0); }

const pg = (await import("pg")).default;
const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL });
const S = randomUUID().slice(0, 8);
const T = `rc-${S}`, OTHER = `rc-other-${S}`;
const A = randomUUID(), B = randomUUID(), V = randomUUID(), X = randomUUID();

async function cleanup() {
  for (const t of [T, OTHER]) {
    await pool.query(`UPDATE alerts SET playbook_execution_id = NULL WHERE tenant_id = $1`, [t]).catch(() => {});
    await pool.query(`DELETE FROM soar_playbook_executions WHERE tenant_id = $1`, [t]).catch(() => {});
    await pool.query(`DELETE FROM soar_playbooks WHERE tenant_id = $1`, [t]).catch(() => {});
    await pool.query(`DELETE FROM alerts WHERE tenant_id = $1`, [t]).catch(() => {});
    await pool.query(`DELETE FROM audit_logs WHERE tenant_id = $1`, [t]).catch(() => {});
  }
  await pool.query(`DELETE FROM users WHERE id = ANY($1)`, [[A, B, V, X]]).catch(() => {});
  await pool.query(`DELETE FROM tenants WHERE id = ANY($1)`, [[T, OTHER]]).catch(() => {});
}

let current = A;
const app = express();
app.use(express.json({ limit: "2mb" }));
app.use((req: any, _res, next) => { req.session = { nativeUserId: current, loginAt: Date.now(), destroy: (cb?: any) => cb && cb(), save: (cb?: any) => cb && cb() }; next(); });
const { registerRoutes } = await import("../server/routes");
await registerRoutes(app as any);
const server = app.listen(0);
await new Promise<void>((r) => server.once("listening", () => r()));
const BASE = `http://127.0.0.1:${(server.address() as any).port}`;
async function as(user: string, method: string, path: string, body?: unknown) {
  current = user;
  const r = await fetch(`${BASE}${path}`, { method, headers: { "content-type": "application/json", "x-requested-with": "XMLHttpRequest", connection: "close" }, body: body !== undefined ? JSON.stringify(body) : undefined });
  const text = await r.text(); let json: any = null; try { json = JSON.parse(text); } catch { /* not JSON */ }
  return { status: r.status, json, text };
}

try {
  for (const t of [T, OTHER]) await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3)`, [t, t, `${t}@example.test`]);
  const mkUser = (id: string, first: string, role: string, tenant: string) => pool.query(
    `INSERT INTO users (id, email, first_name, last_name, role, tenant_id, is_active) VALUES ($1,$2,$3,'Tester',$4,$5,true)`, [id, `${id}@example.test`, first, role, tenant]);
  await mkUser(A, "Avery", "admin", T); await mkUser(B, "Blake", "admin", T); await mkUser(V, "Val", "viewer", T); await mkUser(X, "Xan", "admin", OTHER);

  const mkPlaybook = async (tenant: string, name: string, steps: { name: string; type: string; config: Record<string, unknown> }[], approval = true) => {
    const id = (await pool.query(
      `INSERT INTO soar_playbooks (name, description, category, trigger_type, is_enabled, requires_approval, approval_timeout_minutes, max_concurrent_executions, cooldown_minutes, tenant_id)
       VALUES ($1,'response-center test','threat_containment','manual',true,$2,45,5,0,$3) RETURNING id`, [name, approval, tenant])).rows[0].id as string;
    const ids: string[] = [];
    for (let i = 0; i < steps.length; i++) ids.push((await pool.query(
      `INSERT INTO soar_playbook_steps (playbook_id, step_order, name, action_type, action_config) VALUES ($1,$2,$3,$4,$5::jsonb) RETURNING id`,
      [id, i + 1, steps[i].name, steps[i].type, JSON.stringify(steps[i].config)])).rows[0].id as string);
    return { id, steps: ids };
  };
  const contain = await mkPlaybook(T, `Contain ${S}`, [
    { name: "Look for the address in the logs", type: "query_logs", config: { query: "sourceIp = {{triggerData.sourceIp}}" } },
    { name: "Block the address", type: "block_ip", config: { ip: "{{triggerData.sourceIp}}", apiKey: "sk-live-do-not-show" } },
    { name: "Tell the SOC channel", type: "send_notification", config: { message: "blocked" } },
  ]);
  const local = await mkPlaybook(T, `Note ${S}`, [
    { name: "Remember the verdict", type: "set_variable", config: { name: "verdict", value: "reviewed" } },
    { name: "Remember who", type: "set_variable", config: { name: "by", value: "soc" } },
  ]);
  const theirs = await mkPlaybook(OTHER, `Other tenant ${S}`, [{ name: "x", type: "set_variable", config: { name: "a", value: "b" } }]);

  const mkAlert = async (tenant: string, title: string, meta: Record<string, unknown> = {}) => (await pool.query(
    `INSERT INTO alerts (tenant_id, title, description, severity, category, metadata) VALUES ($1,$2,'t','high','test',$3::jsonb) RETURNING id`, [tenant, title, JSON.stringify(meta)])).rows[0].id as string;
  const answered = await mkAlert(T, `Brute force ${S}`, { sourceIp: "203.0.113.9", user: "svc_backup", hostname: "FIN-LT-0142" });
  for (let i = 0; i < 3; i++) await mkAlert(T, `Nobody answers this ${S}`);
  await mkAlert(T, `Nor this ${S}`);
  await mkAlert(OTHER, `Other tenant's alert ${S}`);

  // Blake asks for both playbooks to run, the first one on the alert.
  const q1 = await as(B, "POST", `/api/soar/playbooks/${contain.id}/execute`, { triggerSource: "alert", triggerEntityId: answered, triggerEntityType: "alert" });
  const q2 = await as(B, "POST", `/api/soar/playbooks/${local.id}/execute`, { triggerSource: "manual" });
  const waitingContain = q1.json?.executionId ?? q1.json?.id, waitingLocal = q2.json?.executionId ?? q2.json?.id;
  ok(q1.json?.status === "waiting_approval" && q2.json?.status === "waiting_approval" && !!waitingContain && !!waitingLocal, `the execute route queues both for approval  [${q1.status} ${q1.json?.status} / ${q2.status} ${q2.json?.status}]`);

  // Rows the engine would have written for earlier runs today.
  const mkRun = async (tenant: string, pb: string, status: string, extra: { log?: unknown; error?: string; cur?: number; total?: number } = {}) => (await pool.query(
    `INSERT INTO soar_playbook_executions (playbook_id, trigger_source, status, started_at, current_step, total_steps, execution_log, error_message, tenant_id)
     VALUES ($1,'schedule',$2,NOW(),$3,$4,$5::jsonb,$6,$7) RETURNING id`,
    [pb, status, extra.cur ?? 0, extra.total ?? 0, extra.log ? JSON.stringify(extra.log) : null, extra.error ?? null, tenant])).rows[0].id as string;
  const runningId = await mkRun(T, contain.id, "running", { cur: 1, total: 3 });
  const failedId = await mkRun(T, contain.id, "failed", { total: 3, error: "Firewall connector timed out", log: [
    { stepId: contain.steps[0], stepName: "Look for the address in the logs", status: "success", output: { rows: 12 }, durationMs: 1200 },
    { stepId: contain.steps[1], stepName: "Block the address", status: "failed", output: null, error: "Firewall connector timed out", durationMs: 30000 },
  ] });
  await mkRun(T, contain.id, "completed", { total: 3, log: [
    { stepId: contain.steps[0], stepName: "a", status: "success", output: { rows: 3 }, durationMs: 800 },
    { stepId: contain.steps[1], stepName: "b", status: "success", output: { blocked: true }, durationMs: 900 },
    { stepId: contain.steps[2], stepName: "c", status: "skipped", output: { reason: "Skipped by previous condition" }, durationMs: 0 },
  ] });
  const theirRun = await mkRun(OTHER, theirs.id, "waiting_approval");

  console.log("\n=== 1. an approval, said so it can be decided ===");
  const rc = await as(A, "GET", "/api/soar/response-center");
  const ap = (rc.json?.approvals ?? []).find((x: any) => x.id === waitingContain);
  ok(rc.status === 200 && rc.json?.approvals?.length === 2, `Avery sees the two requests of this tenant  [${rc.status}, ${rc.json?.approvals?.length}]`);
  ok(ap?.playbookName === `Contain ${S}` && ap?.trigger?.entityType === "alert" && ap?.trigger?.title === `Brute force ${S}` && ap?.trigger?.severity === "high",
    `it says what started it  [${ap?.trigger?.title}]`);
  ok(JSON.stringify(ap?.trigger?.facts) === JSON.stringify([{ label: "Source address", value: "203.0.113.9" }, { label: "User", value: "svc_backup" }, { label: "Host", value: "FIN-LT-0142" }]),
    `…and what it will act on, from the alert itself  [${(ap?.trigger?.facts ?? []).map((f: any) => f.value).join(", ")}]`);
  ok((ap?.steps ?? []).map((s: any) => `${s.name}:${s.surface}`).join(" | ") === "Look for the address in the logs:local | Block the address:containment | Tell the SOC channel:external_notification",
    "the steps are listed in order, each with what it reaches");
  ok(ap?.containmentSteps === 1 && ap?.externalSteps === 1, `one step acts on production, one sends something out  [${ap?.containmentSteps}/${ap?.externalSteps}]`);
  const lapse = ap?.expiresAt && ap?.waitingSince ? (Date.parse(ap.expiresAt) - Date.parse(ap.waitingSince)) / 60000 : -1;
  ok(lapse === 45, `it lapses when the playbook's approval timeout says  [${lapse} min]`);
  ok(ap?.requestedBy === "Blake Tester" && ap?.canApprove === true, `Avery may approve what Blake asked for  [requested by ${ap?.requestedBy}]`);
  const asBlake = await as(B, "GET", "/api/soar/response-center");
  const own = (asBlake.json?.approvals ?? []).find((x: any) => x.id === waitingContain);
  ok(own?.canApprove === false && /Someone else has to approve/.test(own?.cannotApproveReason ?? ""), "Blake is told they cannot approve their own request");
  ok(!JSON.stringify(rc.json).includes("sk-live-do-not-show"), "no step secret is in the response");

  console.log("\n=== 2. running, the day, and what is missing ===");
  ok(rc.json?.running?.length === 1 && rc.json.running[0].id === runningId && rc.json.running[0].currentStep === 1 && rc.json.running[0].totalSteps === 3, "the run in flight is listed with its step");
  ok(rc.json?.day?.runs?.total === 5 && rc.json.day.runs.completed === 1 && rc.json.day.runs.failed === 1, `the day's runs are counted by outcome  [${JSON.stringify(rc.json?.day?.runs)}]`);
  ok(rc.json?.day?.failures?.[0]?.message === "Firewall connector timed out" && rc.json.day.failures[0].count === 1, "why runs failed is the engine's own message");
  ok(rc.json?.day?.alerts?.total === 5 && rc.json.day.alerts.withRun === 1, `1 of the tenant's 5 alerts had a playbook run  [${rc.json?.day?.alerts?.withRun} of ${rc.json?.day?.alerts?.total}]`);
  ok(JSON.stringify((rc.json?.coverage ?? []).map((c: any) => [c.title, c.count])) === JSON.stringify([[`Nobody answers this ${S}`, 3], [`Nor this ${S}`, 1]]),
    "alerts no playbook answered are grouped by kind, most first — the answered one is not among them");
  const acts = Object.fromEntries((rc.json?.actions ?? []).map((a: any) => [a.actionType, a]));
  ok(acts.block_ip?.ok === 1 && acts.block_ip?.failed === 1 && acts.block_ip?.lastError === "Firewall connector timed out" && acts.block_ip?.surface === "containment" && acts.query_logs?.ok === 2,
    `each action's results are counted from the steps that ran  [block_ip ${acts.block_ip?.ok} ok / ${acts.block_ip?.failed} failed]`);

  console.log("\n=== 5. tenant and role ===");
  ok(!rc.text.includes(theirRun) && !rc.text.includes(`Other tenant`), "another tenant's run and alert are nowhere in it");
  ok((await as(A, "GET", `/api/soar/executions/${theirRun}/detail`)).status === 404, "another tenant's run cannot be opened");
  ok((await as(V, "GET", "/api/soar/response-center")).status === 403 && (await as(V, "GET", `/api/soar/executions/${failedId}/detail`)).status === 403, "a viewer can read neither");

  console.log("\n=== 3. a run, step by step ===");
  const fd = await as(A, "GET", `/api/soar/executions/${failedId}/detail`);
  const st = fd.json?.steps ?? [];
  ok(fd.status === 200 && st.map((s: any) => s.state).join(",") === "success,failed,not_run", `each step has its outcome  [${st.map((s: any) => s.state).join(",")}]`);
  ok(st[1]?.error === "Firewall connector timed out" && st[1]?.durationMs === 30000 && /"rows": 12/.test(st[0]?.output ?? ""), "with what the engine recorded: the error, the duration, the output");
  ok(st[1]?.config?.apiKey && st[1].config.apiKey !== "sk-live-do-not-show" && !fd.text.includes("sk-live-do-not-show"), `a step's configuration is shown with its secret masked  [${st[1]?.config?.apiKey}]`);
  ok(fd.json?.totals?.done === 1 && fd.json.totals.failed === 1 && fd.json?.errorMessage === "Firewall connector timed out" && fd.json?.approval === null, "the totals and the run's own error are there; no approval is pending on it");
  const wd = await as(A, "GET", `/api/soar/executions/${waitingContain}/detail`);
  ok(wd.json?.status === "waiting_approval" && wd.json?.steps?.[0]?.state === "waiting_approval" && wd.json?.approval?.canApprove === true && wd.json?.requestedBy === "Blake Tester",
    "a run waiting for approval shows nothing run, and who asked");

  console.log("\n=== 4. deciding ===");
  ok((await as(B, "PATCH", `/api/soar/executions/${waitingLocal}`, { status: "approved" })).status === 403, "the requester's own approval is refused");
  const okd = await as(A, "PATCH", `/api/soar/executions/${waitingLocal}`, { status: "approved" });
  ok(okd.status === 200, `someone else's approval is accepted  [${okd.status}]`);
  let done: any = null;
  for (let i = 0; i < 60; i++) { done = (await as(A, "GET", `/api/soar/executions/${waitingLocal}/detail`)).json; if (done?.status === "completed") break; await sleep(250); }
  ok(done?.status === "completed" && done.steps.map((s: any) => s.state).join(",") === "success,success", `the engine ran it: both steps done  [${done?.status}; ${done?.steps?.map((s: any) => s.state).join(",")}]`);
  ok(done?.approvedBy === "Avery Tester" && done?.requestedBy === "Blake Tester" && /"variable": "verdict"/.test(done?.steps?.[0]?.output ?? ""), "the run says who approved it and what each step returned");
  const deny = await as(A, "PATCH", `/api/soar/executions/${waitingContain}`, { status: "rejected" });
  const after = await as(A, "GET", "/api/soar/response-center");
  ok(deny.status === 200 && after.json?.approvals?.length === 0, `a denial ends the request and it leaves the queue  [${deny.status}, ${after.json?.approvals?.length} waiting]`);
  const denied = await as(A, "GET", `/api/soar/executions/${waitingContain}/detail`);
  ok(denied.json?.status === "rejected" && denied.json.steps.every((s: any) => s.state === "not_run"), "the denied run shows that nothing ran");
} catch (err: any) {
  ok(false, `the run completed without throwing  [${err?.stack ?? err}]`);
} finally {
  await cleanup();
  server.close();
  await pool.end().catch(() => {});
}
console.log(`\nresponse-center: ${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
