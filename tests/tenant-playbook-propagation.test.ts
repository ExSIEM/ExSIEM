/** ExSIEM — release regression test. */
/**
 * The tenant hierarchy, phase 2b: policy propagation of SOAR PLAYBOOKS — a
 * parent's playbook fired by a trigger in every tenant below it from the
 * parent's ONE soar_playbooks row, never copied, and RUN IN THE CHILD: the
 * execution recorded against the child, every step resolving its connectors
 * from the child's own integrations — driven through the REAL routes over
 * HTTP and the REAL engine (server/soarEngine.ts checkPlaybookTriggers /
 * executePlaybook) against a real database.
 *
 * The estate under test, built through the API as a superadmin would:
 *
 *     GP (grandparent, owns playbook P marked "applies to child tenants")
 *     ├── PM (middle parent) ── L (leaf)
 *     └── PS (sibling parent) ── S1
 *     U  (unrelated top-level tenant)
 *
 * P is alert_based, matches alerts titled with the probe, and has three
 * steps: tag the triggering alert; notify a channel by NAME that exists in
 * GP alone; raise a ticket. What it proves:
 *
 *   1. An alert in L fires P: the execution row is L's (tenant_id = L,
 *      playbook_id = P); the alert tagged is L's; the ticket (an offense) is
 *      raised in L; the notification step FAILS in L with "channel not found
 *      for this tenant" — GP's channel is never used — and the run is logged
 *      against L as completed_with_errors. The same alert in S1 fires P in
 *      S1 inside the same minute (the cooldown is per tenant); in U it never
 *      does. GP's row counts both runs (execution_count), the owner's.
 *   2. The pipeline path: an event ingested into L raises L's own alert and
 *      the alert fires P in L. GP's own alert fires P in GP, where the
 *      channel exists and the notification step is attempted with it.
 *   3. Editing P in GP changes what runs in L next (a step added); the table
 *      holds exactly one P and the children own no playbook at all.
 *   4. Propagation off on GP → PM stops P below it (no run in L) while S1
 *      still runs it; back on restores L.
 *   5. With parent_visible_to_child off, L's API lists P nowhere (list, by
 *      id, steps, PATCH, DELETE, opt-out are 404; execute is 403 Forbidden as
 *      for any foreign playbook) while its stats count 1 inherited; one
 *      visible link is not enough. Visible, L lists P read-only (GP's NAME,
 *      L's tenant id, no author, none of GP's counters) with its steps;
 *      PATCH, DELETE, a step write, revert answer 403
 *      inherited_playbook_read_only; a manual run from L is accepted and
 *      lands in L.
 *   6. Opt-out: refused (403) while GP does not allow it; honoured when it
 *      does (an alert in L no longer fires P, a manual run from L is
 *      refused, S1 still fires); visible to GP by tenant name; undone with
 *      DELETE; not honoured once GP withdraws the allowance.
 *   7. No response L receives contains GP's or PM's tenant id, PM's name,
 *      GP's author's user id, or GP's channel.
 *
 * Run: DATABASE_URL=postgres://… npx tsx tests/tenant-playbook-propagation.test.ts
 */
import express from "express";
import { randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import pg from "pg";
import { requireLiveDb } from "./_require-live-db";
import { purgeTenant } from "./_tenant-cleanup";

process.env.SESSION_SECRET ??= "tenant-playbook-gate-session-secret-0123456789abcdef";
process.env.FIELD_ENCRYPTION_KEY ??= "tenant-playbook-gate-field-key-fedcba9876543210-xyz";
process.env.EXSIEM_OFFLINE ??= "true";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");
const decomment = (s: string) => s.replace(/^\s*\/\/.*$/gm, "").replace(/\/\*[\s\S]*?\*\//g, "");

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}
function finish(): never {
  console.log(`\ntenant-playbook-propagation: ${passed} passed, ${failed} failed`);
  if (failed) {
    console.log("\nFailures:");
    for (const f of failures) console.log(`  - ${f}`);
    process.exit(1);
  }
  process.exit(0);
}

console.log("\n── 0. the schema, the migration and the engine ──");
{
  const schema = read("shared/schema.ts");
  const block = schema.slice(schema.indexOf('export const soarPlaybooks = pgTable("soar_playbooks"'), schema.indexOf("export const soarPlaybookSteps"));
  ok(/appliesToChildren: boolean\("applies_to_children"\)\.notNull\(\)\.default\(false\)/.test(block)
    && /childMayDisable: boolean\("child_may_disable"\)\.notNull\(\)\.default\(false\)/.test(block),
    "soar_playbooks declares applies_to_children and child_may_disable, both default false");
  const mig = read("migrations/0043_policy_propagation_content.sql");
  ok(/ALTER TABLE soar_playbooks ADD COLUMN IF NOT EXISTS applies_to_children BOOLEAN NOT NULL DEFAULT false/.test(mig)
    && /ALTER TABLE soar_playbooks ADD COLUMN IF NOT EXISTS child_may_disable BOOLEAN NOT NULL DEFAULT false/.test(mig),
    "migrations/0043 adds both flags idempotently");
  const engine = decomment(read("server/soarEngine.ts"));
  ok(/const playbooks = await triggerablePlaybooksFor\(tenantId, triggerType\);/.test(engine), "the trigger sweep reads the tenant's own playbooks plus the inherited ones, re-stamped with the tenant they run in");
  ok(/const executionTenantId = await executionTenantFor\(stored, existingExecutionId, opts\?\.tenantId\);/.test(engine)
    && /const playbook = executionTenantId === stored\.tenantId \? stored : \{ \.\.\.stored, tenantId: executionTenantId \};/.test(engine),
    "executePlaybook runs in the execution tenant: playbook.tenantId is the child, playbook.id stays the owner's row");
  ok((engine.match(/AND tenant_id IS NOT DISTINCT FROM \$\{(playbook\.tenantId|tenantId)\}/g) ?? []).length >= 4,
    "cooldown and concurrency are counted per tenant the playbook runs in (a child's run never holds the owner or another child)");
  ok(/if \(!\(await playbookReachesTenant\(stored, wanted\)\)\) throw new Error\("Playbook does not apply to this tenant"\);/.test(decomment(read("server/inheritedPlaybooks.ts"))),
    "…and a tenant the playbook does not reach is refused, fail closed");
}

if (!requireLiveDb("the tenant playbook-propagation gate")) finish();

const DATABASE_URL = process.env.DATABASE_URL!;
const pool = new pg.Pool({ connectionString: DATABASE_URL });
await pool.query(read("migrations/0041_tenant_hierarchy.sql"));
await pool.query(read("migrations/0042_policy_propagation.sql"));
await pool.query(read("migrations/0043_policy_propagation_content.sql"));
await pool.query(read("migrations/0043_policy_propagation_content.sql"));

const MARK = randomUUID().slice(0, 8);
const T = { GP: `tb-${MARK}-gp`, PM: `tb-${MARK}-pm`, L: `tb-${MARK}-l`, PS: `tb-${MARK}-ps`, S1: `tb-${MARK}-s1`, U: `tb-${MARK}-u` };
const NAME: Record<string, string> = {
  [T.GP]: `Grandparent MSSP ${MARK}`, [T.PM]: `Middle Parent ${MARK}`, [T.L]: `Leaf Tenant ${MARK}`,
  [T.PS]: `Sibling Parent ${MARK}`, [T.S1]: `Sibling Child ${MARK}`, [T.U]: `Unrelated ${MARK}`,
};
const U = { SUPER: randomUUID(), GP_ADMIN: randomUUID(), L_ADMIN: randomUUID(), S1_ADMIN: randomUUID(), U_ADMIN: randomUUID() };
const allTenants = Object.values(T);
const PB_NAME = `Propagated playbook ${MARK}`;
const PROBE = `probe-${MARK}`;
const CHANNEL = `gate-chan-${MARK}`;
const TAG = `gate-tag-${MARK}`;
const TICKET = `Gate ticket ${MARK}`;

async function cleanup() {
  await pool.query(`DELETE FROM tenant_content_opt_outs WHERE tenant_id = ANY($1)`, [allTenants]).catch(() => {});
  await pool.query(`DELETE FROM tenant_parent_links WHERE tenant_id = ANY($1) OR parent_tenant_id = ANY($1)`, [allTenants]);
  await pool.query(`DELETE FROM security_audit_events WHERE event_type = 'tenant_hierarchy_changed' AND resource_id = ANY($1)`, [allTenants]).catch(() => {});
  await pool.query(`DELETE FROM soar_playbook_executions WHERE tenant_id = ANY($1)`, [allTenants]).catch(() => {});
  for (let pass = 0; pass < 2; pass++) for (const t of allTenants) await purgeTenant(pool, t).catch(() => {});
  await pool.query(`DELETE FROM users WHERE id = ANY($1)`, [Object.values(U)]).catch(() => {});
  const left = (await pool.query(`SELECT id FROM tenants WHERE id = ANY($1)`, [allTenants])).rows.map((r: any) => r.id);
  if (left.length) console.log(`  ⚠ cleanup left tenants behind: ${left.join(", ")}`);
}

const app = express();
app.use(express.json());
app.use((req: any, _res, next) => {
  const as = req.headers["x-test-as"];
  req.session = { ...(as ? { nativeUserId: String(as), loginAt: Date.now() } : {}), destroy: (cb?: any) => cb && cb(), save: (cb?: any) => cb && cb() };
  next();
});
const { primeTenantHierarchy } = await import("../server/tenantHierarchy");
app.use(primeTenantHierarchy);
const { registerRoutes } = await import("../server/routes");
await registerRoutes(app as any);
const { registerTenantHierarchyRoutes } = await import("../server/routes/tenantHierarchy");
registerTenantHierarchyRoutes(app as any);
const soar = await import("../server/soarEngine");
const pipeline = await import("../server/realtimePipeline");
const server = app.listen(0);
await new Promise<void>((r) => server.once("listening", () => r()));
const BASE = `http://127.0.0.1:${(server.address() as any).port}`;

const leafTexts: Array<{ what: string; text: string }> = [];
async function call(as: string | null, method: string, path: string, opts: { body?: unknown; tenant?: string } = {}) {
  const headers: Record<string, string> = { "x-requested-with": "XMLHttpRequest" };
  if (as) headers["x-test-as"] = as;
  if (opts.tenant) headers["x-selected-tenant"] = opts.tenant;
  if (opts.body !== undefined) headers["content-type"] = "application/json";
  const r = await fetch(`${BASE}${path}`, { method, headers, body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined });
  const text = await r.text();
  let json: any = null;
  try { json = JSON.parse(text); } catch { /* not json */ }
  if (as === U.L_ADMIN) leafTexts.push({ what: `${method} ${path}`, text });
  return { status: r.status, json, text };
}
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
async function waitFor<T>(what: string, fn: () => Promise<T | null | undefined | false>, timeoutMs = 20_000): Promise<T | null> {
  const until = Date.now() + timeoutMs;
  for (;;) {
    const v = await fn();
    if (v) return v as T;
    if (Date.now() > until) { console.log(`  … timed out waiting for ${what}`); return null; }
    await sleep(250);
  }
}
let alertSeq = 0;
/** An alert row in a tenant, as the pipeline would have written it, for the trigger sweep. */
async function alertIn(tenant: string): Promise<{ id: string; title: string; severity: string; category: string }> {
  const id = randomUUID();
  const title = `${PROBE} alert ${++alertSeq}`;
  await pool.query(`INSERT INTO alerts (id, tenant_id, title, description, severity, status, category) VALUES ($1,$2,$3,'gate','high','new','security')`, [id, tenant, title]);
  return { id, title, severity: "high", category: "security" };
}
const TERMINAL = ["completed", "completed_with_errors", "failed", "cancelled"];
async function execsOf(tenant: string, playbookId: string): Promise<any[]> {
  return (await pool.query(`SELECT id, tenant_id, playbook_id, status, trigger_source, trigger_entity_id, execution_log, steps_completed, steps_failed FROM soar_playbook_executions WHERE tenant_id = $1 AND playbook_id = $2 ORDER BY created_at`, [tenant, playbookId])).rows;
}
/** Fire the trigger sweep for an alert in a tenant and wait for the run it started to end; null when nothing ran. */
async function triggerAndWait(tenant: string, playbookId: string, label: string, expectRun: boolean): Promise<any | null> {
  const before = (await execsOf(tenant, playbookId)).length;
  const alert = await alertIn(tenant);
  await soar.checkPlaybookTriggers("alert", alert, tenant);
  if (!expectRun) {
    await sleep(1500);
    const after = (await execsOf(tenant, playbookId)).length;
    ok(after === before, `${label}: no run of P in ${NAME[tenant]} (${before} → ${after})`);
    return null;
  }
  const run = await waitFor<any>(`a terminal run in ${NAME[tenant]}`, async () => {
    const rows = await execsOf(tenant, playbookId);
    const mine = rows.find((r) => r.trigger_entity_id === alert.id);
    return mine && TERMINAL.includes(mine.status) ? { ...mine, alert } : null;
  });
  ok(run !== null, `${label}: P ran to the end in ${NAME[tenant]} (${run?.status ?? "no run"})`);
  return run;
}
const counters = async () => (await pool.query(`SELECT execution_count, success_count, failure_count FROM soar_playbooks WHERE name = $1`, [PB_NAME])).rows[0];
const stepOf = (run: any, action: string) => (Array.isArray(run?.execution_log) ? run.execution_log : []).find((s: any) => String(s.stepName ?? "").startsWith(action));

let pbId = "";
try {
  await cleanup();
  for (const id of allTenants) await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3)`, [id, NAME[id], `${id}@example.test`]);
  const mkUser = (id: string, role: string, tenant: string) => pool.query(
    `INSERT INTO users (id, email, first_name, role, tenant_id, is_active) VALUES ($1,$2,'Gate',$3,$4,true)`, [id, `${id}@example.test`, role, tenant]);
  await mkUser(U.SUPER, "superadmin", T.U);
  await mkUser(U.GP_ADMIN, "admin", T.GP);
  await mkUser(U.L_ADMIN, "admin", T.L);
  await mkUser(U.S1_ADMIN, "admin", T.S1);
  await mkUser(U.U_ADMIN, "admin", T.U);
  // GP's own notification channel, by the name P's step targets. No child has one.
  await pool.query(`INSERT INTO notification_channels (name, type, config, is_enabled, tenant_id) VALUES ($1, 'webhook', $2::jsonb, true, $3)`,
    [CHANNEL, JSON.stringify({ webhookUrl: `https://hooks.example.test/${MARK}` }), T.GP]);

  console.log("\n── 1. the estate, and one propagated playbook ──");
  {
    const put = (child: string, parent: string) => call(U.SUPER, "PUT", `/api/tenant-hierarchy/${child}/parent`, { body: { parentTenantId: parent } });
    const r = [await put(T.PM, T.GP), await put(T.L, T.PM), await put(T.PS, T.GP), await put(T.S1, T.PS)];
    ok(r.every((x) => x.status === 200), `four PUT …/parent calls answer 200 (${r.map((x) => x.status).join(",")})`);
    const created = await call(U.GP_ADMIN, "POST", "/api/soar/playbooks", {
      body: {
        name: PB_NAME, category: "incident_response", triggerType: "alert_based", triggerConditions: { alertTitle: PROBE },
        isEnabled: true, requiresApproval: false, cooldownMinutes: 1, maxConcurrentExecutions: 1, appliesToChildren: true, childMayDisable: false,
        steps: [
          { name: "tag_entity the alert", actionType: "tag_entity", actionConfig: { tag: TAG }, onFailure: "continue", stepOrder: 1 },
          { name: "send_notification by channel name", actionType: "send_notification", actionConfig: { channelName: CHANNEL, message: "gate" }, onFailure: "continue", stepOrder: 2 },
          { name: "create_ticket in this tenant", actionType: "create_ticket", actionConfig: { title: TICKET, body: "raised by the gate", priority: "high" }, onFailure: "continue", stepOrder: 3 },
        ],
      },
    });
    pbId = created.json?.id ?? "";
    ok(created.status === 201 && pbId && created.json?.appliesToChildren === true && created.json?.childMayDisable === false,
      `GP's admin creates P with "applies to child tenants" on (${created.status}; appliesToChildren=${created.json?.appliesToChildren})`);
    const db = (await pool.query(`SELECT tenant_id, applies_to_children, child_may_disable FROM soar_playbooks WHERE name = $1`, [PB_NAME])).rows;
    ok(db.length === 1 && db[0].tenant_id === T.GP && db[0].applies_to_children === true, "…stored once, under GP, with the flag");
    ok((await pool.query(`SELECT count(*)::int AS n FROM soar_playbook_steps WHERE playbook_id = $1`, [pbId])).rows[0].n === 3, "…with its three steps");
  }

  console.log("\n── 2. an alert in L fires P IN L: L's execution, L's alert tagged, L's ticket, GP's channel never used ──");
  {
    const c0 = await counters();
    const run = await triggerAndWait(T.L, pbId, "an alert in the leaf L", true);
    ok(run?.tenant_id === T.L && run?.playbook_id === pbId && run?.trigger_source === "alert_based", `…the execution is recorded against L with P's id (tenant ${run?.tenant_id === T.L ? "L" : run?.tenant_id})`);
    const tagged = (await pool.query(`SELECT tags FROM alerts WHERE id = $1 AND tenant_id = $2`, [run?.alert?.id, T.L])).rows[0];
    ok(JSON.stringify(tagged?.tags ?? []).includes(TAG), `the tag_entity step tagged L's alert (${JSON.stringify(tagged?.tags)})`);
    const notify = stepOf(run, "send_notification");
    ok(notify?.status === "failed" && /not found \(or disabled\) for this tenant/.test(String(notify?.error)),
      `the notification step FAILED in L: the channel named exists in GP alone and GP's is never used (${notify?.status}: ${String(notify?.error).slice(0, 80)})`);
    const ticket = (await pool.query(`SELECT tenant_id FROM offenses WHERE title = $1 AND source = 'soar_playbook'`, [TICKET])).rows;
    ok(ticket.length === 1 && ticket[0].tenant_id === T.L, `the create_ticket step raised the ticket in L, nowhere else (${ticket.map((t: any) => t.tenant_id === T.L ? "L" : t.tenant_id).join(",") || "none"})`);
    ok(run?.status === "completed_with_errors" && run?.steps_failed === 1 && run?.steps_completed === 2, `the run is logged against L as ${run?.status} (2 steps done, 1 failed)`);
    const s1 = await triggerAndWait(T.S1, pbId, "an alert in the sibling subtree's S1, inside the same minute", true);
    ok(s1?.tenant_id === T.S1, "…runs in S1 too: the cooldown is per tenant the playbook runs in");
    // The one-minute cooldown has made its point; the rest of the gate fires P in one tenant many times a minute.
    ok((await call(U.GP_ADMIN, "PATCH", `/api/soar/playbooks/${pbId}`, { body: { cooldownMinutes: 0 } })).status === 200, "GP switches P's cooldown off for the rest of the gate");
    await triggerAndWait(T.U, pbId, "an alert in the unrelated tenant U", false);
    const c1 = await counters();
    ok(c1.execution_count === c0.execution_count + 2, `GP's row — the owner's — counts both children's runs (execution_count ${c0.execution_count} → ${c1.execution_count})`);
    ok((await pool.query(`SELECT count(*)::int AS n FROM soar_playbooks WHERE tenant_id = ANY($1)`, [[T.L, T.PM, T.PS, T.S1, T.U]])).rows[0].n === 0, "no playbook row was written to any other tenant");
    const lExecs = await call(U.L_ADMIN, "GET", `/api/soar/executions?playbookId=${pbId}`);
    ok(lExecs.status === 200 && (lExecs.json ?? []).length === 1 && lExecs.json[0].playbookName === PB_NAME && lExecs.json[0].tenantId === T.L,
      `L's executions list shows its run of P by name (${(lExecs.json ?? []).length})`);
    ok((await call(U.GP_ADMIN, "GET", `/api/soar/executions?playbookId=${pbId}`)).json?.length === 0, "GP's executions list holds only GP's own-tenant runs (none yet)");
  }

  console.log("\n── 3. the pipeline path: an event in L, and GP's own alert ──");
  {
    const rule = await call(U.L_ADMIN, "POST", "/api/siem/correlation-rules", {
      body: { name: `${PROBE} rule in L`, conditions: [{ field: "message", operator: "contains", value: PROBE }], threshold: 1, timeWindow: 5, severity: "high" },
    });
    ok(rule.status === 201, `L owns a detection rule that fires on the probe (${rule.status})`);
    await pipeline._refreshCorrelationRulesForTests();
    const before = (await execsOf(T.L, pbId)).length;
    const evId = `tb-${MARK}-ev-1`;
    await pool.query(`INSERT INTO security_logs (id, tenant_id, timestamp, source, level, category, message, source_ip) VALUES ($1,$2,NOW(),'gate','warning','security',$3,'10.7.7.7')`, [evId, T.L, `ssh ${PROBE} from the gate`]);
    pipeline._clearGroupCooldowns();
    await pipeline.correlateDrainedRows([{ id: evId, tenant_id: T.L, timestamp: new Date(), source: "gate", level: "warning", category: "security", message: `ssh ${PROBE} from the gate`, source_ip: "10.7.7.7" } as any]);
    const run = await waitFor<any>("P's run from the pipeline's alert", async () => {
      const rows = await execsOf(T.L, pbId);
      const fresh = rows.slice(before).find((r) => TERMINAL.includes(r.status));
      return fresh ?? null;
    });
    ok(run !== null && run.tenant_id === T.L, `an event ingested into L raised L's alert, which fired P in L (${run?.status ?? "no run"})`);
    const gp = await triggerAndWait(T.GP, pbId, "GP's own alert", true);
    const notify = stepOf(gp, "send_notification");
    ok(gp?.tenant_id === T.GP && notify && !/not found \(or disabled\) for this tenant/.test(String(notify?.error ?? "")),
      `…runs in GP with GP's own channel resolved (${notify?.status}${notify?.error ? `: ${String(notify.error).slice(0, 60)}` : ""})`);
  }

  console.log("\n── 4. GP edits P once; L follows; nothing is copied ──");
  {
    const added = await call(U.GP_ADMIN, "POST", `/api/soar/playbooks/${pbId}/steps`, { body: { name: "tag_entity again", actionType: "tag_entity", actionConfig: { tag: `${TAG}-2` }, onFailure: "continue", stepOrder: 4 } });
    ok(added.status === 201 || added.status === 200, `GP's admin adds a fourth step to P (${added.status})`);
    const run = await triggerAndWait(T.L, pbId, "an alert in L after the edit", true);
    ok(stepOf(run, "tag_entity again") !== undefined && run?.steps_completed === 3, `L's next run carries the new step (${run?.steps_completed} done, ${run?.steps_failed} failed)`);
    const n = (await pool.query(`SELECT count(*)::int AS n FROM soar_playbooks WHERE name = $1`, [PB_NAME])).rows[0].n;
    const inChildren = (await pool.query(`SELECT count(*)::int AS n FROM soar_playbooks WHERE tenant_id = ANY($1)`, [[T.L, T.PM, T.PS, T.S1]])).rows[0].n;
    ok(n === 1 && inChildren === 0, `the table holds exactly one P and the children own no playbook at all (${n} P, ${inChildren} in children)`);
  }

  console.log("\n── 5. a disabled link cuts the subtree below it ──");
  {
    const off = await call(U.SUPER, "PATCH", `/api/tenant-hierarchy/${T.PM}/link`, { body: { policyPropagationEnabled: false } });
    ok(off.status === 200, `propagation off on GP → PM (${off.status})`);
    await triggerAndWait(T.L, pbId, "an alert in L below the cut link", false);
    await triggerAndWait(T.S1, pbId, "an alert in S1 (the sibling subtree)", true);
    const on = await call(U.SUPER, "PATCH", `/api/tenant-hierarchy/${T.PM}/link`, { body: { policyPropagationEnabled: true } });
    ok(on.status === 200, "turned back on");
    await triggerAndWait(T.L, pbId, "an alert in L after the link is restored", true);
  }

  console.log("\n── 6. what the leaf sees: nothing until the links say so, then read-only; a manual run lands in L ──");
  {
    const list = await call(U.L_ADMIN, "GET", `/api/soar/playbooks?search=${encodeURIComponent(MARK)}`);
    ok(list.status === 200 && (list.json ?? []).length === 0, "with parent_visible_to_child off, L's list shows no inherited playbook");
    const stats = await call(U.L_ADMIN, "GET", "/api/soar/playbooks/stats");
    ok(stats.json?.inherited === 1 && stats.json?.total === 1 && stats.json?.enabled === 1, `…but its stats count it: total 1, enabled 1, inherited 1 (${JSON.stringify({ total: stats.json?.total, inherited: stats.json?.inherited })})`);
    ok((await call(U.L_ADMIN, "GET", `/api/soar/playbooks/${pbId}`)).status === 404, "GET /:id is 404 in L");
    ok((await call(U.L_ADMIN, "GET", `/api/soar/playbooks/${pbId}/steps`)).status === 404, "GET /:id/steps is 404 in L");
    ok((await call(U.L_ADMIN, "PATCH", `/api/soar/playbooks/${pbId}`, { body: { isEnabled: false } })).status === 404, "PATCH is 404 in L");
    ok((await call(U.L_ADMIN, "DELETE", `/api/soar/playbooks/${pbId}`)).status === 404, "DELETE is 404 in L");
    ok((await call(U.L_ADMIN, "POST", `/api/soar/playbooks/${pbId}/execute`, { body: {} })).status === 403, "execute is 403 Forbidden in L, as for any playbook outside the workspace");
    ok((await call(U.L_ADMIN, "POST", `/api/soar/playbooks/${pbId}/opt-out`, { body: {} })).status === 404, "opt-out is 404 in L: a hidden playbook is not acknowledged");

    await call(U.SUPER, "PATCH", `/api/tenant-hierarchy/${T.L}/link`, { body: { parentVisibleToChild: true } });
    ok(((await call(U.L_ADMIN, "GET", `/api/soar/playbooks?search=${encodeURIComponent(MARK)}`)).json ?? []).length === 0, "PM → L visible but GP → PM not: P stays hidden in L (every link on the path must allow it)");
    await call(U.SUPER, "PATCH", `/api/tenant-hierarchy/${T.PM}/link`, { body: { parentVisibleToChild: true } });

    const shown = await call(U.L_ADMIN, "GET", `/api/soar/playbooks?search=${encodeURIComponent(MARK)}`);
    const row = (shown.json ?? []).find((p: any) => p.id === pbId);
    ok(row && row.inherited === true && row.readOnly === true && row.inheritedFrom === NAME[T.GP] && row.tenantId === T.L && row.createdBy === null && row.lastModifiedBy === null
      && row.executionCount === null && row.childMayDisable === false,
      `with both links visible, L lists P read-only, "inherited from ${row?.inheritedFrom}", under L's own tenant id, no author, none of GP's counters`);
    const byId = await call(U.L_ADMIN, "GET", `/api/soar/playbooks/${pbId}`);
    ok(byId.status === 200 && byId.json?.inherited === true && byId.json?.tenantId === T.L && Array.isArray(byId.json?.steps) && byId.json.steps.length === 4,
      `GET /:id answers the inherited playbook read-only with its steps (${byId.status}; ${byId.json?.steps?.length} steps)`);
    ok((await call(U.L_ADMIN, "GET", `/api/soar/playbooks/${pbId}/steps`)).status === 200, "GET /:id/steps answers in L");
    for (const [label, r] of [
      ["PATCH the description", await call(U.L_ADMIN, "PATCH", `/api/soar/playbooks/${pbId}`, { body: { description: "no" } })],
      ["PATCH isEnabled (the enable toggle)", await call(U.L_ADMIN, "PATCH", `/api/soar/playbooks/${pbId}`, { body: { isEnabled: false } })],
      ["DELETE", await call(U.L_ADMIN, "DELETE", `/api/soar/playbooks/${pbId}`)],
      ["POST a step", await call(U.L_ADMIN, "POST", `/api/soar/playbooks/${pbId}/steps`, { body: { name: "x", actionType: "wait", actionConfig: { seconds: 1 }, stepOrder: 9 } })],
      ["revert", await call(U.L_ADMIN, "POST", `/api/soar/playbooks/${pbId}/revert`, { body: { version: 1 } })],
    ] as const) {
      ok(r.status === 403 && r.json?.error === "inherited_playbook_read_only" && String(r.json?.message).includes(NAME[T.GP]),
        `${label} in L → 403 inherited_playbook_read_only naming ${NAME[T.GP]} (${r.status} ${r.json?.error ?? r.json?.message})`);
    }
    const still = (await pool.query(`SELECT is_enabled, (SELECT count(*)::int FROM soar_playbook_steps WHERE playbook_id = $1) AS steps FROM soar_playbooks WHERE id = $1`, [pbId])).rows[0];
    ok(still?.is_enabled === true && still?.steps === 4, "…and P is untouched");
    const before = (await execsOf(T.L, pbId)).length;
    const manual = await call(U.L_ADMIN, "POST", `/api/soar/playbooks/${pbId}/execute`, { body: { triggerSource: "manual" } });
    const run = await waitFor<any>("L's manual run", async () => {
      const rows = await execsOf(T.L, pbId);
      const fresh = rows.slice(before).find((r) => r.trigger_source === "manual" && TERMINAL.includes(r.status));
      return fresh ?? null;
    });
    ok(manual.status === 202 && run?.tenant_id === T.L && run?.playbook_id === pbId, `a manual run from L is accepted (${manual.status}) and recorded against L (${run?.status ?? "no run"})`);
    ok((await call(U.L_ADMIN, "POST", `/api/soar/playbooks/${pbId}/test`, { body: {} })).status === 200, "L may dry-run the inherited playbook");
  }

  console.log("\n── 7. opt-out: parent-controlled ──");
  {
    const refused = await call(U.L_ADMIN, "POST", `/api/soar/playbooks/${pbId}/opt-out`, { body: { reason: "we respond ourselves" } });
    ok(refused.status === 403 && refused.json?.error === "child_may_not_disable", `L cannot opt out while GP does not allow it (${refused.status} ${refused.json?.error})`);
    const allow = await call(U.GP_ADMIN, "PATCH", `/api/soar/playbooks/${pbId}`, { body: { childMayDisable: true } });
    ok(allow.status === 200 && allow.json?.childMayDisable === true, `GP allows children to disable P (${allow.status})`);
    const opted = await call(U.L_ADMIN, "POST", `/api/soar/playbooks/${pbId}/opt-out`, { body: { reason: "we respond ourselves" } });
    ok(opted.status === 200 && opted.json?.optedOut === true && opted.json?.playbookId === pbId, `L opts out (${opted.status})`);
    const rec = (await pool.query(`SELECT content_type, content_id, opted_out_by, reason FROM tenant_content_opt_outs WHERE tenant_id = $1`, [T.L])).rows[0];
    ok(rec?.content_type === "soar_playbook" && rec?.content_id === pbId && rec?.opted_out_by === U.L_ADMIN, "…recorded under content_type soar_playbook with who, what and why");
    ok((await call(U.S1_ADMIN, "POST", `/api/soar/playbooks/${pbId}/opt-out`, { body: {} })).status === 404, "S1 (links not visible) still gets 404: visibility governs the API, however the allowance is set");
    await triggerAndWait(T.L, pbId, "an alert in L after the opt-out", false);
    ok((await call(U.L_ADMIN, "POST", `/api/soar/playbooks/${pbId}/execute`, { body: {} })).status === 403, "…and a manual run from L is refused: the playbook is no longer in force there");
    await triggerAndWait(T.S1, pbId, "an alert in S1 (unaffected)", true);
    const leafRow = (await call(U.L_ADMIN, "GET", `/api/soar/playbooks?search=${encodeURIComponent(MARK)}`)).json?.find?.((p: any) => p.id === pbId);
    ok(leafRow?.optedOut === true && leafRow?.childMayDisable === true, "L's list marks P as opted out, with the opt-out control available");
    const gpView = await call(U.GP_ADMIN, "GET", `/api/soar/playbooks/${pbId}/opt-outs`);
    ok(gpView.status === 200 && gpView.json?.optOuts?.length === 1 && gpView.json.optOuts[0].tenantName === NAME[T.L] && gpView.json.optOuts[0].reason === "we respond ourselves",
      `GP sees the opt-out, by L's name, with the reason (${gpView.status})`);
    const gpList = (await call(U.GP_ADMIN, "GET", `/api/soar/playbooks?search=${encodeURIComponent(MARK)}`)).json?.find?.((p: any) => p.id === pbId);
    ok(gpList?.appliesToChildren === true && gpList?.inheritedBy === 4 && gpList?.optOutCount === 1 && gpList?.inherited === false,
      `GP's list says P applies to 4 tenants below, 1 opted out (${gpList?.inheritedBy}/${gpList?.optOutCount})`);
    const gpStats = await call(U.GP_ADMIN, "GET", "/api/soar/playbooks/stats");
    const c = await counters();
    ok(gpStats.json?.propagated === 1 && gpStats.json?.totalExecutions === c.execution_count && c.execution_count >= 8,
      `GP's stats: 1 playbook propagated, ${gpStats.json?.totalExecutions} executions counted across the estate (row: ${c.execution_count})`);
    const overview = await call(U.GP_ADMIN, "GET", "/api/tenant-hierarchy");
    const node = (id: string) => overview.json?.nodes?.find((n: any) => n.id === id)?.propagation?.types?.playbooks;
    ok(node(T.GP)?.propagated === 1 && node(T.L)?.inherited === 1 && node(T.L)?.optedOut === 1 && node(T.S1)?.optedOut === 0,
      `the overview, per type: GP propagates 1 playbook; L inherits 1 and opted out of 1 (${JSON.stringify({ gp: node(T.GP), l: node(T.L) })})`);
    await call(U.GP_ADMIN, "PATCH", `/api/soar/playbooks/${pbId}`, { body: { childMayDisable: false } });
    await triggerAndWait(T.L, pbId, "an alert in L once GP withdraws the allowance", true);
    await call(U.GP_ADMIN, "PATCH", `/api/soar/playbooks/${pbId}`, { body: { childMayDisable: true } });
    const back = await call(U.L_ADMIN, "DELETE", `/api/soar/playbooks/${pbId}/opt-out`);
    ok(back.status === 200 && back.json?.changed === true, `L opts back in (${back.status})`);
    await triggerAndWait(T.L, pbId, "an alert in L after opting back in", true);
  }

  console.log("\n── 8. the unrelated tenant, the delete, and the leak scan ──");
  {
    ok(((await call(U.U_ADMIN, "GET", `/api/soar/playbooks?search=${encodeURIComponent(MARK)}`)).json ?? []).length === 0, "U's list never shows P");
    ok((await call(U.U_ADMIN, "GET", `/api/soar/playbooks/${pbId}`)).status === 404 && (await call(U.U_ADMIN, "POST", `/api/soar/playbooks/${pbId}/execute`, { body: {} })).status === 403, "…and cannot read or run it");
    const del = await call(U.GP_ADMIN, "DELETE", `/api/soar/playbooks/${pbId}`);
    ok(del.status === 200 && (await pool.query(`SELECT count(*)::int AS n FROM tenant_content_opt_outs WHERE content_id = $1`, [pbId])).rows[0].n === 0,
      `GP deletes P (${del.status}) and its children's opt-outs go with it`);
    const forbidden: Array<[string, string]> = [["GP's tenant id", T.GP], ["PM's tenant id", T.PM], ["PM's name", NAME[T.PM]], ["GP admin's user id", U.GP_ADMIN], ["PS's tenant id", T.PS], ["GP's webhook", `hooks.example.test/${MARK}`]];
    for (const [what, needle] of forbidden) {
      const hit = leafTexts.find((t) => t.text.includes(needle));
      ok(!hit, `${what} appears in none of L's ${leafTexts.length} responses${hit ? ` (found in ${hit.what})` : ""}`);
    }
    ok(leafTexts.some((t) => t.text.includes(NAME[T.GP])), "…while the owner's NAME is what L is shown");
  }
} catch (e: any) {
  ok(false, `the gate threw: ${e?.stack ?? e}`);
} finally {
  await cleanup().catch((e) => console.log(`cleanup: ${e?.message ?? e}`));
  server.close();
  await pool.end().catch(() => {});
}
finish();
