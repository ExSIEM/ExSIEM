/** ExSIEM — release regression test. */
/**
 * The tenant hierarchy, phase 2b: policy propagation of SAVED SEARCHES — a
 * parent's saved search listed and RUN in every tenant below it from the
 * parent's ONE saved_searches row, never copied, over the child's own events
 * — driven through the REAL routes over HTTP and the REAL ExQL executor
 * against a real database.
 *
 * The estate under test, built through the API as a superadmin would:
 *
 *     GP (grandparent, owns saved search Q marked "applies to child tenants")
 *     ├── PM (middle parent) ── L (leaf)
 *     └── PS (sibling parent) ── S1
 *     U  (unrelated top-level tenant)
 *
 * L holds three events Q matches, S1 one, GP none, U two. What it proves:
 *
 *   1. With every link visible, L lists Q read-only (marked with GP's NAME,
 *      under L's own tenant id, no author, no schedule, none of GP's run
 *      stats) and running it in L answers L's three events — nothing is
 *      written to GP's row (its run count and cache stay as they were) and no
 *      alert is raised anywhere. S1 runs it over its one event.
 *   2. Editing Q in GP changes what L runs at the next read; the table holds
 *      exactly one Q and the children own no saved search at all.
 *   3. Propagation off on GP → PM removes Q from L (list, by id, run are 404)
 *      while S1 still has it; back on restores L.
 *   4. With parent_visible_to_child off, L's API lists Q nowhere (list, by
 *      id, PATCH, DELETE, run, cached, opt-out are 404); one visible link is
 *      not enough. Visible, PATCH and DELETE answer 403
 *      inherited_saved_search_read_only; /cached never hands L the owner's
 *      cached rows.
 *   5. Opt-out: refused (403) while GP does not allow it; honoured when it
 *      does (the list marks it, the overview counts it, GP sees it by tenant
 *      name); undone with DELETE; not honoured once GP withdraws the allowance.
 *   6. U never sees Q. No response L receives contains GP's or PM's tenant
 *      id, PM's name, or GP's author's user id.
 *
 * Run: DATABASE_URL=postgres://… npx tsx tests/tenant-saved-search-propagation.test.ts
 */
import express from "express";
import { randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import pg from "pg";
import { requireLiveDb } from "./_require-live-db";
import { purgeTenant } from "./_tenant-cleanup";

process.env.SESSION_SECRET ??= "tenant-saved-search-gate-session-secret-0123456789abcdef";
process.env.FIELD_ENCRYPTION_KEY ??= "tenant-saved-search-gate-field-key-fedcba9876543210-xyz";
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
  console.log(`\ntenant-saved-search-propagation: ${passed} passed, ${failed} failed`);
  if (failed) {
    console.log("\nFailures:");
    for (const f of failures) console.log(`  - ${f}`);
    process.exit(1);
  }
  process.exit(0);
}

console.log("\n── 0. the schema, the migration and the run path ──");
{
  const schema = read("shared/schema.ts");
  const block = schema.slice(schema.indexOf('export const savedSearches = pgTable("saved_searches"'), schema.indexOf("export const insertSavedSearchSchema"));
  ok(/appliesToChildren: boolean\("applies_to_children"\)\.notNull\(\)\.default\(false\)/.test(block)
    && /childMayDisable: boolean\("child_may_disable"\)\.notNull\(\)\.default\(false\)/.test(block),
    "saved_searches declares applies_to_children and child_may_disable, both default false");
  const mig = read("migrations/0043_policy_propagation_content.sql");
  ok(/ALTER TABLE saved_searches ADD COLUMN IF NOT EXISTS applies_to_children BOOLEAN NOT NULL DEFAULT false/.test(mig)
    && /ALTER TABLE saved_searches ADD COLUMN IF NOT EXISTS child_may_disable BOOLEAN NOT NULL DEFAULT false/.test(mig),
    "migrations/0043 adds both flags idempotently");
  const routes = decomment(read("server/routes/savedSearches.ts"));
  ok(/if \(!search\) \{ const ran = await runInheritedSavedSearch\(tenantId, String\(req\.params\.id\)\); if \(ran\) return res\.json\(ran\); \}/.test(routes)
    && /if \(!search \|\| search\.tenantId !== tenantId\) return res\.status\(404\)/.test(routes),
    "POST /:id/run tries an inherited search only when the tenant's own lookup misses, and the owner-or-404 line stands");
  const inh = decomment(read("server/inheritedSavedSearches.ts"));
  ok(/const result = await executeExQL\(search\.query, viewer\);/.test(inh) && !/db\.update\(savedSearches\)/.test(inh) && !/db\.insert\(alerts\)/.test(inh),
    "an inherited run executes over the VIEWER's tenant and writes nothing — no stats, no cache, no alert");
  ok(/schedule: null, alertOnResults: false,/.test(inh), "an inherited search is presented with no schedule and no alerting: those stay with the owner");
}

if (!requireLiveDb("the tenant saved-search-propagation gate")) finish();

const DATABASE_URL = process.env.DATABASE_URL!;
const pool = new pg.Pool({ connectionString: DATABASE_URL });
await pool.query(read("migrations/0041_tenant_hierarchy.sql"));
await pool.query(read("migrations/0042_policy_propagation.sql"));
await pool.query(read("migrations/0043_policy_propagation_content.sql"));
await pool.query(read("migrations/0043_policy_propagation_content.sql"));

const MARK = randomUUID().slice(0, 8);
const T = { GP: `tq-${MARK}-gp`, PM: `tq-${MARK}-pm`, L: `tq-${MARK}-l`, PS: `tq-${MARK}-ps`, S1: `tq-${MARK}-s1`, U: `tq-${MARK}-u` };
const NAME: Record<string, string> = {
  [T.GP]: `Grandparent MSSP ${MARK}`, [T.PM]: `Middle Parent ${MARK}`, [T.L]: `Leaf Tenant ${MARK}`,
  [T.PS]: `Sibling Parent ${MARK}`, [T.S1]: `Sibling Child ${MARK}`, [T.U]: `Unrelated ${MARK}`,
};
const U = { SUPER: randomUUID(), GP_ADMIN: randomUUID(), L_ADMIN: randomUUID(), S1_ADMIN: randomUUID(), U_ADMIN: randomUUID() };
const allTenants = Object.values(T);
const Q_NAME = `Propagated search ${MARK}`;
const SRC = `gate-${MARK}`;
const SRC2 = `gate2-${MARK}`;

async function cleanup() {
  await pool.query(`DELETE FROM tenant_content_opt_outs WHERE tenant_id = ANY($1)`, [allTenants]).catch(() => {});
  await pool.query(`DELETE FROM tenant_parent_links WHERE tenant_id = ANY($1) OR parent_tenant_id = ANY($1)`, [allTenants]);
  await pool.query(`DELETE FROM security_audit_events WHERE event_type = 'tenant_hierarchy_changed' AND resource_id = ANY($1)`, [allTenants]).catch(() => {});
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
let seq = 0;
async function event(tenant: string, source: string): Promise<void> {
  await pool.query(`INSERT INTO security_logs (id, tenant_id, timestamp, source, level, category, message, source_ip) VALUES ($1,$2,NOW(),$3,'info','security',$4,$5)`,
    [`tq-${MARK}-ev-${++seq}`, tenant, source, `event ${seq} of ${source}`, `10.9.${seq & 255}.1`]);
}
const gpRow = async () => (await pool.query(`SELECT run_count, cached_at, cached_rows, last_run_at FROM saved_searches WHERE name = $1`, [Q_NAME])).rows[0];
const alertCount = async () => Number((await pool.query(`SELECT count(*)::int AS n FROM alerts WHERE tenant_id = ANY($1)`, [allTenants])).rows[0].n);

let qId = "";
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
  for (let i = 0; i < 3; i++) await event(T.L, SRC);
  await event(T.S1, SRC);
  await event(T.U, SRC); await event(T.U, SRC);
  await event(T.L, SRC2); await event(T.L, SRC2); await event(T.L, SRC2); await event(T.L, SRC2);

  console.log("\n── 1. the estate, and one propagated saved search ──");
  {
    const put = (child: string, parent: string) => call(U.SUPER, "PUT", `/api/tenant-hierarchy/${child}/parent`, { body: { parentTenantId: parent } });
    const r = [await put(T.PM, T.GP), await put(T.L, T.PM), await put(T.PS, T.GP), await put(T.S1, T.PS)];
    ok(r.every((x) => x.status === 200), `four PUT …/parent calls answer 200 (${r.map((x) => x.status).join(",")})`);
    const created = await call(U.GP_ADMIN, "POST", "/api/saved-searches", {
      body: { name: Q_NAME, query: `logs source=${SRC} last 1d`, description: "estate-wide hunt", schedule: "*/5 * * * *", alertOnResults: true, alertSeverity: "high", appliesToChildren: true, childMayDisable: false },
    });
    qId = created.json?.id ?? "";
    ok(created.status === 201 && qId && created.json?.appliesToChildren === true && created.json?.childMayDisable === false,
      `GP's admin creates Q with "applies to child tenants" on, scheduled and alerting (${created.status})`);
    const db = (await pool.query(`SELECT tenant_id, applies_to_children, child_may_disable FROM saved_searches WHERE name = $1`, [Q_NAME])).rows;
    ok(db.length === 1 && db[0].tenant_id === T.GP && db[0].applies_to_children === true, "…stored once, under GP, with the flag");
    // Visibility on along the whole path for the first half; it is switched off again in step 4.
    await call(U.SUPER, "PATCH", `/api/tenant-hierarchy/${T.L}/link`, { body: { parentVisibleToChild: true } });
    await call(U.SUPER, "PATCH", `/api/tenant-hierarchy/${T.PM}/link`, { body: { parentVisibleToChild: true } });
    await call(U.SUPER, "PATCH", `/api/tenant-hierarchy/${T.S1}/link`, { body: { parentVisibleToChild: true } });
    await call(U.SUPER, "PATCH", `/api/tenant-hierarchy/${T.PS}/link`, { body: { parentVisibleToChild: true } });
  }

  console.log("\n── 2. L lists Q read-only and RUNS it over its own events; GP's row is untouched ──");
  {
    const list = await call(U.L_ADMIN, "GET", "/api/saved-searches");
    const row = (list.json ?? []).find((s: any) => s.id === qId);
    ok(list.status === 200 && row && row.inherited === true && row.readOnly === true && row.inheritedFrom === NAME[T.GP] && row.tenantId === T.L && row.createdBy === null,
      `L lists Q read-only, "inherited from ${row?.inheritedFrom}", under L's own tenant id, no author`);
    ok(row?.schedule === null && row?.alertOnResults === false && row?.runCount === 0 && row?.lastRunAt === null,
      "…with no schedule, no alerting and none of GP's run statistics (those stay with the owner)");
    ok((list.json ?? []).filter((s: any) => s.id === qId).length === 1 && (list.json ?? []).every((s: any) => s.tenantId === T.L), "…listed once, and every row is under L's tenant id");
    const byId = await call(U.L_ADMIN, "GET", `/api/saved-searches/${qId}`);
    ok(byId.status === 200 && byId.json?.inherited === true && byId.json?.query === `logs source=${SRC} last 1d`, `GET /:id answers the inherited search read-only (${byId.status})`);
    const before = await gpRow();
    const alertsBefore = await alertCount();
    const run = await call(U.L_ADMIN, "POST", `/api/saved-searches/${qId}/run`, { body: {} });
    ok(run.status === 200 && run.json?.result?.success === true && run.json?.result?.totalCount === 3 && run.json?.inherited === true && run.json?.alertCreated === false,
      `L runs Q and gets L's three events (${run.status}; totalCount=${run.json?.result?.totalCount}; alertCreated=${run.json?.alertCreated})`);
    const s1 = await call(U.S1_ADMIN, "POST", `/api/saved-searches/${qId}/run`, { body: {} });
    ok(s1.json?.result?.totalCount === 1, `S1 runs Q and gets its one event (totalCount=${s1.json?.result?.totalCount})`);
    const after = await gpRow();
    ok(after.run_count === before.run_count && after.cached_at === before.cached_at && after.last_run_at === before.last_run_at,
      `GP's row is untouched by the children's runs (run_count ${before.run_count} → ${after.run_count}, cache ${before.cached_at} → ${after.cached_at})`);
    ok((await alertCount()) === alertsBefore, "…and no alert was raised anywhere, though Q alerts on results for GP");
    const gpRun = await call(U.GP_ADMIN, "POST", `/api/saved-searches/${qId}/run`, { body: {} });
    ok(gpRun.json?.result?.totalCount === 0 && (await gpRow()).run_count === before.run_count + 1, "GP's own run sees GP's zero events and counts on GP's row");
    const cached = await call(U.L_ADMIN, "GET", `/api/saved-searches/${qId}/cached`);
    ok(cached.status === 200 && cached.json?.cached === false && Array.isArray(cached.json?.rows) && cached.json.rows.length === 0 && cached.json?.inherited === true,
      "/cached in L answers 'not computed' with no rows: the owner's cache never reaches a child");
    const hist = await call(U.L_ADMIN, "GET", `/api/saved-searches/${qId}/history`);
    ok(hist.status === 404, `/history stays with the owner (${hist.status} in L)`);
  }

  console.log("\n── 3. GP edits Q once; L follows; nothing is copied ──");
  {
    const patch = await call(U.GP_ADMIN, "PATCH", `/api/saved-searches/${qId}`, { body: { query: `logs source=${SRC2} last 1d` } });
    ok(patch.status === 200 && patch.json?.query === `logs source=${SRC2} last 1d`, `GP's admin changes Q's query (${patch.status})`);
    const run = await call(U.L_ADMIN, "POST", `/api/saved-searches/${qId}/run`, { body: {} });
    ok(run.json?.result?.totalCount === 4 && run.json?.query === `logs source=${SRC2} last 1d`, `L's next run uses the new query: four events (totalCount=${run.json?.result?.totalCount})`);
    const n = (await pool.query(`SELECT count(*)::int AS n FROM saved_searches WHERE name = $1`, [Q_NAME])).rows[0].n;
    const inChildren = (await pool.query(`SELECT count(*)::int AS n FROM saved_searches WHERE tenant_id = ANY($1)`, [[T.L, T.PM, T.PS, T.S1]])).rows[0].n;
    ok(n === 1 && inChildren === 0, `the table holds exactly one Q and the children own no saved search at all (${n} Q, ${inChildren} in children)`);
  }

  console.log("\n── 4. a disabled link cuts the subtree below it ──");
  {
    const off = await call(U.SUPER, "PATCH", `/api/tenant-hierarchy/${T.PM}/link`, { body: { policyPropagationEnabled: false } });
    ok(off.status === 200, `propagation off on GP → PM (${off.status})`);
    ok(!(await call(U.L_ADMIN, "GET", "/api/saved-searches")).json?.some?.((s: any) => s.id === qId), "L's list no longer carries Q");
    ok((await call(U.L_ADMIN, "GET", `/api/saved-searches/${qId}`)).status === 404 && (await call(U.L_ADMIN, "POST", `/api/saved-searches/${qId}/run`, { body: {} })).status === 404,
      "…by id and run are 404 in L below the cut link");
    const s1 = await call(U.S1_ADMIN, "POST", `/api/saved-searches/${qId}/run`, { body: {} });
    ok(s1.status === 200 && s1.json?.result?.success === true && s1.json?.result?.totalCount === 0, `S1 (the sibling subtree) still runs it, over its own events (${s1.status}; totalCount=${s1.json?.result?.totalCount} of the new source)`);
    const on = await call(U.SUPER, "PATCH", `/api/tenant-hierarchy/${T.PM}/link`, { body: { policyPropagationEnabled: true } });
    ok(on.status === 200 && (await call(U.L_ADMIN, "GET", `/api/saved-searches/${qId}`)).status === 200, "turned back on, L has it again");
  }

  console.log("\n── 5. what the leaf sees with visibility off: nothing; then read-only ──");
  {
    await call(U.SUPER, "PATCH", `/api/tenant-hierarchy/${T.PM}/link`, { body: { parentVisibleToChild: false } });
    const list = await call(U.L_ADMIN, "GET", "/api/saved-searches");
    ok(list.status === 200 && !(list.json ?? []).some((s: any) => s.id === qId), "with GP → PM not visible (PM → L still is), L's list shows no inherited search: every link on the path must allow it");
    ok((await call(U.L_ADMIN, "GET", `/api/saved-searches/${qId}`)).status === 404, "GET /:id is 404 in L");
    ok((await call(U.L_ADMIN, "PATCH", `/api/saved-searches/${qId}`, { body: { isEnabled: false } })).status === 404, "PATCH is 404 in L");
    ok((await call(U.L_ADMIN, "DELETE", `/api/saved-searches/${qId}`)).status === 404, "DELETE is 404 in L");
    ok((await call(U.L_ADMIN, "POST", `/api/saved-searches/${qId}/run`, { body: {} })).status === 404, "run is 404 in L");
    ok((await call(U.L_ADMIN, "GET", `/api/saved-searches/${qId}/cached`)).status === 404, "cached is 404 in L");
    ok((await call(U.L_ADMIN, "POST", `/api/saved-searches/${qId}/opt-out`, { body: {} })).status === 404, "opt-out is 404 in L: a hidden search is not acknowledged");
    const scope = await call(U.L_ADMIN, "GET", "/api/tenant-hierarchy/propagation");
    ok(scope.json?.types?.savedSearches?.inherited === 1, `…while L's propagation scope still counts 1 inherited search (${JSON.stringify(scope.json?.types?.savedSearches)})`);
    await call(U.SUPER, "PATCH", `/api/tenant-hierarchy/${T.PM}/link`, { body: { parentVisibleToChild: true } });
    for (const [label, r] of [
      ["PATCH the query", await call(U.L_ADMIN, "PATCH", `/api/saved-searches/${qId}`, { body: { query: "logs | head 1" } })],
      ["PATCH isEnabled (the enable toggle)", await call(U.L_ADMIN, "PATCH", `/api/saved-searches/${qId}`, { body: { isEnabled: false } })],
      ["DELETE", await call(U.L_ADMIN, "DELETE", `/api/saved-searches/${qId}`)],
    ] as const) {
      ok(r.status === 403 && r.json?.error === "inherited_saved_search_read_only" && String(r.json?.message).includes(NAME[T.GP]),
        `${label} in L → 403 inherited_saved_search_read_only naming ${NAME[T.GP]} (${r.status} ${r.json?.error})`);
    }
    const still = (await pool.query(`SELECT query, is_enabled FROM saved_searches WHERE id = $1`, [qId])).rows[0];
    ok(still?.query === `logs source=${SRC2} last 1d` && still?.is_enabled === true, "…and Q is untouched");
  }

  console.log("\n── 6. opt-out: parent-controlled ──");
  {
    const refused = await call(U.L_ADMIN, "POST", `/api/saved-searches/${qId}/opt-out`, { body: { reason: "not for us" } });
    ok(refused.status === 403 && refused.json?.error === "child_may_not_disable", `L cannot opt out while GP does not allow it (${refused.status} ${refused.json?.error})`);
    const allow = await call(U.GP_ADMIN, "PATCH", `/api/saved-searches/${qId}`, { body: { childMayDisable: true } });
    ok(allow.status === 200 && allow.json?.childMayDisable === true, `GP allows children to disable Q (${allow.status})`);
    const opted = await call(U.L_ADMIN, "POST", `/api/saved-searches/${qId}/opt-out`, { body: { reason: "not for us" } });
    ok(opted.status === 200 && opted.json?.optedOut === true && opted.json?.searchId === qId, `L opts out (${opted.status})`);
    const rec = (await pool.query(`SELECT content_type, content_id, opted_out_by, reason FROM tenant_content_opt_outs WHERE tenant_id = $1`, [T.L])).rows[0];
    ok(rec?.content_type === "saved_search" && rec?.content_id === qId && rec?.opted_out_by === U.L_ADMIN && rec?.reason === "not for us", "…recorded under content_type saved_search with who, what and why");
    const leafRow = (await call(U.L_ADMIN, "GET", "/api/saved-searches")).json?.find?.((s: any) => s.id === qId);
    ok(leafRow?.optedOut === true && leafRow?.childMayDisable === true, "L's list marks Q as opted out, with the opt-out control available");
    const gpView = await call(U.GP_ADMIN, "GET", `/api/saved-searches/${qId}/opt-outs`);
    ok(gpView.status === 200 && gpView.json?.optOuts?.length === 1 && gpView.json.optOuts[0].tenantName === NAME[T.L] && gpView.json.optOuts[0].reason === "not for us",
      `GP sees the opt-out, by L's name, with the reason (${gpView.status})`);
    const gpList = (await call(U.GP_ADMIN, "GET", "/api/saved-searches")).json?.find?.((s: any) => s.id === qId);
    ok(gpList?.appliesToChildren === true && gpList?.inheritedBy === 4 && gpList?.optOutCount === 1 && gpList?.inherited === false,
      `GP's list says Q applies to 4 tenants below, 1 opted out (${gpList?.inheritedBy}/${gpList?.optOutCount})`);
    const overview = await call(U.GP_ADMIN, "GET", "/api/tenant-hierarchy");
    const node = (id: string) => overview.json?.nodes?.find((n: any) => n.id === id)?.propagation?.types?.savedSearches;
    ok(node(T.GP)?.propagated === 1 && node(T.L)?.inherited === 1 && node(T.L)?.optedOut === 1 && node(T.S1)?.optedOut === 0,
      `the overview, per type: GP propagates 1 saved search; L inherits 1 and opted out of 1 (${JSON.stringify({ gp: node(T.GP), l: node(T.L) })})`);
    await call(U.GP_ADMIN, "PATCH", `/api/saved-searches/${qId}`, { body: { childMayDisable: false } });
    ok((await call(U.L_ADMIN, "GET", "/api/saved-searches")).json?.find?.((s: any) => s.id === qId)?.optedOut === false, "GP withdraws the allowance: L's row no longer reads opted out");
    await call(U.GP_ADMIN, "PATCH", `/api/saved-searches/${qId}`, { body: { childMayDisable: true } });
    const back = await call(U.L_ADMIN, "DELETE", `/api/saved-searches/${qId}/opt-out`);
    ok(back.status === 200 && back.json?.changed === true, `L opts back in (${back.status})`);
  }

  console.log("\n── 7. the unrelated tenant, the delete, and the leak scan ──");
  {
    ok(!(await call(U.U_ADMIN, "GET", "/api/saved-searches")).json?.some?.((s: any) => s.id === qId), "U's list never shows Q");
    ok((await call(U.U_ADMIN, "GET", `/api/saved-searches/${qId}`)).status === 404 && (await call(U.U_ADMIN, "POST", `/api/saved-searches/${qId}/run`, { body: {} })).status === 404, "…and cannot read or run it");
    const del = await call(U.GP_ADMIN, "DELETE", `/api/saved-searches/${qId}`);
    ok(del.status === 200 && (await pool.query(`SELECT count(*)::int AS n FROM tenant_content_opt_outs WHERE content_id = $1`, [qId])).rows[0].n === 0,
      `GP deletes Q (${del.status}) and its children's opt-outs go with it`);
    const forbidden: Array<[string, string]> = [["GP's tenant id", T.GP], ["PM's tenant id", T.PM], ["PM's name", NAME[T.PM]], ["GP admin's user id", U.GP_ADMIN], ["PS's tenant id", T.PS]];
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
