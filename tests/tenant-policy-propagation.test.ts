/** ExSIEM — release regression test. */
/**
 * The tenant hierarchy, phase 2: policy propagation of detection rules —
 * inherited content evaluated at run time from the parent's ONE row, never
 * copied — driven through the REAL routes over HTTP and the REAL correlation
 * engine (server/realtimePipeline.ts) against a real database.
 *
 * The estate under test, built through the API as a superadmin would:
 *
 *     GP (grandparent, owns rule R marked "applies to child tenants")
 *     ├── PM (middle parent) ── L (leaf)
 *     └── PS (sibling parent) ── S1
 *     U  (unrelated top-level tenant)
 *
 * What it proves, each against the route, the engine and the database:
 *
 *   1. An event in the leaf L matches R and raises an alert IN L, naming R —
 *      and so does one in the sibling subtree (S1); an event in U never does.
 *      Two children firing inside one window both alert (the per-child
 *      cooldown; the row's single last_triggered gates only the owner).
 *   2. Editing R in GP changes what fires in L, with NO row copied: the rule
 *      table holds exactly one R, and L owns none.
 *   3. Turning propagation off on the middle link stops R below it at the next
 *      refresh (the hierarchy change marks the rules stale at once) while the
 *      sibling subtree still gets it; turning it back on restores L.
 *   4. With parent_visible_to_child off, L's API lists R nowhere (list, by id,
 *      PATCH, DELETE are 404) while its counts still include it; with it on
 *      along the whole path, R is listed read-only, marked with GP's NAME, and
 *      PATCH / DELETE / enable-toggle / snooze answer 403 with a message. A
 *      path with one visible link and one not stays hidden.
 *   5. Opt-out: refused (403) while GP does not allow it; honoured when it
 *      does (R stops firing in L only, S1 still fires); visible to GP by
 *      tenant name; undone with DELETE. An opt-out recorded earlier is not
 *      honoured once GP withdraws the allowance.
 *   6. GP's stats for R aggregate the hits across children; L's counts and
 *      MITRE technique count include the rules it inherits; alerts in L name
 *      R with no link to open it while hidden, and with one when visible.
 *   7. No response L receives ever contains GP's or PM's tenant id, PM's name,
 *      or GP's author's user id.
 *   8. The overview reports what each tenant propagates, inherits and opted
 *      out of.
 *   9. The per-event cost of the tenant test is measured: a Set lookup for a
 *      propagated rule, one string compare for every other rule.
 *
 * Run: DATABASE_URL=postgres://… npx tsx tests/tenant-policy-propagation.test.ts
 */
import express from "express";
import { randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import pg from "pg";
import { requireLiveDb } from "./_require-live-db";
import { purgeTenant } from "./_tenant-cleanup";

process.env.SESSION_SECRET ??= "tenant-propagation-gate-session-secret-0123456789abcdef";
process.env.FIELD_ENCRYPTION_KEY ??= "tenant-propagation-gate-field-key-fedcba9876543210-xyz";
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
  console.log(`\ntenant-policy-propagation: ${passed} passed, ${failed} failed`);
  if (failed) {
    console.log("\nFailures:");
    for (const f of failures) console.log(`  - ${f}`);
    process.exit(1);
  }
  process.exit(0);
}

// ── Source: the pieces the behaviour below depends on ────────────────────────
console.log("\n── 0. the schema, the migration and the engine ──");
{
  const schema = read("shared/schema.ts");
  ok(/appliesToChildren: boolean\("applies_to_children"\)\.notNull\(\)\.default\(false\)/.test(schema)
    && /childMayDisable: boolean\("child_may_disable"\)\.notNull\(\)\.default\(false\)/.test(schema),
    "correlation_rules declares applies_to_children and child_may_disable, both default false");
  ok(/export const tenantContentOptOuts = pgTable\("tenant_content_opt_outs"/.test(schema), "tenant_content_opt_outs is declared in shared/schema.ts");
  const mig = read("migrations/0042_policy_propagation.sql");
  ok(/ADD COLUMN IF NOT EXISTS applies_to_children BOOLEAN NOT NULL DEFAULT false/.test(mig)
    && /CREATE TABLE IF NOT EXISTS tenant_content_opt_outs/.test(mig) && !/CONCURRENTLY/i.test(mig),
    "migrations/0042 adds the flags and the table idempotently, as one transaction");
  const engine = decomment(read("server/realtimePipeline.ts"));
  const sites = (engine.match(/if \(!ruleAppliesTo\(rule, (log\.tenantId|tenantId)\)\) (continue|return false)/g) ?? []).length;
  ok(sites === 5, `every tenant check on the engine's match paths goes through ruleAppliesTo (${sites} of 5)`);
  ok(/if \(\(rule\.tenantId \|\| ""\) === t\) return true;/.test(engine)
    && /return rule\.childTenants !== undefined && rule\.childTenants\.has\(t\);/.test(engine),
    "ruleAppliesTo: strict owner equality (empty-tenant rule ≠ all tenants), then the precomputed child set");
  ok(/\$\{log\.tenantId \|\| rule\.tenantId\}:\$\{rule\.id\}:/.test(engine), "the alert fingerprint carries the EVENT's tenant, so two children get two alerts");
  ok(/onHierarchyInvalidated\(\(\) => \{\s*rulesLastRefreshed = 0;/.test(engine), "a hierarchy change marks the compiled rules stale on this worker");
  ok(/export function onHierarchyInvalidated/.test(read("server/tenantHierarchy.ts")), "…and the hierarchy module offers that hook");
}

if (!requireLiveDb("the tenant policy-propagation gate")) finish();

const DATABASE_URL = process.env.DATABASE_URL!;
const pool = new pg.Pool({ connectionString: DATABASE_URL });
// CI's job creates the schema with drizzle-kit push alone, which never runs
// migrations/*.sql. Apply both hierarchy migrations here — idempotent, and
// exactly what tools/apply-sql-migrations.cjs runs — and run 0042 twice.
await pool.query(read("migrations/0041_tenant_hierarchy.sql"));
await pool.query(read("migrations/0042_policy_propagation.sql"));
await pool.query(read("migrations/0042_policy_propagation.sql"));

const MARK = randomUUID().slice(0, 8);
const T = { GP: `tp-${MARK}-gp`, PM: `tp-${MARK}-pm`, L: `tp-${MARK}-l`, PS: `tp-${MARK}-ps`, S1: `tp-${MARK}-s1`, U: `tp-${MARK}-u` };
const NAME: Record<string, string> = {
  [T.GP]: `Grandparent MSSP ${MARK}`, [T.PM]: `Middle Parent ${MARK}`, [T.L]: `Leaf Tenant ${MARK}`,
  [T.PS]: `Sibling Parent ${MARK}`, [T.S1]: `Sibling Child ${MARK}`, [T.U]: `Unrelated ${MARK}`,
};
const U = { SUPER: randomUUID(), GP_ADMIN: randomUUID(), PM_ADMIN: randomUUID(), L_ADMIN: randomUUID(), S1_ADMIN: randomUUID(), U_ADMIN: randomUUID() };
const allTenants = Object.values(T);
const RULE_NAME = `Propagated rule ${MARK}`;
const PROBE = `probe-${MARK}`;
const PROBE2 = `probe2-${MARK}`;

async function cleanup() {
  await pool.query(`DELETE FROM tenant_content_opt_outs WHERE tenant_id = ANY($1)`, [allTenants]).catch(() => {});
  await pool.query(`DELETE FROM tenant_parent_links WHERE tenant_id = ANY($1) OR parent_tenant_id = ANY($1)`, [allTenants]);
  await pool.query(`DELETE FROM security_audit_events WHERE event_type = 'tenant_hierarchy_changed' AND resource_id = ANY($1)`, [allTenants]).catch(() => {});
  for (let pass = 0; pass < 2; pass++) for (const t of allTenants) await purgeTenant(pool, t).catch(() => {});
  await pool.query(`DELETE FROM users WHERE id = ANY($1)`, [Object.values(U)]).catch(() => {});
  const left = (await pool.query(`SELECT id FROM tenants WHERE id = ANY($1)`, [allTenants])).rows.map((r: any) => r.id);
  if (left.length) console.log(`  ⚠ cleanup left tenants behind: ${left.join(", ")}`);
}

// ── The harness: the real route stack behind a stand-in session ──────────────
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
const engine = await import("../server/realtimePipeline");
const server = app.listen(0);
await new Promise<void>((r) => server.once("listening", () => r()));
const BASE = `http://127.0.0.1:${(server.address() as any).port}`;

/** Every byte the leaf's admin ever receives — scanned at the end for the parent's data. */
const leafTexts: Array<{ what: string; text: string }> = [];
async function call(as: string | null, method: string, path: string, opts: { body?: unknown; tenant?: string; headers?: Record<string, string> } = {}) {
  const headers: Record<string, string> = { "x-requested-with": "XMLHttpRequest", ...(opts.headers ?? {}) };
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
async function waitFor<T>(what: string, fn: () => Promise<T | null | undefined | false>, timeoutMs = 15_000): Promise<T | null> {
  const until = Date.now() + timeoutMs;
  for (;;) {
    const v = await fn();
    if (v) return v as T;
    if (Date.now() > until) { console.log(`  … timed out waiting for ${what}`); return null; }
    await sleep(200);
  }
}
async function alertsIn(tenant: string, ruleId: string): Promise<any[]> {
  return (await pool.query(`SELECT id, tenant_id, title, correlation_rule_id, source_log_ids FROM alerts WHERE tenant_id = $1 AND correlation_rule_id = $2 ORDER BY created_at`, [tenant, ruleId])).rows;
}
let eventSeq = 0;
/** Ingest one event for a tenant through the engine's drain path (the row exactly as security_logs holds it). */
async function ingest(tenant: string, message: string): Promise<string> {
  const id = `tp-${MARK}-ev-${++eventSeq}`;
  const sourceIp = `10.${(eventSeq >> 8) & 255}.${eventSeq & 255}.7`;
  const row = { id, tenant_id: tenant, timestamp: new Date(), source: "gate", level: "warning", category: "security", message, source_ip: sourceIp };
  await pool.query(`INSERT INTO security_logs (id, tenant_id, timestamp, source, level, category, message, source_ip) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
    [row.id, row.tenant_id, row.timestamp, row.source, row.level, row.category, row.message, row.source_ip]);
  await engine.correlateDrainedRows([row as any]);
  return id;
}
/** Fire an event that MUST alert, wait for it, and return the alert rows of that tenant. */
async function expectAlert(tenant: string, ruleId: string, message: string, label: string): Promise<any[]> {
  const before = (await alertsIn(tenant, ruleId)).length;
  await ingest(tenant, message);
  const rows = await waitFor<any[]>(`alert in ${NAME[tenant]}`, async () => {
    const r = await alertsIn(tenant, ruleId);
    return r.length > before ? r : null;
  });
  ok(rows !== null && rows.length > before, `${label}: an alert is raised in ${NAME[tenant]} (${rows ? rows.length - before : "none"})`);
  return rows ?? [];
}
/** Fire an event that must NOT alert; proven by a positive event processed AFTER it. */
async function expectNoAlert(tenant: string, ruleId: string, message: string, label: string, then: { tenant: string; message: string }): Promise<void> {
  const before = (await alertsIn(tenant, ruleId)).length;
  await ingest(tenant, message);
  const beforeThen = (await alertsIn(then.tenant, ruleId)).length;
  const rows = await expectAlert(then.tenant, ruleId, then.message, `${label} — the later event`);
  // When the proving event is in the SAME tenant, its own alerts are expected there.
  const expected = then.tenant === tenant ? before + Math.max(0, rows.length - beforeThen) : before;
  await sleep(300);
  const after = (await alertsIn(tenant, ruleId)).length;
  ok(after === expected, `${label}: no alert in ${NAME[tenant]} (${before} → ${after}${then.tenant === tenant ? `, ${expected - before} from the later event` : ""})`);
}
const compiledR = (ruleId: string) => (engine._compiledRulesSnapshot() as any[]).find((r) => r.id === ruleId);
const childSet = (ruleId: string): Set<string> => new Set<string>(compiledR(ruleId)?.childTenants ?? []);
const matches = (tenant: string, ruleId: string, message: string) => {
  const log: any = { tenantId: tenant, message, source: "gate", level: "warning", category: "security", timestamp: new Date() };
  return engine._fullScanMatchIds(log).has(ruleId) && engine._prefilterMatchIds(log).has(ruleId);
};

let ruleId = "";
try {
  await cleanup();
  for (const id of allTenants) await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3)`, [id, NAME[id], `${id}@example.test`]);
  const mkUser = (id: string, role: string, tenant: string) => pool.query(
    `INSERT INTO users (id, email, first_name, role, tenant_id, is_active) VALUES ($1,$2,'Gate',$3,$4,true)`, [id, `${id}@example.test`, role, tenant]);
  await mkUser(U.SUPER, "superadmin", T.U);
  await mkUser(U.GP_ADMIN, "admin", T.GP);
  await mkUser(U.PM_ADMIN, "admin", T.PM);
  await mkUser(U.L_ADMIN, "admin", T.L);
  await mkUser(U.S1_ADMIN, "admin", T.S1);
  await mkUser(U.U_ADMIN, "admin", T.U);

  console.log("\n── 1. the estate, and one propagated rule ──");
  {
    const put = (child: string, parent: string) => call(U.SUPER, "PUT", `/api/tenant-hierarchy/${child}/parent`, { body: { parentTenantId: parent } });
    const r = [await put(T.PM, T.GP), await put(T.L, T.PM), await put(T.PS, T.GP), await put(T.S1, T.PS)];
    ok(r.every((x) => x.status === 200), `four PUT …/parent calls answer 200 (${r.map((x) => x.status).join(",")})`);
    const created = await call(U.GP_ADMIN, "POST", "/api/siem/correlation-rules", {
      body: { name: RULE_NAME, conditions: [{ field: "message", operator: "contains", value: PROBE }], threshold: 1, timeWindow: 5, severity: "medium",
        mitreTechniqueIds: ["T1110"], appliesToChildren: true, childMayDisable: false },
    });
    ruleId = created.json?.id ?? "";
    ok(created.status === 201 && ruleId && created.json?.appliesToChildren === true && created.json?.childMayDisable === false,
      `GP's admin creates R with "applies to child tenants" on (${created.status}; appliesToChildren=${created.json?.appliesToChildren})`);
    const db = (await pool.query(`SELECT tenant_id, applies_to_children, child_may_disable FROM correlation_rules WHERE name = $1`, [RULE_NAME])).rows;
    ok(db.length === 1 && db[0].tenant_id === T.GP && db[0].applies_to_children === true, "…stored once, under GP, with the flag");
    const ver = (await pool.query(`SELECT snapshot FROM correlation_rule_versions WHERE rule_id = $1 ORDER BY version DESC LIMIT 1`, [ruleId])).rows[0];
    ok(ver?.snapshot?.appliesToChildren === true, "…and the version history records the flag");
  }

  console.log("\n── 2. the engine evaluates R for every tenant below GP, never for U ──");
  {
    await engine._refreshCorrelationRulesForTests();
    const set = childSet(ruleId);
    ok(compiledR(ruleId) !== undefined, "R is in the compiled rule set");
    ok(set.has(T.PM) && set.has(T.L) && set.has(T.PS) && set.has(T.S1) && !set.has(T.U) && !set.has(T.GP) && set.size === 4,
      `R's precomputed child set is exactly PM, L, PS, S1 (${[...set].map((t) => NAME[t]).join(", ")})`);
    ok(matches(T.L, ruleId, `hello ${PROBE}`) && matches(T.S1, ruleId, `hello ${PROBE}`) && matches(T.GP, ruleId, `hello ${PROBE}`),
      "full-scan and prefilter paths both match R for an event in L, in S1 and in GP itself");
    ok(!matches(T.U, ruleId, `hello ${PROBE}`) && !matches("", ruleId, `hello ${PROBE}`), "…and never for U or a tenantless event");
    ok(engine.ruleAppliesTo({ tenantId: "", conditions: [] } as any, "") && !engine.ruleAppliesTo({ tenantId: "", conditions: [] } as any, T.L),
      "strict: an empty-tenant rule still matches only tenantless events");

    const leaf = await expectAlert(T.L, ruleId, `ssh ${PROBE} from somewhere`, "an event in the leaf L");
    ok(leaf[0]?.tenant_id === T.L && String(leaf[0]?.title).includes(RULE_NAME) && leaf[0]?.correlation_rule_id === ruleId,
      `…IN L, titled with R's name, linked to R's id (${leaf[0]?.title})`);
    const sib = await expectAlert(T.S1, ruleId, `ssh ${PROBE} from elsewhere`, "an event in the sibling subtree's S1, inside the same window");
    ok(sib.length >= 1, "…alerts too: the per-child cooldown, not the rule row's single last_triggered, gates an inherited fire");
    await expectNoAlert(T.U, ruleId, `ssh ${PROBE} unrelated`, "an event in the unrelated tenant U", { tenant: T.PS, message: `ssh ${PROBE} in PS` });
    ok((await alertsIn(T.GP, ruleId)).length === 0 && (await alertsIn(T.PM, ruleId)).length === 0,
      "no alert landed in GP or PM for the children's events");
    const own = await expectAlert(T.GP, ruleId, `ssh ${PROBE} at home`, "GP's own event");
    ok(own[0]?.tenant_id === T.GP, "…alerts in GP, as before");
  }

  console.log("\n── 3. GP edits R once; L follows; nothing is copied ──");
  {
    const patch = await call(U.GP_ADMIN, "PATCH", `/api/siem/correlation-rules/${ruleId}`, { body: { conditions: [{ field: "message", operator: "contains", value: PROBE2 }] } });
    ok(patch.status === 200, `GP's admin changes R's condition (${patch.status})`);
    await engine._refreshCorrelationRulesForTests();
    engine._clearGroupCooldowns(); // the per-child cooldown from step 2 (R's 5-minute window) is dropped here, as the latency bench does
    await expectNoAlert(T.L, ruleId, `ssh ${PROBE} old condition`, "the OLD condition in L", { tenant: T.L, message: `ssh ${PROBE2} new condition` });
    const n = (await pool.query(`SELECT count(*)::int AS n FROM correlation_rules WHERE name = $1`, [RULE_NAME])).rows[0].n;
    const inLeaf = (await pool.query(`SELECT count(*)::int AS n FROM correlation_rules WHERE tenant_id = ANY($1)`, [[T.L, T.PM, T.PS, T.S1]])).rows[0].n;
    ok(n === 1 && inLeaf === 0, `the rule table holds exactly one R and the children own no rule at all (${n} R, ${inLeaf} in children)`);
    engine._clearGroupCooldowns();
  }

  console.log("\n── 4. a disabled link cuts the subtree below it ──");
  {
    const off = await call(U.SUPER, "PATCH", `/api/tenant-hierarchy/${T.PM}/link`, { body: { policyPropagationEnabled: false } });
    ok(off.status === 200 && engine._rulesRefreshDueForTests(), `propagation off on GP → PM marks the rules stale at once (${off.status}, due=${engine._rulesRefreshDueForTests()})`);
    await engine._refreshCorrelationRulesForTests();
    const set = childSet(ruleId);
    ok(!set.has(T.PM) && !set.has(T.L) && set.has(T.PS) && set.has(T.S1), `at the next refresh R reaches PS and S1 but neither PM nor L (${[...set].map((t) => NAME[t]).join(", ")})`);
    await expectNoAlert(T.L, ruleId, `ssh ${PROBE2} below a cut link`, "an event in L below the cut link", { tenant: T.S1, message: `ssh ${PROBE2} sibling still on` });
    const on = await call(U.SUPER, "PATCH", `/api/tenant-hierarchy/${T.PM}/link`, { body: { policyPropagationEnabled: true } });
    await engine._refreshCorrelationRulesForTests();
    engine._clearGroupCooldowns();
    ok(on.status === 200 && childSet(ruleId).has(T.L), "turned back on, L is reached again at the next refresh");
    await expectAlert(T.L, ruleId, `ssh ${PROBE2} link restored`, "an event in L after the link is restored");
  }

  console.log("\n── 5. what the leaf sees: nothing until the links say so, then read-only ──");
  {
    const list = await call(U.L_ADMIN, "GET", `/api/siem/correlation-rules?search=${encodeURIComponent(MARK)}`);
    ok(list.status === 200 && (list.json?.rules ?? []).length === 0 && list.json?.scope?.inherited === 1 && list.json?.scope?.inheritedVisible === false,
      `with parent_visible_to_child off, L's list shows no inherited rule while its scope counts 1 inherited (${JSON.stringify(list.json?.scope)})`);
    const stats = await call(U.L_ADMIN, "GET", "/api/siem/correlation-rules/stats");
    ok(stats.json?.total === 1 && stats.json?.active === 1 && stats.json?.inherited === 1 && stats.json?.own === 0 && stats.json?.mitreTechniques === 1,
      `…but its counts include it: total 1, active 1, inherited 1, MITRE techniques 1 (${JSON.stringify(stats.json)})`);
    ok((await call(U.L_ADMIN, "GET", `/api/siem/correlation-rules/${ruleId}`)).status === 404, "GET /:id is 404 in L");
    ok((await call(U.L_ADMIN, "PATCH", `/api/siem/correlation-rules/${ruleId}`, { body: { isEnabled: false } })).status === 404, "PATCH is 404 in L");
    ok((await call(U.L_ADMIN, "DELETE", `/api/siem/correlation-rules/${ruleId}`)).status === 404, "DELETE is 404 in L");
    ok((await call(U.L_ADMIN, "POST", `/api/siem/correlation-rules/${ruleId}/opt-out`, { body: {} })).status === 404, "opt-out is 404 in L: a hidden rule is not acknowledged");
    const alerts = await call(U.L_ADMIN, "GET", "/api/siem/alerts?limit=50");
    const mine = (alerts.json?.alerts ?? alerts.json ?? []).filter((a: any) => a.correlationRuleId === ruleId);
    ok(mine.length >= 1 && mine.every((a: any) => a.ruleName === RULE_NAME && a.ruleInherited === true && a.ruleOpenable === false),
      `L's alerts still name R (${mine[0]?.ruleName}) as inherited, and NOT openable while hidden`);

    // One visible link on the path is not enough: the most restrictive wins.
    await call(U.SUPER, "PATCH", `/api/tenant-hierarchy/${T.L}/link`, { body: { parentVisibleToChild: true } });
    const half = await call(U.L_ADMIN, "GET", `/api/siem/correlation-rules?search=${encodeURIComponent(MARK)}`);
    ok((half.json?.rules ?? []).length === 0, "PM → L visible but GP → PM not: R stays hidden in L (every link on the path must allow it)");
    await call(U.SUPER, "PATCH", `/api/tenant-hierarchy/${T.PM}/link`, { body: { parentVisibleToChild: true } });

    const shown = await call(U.L_ADMIN, "GET", `/api/siem/correlation-rules?search=${encodeURIComponent(MARK)}`);
    const row = (shown.json?.rules ?? []).find((r: any) => r.id === ruleId);
    ok(row && row.inherited === true && row.readOnly === true && row.inheritedFrom === NAME[T.GP] && row.tenantId === T.L && row.createdBy === null
      && row.childMayDisable === false && shown.json?.scope?.inheritedVisible === true,
      `with both links visible, L lists R read-only, "inherited from ${row?.inheritedFrom}", under L's own tenant id, no author`);
    const byId = await call(U.L_ADMIN, "GET", `/api/siem/correlation-rules/${ruleId}`);
    ok(byId.status === 200 && byId.json?.inherited === true && byId.json?.tenantId === T.L, `GET /:id answers the inherited rule read-only (${byId.status})`);
    for (const [label, r] of [
      ["PATCH the condition", await call(U.L_ADMIN, "PATCH", `/api/siem/correlation-rules/${ruleId}`, { body: { description: "no" } })],
      ["PATCH isEnabled (the enable toggle)", await call(U.L_ADMIN, "PATCH", `/api/siem/correlation-rules/${ruleId}`, { body: { isEnabled: false } })],
      ["DELETE", await call(U.L_ADMIN, "DELETE", `/api/siem/correlation-rules/${ruleId}`)],
      ["snooze", await call(U.L_ADMIN, "POST", `/api/siem/correlation-rules/${ruleId}/suppress`, { body: { hours: 1, reason: "no" } })],
    ] as const) {
      ok(r.status === 403 && r.json?.error === "inherited_rule_read_only" && String(r.json?.message).includes(NAME[T.GP]),
        `${label} in L → 403 inherited_rule_read_only naming ${NAME[T.GP]} (${r.status} ${r.json?.error})`);
    }
    const stillEnabled = (await pool.query(`SELECT is_enabled FROM correlation_rules WHERE id = $1`, [ruleId])).rows[0]?.is_enabled;
    ok(stillEnabled === true, "…and R is untouched");
    const test = await call(U.L_ADMIN, "POST", `/api/siem/correlation-rules/${ruleId}/test`, { body: { log: { message: `x ${PROBE2} y` } } });
    ok(test.status === 200 && (test.json?.matched === true || test.json?.matches === true || test.json?.match === true),
      `L may TEST the inherited rule against its own event (${test.status}: ${JSON.stringify(test.json).slice(0, 80)})`);
    const alerts2 = await call(U.L_ADMIN, "GET", "/api/siem/alerts?limit=50");
    const mine2 = (alerts2.json?.alerts ?? alerts2.json ?? []).filter((a: any) => a.correlationRuleId === ruleId);
    ok(mine2.length >= 1 && mine2.every((a: any) => a.ruleInherited === true && a.ruleOpenable === true), "L's alerts now link to the (visible) rule");
  }

  console.log("\n── 6. opt-out: parent-controlled ──");
  {
    const refused = await call(U.L_ADMIN, "POST", `/api/siem/correlation-rules/${ruleId}/opt-out`, { body: { reason: "noise" } });
    ok(refused.status === 403 && refused.json?.error === "child_may_not_disable", `L cannot opt out while GP does not allow it (${refused.status} ${refused.json?.error})`);
    ok((await pool.query(`SELECT count(*)::int AS n FROM tenant_content_opt_outs WHERE tenant_id = $1`, [T.L])).rows[0].n === 0, "…and nothing was recorded");
    const allow = await call(U.GP_ADMIN, "PATCH", `/api/siem/correlation-rules/${ruleId}`, { body: { childMayDisable: true } });
    ok(allow.status === 200 && allow.json?.childMayDisable === true, `GP allows children to disable R (${allow.status})`);
    const opted = await call(U.L_ADMIN, "POST", `/api/siem/correlation-rules/${ruleId}/opt-out`, { body: { reason: "noise in our estate" } });
    ok(opted.status === 200 && opted.json?.optedOut === true, `L opts out (${opted.status})`);
    const rec = (await pool.query(`SELECT tenant_id, content_type, content_id, opted_out_by, reason FROM tenant_content_opt_outs WHERE tenant_id = $1`, [T.L])).rows[0];
    ok(rec?.content_type === "correlation_rule" && rec?.content_id === ruleId && rec?.opted_out_by === U.L_ADMIN && rec?.reason === "noise in our estate",
      "…recorded with who, what and why");
    ok((await call(U.S1_ADMIN, "POST", `/api/siem/correlation-rules/${ruleId}/opt-out`, { body: {} })).status === 404,
      "S1 (links not visible) still gets 404: visibility governs the API, however the allowance is set");
    await engine._refreshCorrelationRulesForTests();
    engine._clearGroupCooldowns();
    const set = childSet(ruleId);
    ok(!set.has(T.L) && set.has(T.PM) && set.has(T.S1), `at the next refresh R no longer applies to L — and still to PM and S1 (${[...set].map((t) => NAME[t]).join(", ")})`);
    await expectNoAlert(T.L, ruleId, `ssh ${PROBE2} after opting out`, "an event in L after the opt-out", { tenant: T.S1, message: `ssh ${PROBE2} sibling unaffected` });
    const leafRow = (await call(U.L_ADMIN, "GET", `/api/siem/correlation-rules?search=${encodeURIComponent(MARK)}`)).json?.rules?.find((r: any) => r.id === ruleId);
    ok(leafRow?.optedOut === true && leafRow?.childMayDisable === true, "L's list marks R as opted out, with the opt-out control available");
    const gpView = await call(U.GP_ADMIN, "GET", `/api/siem/correlation-rules/${ruleId}/opt-outs`);
    ok(gpView.status === 200 && gpView.json?.optOuts?.length === 1 && gpView.json.optOuts[0].tenantName === NAME[T.L] && gpView.json.optOuts[0].reason === "noise in our estate",
      `GP sees the opt-out, by L's name, with the reason (${gpView.status})`);
    const gpList = (await call(U.GP_ADMIN, "GET", `/api/siem/correlation-rules?search=${encodeURIComponent(MARK)}`)).json?.rules?.find((r: any) => r.id === ruleId);
    ok(gpList?.appliesToChildren === true && gpList?.inheritedBy === 4 && gpList?.optOutCount === 1 && gpList?.inherited === false,
      `GP's list says R applies to 4 tenants below, 1 opted out (${gpList?.inheritedBy}/${gpList?.optOutCount})`);
    const overview = await call(U.GP_ADMIN, "GET", "/api/tenant-hierarchy");
    const node = (id: string) => overview.json?.nodes?.find((n: any) => n.id === id)?.propagation;
    ok(node(T.GP)?.rulesPropagated === 1 && node(T.L)?.rulesInherited === 1 && node(T.L)?.rulesOptedOut === 1 && node(T.S1)?.rulesOptedOut === 0 && node(T.PM)?.rulesInherited === 1,
      `the overview: GP propagates 1; L inherits 1 and opted out of 1; S1 opted out of 0 (${JSON.stringify({ gp: node(T.GP), l: node(T.L) })})`);

    // GP withdraws the allowance: the recorded opt-out is no longer honoured.
    await call(U.GP_ADMIN, "PATCH", `/api/siem/correlation-rules/${ruleId}`, { body: { childMayDisable: false } });
    await engine._refreshCorrelationRulesForTests();
    ok(childSet(ruleId).has(T.L), "GP withdraws the allowance: L is subject to R again, the recorded opt-out notwithstanding");
    ok((await call(U.GP_ADMIN, "GET", `/api/siem/correlation-rules/${ruleId}/opt-outs`)).json?.optOuts?.length === 1, "…and GP still sees what turning it back on would honour");
    await call(U.GP_ADMIN, "PATCH", `/api/siem/correlation-rules/${ruleId}`, { body: { childMayDisable: true } });
    const back = await call(U.L_ADMIN, "DELETE", `/api/siem/correlation-rules/${ruleId}/opt-out`);
    ok(back.status === 200 && back.json?.changed === true, `L opts back in (${back.status})`);
    await engine._refreshCorrelationRulesForTests();
    engine._clearGroupCooldowns();
    ok(childSet(ruleId).has(T.L), "…and is subject to R at the next refresh");
    await expectAlert(T.L, ruleId, `ssh ${PROBE2} opted back in`, "an event in L after opting back in");
  }

  console.log("\n── 7. stats: the parent aggregates across children; the child counts what it inherits ──");
  {
    const l = (await alertsIn(T.L, ruleId)).length, s1 = (await alertsIn(T.S1, ruleId)).length, ps = (await alertsIn(T.PS, ruleId)).length, gp = (await alertsIn(T.GP, ruleId)).length;
    const st = await call(U.GP_ADMIN, "GET", `/api/siem/correlation-rules/${ruleId}/stats`);
    ok(st.status === 200 && st.json?.totalAlerts === l + s1 + ps + gp && st.json?.childAlerts === l + s1 + ps && st.json?.childTenants === 4,
      `GP's stats for R: ${st.json?.totalAlerts} alerts = ${gp} at home + ${st.json?.childAlerts} in children, 4 tenants reached`);
    const gpRow = (await call(U.GP_ADMIN, "GET", `/api/siem/correlation-rules?search=${encodeURIComponent(MARK)}`)).json?.rules?.find((r: any) => r.id === ruleId);
    ok(gpRow?.fired === l + s1 + ps + gp, `GP's list row reads fired=${gpRow?.fired} across the estate`);
    const lRow = (await call(U.L_ADMIN, "GET", `/api/siem/correlation-rules?search=${encodeURIComponent(MARK)}`)).json?.rules?.find((r: any) => r.id === ruleId);
    ok(lRow?.fired === l, `L's row reads only L's own alerts from it (fired=${lRow?.fired} of ${l})`);
    const lst = await call(U.L_ADMIN, "GET", `/api/siem/correlation-rules/${ruleId}/stats`);
    ok(lst.status === 200 && lst.json?.totalAlerts === l && lst.json?.inherited === true && lst.json?.childAlerts === 0, `L's stats for R: its own ${lst.json?.totalAlerts}, marked inherited`);
    const eff = await call(U.GP_ADMIN, "GET", "/api/siem/correlation-rules/efficacy?limit=500");
    ok((eff.json?.rules ?? []).find((r: any) => r.ruleId === ruleId)?.fired === l + s1 + ps + gp, "GP's efficacy (Noisiest) counts the children's hits too");
    const byTech = await call(U.L_ADMIN, "GET", "/api/siem/mitre/techniques/T1110/rules");
    ok(byTech.status === 200 && byTech.json?.some?.((r: any) => r.id === ruleId && r.inherited === true && r.tenantId === T.L), "L's rules-by-technique lists the inherited rule read-only");
    ok((await call(U.U_ADMIN, "GET", `/api/siem/correlation-rules?search=${encodeURIComponent(MARK)}`)).json?.rules?.length === 0, "U's list never shows R");
  }

  console.log("\n── 8. the leaf never receives the parent's data ──");
  {
    const forbidden: Array<[string, string]> = [["GP's tenant id", T.GP], ["PM's tenant id", T.PM], ["PM's name", NAME[T.PM]], ["GP admin's user id", U.GP_ADMIN], ["PS's tenant id", T.PS]];
    for (const [what, needle] of forbidden) {
      const hit = leafTexts.find((t) => t.text.includes(needle));
      ok(!hit, `${what} appears in none of L's ${leafTexts.length} responses${hit ? ` (found in ${hit.what})` : ""}`);
    }
    ok(leafTexts.some((t) => t.text.includes(NAME[T.GP])), "…while the owner's NAME is what L is shown");
  }

  console.log("\n── 9. per-event cost ──");
  {
    const children = new Set<string>(Array.from({ length: 200 }, (_, i) => `child-${i}`));
    const own: any = { tenantId: "owner", conditions: [] };
    const prop: any = { tenantId: "owner", conditions: [], childTenants: children };
    const N = 5_000_000;
    const bench = (fn: () => boolean) => { const t0 = process.hrtime.bigint(); let acc = 0; for (let i = 0; i < N; i++) if (fn()) acc++; return { ns: Number(process.hrtime.bigint() - t0) / N, acc }; };
    const eventTenant: string | null = "owner";
    const baseline = bench(() => (own.tenantId || "") === (eventTenant || "")).ns;
    const ownHit = bench(() => engine.ruleAppliesTo(own, "owner")).ns;
    const ownMiss = bench(() => engine.ruleAppliesTo(own, "other")).ns;
    const childHit = bench(() => engine.ruleAppliesTo(prop, "child-137")).ns;
    const childMiss = bench(() => engine.ruleAppliesTo(prop, "stranger")).ns;
    console.log(`  per-event tenant test (${N.toLocaleString()} iterations each): old string compare ${baseline.toFixed(1)} ns; ruleAppliesTo own-hit ${ownHit.toFixed(1)} ns, own-miss ${ownMiss.toFixed(1)} ns, child-hit (200-tenant Set) ${childHit.toFixed(1)} ns, child-miss ${childMiss.toFixed(1)} ns`);
    ok(childHit < 200 && childMiss < 200 && ownMiss < 200, "the tenant test stays in the tens of nanoseconds per rule per event — no hierarchy lookup on the hot path");
    const src = decomment(read("server/realtimePipeline.ts"));
    ok(!/getHierarchy\(|propagationTargets\(|hierarchyAccessFor\(/.test(src), "the engine never consults the hierarchy per event: the child set is precomputed at refresh");
  }
} catch (e: any) {
  ok(false, `the gate threw: ${e?.stack ?? e}`);
} finally {
  await cleanup().catch((e) => console.log(`cleanup: ${e?.message ?? e}`));
  server.close();
  await pool.end().catch(() => {});
}
finish();
