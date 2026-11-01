/** ExSIEM — release regression test. */
/**
 * The tenant hierarchy, phase 2b: policy propagation of ALERT SUPPRESSION
 * RULES — a parent's suppression rule in force for every tenant below it from
 * the parent's ONE suppression_rules row, never copied — driven through the
 * REAL routes over HTTP and the REAL pipeline (createAlertFromRule's
 * suppression check, server/realtimePipeline.ts) against a real database.
 *
 * The estate under test, built through the API as a superadmin would:
 *
 *     GP (grandparent, owns suppression rule S marked "applies to child tenants")
 *     ├── PM (middle parent) ── L (leaf)
 *     └── PS (sibling parent) ── S1
 *     U  (unrelated top-level tenant)
 *
 * Every tenant owns a detection rule of its own that fires on PROBE; S
 * suppresses the alerts whose message also carries NOISE. What it proves:
 *
 *   1. A noisy event in L raises NO alert (S suppressed it) while a clean
 *      one does; the same in S1; a noisy event in U still alerts. The hit
 *      lands on GP's row — the owner's — and is never written to a child's.
 *   2. Editing S in GP changes what is suppressed in L at once (this worker's
 *      cache is dropped by the write); the table holds exactly one S and the
 *      children own no suppression rule at all.
 *   3. Propagation off on GP → PM stops S below it (L alerts again) while the
 *      sibling subtree is still suppressed; back on restores L.
 *   4. With parent_visible_to_child off, L's API lists S nowhere (list, by
 *      id, PATCH, DELETE, opt-out are 404) while its scope counts 1
 *      inherited; with it on along the whole path, S is listed read-only,
 *      marked with GP's NAME, with no hit counter, and PATCH / DELETE answer
 *      403 inherited_suppression_rule_read_only. One visible link is not enough.
 *   5. Opt-out: refused (403) while GP does not allow it; honoured when it
 *      does (L alerts again, S1 stays suppressed); visible to GP by tenant
 *      name; undone with DELETE; not honoured once GP withdraws the allowance.
 *   6. GP's row counts the suppressed alerts across the estate; the list rows
 *      say how many tenants S reaches and how many opted out; the overview
 *      counts suppressions per tenant.
 *   7. No response L receives ever contains GP's or PM's tenant id, PM's
 *      name, or GP's author's user id.
 *   8. Both install paths add the columns: the migration and the engine's
 *      inline ensure, each idempotent.
 *
 * Run: DATABASE_URL=postgres://… npx tsx tests/tenant-suppression-propagation.test.ts
 */
import express from "express";
import { randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import pg from "pg";
import { requireLiveDb } from "./_require-live-db";
import { purgeTenant } from "./_tenant-cleanup";

process.env.SESSION_SECRET ??= "tenant-suppression-gate-session-secret-0123456789abcdef";
process.env.FIELD_ENCRYPTION_KEY ??= "tenant-suppression-gate-field-key-fedcba9876543210-xyz";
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
  console.log(`\ntenant-suppression-propagation: ${passed} passed, ${failed} failed`);
  if (failed) {
    console.log("\nFailures:");
    for (const f of failures) console.log(`  - ${f}`);
    process.exit(1);
  }
  process.exit(0);
}

// ── Source: the pieces the behaviour below depends on ────────────────────────
console.log("\n── 0. the migration, the engine's ensure path and the hit counter ──");
{
  const mig = read("migrations/0043_policy_propagation_content.sql");
  ok(/CREATE TABLE IF NOT EXISTS suppression_rules/.test(mig)
    && /ALTER TABLE suppression_rules ADD COLUMN IF NOT EXISTS applies_to_children BOOLEAN NOT NULL DEFAULT false/.test(mig)
    && /ALTER TABLE suppression_rules ADD COLUMN IF NOT EXISTS child_may_disable BOOLEAN NOT NULL DEFAULT false/.test(mig)
    && !/CONCURRENTLY/i.test(mig),
    "migrations/0043 creates suppression_rules if the engine never has and adds both flags idempotently, as one transaction");
  const engine = decomment(read("server/suppressionEngine.ts"));
  ok(/ALTER TABLE suppression_rules ADD COLUMN IF NOT EXISTS applies_to_children BOOLEAN NOT NULL DEFAULT false;\s*ALTER TABLE suppression_rules ADD COLUMN IF NOT EXISTS child_may_disable BOOLEAN NOT NULL DEFAULT false;/.test(engine),
    "…and the engine's inline ensure adds the same two columns, so both install paths agree");
  ok(/onHierarchyInvalidated\(invalidateSuppressionCache\)/.test(engine) && /onOptOutChanged\(\(contentType\) => \{ if \(contentType === SUPPRESSION_CONTENT\) invalidateSuppressionCache\(\); \}\)/.test(engine),
    "a hierarchy change and an opt-out drop every tenant's cached set on this worker");
  ok(/recordSuppressionHit\(matchedRule\.id, matchedRule\.tenantId\)/.test(decomment(read("server/realtimePipeline.ts"))),
    "the pipeline counts a hit on the matched rule's OWN row (its owner's), not the event's tenant");
}

if (!requireLiveDb("the tenant suppression-propagation gate")) finish();

const DATABASE_URL = process.env.DATABASE_URL!;
const pool = new pg.Pool({ connectionString: DATABASE_URL });
// CI's job creates the schema with drizzle-kit push alone, which never runs
// migrations/*.sql. Apply the hierarchy migrations here — idempotent, and
// exactly what tools/apply-sql-migrations.cjs runs — and run 0043 twice.
await pool.query(read("migrations/0041_tenant_hierarchy.sql"));
await pool.query(read("migrations/0042_policy_propagation.sql"));
await pool.query(read("migrations/0043_policy_propagation_content.sql"));
await pool.query(read("migrations/0043_policy_propagation_content.sql"));

const MARK = randomUUID().slice(0, 8);
const T = { GP: `ts-${MARK}-gp`, PM: `ts-${MARK}-pm`, L: `ts-${MARK}-l`, PS: `ts-${MARK}-ps`, S1: `ts-${MARK}-s1`, U: `ts-${MARK}-u` };
const NAME: Record<string, string> = {
  [T.GP]: `Grandparent MSSP ${MARK}`, [T.PM]: `Middle Parent ${MARK}`, [T.L]: `Leaf Tenant ${MARK}`,
  [T.PS]: `Sibling Parent ${MARK}`, [T.S1]: `Sibling Child ${MARK}`, [T.U]: `Unrelated ${MARK}`,
};
const U = { SUPER: randomUUID(), GP_ADMIN: randomUUID(), L_ADMIN: randomUUID(), S1_ADMIN: randomUUID(), U_ADMIN: randomUUID() };
const allTenants = Object.values(T);
const SUPP_NAME = `Propagated suppression ${MARK}`;
const PROBE = `probe-${MARK}`;
const NOISE = `noise-${MARK}`;
const NOISE2 = `noise2-${MARK}`;

async function cleanup() {
  await pool.query(`DELETE FROM tenant_content_opt_outs WHERE tenant_id = ANY($1)`, [allTenants]).catch(() => {});
  await pool.query(`DELETE FROM suppression_rules WHERE tenant_id = ANY($1)`, [allTenants]).catch(() => {});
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
const supp = await import("../server/suppressionEngine");
const server = app.listen(0);
await new Promise<void>((r) => server.once("listening", () => r()));
const BASE = `http://127.0.0.1:${(server.address() as any).port}`;

/** Every byte the leaf's admin ever receives — scanned at the end for the parent's data. */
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
async function waitFor<T>(what: string, fn: () => Promise<T | null | undefined | false>, timeoutMs = 15_000): Promise<T | null> {
  const until = Date.now() + timeoutMs;
  for (;;) {
    const v = await fn();
    if (v) return v as T;
    if (Date.now() > until) { console.log(`  … timed out waiting for ${what}`); return null; }
    await sleep(200);
  }
}
const ruleOf: Record<string, string> = {};
async function alertsIn(tenant: string): Promise<any[]> {
  return (await pool.query(`SELECT id, tenant_id, title, correlation_rule_id FROM alerts WHERE tenant_id = $1 AND correlation_rule_id = $2 ORDER BY created_at`, [tenant, ruleOf[tenant]])).rows;
}
let eventSeq = 0;
/** Ingest one event for a tenant through the engine's drain path (the row exactly as security_logs holds it). */
async function ingest(tenant: string, message: string): Promise<string> {
  const id = `ts-${MARK}-ev-${++eventSeq}`;
  const sourceIp = `10.${(eventSeq >> 8) & 255}.${eventSeq & 255}.9`;
  const row = { id, tenant_id: tenant, timestamp: new Date(), source: "gate", level: "warning", category: "security", message, source_ip: sourceIp };
  await pool.query(`INSERT INTO security_logs (id, tenant_id, timestamp, source, level, category, message, source_ip) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
    [row.id, row.tenant_id, row.timestamp, row.source, row.level, row.category, row.message, row.source_ip]);
  // Each tenant's own ungrouped rule is gated by its row's last_triggered for a whole window; this gate fires it many times a minute.
  // The engine evaluates a single-event rule on TWO paths — the immediate one (queued on setImmediate) and the batch one — and
  // the rule row's cooldown lets exactly one of them fire. Both must have finished before the next event's reset, or the previous
  // event's trailing path fires on the reset row and silences the next event for the window (seen once in 10+ runs: a clean event
  // after a suppressed one raised nothing, and the suppression counted one hit too many).
  await settled();
  await pool.query(`UPDATE correlation_rules SET last_triggered = NULL WHERE id = $1`, [ruleOf[tenant]]);
  engine._clearGroupCooldowns();
  await engine.correlateDrainedRows([row as any]);
  await settled();
  return id;
}
/** Both correlation paths idle: nothing pending or queued on the immediate path, nothing active, waiting or owed on the batch scheduler. */
async function settled(timeoutMs = 10_000): Promise<void> {
  const until = Date.now() + timeoutMs;
  for (;;) {
    const bp = engine.getCorrelationBackpressure();
    const st = engine.getThresholdSchedulerStats();
    if (bp.pending === 0 && bp.queued === 0 && st.active === 0 && st.waiting === 0 && st.deferredPending === 0) return;
    if (Date.now() > until) { console.log(`  … correlation paths still busy after ${timeoutMs} ms (${JSON.stringify({ ...bp, active: st.active, waiting: st.waiting, deferred: st.deferredPending })})`); return; }
    await sleep(25);
  }
}
/** Fire an event that MUST alert (its tenant's own rule), wait for it, and return the alert rows. */
async function expectAlert(tenant: string, message: string, label: string): Promise<any[]> {
  const before = (await alertsIn(tenant)).length;
  await ingest(tenant, message);
  const rows = await waitFor<any[]>(`alert in ${NAME[tenant]}`, async () => {
    const r = await alertsIn(tenant);
    return r.length > before ? r : null;
  });
  ok(rows !== null && rows.length > before, `${label}: an alert is raised in ${NAME[tenant]} (${rows ? rows.length - before : "none"})`);
  return rows ?? [];
}
/** Fire an event that must be SUPPRESSED (no alert); proven by a clean event processed AFTER it in the same tenant. */
async function expectSuppressed(tenant: string, message: string, label: string): Promise<void> {
  const before = (await alertsIn(tenant)).length;
  await ingest(tenant, message);
  await expectAlert(tenant, `ssh ${PROBE} clean after`, `${label} — the clean event after it`);
  const after = (await alertsIn(tenant)).length;
  ok(after === before + 1, `${label}: suppressed in ${NAME[tenant]} — only the clean event alerted (${before} → ${after})`);
}
const hits = async () => Number((await pool.query(`SELECT hit_count FROM suppression_rules WHERE name = $1`, [SUPP_NAME])).rows[0]?.hit_count ?? -1);
const effectiveIds = async (tenant: string) => (await supp.getSuppressionRules(tenant)).map((r) => `${r.id}${r.inherited ? "*" : ""}`);

let suppId = "";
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

  console.log("\n── 1. the estate, one detection rule per tenant, and one propagated suppression rule ──");
  {
    const put = (child: string, parent: string) => call(U.SUPER, "PUT", `/api/tenant-hierarchy/${child}/parent`, { body: { parentTenantId: parent } });
    const r = [await put(T.PM, T.GP), await put(T.L, T.PM), await put(T.PS, T.GP), await put(T.S1, T.PS)];
    ok(r.every((x) => x.status === 200), `four PUT …/parent calls answer 200 (${r.map((x) => x.status).join(",")})`);
    for (const t of allTenants) {
      const created = await call(U.SUPER, "POST", "/api/siem/correlation-rules", {
        tenant: t,
        body: { name: `Own rule ${MARK} ${t}`, conditions: [{ field: "message", operator: "contains", value: PROBE }], threshold: 1, timeWindow: 5, severity: "medium" },
      });
      ruleOf[t] = created.json?.id ?? "";
    }
    ok(Object.values(ruleOf).every(Boolean), "every tenant owns a detection rule of its own that fires on the probe");
    await engine._refreshCorrelationRulesForTests();
    const created = await call(U.GP_ADMIN, "POST", "/api/siem/suppression-rules", {
      body: { name: SUPP_NAME, conditions: [{ field: "message", operator: "contains", value: NOISE }], suppressDurationMinutes: 0, reason: "estate-wide scanner noise", appliesToChildren: true, childMayDisable: false },
    });
    suppId = created.json?.id ?? "";
    ok(created.status === 201 && suppId && created.json?.appliesToChildren === true && created.json?.childMayDisable === false,
      `GP's admin creates S with "applies to child tenants" on (${created.status}; appliesToChildren=${created.json?.appliesToChildren})`);
    const db = (await pool.query(`SELECT tenant_id, applies_to_children, child_may_disable FROM suppression_rules WHERE name = $1`, [SUPP_NAME])).rows;
    ok(db.length === 1 && db[0].tenant_id === T.GP && db[0].applies_to_children === true, "…stored once, under GP, with the flag");
  }

  console.log("\n── 2. S suppresses in every tenant below GP, never in U; the hit lands on GP's row ──");
  {
    const eff = await effectiveIds(T.L);
    ok(eff.includes(`${suppId}*`) && (await effectiveIds(T.S1)).includes(`${suppId}*`) && (await effectiveIds(T.PM)).includes(`${suppId}*`),
      `L's, S1's and PM's effective suppression set carries S, marked inherited (${eff.join(", ")})`);
    ok(!(await effectiveIds(T.U)).includes(`${suppId}*`) && (await effectiveIds(T.GP)).includes(suppId), "…U's does not; GP's carries it as its own");
    await expectAlert(T.L, `ssh ${PROBE} clean`, "a clean event in L");
    const h0 = await hits();
    await expectSuppressed(T.L, `ssh ${PROBE} ${NOISE} scanner`, "a noisy event in L");
    await expectSuppressed(T.S1, `ssh ${PROBE} ${NOISE} scanner`, "a noisy event in S1 (the sibling subtree)");
    await expectAlert(T.U, `ssh ${PROBE} ${NOISE} unrelated`, "a noisy event in the unrelated tenant U is NOT suppressed");
    await expectSuppressed(T.GP, `ssh ${PROBE} ${NOISE} at home`, "a noisy event in GP itself");
    await sleep(300);
    const h1 = await hits();
    ok(h1 === h0 + 3, `GP's row counts the three suppressed alerts — L's, S1's and its own (${h0} → ${h1})`);
    const childRows = (await pool.query(`SELECT count(*)::int AS n FROM suppression_rules WHERE tenant_id = ANY($1)`, [[T.L, T.PM, T.PS, T.S1, T.U]])).rows[0].n;
    ok(childRows === 0, "no suppression row was written to any other tenant");
  }

  console.log("\n── 3. GP edits S once; L follows at once; nothing is copied ──");
  {
    const patch = await call(U.GP_ADMIN, "PATCH", `/api/siem/suppression-rules/${suppId}`, { body: { name: `${SUPP_NAME}` } });
    ok(patch.status === 200, `GP's admin edits S (${patch.status})`);
    // The condition is not patchable through the API (by design: a suppression is recreated, not re-aimed);
    // the engine's reload is what the edit must reach. Change it in the table as an operator migration would.
    await pool.query(`UPDATE suppression_rules SET conditions = $2::jsonb WHERE id = $1`, [suppId, JSON.stringify([{ field: "message", operator: "contains", value: NOISE2 }])]);
    await call(U.GP_ADMIN, "PATCH", `/api/siem/suppression-rules/${suppId}`, { body: { reason: "re-aimed" } });
    await expectAlert(T.L, `ssh ${PROBE} ${NOISE} old condition`, "the OLD noise in L now alerts");
    await expectSuppressed(T.L, `ssh ${PROBE} ${NOISE2} new condition`, "the NEW noise in L is suppressed");
    const n = (await pool.query(`SELECT count(*)::int AS n FROM suppression_rules WHERE name = $1`, [SUPP_NAME])).rows[0].n;
    const inChildren = (await pool.query(`SELECT count(*)::int AS n FROM suppression_rules WHERE tenant_id = ANY($1)`, [[T.L, T.PM, T.PS, T.S1]])).rows[0].n;
    ok(n === 1 && inChildren === 0, `the table holds exactly one S and the children own no suppression rule at all (${n} S, ${inChildren} in children)`);
  }

  console.log("\n── 4. a disabled link cuts the subtree below it ──");
  {
    const off = await call(U.SUPER, "PATCH", `/api/tenant-hierarchy/${T.PM}/link`, { body: { policyPropagationEnabled: false } });
    ok(off.status === 200, `propagation off on GP → PM (${off.status})`);
    ok(!(await effectiveIds(T.L)).includes(`${suppId}*`) && !(await effectiveIds(T.PM)).includes(`${suppId}*`) && (await effectiveIds(T.S1)).includes(`${suppId}*`),
      "at once, S reaches S1 but neither PM nor L (the hierarchy change dropped the cache)");
    await expectAlert(T.L, `ssh ${PROBE} ${NOISE2} below a cut link`, "a noisy event in L below the cut link alerts");
    await expectSuppressed(T.S1, `ssh ${PROBE} ${NOISE2} sibling still on`, "a noisy event in S1 is still suppressed");
    const on = await call(U.SUPER, "PATCH", `/api/tenant-hierarchy/${T.PM}/link`, { body: { policyPropagationEnabled: true } });
    ok(on.status === 200 && (await effectiveIds(T.L)).includes(`${suppId}*`), "turned back on, L is reached again");
    await expectSuppressed(T.L, `ssh ${PROBE} ${NOISE2} link restored`, "a noisy event in L after the link is restored");
  }

  console.log("\n── 5. what the leaf sees: nothing until the links say so, then read-only ──");
  {
    const list = await call(U.L_ADMIN, "GET", "/api/siem/suppression-rules");
    ok(list.status === 200 && (list.json?.rules ?? []).length === 0 && list.json?.scope?.inherited === 1 && list.json?.scope?.inheritedVisible === false,
      `with parent_visible_to_child off, L's list shows no inherited rule while its scope counts 1 inherited (${JSON.stringify(list.json?.scope)})`);
    ok((await call(U.L_ADMIN, "GET", `/api/siem/suppression-rules/${suppId}`)).status === 404, "GET /:id is 404 in L");
    ok((await call(U.L_ADMIN, "PATCH", `/api/siem/suppression-rules/${suppId}`, { body: { isActive: false } })).status === 404, "PATCH is 404 in L");
    ok((await call(U.L_ADMIN, "DELETE", `/api/siem/suppression-rules/${suppId}`)).status === 404, "DELETE is 404 in L");
    ok((await call(U.L_ADMIN, "POST", `/api/siem/suppression-rules/${suppId}/opt-out`, { body: {} })).status === 404, "opt-out is 404 in L: a hidden rule is not acknowledged");

    await call(U.SUPER, "PATCH", `/api/tenant-hierarchy/${T.L}/link`, { body: { parentVisibleToChild: true } });
    const half = await call(U.L_ADMIN, "GET", "/api/siem/suppression-rules");
    ok((half.json?.rules ?? []).length === 0, "PM → L visible but GP → PM not: S stays hidden in L (every link on the path must allow it)");
    await call(U.SUPER, "PATCH", `/api/tenant-hierarchy/${T.PM}/link`, { body: { parentVisibleToChild: true } });

    const shown = await call(U.L_ADMIN, "GET", "/api/siem/suppression-rules");
    const row = (shown.json?.rules ?? []).find((r: any) => r.id === suppId);
    ok(row && row.inherited === true && row.readOnly === true && row.inheritedFrom === NAME[T.GP] && row.tenantId === T.L && row.createdBy === null
      && row.hitCount === null && row.childMayDisable === false && shown.json?.scope?.inheritedVisible === true,
      `with both links visible, L lists S read-only, "inherited from ${row?.inheritedFrom}", under L's own tenant id, no author, no estate-wide hit count`);
    ok(!JSON.stringify(row ?? {}).includes("_regex") && !JSON.stringify(row ?? {}).includes("_lowerValue"), "…and no compiled matcher field leaves the API");
    const byId = await call(U.L_ADMIN, "GET", `/api/siem/suppression-rules/${suppId}`);
    ok(byId.status === 200 && byId.json?.inherited === true && byId.json?.tenantId === T.L, `GET /:id answers the inherited rule read-only (${byId.status})`);
    for (const [label, r] of [
      ["PATCH isActive (the disable toggle)", await call(U.L_ADMIN, "PATCH", `/api/siem/suppression-rules/${suppId}`, { body: { isActive: false } })],
      ["PATCH the expiry", await call(U.L_ADMIN, "PATCH", `/api/siem/suppression-rules/${suppId}`, { body: { expiresAt: new Date(Date.now() + 3_600_000).toISOString() } })],
      ["DELETE", await call(U.L_ADMIN, "DELETE", `/api/siem/suppression-rules/${suppId}`)],
    ] as const) {
      ok(r.status === 403 && r.json?.error === "inherited_suppression_rule_read_only" && String(r.json?.message).includes(NAME[T.GP]),
        `${label} in L → 403 inherited_suppression_rule_read_only naming ${NAME[T.GP]} (${r.status} ${r.json?.error})`);
    }
    const still = (await pool.query(`SELECT is_active, expires_at FROM suppression_rules WHERE id = $1`, [suppId])).rows[0];
    ok(still?.is_active === true && still?.expires_at === null, "…and S is untouched");
  }

  console.log("\n── 6. opt-out: parent-controlled ──");
  {
    const refused = await call(U.L_ADMIN, "POST", `/api/siem/suppression-rules/${suppId}/opt-out`, { body: { reason: "we want these alerts" } });
    ok(refused.status === 403 && refused.json?.error === "child_may_not_disable", `L cannot opt out while GP does not allow it (${refused.status} ${refused.json?.error})`);
    ok((await pool.query(`SELECT count(*)::int AS n FROM tenant_content_opt_outs WHERE tenant_id = $1`, [T.L])).rows[0].n === 0, "…and nothing was recorded");
    const allow = await call(U.GP_ADMIN, "PATCH", `/api/siem/suppression-rules/${suppId}`, { body: { childMayDisable: true } });
    ok(allow.status === 200 && allow.json?.childMayDisable === true, `GP allows children to disable S (${allow.status})`);
    const opted = await call(U.L_ADMIN, "POST", `/api/siem/suppression-rules/${suppId}/opt-out`, { body: { reason: "we want these alerts" } });
    ok(opted.status === 200 && opted.json?.optedOut === true && opted.json?.ruleId === suppId, `L opts out (${opted.status})`);
    const rec = (await pool.query(`SELECT tenant_id, content_type, content_id, opted_out_by, reason FROM tenant_content_opt_outs WHERE tenant_id = $1`, [T.L])).rows[0];
    ok(rec?.content_type === "suppression_rule" && rec?.content_id === suppId && rec?.opted_out_by === U.L_ADMIN && rec?.reason === "we want these alerts",
      "…recorded under content_type suppression_rule with who, what and why");
    ok((await call(U.S1_ADMIN, "POST", `/api/siem/suppression-rules/${suppId}/opt-out`, { body: {} })).status === 404,
      "S1 (links not visible) still gets 404: visibility governs the API, however the allowance is set");
    ok(!(await effectiveIds(T.L)).includes(`${suppId}*`) && (await effectiveIds(T.S1)).includes(`${suppId}*`), "at once, S no longer applies to L — and still to S1");
    await expectAlert(T.L, `ssh ${PROBE} ${NOISE2} after opting out`, "a noisy event in L after the opt-out alerts");
    await expectSuppressed(T.S1, `ssh ${PROBE} ${NOISE2} sibling unaffected`, "a noisy event in S1 is still suppressed");
    const leafRow = (await call(U.L_ADMIN, "GET", "/api/siem/suppression-rules")).json?.rules?.find((r: any) => r.id === suppId);
    ok(leafRow?.optedOut === true && leafRow?.childMayDisable === true, "L's list marks S as opted out, with the opt-out control available");
    const gpView = await call(U.GP_ADMIN, "GET", `/api/siem/suppression-rules/${suppId}/opt-outs`);
    ok(gpView.status === 200 && gpView.json?.optOuts?.length === 1 && gpView.json.optOuts[0].tenantName === NAME[T.L] && gpView.json.optOuts[0].reason === "we want these alerts",
      `GP sees the opt-out, by L's name, with the reason (${gpView.status})`);
    const gpList = (await call(U.GP_ADMIN, "GET", "/api/siem/suppression-rules")).json?.rules?.find((r: any) => r.id === suppId);
    ok(gpList?.appliesToChildren === true && gpList?.inheritedBy === 4 && gpList?.optOutCount === 1 && gpList?.inherited === false,
      `GP's list says S applies to 4 tenants below, 1 opted out (${gpList?.inheritedBy}/${gpList?.optOutCount})`);
    const overview = await call(U.GP_ADMIN, "GET", "/api/tenant-hierarchy");
    const node = (id: string) => overview.json?.nodes?.find((n: any) => n.id === id)?.propagation?.types?.suppressions;
    ok(node(T.GP)?.propagated === 1 && node(T.L)?.inherited === 1 && node(T.L)?.optedOut === 1 && node(T.S1)?.optedOut === 0 && node(T.PM)?.inherited === 1,
      `the overview, per type: GP propagates 1 suppression; L inherits 1 and opted out of 1; S1 opted out of 0 (${JSON.stringify({ gp: node(T.GP), l: node(T.L) })})`);
    const scope = await call(U.GP_ADMIN, "GET", "/api/tenant-hierarchy/propagation");
    ok(scope.json?.descendants === 4 && scope.json?.types?.suppressions?.propagated === 1, `GP's propagation scope: 4 descendants, 1 suppression propagated (${JSON.stringify(scope.json?.types?.suppressions)})`);

    await call(U.GP_ADMIN, "PATCH", `/api/siem/suppression-rules/${suppId}`, { body: { childMayDisable: false } });
    ok((await effectiveIds(T.L)).includes(`${suppId}*`), "GP withdraws the allowance: L is subject to S again, the recorded opt-out notwithstanding");
    ok((await call(U.GP_ADMIN, "GET", `/api/siem/suppression-rules/${suppId}/opt-outs`)).json?.optOuts?.length === 1, "…and GP still sees what turning it back on would honour");
    await call(U.GP_ADMIN, "PATCH", `/api/siem/suppression-rules/${suppId}`, { body: { childMayDisable: true } });
    const back = await call(U.L_ADMIN, "DELETE", `/api/siem/suppression-rules/${suppId}/opt-out`);
    ok(back.status === 200 && back.json?.changed === true, `L opts back in (${back.status})`);
    ok((await effectiveIds(T.L)).includes(`${suppId}*`), "…and is subject to S at once");
    await expectSuppressed(T.L, `ssh ${PROBE} ${NOISE2} opted back in`, "a noisy event in L after opting back in is suppressed");
  }

  console.log("\n── 7. the owner's stats, and the unrelated tenant ──");
  {
    const gpRow = (await call(U.GP_ADMIN, "GET", "/api/siem/suppression-rules")).json?.rules?.find((r: any) => r.id === suppId);
    ok(typeof gpRow?.hitCount === "number" && gpRow.hitCount === (await hits()) && gpRow.hitCount >= 6,
      `GP's row reads hitCount=${gpRow?.hitCount}: every suppressed alert across the estate`);
    ok((await call(U.U_ADMIN, "GET", "/api/siem/suppression-rules")).json?.rules?.length === 0, "U's list never shows S");
    ok((await call(U.U_ADMIN, "GET", `/api/siem/suppression-rules/${suppId}`)).status === 404, "…and cannot read it by id");
    const del = await call(U.GP_ADMIN, "DELETE", `/api/siem/suppression-rules/${suppId}`);
    ok(del.status === 204 && (await pool.query(`SELECT count(*)::int AS n FROM tenant_content_opt_outs WHERE content_id = $1`, [suppId])).rows[0].n === 0,
      `GP deletes S (${del.status}) and its children's opt-outs go with it`);
    ok(!(await effectiveIds(T.L)).includes(`${suppId}*`), "…and L's effective set drops it at once");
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
} catch (e: any) {
  ok(false, `the gate threw: ${e?.stack ?? e}`);
} finally {
  await cleanup().catch((e) => console.log(`cleanup: ${e?.message ?? e}`));
  server.close();
  await pool.end().catch(() => {});
}
finish();
