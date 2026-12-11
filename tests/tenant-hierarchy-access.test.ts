/** ExSIEM — release regression test. */
/**
 * The tenant hierarchy, phase 1: who may act where, driven through the REAL
 * routes over HTTP against a real database.
 *
 * The estate under test, built through the API as a superadmin would:
 *
 *     GP (grandparent MSSP)
 *     ├── PA (parent)            ── A1 ── A1X        A2 (aggregation off)
 *     └── PB (parent)            ── B1   B2 (triage)  B3 (propagation off)
 *     U  (unrelated top-level tenant)
 *
 * What it proves, each against the route and the database rather than the
 * source text:
 *
 *   1. A parent tenant's users reach every descendant with no grant row, with
 *      their OWN role when every link down is 'manage' (an admin can edit the
 *      child's settings and author rules there), and at most analyst when any
 *      link on the path is 'triage' — the most restrictive link wins, wherever
 *      on the path it sits.
 *   2. Access flows DOWN only: no switching into a parent, a grandparent, a
 *      sibling, a cousin or an unrelated tenant, and a child's reads of the
 *      hierarchy never name its parent.
 *   3. Cycles are refused by the API and again by the database; a parent with
 *      children cannot be deleted, and nothing cascades.
 *   4. A link change takes effect on the very next request. (On OTHER cluster
 *      workers: tests/tenant-hierarchy-cluster-invalidation.test.ts.)
 *   5. Superadmin switching and user_tenant_grants behave exactly as before;
 *      API keys cannot cross, cannot read the hierarchy, and cannot be minted
 *      inside a child.
 *   6. Every change is durably audited with its before and after.
 *   7. The overview renders (react-dom/server): legend counts, table rows and
 *      graph nodes/edges match the estate; a 600-tenant estate folds to its top
 *      levels and lays out without overlap.
 *
 * Run: DATABASE_URL=postgres://… npx tsx tests/tenant-hierarchy-access.test.ts
 */
import express from "express";
import { randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import pg from "pg";
import React from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { requireLiveDb } from "./_require-live-db";
import { purgeTenant } from "./_tenant-cleanup";

process.env.SESSION_SECRET ??= "tenant-hierarchy-gate-session-secret-0123456789abcdef";
process.env.FIELD_ENCRYPTION_KEY ??= "tenant-hierarchy-gate-field-key-fedcba9876543210-xyz";
process.env.EXSIEM_OFFLINE ??= "true";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}
function finish(): never {
  console.log(`\ntenant-hierarchy-access: ${passed} passed, ${failed} failed`);
  if (failed) {
    console.log("\nFailures:");
    for (const f of failures) console.log(`  - ${f}`);
    process.exit(1);
  }
  process.exit(0);
}

// ── Source: the pieces the behaviour below depends on ────────────────────────
console.log("\n── 0. the schema, the migration and the relay ──");
{
  const schema = read("shared/schema.ts");
  ok(/export const tenantParentLinks = pgTable\("tenant_parent_links"/.test(schema), "tenant_parent_links is declared in shared/schema.ts");
  ok(/parentTenantId: varchar\("parent_tenant_id"\)\.notNull\(\)\.references\(\(\) => tenants\.id, \{ onDelete: "restrict" \}\)/.test(schema),
    "parent_tenant_id is ON DELETE RESTRICT — a parent is never deleted out from under its children");
  const mig = read("migrations/0041_tenant_hierarchy.sql");
  const { HIERARCHY_LOCK_KEY } = await import("../server/tenantHierarchy");
  ok(mig.includes(`pg_advisory_xact_lock(${HIERARCHY_LOCK_KEY})`),
    "the database trigger and the API serialise on the SAME advisory lock key");
  ok(!/CONCURRENTLY/i.test(mig), "the migration runs as one transaction (no CONCURRENTLY next to its dollar-quoted bodies)");
  ok(/msg\?\.type === "TENANT_HIERARCHY_INVALIDATE"/.test(read("server/cluster.ts")),
    "the cluster primary relays TENANT_HIERARCHY_INVALIDATE to every worker");
}

if (!requireLiveDb("the tenant-hierarchy access gate")) finish();

const DATABASE_URL = process.env.DATABASE_URL!;
const pool = new pg.Pool({ connectionString: DATABASE_URL });
// CI's job creates the schema with drizzle-kit push alone, which never runs
// migrations/*.sql. The database half of the guarantees lives in 0041, so apply
// it here — it is idempotent, and it is exactly what tools/apply-sql-migrations.cjs runs.
await pool.query(read("migrations/0041_tenant_hierarchy.sql"));

const MARK = randomUUID().slice(0, 8);
const T = {
  GP: `th-${MARK}-gp`, PA: `th-${MARK}-pa`, PB: `th-${MARK}-pb`,
  A1: `th-${MARK}-a1`, A1X: `th-${MARK}-a1x`, A2: `th-${MARK}-a2`,
  B1: `th-${MARK}-b1`, B2: `th-${MARK}-b2`, B3: `th-${MARK}-b3`,
  U: `th-${MARK}-u`,
};
const NAME: Record<string, string> = {
  [T.GP]: `Grandparent MSSP ${MARK}`, [T.PA]: `Parent A ${MARK}`, [T.PB]: `Parent B ${MARK}`,
  [T.A1]: `Child A1 ${MARK}`, [T.A1X]: `Grandchild A1X ${MARK}`, [T.A2]: `Child A2 ${MARK}`,
  [T.B1]: `Child B1 ${MARK}`, [T.B2]: `Child B2 ${MARK}`, [T.B3]: `Child B3 ${MARK}`,
  [T.U]: `Unrelated ${MARK}`,
};
const U = {
  SUPER: randomUUID(), GP_ADMIN: randomUUID(), PA_ADMIN: randomUUID(), PA_ANALYST: randomUUID(),
  PB_ADMIN: randomUUID(), A1_ADMIN: randomUUID(), B1_ADMIN: randomUUID(), U_ADMIN: randomUUID(), GRANTEE: randomUUID(),
};
const allTenants = Object.values(T);
/** A 40-deep chain, for "no cap on depth". */
const chain = Array.from({ length: 40 }, (_, i) => `th-${MARK}-d${i}`);

async function cleanup() {
  await pool.query(`DELETE FROM tenant_parent_links WHERE tenant_id = ANY($1) OR parent_tenant_id = ANY($1)`, [[...allTenants, ...chain]]);
  await pool.query(`DELETE FROM tenants WHERE id = ANY($1)`, [chain]);
  await pool.query(`DELETE FROM security_audit_events WHERE event_type = 'tenant_hierarchy_changed' AND resource_id = ANY($1)`, [[...allTenants, ...chain]]).catch(() => {});
  await pool.query(`DELETE FROM user_tenant_grants WHERE user_id = ANY($1)`, [Object.values(U)]);
  // Two passes: a user of one tenant can author a row in ANOTHER (the GP admin's
  // rule lives in A1X), so the first pass over GP can be blocked until A1X goes.
  for (let pass = 0; pass < 2; pass++) for (const t of allTenants) await purgeTenant(pool, t).catch(() => {});
  await pool.query(`DELETE FROM users WHERE id = ANY($1)`, [Object.values(U)]).catch(() => {});
  const left = (await pool.query(`SELECT id FROM tenants WHERE id = ANY($1)`, [[...allTenants, ...chain]])).rows.map((r: any) => r.id);
  if (left.length) console.log(`  ⚠ cleanup left tenants behind: ${left.join(", ")}`);
}

// ── The harness: the real route stack behind a stand-in session ──────────────
const app = express();
app.use(express.json());
// server/index.ts installs express-session ahead of everything; isAuthenticated
// reads session.nativeUserId and loads the REAL user row, so auth, RBAC and
// isolation run exactly as in production. x-test-as picks the session.
app.use((req: any, _res, next) => {
  const as = req.headers["x-test-as"];
  req.session = { ...(as ? { nativeUserId: String(as), loginAt: Date.now() } : {}), destroy: (cb?: any) => cb && cb(), save: (cb?: any) => cb && cb() };
  next();
});
const { primeTenantHierarchy } = await import("../server/tenantHierarchy");
app.use(primeTenantHierarchy);                       // as server/index.ts mounts it
const { registerRoutes } = await import("../server/routes");
await registerRoutes(app as any);
const { registerTenantHierarchyRoutes } = await import("../server/routes/tenantHierarchy");
registerTenantHierarchyRoutes(app as any);
const server = app.listen(0);
await new Promise<void>((r) => server.once("listening", () => r()));
const BASE = `http://127.0.0.1:${(server.address() as any).port}`;

async function call(as: string | null, method: string, path: string, opts: { body?: unknown; tenant?: string; headers?: Record<string, string> } = {}) {
  const headers: Record<string, string> = { "x-requested-with": "XMLHttpRequest", ...(opts.headers ?? {}) };
  if (as) headers["x-test-as"] = as;
  if (opts.tenant) headers["x-selected-tenant"] = opts.tenant;
  if (opts.body !== undefined) headers["content-type"] = "application/json";
  const r = await fetch(`${BASE}${path}`, { method, headers, body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined });
  const text = await r.text();
  let json: any = null;
  try { json = JSON.parse(text); } catch { /* not json */ }
  return { status: r.status, json, text };
}
const effectiveRole = async (as: string, tenant?: string) => (await call(as, "GET", "/api/auth/user", { tenant })).json?.effectiveRole;
const currentTenant = async (as: string, tenant?: string) => {
  const r = await call(as, "GET", "/api/tenants/current", { tenant });
  return r.status === 200 ? r.json?.id : `HTTP ${r.status}`;
};

try {
  await cleanup();
  for (const id of allTenants) {
    await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3)`, [id, NAME[id], `${id}@example.test`]);
  }
  const mkUser = (id: string, role: string, tenant: string) => pool.query(
    `INSERT INTO users (id, email, first_name, role, tenant_id, is_active) VALUES ($1,$2,'Gate',$3,$4,true)`,
    [id, `${id}@example.test`, role, tenant]);
  await mkUser(U.SUPER, "superadmin", T.U);
  await mkUser(U.GP_ADMIN, "admin", T.GP);
  await mkUser(U.PA_ADMIN, "admin", T.PA);
  await mkUser(U.PA_ANALYST, "analyst", T.PA);
  await mkUser(U.PB_ADMIN, "admin", T.PB);
  await mkUser(U.A1_ADMIN, "admin", T.A1);
  await mkUser(U.B1_ADMIN, "admin", T.B1);
  await mkUser(U.U_ADMIN, "admin", T.U);
  await mkUser(U.GRANTEE, "analyst", T.U);

  // ── Build the estate through the API ──────────────────────────────────────
  console.log("\n── 1. a superadmin builds the estate ──");
  {
    const put = (child: string, parent: string, extra: Record<string, unknown> = {}) =>
      call(U.SUPER, "PUT", `/api/tenant-hierarchy/${child}/parent`, { body: { parentTenantId: parent, ...extra } });
    const results = [
      await put(T.PA, T.GP), await put(T.PB, T.GP),
      await put(T.A1, T.PA), await put(T.A2, T.PA, { detectionAggregationEnabled: false }),
      await put(T.A1X, T.A1),
      await put(T.B1, T.PB), await put(T.B2, T.PB, { parentAccess: "triage" }), await put(T.B3, T.PB, { policyPropagationEnabled: false }),
    ];
    ok(results.every((r) => r.status === 200), `eight PUT …/parent calls answer 200 (${results.map((r) => r.status).join(",")})`);
    const rows = (await pool.query(`SELECT tenant_id, parent_tenant_id, parent_access, policy_propagation_enabled AS prop, detection_aggregation_enabled AS agg, parent_visible_to_child AS vis
                                     FROM tenant_parent_links WHERE tenant_id = ANY($1)`, [allTenants])).rows;
    const link = (id: string) => rows.find((r: any) => r.tenant_id === id);
    ok(rows.length === 8 && link(T.A1X)?.parent_tenant_id === T.A1 && link(T.PA)?.parent_tenant_id === T.GP,
      `…and the database holds exactly those eight links (${rows.length})`);
    ok(link(T.PA)?.parent_access === "manage" && link(T.PA)?.prop === true && link(T.PA)?.agg === true && link(T.PA)?.vis === false,
      "a link starts at the defaults: manage, propagation on, aggregation on, parent NOT visible to child");
    ok(link(T.B2)?.parent_access === "triage" && link(T.A2)?.agg === false && link(T.B3)?.prop === false,
      "…and the switches given on the PUT are stored");
    const untouched = (await pool.query(`SELECT count(*)::int AS n FROM tenant_parent_links WHERE tenant_id = $1`, [T.U])).rows[0].n;
    ok(untouched === 0, "a tenant nobody placed stays top-level (no row)");
  }

  // ── 2. Reads: who sees what ───────────────────────────────────────────────
  console.log("\n── 2. reading the hierarchy ──");
  {
    const sup = await call(U.SUPER, "GET", "/api/tenant-hierarchy");
    const ids = new Set((sup.json?.nodes ?? []).map((n: any) => n.id));
    ok(sup.status === 200 && allTenants.every((t) => ids.has(t)), `a superadmin sees every tenant (${sup.status})`);
    const supGp = sup.json?.nodes?.find((n: any) => n.id === T.GP);
    const supU = sup.json?.nodes?.find((n: any) => n.id === T.U);
    ok(supGp?.depth === 0 && supGp?.childCount === 2 && supGp?.descendantCount === 8 && supU?.depth === 0 && supU?.childCount === 0,
      `…with GP and U as roots, GP over 2 children and 8 descendants (${supGp?.childCount}/${supGp?.descendantCount})`);
    ok(sup.json?.caller?.canSetParents === true && sup.json?.nodes?.find((n: any) => n.id === T.B2)?.canEditLink === true,
      "…and may set parents and edit any link");

    const gp = await call(U.GP_ADMIN, "GET", "/api/tenant-hierarchy");
    const gpIds = (gp.json?.nodes ?? []).map((n: any) => n.id);
    ok(gp.status === 200 && gpIds.length === 9 && !gpIds.includes(T.U),
      `the grandparent's admin sees GP and its 8 descendants, nothing else (${gpIds.length})`);
    ok(gpIds.join(",") === [T.GP, T.PA, T.A1, T.A1X, T.A2, T.PB, T.B1, T.B2, T.B3].join(","),
      "…in tree order: each tenant followed by its children");
    const c = gp.json?.counts ?? {};
    ok(c.entities === 9 && c.parents === 4 && c.tenants === 5 && c.links === 8,
      `counts: 9 entities, 4 parent tenants, 5 tenants, 8 links (${JSON.stringify(c)})`);
    ok(c.propagationEnabled === 7 && c.propagationDisabled === 1 && c.aggregationEnabled === 7 && c.aggregationDisabled === 1 && c.triageLinks === 1,
      "…propagation 7/1, aggregation 7/1, one triage link");
    const gpNode = gp.json?.nodes?.[0];
    ok(gpNode?.parentTenantId === null && gpNode?.link === null && gpNode?.access === "home", "the caller's own tenant is shown as home, with no parent and no link");
    const access = (id: string) => gp.json?.nodes?.find((n: any) => n.id === id)?.access;
    ok(access(T.B1) === "manage" && access(T.B2) === "triage" && access(T.A1X) === "manage",
      "the caller's access is computed per tenant: manage below manage links, triage below a triage link");
    ok(gp.json?.nodes?.find((n: any) => n.id === T.B2)?.canEditLink === false && gp.json?.nodes?.find((n: any) => n.id === T.A2)?.canEditLink === true,
      "…and so is canEditLink: a tenant they manage yes, a triage tenant no");

    const tree = await call(U.GP_ADMIN, "GET", "/api/tenant-hierarchy/tree");
    const root = tree.json?.tree?.[0];
    ok(tree.status === 200 && tree.json?.tree?.length === 1 && root?.id === T.GP && root?.children?.map((x: any) => x.id).join() === [T.PA, T.PB].join()
      && root?.children?.[0]?.children?.[0]?.children?.[0]?.id === T.A1X,
      "the tree endpoint nests the same estate: GP → PA, PB; PA → A1 → A1X");

    for (const [who, home, mustNot] of [
      [U.PA_ADMIN, T.PA, [T.GP, T.PB, T.B1, T.U]],
      [U.A1_ADMIN, T.A1, [T.GP, T.PA, T.A2]],
      [U.B1_ADMIN, T.B1, [T.GP, T.PB, T.B2]],
    ] as const) {
      const r = await call(who, "GET", "/api/tenant-hierarchy");
      const leaked = mustNot.filter((t) => r.text.includes(t) || r.text.includes(NAME[t]));
      ok(r.status === 200 && r.json?.nodes?.[0]?.id === home && r.json?.nodes?.[0]?.parentTenantId === null && leaked.length === 0,
        `${NAME[home]}'s admin reads only their own subtree — its parent, siblings and the rest of the estate appear NOWHERE in the response (leaked: ${leaked.join(",") || "none"})`);
    }
    const leaf = await call(U.B1_ADMIN, "GET", "/api/tenant-hierarchy");
    ok(leaf.json?.nodes?.length === 1 && leaf.json?.counts?.entities === 1 && leaf.json?.nodes?.[0]?.link === null,
      "a leaf tenant's admin sees one tenant and no link — not even their own link to the parent");

    const an = await call(U.PA_ANALYST, "GET", "/api/tenant-hierarchy");
    ok(an.status === 403, `the overview is for administrators: a parent tenant's analyst gets 403 (${an.status})`);
    const sw = await call(U.PA_ANALYST, "GET", "/api/tenant-hierarchy/switchable");
    const swIds = (sw.json?.descendants ?? []).map((d: any) => d.tenantId);
    ok(sw.status === 200 && sw.json?.homeTenantId === T.PA && swIds.sort().join() === [T.A1, T.A1X, T.A2].sort().join(),
      `…but their switcher lists home plus every descendant (${swIds.length}) and nothing above or beside`);
    const a1x = sw.json?.descendants?.find((d: any) => d.tenantId === T.A1X);
    ok(a1x?.path?.join(" › ") === `${NAME[T.A1]} › ${NAME[T.A1X]}` && a1x?.depth === 2,
      `…each with its path (${a1x?.path?.join(" › ")})`);
    const swLeaf = await call(U.B1_ADMIN, "GET", "/api/tenant-hierarchy/switchable");
    ok(swLeaf.json?.descendants?.length === 0 && !swLeaf.text.includes(T.PB), "a leaf's switcher offers nothing and never names the parent");
  }

  // ── 3. Switching: down, with the right role ───────────────────────────────
  console.log("\n── 3. a parent admin works in every descendant ──");
  {
    for (const t of [T.PA, T.PB, T.A1, T.A1X, T.A2, T.B1, T.B3]) {
      const role = await effectiveRole(U.GP_ADMIN, t);
      const scoped = await currentTenant(U.GP_ADMIN, t);
      ok(role === "admin" && scoped === t, `GP admin → ${NAME[t]}: scoped there as admin (role=${role}, tenant=${scoped === t ? "ok" : scoped})`);
    }
    // An ADMIN action, on a route whose role guard runs BEFORE isolation.
    const patchA2 = await call(U.GP_ADMIN, "PATCH", "/api/tenants/current", { tenant: T.A2, body: { alertThreshold: "low" } });
    const a2Threshold = (await pool.query(`SELECT alert_threshold FROM tenants WHERE id = $1`, [T.A2])).rows[0]?.alert_threshold;
    ok(patchA2.status === 200 && a2Threshold === "low", `…and administers it: PATCH the child's settings → ${patchA2.status}, stored ${a2Threshold}`);
    // A CONTENT action: authoring a detection rule in the child.
    const rule = await call(U.GP_ADMIN, "POST", "/api/siem/correlation-rules", {
      tenant: T.A1X,
      body: { name: `hierarchy gate rule ${MARK}`, conditions: [{ field: "message", operator: "contains", value: `probe-${MARK}` }], threshold: 1, timeWindow: 5 },
    });
    const ruleTenant = rule.json?.id ? (await pool.query(`SELECT tenant_id FROM correlation_rules WHERE id = $1`, [rule.json.id])).rows[0]?.tenant_id : null;
    ok(rule.status === 201 && ruleTenant === T.A1X, `…and authors a rule there, two levels down (${rule.status}, filed under ${ruleTenant === T.A1X ? "A1X" : ruleTenant})`);

    console.log("\n── 4. a triage link anywhere on the path makes it analyst ──");
    ok(await effectiveRole(U.GP_ADMIN, T.B2) === "analyst" && await currentTenant(U.GP_ADMIN, T.B2) === T.B2,
      "GP admin → B2 (its own link is triage): scoped there, as analyst");
    const triagePatch = await call(U.GP_ADMIN, "PATCH", "/api/tenants/current", { tenant: T.B2, body: { alertThreshold: "low" } });
    ok(triagePatch.status === 403, `…cannot administer it (${triagePatch.status})`);
    const triageRule = await call(U.GP_ADMIN, "POST", "/api/siem/correlation-rules", {
      tenant: T.B2, body: { name: `must not exist ${MARK}`, conditions: [{ field: "message", operator: "contains", value: "x" }] },
    });
    ok(triageRule.status === 403, `…and cannot edit rules there (${triageRule.status})`);
    const triageRead = await call(U.GP_ADMIN, "GET", "/api/siem/correlation-rules?limit=5", { tenant: T.B2 });
    ok(triageRead.status === 200, `…but can read and triage (${triageRead.status})`);

    // Now put the triage HIGHER: on GP → PB. B1's own link is still manage.
    const up = await call(U.SUPER, "PATCH", `/api/tenant-hierarchy/${T.PB}/link`, { body: { parentAccess: "triage" } });
    ok(up.status === 200, `superadmin sets GP → PB to triage (${up.status})`);
    ok(await effectiveRole(U.GP_ADMIN, T.B1) === "analyst",
      "GP admin → B1 is now analyst: the triage link ABOVE it wins over B1's own manage link");
    ok((await call(U.GP_ADMIN, "PATCH", "/api/tenants/current", { tenant: T.B1, body: { alertThreshold: "low" } })).status === 403,
      "…and can no longer administer B1");
    ok(await effectiveRole(U.PB_ADMIN, T.B1) === "admin",
      "PB's own admin is unaffected: GP → PB's link says nothing about PB's users");
    ok(await effectiveRole(U.GP_ADMIN, T.A1X) === "admin", "…and the A side, under manage links, is unchanged");
    await call(U.SUPER, "PATCH", `/api/tenant-hierarchy/${T.PB}/link`, { body: { parentAccess: "manage" } });
    ok(await effectiveRole(U.GP_ADMIN, T.B1) === "admin", "set back to manage, GP admin is admin in B1 again");
  }

  // ── 5. Never up, never sideways ───────────────────────────────────────────
  console.log("\n── 5. access flows down only ──");
  {
    const refused = async (who: string, t: string, label: string) => {
      const r = await call(who, "GET", "/api/tenants/current", { tenant: t });
      ok(r.status === 403, `${label} → 403 (${r.status})`);
    };
    await refused(U.GP_ADMIN, T.U, "GP admin into the unrelated top-level tenant");
    await refused(U.PA_ADMIN, T.GP, "PA admin into its parent GP");
    await refused(U.PA_ADMIN, T.PB, "PA admin into its sibling PB");
    await refused(U.PA_ADMIN, T.B1, "PA admin into a cousin B1");
    await refused(U.A1_ADMIN, T.PA, "A1 admin into its parent PA");
    await refused(U.A1_ADMIN, T.GP, "A1 admin into its grandparent GP");
    await refused(U.B1_ADMIN, T.PB, "a leaf's admin into its parent");
    await refused(U.A1_ADMIN, T.A2, "A1 admin into its sibling A2");
    ok(await effectiveRole(U.A1_ADMIN, T.PA) === "analyst",
      "even before isolation, a child naming its parent is no admin there (effectiveRoleFor)");
    const readParent = await call(U.B1_ADMIN, "GET", `/api/tenants/${T.PB}`);
    ok(readParent.status === 403 || readParent.status === 404, `a child cannot read its parent's tenant record by id (${readParent.status})`);
    const ownList = await call(U.B1_ADMIN, "GET", "/api/tenants");
    ok(ownList.status === 200 && !ownList.text.includes(T.PB) && !ownList.text.includes(NAME[T.PB]),
      "…and its own tenant list never mentions the parent");
    ok((await call(U.GP_ADMIN, "GET", `/api/tenants/current?tenantId=${T.PA}`)).status === 403,
      "?tenantId stays rejected for a parent admin — the header is still the one channel");
    ok((await call(U.GP_ADMIN, "GET", "/api/tenants/current", { tenant: "all" })).status === 403,
      "the all-tenants view stays superadmin-only");
  }

  // ── 6. Who may change what ────────────────────────────────────────────────
  console.log("\n── 6. writes ──");
  {
    const before = (await pool.query(`SELECT detection_aggregation_enabled AS agg FROM tenant_parent_links WHERE tenant_id = $1`, [T.A2])).rows[0]?.agg;
    const r = await call(U.GP_ADMIN, "PATCH", `/api/tenant-hierarchy/${T.A2}/link`, { body: { detectionAggregationEnabled: true, parentVisibleToChild: true } });
    const after = (await pool.query(`SELECT detection_aggregation_enabled AS agg, parent_visible_to_child AS vis, updated_by FROM tenant_parent_links WHERE tenant_id = $1`, [T.A2])).rows[0];
    ok(r.status === 200 && before === false && after?.agg === true && after?.vis === true && after?.updated_by === U.GP_ADMIN,
      `an admin who manages A2 changes its link (${r.status}; aggregation ${before} → ${after?.agg}, updated_by recorded)`);
    ok((await call(U.GP_ADMIN, "PATCH", `/api/tenant-hierarchy/${T.B2}/link`, { body: { parentAccess: "manage" } })).json?.error === "link_not_managed",
      "…but not B2's: below a triage link only a superadmin can loosen it");
    ok((await call(U.PA_ADMIN, "PATCH", `/api/tenant-hierarchy/${T.PA}/link`, { body: { detectionAggregationEnabled: false } })).status === 404,
      "a tenant cannot touch its OWN link (it describes the parent's access to it) — 404, as if it were not there");
    ok((await call(U.PA_ADMIN, "PATCH", `/api/tenant-hierarchy/${T.B1}/link`, { body: { detectionAggregationEnabled: false } })).status === 404,
      "…nor a cousin's");
    ok((await call(U.PA_ANALYST, "PATCH", `/api/tenant-hierarchy/${T.A1}/link`, { body: { detectionAggregationEnabled: false } })).status === 403,
      "a parent tenant's analyst cannot change links");
    ok((await call(U.GP_ADMIN, "PUT", `/api/tenant-hierarchy/${T.B3}/parent`, { body: { parentTenantId: T.PA } })).status === 403,
      "setting a parent is superadmin-only, even for the grandparent's admin");
    ok((await call(U.GP_ADMIN, "DELETE", `/api/tenant-hierarchy/${T.B3}/parent`)).status === 403, "…and so is clearing one");
    const typo = await call(U.SUPER, "PATCH", `/api/tenant-hierarchy/${T.A2}/link`, { body: { detectionAgregationEnabled: false } });
    ok(typo.status === 400 && typo.json?.error === "unknown_field", "a misspelt switch is a 400, never a silent 200");
    ok((await call(U.SUPER, "PATCH", `/api/tenant-hierarchy/${T.A2}/link`, { body: { parentAccess: "admin" } })).status === 400,
      "parentAccess outside manage|triage is a 400");
  }

  // ── 7. Cycles ─────────────────────────────────────────────────────────────
  console.log("\n── 7. a tenant cannot become its own ancestor ──");
  {
    const loop = await call(U.SUPER, "PUT", `/api/tenant-hierarchy/${T.GP}/parent`, { body: { parentTenantId: T.A1X } });
    ok(loop.status === 409 && loop.json?.error === "hierarchy_cycle" && /its own ancestor/.test(loop.json?.message ?? ""),
      `GP under its great-grandchild A1X → 409 hierarchy_cycle, refused by the API (${loop.status} ${loop.json?.error})`);
    const loop2 = await call(U.SUPER, "PUT", `/api/tenant-hierarchy/${T.PA}/parent`, { body: { parentTenantId: T.A1 } });
    ok(loop2.status === 409, `PA under its own child A1 → 409 (${loop2.status})`);
    ok((await call(U.SUPER, "PUT", `/api/tenant-hierarchy/${T.PA}/parent`, { body: { parentTenantId: T.PA } })).status === 400, "a tenant under itself → 400");
    const gpRow = (await pool.query(`SELECT count(*)::int AS n FROM tenant_parent_links WHERE tenant_id = $1`, [T.GP])).rows[0].n;
    ok(gpRow === 0, "…and GP is still top-level afterwards");
    let dbRefused = "";
    try { await pool.query(`INSERT INTO tenant_parent_links (tenant_id, parent_tenant_id) VALUES ($1, $2)`, [T.GP, T.B3]); }
    catch (e: any) { dbRefused = e?.message ?? String(e); }
    ok(/its own ancestor/.test(dbRefused), `the DATABASE refuses the same loop from any other writer (${dbRefused.slice(0, 80) || "accepted!"})`);
    await pool.query(`DELETE FROM tenant_parent_links WHERE tenant_id = $1`, [T.GP]);
    // No cap on depth: a 40-deep chain is accepted.
    for (const id of chain) await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,'deep@example.test')`, [id, id]);
    let deepOk = true;
    for (let i = 1; i < chain.length; i++) {
      const r = await call(U.SUPER, "PUT", `/api/tenant-hierarchy/${chain[i]}/parent`, { body: { parentTenantId: chain[i - 1] } });
      if (r.status !== 200) { deepOk = false; break; }
    }
    ok(deepOk, "no hard cap on depth: a 40-level chain is accepted");
    const deepLoop = await call(U.SUPER, "PUT", `/api/tenant-hierarchy/${chain[0]}/parent`, { body: { parentTenantId: chain[39] } });
    ok(deepLoop.status === 409, `…and closing it into a 40-tenant loop is refused (${deepLoop.status})`);
    for (const id of [...chain].reverse()) await pool.query(`DELETE FROM tenant_parent_links WHERE tenant_id = $1`, [id]);
    await pool.query(`DELETE FROM tenants WHERE id = ANY($1)`, [chain]);
  }

  // ── 8. Deleting a parent ──────────────────────────────────────────────────
  console.log("\n── 8. a parent with children cannot be deleted, and nothing cascades ──");
  {
    let refusal = "";
    try { await pool.query(`DELETE FROM tenants WHERE id = $1`, [T.PB]); }
    catch (e: any) { refusal = e?.message ?? String(e); }
    ok(/is the parent of 3 tenant\(s\)/.test(refusal) && refusal.includes(NAME[T.B1]),
      `DELETE FROM tenants refuses a parent, naming its children (${refusal.slice(0, 90) || "deleted!"})`);
    const still = (await pool.query(`SELECT (SELECT count(*)::int FROM tenants WHERE id = ANY($1)) AS t, (SELECT count(*)::int FROM tenant_parent_links WHERE parent_tenant_id = $2) AS l`, [[T.PB, T.B1, T.B2, T.B3], T.PB])).rows[0];
    ok(still.t === 4 && still.l === 3, `…and PB, its three children and their links are all still there (${still.t} tenants, ${still.l} links)`);
    const fk = (await pool.query(`SELECT confdeltype FROM pg_constraint WHERE conrelid = 'tenant_parent_links'::regclass AND contype = 'f'
                                   AND conkey = ARRAY[(SELECT attnum FROM pg_attribute WHERE attrelid = 'tenant_parent_links'::regclass AND attname = 'parent_tenant_id')]::int2[]`)).rows;
    ok(fk.length === 1 && fk[0].confdeltype === "r", `the parent key is RESTRICT in the catalog, not CASCADE (confdeltype=${fk[0]?.confdeltype})`);
  }

  // ── 9. A change bites on the next request ─────────────────────────────────
  console.log("\n── 9. a link change takes effect on the next request ──");
  {
    ok(await effectiveRole(U.GP_ADMIN, T.A1) === "admin", "GP admin is admin in A1 (snapshot warm)");
    // Each link change's own status is checked, and the role actually returned
    // is printed: CI on 7d9a350 failed "…and restored the same way" once with
    // nothing to say whether the restore was refused or the role was stale
    // (five local runs passed, and no server error was logged).
    const toTriage = await call(U.SUPER, "PATCH", `/api/tenant-hierarchy/${T.A1}/link`, { body: { parentAccess: "triage" } });
    ok(toTriage.status === 200, `the superadmin turns A1's link to triage (${toTriage.status} ${toTriage.status === 200 ? "" : JSON.stringify(toTriage.json)})`);
    const asTriage = await effectiveRole(U.GP_ADMIN, T.A1);
    ok(asTriage === "analyst", `the NEXT request after A1's link turns triage is analyst — no 30-second window (got ${asTriage})`);
    ok((await call(U.GP_ADMIN, "PATCH", "/api/tenants/current", { tenant: T.A1, body: { alertThreshold: "high" } })).status === 403,
      "…and the admin action is refused on that same next request");
    const toManage = await call(U.SUPER, "PATCH", `/api/tenant-hierarchy/${T.A1}/link`, { body: { parentAccess: "manage" } });
    ok(toManage.status === 200, `the superadmin turns it back to manage (${toManage.status} ${toManage.status === 200 ? "" : JSON.stringify(toManage.json)})`);
    const restored = await effectiveRole(U.GP_ADMIN, T.A1);
    ok(restored === "admin", `…and restored the same way (got ${restored})`);
    const cleared = await call(U.SUPER, "DELETE", `/api/tenant-hierarchy/${T.A2}/parent`);
    ok(cleared.status === 200 && cleared.json?.changed === true, "superadmin makes A2 top-level");
    ok((await call(U.GP_ADMIN, "GET", "/api/tenants/current", { tenant: T.A2 })).status === 403,
      "…and on the next request GP's admin can no longer switch into it");
    ok(!(await call(U.GP_ADMIN, "GET", "/api/tenant-hierarchy/switchable")).text.includes(T.A2), "…nor does the switcher offer it");
    ok((await call(U.SUPER, "DELETE", `/api/tenant-hierarchy/${T.A2}/parent`)).json?.changed === false, "clearing again is a no-op, said so");
    await call(U.SUPER, "PUT", `/api/tenant-hierarchy/${T.A2}/parent`, { body: { parentTenantId: T.PA, detectionAggregationEnabled: false } });
    ok(await effectiveRole(U.GP_ADMIN, T.A2) === "admin", "…re-attached, and reachable again on the next request");
  }

  // ── 10. Superadmin, grants and API keys are unchanged ─────────────────────
  console.log("\n── 10. superadmin and tenant grants behave exactly as before ──");
  {
    ok(await currentTenant(U.SUPER, T.B1) === T.B1 && await effectiveRole(U.SUPER, T.B1) === "superadmin", "a superadmin still switches anywhere, as superadmin");
    ok((await call(U.SUPER, "GET", "/api/tenants/current", { tenant: "all" })).status !== 403, "…including the all-tenants view");
    await pool.query(`INSERT INTO user_tenant_grants (user_id, tenant_id, granted_by) VALUES ($1,$2,$3),($4,$5,$3)`, [U.GRANTEE, T.B2, U.SUPER, U.U_ADMIN, T.B3]);
    const { invalidateGrantCache } = await import("../server/tenantGrants");
    invalidateGrantCache();
    ok(await currentTenant(U.GRANTEE, T.B2) === T.B2 && await effectiveRole(U.GRANTEE, T.B2) === "analyst", "a granted analyst still reaches the granted tenant as analyst");
    const noGrant = await call(U.GRANTEE, "GET", "/api/tenants/current", { tenant: T.B1 });
    ok(noGrant.status === 403 && /no grant/.test(noGrant.json?.error ?? ""), "…and an ungranted one is still 403 'no grant'");
    ok(await currentTenant(U.U_ADMIN, T.B3) === T.B3 && await effectiveRole(U.U_ADMIN, T.B3) === "analyst", "a granted ADMIN is still clamped to analyst");
    ok((await call(U.U_ADMIN, "PATCH", "/api/tenants/current", { tenant: T.B3, body: { alertThreshold: "low" } })).status === 403,
      "…and still cannot administer the granted tenant");

    console.log("\n── 11. API keys stay in their own tenant ──");
    const mint = await call(U.GP_ADMIN, "POST", "/api/api-keys", { body: { name: `gate key ${MARK}` } });
    const rawKey: string | undefined = mint.json?.key ?? mint.json?.rawKey ?? mint.json?.apiKey;
    ok(mint.status === 201 && typeof rawKey === "string", `GP's admin mints a key at home (${mint.status})`);
    if (rawKey) {
      const viaKey = await call(null, "GET", "/api/tenants/current", { tenant: T.PA, headers: { "x-api-key": rawKey } });
      ok(viaKey.status === 200 && viaKey.json?.id === T.GP, `a key presenting X-Selected-Tenant: PA is still scoped to GP (${viaKey.json?.id === T.GP ? "GP" : viaKey.json?.id ?? viaKey.status})`);
      const keyTree = await call(null, "GET", "/api/tenant-hierarchy", { headers: { "x-api-key": rawKey } });
      ok(keyTree.status === 403 && keyTree.json?.error === "tenant_hierarchy_requires_session", "…and cannot read the hierarchy");
    }
    const inChild = await call(U.GP_ADMIN, "POST", "/api/api-keys", { tenant: T.PA, body: { name: `child key ${MARK}` } });
    ok(inChild.status === 403 && /tenant hierarchy/.test(inChild.json?.error ?? ""), `a key cannot be minted from inside a child, even under manage (${inChild.status})`);
    const childKeys = (await pool.query(`SELECT count(*)::int AS n FROM api_keys WHERE tenant_id = $1`, [T.PA])).rows[0].n;
    ok(childKeys === 0, "…and none was stored");
  }

  // ── 12. Audit ─────────────────────────────────────────────────────────────
  console.log("\n── 12. every change is durably audited ──");
  {
    const { awaitPendingAuditWrites } = await import("../server/security");
    await awaitPendingAuditWrites();
    const rows = (await pool.query(`SELECT details FROM security_audit_events WHERE event_type = 'tenant_hierarchy_changed' AND resource_id = ANY($1)`, [allTenants])).rows;
    const actions = rows.map((r: any) => r.details?.action);
    ok(actions.filter((a: string) => a === "set_parent").length >= 8 && actions.includes("update_link") && actions.includes("clear_parent"),
      `set_parent, update_link and clear_parent are all recorded (${rows.length} rows)`);
    const pb = rows.find((r: any) => r.details?.action === "update_link" && r.details?.childTenantId === T.PB && r.details?.after?.parentAccess === "triage");
    ok(pb?.details?.before?.parentAccess === "manage" && pb?.details?.after?.parentAccess === "triage",
      "…each with the link's before and after");
    // Filed where only people allowed to know the estate can read them.
    const filed = (await pool.query(`SELECT tenant_id, user_id, resource_id FROM security_audit_events WHERE event_type = 'tenant_hierarchy_changed' AND resource_id = ANY($1)`, [allTenants])).rows;
    const below = new Set([T.PA, T.PB, T.A1, T.A1X, T.A2, T.B1, T.B2, T.B3]);
    ok(filed.every((r: any) => !below.has(r.tenant_id)),
      `no hierarchy change is filed in a child's own audit log, where its before/after would name the parent (${filed.filter((r: any) => below.has(r.tenant_id)).length} were)`);
    ok(filed.filter((r: any) => r.user_id === U.SUPER).every((r: any) => r.tenant_id === null),
      "a superadmin's estate change is a platform event (no tenant): listed in the all-tenants audit view only");
    ok(filed.some((r: any) => r.user_id === U.GP_ADMIN && r.resource_id === T.A2 && r.tenant_id === T.GP),
      "GP's admin's own change is filed under GP — their home tenant, above everything it touched");
    const refusal = (await pool.query(`SELECT tenant_id FROM security_audit_events WHERE event_type = 'unauthorized_access' AND details->>'reason' = 'api_key_create_in_hierarchy_child' AND user_id = $1`, [U.GP_ADMIN])).rows;
    ok(refusal.length === 1 && refusal[0].tenant_id === T.GP, `the refused key mint inside PA is audited under GP, not in PA's log (${refusal.map((r: any) => r.tenant_id).join() || "none"})`);
  }

  // ── 13. The overview renders what the API says ────────────────────────────
  console.log("\n── 13. the overview (react-dom/server) ──");
  {
    (globalThis as any).React = React;
    const views = await import("../client/src/components/tenants/TenantHierarchyViews");
    const view = (await call(U.GP_ADMIN, "GET", "/api/tenant-hierarchy")).json;
    const legend = renderToStaticMarkup(React.createElement(views.HierarchyLegend, { counts: view.counts }));
    const shown = (id: string) => Number((legend.match(new RegExp(`data-testid="${id}-count"[^>]*>(\\d+)<`)) ?? [])[1]);
    ok(shown("legend-entities") === 9 && shown("legend-parents") === 4 && shown("legend-tenants") === 5,
      `legend: all entities 9, parent tenants 4, tenants 5 (${shown("legend-entities")}/${shown("legend-parents")}/${shown("legend-tenants")})`);
    ok(shown("legend-propagation-on") === 7 && shown("legend-propagation-off") === 1 && shown("legend-aggregation-on") === 7
      && shown("legend-aggregation-off") === 1 && shown("legend-triage") === 1,
      "legend: propagation 7 enabled / 1 disabled, aggregation 7 / 1, 1 triage link");
    const byId = new Map(view.nodes.map((n: any) => [n.id, n]));
    const table = renderToStaticMarkup(React.createElement(views.TenantHierarchyTable, { nodes: view.nodes, byId, selectedId: null, onSelect: () => {} }));
    ok((table.match(/data-testid="hierarchy-row-[^"]+-parent"/g) ?? []).length === 9, "table: one row per tenant (9)");
    const cell = (id: string, col: string) => (table.match(new RegExp(`data-testid="hierarchy-row-${id}-${col}"[^>]*>([^<]*)<`)) ?? [])[1];
    ok(cell(T.B2, "parent-access") === "Triage" && cell(T.B1, "parent-access") === "Manage" && cell(T.B1, "parent") === NAME[T.PB],
      `table: B2's parent access reads Triage, B1's Manage under ${NAME[T.PB]}`);
    ok(cell(T.A2, "aggregation") === "Disabled" && cell(T.B3, "propagation") === "Disabled" && cell(T.GP, "parent") === "—",
      "table: A2 aggregation Disabled, B3 propagation Disabled, the home tenant shows no parent");
    const graph = renderToStaticMarkup(React.createElement(views.TenantHierarchyGraph, {
      nodes: view.nodes, allNodes: view.nodes, selectedId: T.PB, matches: new Set(), collapsed: new Set(), onSelect: () => {}, onToggle: () => {},
    }));
    ok((graph.match(/data-testid="graph-node-/g) ?? []).length === 9 && (graph.match(/data-kind="parent"/g) ?? []).length === 4,
      "graph: 9 nodes, 4 drawn as parent tenants");
    ok((graph.match(/data-testid="edge-/g) ?? []).length === 8
      && new RegExp(`data-testid="edge-${T.B2}"[^>]*data-access="triage"`).test(graph)
      && new RegExp(`data-testid="edge-${T.B3}" data-propagation="off"`).test(graph)
      && new RegExp(`data-testid="edge-${T.A2}" data-propagation="on" data-aggregation="off"`).test(graph),
      "graph: 8 edges, styled by the link — B2 triage, B3 propagation off, A2 aggregation off");

    // Hundreds of tenants: 1 root, 12 parents, 50 tenants each.
    const big: any[] = [{ id: "r", name: "Root", parentTenantId: null, depth: 0, path: ["Root"], childCount: 12, descendantCount: 612, link: null, access: "superadmin", canEditLink: false }];
    for (let p = 0; p < 12; p++) {
      big.push({ id: `p${p}`, name: `Parent ${p}`, parentTenantId: "r", depth: 1, path: ["Root", `Parent ${p}`], childCount: 50, descendantCount: 50,
        link: { policyPropagationEnabled: true, detectionAggregationEnabled: true, parentAccess: "manage", parentVisibleToChild: false, updatedAt: null, updatedBy: null }, access: "superadmin", canEditLink: true });
      for (let c = 0; c < 50; c++) {
        big.push({ id: `p${p}c${c}`, name: `Tenant ${p}-${c}`, parentTenantId: `p${p}`, depth: 2, path: ["Root", `Parent ${p}`, `Tenant ${p}-${c}`], childCount: 0, descendantCount: 0,
          link: { policyPropagationEnabled: c % 3 !== 0, detectionAggregationEnabled: true, parentAccess: "manage", parentVisibleToChild: false, updatedAt: null, updatedBy: null }, access: "superadmin", canEditLink: true });
      }
    }
    const folded = views.initialCollapsed(big);
    const firstPaint = views.visibleTenantNodes(big, folded, "").nodes;
    ok(big.length === 613 && firstPaint.length === 13, `613 tenants open folded to the root and its 12 parents (${firstPaint.length} shown)`);
    const found = views.visibleTenantNodes(big, folded, "Tenant 7-42");
    ok(found.matches.size === 1 && found.nodes.map((n: any) => n.id).join() === "r,p7,p7c42", "search finds one tenant among 613 and shows it with the chain above it");
    const all = views.layoutTenantGraph(big);
    const cols = new Map<number, number[]>();
    for (const n of big) { const p = all.pos.get(n.id)!; const ys = cols.get(p.x) ?? []; ys.push(p.y); cols.set(p.x, ys); }
    const overlaps = [...cols.values()].some((ys) => ys.sort((a, b) => a - b).some((y, i) => i > 0 && y - ys[i - 1] < views.GRAPH.parentH));
    ok(all.pos.size === 613 && !overlaps && all.edges.length === 612, `fully expanded, all 613 lay out with no overlap in any column (${all.width}×${all.height})`);
    const p3 = all.pos.get("p3")!.y, first = all.pos.get("p3c0")!.y, last = all.pos.get("p3c49")!.y;
    ok(p3 > first && p3 < last, "…each parent centred between its first and last child");
  }
} catch (e: any) {
  ok(false, `the gate threw: ${e?.stack ?? e}`);
} finally {
  await cleanup().catch((e) => console.log(`cleanup: ${e?.message ?? e}`));
  server.close();
  await pool.end().catch(() => {});
}
finish();
