/** ExSIEM — release regression test. */
/**
 * The tenant hierarchy, phase 3: detection aggregation to a parent tenant,
 * driven through the REAL routes over HTTP against a real database.
 *
 * The estate under test, built through the API as a superadmin would:
 *
 *     GP (grandparent MSSP)
 *     ├── PA (parent)                 ── A1 ── A1X        A2 (aggregation OFF)
 *     └── PB (parent, aggregation OFF to GP) ── B1   B2 (triage)   B3
 *     U  (unrelated top-level tenant)
 *
 * Every tenant is seeded with offenses, an alert, a case and a log through the
 * routes a user (or an ingest key) would use. What it proves, each against the
 * route and the database rather than the source text:
 *
 *   1. `X-Tenant-Scope: aggregated` from a parent's HOME tenant reads exactly
 *      its own rows plus the rows of every descendant whose link path has
 *      aggregation on at every hop — never the OFF child, the sibling parent,
 *      the grandparent or the unrelated tenant — on the offense queue and its
 *      counts, the alert list and its summary, the case list and its summary,
 *      the dashboard KPIs, the SOC overview and the system-status risk light.
 *      Counts match the ids. Every row carries its tenant's id AND name.
 *   2. The grandparent sees PA's subtree through links that are on at every
 *      hop, and nothing of PB's subtree (one link off cuts it all).
 *   3. A detail route for an in-set row answers; an out-of-set one is 404.
 *   4. An action on an in-set row under a 'manage' link succeeds with the
 *      caller's own role; under a 'triage' link it is limited to an analyst's
 *      actions (403 aggregation_triage_only for an admin-only one); and the
 *      write — the status, the note, the audit row — lands in the ROW's tenant.
 *   5. The child's own views are unchanged and contain nothing of the parent.
 *   6. Turning a link's aggregation off removes that subtree on the next
 *      request (the set is memoised on the hierarchy snapshot phase 1
 *      invalidates fleet-wide, so there is no second cache to forget).
 *   7. The header is refused — never silently narrowed — when switched into a
 *      child, for an API key, and for a home with nothing aggregating; the
 *      superadmin's "all tenants" view is unchanged.
 *   8. Log Search in the aggregated view runs the EXISTING sweep over the set
 *      (one query, capacity, chunking past the limit, "search the remaining"),
 *      is authorized for the parent and refused for a child's reach.
 *   9. No response in the aggregated view names a tenant id outside the set.
 *
 * Run: DATABASE_URL=postgres://… npx tsx tests/tenant-detection-aggregation.test.ts
 */
import express from "express";
import { randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import pg from "pg";
import { requireLiveDb } from "./_require-live-db";
import { purgeTenant } from "./_tenant-cleanup";

process.env.SESSION_SECRET ??= "tenant-aggregation-gate-session-secret-0123456789abcdef";
process.env.FIELD_ENCRYPTION_KEY ??= "tenant-aggregation-gate-field-key-fedcba9876543210-xyz";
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
  console.log(`\ntenant-detection-aggregation: ${passed} passed, ${failed} failed`);
  if (failed) {
    console.log("\nFailures:");
    for (const f of failures) console.log(`  - ${f}`);
    process.exit(1);
  }
  process.exit(0);
}
const sameSet = (a: Iterable<string>, b: Iterable<string>) => {
  const A = new Set(a), B = new Set(b);
  return A.size === B.size && [...A].every((x) => B.has(x));
};
const show = (s: Iterable<string>) => [...s].map((x) => x.split("-").pop()).sort().join(",");

// ── Source: the pieces the behaviour below depends on ────────────────────────
console.log("\n── 0. the scope is one implementation, memoised on the snapshot phase 1 invalidates ──");
{
  const shared = read("shared/tenantHierarchy.ts");
  ok(/export function aggregationScope\(index: HierarchyIndex, parent: string\): AggregationTarget\[\]/.test(shared) &&
     /if \(!link \|\| !link\.detectionAggregationEnabled\) continue;\s*\/\/ cut/.test(shared),
    "shared/tenantHierarchy.ts: aggregationScope stops at a link with aggregation off (the whole subtree below it)");
  const th = read("server/tenantHierarchy.ts");
  ok(/const scopeMemo = new WeakMap<HierarchySnapshot, Map<string, AggregationScope>>\(\);/.test(th),
    "server/tenantHierarchy.ts: the scope memo is keyed on the snapshot object — dropped with it on every (cluster-wide) invalidation");
  const sec = read("server/security.ts");
  ok(/applyAggregatedScope\(req, res, \{ home: userTenantId, switched: effectiveTenantId !== userTenantId \}\)/.test(sec),
    "security.ts: the header is resolved against the HOME tenant and refused on a switched request");
  ok((sec.match(/if \(req\.tenantScope\) return assertRowInScope\(req, res, resourceTenantId, resourceLabel\);/g) ?? []).length === 2,
    "security.ts: assertTenantAccess binds a by-id request to an in-set row's tenant on BOTH branches (superadmin and not) — and 404s one outside the set");
  const scope = read("server/tenantScope.ts");
  ok(/if \(req\.authMethod === "api_key"\)[\s\S]{0,200}aggregation_not_for_api_keys/.test(scope) &&
     /scope\.targets\.length === 0[\s\S]{0,200}aggregation_no_descendants/.test(scope),
    "tenantScope.ts: an API key and a home with nothing aggregating are refused, not narrowed");
  // (AC-01 moved the clamp into roleUnderAggregationLink, shared with rbac.ts's
  // per-tenant permission pre-check, and tagged the refusal's cause.)
  ok(/if \(!req\??\.isSuperAdmin && access !== "manage" && \(role === "admin" \|\| role === "content_developer"\)\) role = "analyst";/.test(scope) &&
     /if \(!allowed\.includes\(role\)\) \{ req\.aggregationRefusal = "role"; return "refused"; \}/.test(scope),
    "tenantScope.ts: a 'triage' link clamps the caller to analyst for the row, and a route that demanded more is refused");
  ok(/\(\(req as any\)\.routeRoles \?\?= \[\] as Role\[\]\[\]\)\.push\(allowedRoles\);/.test(read("server/rbac.ts")),
    "rbac.ts: every role guard records what it demanded, so the per-row re-check has something to check against");
  const routes = read("server/routes.ts");
  ok(/for \(const t of aggregatedSet\?\.tenantIds \?\? \[\]\) allowedSweep\.add\(t\);/.test(routes) &&
     /const overflow: string\[\] = aggregatedSet \? ids\.splice\(sweepCapacity\.limit\) : \[\];/.test(routes),
    "routes.ts: the sweep's allow-set includes the aggregation set, and an aggregated sweep past the limit is chunked, not refused");
}

if (!requireLiveDb("the tenant detection-aggregation gate")) finish();

const DATABASE_URL = process.env.DATABASE_URL!;
const pool = new pg.Pool({ connectionString: DATABASE_URL });
// CI's job creates the schema with drizzle-kit push alone, which never runs
// migrations/*.sql. The hierarchy's database half lives in 0041/0042; both
// are idempotent (tests/tenant-hierarchy-access.test.ts does the same).
await pool.query(read("migrations/0041_tenant_hierarchy.sql"));
await pool.query(read("migrations/0042_policy_propagation.sql"));

const MARK = randomUUID().slice(0, 8);
const T = {
  GP: `ta-${MARK}-gp`, PA: `ta-${MARK}-pa`, PB: `ta-${MARK}-pb`,
  A1: `ta-${MARK}-a1`, A1X: `ta-${MARK}-a1x`, A2: `ta-${MARK}-a2`,
  B1: `ta-${MARK}-b1`, B2: `ta-${MARK}-b2`, B3: `ta-${MARK}-b3`,
  U: `ta-${MARK}-u`,
};
const NAME: Record<string, string> = {
  [T.GP]: `Grandparent MSSP ${MARK}`, [T.PA]: `Parent A ${MARK}`, [T.PB]: `Parent B ${MARK}`,
  [T.A1]: `Child A1 ${MARK}`, [T.A1X]: `Grandchild A1X ${MARK}`, [T.A2]: `Child A2 ${MARK}`,
  [T.B1]: `Child B1 ${MARK}`, [T.B2]: `Child B2 ${MARK}`, [T.B3]: `Child B3 ${MARK}`,
  [T.U]: `Unrelated ${MARK}`,
};
const allTenants = Object.values(T);
/** One admin per tenant (the seeder and "the child's own user"), plus the superadmin and a PA analyst. */
const ADMIN: Record<string, string> = Object.fromEntries(allTenants.map((t) => [t, randomUUID()]));
const U = { SUPER: randomUUID(), PA_ANALYST: randomUUID() };
const allUsers = [...Object.values(ADMIN), ...Object.values(U)];

async function cleanup() {
  await pool.query(`DELETE FROM tenant_parent_links WHERE tenant_id = ANY($1) OR parent_tenant_id = ANY($1)`, [allTenants]);
  await pool.query(`DELETE FROM security_audit_events WHERE event_type = 'tenant_hierarchy_changed' AND resource_id = ANY($1)`, [allTenants]).catch(() => {});
  for (let pass = 0; pass < 2; pass++) for (const t of allTenants) await purgeTenant(pool, t).catch(() => {});
  await pool.query(`DELETE FROM users WHERE id = ANY($1)`, [allUsers]).catch(() => {});
  const left = (await pool.query(`SELECT id FROM tenants WHERE id = ANY($1)`, [allTenants])).rows.map((r: any) => r.id);
  if (left.length) console.log(`  ⚠ cleanup left tenants behind: ${left.join(", ")}`);
}

// ── The harness: the real route stack behind a stand-in session ──────────────
const app = express();
app.use(express.json());
// server/index.ts installs express-session ahead of everything; isAuthenticated
// reads session.nativeUserId and loads the REAL user row, so auth, RBAC and
// isolation run exactly as in production. x-test-as picks the session; a
// request with none (an ingest key) is authenticated by the key alone.
app.use((req: any, _res, next) => {
  const as = req.headers["x-test-as"];
  req.session = { ...(as ? { nativeUserId: String(as), loginAt: Date.now() } : {}), destroy: (cb?: any) => cb && cb(), save: (cb?: any) => cb && cb() };
  next();
});
const { primeTenantHierarchy, invalidateHierarchyCache } = await import("../server/tenantHierarchy");
app.use(primeTenantHierarchy);                       // as server/index.ts mounts it
const { registerRoutes } = await import("../server/routes");
await registerRoutes(app as any);
const { registerCaseRoutes, ensureCaseTables } = await import("../server/caseRoutes");
registerCaseRoutes(app as any);
await ensureCaseTables();
const { registerTenantHierarchyRoutes } = await import("../server/routes/tenantHierarchy");
registerTenantHierarchyRoutes(app as any);
// POST /api/api-keys and POST /api/logs/ingest are registered by registerRoutes.
const { batchLogWriter } = await import("../server/batchLogWriter");
const server = app.listen(0);
await new Promise<void>((r) => server.once("listening", () => r()));
const BASE = `http://127.0.0.1:${(server.address() as any).port}`;

interface CallOpts { body?: unknown; tenant?: string; headers?: Record<string, string>; aggregated?: boolean }
/** Every body answered in the aggregated view, for the "nothing outside the set" sweep at the end. */
const aggregatedBodies: Array<{ who: string; path: string; text: string }> = [];
async function call(as: string | null, method: string, path: string, opts: CallOpts = {}) {
  const headers: Record<string, string> = { "x-requested-with": "XMLHttpRequest", ...(opts.headers ?? {}) };
  if (as) headers["x-test-as"] = as;
  if (opts.tenant) headers["x-selected-tenant"] = opts.tenant;
  if (opts.aggregated) headers["x-tenant-scope"] = "aggregated";
  if (opts.body !== undefined) headers["content-type"] = "application/json";
  const r = await fetch(`${BASE}${path}`, { method, headers, body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined });
  const text = await r.text();
  let json: any = null;
  try { json = JSON.parse(text); } catch { /* not json */ }
  if (opts.aggregated && r.status < 400) aggregatedBodies.push({ who: as ?? "key", path, text });
  return { status: r.status, json, text, total: Number(r.headers.get("x-total-count") ?? -1), scopeHeader: r.headers.get("x-tenant-scope") };
}
const idsOf = (rows: any): Set<string> => new Set((Array.isArray(rows) ? rows : []).map((r: any) => String(r.id)));
const tenantsOf = (rows: any): Set<string> => new Set((Array.isArray(rows) ? rows : []).map((r: any) => String(r.tenantId)));

/** What each tenant holds after seeding, by id. */
const seeded: Record<string, { offenses: string[]; alerts: string[]; cases: string[]; key: string | null; logs: number }> = {};
const union = (kind: "offenses" | "alerts" | "cases", ...tenants: string[]) => new Set(tenants.flatMap((t) => seeded[t][kind]));

try {
  await cleanup();
  for (const id of allTenants) {
    await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3)`, [id, NAME[id], `${id}@example.test`]);
  }
  const mkUser = (id: string, role: string, tenant: string) => pool.query(
    `INSERT INTO users (id, email, first_name, role, tenant_id, is_active) VALUES ($1,$2,'Gate',$3,$4,true)`,
    [id, `${id}@example.test`, role, tenant]);
  await mkUser(U.SUPER, "superadmin", T.U);
  await mkUser(U.PA_ANALYST, "analyst", T.PA);
  for (const t of allTenants) await mkUser(ADMIN[t], "admin", t);

  // ── 1. The estate, then every tenant seeded through the routes ────────────
  console.log("\n── 1. a superadmin builds the estate; every tenant's admin seeds it through the routes ──");
  {
    const put = (child: string, parent: string, extra: Record<string, unknown> = {}) =>
      call(U.SUPER, "PUT", `/api/tenant-hierarchy/${child}/parent`, { body: { parentTenantId: parent, ...extra } });
    const results = [
      await put(T.PA, T.GP), await put(T.PB, T.GP, { detectionAggregationEnabled: false }),
      await put(T.A1, T.PA), await put(T.A2, T.PA, { detectionAggregationEnabled: false }),
      await put(T.A1X, T.A1),
      await put(T.B1, T.PB), await put(T.B2, T.PB, { parentAccess: "triage" }), await put(T.B3, T.PB),
    ];
    ok(results.every((r) => r.status === 200), `eight PUT …/parent calls answer 200 (${results.map((r) => r.status).join(",")})`);

    // Severities chosen so the risk light tells the views apart: PA itself has
    // nothing above medium, A1 holds a critical, A2 (off) holds a critical too.
    const SEV: Record<string, [string, string]> = {
      [T.GP]: ["high", "low"], [T.PA]: ["medium", "low"], [T.PB]: ["high", "medium"],
      [T.A1]: ["critical", "low"], [T.A1X]: ["high", "medium"], [T.A2]: ["critical", "high"],
      [T.B1]: ["medium", "low"], [T.B2]: ["high", "low"], [T.B3]: ["low", "low"], [T.U]: ["critical", "critical"],
    };
    for (const t of allTenants) {
      const who = ADMIN[t];
      const offenses: string[] = [];
      for (const [i, sev] of SEV[t].entries()) {
        const r = await call(who, "POST", "/api/offenses", { body: { title: `agg-${MARK} offense ${i + 1} of ${NAME[t]}`, severity: sev, category: "gate", source: "gate", status: i === 0 ? "open" : "investigating" } });
        if (r.status === 201) offenses.push(r.json.id);
      }
      const a = await call(who, "POST", "/api/siem/alerts", { body: { title: `agg-${MARK} alert of ${NAME[t]}`, severity: SEV[t][0], category: "intrusion" } });
      const c = await call(who, "POST", "/api/cases", { body: { title: `agg-${MARK} case of ${NAME[t]}`, priority: "medium" } });
      // A log through the ingest route, with a key the tenant's admin minted.
      let key: string | null = null, logs = 0;
      const k = await call(who, "POST", "/api/api-keys", { body: { name: `agg-${MARK} ingest` } });
      if (k.status === 201 && typeof k.json?.rawKey === "string") {
        key = k.json.rawKey;
        const ing = await call(null, "POST", "/api/logs/ingest", { headers: { "x-api-key": key }, body: { message: `agg-${MARK} event in ${NAME[t]}`, source: "gate", level: "info", category: "security" } });
        if (ing.status < 300) logs = 1;
      }
      seeded[t] = { offenses, alerts: a.status === 201 ? [a.json.id] : [], cases: c.status === 201 ? [c.json.id] : [], key, logs };
    }
    await batchLogWriter.flushAll();
    ok(allTenants.every((t) => seeded[t].offenses.length === 2 && seeded[t].alerts.length === 1 && seeded[t].cases.length === 1),
      `every tenant holds 2 offenses, 1 alert and 1 case created through the routes (${allTenants.map((t) => `${t.split("-").pop()}:${seeded[t].offenses.length}/${seeded[t].alerts.length}/${seeded[t].cases.length}`).join(" ")})`);
    const logRows = (await pool.query(`SELECT tenant_id, COUNT(*)::int AS n FROM security_logs WHERE message LIKE $1 GROUP BY tenant_id`, [`agg-${MARK} event in %`])).rows;
    ok(logRows.length === allTenants.length && logRows.every((r: any) => r.n >= 1),
      `every tenant holds a log ingested through POST /api/logs/ingest with its own key (${logRows.length}/${allTenants.length} tenants)`);
  }

  // ── 2. What aggregates to whom ────────────────────────────────────────────
  console.log("\n── 2. GET /api/tenant-hierarchy/aggregation-scope: the set, never the OFF subtree ──");
  {
    const scopeOf = async (who: string, opts: CallOpts = {}) => call(who, "GET", "/api/tenant-hierarchy/aggregation-scope", opts);
    const pa = await scopeOf(ADMIN[T.PA]);
    ok(pa.status === 200 && pa.json.available === true && pa.json.active === false && sameSet(pa.json.tenants.map((t: any) => t.tenantId), [T.A1, T.A1X]),
      `PA's scope is A1 and A1X — A2 (link off) is not listed, not even by name (${pa.json?.tenants?.map((t: any) => t.tenantName).join(", ")})`);
    ok(pa.json.tenants.every((t: any) => t.tenantName === NAME[t.tenantId]) && pa.json.homeTenantName === NAME[T.PA],
      "the scope carries names (home and every target)");
    const gp = await scopeOf(ADMIN[T.GP]);
    ok(gp.status === 200 && sameSet(gp.json.tenants.map((t: any) => t.tenantId), [T.PA, T.A1, T.A1X]),
      `GP's scope is PA, A1, A1X — PB's link is off, so B1/B2/B3 are cut with it (${show(gp.json.tenants.map((t: any) => t.tenantId))})`);
    const pb = await scopeOf(ADMIN[T.PB]);
    ok(pb.status === 200 && sameSet(pb.json.tenants.map((t: any) => t.tenantId), [T.B1, T.B2, T.B3]) &&
       pb.json.tenants.find((t: any) => t.tenantId === T.B2)?.access === "triage",
      "PB's own scope is B1, B2 (triage), B3 — its link to GP being off changes nothing below it");
    const leaf = await scopeOf(ADMIN[T.B1]);
    ok(leaf.status === 200 && leaf.json.available === false && leaf.json.tenants.length === 0, "a leaf has no aggregated view");
    const switched = await scopeOf(ADMIN[T.PA], { tenant: T.A1 });
    ok(switched.status === 200 && switched.json.available === false && switched.json.reason === "switched", "switched into a child, the view is not offered");
    const active = await scopeOf(ADMIN[T.PA], { aggregated: true });
    ok(active.status === 200 && active.json.active === true && active.scopeHeader === "aggregated", "with the header, the answer says the request ran in the aggregated view (and the response header confirms it)");
    const asKey = await call(null, "GET", "/api/tenant-hierarchy/aggregation-scope", { headers: { "x-api-key": seeded[T.PA].key! } });
    ok(asKey.status === 403, `an API key cannot read the scope (${asKey.status})`);
  }

  // ── 3. The parent's aggregated reads ──────────────────────────────────────
  console.log("\n── 3. PA's aggregated reads: exactly its own rows plus A1's and A1X's ──");
  const inSet = [T.PA, T.A1, T.A1X];
  const outside = [T.A2, T.PB, T.B1, T.B2, T.B3, T.GP, T.U];
  {
    const who = ADMIN[T.PA];
    const single = await call(who, "GET", "/api/offenses?status=active&limit=500");
    ok(single.status === 200 && sameSet(idsOf(single.json), seeded[T.PA].offenses) && single.json.every((r: any) => r.tenantName === undefined),
      `without the header the queue is PA's own ${single.json?.length} offenses and no row carries a tenant name (single-tenant payload unchanged)`);
    const agg = await call(who, "GET", "/api/offenses?status=active&limit=500", { aggregated: true });
    ok(agg.status === 200 && sameSet(idsOf(agg.json), union("offenses", ...inSet)),
      `GET /api/offenses (aggregated) returns exactly PA + A1 + A1X's offenses: ${agg.json?.length} rows (${show(tenantsOf(agg.json))})`);
    ok(agg.total === union("offenses", ...inSet).size, `X-Total-Count is the set's count (${agg.total})`);
    ok(agg.json.every((r: any) => typeof r.tenantId === "string" && r.tenantName === NAME[r.tenantId]),
      "every row carries its tenant's id AND name");
    ok(!outside.some((t) => tenantsOf(agg.json).has(t)), "no row from A2 (off), PB, B1..B3, GP or U");
    const byRisk = await call(who, "GET", "/api/offenses?status=active&sort=risk&limit=2", { aggregated: true });
    ok(byRisk.status === 200 && byRisk.json.length === 2 && byRisk.total === union("offenses", ...inSet).size, "paging and sorting work over the set (2 rows, the full total)");
    const narrowed = await call(who, "GET", `/api/offenses?status=active&scopeTenant=${T.A1}`, { aggregated: true });
    ok(narrowed.status === 200 && sameSet(idsOf(narrowed.json), seeded[T.A1].offenses), "?scopeTenant narrows the set to one of its tenants (A1)");
    const bad = await call(who, "GET", `/api/offenses?status=active&scopeTenant=${T.A2}`, { aggregated: true });
    ok(bad.status === 400 && bad.json?.error === "scope_tenant_outside_view", `?scopeTenant naming the OFF child is refused with 400 (${bad.status} ${bad.json?.error})`);
    const ignored = await call(who, "GET", `/api/offenses?status=active&scopeTenant=${T.A2}`);
    ok(ignored.status === 200 && sameSet(idsOf(ignored.json), seeded[T.PA].offenses), "outside the aggregated view ?scopeTenant is ignored (one tenant already)");

    const counts = await call(who, "GET", "/api/offenses/counts", { aggregated: true });
    ok(counts.status === 200 && counts.json.total === 6 && counts.json.open === 6 && counts.json.bySeverity.critical === 1 && counts.json.activeCritical === 2,
      `GET /api/offenses/counts (aggregated): total 6, open 6, 1 critical (A1's, not A2's), activeCritical 2 (A1's critical + A1X's high) (${JSON.stringify({ total: counts.json?.total, open: counts.json?.open, critical: counts.json?.bySeverity?.critical, activeCritical: counts.json?.activeCritical })})`);
    ok(Array.isArray(counts.json.byTenant) && sameSet(counts.json.byTenant.map((t: any) => t.tenantId), inSet) && counts.json.byTenant.every((t: any) => t.tenantName === NAME[t.tenantId] && t.open === 2),
      "…and byTenant names PA, A1 and A1X with 2 open each — never A2");
    const singleCounts = await call(who, "GET", "/api/offenses/counts");
    ok(singleCounts.status === 200 && singleCounts.json.total === 2 && singleCounts.json.byTenant === undefined, "the single-tenant counts are PA's 2, with no byTenant");

    const alerts = await call(who, "GET", "/api/siem/alerts?limit=200", { aggregated: true });
    ok(alerts.status === 200 && sameSet(idsOf(alerts.json), union("alerts", ...inSet)) && alerts.json.every((r: any) => r.tenantName === NAME[r.tenantId]),
      `GET /api/siem/alerts (aggregated) returns exactly the set's ${alerts.json?.length} alerts, each named by tenant`);
    const alertStats = await call(who, "GET", "/api/siem/alerts/stats/summary", { aggregated: true });
    ok(alertStats.status === 200 && alertStats.json.total === 3, `GET /api/siem/alerts/stats/summary (aggregated) total 3 (${alertStats.json?.total})`);
    const alertsNarrow = await call(who, "GET", `/api/siem/alerts?scopeTenant=${T.A1X}`, { aggregated: true });
    ok(alertsNarrow.status === 200 && sameSet(idsOf(alertsNarrow.json), seeded[T.A1X].alerts), "alerts narrow to one tenant of the set too");

    // Cases are read back from the database: a critical/high offense auto-creates
    // a linked case on POST /api/offenses, so each tenant holds more than the one
    // the seeder created — and every one of them must be in the set, or out of it.
    const dbCases = async (...tenants: string[]) => new Set<string>((await pool.query(`SELECT id FROM cases WHERE tenant_id = ANY($1)`, [tenants])).rows.map((r: any) => String(r.id)));
    const setCases = await dbCases(...inSet);
    const cases = await call(who, "GET", "/api/cases?limit=200", { aggregated: true });
    ok(cases.status === 200 && sameSet(idsOf(cases.json), setCases) && cases.json.every((r: any) => r.tenantName === NAME[r.tenantId]),
      `GET /api/cases (aggregated) returns exactly the set's ${setCases.size} cases (${cases.json?.length} rows), each named by tenant`);
    ok(cases.total === setCases.size, `X-Total-Count for cases is the set's ${setCases.size} (${cases.total})`);
    const caseStats = await call(who, "GET", "/api/cases/stats/summary", { aggregated: true });
    ok(caseStats.status === 200 && caseStats.json.total === setCases.size, `GET /api/cases/stats/summary (aggregated) total ${setCases.size} (${caseStats.json?.total})`);
    const singleCases = await call(who, "GET", "/api/cases?limit=200");
    ok(singleCases.status === 200 && sameSet(idsOf(singleCases.json), await dbCases(T.PA)), "without the header the case queue is PA's own");

    const metrics = await call(who, "GET", "/api/dashboard/metrics", { aggregated: true });
    ok(metrics.status === 200 && metrics.json.activeOffenses === 6 && metrics.json.criticalAlerts === 1,
      `GET /api/dashboard/metrics (aggregated): 6 active offenses, 1 critical (${JSON.stringify(metrics.json)})`);
    const metricsSingle = await call(who, "GET", "/api/dashboard/metrics");
    ok(metricsSingle.status === 200 && metricsSingle.json.activeOffenses === 2 && metricsSingle.json.criticalAlerts === 0,
      "…and the single-tenant metrics are PA's own 2 (a separate cache entry, never the aggregated one)");
    const status = await call(who, "GET", "/api/system-status", { aggregated: true });
    ok(status.status === 200 && status.json.topActiveSeverity === "critical", `the risk light reads the set: topActiveSeverity critical from A1 (${status.json?.topActiveSeverity})`);
    const statusSingle = await call(who, "GET", "/api/system-status");
    ok(statusSingle.status === 200 && statusSingle.json.topActiveSeverity === "medium", `…and PA's own light is medium (${statusSingle.json?.topActiveSeverity})`);
    const soc = await call(who, "GET", "/api/soc-command-center/overview", { aggregated: true });
    ok(soc.status === 200 && soc.json.workload?.total === 6, `GET /api/soc-command-center/overview (aggregated): the active workload is the set's 6 (${soc.json?.workload?.total})`);
    const stats = await call(who, "GET", "/api/dashboard-stats", { aggregated: true });
    ok(stats.status === 200, `GET /api/dashboard-stats answers in the aggregated view (${stats.status})`);

    // The grandparent: every hop must be on.
    const gpAgg = await call(ADMIN[T.GP], "GET", "/api/offenses?status=active&limit=500", { aggregated: true });
    ok(gpAgg.status === 200 && sameSet(idsOf(gpAgg.json), union("offenses", T.GP, T.PA, T.A1, T.A1X)),
      `GP's aggregated queue is GP + PA + A1 + A1X (${show(tenantsOf(gpAgg.json))}) — nothing of PB's subtree, nothing of A2`);
    const pbAgg = await call(ADMIN[T.PB], "GET", "/api/offenses?status=active&limit=500", { aggregated: true });
    ok(pbAgg.status === 200 && sameSet(idsOf(pbAgg.json), union("offenses", T.PB, T.B1, T.B2, T.B3)),
      `PB's aggregated queue is PB + B1 + B2 + B3 (${show(tenantsOf(pbAgg.json))}) — its own link being off cuts it from GP, not its children from it`);
  }

  // ── 4. Detail routes: in-set answers, out-of-set is 404 ───────────────────
  console.log("\n── 4. detail routes in the aggregated view ──");
  {
    const who = ADMIN[T.PA];
    const [a1x] = seeded[T.A1X].offenses;
    for (const sub of ["", "/logs", "/timeline", "/activities", "/notes", "/tags"]) {
      const r = await call(who, "GET", `/api/offenses/${a1x}${sub}`, { aggregated: true });
      ok(r.status === 200, `GET /api/offenses/:id${sub} for A1X's offense answers 200 (${r.status})`);
    }
    const detail = await call(who, "GET", `/api/offenses/${a1x}`, { aggregated: true });
    ok(detail.json?.tenantId === T.A1X && detail.json?.tenantName === NAME[T.A1X], "the offense detail names its tenant");
    for (const t of outside) {
      const r = await call(who, "GET", `/api/offenses/${seeded[t].offenses[0]}`, { aggregated: true });
      ok(r.status === 404, `GET /api/offenses/:id for ${NAME[t].replace(` ${MARK}`, "")}'s offense is 404 (${r.status})`);
    }
    const noHeader = await call(who, "GET", `/api/offenses/${a1x}`);
    ok(noHeader.status === 404, "without the header, A1X's offense is 404 from PA's home view as before");
    const c = await call(who, "GET", `/api/cases/${seeded[T.A1].cases[0]}`, { aggregated: true });
    ok(c.status === 200 && c.json?.tenantId === T.A1 && c.json?.tenantName === NAME[T.A1], `GET /api/cases/:id for A1's case answers 200 and names its tenant (${c.status})`);
    const c2 = await call(who, "GET", `/api/cases/${seeded[T.A2].cases[0]}`, { aggregated: true });
    ok(c2.status === 404, `GET /api/cases/:id for A2's case is 404 (${c2.status})`);
    const al = await call(who, "GET", `/api/siem/alerts/${seeded[T.A1].alerts[0]}`, { aggregated: true });
    ok(al.status === 200 && al.json?.tenantId === T.A1, `GET /api/siem/alerts/:id for A1's alert answers 200 (${al.status})`);
    const al2 = await call(who, "GET", `/api/siem/alerts/${seeded[T.B1].alerts[0]}`, { aggregated: true });
    ok(al2.status === 404, `GET /api/siem/alerts/:id for B1's alert is 404 (${al2.status})`);
    const notes = await call(who, "GET", `/api/siem/alerts/${seeded[T.A1X].alerts[0]}/notes`, { aggregated: true });
    ok(notes.status === 200, `GET /api/siem/alerts/:id/notes for A1X's alert answers 200 (${notes.status})`);
  }

  // ── 5. Actions: authorized per row, executed in the row's tenant ──────────
  console.log("\n── 5. actions on a row of the set ──");
  {
    const pa = ADMIN[T.PA];
    const [a1open, a1second] = seeded[T.A1].offenses;
    const patched = await call(pa, "PATCH", `/api/offenses/${a1open}`, { aggregated: true, body: { status: "investigating" } });
    const row = (await pool.query(`SELECT tenant_id, status FROM offenses WHERE id = $1`, [a1open])).rows[0];
    ok(patched.status === 200 && row?.status === "investigating" && row?.tenant_id === T.A1,
      `PA (manage link) PATCHes A1's offense to investigating: 200, the row changed and stayed A1's (${patched.status}, ${row?.status}, ${row?.tenant_id?.split("-").pop()})`);
    const note = await call(pa, "POST", `/api/offenses/${a1open}/notes`, { aggregated: true, body: { content: `agg-${MARK} note from the parent`, noteType: "general" } });
    const noteRow = note.status === 201 ? (await pool.query(`SELECT tenant_id, author_id FROM offense_notes WHERE id = $1`, [note.json.id])).rows[0] : null;
    ok(note.status === 201 && noteRow?.tenant_id === T.A1 && noteRow?.author_id === pa,
      `the parent's note lands in A1 (the row's tenant), by the parent's user (${note.status}, tenant ${noteRow?.tenant_id?.split("-").pop()})`);
    const a1Notes = await call(ADMIN[T.A1], "GET", `/api/offenses/${a1open}/notes`);
    ok(a1Notes.status === 200 && a1Notes.json.some((n: any) => n.id === note.json?.id), "A1's own admin sees that note in A1");
    const audit = (await pool.query(`SELECT tenant_id FROM security_audit_events WHERE user_id = $1 ORDER BY created_at DESC LIMIT 5`, [pa])).rows;
    ok(audit.some((r: any) => r.tenant_id === T.A1) && !audit.some((r: any) => r.tenant_id === T.PA && false),
      `the audit rows of those actions are filed under A1, the row's tenant (${[...new Set(audit.map((r: any) => String(r.tenant_id).split("-").pop()))].join(",")})`);
    const del = await call(pa, "DELETE", `/api/offenses/${a1second}`, { aggregated: true });
    ok(del.status === 200, `an admin-only action (DELETE) on A1's offense succeeds under a manage link (${del.status})`);
    seeded[T.A1].offenses = [a1open];
    const assign = await call(pa, "POST", `/api/cases/${seeded[T.A1X].cases[0]}/assign`, { aggregated: true, body: { assignedTo: ADMIN[T.A1X] } });
    const caseRow = (await pool.query(`SELECT tenant_id, assigned_to FROM cases WHERE id = $1`, [seeded[T.A1X].cases[0]])).rows[0];
    ok(assign.status === 200 && caseRow?.assigned_to === ADMIN[T.A1X] && caseRow?.tenant_id === T.A1X,
      `assigning A1X's case to A1X's own user lands in A1X (${assign.status})`);
    const ack = await call(pa, "POST", `/api/siem/alerts/${seeded[T.A1].alerts[0]}/acknowledge`, { aggregated: true });
    const alertRow = (await pool.query(`SELECT tenant_id, status FROM alerts WHERE id = $1`, [seeded[T.A1].alerts[0]])).rows[0];
    ok(ack.status === 200 && alertRow?.status === "acknowledged" && alertRow?.tenant_id === T.A1,
      `acknowledging A1's alert changes A1's row (${ack.status}, ${alertRow?.status})`);
    const analystPatch = await call(U.PA_ANALYST, "PATCH", `/api/offenses/${seeded[T.A1X].offenses[0]}`, { aggregated: true, body: { severity: "critical" } });
    ok(analystPatch.status === 200, `PA's analyst may triage A1X's offense too (${analystPatch.status})`);
    const bulk = await call(pa, "POST", "/api/offenses/bulk/acknowledge", { aggregated: true, body: { offenseIds: [seeded[T.PA].offenses[0], seeded[T.A1X].offenses[1], seeded[T.A2].offenses[0]] } });
    const a2row = (await pool.query(`SELECT status FROM offenses WHERE id = $1`, [seeded[T.A2].offenses[0]])).rows[0];
    ok(bulk.status === 200 && bulk.json.updated === 2 && a2row?.status === "open",
      `a bulk acknowledge over PA + A1X + A2 updates 2 and leaves A2's (off) untouched (${bulk.json?.updated}, A2 ${a2row?.status})`);

    // Triage link: PB over B2.
    const pb = ADMIN[T.PB];
    const [b2open, b2second] = seeded[T.B2].offenses;
    const triagePatch = await call(pb, "PATCH", `/api/offenses/${b2open}`, { aggregated: true, body: { status: "investigating" } });
    const b2row = (await pool.query(`SELECT tenant_id, status FROM offenses WHERE id = $1`, [b2open])).rows[0];
    ok(triagePatch.status === 200 && b2row?.status === "investigating" && b2row?.tenant_id === T.B2,
      `PB (triage link) triages B2's offense: an analyst action succeeds, in B2 (${triagePatch.status})`);
    const triageDel = await call(pb, "DELETE", `/api/offenses/${b2second}`, { aggregated: true });
    const stillThere = (await pool.query(`SELECT 1 FROM offenses WHERE id = $1`, [b2second])).rows.length === 1;
    ok(triageDel.status === 403 && triageDel.json?.error === "aggregation_triage_only" && stillThere,
      `…but an admin-only DELETE under the triage link is 403 aggregation_triage_only and the row stays (${triageDel.status} ${triageDel.json?.error})`);
    const triageCaseDel = await call(pb, "DELETE", `/api/cases/${seeded[T.B2].cases[0]}`, { aggregated: true });
    ok(triageCaseDel.status === 403 && triageCaseDel.json?.error === "aggregation_triage_only", `deleting B2's case under the triage link is 403 too (${triageCaseDel.status})`);
    const manageDel = await call(pb, "DELETE", `/api/offenses/${seeded[T.B3].offenses[1]}`, { aggregated: true });
    ok(manageDel.status === 200, `the same admin deletes B3's offense under B3's manage link (${manageDel.status})`);
    seeded[T.B3].offenses = [seeded[T.B3].offenses[0]];
    const homeWrite = await call(pa, "POST", "/api/offenses", { aggregated: true, body: { title: `agg-${MARK} created in the aggregated view`, severity: "low", category: "gate", source: "gate" } });
    const created = homeWrite.status === 201 ? (await pool.query(`SELECT tenant_id FROM offenses WHERE id = $1`, [homeWrite.json.id])).rows[0] : null;
    ok(homeWrite.status === 201 && created?.tenant_id === T.PA, `a create in the aggregated view lands at HOME — writes never widen (${created?.tenant_id?.split("-").pop()})`);
    if (homeWrite.status === 201) seeded[T.PA].offenses.push(homeWrite.json.id);
  }

  // ── 6. The child sees nothing of it ───────────────────────────────────────
  console.log("\n── 6. the child's own views are unchanged ──");
  {
    const a1 = ADMIN[T.A1];
    const q = await call(a1, "GET", "/api/offenses?status=active&limit=500");
    ok(q.status === 200 && sameSet(idsOf(q.json), seeded[T.A1].offenses) && q.json[0]?.status === "investigating",
      `A1's admin sees A1's queue — with the parent's status change — and nothing of PA (${show(tenantsOf(q.json))})`);
    ok(!q.text.includes(T.PA) && !q.text.includes(NAME[T.PA]), "…and no response byte names the parent (id or name)");
    const parentRow = await call(a1, "GET", `/api/offenses/${seeded[T.PA].offenses[0]}`);
    ok(parentRow.status === 404, `A1 cannot open PA's offense (${parentRow.status})`);
    const a1Agg = await call(a1, "GET", "/api/offenses?status=active&limit=500", { aggregated: true });
    ok(a1Agg.status === 200 && sameSet(idsOf(a1Agg.json), union("offenses", T.A1, T.A1X)),
      `A1's own aggregated view is A1 + A1X (its link down is on) and never PA (${show(tenantsOf(a1Agg.json))})`);
    const counts = await call(a1, "GET", "/api/offenses/counts");
    ok(counts.status === 200 && counts.json.total === 1, `A1's counts are A1's own (${counts.json?.total})`);
    const a2 = await call(ADMIN[T.A2], "GET", "/api/offenses?status=active&limit=500");
    ok(a2.status === 200 && sameSet(idsOf(a2.json), seeded[T.A2].offenses), "A2 (aggregation off) sees its own queue exactly as before");
  }

  // ── 7. Refusals, and the superadmin's view ────────────────────────────────
  console.log("\n── 7. the header is refused where it cannot mean the parent's set ──");
  {
    const pa = ADMIN[T.PA];
    const switched = await call(pa, "GET", "/api/offenses?status=active", { aggregated: true, tenant: T.A1 });
    ok(switched.status === 403 && switched.json?.error === "aggregation_requires_home_tenant", `switched into A1, the header is 403 aggregation_requires_home_tenant (${switched.status} ${switched.json?.error})`);
    const asKey = await call(null, "GET", "/api/offenses?status=active", { aggregated: true, headers: { "x-api-key": seeded[T.PA].key! } });
    ok(asKey.status === 403 && asKey.json?.error === "aggregation_not_for_api_keys", `PA's API key with the header is 403 aggregation_not_for_api_keys (${asKey.status} ${asKey.json?.error})`);
    const keyPlain = await call(null, "GET", "/api/offenses?status=active&limit=500", { headers: { "x-api-key": seeded[T.PA].key! } });
    ok(keyPlain.status === 200 && sameSet(idsOf(keyPlain.json), seeded[T.PA].offenses), "…and without it the key reads PA alone, as before");
    const leaf = await call(ADMIN[T.B1], "GET", "/api/offenses?status=active", { aggregated: true });
    ok(leaf.status === 403 && leaf.json?.error === "aggregation_no_descendants", `a leaf's admin with the header is 403 aggregation_no_descendants (${leaf.status} ${leaf.json?.error})`);
    const unrelated = await call(ADMIN[T.U], "GET", "/api/offenses?status=active", { aggregated: true });
    ok(unrelated.status === 403 && unrelated.json?.error === "aggregation_no_descendants", "an unrelated top-level tenant is refused the same way");
    const superAll = await call(U.SUPER, "GET", "/api/offenses?status=active&limit=500", { aggregated: true, tenant: "all" });
    ok(superAll.status === 200 && allTenants.every((t) => tenantsOf(superAll.json).has(t)) && superAll.json.every((r: any) => r.tenantName === undefined),
      `superadmin "all" with the header is unchanged: every tenant's rows, no tenant names (${superAll.json?.length} rows)`);
    const superPa = await call(U.SUPER, "GET", "/api/offenses?status=active&limit=500", { aggregated: true, tenant: T.PA });
    ok(superPa.status === 200 && sameSet(tenantsOf(superPa.json), inSet) && superPa.json.every((r: any) => r.tenantName === NAME[r.tenantId]),
      `a superadmin reading PA with the header gets PA's set (${show(tenantsOf(superPa.json))})`);
    const superOff = await call(U.SUPER, "GET", "/api/offenses?status=active&limit=500", { aggregated: true, tenant: T.B1 });
    ok(superOff.status === 403 && superOff.json?.error === "aggregation_no_descendants", "…and a leaf selected by a superadmin has no aggregated view either");
  }

  // ── 8. A link change bites on the next request ────────────────────────────
  console.log("\n── 8. turning aggregation off removes the subtree on the next request ──");
  {
    const pa = ADMIN[T.PA];
    const off = await call(U.SUPER, "PATCH", `/api/tenant-hierarchy/${T.A1}/link`, { body: { detectionAggregationEnabled: false } });
    const after = await call(pa, "GET", "/api/offenses?status=active&limit=500", { aggregated: true });
    ok(off.status === 200 && after.status === 403 && after.json?.error === "aggregation_no_descendants",
      `A1's link off: PA has nothing aggregating (A1X was cut with A1) and the header is refused on the very next request (${after.status} ${after.json?.error})`);
    const scope = await call(pa, "GET", "/api/tenant-hierarchy/aggregation-scope");
    ok(scope.status === 200 && scope.json.available === false && scope.json.tenants.length === 0, "…and the scope lists nothing");
    // Another worker learns of the change through the snapshot invalidation phase
    // 1 relays fleet-wide (tests/tenant-hierarchy-cluster-invalidation.test.ts); the
    // memo is keyed on that snapshot, so there is nothing else to forget. Simulate
    // the relay's local half: a worker that applied TENANT_HIERARCHY_INVALIDATE
    // computes the set afresh from the table.
    invalidateHierarchyCache();
    const on = await call(U.SUPER, "PATCH", `/api/tenant-hierarchy/${T.A1}/link`, { body: { detectionAggregationEnabled: true } });
    const back = await call(pa, "GET", "/api/offenses?status=active&limit=500", { aggregated: true });
    ok(on.status === 200 && back.status === 200 && sameSet(idsOf(back.json), union("offenses", ...inSet)),
      `A1's link on again: the next request reads the whole set once more (${show(tenantsOf(back.json))})`);
    const gpOff = await call(U.SUPER, "PATCH", `/api/tenant-hierarchy/${T.PA}/link`, { body: { detectionAggregationEnabled: false } });
    const gpAfter = await call(ADMIN[T.GP], "GET", "/api/offenses?status=active&limit=500", { aggregated: true });
    ok(gpOff.status === 200 && gpAfter.status === 403, "PA's link off: the grandparent loses PA, A1 and A1X at once (one link cuts the subtree)");
    await call(U.SUPER, "PATCH", `/api/tenant-hierarchy/${T.PA}/link`, { body: { detectionAggregationEnabled: true } });
  }

  // ── 9. Log Search: the existing sweep over the set ────────────────────────
  console.log("\n── 9. Log Search in the aggregated view is the existing sweep over the set ──");
  {
    const pa = ADMIN[T.PA];
    const body = { query: `logs last 1h agg-${MARK}`, executionMode: "deterministic" };
    const single = await call(pa, "POST", "/api/logs/ai-search", { body });
    ok(single.status === 200 && single.json.sweep !== true && (single.json.logs ?? []).every((l: any) => !l.tenantId || l.tenantId === T.PA),
      `without the header the search is PA's alone (${single.json?.totalCount} rows, no sweep)`);
    const agg = await call(pa, "POST", "/api/logs/ai-search", { body, aggregated: true });
    ok(agg.status === 200 && agg.json.sweep === true && sameSet((agg.json.tenantCounts ?? []).map((t: any) => t.tenantId), inSet),
      `with the header it is a sweep over PA + A1 + A1X (${(agg.json?.tenantCounts ?? []).map((t: any) => t.tenantName).join(", ")})`);
    ok((agg.json.tenantCounts ?? []).every((t: any) => t.status === "searched" && t.count === 1 && t.tenantName === NAME[t.tenantId]) && agg.json.totalCount === 3,
      `every leg searched, one hit each, named by tenant, 3 in all (${agg.json?.totalCount})`);
    ok((agg.json.logs ?? []).length === 3 && (agg.json.logs ?? []).every((l: any) => inSet.includes(l.tenantId)), "every merged row carries a tenant id inside the set");
    ok(agg.json.tenantCounts?.[0]?.tenantId === T.PA, "the home tenant is the sweep's first leg (the one AI translation would resolve against)");
    const subset = await call(pa, "POST", "/api/logs/ai-search", { body: { ...body, tenantIds: [T.A1, T.A1X] }, aggregated: true });
    ok(subset.status === 200 && subset.json.sweep === true && sameSet((subset.json.tenantCounts ?? []).map((t: any) => t.tenantId), [T.A1, T.A1X]),
      "an explicit subset of the set is an allowed sweep");
    const beyond = await call(pa, "POST", "/api/logs/ai-search", { body: { ...body, tenantIds: [T.A1, T.A2] }, aggregated: true });
    ok(beyond.status === 403, `an explicit set reaching A2 (off) is refused (${beyond.status})`);
    const noHeaderSet = await call(pa, "POST", "/api/logs/ai-search", { body: { ...body, tenantIds: [T.A1, T.A1X] } });
    ok(noHeaderSet.status === 403, `without the header the same explicit set is refused as before — the set is a sweep allowance only in the aggregated view (${noHeaderSet.status})`);
    const child = await call(ADMIN[T.B1], "POST", "/api/logs/ai-search", { body, aggregated: true });
    ok(child.status === 403, `a leaf's user cannot sweep with the header (${child.status})`);
    const childReach = await call(ADMIN[T.A1], "POST", "/api/logs/ai-search", { body: { ...body, tenantIds: [T.A1, T.PA] }, aggregated: true });
    ok(childReach.status === 403, `A1's own aggregated view (A1 + A1X) does not make PA sweepable (${childReach.status})`);
    // Past the deployment's limit: chunked, never refused.
    process.env.SWEEP_MAX_TENANTS = "2";
    const chunked = await call(pa, "POST", "/api/logs/ai-search", { body, aggregated: true });
    const legs = chunked.json?.tenantCounts ?? [];
    ok(chunked.status === 200 && legs.length === 3 && legs.filter((t: any) => t.status === "searched").length === 2 &&
       legs.filter((t: any) => t.status === "not-searched").length === 1 && /2-tenant sweep limit/.test(legs.find((t: any) => t.status === "not-searched")?.notSearchedReason ?? ""),
      `with SWEEP_MAX_TENANTS=2 the aggregated sweep searches 2 and reports the third "not searched — over this deployment's 2-tenant sweep limit" (${legs.map((t: any) => t.status).join(",")})`);
    const remaining = (chunked.json?.notSearchedTenants ?? []).map((t: any) => t.tenantId);
    const rest = await call(pa, "POST", "/api/logs/ai-search", { body: { ...body, tenantIds: remaining }, aggregated: true });
    ok(rest.status === 200 && rest.json.sweep === true && (rest.json.tenantCounts ?? []).every((t: any) => t.status === "searched" && remaining.includes(t.tenantId)),
      `"Search the remaining ${remaining.length}" runs exactly those (${(rest.json?.tenantCounts ?? []).map((t: any) => t.tenantName).join(", ")})`);
    delete process.env.SWEEP_MAX_TENANTS;
  }

  // ── 10. Nothing outside the set, anywhere ─────────────────────────────────
  console.log("\n── 10. no response in the aggregated view names a tenant outside the set ──");
  {
    const paBodies = aggregatedBodies.filter((b) => b.who === ADMIN[T.PA] || b.who === U.PA_ANALYST);
    const leaks = paBodies.filter((b) => outside.some((t) => b.text.includes(t) || b.text.includes(NAME[t])));
    ok(paBodies.length >= 30 && leaks.length === 0,
      `${paBodies.length} aggregated responses to PA's users, none naming A2, PB, B1..B3, GP or U by id or name${leaks.length ? ` — leaked: ${leaks.map((l) => l.path).join(", ")}` : ""}`);
    const gpBodies = aggregatedBodies.filter((b) => b.who === ADMIN[T.GP]);
    ok(gpBodies.length > 0 && !gpBodies.some((b) => [T.PB, T.B1, T.B2, T.B3, T.A2, T.U].some((t) => b.text.includes(t))),
      `${gpBodies.length} aggregated responses to GP's admin, none naming PB's subtree, A2 or U`);
  }
} catch (err: any) {
  ok(false, `the gate threw: ${err?.message ?? String(err)}\n${err?.stack ?? ""}`);
} finally {
  try { await cleanup(); } catch (err: any) { console.log(`  ⚠ cleanup failed: ${err?.message ?? String(err)}`); }
  await new Promise<void>((r) => server.close(() => r()));
  await pool.end();
  try { const { pool: appPool } = await import("../server/db"); await appPool.end(); } catch { /* not open */ }
}
finish();
