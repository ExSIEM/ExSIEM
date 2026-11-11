/** ExSIEM — release regression test. */
/**
 * Row-level security: with EXSIEM_ROW_SECURITY=enforce, a query made for a
 * tenant-scoped request sees only that request's tenants — even when the query
 * forgot its tenant predicate.
 *
 * Tenant isolation here is a WHERE clause each route must remember. This gate
 * exercises the layer underneath, against a real PostgreSQL, through the real
 * pool and the real isolation middleware:
 *
 *   - a scoped query with NO tenant predicate returns its own tenant's rows
 *     only, and cannot write, change or delete another tenant's;
 *   - an unscoped query (ingest, engines) runs as the owner, sees everything,
 *     and never inherits a previous request's confinement from the pool;
 *   - the scope follows the request through enforceTenantIsolation;
 *   - every tenant table carries the policy.
 *
 * What this gate does NOT show: that every route still returns what it should
 * with enforcement on. That is a survey of the whole route suite, and its
 * findings so far are in docs/ROW_SECURITY.md.
 *
 * Run: DATABASE_URL=… npx tsx tests/row-security-live.test.ts
 */
import { requireLiveDb } from "./_require-live-db";
if (!requireLiveDb("row-level security")) process.exit(0);
// Must be set before server/db.ts is imported: the pools are confined at import.
process.env.EXSIEM_ROW_SECURITY = "enforce";

import { sql } from "drizzle-orm";
import { purgeTenantVia } from "./_tenant-cleanup";

const { db, pool, copyPool, ddlPool } = await import("../server/db");
const rs = await import("../server/rowSecurity");
const ctx = await import("../server/lib/rowSecurityContext");

let passed = 0;
const failures: string[] = [];
function check(name: string, ok: boolean, detail = "") {
  if (ok) { passed++; console.log(`  ✓ ${name}`); }
  else { failures.push(name); console.log(`  ✗ ${name}${detail ? `\n      ${detail}` : ""}`); }
}
const rows = (r: any): any[] => r?.rows ?? r ?? [];
const exec = async (text: string) => { await db.execute(sql.raw(text)); };
const q = async (s: any) => rows(await db.execute(s));
/** Run inside a scope. The query must be AWAITED inside: a query builder is lazy. */
const as = <T>(ids: string[] | null, fn: () => Promise<T>) => ctx.runWithRowScope(ids, async () => await fn());

const tag = `rls${process.pid}${Date.now().toString(36)}`;
const A = `test-${tag}-a`, B = `test-${tag}-b`, C = `test-${tag}-c`, D = `test-${tag}-d`;
const wasInstalled = (await rs.rowSecurityStatus()).protectedTables.length > 0;

try {
  console.log("\n── installed on every tenant table ──");
  let report: Awaited<ReturnType<typeof rs.installRowSecurity>>;
  try {
    report = await rs.installRowSecurity();
  } catch (e: any) {
    if (!(e instanceof rs.RowSecurityInstallError)) throw e;
    // The database account may not create the confined role and nobody has
    // made it. CI's lane creates it (see unwired-gates in ci.yml), so there
    // this is a broken job; locally it is a run that verified nothing.
    const inCi = process.env.CI === "true" || process.env.GITHUB_ACTIONS === "true";
    console.log(`\n${inCi ? "  ✗ FAIL" : "⚠️  NOT VERIFIED"}: row security could not be installed on this database.\n${e.message}\n`);
    process.exit(inCi ? 1 : 0);
  }
  check("the confined role exists", report.role);
  const missing = report.unprotected.filter((u) => !(u.table in rs.ROW_SECURITY_EXEMPT));
  check(`every tenant table carries the policy (${report.protectedTables.length}), or is exempt with a stated reason (${report.unprotected.length - missing.length})`,
    report.protectedTables.length > 100 && missing.length === 0, missing.map((u) => `${u.table}: ${u.reason}`).join("; "));
  check("an exempt table carries no policy, and nothing is both", Object.keys(rs.ROW_SECURITY_EXEMPT).every((t) => !report.protectedTables.includes(t)));
  check("the exemptions are few and each says why", Object.keys(rs.ROW_SECURITY_EXEMPT).length <= 3 && Object.values(rs.ROW_SECURITY_EXEMPT).every((r) => r.length > 20));
  check("…including events, alerts and rules", ["security_logs", "alerts", "correlation_rules", "offenses", "users"].every((t) => report.protectedTables.includes(t)));
  const again = await rs.installRowSecurity();
  check("installing again is a no-op", again.protectedTables.length === report.protectedTables.length && again.unprotected.length === report.unprotected.length);
  const forced = await q(sql`SELECT count(*)::int AS n FROM pg_class WHERE relnamespace = 'public'::regnamespace AND relforcerowsecurity`);
  check("the owner is not confined (no FORCE) — ingest and COPY keep working", forced[0].n === 0);

  for (const [t, label] of [[A, "alpha"], [B, "beta"]]) {
    await db.execute(sql`INSERT INTO tenants (id, name, contact_email) VALUES (${t}, ${"Probe " + label}, ${label + "@example.invalid"})`);
    await db.execute(sql`INSERT INTO correlation_rules (id, tenant_id, name, rule_type, conditions) VALUES (${t + "-r1"}, ${t}, ${"Rule of " + label}, 'single', '{}'::jsonb)`);
    await db.execute(sql`INSERT INTO security_logs (tenant_id, message, source, level, category) VALUES (${t}, ${"event of " + label + " " + tag}, 'probe', 'info', 'probe')`);
  }
  const mine = sql`id IN (${A + "-r1"}, ${B + "-r1"})`;

  console.log("\n── a scoped query that forgot its WHERE ──");
  {
    const seen = await as([A], () => q(sql`SELECT tenant_id, current_user AS u FROM correlation_rules WHERE ${mine}`));
    check("sees its own tenant's rule and not the other's", seen.length === 1 && seen[0].tenant_id === A, JSON.stringify(seen));
    check("runs as the confined role", seen[0]?.u === ctx.SCOPED_ROLE);
    const logs = await as([A], () => q(sql`SELECT tenant_id FROM security_logs WHERE message LIKE ${"%" + tag}`));
    check("the same holds for events", logs.length === 1 && logs[0].tenant_id === A, JSON.stringify(logs));
    const total = await as([A], () => q(sql`SELECT count(*)::int AS n, count(DISTINCT tenant_id)::int AS t FROM correlation_rules`));
    check("a bare count(*) counts one tenant", total[0].t === 1, JSON.stringify(total));

    let refused = "";
    try { await as([A], () => q(sql`INSERT INTO correlation_rules (id, tenant_id, name, rule_type, conditions) VALUES (${A + "-x"}, ${B}, 'planted', 'single', '{}'::jsonb)`)); } catch (e: any) { refused = String(e?.cause?.message ?? e?.message); }
    check("cannot insert a row for another tenant", /row-level security/.test(refused), refused);
    await as([A], () => q(sql`UPDATE correlation_rules SET name = 'overwritten' WHERE id = ${B + "-r1"}`));
    await as([A], () => q(sql`DELETE FROM correlation_rules WHERE id = ${B + "-r1"}`));
    const other = await q(sql`SELECT name FROM correlation_rules WHERE id = ${B + "-r1"}`);
    check("cannot change or delete another tenant's row", other.length === 1 && other[0].name === "Rule of beta", JSON.stringify(other));
    let moved = "";
    try { await as([A], () => q(sql`UPDATE correlation_rules SET tenant_id = ${B} WHERE id = ${A + "-r1"}`)); } catch (e: any) { moved = String(e?.cause?.message ?? e?.message); }
    check("cannot hand its own row to another tenant", /row-level security/.test(moved), moved);
    await as([A], () => q(sql`INSERT INTO correlation_rules (id, tenant_id, name, rule_type, conditions) VALUES (${A + "-r2"}, ${A}, 'own', 'single', '{}'::jsonb)`));
    check("can write its own", (await q(sql`SELECT 1 FROM correlation_rules WHERE id = ${A + "-r2"}`)).length === 1);
  }

  console.log("\n── scopes ──");
  {
    const both = await as([A, B], () => q(sql`SELECT tenant_id FROM correlation_rules WHERE ${mine} ORDER BY 1`));
    check("a scope of two tenants (a parent over a child) sees both", both.length === 2);
    const none = await as(["no-such-tenant"], () => q(sql`SELECT 1 FROM correlation_rules WHERE ${mine}`));
    check("an unknown tenant sees nothing", none.length === 0);
    const empty = await as([], () => q(sql`SELECT 1 FROM correlation_rules WHERE ${mine}`));
    check("an empty scope sees nothing — it is not 'unconfined'", empty.length === 0);
    const hostile = await as([`${A},${B}`], () => q(sql`SELECT 1 FROM correlation_rules WHERE ${mine}`));
    check("a tenant id that would smuggle a second one into the scope sees nothing", hostile.length === 0);
    const all = await as(null, () => q(sql`SELECT current_user AS u, count(*)::int AS n FROM correlation_rules WHERE ${mine}`));
    check("no scope (the all-tenants view, engines) is the owner and sees both", all[0].n === 2 && all[0].u !== ctx.SCOPED_ROLE);
  }

  console.log("\n── the pool is never left confined ──");
  {
    try { await as([A], () => q(sql`SELECT * FROM no_such_table_${sql.raw(tag)}`)); } catch { /* the point is what happens to the connection */ }
    await Promise.all(Array.from({ length: 12 }, () => as([A], () => q(sql`SELECT pg_sleep(0.01)`))));
    const states = await Promise.all(Array.from({ length: 40 }, () => q(sql`SELECT current_user AS u, coalesce(current_setting('exsiem.tenant_scope', true), '') AS s`)));
    check("after scoped queries — one of them failing — every pooled connection is the owner again with no scope",
      states.every((r) => r[0].u !== ctx.SCOPED_ROLE && r[0].s === ""), JSON.stringify(states.find((r) => r[0].u === ctx.SCOPED_ROLE || r[0].s !== "")));
    const tx = await as([A], () => db.transaction(async (t: any) => rows(await t.execute(sql`SELECT tenant_id, current_user AS u FROM correlation_rules WHERE ${mine}`))));
    check("a transaction is confined too", tx.length === 1 && tx[0].tenant_id === A && tx[0].u === ctx.SCOPED_ROLE, JSON.stringify(tx));
    let rolled = false;
    try { await as([A], () => db.transaction(async (t: any) => { await t.execute(sql`SELECT 1`); throw new Error("abort"); })); } catch { rolled = true; }
    const after = await Promise.all(Array.from({ length: 40 }, () => q(sql`SELECT current_user AS u, coalesce(current_setting('exsiem.tenant_scope', true), '') AS s`)));
    check("…and a rolled-back one leaves no confined connection behind", rolled && after.every((r) => r[0].u !== ctx.SCOPED_ROLE && r[0].s === ""));
    check("no connection had to be destroyed to get there", ctx.rowSecurityStats().destroyed === 0, JSON.stringify(ctx.rowSecurityStats()));
    await as([A], () => q(sql`CREATE TABLE IF NOT EXISTS correlation_rules (id text)`));
    check("a module creating its table mid-request still can (schema statements run as the owner)", ctx.rowSecurityStats().schemaPassthrough >= 1);
    check("the copy and schema pools are not confined at all", !(copyPool as any).__exsiemRowSecurity && !(ddlPool as any).__exsiemRowSecurity && (pool as any).__exsiemRowSecurity === true);
  }

  console.log("\n── through the real isolation middleware ──");
  {
    const { enforceTenantIsolation } = await import("../server/security");
    const call = (user: any, headers: Record<string, string> = {}) => new Promise<{ status: number | null; seen: any[] }>((resolve) => {
      const req: any = { user, headers, query: {}, body: {}, method: "GET", path: "/api/probe", ip: "127.0.0.1", get: () => undefined, authMethod: "session" };
      const res: any = { statusCode: 200, status(c: number) { this.statusCode = c; return this; }, json() { resolve({ status: this.statusCode, seen: [] }); return this; }, setHeader() {}, set() { return this; }, getHeader() { return undefined; }, on() {}, once() {} };
      void enforceTenantIsolation(req, res, (async () => {
        // The handler: a query with no tenant predicate at all.
        const seen = await q(sql`SELECT tenant_id FROM correlation_rules WHERE ${mine} ORDER BY 1`);
        resolve({ status: null, seen });
      }) as any);
    });
    const analyst = await call({ id: "u1", role: "analyst", tenantId: A, claims: { sub: "u1" } });
    check("an analyst of tenant alpha, in a handler with no WHERE, gets alpha's row only", analyst.status === null && analyst.seen.length === 1 && analyst.seen[0].tenant_id === A, JSON.stringify(analyst));
    const superAll = await call({ id: "s1", role: "superadmin", tenantId: A, claims: { sub: "s1" } }, { "x-selected-tenant": "all" });
    check("a superadmin in the all-tenants view is not confined", superAll.seen.length === 2, JSON.stringify(superAll));
    const superOne = await call({ id: "s1", role: "superadmin", tenantId: A, claims: { sub: "s1" } }, { "x-selected-tenant": B });
    check("a superadmin with tenant beta selected is confined to beta", superOne.seen.length === 1 && superOne.seen[0].tenant_id === B, JSON.stringify(superOne));
    const outside = await q(sql`SELECT count(*)::int AS n FROM correlation_rules WHERE ${mine}`);
    check("code running outside any request is unaffected afterwards", outside[0].n === 2);
  }

  console.log("\n── the tenant hierarchy, and a cross-tenant sweep ──");
  {
    const { enforceTenantIsolation } = await import("../server/security");
    const { setTenantParent, invalidateHierarchyCache } = await import("../server/tenantHierarchy");
    const { runSweepLegs } = await import("../server/lib/sweepRunner");
    await db.execute(sql`INSERT INTO tenants (id, name, contact_email) VALUES (${C}, 'Probe child', 'child@example.invalid')`);
    await db.execute(sql`INSERT INTO correlation_rules (id, tenant_id, name, rule_type, conditions) VALUES (${C + "-r1"}, ${C}, 'Rule of child', 'single', '{}'::jsonb)`);
    await db.execute(sql`INSERT INTO tenants (id, name, contact_email) VALUES (${D}, 'Probe sibling', 'sibling@example.invalid')`);
    await db.execute(sql`INSERT INTO correlation_rules (id, tenant_id, name, rule_type, conditions) VALUES (${D + "-r1"}, ${D}, 'Rule of sibling', 'single', '{}'::jsonb)`);
    await setTenantParent(C, A, {}, null);          // alpha is the parent of two customers, C and D; beta is unrelated
    await setTenantParent(D, A, {}, null);
    invalidateHierarchyCache();
    const three = sql`id IN (${A + "-r1"}, ${B + "-r1"}, ${C + "-r1"}, ${D + "-r1"})`;
    const seenBy = (tenantId: string) => new Promise<string[]>((resolve) => {
      const req: any = { user: { id: "u", role: "analyst", tenantId, claims: { sub: "u" } }, headers: {}, query: {}, body: {}, method: "GET", path: "/api/probe", ip: "127.0.0.1", get: () => undefined, authMethod: "session" };
      const res: any = { statusCode: 200, status(c: number) { this.statusCode = c; return this; }, json() { resolve(["refused"]); return this; }, setHeader() {}, set() { return this; }, getHeader() { return undefined; }, on() {}, once() {} };
      void enforceTenantIsolation(req, res, (async () => resolve((await q(sql`SELECT tenant_id FROM correlation_rules WHERE ${three} ORDER BY 1`)).map((r) => r.tenant_id))) as any);
    });
    const child = await seenBy(C), parent = await seenBy(A), stranger = await seenBy(B);
    check("a child sees its own rows and its parent's (inherited content lives under the parent's id)", child.length === 2 && child.includes(C) && child.includes(A), child.join(","));
    check("a parent sees its own rows and its children's", parent.length === 3 && parent.includes(A) && parent.includes(C) && parent.includes(D), parent.join(","));
    check("two customers of the same parent do not see each other", !child.includes(D) && !(await seenBy(D)).includes(C), child.join(","));
    check("an unrelated tenant sees neither", stranger.length === 1 && stranger[0] === B, stranger.join(","));
    check("…and neither the parent nor the child sees the unrelated tenant", !child.includes(B) && !parent.includes(B));

    // A sweep the application authorised, run from a request scoped to alpha:
    // each leg must read ITS tenant, not the request's.
    const sweep = await as([A], () => runSweepLegs([{ id: A }, { id: B }, { id: C }],
      async () => (await q(sql`SELECT tenant_id FROM correlation_rules WHERE ${three}`)).map((r) => r.tenant_id as string),
      { concurrency: 3, timeBudgetMs: 20_000, graceMs: 5_000 }));
    check("every leg of a cross-tenant sweep reads exactly its own tenant",
      sweep.legs.length === 3 && sweep.legs.every((l) => l.status !== "not-searched" && Array.isArray(l.result) && l.result.length === 1 && l.result[0] === l.tenant.id),
      JSON.stringify(sweep.legs.map((l) => [l.tenant.id.slice(-2), l.status, l.result])));
  }

  console.log("\n── off means off ──");
  {
    check("the setting is 'enforce' or it is off — nothing else switches it on",
      ctx.rowSecurityMode({ EXSIEM_ROW_SECURITY: "enforce" }) === "enforce" && ctx.rowSecurityMode({}) === "off" && ctx.rowSecurityMode({ EXSIEM_ROW_SECURITY: "true" }) === "off");
  }
} finally {
  for (const t of [C, D, A, B]) { try { await purgeTenantVia(exec, t); } catch (e: any) { console.log(`  (cleanup of ${t}: ${e?.message})`); } }
  // Leave the database as it was found.
  if (!wasInstalled) { try { await rs.uninstallRowSecurity(); } catch (e: any) { console.log(`  (uninstall: ${e?.message})`); } }
}

console.log(`\n${"─".repeat(60)}`);
if (failures.length === 0) { console.log(`✓ row security live: ${passed} assertions passed`); process.exit(0); }
console.log(`✗ ${failures.length} failed: ${failures.join("; ")}`);
process.exit(1);
