/** ExSIEM — release regression test. */
/**
 * A superadmin's all-tenant log list is assembled from an index, not from a
 * sort of the whole table — and it is the same page.
 *
 * GET /api/siem/logs with no tenant in scope took 17 seconds on 720,000 rows
 * (2026-12-26): every index that carries the timestamp leads with tenant_id,
 * so "newest 50 of everything" had nothing to walk. server/lib/allTenantLogPage.ts
 * takes each tenant's newest rows through the tenant index and merges them.
 *
 *   1. the page it returns is the page the full sort returns — first page, later
 *      pages, with a filter, across rows that share a timestamp;
 *   2. its plan reads no table sequentially;
 *   3. the route uses it exactly when no tenant is in scope.
 *
 *   npx tsx tests/the-all-tenant-log-page-walks-an-index.test.ts
 */
import { randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import { requireLiveDb } from "./_require-live-db";

process.env.DATABASE_URL ||= "postgresql://unused:unused@127.0.0.1:1/unused";
const live = process.env.DATABASE_URL !== "postgresql://unused:unused@127.0.0.1:1/unused";

let passed = 0, failed = 0;
const ok = (c: unknown, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; console.log(`  ✗ ${m}`); } };

const { allTenantLogPageIds, inPageOrder } = await import("../server/lib/allTenantLogPage");

console.log("\n1. rows come back in the page's order");
{
  const rows = [{ id: "c" }, { id: "a" }, { id: "b" }];
  ok(inPageOrder(rows, ["a", "b", "c"]).map((r) => r.id).join("") === "abc", "fetched rows are put back in the order of the page's ids");
  ok(rows.map((r) => r.id).join("") === "cab", "without changing the array it was given");
}

console.log("\n2. the route");
{
  const src = readFileSync(new URL("../server/routes/productionSiem.ts", import.meta.url), "utf8");
  const at = src.indexOf('router.get("/logs"');
  const body = src.slice(at, at + 6000);
  ok(/const logs = !scopeTenant \? await allTenantLogPage\(where, limit, offset\) : await db\.select\(\)\.from\(securityLogs\)/.test(body),
    "GET /api/siem/logs pages through allTenantLogPage when no tenant is in scope, and keeps the plain ordered query when one is");
}

console.log("\n3. against the database");
if (live && requireLiveDb("the-all-tenant-log-page-walks-an-index")) {
  const pg = (await import("pg")).default;
  const { db } = await import("../server/db");
  const { sql, eq } = await import("drizzle-orm");
  const { securityLogs } = await import("../shared/schema");
  const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL, max: 2 });
  const S = randomUUID().slice(0, 8);
  const tenants = [`pg-a-${S}`, `pg-b-${S}`, `pg-c-${S}`];
  const marker = `allpage-${S}`;
  const ids = async (q: any) => { const r: any = await db.execute(q); return ((r.rows ?? r) as any[]).map((x) => String(x.id)); };
  try {
    for (const t of tenants) await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3)`, [t, t, `p-${S}@example.test`]);
    // 300 rows per tenant, far in the future so they are the newest rows of the
    // whole table; three rows share each timestamp, across tenants and within one.
    for (const [n, t] of tenants.entries()) {
      await pool.query(
        `INSERT INTO security_logs (id, tenant_id, timestamp, source, level, category, message)
         SELECT gen_random_uuid(), $1, timestamp '2031-01-01T00:00:00Z' + ((i / 3) * interval '1 second') + ($2::int * interval '0 seconds'),
                'h' || (i % 4), CASE WHEN i % 5 = 0 THEN 'warn' ELSE 'info' END, $3, 'row ' || i
         FROM generate_series(1, 300) AS i`, [t, n, marker]);
    }
    const reference = async (cond: string, limit: number, offset: number) =>
      (await pool.query(`SELECT id FROM security_logs WHERE ${cond} ORDER BY timestamp DESC, id DESC LIMIT ${limit} OFFSET ${offset}`)).rows.map((r: any) => String(r.id));

    const mine = eq(securityLogs.category, marker);
    for (const [limit, offset] of [[25, 0], [25, 25], [40, 200], [50, 880]] as const) {
      const got = await ids(allTenantLogPageIds(mine, limit, offset));
      const want = await reference(`category = '${marker}'`, limit, offset);
      ok(got.join() === want.join() && want.length > 0, `limit ${limit} offset ${offset} is the page a full sort returns  [${got.length} rows]`);
    }
    const warn = sql`${securityLogs.category} = ${marker} AND ${securityLogs.level} = 'warn'`;
    ok((await ids(allTenantLogPageIds(warn, 30, 30))).join() === (await reference(`category = '${marker}' AND level = 'warn'`, 30, 30)).join(), "a filter is applied inside each tenant's probe");
    const past = await ids(allTenantLogPageIds(mine, 50, 900));
    ok(past.length === 0, "a page past the end is empty");
    const newest = await ids(allTenantLogPageIds(undefined, 30, 0));
    ok(newest.join() === (await reference("true", 30, 0)).join(), "with no filter it is the newest rows of the whole table");

    const plan: any = await db.execute(sql`EXPLAIN ${allTenantLogPageIds(undefined, 50, 0)}`);
    const text = ((plan.rows ?? plan) as any[]).map((r) => Object.values(r)[0]).join("\n");
    ok(!/Seq Scan on security_logs/.test(text), "its plan reads security_logs through an index, never sequentially");
    ok(/idx_security_logs_tenant_ts|Index (Only )?Scan/.test(text), "…the tenant/timestamp index");
    const { allTenantLogPage } = await import("../server/lib/allTenantLogPage");
    const rows = await allTenantLogPage(mine, 25, 25);
    ok(rows.map((r: any) => String(r.id)).join() === (await reference(`category = '${marker}'`, 25, 25)).join() && rows[0].tenantId?.startsWith("pg-") && rows[0].message?.startsWith("row "),
      "allTenantLogPage returns those rows whole, in the same order");
  } finally {
    for (const t of tenants) {
      await pool.query(`DELETE FROM security_logs WHERE tenant_id = $1`, [t]).catch(() => {});
      await pool.query(`DELETE FROM tenants WHERE id = $1`, [t]).catch(() => {});
    }
    await pool.end();
  }
} else {
  requireLiveDb("the-all-tenant-log-page-walks-an-index");
}

console.log(`\n${failed === 0 ? "✅" : "❌"} the-all-tenant-log-page-walks-an-index: ${passed} passed, ${failed} failed`);
process.exit(failed === 0 ? 0 : 1);
