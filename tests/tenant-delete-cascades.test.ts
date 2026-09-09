/**
 * A tenant must be deletable once it has data.
 *
 * 26 foreign keys to tenants(id) were created with the default NO ACTION, so
 * `DELETE FROM tenants` raised a foreign-key violation as soon as the tenant
 * owned one agent, user, report, metric or playbook. Every other tenant-owned
 * table already cascaded — these were simply missed, and nothing caught it
 * because the check needs a live database. Found by deleting a probe tenant
 * that owned a single system_metrics row; it also broke the test-harness
 * cleanup path, which is how it first surfaced.
 *
 * Run: npx tsx tests/tenant-delete-cascades.test.ts   (live half needs DATABASE_URL)
 */
import { readFileSync } from "fs";
import { resolve } from "path";

let passed = 0, failed = 0;
const ok = (c: boolean, msg: string) => { if (c) { passed++; console.log(`  ✅ ${msg}`); } else { failed++; console.log(`  ❌ ${msg}`); } };
const read = (p: string) => readFileSync(resolve(process.cwd(), p), "utf8");

async function main() {
  console.log("\n── the schema declares the cascade ──");
  {
    const schema = read("shared/schema.ts");
    const plain = (schema.match(/tenantId: varchar\("tenant_id"\)\.references\(\(\) => tenants\.id\)(?!,\s*\{)/g) ?? []).length;
    ok(plain === 0,
      plain === 0
        ? "no tenant reference is left without an onDelete rule"
        : `${plain} tenant reference(s) still default to NO ACTION, which blocks DELETE FROM tenants`);
    ok(/tenant_id VARCHAR REFERENCES tenants\(id\) ON DELETE CASCADE/.test(read("server/caseRoutes.ts")) &&
       !/tenant_id VARCHAR REFERENCES tenants\(id\),/.test(read("server/caseRoutes.ts")),
      "…and the boot-created case tables cascade too");
  }

  console.log("\n── a migration converts existing databases ──");
  {
    const mig = read("migrations/0024_tenant_fk_cascade.sql");
    ok(/confdeltype = 'a'/.test(mig), "it finds constraints that are still NO ACTION rather than hard-coding a list");
    ok(/ON DELETE CASCADE/.test(mig) && /DROP CONSTRAINT/.test(mig), "…and re-adds each one with ON DELETE CASCADE");
    ok(/array_length\(c\.conkey, 1\) = 1/.test(mig), "…single-column keys only, so a composite FK is never rewritten blind");
  }

  console.log("\n── live: none left, and a delete actually cascades ──");
  if (!process.env.DATABASE_URL) {
    console.log("  (skipped — no DATABASE_URL)");
  } else {
    const { db } = await import("../server/db");
    const { sql } = await import("drizzle-orm");
    const left: any = await db.execute(sql`
      SELECT count(*)::int AS n FROM pg_constraint c
      WHERE c.contype = 'f' AND c.confrelid = 'tenants'::regclass AND c.confdeltype = 'a'`);
    const n = Number((left.rows ?? left)[0]?.n ?? -1);
    ok(n === 0, `no NO ACTION foreign key to tenants remains in the database (found ${n})`);

    const t = `t-gate-${Date.now()}`;
    await db.execute(sql`INSERT INTO tenants (id, name, contact_email) VALUES (${t}, 'cascade gate', 'g@e.test')`);
    await db.execute(sql`INSERT INTO system_metrics (id, tenant_id, threats_detected, logs_processed, security_insights, critical_alerts, average_threat_score) VALUES (${t + "-m"}, ${t}, 0, 0, 0, 0, 0)`);
    await db.execute(sql`INSERT INTO users (id, email, tenant_id, role) VALUES (${t + "-u"}, ${t + "@e.test"}, ${t}, 'analyst')`);
    let deleteFailed: string | null = null;
    try { await db.execute(sql`DELETE FROM tenants WHERE id = ${t}`); }
    catch (e: any) { deleteFailed = e?.message ?? String(e); }
    ok(deleteFailed === null, `a tenant that owns rows can be deleted${deleteFailed ? ` — got ${deleteFailed}` : ""}`);
    const orphans: any = await db.execute(sql`
      SELECT (SELECT count(*) FROM system_metrics WHERE tenant_id = ${t})
           + (SELECT count(*) FROM users WHERE tenant_id = ${t}) AS n`);
    ok(Number((orphans.rows ?? orphans)[0]?.n ?? -1) === 0, "…and its rows go with it rather than being orphaned");
    // Leave nothing behind if the delete did not take.
    await db.execute(sql`DELETE FROM system_metrics WHERE tenant_id = ${t}`);
    await db.execute(sql`DELETE FROM users WHERE tenant_id = ${t}`);
    await db.execute(sql`DELETE FROM tenants WHERE id = ${t}`);
  }

  console.log(`\nTenant delete cascades: ${passed} passed, ${failed} failed`);
  process.exit(failed ? 1 : 0);
}
main().catch((e) => { console.error(e); process.exit(1); });
