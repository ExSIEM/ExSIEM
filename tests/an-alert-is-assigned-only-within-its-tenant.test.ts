/** ExSIEM — release regression test. */
/**
 * PATCH /api/siem/alerts/:id assigns an alert only to a user of the alert's
 * own tenant.
 *
 * alerts.assigned_to is a bare users.id. The route validated `assignedTo` as a
 * UUID and wrote it — any user of any tenant — while offense assignment
 * (routes.ts) and case assignment (caseRoutes.ts) both refuse a user outside
 * the record's tenant. A tenant's alert could be "owned" by an outsider, which
 * corrupts attribution and the assignee-scoped views.
 *
 * Over HTTP against the real route: another tenant's user → 400, row
 * untouched; an unknown UUID → 400; a user of the tenant → 200, stored.
 *
 * Shown to fail: without the check the first two PATCHes answer 200 and write
 * the foreign id.
 *
 * Run: DATABASE_URL=… npx tsx tests/an-alert-is-assigned-only-within-its-tenant.test.ts
 */
import express from "express";
import { randomUUID } from "node:crypto";
import pg from "pg";
import { purgeTenant } from "./_tenant-cleanup";

const DATABASE_URL = process.env.DATABASE_URL;
if (!DATABASE_URL) { console.error("DATABASE_URL must be set — this gate drives the real route."); process.exit(1); }

let passed = 0, failed = 0;
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); } else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const pool = new pg.Pool({ connectionString: DATABASE_URL });
const S = randomUUID().slice(0, 8);
const tenantA = randomUUID(), tenantB = randomUUID();
const ada = randomUUID(), grace = randomUUID(), outsider = randomUUID();
const alertId = randomUUID();

async function main() {
  const app = express();
  app.use(express.json());
  app.use((req: any, _res, next) => {
    req.session = { nativeUserId: ada, loginAt: Date.now(), destroy: (cb?: any) => cb && cb(), save: (cb?: any) => cb && cb() };
    next();
  });
  const { registerRoutes } = await import("../server/routes");
  await registerRoutes(app as any);
  const server = app.listen(0, "127.0.0.1");
  await new Promise<void>((r) => server.once("listening", () => r()));
  const port = (server.address() as any).port;
  const patch = async (body: unknown) => {
    const res = await fetch(`http://127.0.0.1:${port}/api/siem/alerts/${alertId}`, { method: "PATCH", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
    const text = await res.text();
    let json: any; try { json = JSON.parse(text); } catch { json = { raw: text }; }
    return { status: res.status, json };
  };
  const assignee = async () => (await pool.query(`SELECT assigned_to FROM alerts WHERE id = $1`, [alertId])).rows[0]?.assigned_to ?? null;

  try {
    await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3), ($4,$5,$6)`,
      [tenantA, `assign-A-${S}`, `a-${S}@example.test`, tenantB, `assign-B-${S}`, `b-${S}@example.test`]);
    await pool.query(
      `INSERT INTO users (id, email, first_name, last_name, tenant_id, role)
       VALUES ($1,$2,'Ada','L',$3,'analyst'), ($4,$5,'Grace','H',$3,'analyst'), ($6,$7,'Else','Where',$8,'analyst')`,
      [ada, `ada-${S}@example.test`, tenantA, grace, `grace-${S}@example.test`, outsider, `else-${S}@example.test`, tenantB]);
    await pool.query(`INSERT INTO alerts (id, tenant_id, title, description, severity, category, status) VALUES ($1,$2,'Beacon','d','high','intrusion','new')`, [alertId, tenantA]);

    console.log("\n=== 1. another tenant's user is refused ===");
    {
      const r = await patch({ assignedTo: outsider });
      ok(r.status === 400 && /not in this tenant/.test(String(r.json?.error)), `→ 400  [${r.status} ${JSON.stringify(r.json).slice(0, 90)}]`);
      ok((await assignee()) === null, "…and the alert stays unassigned");
    }
    console.log("\n=== 2. a UUID that is no user is refused ===");
    {
      const r = await patch({ assignedTo: randomUUID(), status: "investigating" });
      ok(r.status === 400, `→ 400  [${r.status}]`);
      const st = (await pool.query(`SELECT status FROM alerts WHERE id = $1`, [alertId])).rows[0].status;
      ok((await assignee()) === null && st === "new", `…nothing else in the request was written either  [${st}]`);
    }
    console.log("\n=== 3. a user of the tenant is assigned ===");
    {
      const r = await patch({ assignedTo: grace });
      ok(r.status === 200 && (await assignee()) === grace, `→ 200, stored  [${r.status}]`);
    }
  } finally {
    server.close();
    for (const t of [tenantA, tenantB]) { try { await purgeTenant(pool, t); } catch { /* best effort */ } }
    await pool.end();
  }
  console.log(`\n${failed ? "❌" : "✅"} an-alert-is-assigned-only-within-its-tenant: ${passed} passed, ${failed} failed`);
  process.exit(failed ? 1 : 0);
}

main().catch(async (e) => {
  console.error(e);
  for (const t of [tenantA, tenantB]) { try { await purgeTenant(pool, t); } catch { /* best effort */ } }
  process.exit(1);
});
