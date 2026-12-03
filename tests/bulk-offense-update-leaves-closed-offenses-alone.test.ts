/** ExSIEM — release regression test. */
/**
 * POST /api/offenses/bulk/update (server/routes/socOperations.ts) never writes
 * to a closed or false_positive offense.
 *
 * Its terminal-state guard applied only when the body carried `status`, so a
 * bulk Assign or severity change — the offense list's bulk bar sends exactly
 * that — over a selection that included closed offenses re-owned and
 * re-graded them; and a re-sent "closed" let severity and assignee ride along,
 * the same hole PATCH /api/offenses/:id had (tests/a-closed-offense-stays-closed.test.ts).
 *
 * Over HTTP against the real route: assign over [closed, open] changes the
 * open one only and reports 1; severity, same-status + severity, and a reopen
 * on the closed one change nothing.
 *
 * Shown to fail: with the old guard the closed offense takes the assignee and
 * the severity, and `updated` reads 2.
 *
 * Run: DATABASE_URL=… npx tsx tests/bulk-offense-update-leaves-closed-offenses-alone.test.ts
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
const tenant = randomUUID();
const ada = randomUUID(), bob = randomUUID();
const closed = randomUUID(), fp = randomUUID(), open = randomUUID();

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
  const bulk = async (body: unknown) => {
    const res = await fetch(`http://127.0.0.1:${port}/api/offenses/bulk/update`, { method: "POST", headers: { "content-type": "application/json", "x-requested-with": "XMLHttpRequest" }, body: JSON.stringify(body) });
    const text = await res.text();
    let json: any; try { json = JSON.parse(text); } catch { json = { raw: text }; }
    return { status: res.status, json };
  };
  const row = async (id: string) => (await pool.query(`SELECT status, severity, assigned_to FROM offenses WHERE id = $1`, [id])).rows[0];

  try {
    await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3)`, [tenant, `bulk-frozen-${S}`, `bf-${S}@example.test`]);
    await pool.query(`INSERT INTO users (id, email, first_name, last_name, tenant_id, role) VALUES ($1,$2,'Ada','L',$4,'analyst'), ($3,$5,'Bob','B',$4,'analyst')`,
      [ada, `ada-${S}@example.test`, bob, tenant, `bob-${S}@example.test`]);
    await pool.query(
      `INSERT INTO offenses (id, tenant_id, title, description, severity, status, category, source, risk_score)
       VALUES ($1,$4,'Closed one','d','medium','closed','malware','edr',40),
              ($2,$4,'False positive one','d','low','false_positive','reconnaissance','ids',10),
              ($3,$4,'Open one','d','medium','open','phishing','mail',50)`,
      [closed, fp, open, tenant]);

    console.log("\n=== 1. bulk assign over a selection with closed offenses in it ===");
    {
      const r = await bulk({ offenseIds: [closed, fp, open], assignedTo: bob });
      ok(r.status === 200 && r.json?.updated === 1, `→ 200, updated 1  [${r.status} ${JSON.stringify(r.json?.updated)}]`);
      ok((await row(open)).assigned_to === bob, "the open offense is assigned");
      ok((await row(closed)).assigned_to === null && (await row(fp)).assigned_to === null, "…the closed and false-positive ones are not");
    }
    console.log("\n=== 2. nothing else reaches a closed offense either ===");
    {
      await bulk({ offenseIds: [closed], severity: "critical" });
      ok((await row(closed)).severity === "medium", "a severity change is not applied");
      await bulk({ offenseIds: [closed], status: "closed", severity: "high", assignedTo: bob });
      const c = await row(closed);
      ok(c.severity === "medium" && c.assigned_to === null, `a re-sent "closed" carries nothing with it  [${c.severity} / ${c.assigned_to}]`);
      await bulk({ offenseIds: [closed, fp], status: "open" });
      ok((await row(closed)).status === "closed" && (await row(fp)).status === "false_positive", "and neither is reopened");
    }
  } finally {
    server.close();
    try { await purgeTenant(pool, tenant); } catch { /* best effort */ }
    await pool.end();
  }
  console.log(`\n${failed ? "❌" : "✅"} bulk-offense-update-leaves-closed-offenses-alone: ${passed} passed, ${failed} failed`);
  process.exit(failed ? 1 : 0);
}

main().catch(async (e) => {
  console.error(e);
  try { await purgeTenant(pool, tenant); } catch { /* best effort */ }
  process.exit(1);
});
