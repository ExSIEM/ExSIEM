/** ExSIEM — release regression test. */
/**
 * POST /api/offenses/bulk/update with a closing status answers 200 with what it did.
 *
 * The route echoed its `updates` object as `changes`, and for a resolve/close
 * that object holds resolvedAt as a drizzle SQL expression (COALESCE per row).
 * res.json could not serialise it ("Converting circular structure to JSON"),
 * so every bulk close or resolve through this route — the SOC automation API
 * at /api/v1, /api and /api/soc — wrote its rows and then answered 500 "Bulk
 * update failed": a caller that retried, or reported failure, was wrong both ways.
 *
 * Over HTTP: bulk close of two active offenses → 200, updated 2, both closed
 * with resolvedAt set.
 *
 * Shown to fail: echoing `updates` again answers 500 while the rows are closed.
 *
 * Run: DATABASE_URL=… npx tsx tests/bulk-offense-close-answers-what-it-did.test.ts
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
const ada = randomUUID();
const a = randomUUID(), b = randomUUID(), c = randomUUID();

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
  const row = async (id: string) => (await pool.query(`SELECT status, resolved_at FROM offenses WHERE id = $1`, [id])).rows[0];

  try {
    await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3)`, [tenant, `bulk-close-${S}`, `bc-${S}@example.test`]);
    await pool.query(`INSERT INTO users (id, email, first_name, last_name, tenant_id, role) VALUES ($1,$2,'Ada','L',$3,'analyst')`, [ada, `ada-${S}@example.test`, tenant]);
    await pool.query(
      `INSERT INTO offenses (id, tenant_id, title, description, severity, status, category, source, risk_score)
       VALUES ($1,$4,'One','d','medium','open','malware','edr',40), ($2,$4,'Two','d','low','investigating','malware','edr',20), ($3,$4,'Three','d','low','open','malware','edr',20)`,
      [a, b, c, tenant]);

    console.log("\n=== bulk close ===");
    {
      const r = await bulk({ offenseIds: [a, b], status: "closed" });
      ok(r.status === 200 && r.json?.updated === 2, `→ 200, updated 2  [${r.status} ${JSON.stringify(r.json).slice(0, 100)}]`);
      ok(r.json?.changes?.status === "closed", "…and `changes` says what was written");
      const ra = await row(a), rb = await row(b);
      ok(ra.status === "closed" && rb.status === "closed" && ra.resolved_at && rb.resolved_at, "both are closed with a resolution time");
    }
  } finally {
    server.close();
    try { await purgeTenant(pool, tenant); } catch { /* best effort */ }
    await pool.end();
  }
  console.log(`\n${failed ? "❌" : "✅"} bulk-offense-close-answers-what-it-did: ${passed} passed, ${failed} failed`);
  process.exit(failed ? 1 : 0);
}

main().catch(async (e) => {
  console.error(e);
  try { await purgeTenant(pool, tenant); } catch { /* best effort */ }
  process.exit(1);
});
