/** ExSIEM — release regression test. */
/**
 * A closed / false_positive offense cannot be edited by re-sending its status.
 *
 * PATCH /api/offenses/:id refused edits to a terminal offense only when the
 * body had NO `status`, and the status machine allows closed → closed. So
 * `{status:"closed", severity:"high", title, assignedTo}` on a closed offense
 * rewrote every field — and the "escalation" to high made
 * autoCreateCaseForOffense open a case for an incident that was already
 * closed. A same-status false_positive re-send also wiped its resolvedAt.
 *
 * Over HTTP against the real routes and a real database:
 *   1. a same-status PATCH that changes anything is refused, nothing written, no case
 *   2. a same-status PATCH that changes nothing (a full-object save as it stands) is a 200 no-op
 *   3. false_positive → false_positive keeps resolvedAt
 *   4. a transition out of a terminal state is still refused; a live offense still closes with edits
 *
 * Shown to fail: with the old guard (`status === undefined` only) section 1
 * writes the new title/severity/assignee and a case appears, and section 3
 * clears resolvedAt.
 *
 * Run: DATABASE_URL=… npx tsx tests/a-closed-offense-stays-closed.test.ts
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

const pool = new pg.Pool({ connectionString: DATABASE_URL, max: 8 });
const S = randomUUID().slice(0, 8);
const tenant = randomUUID();
const ada = randomUUID(), bob = randomUUID();
const closed = randomUUID(), fp = randomUUID(), live = randomUUID();
const RESOLVED_AT = new Date("2026-11-20T10:30:00Z");

async function main() {
  const app = express();
  app.use(express.json());
  app.use((req: any, _res, next) => {
    req.session = { nativeUserId: ada, loginAt: Date.now(), destroy: (cb?: any) => cb && cb(), save: (cb?: any) => cb && cb() };
    next();
  });
  const { registerRoutes } = await import("../server/routes");
  const { ensureCaseTables, registerCaseRoutes } = await import("../server/caseRoutes");
  await ensureCaseTables();
  await registerRoutes(app as any);
  registerCaseRoutes(app as any);
  const server = app.listen(0, "127.0.0.1");
  await new Promise<void>((r) => server.once("listening", () => r()));
  const base = `http://127.0.0.1:${(server.address() as any).port}`;
  const patch = async (id: string, body: unknown) => {
    const res = await fetch(`${base}/api/offenses/${id}`, { method: "PATCH", headers: { "content-type": "application/json", "x-requested-with": "XMLHttpRequest" }, body: JSON.stringify(body) });
    const text = await res.text();
    let json: any; try { json = JSON.parse(text); } catch { json = text; }
    return { status: res.status, json };
  };
  const row = async (id: string) => (await pool.query(`SELECT title, severity, status, assigned_to, resolved_at FROM offenses WHERE id = $1`, [id])).rows[0];
  const cases = async (id: string) => Number((await pool.query(`SELECT count(*)::int AS n FROM cases WHERE offense_id = $1`, [id])).rows[0].n);

  try {
    await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3)`, [tenant, `frozen-${S}`, `f-${S}@example.test`]);
    await pool.query(`INSERT INTO users (id, email, first_name, last_name, tenant_id, role) VALUES ($1,$2,'Ada','L',$4,'analyst'), ($3,$5,'Bob','B',$4,'analyst')`,
      [ada, `ada-${S}@example.test`, bob, tenant, `bob-${S}@example.test`]);
    await pool.query(
      `INSERT INTO offenses (id, tenant_id, title, description, severity, status, category, source, risk_score, resolved_at)
       VALUES ($1,$4,'Closed beaconing','d','medium','closed','malware','edr',40,$5),
              ($2,$4,'Benign scanner','d','low','false_positive','reconnaissance','ids',10,$5),
              ($3,$4,'Live phishing','d','medium','open','phishing','mail',50,NULL)`,
      [closed, fp, live, tenant, RESOLVED_AT]);

    console.log("\n=== 1. a same-status re-send that changes anything is refused ===");
    {
      const r = await patch(closed, { status: "closed", severity: "high", title: "Rewritten after close", assignedTo: bob });
      ok(r.status === 400, `PATCH {status:"closed", severity, title, assignedTo} on a closed offense → 400  [got ${r.status} ${JSON.stringify(r.json)}]`);
      const o = await row(closed);
      ok(o.title === "Closed beaconing" && o.severity === "medium" && o.assigned_to === null, `…nothing was written  [${o.title} / ${o.severity} / ${o.assigned_to}]`);
      ok((await cases(closed)) === 0, "…and no case was opened for the closed offense");
      const one = await patch(closed, { status: "closed", assignedTo: bob });
      ok(one.status === 400 && (await row(closed)).assigned_to === null, `a lone assignee change riding a same-status PATCH is refused too  [${one.status}]`);
    }

    console.log("\n=== 2. a same-status re-send that changes nothing is a no-op ===");
    {
      const r = await patch(closed, { status: "closed", title: "Closed beaconing", severity: "medium", riskScore: 40 });
      ok(r.status === 200 && r.json?.status === "closed", `the record re-sent as it stands → 200  [got ${r.status}]`);
      const o = await row(closed);
      ok(new Date(o.resolved_at).getTime() === RESOLVED_AT.getTime(), "…resolvedAt untouched");
      ok((await cases(closed)) === 0, "…no case");
    }

    console.log("\n=== 3. false_positive → false_positive keeps resolvedAt ===");
    {
      const r = await patch(fp, { status: "false_positive" });
      ok(r.status === 200, `→ 200  [got ${r.status}]`);
      const o = await row(fp);
      ok(o.resolved_at && new Date(o.resolved_at).getTime() === RESOLVED_AT.getTime(), `…resolvedAt kept  [${o.resolved_at}]`);
    }

    console.log("\n=== 4. the state machine is otherwise unchanged ===");
    {
      const r = await patch(closed, { status: "open" });
      ok(r.status === 400 && /cannot be transitioned/.test(JSON.stringify(r.json)), `closed → open is still refused  [${r.status}]`);
      const s = await patch(closed, { severity: "high" });
      ok(s.status === 400 && /cannot be modified/.test(JSON.stringify(s.json)), `a statusless edit is still refused  [${s.status}]`);
      const l = await patch(live, { status: "closed", title: "Live phishing — contained", assignedTo: bob });
      const o = await row(live);
      ok(l.status === 200 && o.status === "closed" && o.title === "Live phishing — contained" && o.assigned_to === bob, `a live offense closes with its edits in one PATCH  [${l.status} ${o.status}]`);
    }
  } finally {
    server.close();
    await purgeTenant(pool, tenant);
    await pool.end();
  }
  console.log(`\n${failed ? "❌" : "✅"} a-closed-offense-stays-closed: ${passed} passed, ${failed} failed`);
  process.exit(failed ? 1 : 0);
}

main().catch(async (e) => {
  console.error(e);
  try { await purgeTenant(pool, tenant); } catch { /* best effort */ }
  process.exit(1);
});
