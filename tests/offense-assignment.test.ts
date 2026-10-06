/**
 * An offense can be given an owner from the page you are reading it on.
 *
 * WHAT THIS REPRODUCES. offense-detail.tsx had an "Assign" button. It opened a
 * toast:
 *
 *     "This offense is unassigned. Open the Offenses list to assign an analyst
 *      to take ownership."
 *
 * The Offenses list has no assign control either. Nothing in the client — not
 * the list, not the detail page, not a bulk action — ever wrote
 * offenses.assigned_to. The advice was false and the button was theatre.
 *
 * AND THE SERVER HALF WAS COMPLETE THE WHOLE TIME. PATCH /api/offenses/:id
 * takes a user id OR an email, resolves the email to an id, and refuses a user
 * outside the caller's tenant — that last check exists because
 * offenses.assigned_to is a bare users.id FK with no tenant component, so
 * without it an analyst could hand an offense to another tenant's user and
 * corrupt attribution. The handler's own comment reads "The UI sends email
 * today". No UI sent anything.
 *
 * THE COST WAS NOT ONLY A DEAD BUTTON. soc-command-center.tsx charts analyst
 * workload by bucketing open offenses on that column, so the strip read
 * "Unassigned 100%" on every install by construction — and had an offense ever
 * been assigned (by an API client, say), the bar would have been labelled with
 * the raw users.id, because the page never resolved it to a name.
 *
 * HOW IT IS CHECKED. Sections 1-5 drive the REAL registered route over HTTP
 * against a real database — express + a stand-in session + registerRoutes, the
 * same harness as tests/tenant-patch-honest-result.test.ts — and read the row
 * back with SQL, so a 200 that wrote nothing cannot pass. Section 6 pins the
 * two client behaviours that made the capability reachable and legible.
 *
 * Run: DATABASE_URL=… npx tsx tests/offense-assignment.test.ts
 *
 * #StumpIndustriesLLC;)
 */
import express from "express";
import { randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import pg from "pg";
import { stripComments } from "./_strip-comments";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");

const DATABASE_URL = process.env.DATABASE_URL;
if (!DATABASE_URL) {
  console.error("DATABASE_URL must be set — this gate drives the real route against a real database.");
  process.exit(1);
}

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

const pool = new pg.Pool({ connectionString: DATABASE_URL });

/** The session the next request is made under. */
let SESSION: Record<string, any> | null = null;

const S = randomUUID().slice(0, 8);
const tenantA = randomUUID();
const tenantB = randomUUID();
const analystA = randomUUID();   // the caller
const mateA = randomUUID();      // a colleague in the same tenant
const strangerB = randomUUID();  // another tenant's user
const offenseId = randomUUID();

async function cleanup() {
  try {
    await pool.query(`DELETE FROM offenses WHERE tenant_id IN ($1,$2)`, [tenantA, tenantB]);
    await pool.query(`DELETE FROM users WHERE tenant_id IN ($1,$2)`, [tenantA, tenantB]);
    await pool.query(`DELETE FROM tenants WHERE id IN ($1,$2)`, [tenantA, tenantB]);
  } catch { /* best effort */ }
}

async function main() {
  const app = express();
  app.use(express.json());
  app.use((req: any, _res, next) => {
    req.session = { ...(SESSION ?? {}), destroy: (cb?: any) => cb && cb(), save: (cb?: any) => cb && cb() };
    next();
  });
  const { registerRoutes } = await import("../server/routes");
  await registerRoutes(app as any);
  const server = app.listen(0);
  await new Promise<void>((r) => server.once("listening", () => r()));
  const port = (server.address() as any).port;

  try {
    await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3), ($4,$5,$6)`,
      [tenantA, `assign-A-${S}`, `a-${S}@example.test`, tenantB, `assign-B-${S}`, `b-${S}@example.test`]);
    await pool.query(
      `INSERT INTO users (id, email, first_name, last_name, tenant_id, role)
       VALUES ($1,$2,'Ada','Lovelace',$3,'analyst'),
              ($4,$5,'Grace','Hopper',$3,'analyst'),
              ($6,$7,'Other','Tenant',$8,'analyst')`,
      [analystA, `ada-${S}@example.test`, tenantA,
       mateA, `grace-${S}@example.test`,
       strangerB, `stranger-${S}@example.test`, tenantB]);
    await pool.query(
      `INSERT INTO offenses (id, tenant_id, title, description, severity, status, category, source, risk_score)
       VALUES ($1,$2,'Nightly noise','d','high','open','authentication','sshd',70)`,
      [offenseId, tenantA]);

    const as = (userId: string) => { SESSION = { nativeUserId: userId, loginAt: Date.now() }; };
    async function patch(body: unknown) {
      const res = await fetch(`http://127.0.0.1:${port}/api/offenses/${offenseId}`, {
        method: "PATCH",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(body),
      });
      const text = await res.text();
      let parsed: any; try { parsed = JSON.parse(text); } catch { parsed = { raw: text }; }
      return { status: res.status, body: parsed };
    }
    const ownerOf = async () =>
      (await pool.query(`SELECT assigned_to FROM offenses WHERE id = $1`, [offenseId])).rows[0]?.assigned_to ?? null;

    as(analystA);

    console.log("\n=== 1. an analyst can take an offense, and the row really changes ===");
    {
      const before = await ownerOf();
      const r = await patch({ assignedTo: analystA });
      ok(r.status === 200, `PATCH /api/offenses/:id with a user id is accepted  [${r.status}]`);
      ok(before === null && (await ownerOf()) === analystA,
        `…and the stored owner IS that user, not a 200 over an unchanged row  [${(await ownerOf())?.slice(0, 8)}…]`);
    }

    console.log("\n=== 2. …or hand it to a colleague, by id or by the email the route documents ===");
    {
      await patch({ assignedTo: mateA });
      ok((await ownerOf()) === mateA, "a second assignment replaces the first");
      const r = await patch({ assignedTo: `ada-${S}@example.test` });
      ok(r.status === 200 && (await ownerOf()) === analystA,
        `an EMAIL is resolved to that user's id  [${r.status}]`);
      const missing = await patch({ assignedTo: `nobody-${S}@example.test` });
      ok(missing.status === 400 && (await ownerOf()) === analystA,
        `an email with no user behind it is refused, and the owner is untouched  [${missing.status}]`);
    }

    console.log("\n=== 3. it cannot be handed to another tenant's user ===");
    {
      const byId = await patch({ assignedTo: strangerB });
      ok(byId.status === 400, `a raw cross-tenant user id is refused  [${byId.status}]`);
      ok((await ownerOf()) === analystA, "…and the offense keeps the owner it had");
      const byEmail = await patch({ assignedTo: `stranger-${S}@example.test` });
      ok(byEmail.status === 400 && (await ownerOf()) === analystA,
        `…and so is the same user reached by EMAIL, which is the path the picker uses  [${byEmail.status}]`);
      ok(/not in this tenant/i.test(JSON.stringify(byEmail.body)),
        `…with a reason that names the problem  [${JSON.stringify(byEmail.body).slice(0, 60)}]`);
    }

    console.log("\n=== 4. and it can be put back in the pool ===");
    {
      const r = await patch({ assignedTo: "" });
      ok(r.status === 200 && (await ownerOf()) === null,
        `the empty string the control sends for "Unassigned" clears the column  [${r.status}]`);
    }

    console.log("\n=== 5. the workload bucket the SOC page charts is the column this writes ===");
    {
      await patch({ assignedTo: analystA });
      const r = await pool.query(
        `SELECT count(*)::int AS n FROM offenses
          WHERE tenant_id = $1 AND assigned_to = $2 AND status IN ('open','investigating')`,
        [tenantA, analystA]);
      ok(r.rows[0].n === 1,
        `an assigned open offense counts toward that analyst  [${r.rows[0].n}]`);
      const soc = stripComments(read("client/src/pages/soc-command-center.tsx"));
      // The bucketing moved to the server (GROUP BY assigned_to over the active queue,
      // server/routes/socCommandCenter.ts); the page maps a null assignee to "__unassigned__".
      const socRoute = stripComments(read("server/routes/socCommandCenter.ts"));
      ok(/GROUP BY assigned_to/.test(socRoute) && /\[e\.assignedTo \?\? "__unassigned__", e\.count\]/.test(soc),
        "…and the strip buckets on exactly that field (server-side, over the whole active queue), so the two cannot drift");
    }

    console.log("\n=== 6. the capability is reachable, and legible when it is used ===");
    {
      const od = stripComments(read("client/src/pages/offense-detail.tsx"));
      ok(/data-testid="select-assign-offense"/.test(od),
        "the offense page carries an assignee control, not a button that explains where one isn't");
      ok(!/Offenses list to assign/.test(od),
        "…and no longer sends the analyst to a page that cannot assign either");
      ok(/apiJson\(`\/api\/offenses\/\$\{id\}`, "PATCH", \{ assignedTo \}\)/.test(od),
        "…and it writes through the route that carries the tenant check");
      ok(/onValueChange=\{\(v\) => assign\.mutate\(v === "unassigned" \? "" : v\)\}/.test(od),
        "…with the Radix sentinel mapped back to the route's own unassign spelling");

      // Nobody should ever read a users.id where a name belongs. Both places
      // that display an owner resolve it.
      ok(/Assigned: <span className="text-muted-foreground">\{userLabel\(offense\.assignedTo\)\}/.test(od),
        "the offense header prints the analyst's NAME, not the raw users.id it stores");
      const soc = stripComments(read("client/src/pages/soc-command-center.tsx"));
      ok(/analyst === "__unassigned__" \? "Unassigned" : analystName\(analyst\)/.test(soc),
        "…and so does the workload bar");
      ok(/queryKey: \["\/api\/users\/assignable"\]/.test(od) && /queryKey: \["\/api\/users\/assignable"\]/.test(soc),
        "…both from /api/users/assignable, the least-privilege directory an analyst may read (/api/users is admin-only)");

      // Ground truth, not a spelling: the path the page PATCHes is a route the
      // server actually serves.
      const inventory: string[] = JSON.parse(read("tests/fixtures/route-inventory.json")).lines;
      ok(inventory.some((l) => /^\d+ PATCH \/api\/offenses\/:id /.test(l)),
        "and PATCH /api/offenses/:id is in the live route table");
    }
  } finally {
    await cleanup();
    server.close();
    await pool.end();
  }

  console.log(`\n${failed === 0 ? "✅" : "❌"} offense-assignment: ${passed} passed, ${failed} failed`);
  if (failures.length) for (const f of failures) console.log(`   - ${f}`);
  process.exit(failed > 0 ? 1 : 0);
}

main().catch(async (e) => {
  console.error(e);
  await cleanup();
  process.exit(1);
});
