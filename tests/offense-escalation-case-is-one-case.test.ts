/**
 * An escalated offense has exactly one case, and "Create Case" on an offense
 * that already has one opens it instead of forking a second.
 *
 * WHAT THIS REPRODUCES. Escalating an offense to high/critical makes PATCH
 * /api/offenses/:id auto-create a linked case — fire-and-forget, so the
 * response could return before the case existed. The offense page's header
 * button decides "Open Case" vs "Create Case" from a lookup
 * (/api/cases?offenseId=) that the severity mutation never refreshed
 * (TanStack matches keys element-wise; ["/api/offenses"] does not touch
 * [`/api/cases`, …]) and whose default stale window is five minutes. So the
 * button kept offering "Create Case", and POST /api/cases inserted
 * unconditionally: one click, two cases for one offense. The same mutations
 * also never refreshed "/api/offenses/counts" or "/api/offenses?limit=50", so
 * an offense closed on its page stayed listed as open on Home and in the
 * queue's tiles.
 *
 * WHAT IT IS NOW. The PATCH awaits the auto-create; POST /api/cases with an
 * offenseId that already has an ACTIVE case (the case list's own definition:
 * not resolved/closed) answers 200 with that case and existing:true, under
 * the same per-(tenant, offense) advisory lock the auto-create takes; the
 * page refreshes the linked-case lookup on severity change and every offense
 * view on status/assign/severity change, and opens the existing case with a
 * toast saying so.
 *
 * HOW IT IS CHECKED. Over HTTP against the real routes on a real database:
 * escalate → exactly one case visible immediately; create → the same case,
 * 200, existing:true, still one row; close it → create makes a second (a
 * closed case does not stop new work); six concurrent creates on a fresh
 * offense → one 201, five existing, one row. Source pins hold the await, the
 * lock + predicate, and the client's invalidations.
 *
 * Run: DATABASE_URL=… npx tsx tests/offense-escalation-case-is-one-case.test.ts
 *
 * #StumpIndustriesLLC;)
 */
import express from "express";
import { randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import pg from "pg";
import { purgeTenant, tenantResidue } from "./_tenant-cleanup";
import { stripCommentsUnlessProse } from "./_strip-comments";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => stripCommentsUnlessProse(p, readFileSync(join(ROOT, p), "utf8"));

const DATABASE_URL = process.env.DATABASE_URL;
if (!DATABASE_URL) {
  console.error("DATABASE_URL must be set — this gate drives the real routes against a real database.");
  process.exit(1);
}

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

const pool = new pg.Pool({ connectionString: DATABASE_URL, max: 8 });
const S = randomUUID().slice(0, 8);
const tenantA = randomUUID();
const ada = randomUUID();
const escalated = randomUUID();
const fresh = randomUUID();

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

  const call = async (method: string, path: string, body?: unknown) => {
    const res = await fetch(`${base}${path}`, {
      method, headers: { "content-type": "application/json", "x-requested-with": "XMLHttpRequest" },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    const text = await res.text();
    let json: any; try { json = JSON.parse(text); } catch { json = text; }
    return { status: res.status, json };
  };
  const casesFor = async (offenseId: string) => Number((await pool.query(`SELECT count(*)::int AS n FROM cases WHERE offense_id = $1 AND tenant_id = $2`, [offenseId, tenantA])).rows[0].n);

  try {
    await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3)`, [tenantA, `onecase-A-${S}`, `a-${S}@example.test`]);
    await pool.query(`INSERT INTO users (id, email, first_name, last_name, tenant_id, role) VALUES ($1,$2,'Ada','Lovelace',$3,'analyst')`, [ada, `ada-${S}@example.test`, tenantA]);
    await pool.query(
      `INSERT INTO offenses (id, tenant_id, title, description, severity, status, category, source, risk_score)
       VALUES ($1,$2,'Beaconing from finance','d','medium','open','malware','edr',55), ($3,$2,'Fresh offense, no case','d','low','open','misc','syslog',20)`,
      [escalated, tenantA, fresh]);

    console.log("\n=== 1. escalating to high creates the case BEFORE the PATCH answers ===");
    {
      const r = await call("PATCH", `/api/offenses/${escalated}`, { severity: "high" });
      ok(r.status === 200 && r.json?.severity === "high", `PATCH severity high → 200  [got ${r.status} ${JSON.stringify(r.json?.severity)}]`);
      // No wait: the page refreshes its lookup on this response, so the case must already be there.
      const g = await call("GET", `/api/cases?offenseId=${escalated}&limit=1`);
      ok(g.status === 200 && Array.isArray(g.json) && g.json.length === 1, `the linked-case lookup finds the case immediately  [got ${g.status}, ${Array.isArray(g.json) ? g.json.length : "?"} rows]`);
      ok((await casesFor(escalated)) === 1, "…and there is exactly one case for the offense");
    }

    let firstCaseId = "";
    console.log("\n=== 2. 'Create Case' on an offense that already has an active case opens that case ===");
    {
      firstCaseId = (await pool.query(`SELECT id FROM cases WHERE offense_id = $1`, [escalated])).rows[0].id;
      const r = await call("POST", `/api/cases`, { title: "Beaconing from finance", description: `Created from offense ${escalated}`, severity: "high", priority: "high", offenseId: escalated });
      ok(r.status === 200, `POST /api/cases with that offenseId answers 200, not 201  [got ${r.status}]`);
      ok(r.json?.existing === true, "…flagged existing:true so the client can say so");
      ok(r.json?.id === firstCaseId, "…and it IS the existing case, the one the page navigates to");
      ok((await casesFor(escalated)) === 1, "…and no second case was inserted");
    }

    console.log("\n=== 3. a closed case does not stop new work: create then makes a second case ===");
    {
      await pool.query(`UPDATE cases SET status = 'closed', closed_at = NOW() WHERE id = $1`, [firstCaseId]);
      const r = await call("POST", `/api/cases`, { title: "Beaconing from finance — again", offenseId: escalated });
      ok(r.status === 201 && r.json?.id && r.json.id !== firstCaseId && !r.json.existing, `POST after the case is closed creates a new one (201)  [got ${r.status}]`);
      ok((await casesFor(escalated)) === 2, "…so the offense now has two cases, one closed and one open");
    }

    console.log("\n=== 4. six analysts click Create Case at once on a fresh offense: one case ===");
    {
      const rs = await Promise.all(Array.from({ length: 6 }, (_, i) => call("POST", `/api/cases`, { title: `race ${i}`, offenseId: fresh })));
      const created = rs.filter((r) => r.status === 201).length;
      const existing = rs.filter((r) => r.status === 200 && r.json?.existing === true).length;
      ok(created === 1 && existing === 5, `exactly one 201 and five 200/existing  [got ${created} created, ${existing} existing, statuses ${rs.map((r) => r.status).join(",")}]`);
      const ids = new Set(rs.map((r) => r.json?.id));
      ok(ids.size === 1, "…all six responses name the same case");
      ok((await casesFor(fresh)) === 1, "…and one row exists");
    }

    console.log("\n=== 5. source: the PATCH waits, the create finds-or-creates under the lock, the page refreshes what it changes ===");
    {
      const routes = read("server/routes.ts");
      ok(/try \{\s*await autoCreateCaseForOffense\(id, tenantId, updateData\.severity\);\s*\} catch \(err: any\) \{/.test(routes),
        "PATCH /api/offenses/:id awaits the escalation auto-create (failure logged, PATCH still succeeds)");
      ok(!/autoCreateCaseForOffense\(id, tenantId, updateData\.severity\)\.catch\(/.test(routes), "…the fire-and-forget form is gone");
      const cr = read("server/caseRoutes.ts");
      ok(/if \(offenseId\) \{\s*const existingId = await db\.transaction\(async \(tx: typeof db\) => \{\s*await tx\.execute\(sql`SELECT pg_advisory_xact_lock\(hashtext\(\$\{\(tenantId \|\| ""\) \+ ":case-for-offense:" \+ offenseId\}\)\)`\);/.test(cr),
        "POST /api/cases takes the same per-(tenant, offense) advisory lock as the auto-create");
      ok(/notInArray\(cases\.status, \[\.\.\.TERMINAL_CASE_STATUSES\] as Array<typeof cases\.\$inferSelect\[\"status\"\]>\)\)\)\s*\.limit\(1\);\s*if \(dup\.length > 0\) return dup\[0\]\.id;\s*await tx\.insert\(cases\)\.values\(row\);/.test(cr),
        "…finds an ACTIVE case by the list's own definition, else inserts inside the lock");
      ok(/return res\.status\(200\)\.json\(\{ \.\.\.existing\[0\], existing: true \}\);/.test(cr), "…and answers 200 + existing:true with the existing case");
      const page = read("client/src/pages/offense-detail.tsx");
      // The list gained the offense's own activity feed with
      // tests/offense-page-feeds-and-refreshes.test.ts; the four it always named are still there.
      ok(/const invalidateOffenseViews = \(\) => \{\s*for \(const key of \[`\/api\/offenses\/\$\{id\}`, `\/api\/offenses\/\$\{id\}\/activities`, "\/api\/offenses", "\/api\/offenses\/counts", "\/api\/offenses\?limit=50"\]\)/.test(page),
        "the page has one helper naming the record, its feed, the queue pages, the queue counts and Home's list");
      ok((page.match(/invalidateOffenseViews\(\);/g) ?? []).length === 3, "…called by assign, status and severity (3 sites)");
      ok(!/void queryClient\.invalidateQueries\(\{ queryKey: \["\/api\/offenses"\] \}\);/.test(page), "…the bare two-key refresh is gone from the mutations");
      ok(/onSuccess: \(_d, severity\) => \{\s*invalidateOffenseViews\(\);\s*void queryClient\.invalidateQueries\(\{ queryKey: \[`\/api\/cases`\] \}\);/.test(page),
        "a severity change also refreshes the linked-case lookup, so the header flips to Open Case");
      ok(/if \(created\?\.existing\) toast\(\{ title: "This offense already has a case"/.test(page) && /if \(created\?\.id\) setLocation\(`\/cases\/\$\{created\.id\}`\);/.test(page),
        "Create Case says when it opened the existing case, and navigates to it either way");
    }
  } finally {
    server.close();
    await purgeTenant(pool, tenantA);
    const res = await tenantResidue(pool, tenantA);
    console.log("\n=== 6. nothing leaked ===");
    ok(res.total === 0, `the scratch tenant is gone  [residue ${res.total}]`);
    await pool.end();
  }

  console.log(`\n${"═".repeat(60)}\n  offense-escalation-case-is-one-case: ${passed} passed, ${failed} failed\n${"═".repeat(60)}`);
  if (failed) { for (const f of failures) console.log(`  ✗ ${f}`); process.exitCode = 1; }
}

main().catch(async (e) => {
  console.error(e);
  try { await purgeTenant(pool, tenantA); } catch { /* best effort */ }
  process.exit(1);
});
