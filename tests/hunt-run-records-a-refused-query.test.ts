/**
 * A hunt whose query the engine refuses is recorded as REFUSED, not as "0 events".
 *
 * WHAT WAS WRONG. executeExQL returns { success:false, error } rather than
 * throwing. Both hunt run paths — the scheduler's runHunt() and
 * POST /api/hunts/:id/run (server/huntWorkbenchRoutes.ts) — caught only
 * throws, so a refused query (a parse error, an unsupported field, a
 * timeout) was stored in hunt_results as resultCount 0, the hunt's
 * last_run_count was overwritten with 0, the alert threshold was checked
 * against that 0, and the page showed a green "0 events found".
 * server/threatHuntingRoutes.ts executeHuntQuery() returned [] for the same
 * refusal, and the hunt's stored query record said "0 results".
 *
 * WHAT IS TRUE NOW. Both paths check `success`: a refusal is persisted with
 * its error (hunt_results.error, migrations/0036), the last real count is
 * kept, no alert fires, and the Run Now response carries the error and the
 * query that ran. The threat-hunt query record stores the refusal too.
 *
 * HOW IT IS CHECKED. The real routes over HTTP against a real database
 * (express + a stand-in session + registerRoutes + the two hunt registrars),
 * rows read back with SQL. The scheduler's path is driven through the
 * exported runHunt() with the same row.
 *
 * Run: DATABASE_URL=… npx tsx tests/hunt-run-records-a-refused-query.test.ts
 *
 * #StumpIndustriesLLC;)
 */
import express from "express";
import { randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import pg from "pg";
import { stripCommentsUnlessProse } from "./_strip-comments";
import { purgeTenant, tenantResidue } from "./_tenant-cleanup";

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

const pool = new pg.Pool({ connectionString: DATABASE_URL });
let SESSION: Record<string, any> | null = null;
const S = randomUUID().slice(0, 8);
const tenantId = randomUUID();
const userId = randomUUID();
const refusedHunt = randomUUID();
const goodHunt = randomUUID();
// The engine refuses this at parse time ("Invalid time range value") — no
// table, no tier and no network involved, so the refusal is deterministic.
const REFUSED = "logs last 99999h";

async function main() {
  const app = express();
  app.use(express.json());
  app.use((req: any, _res, next) => {
    req.session = { ...(SESSION ?? {}), destroy: (cb?: any) => cb && cb(), save: (cb?: any) => cb && cb() };
    next();
  });
  const { registerRoutes } = await import("../server/routes");
  const hunts = await import("../server/huntWorkbenchRoutes");
  const { registerThreatHuntingRoutes } = await import("../server/threatHuntingRoutes");
  await registerRoutes(app as any);
  registerThreatHuntingRoutes(app as any);
  hunts.registerHuntWorkbenchRoutes(app as any);
  const server = app.listen(0);
  await new Promise<void>((r) => server.once("listening", () => r()));
  const port = (server.address() as any).port;
  const api = async (method: string, path: string, body?: unknown) => {
    const res = await fetch(`http://127.0.0.1:${port}${path}`, {
      method, headers: { "content-type": "application/json", "x-requested-with": "XMLHttpRequest" },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    const text = await res.text();
    let json: any; try { json = JSON.parse(text); } catch { json = { raw: text }; }
    return { status: res.status, json };
  };

  try {
    await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3)`, [tenantId, `hunt-${S}`, `hunt-${S}@example.test`]);
    await pool.query(
      `INSERT INTO users (id, email, first_name, last_name, tenant_id, role, is_active) VALUES ($1,$2,'A','B',$3,'analyst',true)`,
      [userId, `hunt-user-${S}@example.test`, tenantId]);
    await pool.query(
      `INSERT INTO saved_hunts (id, tenant_id, name, query, alert_on_results, alert_threshold, last_run_count, is_active)
       VALUES ($1,$2,'Refused','${REFUSED}',true,1,7,true), ($3,$2,'Good','logs last 1h',false,1,0,true)`,
      [refusedHunt, tenantId, goodHunt]);
    SESSION = { nativeUserId: userId, loginAt: Date.now() };

    console.log("\n=== 1. Run Now: a refused query comes back as an error, never as 0 events ===");
    {
      const r = await api("POST", `/api/hunts/${refusedHunt}/run`);
      ok(r.status === 200, `the run route answers  [${r.status}: ${JSON.stringify(r.json).slice(0, 160)}]`);
      ok(typeof r.json.error === "string" && /time range/i.test(r.json.error), `…with the engine's refusal  [${r.json.error}]`);
      ok(r.json.triggered === false, "…and the alert threshold (1, alertOnResults on) did NOT fire against a count of 0");
      ok(r.json.query === REFUSED, `…and it says which query ran  [${r.json.query}]`);
      const row = (await pool.query(`SELECT result_count, triggered, error FROM hunt_results WHERE hunt_id = $1 ORDER BY ran_at DESC LIMIT 1`, [refusedHunt])).rows[0];
      ok(row && typeof row.error === "string" && row.error.length > 0, `the stored run carries the refusal  [${row?.error}]`);
      ok(row && row.triggered === false, "…and is not stored as triggered");
      const hunt = (await pool.query(`SELECT last_run_count, last_run_at FROM saved_hunts WHERE id = $1`, [refusedHunt])).rows[0];
      ok(hunt.last_run_count === 7, `the hunt's last real count (7) was NOT overwritten with 0  [${hunt.last_run_count}]`);
      ok(hunt.last_run_at !== null, "…while last_run_at still records that a run happened");
      const alerts = (await pool.query(`SELECT count(*)::int AS n FROM alerts WHERE tenant_id = $1 AND title LIKE 'Threat Hunt Alert:%'`, [tenantId])).rows[0].n;
      ok(alerts === 0, `no hunt alert was created for a query that did not run  [${alerts}]`);
    }

    console.log("\n=== 2. the scheduler's path (runHunt) records the same refusal ===");
    {
      const row = (await pool.query(`SELECT * FROM saved_hunts WHERE id = $1`, [refusedHunt])).rows[0];
      const hunt = { id: row.id, tenantId: row.tenant_id, name: row.name, query: row.query, alertOnResults: row.alert_on_results, alertThreshold: row.alert_threshold } as any;
      const out = await hunts.runHunt(hunt);
      ok(typeof out.error === "string" && out.error.length > 0 && out.triggered === false, `runHunt returns the refusal and no trigger  [${out.error}]`);
      const n = (await pool.query(`SELECT count(*)::int AS n FROM hunt_results WHERE hunt_id = $1 AND error IS NOT NULL`, [refusedHunt])).rows[0].n;
      ok(n === 2, `both runs are stored with their error  [${n}]`);
      const good = await hunts.runHunt({ id: goodHunt, tenantId, name: "Good", query: "logs last 1h", alertOnResults: false, alertThreshold: 1 } as any);
      ok(good.error === null && typeof good.resultCount === "number", `a query the engine accepts runs with no error (control)  [count ${good.resultCount}]`);
      const goodRow = (await pool.query(`SELECT error FROM hunt_results WHERE hunt_id = $1 ORDER BY ran_at DESC LIMIT 1`, [goodHunt])).rows[0];
      ok(goodRow.error === null, "…and its stored run has no error");
    }

    console.log("\n=== 3. a threat-hunt query record stores the refusal ===");
    {
      let created: any = null;
      let last = "";
      // The threat_hunts table is created by the registrar's own async
      // ensure; retry briefly rather than race it.
      for (let i = 0; i < 10 && !created; i++) {
        const c = await api("POST", "/api/threat-hunts", { title: `TH ${S}`, hypothesis: "h", priority: "medium" });
        last = `${c.status}: ${JSON.stringify(c.json).slice(0, 200)}`;
        if (c.status === 201 || c.status === 200) created = c.json;
        else await new Promise((r) => setTimeout(r, 300));
      }
      ok(created?.id, `a threat hunt exists to query under  [${created?.id ?? last}]`);
      if (created?.id) {
        const q = await api("POST", `/api/threat-hunts/${created.id}/queries`, { query: REFUSED, queryType: "exql" });
        ok(q.status === 200 && typeof q.json.error === "string", `the query record carries the refusal  [${q.status}: ${q.json.error}]`);
        ok(q.json.resultCount === 0 && q.json.error, "…so its 0 is a refusal, not a no-match");
        const stored = (await pool.query(`SELECT queries FROM threat_hunts WHERE id = $1`, [created.id])).rows[0]?.queries;
        const rec = Array.isArray(stored) ? stored[stored.length - 1] : null;
        ok(rec && typeof rec.error === "string", `…and the stored record keeps it  [${rec?.error}]`);
      }
    }

    console.log("\n=== 4. the editor runs what it shows ===");
    {
      const page = read("client/src/pages/hunt-workbench.tsx");
      ok(/if \(!isDirty\) \{ onRun\(hunt\.id\); return; \}/.test(page) && /onRun\(hunt\.id, \{\s*name, description, query, tags,/.test(page),
        "Run Now with unsaved edits hands the edits to the run (after asking), so the saved query that runs is the one on screen");
      ok(/updateMutation\.mutateAsync\(\{ id, data: pending \}\)\s*\.then\(\(\) => runMutation\.mutate\(id\)\)/.test(page),
        "…and the page saves BEFORE it runs");
      ok(/refused — the query did not run/.test(page), "a refused run is named beside the run history");
      const th = read("client/src/pages/threat-hunting.tsx");
      ok(/if \(result\.error\) toast\(\{ title: "Query refused"/.test(th) && /Refused — did not run/.test(th), "the threat-hunting page says a refused query did not run");
    }

    console.log("\n=== 5. README ===");
    ok(/refused query is recorded as refused/.test(read("README.md")), "README's Hunt Workbench row says a refused query is recorded as refused, not as 0 events");

    console.log("\n=== cleanup ===");
    await purgeTenant(pool as any, tenantId);
    const residue = await tenantResidue(pool as any, tenantId);
    ok(residue.total === 0, `no residue  [${JSON.stringify(residue.byTable)}]`);
  } finally {
    await purgeTenant(pool as any, tenantId).catch(() => {});
    server.close();
    await pool.end();
  }

  console.log(`\n=== hunt-run-records-a-refused-query: ${passed} passed, ${failed} failed ===`);
  if (failed) { for (const f of failures) console.log(`  ✗ ${f}`); process.exitCode = 1; }
}

main().catch((e) => { console.error(e); process.exitCode = 1; });
