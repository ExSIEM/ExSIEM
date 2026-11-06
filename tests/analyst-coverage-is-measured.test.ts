/**
 * The SOC Metrics coverage heatmap is measured from recorded work, not drawn.
 *
 * WHAT WAS WRONG. GET /api/soc-metrics/team-summary
 * (server/socGamificationRoutes.ts) filled weekday 08–18 with
 * round(analysts × 0.7) and every other cell with 0 — a picture of an office,
 * not of this SOC — and, because the cells it had just zeroed were zero, always
 * added the weakness "No analyst coverage between midnight and 6am". The page
 * rendered the grid and the weakness as measured data.
 *
 * WHAT THIS PINS. Section 1 drives the REAL route over HTTP against a real
 * database with activity seeded at 03:00 UTC (a case comment), 14:00 (an
 * offense activity) and 03:30 (an alert note): the grid cell for each
 * weekday × hour counts the distinct analysts recorded there, the fabricated
 * daytime fill is gone (every 10:00 cell is 0), the response says what it
 * measured, and the overnight weakness is ABSENT because work was recorded at
 * 03:00. Section 2: a tenant with analysts but no recorded activity gets an
 * unmeasured grid (empty, `measured: false`) and no overnight weakness.
 * Section 3: a tenant whose only activity is at 14:00 does get the weakness,
 * worded as what was measured. Section 4 pins the pure fold and the page.
 *
 * Run: DATABASE_URL=… npx tsx tests/analyst-coverage-is-measured.test.ts
 *
 * #StumpIndustriesLLC;)
 */
// The server pins its process to UTC before anything reads a clock
// (server/bootTimezone.ts, first import of server/index.ts). This file runs
// that server code in-process, so it pins the same clock first; without it
// the result depends on the host's zone, which production never runs in.
import "../server/bootTimezone";
import express from "express";
import { randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import pg from "pg";
import { stripComments } from "./_strip-comments";
import { purgeTenant, tenantResidue } from "./_tenant-cleanup";
import { foldCoverageRows, hasOvernightGap } from "../server/analystCoverage";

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
let SESSION: Record<string, any> | null = null;
const S = randomUUID().slice(0, 8);
const DAY_LABELS = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
const tenants = { worked: randomUUID(), idle: randomUUID(), daytime: randomUUID() };
const users: Record<string, string[]> = {};

/** A UTC instant `daysAgo` days back at the given hour:minute, inside the 7-day window. */
function at(daysAgo: number, hour: number, minute = 0): Date {
  const d = new Date();
  d.setUTCDate(d.getUTCDate() - daysAgo);
  d.setUTCHours(hour, minute, 0, 0);
  return d;
}
const dayOf = (d: Date) => DAY_LABELS[d.getUTCDay()];

async function cleanup() { for (const t of Object.values(tenants)) await purgeTenant(pool, t).catch(() => {}); }

async function seedTenant(key: keyof typeof tenants) {
  const id = tenants[key];
  await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3)`, [id, `cov-${key}-${S}`, `${key}-${S}@example.test`]);
  const a = randomUUID(), b = randomUUID();
  users[key] = [a, b];
  await pool.query(
    `INSERT INTO users (id, email, first_name, last_name, tenant_id, role) VALUES ($1,$2,'Ada','L',$3,'analyst'), ($4,$5,'Grace','H',$3,'analyst')`,
    [a, `ada-${key}-${S}@example.test`, id, b, `grace-${key}-${S}@example.test`]);
  // Two all-time metric rows so the route does not take its "no analysts" early return.
  for (const u of [a, b]) {
    await pool.query(
      `INSERT INTO soc_analyst_metrics (id, tenant_id, user_id, period_start, period_end, period_type, score) VALUES ($1,$2,$3,NOW() - INTERVAL '30 days',NOW(),'all_time',10)`,
      [randomUUID(), id, u]);
  }
}

async function main() {
  const app = express();
  app.use(express.json());
  app.use((req: any, _res, next) => {
    req.session = { ...(SESSION ?? {}), destroy: (cb?: any) => cb && cb(), save: (cb?: any) => cb && cb() };
    next();
  });
  const { registerSOCGamificationRoutes } = await import("../server/socGamificationRoutes");
  registerSOCGamificationRoutes(app as any);
  const server = app.listen(0);
  await new Promise<void>((r) => server.once("listening", () => r()));
  const port = (server.address() as any).port;
  const summary = async () => {
    const res = await fetch(`http://127.0.0.1:${port}/api/soc-metrics/team-summary`);
    return { status: res.status, body: await res.json().catch(() => ({})) as any };
  };
  const cell = (grid: any[], day: string, hour: number) => grid.find((c) => c.day === day && c.hour === hour)?.count;

  try {
    for (const key of Object.keys(tenants) as Array<keyof typeof tenants>) await seedTenant(key);

    // Tenant "worked": a case comment at 03:00 yesterday (Ada), an offense
    // activity at 14:00 two days ago (Grace), an alert note at 03:30 three
    // days ago (Ada).
    const t = tenants.worked; const [ada, grace] = users.worked;
    const tCase = at(1, 3), tOff = at(2, 14), tNote = at(3, 3, 30);
    const caseId = randomUUID(), offenseId = randomUUID(), alertId = randomUUID();
    await pool.query(`INSERT INTO cases (id, tenant_id, title) VALUES ($1,$2,'Night shift case')`, [caseId, t]);
    await pool.query(`INSERT INTO case_activities (id, case_id, tenant_id, activity_type, content, performed_by, created_at) VALUES ($1,$2,$3,'comment','looked at it',$4,$5)`,
      [randomUUID(), caseId, t, ada, tCase]);
    await pool.query(`INSERT INTO offenses (id, tenant_id, title, description, severity, status, category, source, risk_score) VALUES ($1,$2,'Afternoon offense','d','high','open','malware','edr',70)`, [offenseId, t]);
    await pool.query(`INSERT INTO offense_activities (id, offense_id, activity_type, description, user_id, created_at) VALUES ($1,$2,'comment_added','note',$3,$4)`,
      [randomUUID(), offenseId, grace, tOff]);
    await pool.query(`INSERT INTO alerts (id, tenant_id, title, severity, category) VALUES ($1,$2,'Night alert','medium','other')`, [alertId, t]);
    await pool.query(`INSERT INTO alert_notes (id, alert_id, user_id, note_type, content, created_at) VALUES ($1,$2,$3,'comment','seen',$4)`,
      [randomUUID(), alertId, ada, tNote]);
    // Tenant "daytime": one case comment at 14:00 yesterday only.
    const dCase = randomUUID();
    await pool.query(`INSERT INTO cases (id, tenant_id, title) VALUES ($1,$2,'Day case')`, [dCase, tenants.daytime]);
    await pool.query(`INSERT INTO case_activities (id, case_id, tenant_id, activity_type, content, performed_by, created_at) VALUES ($1,$2,$3,'comment','day work',$4,$5)`,
      [randomUUID(), dCase, tenants.daytime, users.daytime[0], at(1, 14)]);

    console.log("\n=== 1. the grid is what was recorded — work at 03:00 is a lit cell, and no overnight weakness ===");
    SESSION = { nativeUserId: ada, loginAt: Date.now() };
    const w = await summary();
    ok(w.status === 200, `GET /api/soc-metrics/team-summary answers  [${w.status}]`);
    const grid: any[] = Array.isArray(w.body.coverageGrid) ? w.body.coverageGrid : [];
    ok(grid.length === 7 * 24, `a full 7×24 grid  [${grid.length}]`);
    ok(cell(grid, dayOf(tCase), 3) === 1, `${dayOf(tCase)} 03:00 counts the one analyst who commented on the case  [${cell(grid, dayOf(tCase), 3)}]`);
    ok(cell(grid, dayOf(tOff), 14) === 1, `${dayOf(tOff)} 14:00 counts the offense activity  [${cell(grid, dayOf(tOff), 14)}]`);
    ok(cell(grid, dayOf(tNote), 3) === 1, `${dayOf(tNote)} 03:00 counts the alert note (03:30 is in the 03:00 hour)  [${cell(grid, dayOf(tNote), 3)}]`);
    const total = grid.reduce((s, c) => s + c.count, 0);
    ok(total === 3, `nothing else is lit: the three cells sum to 3  [${total}]`);
    ok(grid.filter((c) => c.hour === 10).every((c) => c.count === 0), "every 10:00 cell is 0 — the weekday 08–18 fill is gone");
    ok(w.body.coverage?.measured === true && w.body.coverage?.activityRows === 3 && w.body.coverage?.analysts === 2,
      `the response says what it measured: 3 actions by 2 analysts  [${JSON.stringify(w.body.coverage)}]`);
    ok(["case_activities", "offense_activities", "alert_notes"].every((s) => (w.body.coverage?.sources ?? []).includes(s)),
      "…from all three activity tables");
    ok(w.body.coverage?.timezone === "UTC" && w.body.coverage?.windowDays === 7, "…in UTC over 7 days");
    const weak: string[] = w.body.weaknesses ?? [];
    ok(!weak.some((x) => /midnight|00:00/i.test(x)), `no overnight weakness — work WAS recorded at 03:00  [${JSON.stringify(weak)}]`);

    console.log("\n=== 2. analysts but no recorded activity: unmeasured, said so, no invented weakness ===");
    SESSION = { nativeUserId: users.idle[0], loginAt: Date.now() };
    const i = await summary();
    ok(i.status === 200 && i.body.totalAnalysts === 2, `the tenant has 2 analysts  [${i.body.totalAnalysts}]`);
    ok(Array.isArray(i.body.coverageGrid) && i.body.coverageGrid.length === 0, `the grid is empty, not 168 zeros painted as data  [${i.body.coverageGrid?.length}]`);
    ok(i.body.coverage?.measured === false && i.body.coverage?.activityRows === 0, `…and the response says nothing was recorded  [${JSON.stringify(i.body.coverage)}]`);
    ok(!(i.body.weaknesses ?? []).some((x: string) => /midnight|00:00/i.test(x)), "no overnight weakness from an unmeasured grid");

    console.log("\n=== 3. daytime-only activity: the overnight weakness is raised, worded as a measurement ===");
    SESSION = { nativeUserId: users.daytime[0], loginAt: Date.now() };
    const d = await summary();
    ok(d.body.coverage?.measured === true && d.body.coverage?.activityRows === 1, `one recorded action  [${JSON.stringify(d.body.coverage)}]`);
    ok((d.body.weaknesses ?? []).some((x: string) => x === "No analyst activity recorded between 00:00 and 06:00 UTC in the last 7 days"),
      `the weakness names what was measured  [${JSON.stringify(d.body.weaknesses)}]`);
    ok(!(d.body.weaknesses ?? []).some((x: string) => /No analyst coverage between midnight and 6am/.test(x)), "…and the old unconditional wording is gone");
  } finally {
    server.close();
    await cleanup();
  }

  console.log("\n=== 4. the pure fold and the page ===");
  {
    const g = foldCoverageRows([{ dow: 0, hr: 3, analysts: 2 }, { dow: 3, hr: 23, analysts: 1 }, { dow: 9, hr: 1, analysts: 5 }]);
    ok(g.length === 168 && g[0].day === "Mon" && g[0].hour === 0, "168 cells, Monday first");
    ok(g.find((c) => c.day === "Sun" && c.hour === 3)?.count === 2 && g.find((c) => c.day === "Wed" && c.hour === 23)?.count === 1, "dow 0 is Sunday; counts land in their cell");
    ok(g.reduce((s, c) => s + c.count, 0) === 3, "an out-of-range row is ignored");
    ok(hasOvernightGap(g) === false, "a 03:00 cell lit → no overnight gap");
    ok(hasOvernightGap(foldCoverageRows([{ dow: 1, hr: 14, analysts: 1 }])) === true, "only 14:00 lit → overnight gap");
    ok(hasOvernightGap([]) === false, "an empty (unmeasured) grid has no gap to report");

    const gam = stripComments(read("server/socGamificationRoutes.ts"));
    ok(/const coverage = await buildAnalystCoverage\(tenantId\);\s*const coverageGrid = coverage\.grid;/.test(gam), "the route's grid is the measured one");
    ok(!/Math\.round\(rows\.length \* 0\.7\)/.test(gam) && !/isBusinessHour/.test(gam), "…the weekday 08–18 fill is gone");
    ok(/if \(coverage\.overnightGap\) \{/.test(gam) && !/"No analyst coverage between midnight and 6am"/.test(gam), "…and the weakness reads the measured gap");
    ok(/coverage: coverage\.meta,/.test(gam), "…the response carries how it was measured");

    const page = stripComments(read("client/src/pages/soc-metrics.tsx"));
    ok(/\{!teamSummary\.coverage\?\.measured \? \(\s*<div className="py-8 text-center text-sm text-muted-foreground" data-testid="coverage-no-activity">/.test(page),
      "the page shows 'no activity recorded' instead of a grid of zeros");
    ok(/Distinct analysts with recorded case, offense or alert activity per hour \(\{teamSummary\.coverage\?\.timezone \?\? "UTC"\}\)/.test(page),
      "…and says what a cell is and which zone the hours are in");
    ok(!/Number of active analysts per hour<\/CardDescription>/.test(page), "…the old caption is gone");

    const readme = read("README.md");
    ok(/\*\*7-day coverage heatmap is measured\*\*/.test(readme), "README says the heatmap is measured");
  }

  for (const t of Object.values(tenants)) {
    const residue = await tenantResidue(pool, t);
    ok(residue.total === 0, `no residue for ${t.slice(0, 8)}  ${JSON.stringify(residue.byTable)}`);
  }
  await pool.end();

  console.log(`\n=== analyst-coverage-is-measured: ${passed} passed, ${failed} failed ===`);
  if (failed) { for (const f of failures) console.log(`  ✗ ${f}`); process.exitCode = 1; }
}

main().catch(async (e) => {
  console.error("gate crashed:", e);
  await cleanup().catch(() => {});
  await pool.end().catch(() => {});
  process.exitCode = 1;
});
