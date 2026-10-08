/**
 * The dashboard's "current" tiles count the queue, not the tenant's history.
 *
 * WHAT WAS WRONG. GET /api/dashboard-stats folded EVERY offense status into one
 * `severityDistribution`, and the dashboard read it as the present: the
 * "Critical Alerts" tile and the Threat Level gauge ("Current risk") counted
 * offenses resolved months ago, the severity donut was the all-time picture
 * under a present-tense title, and the Security Score was `100 − total × 2` —
 * pinned at 0 for good once a tenant had seen fifty offenses in its life. The
 * Operations dashboard labelled its pie "Current alerts by severity" over
 * /api/siem/metrics/realtime's all-time, every-status fold.
 *
 * WHAT THIS PINS. Sections 1–2 drive the REAL route over HTTP against a real
 * database (the harness of tests/offense-status-on-the-page.test.ts): with 2
 * critical open, 3 critical resolved/closed, 1 high investigating and 4 lows
 * closed, `severityDistribution.critical` is 5 and
 * `activeSeverityDistribution.critical` is 2; the active fold uses exactly the
 * open/investigating definition the counts route and the queue use. Section 3
 * pins the pure fold. Section 4 pins the pages: the Critical tile, Threat
 * Level and the donut read the active distribution and say so on the tile,
 * the Security Score reads openOffenses, and the Operations pie names its
 * population.
 *
 * Run: DATABASE_URL=… npx tsx tests/dashboard-current-tiles-count-the-queue.test.ts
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
import { purgeTenant, tenantResidue } from "./_tenant-cleanup";
import { foldOffenseDistributions } from "../server/lib/offenseDistributions";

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
const tenant = randomUUID();
const analyst = randomUUID();

async function cleanup() { await purgeTenant(pool, tenant).catch(() => {}); }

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

  const seed = (severity: string, status: string, i: number) =>
    pool.query(
      `INSERT INTO offenses (id, tenant_id, title, description, severity, status, category, source, risk_score)
       VALUES ($1,$2,$3,'d',$4,$5,'authentication','sshd',50)`,
      [randomUUID(), tenant, `${severity} ${status} #${i} ${S}`, severity, status]);

  try {
    await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3)`, [tenant, `tiles-${S}`, `tiles-${S}@example.test`]);
    await pool.query(`INSERT INTO users (id, email, first_name, last_name, tenant_id, role) VALUES ($1,$2,'Ada','Lovelace',$3,'analyst')`,
      [analyst, `ada-${S}@example.test`, tenant]);
    await seed("critical", "open", 1);
    await seed("critical", "open", 2);
    await seed("critical", "resolved", 3);
    await seed("critical", "closed", 4);
    await seed("critical", "false_positive", 5);
    await seed("high", "investigating", 6);
    for (let i = 7; i <= 10; i++) await seed("low", "closed", i);
    SESSION = { nativeUserId: analyst, loginAt: Date.now() };

    const res = await fetch(`http://127.0.0.1:${port}/api/dashboard-stats`);
    const body: any = await res.json().catch(() => ({}));

    console.log("\n=== 1. the route serves the active distribution beside the all-time one ===");
    ok(res.status === 200, `GET /api/dashboard-stats answers  [${res.status}]`);
    ok(body.severityDistribution?.critical === 5, `severityDistribution.critical is every critical ever (5)  [${body.severityDistribution?.critical}]`);
    ok(body.activeSeverityDistribution?.critical === 2, `activeSeverityDistribution.critical is the two still open  [${body.activeSeverityDistribution?.critical}]`);
    ok(body.activeSeverityDistribution?.high === 1, `…investigating counts as active (high: 1)  [${body.activeSeverityDistribution?.high}]`);
    ok(body.activeSeverityDistribution?.low === 0 && body.severityDistribution?.low === 4, `…closed lows are in the all-time fold only  [active ${body.activeSeverityDistribution?.low} / all ${body.severityDistribution?.low}]`);

    console.log("\n=== 2. totals keep their meaning ===");
    ok(body.totalOffenses === 10 && body.openOffenses === 3 && body.resolvedOffenses === 7,
      `total 10 = open 3 + resolved 7 (false_positive is resolved)  [${body.totalOffenses} / ${body.openOffenses} / ${body.resolvedOffenses}]`);
  } finally {
    server.close();
    await cleanup();
  }

  console.log("\n=== 3. the pure fold ===");
  {
    const d = foldOffenseDistributions([
      { severity: "critical", status: "open", n: 2 },
      { severity: "critical", status: "resolved", n: 3 },
      { severity: "medium", status: "investigating", n: 1 },
      { severity: "low", status: "closed", n: 4 },
      { severity: "bogus", status: "open", n: 1 },
    ]);
    ok(d.severityDistribution.critical === 5 && d.activeSeverityDistribution.critical === 2, "grouped rows: all-time 5, active 2");
    ok(d.activeSeverityDistribution.medium === 1 && d.activeSeverityDistribution.low === 0, "investigating is active; closed is not");
    ok(d.totalOffenses === 11 && d.openOffenses === 4 && d.resolvedOffenses === 7, "an unknown severity still counts toward the totals");
    const perRow = foldOffenseDistributions([{ severity: "high", status: "open" }, { severity: "high", status: "closed" }]);
    ok(perRow.activeSeverityDistribution.high === 1 && perRow.severityDistribution.high === 2, "one-row-per-offense input (the in-memory fallback) folds the same way");
  }

  console.log("\n=== 4. the pages read the active fold and say which population each tile counts ===");
  {
    const routes = stripComments(read("server/routes.ts"));
    const dash = stripComments(read("client/src/pages/dashboard.tsx"));
    const ops = stripComments(read("client/src/pages/operations-dashboard.tsx"));

    const at = routes.indexOf('app.get(["/api/dashboard-stats", "/api/dashboard/stats"]');
    const handler = at >= 0 ? routes.slice(at, routes.indexOf("app.get(", at + 10)) : "";
    ok(/distributions = foldOffenseDistributions\(\(sevRows as any\)\.rows \?\? \[\]\);/.test(handler) && /activeSeverityDistribution,\s*totalOffenses,/.test(handler),
      "the route folds through offenseDistributions.ts and serves activeSeverityDistribution");
    ok(!/if \(r\.status === 'open' \|\| r\.status === 'investigating'\) openOffenses \+= n;/.test(handler),
      "…the inline all-status-only fold is gone from the handler");

    ok(/const activeSeverity = dashboardStats\?\.activeSeverityDistribution;/.test(dash), "dashboard: reads the active distribution");
    // The count renders through the shared number formatter (one clock, one
    // thousands separator); the claim is which distribution it reads.
    ok(/title="Critical Offenses"\s*value=\{(?:\(activeSeverity\?\.critical \?\? 0\)\.toLocaleString\(\)|formatNumber\(\(?activeSeverity\?\.critical \?\? 0\)?\))\}\s*subtitle=\{`\$\{activeSeverity\?\.high \?\? 0\} high · active \(open \/ investigating\)`\}/.test(dash),
      "…the Critical tile counts active criticals and says so on the tile");
    ok(!/value=\{(?:\(dashboardStats\?\.severityDistribution\?\.critical \?\? 0\)\.toLocaleString\(\)|formatNumber\(\(?dashboardStats\?\.severityDistribution\?\.critical \?\? 0\)?\))\}/.test(dash),
      "…and no longer reads the all-time critical count");
    ok(/value=\{dashboardStats \? Math\.max\(0, 100 - \(dashboardStats\.openOffenses \* 2\)\) : 0\}\s*title="Security Score"\s*subtitle="100 − 2 per active offense"/.test(dash),
      "…the Security Score is 100 − 2 per ACTIVE offense and says so");
    ok(!/100 - \(dashboardStats\.totalOffenses \* 2\)/.test(dash), "…not per offense ever");
    ok(/value=\{activeSeverity \?\s*Math\.min\(100, \(activeSeverity\.critical \* 25\) \+\s*\(activeSeverity\.high \* 15\) \+\s*\(activeSeverity\.medium \* 5\)\) : 0\s*\}\s*title="Threat Level"\s*subtitle="Current risk · active offenses"/.test(dash),
      "…Threat Level is over active offenses and says so");
    ok(/\{ severity: "critical", count: activeSeverity\.critical \}/.test(dash) && /title="Active Offenses by Severity \(open \/ investigating\)"/.test(dash),
      "…the donut is the active fold under a title that says so");

    ok(/<CardDescription>All alerts by severity — every status, all time<\/CardDescription>/.test(ops) && !/Current alerts by severity/.test(ops),
      "operations dashboard: the pie names its all-time, every-status population");

    const readme = read("README.md");
    ok(/\*\*Critical Offenses\*\*, \*\*Threat Level\*\*, the severity donut and the \*\*Security Score\*\* count the \*\*active queue\*\*/.test(readme),
      "README's Dashboard row says the current tiles count the active queue");
  }

  const residue = await tenantResidue(pool, tenant);
  ok(residue.total === 0, `no residue  ${JSON.stringify(residue.byTable)}`);
  await pool.end();

  console.log(`\n=== dashboard-current-tiles-count-the-queue: ${passed} passed, ${failed} failed ===`);
  if (failed) { for (const f of failures) console.log(`  ✗ ${f}`); process.exitCode = 1; }
}

main().catch(async (e) => {
  console.error("gate crashed:", e);
  await cleanup().catch(() => {});
  await pool.end().catch(() => {});
  process.exitCode = 1;
});
