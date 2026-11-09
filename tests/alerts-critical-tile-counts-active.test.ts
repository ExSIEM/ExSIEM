/**
 * The SIEM Alerts "Critical Alerts" tile counts the critical alerts still being worked.
 *
 * WHAT WAS WRONG. /api/siem/metrics/realtime grouped alerts by severity over
 * EVERY status, and siem-alerts.tsx read `alerts.bySeverity.critical` into its
 * Critical Alerts tile — so the tile was every critical alert the tenant had
 * ever had, resolved, closed and false-positive ones included, and it only
 * ever went up. Its fallback while the metrics loaded counted critical AND
 * new, so the number changed meaning the moment the metrics arrived.
 *
 * WHAT THIS PINS. Section 1 drives the REAL route over HTTP against a real
 * database with a seeded mix of statuses and checks that the payload carries
 * BOTH figures: `bySeverity` (all time — the Operations Dashboard's pie still
 * reads it) and `active.bySeverity` (new/acknowledged/investigating/escalated
 * only), with the right numbers. Section 2 exercises the fold helper the
 * route uses. Section 3 pins the page to the active figure, with a fallback
 * over the same population and a caption that says which it is.
 *
 * Run: DATABASE_URL=… npx tsx tests/alerts-critical-tile-counts-active.test.ts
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
import { foldSeverityRows, ACTIVE_ALERT_STATUSES } from "../server/routes/alertSeverityCounts";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => stripCommentsUnlessProse(p, readFileSync(join(ROOT, p), "utf8"));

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
const tenantA = randomUUID();
const analystA = randomUUID();

async function cleanup() {
  try { await purgeTenant(pool, tenantA); } catch { /* best effort */ }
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
    await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3)`,
      [tenantA, `crit-A-${S}`, `a-${S}@example.test`]);
    await pool.query(
      `INSERT INTO users (id, email, first_name, last_name, tenant_id, role) VALUES ($1,$2,'Ada','Lovelace',$3,'analyst')`,
      [analystA, `ada-${S}@example.test`, tenantA]);
    // Seven critical alerts across every status; one high still new, one high
    // closed, one low resolved.
    const seed: Array<[string, string]> = [
      ["critical", "new"], ["critical", "acknowledged"], ["critical", "investigating"], ["critical", "escalated"],
      ["critical", "resolved"], ["critical", "closed"], ["critical", "false_positive"],
      ["high", "new"], ["high", "closed"], ["low", "resolved"],
    ];
    for (const [severity, status] of seed) {
      await pool.query(
        `INSERT INTO alerts (id, tenant_id, title, description, severity, category, status)
         VALUES ($1,$2,$3,'d',$4,'intrusion',$5)`,
        [randomUUID(), tenantA, `${severity} ${status} ${S}`, severity, status]);
    }

    SESSION = { nativeUserId: analystA, loginAt: Date.now() };

    console.log("\n=== 1. the metrics route reports active critical alerts beside the all-time count ===");
    {
      const res = await fetch(`http://127.0.0.1:${port}/api/siem/metrics/realtime`);
      const body: any = await res.json();
      const a = body?.alerts;
      ok(res.status === 200 && a, `GET /api/siem/metrics/realtime answers  [${res.status}]`);
      ok(a?.bySeverity?.critical === 7, `bySeverity.critical is still all time — 7  [${a?.bySeverity?.critical}]`);
      ok(a?.active?.bySeverity?.critical === 4,
        `active.bySeverity.critical counts new/acknowledged/investigating/escalated only — 4  [${a?.active?.bySeverity?.critical}]`);
      ok(a?.active?.bySeverity?.high === 1 && a?.active?.bySeverity?.low === 0,
        `…high 1, low 0  [${a?.active?.bySeverity?.high} / ${a?.active?.bySeverity?.low}]`);
      ok(a?.active?.total === 5, `active.total is the active alerts of every severity — 5  [${a?.active?.total}]`);
      ok(a?.total === 10, `total stays all time — 10  [${a?.total}]`);
    }

    console.log("\n=== 2. the fold helper the route uses ===");
    {
      const f = foldSeverityRows([
        { severity: "critical", n: 7, active: 4 },
        { severity: "high", n: "2", active: "1" },
        { severity: "bogus", n: 9, active: 9 },
      ]);
      ok(f.bySeverity.critical === 7 && f.bySeverity.high === 2, "all-time counts fold per severity");
      ok(f.active.bySeverity.critical === 4 && f.active.bySeverity.high === 1, "…and active counts fold beside them");
      ok(f.active.total === 5, "…with an active total over the known severities");
      ok(f.bySeverity.medium === 0 && f.active.bySeverity.low === 0, "…a severity with no row is 0, not missing");
      ok([...ACTIVE_ALERT_STATUSES].join(",") === "new,acknowledged,investigating,escalated",
        "the active statuses are the four an analyst has not settled");
      const route = read("server/routes/productionSiem.ts");
      ok(/COUNT\(\*\) FILTER \(WHERE status IN \('new','acknowledged','investigating','escalated'\)\)::int AS active/.test(route),
        "the route's SQL counts those same four statuses as active");
      ok(/const \{ bySeverity, active: activeAlerts \} = foldSeverityRows\(severityRows\);/.test(route)
        && /active: activeAlerts,/.test(route),
        "…and folds them through the helper into the payload's active block");
    }

    console.log("\n=== 3. the tile reads the active figure and says so ===");
    {
      const page = read("client/src/pages/siem-alerts.tsx");
      ok(/const kpiCritical = mAlerts\?\.active\?\.bySeverity\?\.critical \?\? criticalAlerts\.length;/.test(page),
        "Critical Alerts reads active.bySeverity.critical");
      ok(!/mAlerts\?\.bySeverity\?\.critical/.test(page), "…and no longer the all-time bySeverity.critical");
      ok(/a\?\.severity === 'critical' && !\['resolved', 'closed', 'false_positive'\]\.includes\(a\?\.status \|\| ''\)/.test(page),
        "the fallback while metrics load counts critical AND active — the same population, not critical AND new");
      ok(/data-testid="critical-alerts-scope">active — not yet resolved or closed</.test(page),
        "…and the tile says which population it counts");
    }
  } finally {
    server.close();
    await cleanup();
    const residue = await tenantResidue(pool, tenantA);
    ok(residue.total === 0, `no residue for ${tenantA.slice(0, 8)}  ${JSON.stringify(residue.byTable)}`);
    await pool.end();
  }

  console.log(`\n=== alerts-critical-tile-counts-active: ${passed} passed, ${failed} failed ===`);
  if (failed) { for (const f of failures) console.log(`  ✗ ${f}`); process.exitCode = 1; }
}

main().catch(async (e) => {
  console.error("gate crashed:", e);
  await cleanup().catch(() => {});
  await pool.end().catch(() => {});
  process.exitCode = 1;
});
