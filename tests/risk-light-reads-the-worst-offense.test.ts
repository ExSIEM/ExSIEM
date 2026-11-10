/**
 * The top-bar risk light is the worst active offense, and the shell's three
 * offense indicators each open the queue they count.
 *
 * WHAT WAS WRONG. GET /api/system-status computed `threatScore` as the MEAN
 * severity weight over active offenses (critical 10 … low 1), and AppShell
 * scaled it ×10: >70 HIGH RISK, >40 ELEVATED, else NOMINAL. One critical
 * offense beside twenty lows averaged 1.4 → NOMINAL, and every low offense that
 * arrived lowered the light. The light was not clickable. The bell read
 * `recentAlerts` — the server's count of active OFFENSES — yet said "SIEM
 * alerts" and opened the unfiltered /siem-alerts list. The sidebar critical
 * badge had no refetchInterval under the client's refetchOnWindowFocus:false
 * default (so it showed the count from when the tab was opened, all shift),
 * counted critical AND high under a red "critical" label, and opened the
 * unfiltered queue.
 *
 * WHAT THIS PINS. Sections 1–3 drive the REAL registered route over HTTP
 * against a real database (express + a stand-in session + registerRoutes, the
 * harness of tests/offense-status-on-the-page.test.ts): 1 critical + 20 lows →
 * `riskLevel: "high"`, `topActiveSeverity: "critical"`; a high among lows →
 * elevated; a resolved critical does not light anything. Section 4 reads
 * /api/offenses/counts for the badge's field. Section 5 pins the shell to the
 * contract: the light reads riskLevel and links to the queue it lit, the bell
 * says offenses and opens the active queue, the badge polls, counts
 * `activeBySeverity.critical` and opens the critical queue.
 *
 * Run: DATABASE_URL=… npx tsx tests/risk-light-reads-the-worst-offense.test.ts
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
// One tenant per scenario: the route caches its answer per tenant for 15s.
const tenants = {
  oneCriticalManyLows: randomUUID(),
  oneHighManyLows: randomUUID(),
  resolvedCriticalOnly: randomUUID(),
};
const analysts: Record<string, string> = {};

async function cleanup() {
  for (const t of Object.values(tenants)) await purgeTenant(pool, t).catch(() => {});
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

  const getJson = async (path: string) => {
    const res = await fetch(`http://127.0.0.1:${port}${path}`);
    const text = await res.text();
    let body: any; try { body = JSON.parse(text); } catch { body = { raw: text }; }
    return { status: res.status, body };
  };
  const seedOffense = (tenant: string, severity: string, status: string, i: number) =>
    pool.query(
      `INSERT INTO offenses (id, tenant_id, title, description, severity, status, category, source, risk_score)
       VALUES ($1,$2,$3,'d',$4,$5,'authentication','sshd',50)`,
      [randomUUID(), tenant, `${severity} ${status} #${i} ${S}`, severity, status]);

  try {
    for (const [key, id] of Object.entries(tenants)) {
      await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3)`, [id, `risk-${key}-${S}`, `${key}-${S}@example.test`]);
      const uid = randomUUID();
      analysts[key] = uid;
      await pool.query(
        `INSERT INTO users (id, email, first_name, last_name, tenant_id, role) VALUES ($1,$2,'Ada','Lovelace',$3,'analyst')`,
        [uid, `ada-${key}-${S}@example.test`, id]);
    }
    // Scenario 1: one critical among twenty lows — the averaging bug's exact shape.
    await seedOffense(tenants.oneCriticalManyLows, "critical", "open", 0);
    for (let i = 1; i <= 20; i++) await seedOffense(tenants.oneCriticalManyLows, "low", i % 2 ? "open" : "investigating", i);
    // Scenario 2: one high among lows, plus a critical that was resolved.
    await seedOffense(tenants.oneHighManyLows, "high", "investigating", 0);
    for (let i = 1; i <= 8; i++) await seedOffense(tenants.oneHighManyLows, "low", "open", i);
    await seedOffense(tenants.oneHighManyLows, "critical", "resolved", 99);
    // Scenario 3: only dispositioned offenses — nothing active.
    await seedOffense(tenants.resolvedCriticalOnly, "critical", "closed", 0);
    await seedOffense(tenants.resolvedCriticalOnly, "high", "false_positive", 1);

    console.log("\n=== 1. one critical + twenty lows lights HIGH RISK (it used to average to NOMINAL) ===");
    {
      SESSION = { nativeUserId: analysts.oneCriticalManyLows, loginAt: Date.now() };
      const r = await getJson("/api/system-status");
      ok(r.status === 200, `GET /api/system-status answers  [${r.status}]`);
      ok(r.body.riskLevel === "high", `riskLevel is "high"  [${r.body.riskLevel}]`);
      ok(r.body.topActiveSeverity === "critical", `topActiveSeverity is "critical"  [${r.body.topActiveSeverity}]`);
      ok(r.body.recentAlerts === 21, `recentAlerts counts the 21 active offenses  [${r.body.recentAlerts}]`);
      ok(r.body.threatScore === 10, `threatScore is the critical weight (10), not the 1.4 mean  [${r.body.threatScore}]`);
    }

    console.log("\n=== 2. a high among lows is ELEVATED; a resolved critical lights nothing ===");
    {
      SESSION = { nativeUserId: analysts.oneHighManyLows, loginAt: Date.now() };
      const r = await getJson("/api/system-status");
      ok(r.body.riskLevel === "elevated", `riskLevel is "elevated"  [${r.body.riskLevel}]`);
      ok(r.body.topActiveSeverity === "high", `topActiveSeverity is "high" — the resolved critical does not count  [${r.body.topActiveSeverity}]`);
      ok(r.body.recentAlerts === 9, `recentAlerts excludes the resolved one  [${r.body.recentAlerts}]`);
    }

    console.log("\n=== 3. an empty active queue is NOMINAL ===");
    {
      SESSION = { nativeUserId: analysts.resolvedCriticalOnly, loginAt: Date.now() };
      const r = await getJson("/api/system-status");
      ok(r.body.riskLevel === "nominal" && r.body.topActiveSeverity === null, `nominal with no top severity  [${r.body.riskLevel} / ${r.body.topActiveSeverity}]`);
      ok(r.body.recentAlerts === 0 && r.body.threatScore === 0, `zero active, zero score  [${r.body.recentAlerts} / ${r.body.threatScore}]`);
    }

    console.log("\n=== 4. the badge's field: critical ACTIVE offenses, from the counts aggregate ===");
    {
      SESSION = { nativeUserId: analysts.oneHighManyLows, loginAt: Date.now() };
      const r = await getJson("/api/offenses/counts");
      ok(r.status === 200, `GET /api/offenses/counts answers  [${r.status}]`);
      ok(r.body?.activeBySeverity?.critical === 0, `activeBySeverity.critical excludes the resolved critical  [${r.body?.activeBySeverity?.critical}]`);
      ok(r.body?.activeCritical === 1, `(activeCritical folds the active HIGH in — which is why the critical badge must not read it)  [${r.body?.activeCritical}]`);
    }
  } finally {
    server.close();
    await cleanup();
  }

  console.log("\n=== 5. the shell is bound to that contract ===");
  {
    const shell = stripComments(read("client/src/components/AppShell.tsx"));
    const routes = stripComments(read("server/routes.ts"));
    const risk = stripComments(read("server/lib/activeRisk.ts"));

    // The handler's own slice: from its registration to the next app.get.
    const ssAt = routes.indexOf('app.get(["/api/system-status", "/api/system/status"]');
    const ssEnd = routes.indexOf("app.get(", ssAt + 10);
    const handler = ssAt >= 0 ? routes.slice(ssAt, ssEnd > ssAt ? ssEnd : undefined) : "";
    ok(/const risk = summarizeActiveRisk\(\(offRows as any\)\.rows \?\? \[\]\);/.test(handler) && /topActiveSeverity: risk\.topActiveSeverity,\s*riskLevel: risk\.riskLevel,/.test(handler),
      "the route folds the GROUP BY rows through summarizeActiveRisk and serves riskLevel + topActiveSeverity");
    ok(handler.length > 0 && !/totalWeight \/ activeCount/.test(handler) && !/severityWeights/.test(handler),
      "…and the mean over active offenses is gone from the handler");
    ok(/if \(top === "critical"\) return "high";\s*if \(top === "high"\) return "elevated";\s*return "nominal";/.test(risk),
      "activeRisk.ts: critical → high, high → elevated, else nominal — the one mapping");

    ok(/const riskLevel = systemStatus\?\.riskLevel \?\? "nominal";/.test(shell) && /riskLevel === "high" \? \{ dot: "bg-red-500"/.test(shell) && /riskLevel === "elevated" \? \{ dot: "bg-amber-500"/.test(shell),
      "AppShell: the light reads riskLevel");
    ok(!/threatScore \?\? 0\) \* 10/.test(shell) && !/score > 70/.test(shell),
      "…and no longer scales an average ×10 against 70/40 thresholds");
    ok(/<Link\s+href=\{offenseQueueHref\(topSeverity\)\}[\s\S]{0,400}?data-testid="risk-light"/.test(shell),
      "…the light is a link into the queue that lit it");
    ok(/return severity === "critical" \|\| severity === "high" \? `\/offenses\?severity=\$\{severity\}` : "\/offenses";/.test(shell),
      "offenseQueueHref: critical/high → /offenses?severity=…, otherwise the bare active queue");

    // The bell is now the caller's personal inbox (client/src/components/
    // InboxBell.tsx); AppShell hands it the active-offense count and the
    // bare-queue href, and the menu's last row opens that queue and says
    // offenses, so the old contract holds one component down.
    const bell = read("client/src/components/InboxBell.tsx");
    ok(/<InboxBell activeOffenses=\{systemStatus\?\.recentAlerts \?\? 0\} offenseQueueHref=\{offenseQueueHref\(null\)\}/.test(shell)
       && /onSelect=\{\(\) => navigate\(offenseQueueHref\)\}[\s\S]{0,200}?data-testid="active-offense-queue-link"[\s\S]{0,400}?active offense\$\{activeOffenses === 1 \? "" : "s"\} in the queue/.test(bell),
      "the bell opens the active offense queue and says offenses");
    ok(!/href="\/siem-alerts"/.test(shell) && !/SIEM alerts — /.test(shell),
      "…and no longer sends the offense count to /siem-alerts");

    ok(/queryKey: \["\/api\/offenses\/counts"\],\s*staleTime: 60_000,\s*refetchInterval: 60_000,/.test(shell),
      "the sidebar badge polls every 60s");
    ok(/const criticalCount = offenseCounts\?\.activeBySeverity\?\.critical \?\? 0;/.test(shell),
      "…counts critical active offenses only (not activeCritical, which folds high in)");
    ok(/<Link href=\{offenseQueueHref\("critical"\)\}>[\s\S]{0,700}?data-testid="sidebar-critical-badge"/.test(shell),
      "…and is itself a link to the critical queue");
    ok(/const showBadge = isCriticalBadge && criticalCount > 0;/.test(shell) && !/<span className="shrink-0 rounded px-1\.5 py-0\.5 text-\[9px\] font-bold bg-red-500\/20/.test(shell),
      "…the inert span inside the page link is gone");

    const readme = (read("README.md") + "\n" + read("docs/API_QUICK_REFERENCE.md"));
    ok(/[Tt]he top-bar risk light is the \*\*most severe active offense\*\*/.test(readme),
      "README says what the risk light reads");
  }

  for (const t of Object.values(tenants)) {
    const residue = await tenantResidue(pool, t);
    ok(residue.total === 0, `no residue for ${t.slice(0, 8)}  ${JSON.stringify(residue.byTable)}`);
  }
  await pool.end();

  console.log(`\n=== risk-light-reads-the-worst-offense: ${passed} passed, ${failed} failed ===`);
  if (failed) { for (const f of failures) console.log(`  ✗ ${f}`); process.exitCode = 1; }
}

main().catch(async (e) => {
  console.error("gate crashed:", e);
  await cleanup().catch(() => {});
  await pool.end().catch(() => {});
  process.exitCode = 1;
});
