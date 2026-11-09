/**
 * The ROI dashboard counts every offense in the period.
 *
 * WHAT WAS WRONG. GET /api/calculated-roi-metrics read storage.getOffenses
 * (the 500 most recently UPDATED offenses) and filtered them by period in
 * JavaScript. On a tenant with more than 500 offenses every period figure —
 * offenses investigated, threats blocked, incidents resolved, the
 * false-positive rate, MTTD/MTTR and every dollar derived from them — covered
 * whichever 500 had been touched last. These are the numbers that end up in
 * a board deck.
 *
 * WHAT THIS PINS, live: 600 offenses; 560 in the last 30 days (520 resolved
 * malware, 30 open, 10 false positives), 40 older. The monthly figures count
 * all 560 — the list the old code folded over is 500 rows — the mean times
 * come from the resolved ones, the yearly figures count all 600. Source: the
 * route is the module's handler, the module counts in SQL and never reads
 * the capped list.
 *
 * Run: DATABASE_URL=… npx tsx tests/roi-metrics-count-every-offense-in-the-period.test.ts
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
  console.error("DATABASE_URL must be set — this gate drives the real route against a real database.");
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
  const base = `http://127.0.0.1:${(server.address() as any).port}`;
  const get = async (qs: string) => {
    const res = await fetch(`${base}/api/calculated-roi-metrics${qs}`, { headers: { "x-requested-with": "XMLHttpRequest" } });
    return { status: res.status, json: (await res.json().catch(() => null)) as any };
  };

  try {
    await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3)`, [tenantA, `roi-${S}`, `a-${S}@example.test`]);
    await pool.query(`INSERT INTO users (id, email, first_name, last_name, tenant_id, role) VALUES ($1,$2,'Ada','Lovelace',$3,'analyst')`, [ada, `ada-${S}@example.test`, tenantA]);
    const ms = 60_000, day = 86_400_000, now = Date.now();
    // (status, category, severity, createdAt, firstSeen, resolvedAt)
    type Row = [string, string, string, Date, Date, Date | null];
    const rows: Row[] = [];
    for (let i = 0; i < 520; i++) { const c = new Date(now - 10 * day - i * ms); rows.push(["resolved", "malware", "high", c, new Date(c.getTime() - 5 * ms), new Date(c.getTime() + 60 * ms)]); }
    for (let i = 0; i < 30; i++) { const c = new Date(now - 12 * day - i * ms); rows.push(["open", "phishing", "medium", c, new Date(c.getTime() - 5 * ms), null]); }
    for (let i = 0; i < 10; i++) { const c = new Date(now - 14 * day - i * ms); rows.push(["false_positive", "other", "low", c, new Date(c.getTime() - 5 * ms), null]); }
    for (let i = 0; i < 40; i++) { const c = new Date(now - 200 * day - i * ms); rows.push(["open", "intrusion", "high", c, new Date(c.getTime() - 5 * ms), null]); }
    for (let i = 0; i < rows.length; i += 100) {
      const chunk = rows.slice(i, i + 100);
      const values = chunk.map((_, k) => `($${k * 6 + 1},'${tenantA}','offense ${i + k} ${S}','seeded by the gate',$${k * 6 + 3},$${k * 6 + 2},'gate',$${k * 6 + 4},$${k * 6 + 5},$${k * 6 + 4},$${k * 6 + 6})`).join(",");
      // columns: id, tenant_id, title, description, severity, category, source, created_at, first_seen, last_updated, resolved_at  (+ status below)
      await pool.query(
        `INSERT INTO offenses (id, tenant_id, title, description, severity, category, source, created_at, first_seen, last_updated, resolved_at) VALUES ${values}`,
        chunk.flatMap((r) => [randomUUID(), r[1], r[2], r[3], r[4], r[5]]),
      );
      // status carries an enum; set it per row after the bulk insert
      for (const [k, r] of chunk.entries()) {
        await pool.query(`UPDATE offenses SET status = $1 WHERE tenant_id = $2 AND title = $3`, [r[0], tenantA, `offense ${i + k} ${S}`]);
      }
    }

    console.log("\n=== 1. the list the old code folded over is capped ===");
    const { storage } = await import("../server/storage");
    const capped = await storage.getOffenses(tenantA);
    ok(capped.length === 500, `storage.getOffenses answers 500 of 600  [got ${capped.length}]`);

    console.log("\n=== 2. the monthly figures count every offense in the period ===");
    const m = await get("?periodType=monthly");
    const j = m.json ?? {};
    ok(m.status === 200 && j.offensesInvestigated === 560, `560 offenses investigated  [got ${m.status}, ${j.offensesInvestigated}]`);
    ok(j.threatsBlocked === 520 && j.incidentsResolved === 520 && j.automatedResponsesCount === 520, `520 threats blocked / incidents resolved  [got ${j.threatsBlocked}, ${j.incidentsResolved}, ${j.automatedResponsesCount}]`);
    ok(j.malwareIncidentsBlocked === 520 && j.phishingAttacksBlocked === 0, `520 malware incidents blocked; the open phishing ones are not "blocked"  [got ${j.malwareIncidentsBlocked}, ${j.phishingAttacksBlocked}]`);
    ok(j.alertsGenerated === 560, `alertsGenerated is the period's offense count  [got ${j.alertsGenerated}]`);
    ok(j.falsePositivesReduced === Math.round(((560 - 10) / 560) * 100), `the false-positive rate uses the whole period  [got ${j.falsePositivesReduced}]`);
    ok(j.meanTimeToDetectMinutes === 5, `MTTD is 5 minutes  [got ${j.meanTimeToDetectMinutes}]`);
    ok(j.meanTimeToRespondMinutes === 60, `MTTR is 60 minutes  [got ${j.meanTimeToRespondMinutes}]`);
    ok(j.dataSource === "counts_measured_from_platform_data" && typeof j.assumptionsConfigured === "boolean", "the payload still says which half is measured");

    console.log("\n=== 3. the yearly figures reach the older ones too ===");
    const y = await get("?periodType=yearly");
    ok(y.status === 200 && y.json?.offensesInvestigated === 600 && y.json?.threatsBlocked === 520, `600 investigated, 520 blocked  [got ${y.json?.offensesInvestigated}, ${y.json?.threatsBlocked}]`);
    const d = await get("?periodType=daily");
    ok(d.status === 200 && d.json?.offensesInvestigated === 0 && d.json?.meanTimeToDetectMinutes === null, `a period with nothing in it counts 0 and has no mean time  [got ${d.json?.offensesInvestigated}, ${d.json?.meanTimeToDetectMinutes}]`);
    const junk = await get("?periodType=forever");
    ok(junk.status === 200 && junk.json?.periodType === "monthly", `an unknown period falls back to monthly  [got ${junk.json?.periodType}]`);

    console.log("\n=== 4. source ===");
    const rt = read("server/routes.ts");
    ok(/app\.get\("\/api\/calculated-roi-metrics", apiLimiter, isAuthenticated, enforceTenantIsolation, calculatedRoiMetricsHandler\);/.test(rt), "the route is the module's handler, behind the same guards");
    const mod = read("server/routes/roiMetrics.ts");
    ok(/GROUP BY 1, 2, 3/.test(mod) && /COALESCE\(created_at, first_seen\) >= \$\{periodStart\}/.test(mod), "the module counts the period in SQL, by the period rule the handler always used");
    ok(!/getOffenses\(/.test(mod) && !/getOffenses\(tenantId\)[\s\S]{0,600}periodOffenses/.test(rt), "…and neither reads the capped list");
    ok(/FILTER \(WHERE detect_min > 0 AND detect_min < 10000\)/.test(mod) && /FILTER \(WHERE respond_min > 0 AND respond_min < 100000\)/.test(mod), "the mean times keep the sanity bounds");
    ok(/ROI dashboard counts every offense in the period/.test(read("README.md")), "README says so");
  } finally {
    server.close();
    await purgeTenant(pool, tenantA);
    const res = await tenantResidue(pool, tenantA);
    console.log("\n=== 5. nothing leaked ===");
    ok(res.total === 0, `the scratch tenant is gone  [residue ${res.total}]`);
    await pool.end();
  }

  console.log(`\n${"═".repeat(60)}\n  roi-metrics-count-every-offense-in-the-period: ${passed} passed, ${failed} failed\n${"═".repeat(60)}`);
  if (failed) { for (const f of failures) console.log(`  ✗ ${f}`); process.exitCode = 1; }
}
main().catch((e) => { console.error(e); process.exit(1); });
