/**
 * Alert-trends LOW fix — the per-day series and the summary totals now agree.
 *
 * GET /api/siem/metrics/alert-trends (server/routes/productionSiem.ts) fetched
 * alerts from `now - days*24h` — a window that straddles a PARTIAL extra calendar
 * day at the start — then initialised the per-day series with only `days` date
 * keys ending today. Rows on that boundary day were counted by the summary
 * (reduced from trendRows) but silently DROPPED from the series (their DATE key
 * wasn't initialised, `if (dailyTrends[row.date])` skipped them). Result: the
 * chart's day series always under-counted vs summary.totalAlerts.
 *
 * Fix: (1) the query window is aligned to whole UTC days (UTC midnight,
 * days-1 back), so every fetched row's DATE key is in the series; (2) the summary
 * is built FROM the filled series, so the two views are consistent by
 * construction even if keying ever skews again.
 *
 * Proven LIVE against real Postgres: seeded boundary-day + in-window alerts, then
 * the OLD pipeline (faithful reimplementation, same SQL group-by) reproduces the
 * divergence while the FIXED pipeline (same expressions as the shipped handler)
 * agrees and counts every in-window row. Source invariants pin the handler.
 *
 * Usage: DATABASE_URL=postgresql://exsiem:exsiem@localhost:5432/exsiem npx tsx tests/alert-trends-consistency.test.ts
 */
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://exsiem:exsiem@localhost:5432/exsiem";
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-secret-at-least-16-chars";

import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";
import { randomUUID } from "crypto";

const __dirname = dirname(fileURLToPath(import.meta.url));
const read = (rel: string) => readFileSync(join(__dirname, "..", rel), "utf8");

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const TENANT = "aaaa3333-alert-trends-consis-tst";
const DAYS = 7;

async function main() {
  const { db } = await import("../server/db");
  const { sql } = await import("drizzle-orm");

  await db.execute(sql`INSERT INTO tenants (id, name, contact_email) VALUES (${TENANT}, 'alert trends', 't@test') ON CONFLICT (id) DO NOTHING`);
  const cleanup = () => db.execute(sql.raw(`DELETE FROM alerts WHERE tenant_id='${TENANT}'`)).catch(() => {});
  await cleanup();

  const seed = async (createdAt: string, severity: string) => {
    await db.execute(sql`
      INSERT INTO alerts (id, tenant_id, title, severity, category, status, created_at)
      VALUES (${randomUUID()}, ${TENANT}, 'trend probe', ${severity}, 'other', 'new', ${createdAt}::timestamp)`);
  };

  const now = new Date();
  const iso = (ms: number) => new Date(ms).toISOString().replace("T", " ").replace("Z", "");
  const DAY = 24 * 60 * 60 * 1000;
  const todayUtcMidnight = Date.parse(now.toISOString().split("T")[0]);

  // 3 alerts today, 2 alerts three days ago — squarely inside both windows.
  await seed(iso(now.getTime() - 60_000), "critical");
  await seed(iso(now.getTime() - 120_000), "high");
  await seed(iso(now.getTime() - 180_000), "low");
  await seed(iso(todayUtcMidnight - 3 * DAY + 5 * 3600_000), "medium");
  await seed(iso(todayUtcMidnight - 3 * DAY + 6 * 3600_000), "medium");
  // The boundary trap: an alert on the PARTIAL extra calendar day the old window
  // straddles — inside `now - 7*24h` but on the 8th distinct calendar date.
  // (Only exists when `now` isn't exactly midnight; place it just inside the old
  // window's start.)
  const oldStart = now.getTime() - DAYS * DAY;
  const boundaryTs = oldStart + Math.min(30 * 60_000, Math.max(1, todayUtcMidnight - (DAYS - 1) * DAY - oldStart - 60_000));
  const boundaryOnExtraDay = new Date(boundaryTs).toISOString().split("T")[0] !==
    new Date(todayUtcMidnight - (DAYS - 1) * DAY).toISOString().split("T")[0];
  await seed(iso(boundaryTs), "high");

  // Shared SQL aggregation (identical to the handler's group-by).
  const fetchRows = async (startDate: Date) => {
    const r = await db.execute(sql`
      SELECT DATE(created_at) AS date, COUNT(*)::int AS total,
             COUNT(CASE WHEN severity = 'critical' THEN 1 END)::int AS critical,
             COUNT(CASE WHEN severity = 'high' THEN 1 END)::int AS high,
             COUNT(CASE WHEN severity = 'medium' THEN 1 END)::int AS medium,
             COUNT(CASE WHEN severity = 'low' THEN 1 END)::int AS low
      FROM alerts WHERE tenant_id = ${TENANT} AND created_at >= ${iso(startDate.getTime())}::timestamp
      GROUP BY DATE(created_at) ORDER BY DATE(created_at)`);
    return ((r as any).rows as any[]).map(x => ({ ...x, date: typeof x.date === "string" ? x.date : new Date(x.date).toISOString().split("T")[0] }));
  };
  const buildSeries = (rows: any[]) => {
    const dailyTrends: Record<string, any> = {};
    for (let i = 0; i < DAYS; i++) {
      const dateKey = new Date(now.getTime() - i * DAY).toISOString().split("T")[0];
      dailyTrends[dateKey] = { date: dateKey, total: 0, critical: 0, high: 0, medium: 0, low: 0 };
    }
    for (const row of rows) if (row.date && dailyTrends[row.date]) dailyTrends[row.date] = { ...row };
    return dailyTrends;
  };

  console.log("\n=== the OLD pipeline reproduces the divergence (proves the test discriminates) ===");
  {
    const rows = await fetchRows(new Date(oldStart));                       // old: raw now-7d window
    const series = buildSeries(rows);
    const summaryTotal = rows.reduce((s, r) => s + r.total, 0);             // old: summary from trendRows
    const seriesTotal = Object.values(series).reduce((s: number, d: any) => s + d.total, 0);
    ok(boundaryOnExtraDay, "the boundary alert landed on the extra (8th) calendar date the old window straddles");
    ok(summaryTotal === 6, `old summary counts all 6 alerts (got ${summaryTotal})`);
    ok(seriesTotal === 5, `old series drops the boundary-day alert (got ${seriesTotal})`);
    ok(summaryTotal !== seriesTotal, "old pipeline: series and summary DISAGREE (the bug)");
  }

  console.log("\n=== the FIXED pipeline agrees with itself and drops nothing ===");
  {
    // Same expressions as the shipped handler: UTC-day-aligned window, summary from series.
    const startDate = new Date(Date.parse(now.toISOString().split("T")[0]) - (DAYS - 1) * DAY);
    const rows = await fetchRows(startDate);
    const series = buildSeries(rows);
    let totalAlerts = 0;
    const sev = { critical: 0, high: 0, medium: 0, low: 0 };
    for (const d of Object.values(series) as any[]) {
      totalAlerts += d.total; sev.critical += d.critical; sev.high += d.high; sev.medium += d.medium; sev.low += d.low;
    }
    const rowTotal = rows.reduce((s, r) => s + r.total, 0);
    ok(rowTotal === totalAlerts, `no fetched row falls outside the series (rows ${rowTotal} == summary ${totalAlerts})`);
    ok(totalAlerts === 5, `fixed window covers exactly the ${DAYS} charted days (got ${totalAlerts}; the extra-day alert is outside BOTH views consistently)`);
    ok(sev.critical === 1 && sev.high === 1 && sev.medium === 2 && sev.low === 1,
      `severity breakdown from the series matches the seed (got c${sev.critical}/h${sev.high}/m${sev.medium}/l${sev.low})`);
  }

  console.log("\n=== source invariants: the shipped handler carries the fix ===");
  {
    const ps = read("server/routes/productionSiem.ts");
    const start = ps.indexOf('"/metrics/alert-trends"');
    const block = ps.slice(start, start + 4200);
    ok(start > 0, "found the alert-trends handler");
    ok(/const startDate = new Date\(Date\.parse\(now\.toISOString\(\)\.split\('T'\)\[0\]\) - \(days - 1\) \* 24 \* 60 \* 60 \* 1000\)/.test(block),
      "query window is aligned to whole UTC days (no straddled partial day)");
    ok(!/now\.getTime\(\) - days \* 24 \* 60 \* 60 \* 1000/.test(block),
      "the old partial-day window expression is gone");
    ok(/const seriesDays = Object\.values\(dailyTrends\)/.test(block) && /totalAlerts \+= d\.total/.test(block),
      "summary totals are built FROM the filled series (consistent by construction)");
    ok(!/trendRows\.reduce\(/.test(block), "summary no longer reduces over raw trendRows");
  }

  await cleanup();
  console.log(`\n=== alert-trends-consistency: ${passed} passed, ${failed} failed ===`);
  if (failed > 0) { console.log("❌ FAILURES"); process.exit(1); }
  console.log("✅ alert-trends per-day series and summary agree; the window covers exactly the charted days.");
  process.exit(0);
}
main().catch((e) => { console.error("FATAL", e); process.exit(1); });
