/**
 * The Billing period selector drives the usage figures.
 *
 * WHAT WAS WRONG. billing-dashboard.tsx offered Current Period, Last Month,
 * This Quarter and This Year, and the selection changed nothing but the
 * exported CSV's filename: /api/billing/usage was fixed at the last 30 days.
 * And the Storage tile called pg_total_relation_size('security_logs') — the
 * whole log table, every tenant — "Storage Used".
 *
 * WHAT THIS PINS. billingPeriodWindow says what each period covers (fixed
 * clocks, so the calendar arithmetic is exact); live, rows seeded inside and
 * outside each window are counted by ?period= exactly as the helper predicts;
 * the payload names the window; the page keys its query on the selection
 * and labels the chart and the tiles with it; the storage tile says what it
 * measures.
 *
 * Run: DATABASE_URL=… npx tsx tests/billing-period-selector-drives-usage.test.ts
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
import { purgeTenant, tenantResidue } from "./_tenant-cleanup";
import { stripCommentsUnlessProse } from "./_strip-comments";
import { billingPeriodWindow, inBillingWindow, BILLING_PERIODS } from "../server/billingPeriod";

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

console.log("\n=== 1. what each period covers (fixed clocks) ===");
{
  const sep = new Date("2026-09-27T12:00:00Z");
  const last = billingPeriodWindow("last", sep);
  ok(last.since.toISOString() === "2026-08-01T00:00:00.000Z" && last.until?.toISOString() === "2026-09-01T00:00:00.000Z", `last month from 27 Sep is [1 Aug, 1 Sep)  [${last.since.toISOString()} → ${last.until?.toISOString()}]`);
  const q = billingPeriodWindow("quarter", sep);
  ok(q.since.toISOString() === "2026-07-01T00:00:00.000Z" && q.until === null, "this quarter from 27 Sep starts 1 Jul and runs to now");
  const y = billingPeriodWindow("year", sep);
  ok(y.since.toISOString() === "2026-01-01T00:00:00.000Z" && y.until === null, "this year starts 1 Jan and runs to now");
  const cur = billingPeriodWindow("current", sep);
  ok(cur.since.getTime() === sep.getTime() - 30 * 86_400_000 && cur.until === null && cur.label === "Last 30 days", "current is the last 30 days, as the route always answered");
  const jan = billingPeriodWindow("last", new Date("2026-01-15T00:00:00Z"));
  ok(jan.since.toISOString() === "2025-12-01T00:00:00.000Z" && jan.until?.toISOString() === "2026-01-01T00:00:00.000Z", "last month from January is December of the year before");
  ok(billingPeriodWindow("bogus", sep).period === "current" && billingPeriodWindow(undefined, sep).period === "current", "an unknown or missing period is the current one");
  ok(inBillingWindow(last, new Date("2026-08-31T23:59:59Z")) && !inBillingWindow(last, new Date("2026-09-01T00:00:00Z")), "the window's end is exclusive");
}

const pool = new pg.Pool({ connectionString: DATABASE_URL, max: 8 });
const S = randomUUID().slice(0, 8);
const tenantA = randomUUID();
const admin = randomUUID();

async function main() {
  const app = express();
  app.use(express.json());
  app.use((req: any, _res, next) => {
    req.session = { nativeUserId: admin, loginAt: Date.now(), destroy: (cb?: any) => cb && cb(), save: (cb?: any) => cb && cb() };
    next();
  });
  const { registerRoutes } = await import("../server/routes");
  await registerRoutes(app as any);
  const server = app.listen(0, "127.0.0.1");
  await new Promise<void>((r) => server.once("listening", () => r()));
  const base = `http://127.0.0.1:${(server.address() as any).port}`;
  const get = async (qs: string) => {
    const res = await fetch(`${base}/api/billing/usage${qs}`, { headers: { "x-requested-with": "XMLHttpRequest" } });
    return { status: res.status, json: (await res.json().catch(() => null)) as any };
  };

  try {
    await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3)`, [tenantA, `bill-${S}`, `a-${S}@example.test`]);
    await pool.query(`INSERT INTO users (id, email, first_name, last_name, tenant_id, role) VALUES ($1,$2,'Ada','Admin',$3,'admin')`, [admin, `admin-${S}@example.test`, tenantA]);
    // One row just inside each window's start, one just before it, and one now.
    const now = new Date();
    const stamps: Date[] = [new Date(now.getTime() - 60_000)];
    for (const p of BILLING_PERIODS) {
      const w = billingPeriodWindow(p, now);
      stamps.push(new Date(w.since.getTime() + 3_600_000), new Date(w.since.getTime() - 3_600_000));
      if (w.until) stamps.push(new Date(w.until.getTime() - 3_600_000), new Date(w.until.getTime() + 3_600_000));
    }
    for (const [i, ts] of stamps.entries()) {
      await pool.query(`INSERT INTO security_logs (id, tenant_id, source, level, category, message, timestamp) VALUES ($1,$2,'gate','info','security',$3,$4)`, [randomUUID(), tenantA, `row ${i} ${S}`, ts]);
    }

    console.log("\n=== 2. ?period= counts what the window covers, and nothing else ===");
    for (const p of BILLING_PERIODS) {
      const w = billingPeriodWindow(p, now);
      const expected = stamps.filter((t) => inBillingWindow(w, t)).length;
      const r = await get(`?period=${p}`);
      ok(r.status === 200 && r.json?.logsIngested === expected, `${p}: ${expected} of ${stamps.length} rows  [got ${r.status}, ${r.json?.logsIngested}]`);
      // "current" anchors periodStart to the SERVER's request-time now (a few ms
      // after the gate computed its own w), so allow a small skew there; every
      // other period anchors to a calendar boundary and must match exactly.
      const startOk = p === "current"
        ? Math.abs(new Date(r.json?.periodStart).getTime() - w.since.getTime()) < 5_000
        : r.json?.periodStart === w.since.toISOString();
      ok(r.json?.period === p && r.json?.periodLabel === w.label && startOk, `…and the payload names the window  [${r.json?.period}, ${r.json?.periodLabel}]`);
    }
    const bare = await get("");
    const cur = billingPeriodWindow("current", now);
    ok(bare.status === 200 && bare.json?.period === "current" && bare.json?.logsIngested === stamps.filter((t) => inBillingWindow(cur, t)).length, "no ?period is the current one (the last 30 days)");
    ok(bare.json?.storageScope === "log_table_all_tenants", `the storage figure says what it measures  [got ${bare.json?.storageScope}]`);

    console.log("\n=== 3. source ===");
    const page = read("client/src/pages/billing-dashboard.tsx");
    ok(/queryKey: \["\/api\/billing\/usage", selectedPeriod\],\s*queryFn: \(\) => apiJson<any>\(`\/api\/billing\/usage\?period=\$\{encodeURIComponent\(selectedPeriod\)\}`\),/.test(page), "the page keys the usage query on the selection and sends it");
    ok(/periodLabel:\s*d\?\.periodLabel \?\? "Last 30 days",/.test(page) && /\{ month: usageMetrics\.periodLabel, logs: usageMetrics\.logsProcessed/.test(page), "…the chart is labelled with the window");
    ok(/data-testid="usage-period-label"/.test(page), "…and the tiles say which period they show");
    ok(/Log table on disk \(all tenants\)/.test(page) && !/>Storage Used</.test(page), "the storage tile says it is the whole log table");
    const route = read("server/routes/missingRoutes.ts");
    ok(/const win = billingPeriodWindow\(req\.query\.period\);/.test(route) && !/period: "last_30_days",/.test(route), "the route reads ?period through the shared helper");
    ok((route.match(/inWindow\(/g) || []).length === 5, `…and every one of the five usage counts is windowed  [${(route.match(/inWindow\(/g) || []).length} uses]`);
    ok(/Billing\*\* \(`\/billing`\)/.test(read("README.md")) && /period selector drives the usage figures/.test(read("README.md")), "README says so");
  } finally {
    server.close();
    await purgeTenant(pool, tenantA);
    const res = await tenantResidue(pool, tenantA);
    console.log("\n=== 4. nothing leaked ===");
    ok(res.total === 0, `the scratch tenant is gone  [residue ${res.total}]`);
    await pool.end();
  }

  console.log(`\n${"═".repeat(60)}\n  billing-period-selector-drives-usage: ${passed} passed, ${failed} failed\n${"═".repeat(60)}`);
  if (failed) { for (const f of failures) console.log(`  ✗ ${f}`); process.exitCode = 1; }
}
main().catch((e) => { console.error(e); process.exit(1); });
