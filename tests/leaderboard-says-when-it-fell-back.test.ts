/**
 * The SOC Metrics leaderboard says when it fell back to the All Time board.
 *
 * WHAT WAS WRONG. GET /api/soc-metrics/leaderboard?period=monthly falls
 * back to all_time rows when the month has none — reasonable — but answered
 * a bare array, so soc-metrics.tsx rendered all-time standings under its
 * "This Month" toggle with nothing saying so.
 *
 * WHAT THIS PINS, live: a tenant with only all-time standings asked for
 * monthly gets X-Leaderboard-Period: all_time and those rows; once a monthly
 * row exists the header says monthly and the rows are the month's, not the
 * all-time ones; all_time asked for is all_time. Source: the page reads the
 * header and renders the fallback note only when it differs.
 *
 * Run: DATABASE_URL=… npx tsx tests/leaderboard-says-when-it-fell-back.test.ts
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

const pool = new pg.Pool({ connectionString: DATABASE_URL, max: 4 });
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
  const { registerSOCGamificationRoutes } = await import("../server/socGamificationRoutes");
  registerSOCGamificationRoutes(app as any);
  const server = app.listen(0, "127.0.0.1");
  await new Promise<void>((r) => server.once("listening", () => r()));
  const base = `http://127.0.0.1:${(server.address() as any).port}`;
  const get = async (period: string) => {
    const res = await fetch(`${base}/api/soc-metrics/leaderboard?period=${period}`, { headers: { "x-requested-with": "XMLHttpRequest" } });
    const json: any = await res.json().catch(() => null);
    return { status: res.status, rows: (Array.isArray(json) ? json : []) as any[], answered: res.headers.get("x-leaderboard-period") };
  };

  try {
    await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3)`, [tenantA, `board-A-${S}`, `a-${S}@example.test`]);
    await pool.query(`INSERT INTO users (id, email, first_name, last_name, tenant_id, role) VALUES ($1,$2,'Ada','Lovelace',$3,'analyst')`, [ada, `ada-${S}@example.test`, tenantA]);
    const seed = (periodType: string, score: number) =>
      pool.query(`INSERT INTO soc_analyst_metrics (tenant_id, user_id, period_start, period_end, period_type, score) VALUES ($1,$2,now() - interval '30 days',now(),$3,$4)`, [tenantA, ada, periodType, score]);
    await seed("all_time", 50);

    console.log("\n=== 1. the month has no standings: the route answers All Time and SAYS so ===");
    const fell = await get("monthly");
    ok(fell.status === 200 && fell.rows.length === 1 && fell.rows[0].score === 50, `the all-time row is served  [got ${fell.status}, ${fell.rows.length} row(s), score ${fell.rows[0]?.score}]`);
    ok(fell.answered === "all_time", `X-Leaderboard-Period is all_time  [got ${fell.answered}]`);

    console.log("\n=== 2. the month has standings: the month is served and named ===");
    await seed("monthly", 7);
    const month = await get("monthly");
    ok(month.status === 200 && month.rows.length === 1 && month.rows[0].score === 7, `the monthly row is served, not the all-time one  [got ${month.rows.length} row(s), score ${month.rows[0]?.score}]`);
    ok(month.answered === "monthly", `X-Leaderboard-Period is monthly  [got ${month.answered}]`);
    const all = await get("all_time");
    ok(all.status === 200 && all.rows[0]?.score === 50 && all.answered === "all_time", `all_time asked for is all_time  [got score ${all.rows[0]?.score}, ${all.answered}]`);

    console.log("\n=== 3. source ===");
    const rt = read("server/socGamificationRoutes.ts");
    ok(/let answeredPeriod = safePeriod;[\s\S]{0,120}?answeredPeriod = "all_time";/.test(rt) && /res\.setHeader\("X-Leaderboard-Period", answeredPeriod\);/.test(rt), "the route names the period it answered in X-Leaderboard-Period");
    const page = read("client/src/pages/soc-metrics.tsx");
    ok(/answeredPeriod: r\.headers\.get\("X-Leaderboard-Period"\) \|\| period/.test(page), "the page reads the header");
    ok(/const fellBackToAllTime = !!board && period !== "all_time" && board\.answeredPeriod === "all_time";/.test(page), "…and knows when the answer is not the period it asked for");
    ok(/\{fellBackToAllTime && !isLoading && \(\s*<p[^>]*data-testid="leaderboard-period-fallback"/.test(page) && /this is the All Time board/.test(page), "…and says so above the board");
    ok(/says when it is showing the All Time board/.test(read("README.md")), "README says so");
  } finally {
    server.close();
    await pool.query(`DELETE FROM soc_analyst_metrics WHERE tenant_id = $1`, [tenantA]);
    await purgeTenant(pool, tenantA);
    const res = await tenantResidue(pool, tenantA);
    console.log("\n=== 4. nothing leaked ===");
    ok(res.total === 0, `the scratch tenant is gone  [residue ${res.total}]`);
    await pool.end();
  }

  console.log(`\n${"═".repeat(60)}\n  leaderboard-says-when-it-fell-back: ${passed} passed, ${failed} failed\n${"═".repeat(60)}`);
  if (failed) { for (const f of failures) console.log(`  ✗ ${f}`); process.exitCode = 1; }
}
main().catch((e) => { console.error(e); process.exit(1); });
