/** ExSIEM — release regression test. */
/**
 * A broad search on the Query screen does not wait for an exact count.
 *
 * WHERE THIS CAME FROM. Every raw-row query counted its matches with an exact
 * `count(*)` on the hot tier, which reads every matching row: about 100 ms per
 * 720,000 matches on a 1.2M-row copy, so seconds for "everything this week" on
 * a large tenant — to print a number nobody pages to. The historical tier has
 * stopped at a match cap (EXQL_CH_TOTAL_CAP) and said "at least N" since the
 * bounded-count work; the hot tier never did.
 *
 * WHAT CHANGED. `executeExQL(…, { boundedHotCount: true })` counts one row
 * past the cap and stops (15–27 ms on the same table). The total is then the
 * cap, and the plan carries `totalCountIsLowerBound`, which the Query screen
 * already prints as "at least N" and pages past. It is OPT-IN: the Query screen
 * asks for it (`boundedCount: true` in the request); a scheduled search, a
 * hunt, the agent and any API client that does not ask keep the exact number,
 * because they read `totalCount` as a number — a saved search alerts on it.
 *
 * WHAT THIS HOLDS, against a real database with the cap set to 500 and 1,300
 * rows seeded:
 *   1. by default the total is exact and nothing is labelled;
 *   2. bounded, the total is the cap, labelled a lower bound, with a whole page —
 *      and the statement sent to the database is itself LIMITed;
 *   3. a bounded query matching fewer rows than the cap is exact and unlabelled;
 *   4. rows past the cap are still reachable by offset;
 *   5. a post-processed result (dedup) is its own number, not a floor;
 *   6. `exactCounts` wins;
 *   7. only the two interactive routes pass it, and only when asked.
 *
 * Shown to fail: drop the `.limit(_hotCap + 1)` from the bounded count.
 *
 * Run: DATABASE_URL=… npx tsx tests/exql-hot-count-stops-at-the-cap.test.ts
 */
import { randomUUID } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { requireLiveDb } from "./_require-live-db";

if (!requireLiveDb("the ExQL bounded hot-tier count exercise")) process.exit(0);
process.env.SESSION_SECRET ??= "x".repeat(48);
process.env.FIELD_ENCRYPTION_KEY ??= "x".repeat(64);
// Read once when the engine module loads — so it is set before the import below.
process.env.EXQL_CH_TOTAL_CAP = "500";

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

const pg = (await import("pg")).default;
const { purgeTenant } = await import("./_tenant-cleanup");
const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL });
const TENANT = `exql-hotcap-${randomUUID().slice(0, 8)}`;
const TOTAL = 1300, CAP = 500, WARN = 130; // every tenth row is `warn`

async function seed(): Promise<void> {
  await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3) ON CONFLICT (id) DO NOTHING`,
    [TENANT, "exql hot-count probe", `${TENANT}@example.test`]);
  await pool.query(
    `INSERT INTO security_logs (id, tenant_id, timestamp, source, level, category, message, source_ip, port, protocol, action, "user")
     SELECT $1 || '-' || i, $1, now() - (i * interval '1 minute'), 'sshd',
            CASE WHEN i % 10 = 3 THEN 'warn' ELSE 'info' END, 'authentication',
            'Accepted password for svc_x from 10.0.0.5 port 4242 ssh2', '10.0.0.5', 22, 'tcp', 'allow', 'svc_x'
     FROM generate_series(0, $2::int) AS g(i)`,
    [TENANT, TOTAL - 1],
  );
}

async function main(): Promise<void> {
  const { executeExQL } = await import("../server/exqlEngine");
  // Every statement the engine sends, so the test can see HOW it counted: a
  // capped answer computed from an unbounded count would look the same from
  // the outside and cost exactly what this change is meant to save.
  const dbMod = await import("../server/db") as Record<string, any>;
  const sent: string[] = [];
  for (const p of Object.values(dbMod)) {
    if (!p || typeof p !== "object" || typeof p.query !== "function" || typeof p.connect !== "function") continue;
    const orig = p.query.bind(p);
    p.query = (...args: any[]) => { const t = typeof args[0] === "string" ? args[0] : args[0]?.text; if (typeof t === "string") sent.push(t); return orig(...args); };
  }
  const counts = () => sent.filter((t) => /count\(\*\)/i.test(t) && /security_logs/.test(t));
  const run = async (q: string, opts?: { boundedHotCount?: boolean; exactCounts?: boolean }, offset = 0) => { sent.length = 0; return await executeExQL(q, TENANT, offset, opts) as any; };
  try {
    await purgeTenant(pool as any, TENANT).catch(() => undefined);
    await seed();

    console.log("\n=== 1. by default the count is exact ===");
    {
      const r = await run("last 2d | head 50");
      ok(r.success && r.totalCount === TOTAL, `totalCount is every match  [${r.totalCount}]`);
      ok(!r.plan?.totalCountIsLowerBound, "and it is not labelled a lower bound");
      ok(counts().length === 1 && !/limit/i.test(counts()[0]), `counted with one plain count(*)  [${counts().length} count statement(s)]`);
    }

    console.log("\n=== 2. bounded: it stops at the cap and says so ===");
    {
      const r = await run("last 2d | head 50", { boundedHotCount: true });
      ok(r.success && r.totalCount === CAP, `totalCount is the cap  [${r.totalCount}]`);
      ok(r.plan?.totalCountIsLowerBound === true, "the plan labels it a lower bound — the screen prints \"at least\"");
      ok(/EXQL_CH_TOTAL_CAP=500/.test(String(r.plan?.reason)) && /LOWER BOUND/.test(String(r.plan?.reason)), `and names the setting that set it  [${String(r.plan?.reason).slice(-110)}]`);
      ok(r.rows.length === 50 && !r.plan?.incomplete, "the page itself is whole — only the number is a floor");
      ok(counts().length === 1 && /from \(select[\s\S]*security_logs[\s\S]*limit \$\d+\)/i.test(counts()[0]),
        `and the database was asked to stop: the count reads from a LIMITed subquery  [${(counts()[0] ?? "").replace(/\s+/g, " ").slice(0, 70)}…]`);
    }

    console.log("\n=== 3. bounded, but fewer matches than the cap: exact ===");
    {
      const r = await run("last 2d level=warn | head 50", { boundedHotCount: true });
      ok(r.success && r.totalCount === WARN, `totalCount is every match  [${r.totalCount}]`);
      ok(!r.plan?.totalCountIsLowerBound, "and it is not labelled");
    }

    console.log("\n=== 4. rows past the cap are still there to page to ===");
    {
      const r = await run("last 2d | head 50", { boundedHotCount: true }, 900);
      ok(r.success && r.rows.length === 50, `offset 900 returns a full page  [${r.rows.length}]`);
      const last = await run("last 2d | head 50", { boundedHotCount: true }, 1280);
      ok(last.success && last.rows.length === 20, `and the last page is the last 20 rows  [${last.rows.length}]`);
    }

    console.log("\n=== 5. a post-processed result is its own number ===");
    {
      const r = await run("last 2d | dedup level", { boundedHotCount: true });
      ok(r.success && r.rows.length === 2 && r.totalCount === 2, `dedup level leaves two rows and says two  [${r.rows.length}, ${r.totalCount}]`);
      ok(!r.plan?.totalCountIsLowerBound, "not \"at least 2\"");
    }

    console.log("\n=== 6. an exact count, when asked for, wins ===");
    {
      const r = await run("last 2d | head 50", { boundedHotCount: true, exactCounts: true });
      ok(r.success && r.totalCount === TOTAL && !r.plan?.totalCountIsLowerBound, `exactCounts gives every match  [${r.totalCount}]`);
    }

    console.log("\n=== 7. who asks for it ===");
    {
      const ROOT = path.resolve(import.meta.dirname, "..");
      const read = (p: string) => fs.readFileSync(path.join(ROOT, p), "utf8").replace(/\/\*[\s\S]*?\*\//g, "").replace(/^\s*\/\/.*$/gm, "");
      const routes = read("server/routes/featureRoutes.ts");
      ok((routes.match(/executeExQL\(enriched, tenantId, pageOffset, \{ boundedHotCount: req\.body\?\.boundedCount === true \}\)/g) ?? []).length === 2,
        "the two structured query routes pass it only when the request asks");
      const others = ["server/savedSearches.ts", "server/huntWorkbenchRoutes.ts", "server/threatHuntingRoutes.ts", "server/agenticAI.ts", "server/inheritedSavedSearches.ts", "server/routes.ts"];
      const asking = others.filter((f) => /boundedHotCount/.test(read(f)));
      ok(asking.length === 0, `scheduled searches, hunts, the agent and natural-language search keep the exact count${asking.length ? `  [${asking.join(", ")}]` : ""}`);
      const page = read("client/src/pages/exql-explorer.tsx");
      ok((page.match(/"\/api\/exql\/execute", "POST", \{ query: [^}]*boundedCount: true \}/g) ?? []).length === 2 && /totalCountIsLowerBound \? "at least " : ""/.test(page),
        "the Query screen asks for it on both of its calls, and prints \"at least\"");
    }
  } finally {
    await purgeTenant(pool as any, TENANT).catch(() => undefined);
    await pool.query(`DELETE FROM tenants WHERE id = $1`, [TENANT]).catch(() => undefined);
    await pool.end().catch(() => undefined);
  }
  console.log(`\n${failed === 0 ? "✅" : "❌"} exql-hot-count-stops-at-the-cap: ${passed} passed, ${failed} failed`);
  if (failed) { console.log("FAILURES:\n - " + failures.join("\n - ")); process.exit(1); }
  process.exit(0);
}

void main().catch((err) => { console.error(err); process.exit(1); });
