/**
 * Log Search's Time Range and Level/Category/Source dropdowns reach the query
 * the engine actually parses — for a pipe-first query and for a non-logs source.
 *
 * WHAT WAS WRONG. Two silent rewrites of typed ExQL in POST /api/logs/ai-search:
 *
 *   (a) The dropdown window was added only when queryHasExplicitTimeToken()
 *       said the query had none — but that function parsed the query, and the
 *       parser prepended `last 24h | ` to any pipe-first query (`where …`,
 *       `top …`, `count by …`), so for those it always answered "has a token"
 *       and the dropdown was never applied. `where user = "bob"` with the
 *       dropdown on 7 days ran over 24 hours, and a three-day-old event came
 *       back as a confident zero.
 *   (b) The Level/Category/Source dropdowns were put IN FRONT of the query as
 *       text, so `alerts severity:high` with Level = error became
 *       `level:error alerts severity:high`; the source router is anchored at
 *       the start of the base segment, so the query ran against the logs
 *       table instead of alerts.
 *
 * HOW IT IS CHECKED. The REAL route over HTTP against a real database (express
 * + a stand-in session + registerRoutes, the harness every route gate here
 * uses). The response's `query` is the ExQL the route executed, so the
 * placement is asserted on what ran, and a seeded three-day-old event proves
 * the 7-day window was honoured rather than inferred from the text.
 *
 * Run: DATABASE_URL=… npx tsx tests/log-search-dropdowns-reach-the-parsed-query.test.ts
 *
 * #StumpIndustriesLLC;)
 */
import express from "express";
import { randomUUID } from "node:crypto";
import pg from "pg";
import { purgeTenant, tenantResidue } from "./_tenant-cleanup";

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
const tenantId = randomUUID();
const userId = randomUUID();
const user = `bob-${S}`;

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
    await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3)`, [tenantId, `dd-${S}`, `dd-${S}@example.test`]);
    await pool.query(
      `INSERT INTO users (id, email, first_name, last_name, tenant_id, role, is_active) VALUES ($1,$2,'A','B',$3,'analyst',true)`,
      [userId, `dd-user-${S}@example.test`, tenantId]);
    // One event three days old: inside a 7-day window, outside 24 hours.
    await pool.query(
      `INSERT INTO security_logs (id, tenant_id, timestamp, source, level, message, category, "user") VALUES ($1,$2,$3,'sshd','info',$4,'authentication',$5)`,
      [randomUUID(), tenantId, new Date(Date.now() - 3 * 86400000), `three days ago ${S}`, user]);
    SESSION = { nativeUserId: userId, loginAt: Date.now() };

    async function search(body: Record<string, unknown>) {
      const res = await fetch(`http://127.0.0.1:${port}/api/logs/ai-search`, {
        method: "POST", headers: { "content-type": "application/json" },
        body: JSON.stringify({ executionMode: "deterministic", ...body }),
      });
      const text = await res.text();
      let parsed: any; try { parsed = JSON.parse(text); } catch { parsed = { raw: text }; }
      return { status: res.status, body: parsed };
    }

    console.log("\n=== 1. a pipe-first query gets the dropdown window as its base ===");
    {
      const q = `where user = "${user}"`;
      const seven = await search({ query: q, timeRange: "7d" });
      ok(seven.status === 200, `the search succeeds  [${seven.status}: ${JSON.stringify(seven.body).slice(0, 160)}]`);
      ok(seven.body.query === `last 7d | ${q}`, `the executed query is \`last 7d | ${q}\`  [${seven.body.query}]`);
      ok(seven.body.totalCount === 1, `…and the three-day-old event is FOUND over 7 days  [totalCount ${seven.body.totalCount}]`);
      const day = await search({ query: q, timeRange: "24h" });
      ok(day.body.query === `last 24h | ${q}` && day.body.totalCount === 0,
        `…while the same query over 24 hours does not see it  [${day.body.query} → ${day.body.totalCount}]`);
      const own = await search({ query: `last 30d | ${q}`, timeRange: "24h" });
      ok(own.body.query === `last 30d | ${q}` && own.body.totalCount === 1,
        `a written \`last 30d\` is the analyst's token and the dropdown does not override it  [${own.body.query}]`);
    }

    console.log("\n=== 2. the dropdown filters land in the base segment, after the source keyword ===");
    {
      const r = await search({ query: "alerts severity:high", timeRange: "7d", logLevel: "error" });
      ok(r.status === 200, `the alerts search succeeds  [${r.status}: ${JSON.stringify(r.body).slice(0, 160)}]`);
      ok(/^alerts severity:high level:error last 7d$/.test(r.body.query ?? ""),
        `the executed query keeps \`alerts\` FIRST, with the dropdown tokens after it  [${r.body.query}]`);
      const c = await search({ query: `where user = "${user}"`, timeRange: "7d", category: "authentication", source: "sshd" });
      ok(c.body.query === `category:authentication source:sshd last 7d | where user = "${user}"`,
        `a pipe-first query's base is built from the dropdown filters and the window  [${c.body.query}]`);
      ok(c.body.totalCount === 1, `…and it still finds the event  [totalCount ${c.body.totalCount}]`);
    }

    console.log("\n=== cleanup ===");
    await purgeTenant(pool as any, tenantId);
    const residue = await tenantResidue(pool as any, tenantId);
    ok(residue.total === 0, `no residue  [${JSON.stringify(residue.byTable)}]`);
  } finally {
    await purgeTenant(pool as any, tenantId).catch(() => {});
    server.close();
    await pool.end();
  }

  console.log(`\n=== log-search-dropdowns-reach-the-parsed-query: ${passed} passed, ${failed} failed ===`);
  if (failed) { for (const f of failures) console.log(`  ✗ ${f}`); process.exitCode = 1; }
}

main().catch((e) => { console.error(e); process.exitCode = 1; });
