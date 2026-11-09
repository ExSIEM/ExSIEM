/**
 * An AI investigation appears in the AI Analyst page's "Recent analyses".
 *
 * WHAT THIS REPRODUCES. The page builds its history from GET /api/insights
 * (ai_insights rows), and its run mutation invalidated that key with a
 * comment claiming the new analysis would appear. POST
 * /api/ai-analyst/investigate persisted only a security audit event — never
 * an ai_insight — so no investigation ever appeared in the history.
 *
 * WHAT IT IS NOW. The route records each completed investigation through
 * server/routes/investigationInsight.ts: title = the question, description
 * = the synthesized report or summary, category "investigation", severity by
 * the page's own formula over the action results, confidence = the share of
 * actions that succeeded. The page labels such rows by their question.
 *
 * HOW IT IS CHECKED. The recorder is driven directly with a synthetic result
 * (the agentic investigation needs a model; the recorder does not), then GET
 * /api/insights over HTTP as the tenant's analyst returns the row with the
 * fields the page renders; the severity formula is checked at its
 * thresholds; source pins hold the route's call and the page's labelling.
 *
 * Run: DATABASE_URL=… npx tsx tests/ai-investigation-in-history.test.ts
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
  const { registerRoutes } = await import("../server/routes");
  const { recordInvestigationInsight, severityFromActions } = await import("../server/routes/investigationInsight");
  await registerRoutes(app as any);
  const server = app.listen(0, "127.0.0.1");
  await new Promise<void>((r) => server.once("listening", () => r()));
  const base = `http://127.0.0.1:${(server.address() as any).port}`;

  try {
    await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3)`, [tenantA, `aihist-A-${S}`, `a-${S}@example.test`]);
    await pool.query(`INSERT INTO users (id, email, first_name, last_name, tenant_id, role) VALUES ($1,$2,'Ada','Lovelace',$3,'analyst')`, [ada, `ada-${S}@example.test`, tenantA]);

    console.log("\n=== 1. a recorded investigation is what GET /api/insights returns to the tenant ===");
    const question = `Is 203.0.113.9 beaconing? [${S}]`;
    await recordInvestigationInsight(tenantA, question, {
      synthesizedReport: "Two hosts beacon every 60s to 203.0.113.9; the domain is 3 days old.",
      actions: [
        { actionName: "search_logs", success: true, data: { riskScore: 65 } },
        { actionName: "ueba", success: true, data: { anomalies: [{}, {}] } },
        { actionName: "threat_intel", error: "timeout" },
      ],
      modelUsed: "rule-based",
    }, "model-x");
    const res = await fetch(`${base}/api/insights?limit=50`);
    const rows: any[] = await res.json();
    const mine = Array.isArray(rows) ? rows.find((r) => r.title === question) : undefined;
    ok(res.status === 200 && !!mine, `GET /api/insights returns the investigation  [got ${res.status}, found=${!!mine}]`);
    ok(mine?.category === "investigation", "…as category 'investigation', which the page labels by its question");
    ok(mine?.description?.startsWith("Two hosts beacon"), "…with the synthesized report as its description");
    ok(mine?.severity === "high", `…severity by the page's formula (riskScore 65 → high)  [got ${mine?.severity}]`);
    ok(String(mine?.confidence) === "0.67" || Number(mine?.confidence) === 0.67, `…confidence = share of successful actions (2/3)  [got ${mine?.confidence}]`);
    ok(mine?.aiModel === "rule-based", "…and the model the run reported");

    console.log("\n=== 2. the severity formula matches the page's thresholds ===");
    ok(severityFromActions([]) === "low", "no actions → low");
    ok(severityFromActions([{ data: { riskScore: 30 } }]) === "medium", "riskScore 30 → medium");
    ok(severityFromActions([{ data: { anomalies: [1, 2, 3, 4, 5] } }]) === "high", "5 anomalies → high");
    ok(severityFromActions([{ data: { riskScore: 80 } }]) === "critical", "riskScore 80 → critical");

    console.log("\n=== 3. source: the route records, the page labels ===");
    {
      const routes = read("server/routes.ts");
      ok(/const result = await agenticInvestigate\(query\.trim\(\), context\);\s*void recordInvestigationInsight\(tenantId, query\.trim\(\), result, agentRun\.modelId\);/.test(routes),
        "POST /api/ai-analyst/investigate records the result right after the investigation");
      const page = read("client/src/pages/ai-analyst.tsx");
      ok(/query: insight\.category === 'investigation' \? String\(insight\.title \|\| 'Investigation'\) : `Analysis of \$\{insight\.category \|\| 'security data'\}`,/.test(page),
        "Recent analyses labels an investigation by its question");
      ok(/void queryClient\.invalidateQueries\(\{ queryKey: \["\/api\/insights"\] \}\);/.test(page), "…and the run refreshes /api/insights, which now carries it");
    }
  } finally {
    server.close();
    await pool.query(`DELETE FROM ai_insights WHERE tenant_id = $1`, [tenantA]).catch(() => {});
    await purgeTenant(pool, tenantA);
    const r = await tenantResidue(pool, tenantA);
    console.log("\n=== 4. nothing leaked ===");
    ok(r.total === 0, `the scratch tenant is gone  [residue ${r.total}]`);
    await pool.end();
  }

  console.log(`\n${"═".repeat(60)}\n  ai-investigation-in-history: ${passed} passed, ${failed} failed\n${"═".repeat(60)}`);
  if (failed) { for (const f of failures) console.log(`  ✗ ${f}`); process.exitCode = 1; }
}

main().catch(async (e) => {
  console.error(e);
  try { await purgeTenant(pool, tenantA); } catch { /* best effort */ }
  process.exit(1);
});
