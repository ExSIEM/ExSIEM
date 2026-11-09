/**
 * A containment dispatched from a case is on the case, outcome included.
 *
 * WHAT WAS WRONG. CaseInvestigationPanel posted block_ip / isolate_host /
 * disable_user to POST /api/soar/execute with { actionType, target,
 * offenseId } — no caseId — and the route inserted soar_actions and nothing
 * else (routes.ts). The case's Activity Timeline, its Automation panel and
 * its "To containment" tile (CaseMetricsStrip counts playbook_run only) all
 * said nothing ran. The panel then read res.resultMessage || res.message
 * from a route that answers { id, status, result, completedAt }, so even the
 * toast's detail was blank.
 *
 * WHAT THIS PINS. Section 1 exercises the two pure pieces (the row's wording;
 * the strip's choice of first containment). Sections 2-3 drive the REAL
 * route over HTTP against a real database: with a caseId the action writes a
 * `containment` row onto that case carrying the action, target and outcome
 * (a failed dispatch included — no effector exists here, and that is part of
 * the record), the case's own GET returns it, a foreign case is refused
 * before anything is dispatched, no caseId writes nothing, and the analyst-
 * facing activity POST cannot forge the type. Section 4 pins the panel, the
 * strip and the timeline.
 *
 * Run: DATABASE_URL=… npx tsx tests/case-containment-leaves-a-trace.test.ts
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
import { containmentContent } from "../server/caseContainmentLog";
import { firstContainmentOf } from "../client/src/components/CaseMetricsStrip";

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
const tenantB = randomUUID();
const analystA = randomUUID();
const offenseA = randomUUID();
const caseA = randomUUID();
const caseB = randomUUID();

async function cleanup() {
  for (const t of [tenantA, tenantB]) { try { await purgeTenant(pool, t); } catch { /* best effort */ } }
}

async function main() {
  console.log("\n=== 1. the pure pieces ===");
  {
    ok(containmentContent("block_ip", "10.0.0.9", "failed", "NOT CONTAINED — no agent") === "block_ip 10.0.0.9 — failed: NOT CONTAINED — no agent",
      "the row says the action, the target and the outcome");
    const t0 = "2026-10-06T10:00:00Z", t1 = "2026-10-06T10:05:00Z", t2 = "2026-10-06T10:10:00Z";
    ok(firstContainmentOf([
      { activityType: "comment", createdAt: t0 },
      { activityType: "containment", createdAt: t1, newValue: "failed" },
      { activityType: "containment", createdAt: t2, newValue: "success" },
    ])?.createdAt === t2, "a containment that was carried out is the first containment; a failed one is not");
    ok(firstContainmentOf([{ activityType: "playbook_run", createdAt: t1 }])?.createdAt === t1, "…a playbook run still counts");
    ok(firstContainmentOf([{ activityType: "containment", createdAt: t1, newValue: "failed" }]) === undefined,
      "…and an attempt no effector could carry out does not stop the clock");
  }

  const app = express();
  app.use(express.json());
  app.use((req: any, _res, next) => {
    req.session = { ...(SESSION ?? {}), destroy: (cb?: any) => cb && cb(), save: (cb?: any) => cb && cb() };
    next();
  });
  const { registerRoutes } = await import("../server/routes");
  const { ensureCaseTables, registerCaseRoutes } = await import("../server/caseRoutes");
  await ensureCaseTables();
  await registerRoutes(app as any);
  registerCaseRoutes(app as any);
  const server = app.listen(0);
  await new Promise<void>((r) => server.once("listening", () => r()));
  const port = (server.address() as any).port;

  try {
    await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3), ($4,$5,$6)`,
      [tenantA, `cont-A-${S}`, `a-${S}@example.test`, tenantB, `cont-B-${S}`, `b-${S}@example.test`]);
    await pool.query(`INSERT INTO users (id, email, first_name, last_name, tenant_id, role) VALUES ($1,$2,'Ada','Lovelace',$3,'analyst')`,
      [analystA, `ada-${S}@example.test`, tenantA]);
    await pool.query(
      `INSERT INTO offenses (id, tenant_id, title, description, severity, status, category, source, risk_score)
       VALUES ($1,$2,'Brute force','d','high','investigating','authentication','sshd',70)`, [offenseA, tenantA]);
    await pool.query(
      `INSERT INTO cases (id, tenant_id, title, status, priority, severity, offense_id, created_by) VALUES ($1,$2,'Contain it','in_progress','high','high',$3,$4)`,
      [caseA, tenantA, offenseA, analystA]);
    await pool.query(
      `INSERT INTO cases (id, tenant_id, title, status, priority, severity) VALUES ($1,$2,'Somebody else''s','open','medium','medium')`,
      [caseB, tenantB]);
    SESSION = { nativeUserId: analystA, loginAt: Date.now() };

    async function execute(body: unknown) {
      const res = await fetch(`http://127.0.0.1:${port}/api/soar/execute`, {
        method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body),
      });
      return { status: res.status, body: await res.json().catch(() => ({})) };
    }
    const rows = async (caseId: string) =>
      (await pool.query(`SELECT activity_type, content, old_value, new_value, performed_by FROM case_activities WHERE case_id = $1 ORDER BY created_at`, [caseId])).rows as any[];
    const actions = async () =>
      (await pool.query(`SELECT target, status FROM soar_actions WHERE tenant_id = $1 ORDER BY created_at`, [tenantA])).rows as any[];

    console.log("\n=== 2. with a caseId the outcome lands on the case ===");
    {
      const r = await execute({ actionType: "block_ip", target: "10.0.0.9", offenseId: offenseA, caseId: caseA });
      ok(r.status === 201 || r.status === 502, `the route dispatches and answers 201 (effected) or 502 (nothing could carry it out)  [${r.status}]`);
      ok(typeof r.body?.result === "string" && r.body.result.length > 0, "…and answers `result` — the field the panel now reads");
      // A 502 reaches the client's error path, which takes the reason from
      // `result` when status is "failed" (client/src/lib/queryClient.ts). It must
      // not move to message/error: production's errorSanitizer replaces a 5xx
      // body whose message runs past 120 characters (tests/quick-actions-work).
      ok(r.status === 201 || (r.body?.status === "failed" && r.body?.message === undefined && r.body?.error === undefined),
        `…and a 502 says failed with its reason in \`result\` alone  [${r.status} ${Object.keys(r.body ?? {}).join(",")}]`);
      const a = await rows(caseA);
      const c = a.filter((x) => x.activity_type === "containment");
      ok(c.length === 1, `one containment row on the case  [${c.length}]`);
      ok(c[0]?.old_value === "block_ip" && c[0]?.new_value === r.body?.status,
        `…carrying the action and the dispatch status  [${c[0]?.old_value} / ${c[0]?.new_value}]`);
      ok(c[0]?.content === `block_ip 10.0.0.9 — ${r.body?.status}: ${r.body?.result}`, `…and the outcome text  [${c[0]?.content?.slice(0, 80)}]`);
      ok(c[0]?.performed_by === analystA, "…attributed to the analyst");
      const acts = await actions();
      ok(acts.length === 1 && acts[0].target === "10.0.0.9", "…beside the soar_actions row it always wrote");
      const page = await fetch(`http://127.0.0.1:${port}/api/cases/${caseA}`).then((x) => x.json());
      ok(Array.isArray(page?.activities) && page.activities.some((x: any) => x.activityType === "containment" && x.newValue === r.body?.status),
        "the case's own GET returns the row with newValue — the strip's input");
      ok(Number(page?.activityCount) === 1, `…and the activity count moved  [${page?.activityCount}]`);
    }

    console.log("\n=== 3. a foreign case is refused before dispatch; no caseId writes nothing; the type cannot be forged ===");
    {
      const r = await execute({ actionType: "block_ip", target: "10.0.0.10", caseId: caseB });
      ok(r.status === 400 && /case id in this tenant/i.test(String(r.body?.message)), `another tenant's case is a 400  [${r.status} ${r.body?.message}]`);
      ok(!(await actions()).some((x) => x.target === "10.0.0.10"), "…and nothing was dispatched or recorded for it");
      ok((await rows(caseB)).length === 0, "…and their case is untouched");
      const r2 = await execute({ actionType: "block_ip", target: "10.0.0.11", offenseId: offenseA });
      ok((r2.status === 201 || r2.status === 502) && (await actions()).some((x) => x.target === "10.0.0.11"),
        "without a caseId the action still runs and is recorded in soar_actions");
      ok((await rows(caseA)).filter((x) => x.activity_type === "containment").length === 1, "…and no case gets a row for it");
      const forge = await fetch(`http://127.0.0.1:${port}/api/cases/${caseA}/activities`, {
        method: "POST", headers: { "content-type": "application/json" },
        body: JSON.stringify({ activityType: "containment", content: "forged" }),
      });
      ok(forge.status === 400, `POST /activities rejects containment — only the execute route writes it  [${forge.status}]`);
    }

    console.log("\n=== 4. the panel, the strip and the timeline ===");
    {
      const panel = read("client/src/components/CaseInvestigationPanel.tsx");
      ok(/apiJson<any>\("\/api\/soar\/execute", "POST", \{ actionType: action, target, offenseId, caseId \}\)/.test(panel),
        "the panel sends the case with the action");
      ok(/description: res\?\.result \|\| res\?\.message/.test(panel) && !/resultMessage/.test(panel),
        "…and reads `result`, the field the route answers");
      ok(/onError: \(e: any\) => \{\s*toast\(\{ title: "Not contained"/.test(panel) && /void queryClient\.invalidateQueries\(\{ queryKey: \[`\/api\/cases\/\$\{caseId\}`\] \}\);\s*\},\s*\}\);/.test(panel),
        "…and refreshes the case after a 502 too, since the row is on the timeline either way");
      const strip = read("client/src/components/CaseMetricsStrip.tsx");
      ok(/const firstContainment = firstContainmentOf\(ordered\);/.test(strip), "the strip's first containment goes through the exported chooser");
      ok(/attempted, none carried out/.test(strip), "…and says when containment was attempted but not achieved");
      const detail = read("client/src/pages/case-detail.tsx");
      ok(/case "containment":\s*return <Ban/.test(detail), "the timeline has an icon for the row");
      const routes = read("server/routes.ts");
      ok(/const forCase = await resolveContainmentCase\(tenantId, caseId\);\s*if \(!forCase\.ok\) return res\.status\(400\)\.json\(\{ message: forCase\.error \}\);/.test(routes),
        "the route checks the case before dispatching");
      ok(/await recordCaseContainment\(\{ tenantId, caseId: forCase\.caseId, userId: userId === "system" \? null : userId, actionType, target: trimmedTarget, status, result: resultMessage \}\);/.test(routes),
        "…and records the outcome after");
      const cr = read("server/caseRoutes.ts");
      const allow = /const VALID_ACTIVITY_TYPES = new Set\(\[[^\]]*\]\)/.exec(cr)?.[0] ?? "";
      ok(/"containment"\]/.test(cr.slice(cr.indexOf("caseActivities = pgTable"), cr.indexOf("caseEvidence = pgTable"))) && !/containment/.test(allow),
        "containment is a declared type that the analyst-facing allowlist does not accept");
      ok(/\*\*A containment dispatched from the case is on the case\*\*/.test(read("README.md")), "README's Cases row says so");
    }
  } finally {
    server.close();
    await cleanup();
    for (const t of [tenantA, tenantB]) {
      const residue = await tenantResidue(pool, t);
      ok(residue.total === 0, `no residue for ${t.slice(0, 8)}  ${JSON.stringify(residue.byTable)}`);
    }
    await pool.end();
  }

  console.log(`\n=== case-containment-leaves-a-trace: ${passed} passed, ${failed} failed ===`);
  if (failed) { for (const f of failures) console.log(`  ✗ ${f}`); process.exitCode = 1; }
}

main().catch(async (e) => {
  console.error("gate crashed:", e);
  await cleanup().catch(() => {});
  await pool.end().catch(() => {});
  process.exitCode = 1;
});
