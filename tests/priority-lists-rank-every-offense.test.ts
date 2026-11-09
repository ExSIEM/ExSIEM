/**
 * The priority lists rank every active offense, not the 50 most recently touched.
 *
 * WHAT WAS WRONG. SOC Command Center's "Priority Queue — Unresolved Offenses"
 * fetched /api/offenses?limit=50 (the 50 most recently UPDATED offenses) and
 * showed the top 15 by risk score among those. Home's priority list did the
 * same with the top 10 by severity. On a busy tenant the highest-risk open
 * offense is precisely the one nobody has touched lately, so it was missing
 * from the list that exists to surface it. GET /api/offenses filtered by
 * status and severity but ordered only by recency.
 *
 * WHAT THIS PINS, live over the real route: sort=risk puts the highest-risk
 * active offense first even when it is the oldest-touched of 60; sort=severity
 * orders critical > high > medium > low; the default order is unchanged
 * (recency); an unknown sort is recency. Source: both pages fetch their
 * ranked list from the server and keep the newest-50 fetch for the views that
 * are about recency.
 *
 * Run: DATABASE_URL=… npx tsx tests/priority-lists-rank-every-offense.test.ts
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
import { stripComments, stripCommentsUnlessProse } from "./_strip-comments";
import { readRouteSource } from "./_route-source";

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
  const get = async (path: string) => {
    const res = await fetch(`${base}${path}`, { headers: { "x-requested-with": "XMLHttpRequest" } });
    const json: any = await res.json().catch(() => null);
    return { status: res.status, json: Array.isArray(json) ? json : [] };
  };

  try {
    await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3)`, [tenantA, `rank-A-${S}`, `a-${S}@example.test`]);
    await pool.query(`INSERT INTO users (id, email, first_name, last_name, tenant_id, role) VALUES ($1,$2,'Ada','Lovelace',$3,'analyst')`, [ada, `ada-${S}@example.test`, tenantA]);

    // 60 open offenses, the OLDEST-touched one carrying the highest risk and the
    // only critical severity; a resolved one with an even higher risk that must
    // never appear (status=active); the newest 50 are all medium/low risk.
    const N = 60, now = Date.now();
    const top = `top-${S}`, resolvedHot = `resolved-${S}`;
    const mk = async (id: string, title: string, severity: string, status: string, risk: number, touched: Date) =>
      pool.query(`INSERT INTO offenses (id, tenant_id, title, description, severity, status, category, source, risk_score, last_updated, created_at)
                  VALUES ($1,$2,$3,'seeded',$4,$5,'other','gate',$6,$7,$7)`, [id, tenantA, title, severity, status, risk, touched]);
    await mk(top, `Top risk ${S}`, "critical", "open", 99, new Date(now - N * 60_000));
    await mk(resolvedHot, `Resolved hot ${S}`, "critical", "resolved", 100, new Date(now - (N + 1) * 60_000));
    const sevs = ["low", "medium", "high"];
    for (let i = 0; i < N - 1; i++) {
      await mk(randomUUID(), `Routine ${i} ${S}`, sevs[i % 3], i % 2 ? "open" : "investigating", 10 + (i % 40), new Date(now - i * 60_000));
    }

    console.log("\n=== 1. the newest-50 fetch the pages used to rank over does not carry the top-risk offense ===");
    const newest = await get(`/api/offenses?limit=50`);
    ok(newest.status === 200 && newest.json.length === 50, `50 rows  [got ${newest.status}, ${newest.json.length}]`);
    ok(!newest.json.some((o: any) => o.id === top), "…and the highest-risk open offense (the oldest-touched) is NOT among them — the old ranking could never show it");

    console.log("\n=== 2. sort=risk over the active set ===");
    const byRisk = await get(`/api/offenses?status=active&sort=risk&limit=15`);
    ok(byRisk.status === 200 && byRisk.json.length === 15, `15 rows  [got ${byRisk.status}, ${byRisk.json.length}]`);
    ok(byRisk.json[0]?.id === top, `…the highest-risk open offense is FIRST  [got ${byRisk.json[0]?.title}]`);
    ok(!byRisk.json.some((o: any) => o.id === resolvedHot), "…and the resolved one with a higher score is not in the active set");
    const risks = byRisk.json.map((o: any) => Number(o.riskScore ?? 0));
    ok(risks.every((r: number, i: number) => i === 0 || r <= risks[i - 1]), `…rows are in descending risk order  [${risks.slice(0, 5).join(",")}…]`);

    console.log("\n=== 3. sort=severity over the active set ===");
    const bySev = await get(`/api/offenses?status=active&sort=severity&limit=10`);
    const order: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3 };
    ok(bySev.status === 200 && bySev.json[0]?.id === top, `the only critical offense is first  [got ${bySev.json[0]?.severity}]`);
    const ranks = bySev.json.map((o: any) => order[o.severity] ?? 4);
    ok(ranks.every((r: number, i: number) => i === 0 || r >= ranks[i - 1]), `…then high, medium, low  [${bySev.json.map((o: any) => o.severity).join(",")}]`);

    console.log("\n=== 4. the default and an unknown sort are recency, unchanged ===");
    const dflt = await get(`/api/offenses?status=active&limit=3`);
    const junk = await get(`/api/offenses?status=active&sort=bogus&limit=3`);
    ok(dflt.json[0]?.id !== top && dflt.json.map((o: any) => o.id).join() === junk.json.map((o: any) => o.id).join(), "no sort / sort=bogus → newest-touched first, identical pages");

    console.log("\n=== 5. source ===");
    const routes = stripComments(readRouteSource());
    ok(/const rank = req\.query\.sort === "risk" \? \[desc\(offensesTable\.riskScore\)\] : req\.query\.sort === "severity" \? \[sql`CASE \$\{offensesTable\.severity\} WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END`\] : \[\];/.test(routes),
      "the list route accepts sort=risk|severity and nothing else");
    ok(/\.orderBy\(\.\.\.rank, desc\(offensesTable\.lastUpdated\), desc\(offensesTable\.id\)\)\.limit\(limit\)\.offset\(offset\)/.test(routes), "…ahead of the recency order, with the id tiebreaker kept");
    const soc = read("client/src/pages/soc-command-center.tsx");
    ok(/queryKey: \["\/api\/offenses\?status=active&sort=risk&limit=15"\]/.test(soc) && /const priorityQueue = rankedOffenses;/.test(soc), "SOC's Priority Queue is the server's risk ranking over every active offense");
    // The newest-50 fetch is gone too: the timeline/category/workload views are now
    // counted in SQL by /api/soc-command-center/overview (tests/soc-command-center-counts-every-offense.test.ts).
    ok(!/queryKey: \["\/api\/offenses\?limit=50"\]/.test(soc) && /queryKey: \[`\/api\/soc-command-center\/overview\?days=\$\{OVERVIEW_DAYS\}`\]/.test(soc), "…and the timeline/category/workload views read the server's windowed aggregates, not the newest-50 fetch");
    ok(!/\.sort\(\(a, b\) => \(b\.riskScore \?\? 0\) - \(a\.riskScore \?\? 0\)\)\s*\.slice\(0, 15\)/.test(soc), "the client-side top-15-of-50 is gone");
    const home = read("client/src/pages/home.tsx");
    ok(/queryKey: \["\/api\/offenses\?status=active&sort=severity&limit=10"\]/.test(home) && /const priorityOffenses = rankedOffenses;/.test(home), "Home's priority list is the server's severity ranking over every active offense");
    ok(!/\.sort\(\(a, b\) => severityOrder\(a\.severity\) - severityOrder\(b\.severity\)\)\s*\.slice\(0, 10\)/.test(home), "…the client-side top-10-of-50 is gone");
    const readme = read("README.md");
    ok(/Priority Queue ranks every active offense by risk on the server/.test(readme) && /priority list ranks every active offense by severity on the server/.test(readme), "README says so (SOC and Home rows)");
  } finally {
    server.close();
    await purgeTenant(pool, tenantA);
    const res = await tenantResidue(pool, tenantA);
    console.log("\n=== 6. nothing leaked ===");
    ok(res.total === 0, `the scratch tenant is gone  [residue ${res.total}]`);
    await pool.end();
  }

  console.log(`\n${"═".repeat(60)}\n  priority-lists-rank-every-offense: ${passed} passed, ${failed} failed\n${"═".repeat(60)}`);
  if (failed) { for (const f of failures) console.log(`  ✗ ${f}`); process.exitCode = 1; }
}
main().catch((e) => { console.error(e); process.exit(1); });
