/**
 * Toasts and verdicts say what the server answered — round 2 — and a
 * generated report's Download link works.
 *
 * WHAT THIS REPRODUCES.
 *   - integrations: "Test successful — connection verified" for a response
 *     that said verified:false ("nothing was contacted").
 *   - federated-search: a node test rendered green "Connected" on any status
 *     below 500, so a 401/403 (refused) and a 404 (no health endpoint) both
 *     read as connected.
 *   - scheduled-reports: "Report is running now" while the route had already
 *     run it synchronously and answered with its download URL, which the
 *     toast dropped.
 *   - attack-chains: "analysis is running" plus a refetch after an arbitrary
 *     3 s, while the route awaits the analysis and answers with the count.
 *   - sso-config: "Sync completed." on a 200 that carried errors[] (connect
 *     and bind failures are reported in the body, not thrown).
 *   - ReportGenerator: every generated report's Download link was '#':
 *     POST /api/reports/generate set downloadUrl on the response object only
 *     and never persisted it, while the list reads the row.
 *
 * HOW IT IS CHECKED. Over HTTP: generate a report, then read the list — the
 * row carries the download URL the response carried. Source pins for the
 * five toasts.
 *
 * Run: DATABASE_URL=… npx tsx tests/toasts-tell-the-truth-round2.test.ts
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
  await registerRoutes(app as any);
  const server = app.listen(0, "127.0.0.1");
  await new Promise<void>((r) => server.once("listening", () => r()));
  const base = `http://127.0.0.1:${(server.address() as any).port}`;
  const call = async (method: string, path: string, body?: unknown) => {
    const res = await fetch(`${base}${path}`, {
      method, headers: { "content-type": "application/json", "x-requested-with": "XMLHttpRequest" },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    const text = await res.text();
    let json: any; try { json = JSON.parse(text); } catch { json = text; }
    return { status: res.status, json };
  };

  try {
    await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3)`, [tenantA, `toast2-A-${S}`, `a-${S}@example.test`]);
    await pool.query(`INSERT INTO users (id, email, first_name, last_name, tenant_id, role) VALUES ($1,$2,'Ada','Lovelace',$3,'admin')`, [ada, `ada-${S}@example.test`, tenantA]);

    console.log("\n=== 1. a generated report's download URL is persisted, so the list's link works ===");
    {
      const r = await call("POST", `/api/reports/generate`, { type: "security_summary", dateRange: "7d", format: "csv" });
      ok(r.status === 200 && typeof r.json?.id === "string", `POST /api/reports/generate answers 200 with the report  [got ${r.status}]`);
      ok(typeof r.json?.downloadUrl === "string" && r.json.downloadUrl.startsWith(`/api/reports/${r.json.id}/download.`), `…and a download URL pointing at that report  [got ${JSON.stringify(r.json?.downloadUrl)}]`);
      const row = await pool.query(`SELECT download_url FROM reports WHERE id = $1`, [r.json?.id]);
      ok(row.rows[0]?.download_url === r.json?.downloadUrl, "the row carries the same URL (it used to be empty)");
      const list = await call("GET", `/api/reports`);
      const mine = Array.isArray(list.json) ? list.json.find((x: any) => x.id === r.json?.id) : null;
      ok(mine && mine.downloadUrl === r.json?.downloadUrl, "…and GET /api/reports returns it, so the Download link is live");
    }

    console.log("\n=== 2. source: five toasts read the response before speaking ===");
    {
      const integ = read("client/src/pages/integrations.tsx");
      ok(/toast\(data\?\.verified === false\s*\? \{ title: "Configuration accepted — not verified"/.test(integ), "integrations: verified:false is reported as not verified");
      ok(!/toast\(\{ title: "Test successful", description: "Integration connection verified\." \}\);/.test(integ), "…the unconditional 'verified' toast is gone");
      const fed = read("client/src/pages/federated-search.tsx");
      ok(/setTestResult\(\{ ok: res\.ok, ms, status: res\.status \}\);/.test(fed) && !/ok: res\.status < 500/.test(fed), "federated-search: only a 2xx is Connected");
      ok(/testResult\.status === 401 \|\| testResult\.status === 403[\s\S]*?Reachable, but refused/.test(fed) && /testResult\.status === 404[\s\S]*?no ExSIEM health endpoint/.test(fed), "…refused and not-found are named");
      const sched = read("client/src/pages/scheduled-reports.tsx");
      // A run whose e-mail did not go out answers success:false WITH a downloadUrl; the title
      // tells that from a run that did not happen (tests/scheduled-report-run-tells-the-truth.test.ts).
      ok(/title: data\?\.success === false \? \(data\?\.downloadUrl \? "Report generated — not emailed" : "Report did not run"\) : "Report generated",[\s\S]*?action: data\?\.downloadUrl \? \(\s*<ToastAction altText="Download report"/.test(sched) && !/Report is running now/.test(sched),
        "scheduled-reports: Run now reports the outcome and offers the download");
      const ac = read("client/src/pages/attack-chains.tsx");
      ok(/void queryClient\.invalidateQueries\(\{ queryKey: \["\/api\/attack-chains"\] \}\);\s*toast\(\{ title: "Analysis complete", description: `\$\{data\?\.activeChains \?\? 0\} active chain/.test(ac) && !/setTimeout\(\(\) => queryClient\.invalidateQueries/.test(ac),
        "attack-chains: Analyze refreshes now and reports the count; the 3-second guess is gone");
      const sso = read("client/src/pages/sso-config.tsx");
      ok(/toast\(errors\.length > 0\s*\? \{ title: `LDAP sync finished with \$\{errors\.length\} error/.test(sso) && !/description: "Sync completed\."/.test(sso), "sso-config: a sync with errors says so");
      const rg = read("client/src/components/ReportGenerator.tsx");
      ok(/action: data\?\.downloadUrl \? \(\s*<ToastAction altText="Download report"/.test(rg), "ReportGenerator: the toast offers the download it just got back");
      const routes = read("server/routes.ts");
      ok(/\(report as any\)\.downloadUrl = `\/api\/reports\/\$\{\(report as any\)\.id\}\/download\.\$\{format\}`;\s*await db\.execute\(sql`UPDATE reports SET download_url = \$\{\(report as any\)\.downloadUrl\} WHERE id = \$\{\(report as any\)\.id\}`\);\s*res\.json\(report\);/.test(routes),
        "the generate route persists the URL before answering");
    }
  } finally {
    server.close();
    await purgeTenant(pool, tenantA);
    const res = await tenantResidue(pool, tenantA);
    console.log("\n=== 3. nothing leaked ===");
    ok(res.total === 0, `the scratch tenant is gone  [residue ${res.total}]`);
    await pool.end();
  }

  console.log(`\n${"═".repeat(60)}\n  toasts-tell-the-truth-round2: ${passed} passed, ${failed} failed\n${"═".repeat(60)}`);
  if (failed) { for (const f of failures) console.log(`  ✗ ${f}`); process.exitCode = 1; }
}

main().catch(async (e) => {
  console.error(e);
  try { await purgeTenant(pool, tenantA); } catch { /* best effort */ }
  process.exit(1);
});
