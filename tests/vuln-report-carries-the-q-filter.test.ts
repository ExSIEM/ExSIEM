/**
 * The vulnerability report carries the CVE/package filter the list honours.
 *
 * WHAT WAS WRONG. The Vulnerabilities page filters its list by ?q= (CVE id,
 * package name), and its Report buttons — commented "scoped by the filters
 * above" — forwarded severity, hostname and source but not q. An analyst on
 * a CVE-filtered view got a whole-tenant report.
 *
 * WHAT THIS PINS, live over GET /api/vulnerabilities/report?format=json:
 * with q= the report's rows are only the matching findings and its filters
 * record the term; without q every finding is there. Source: the page sends
 * q, the route reads it, the builder applies the list's predicate and the
 * narrative names it.
 *
 * Run: DATABASE_URL=… npx tsx tests/vuln-report-carries-the-q-filter.test.ts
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
  const report = async (qs: string) => {
    const res = await fetch(`${base}/api/vulnerabilities/report?format=json&periodDays=30${qs}`, { headers: { "x-requested-with": "XMLHttpRequest" } });
    const json: any = await res.json().catch(() => null);
    return { status: res.status, model: json };
  };
  // The JSON model carries counts (summary.active) and the ranked vulnerability
  // rows (topVulnerabilities: vulnId, hosts, packages[]), not the raw findings.
  const activeOf = (m: any): number => Number(m?.summary?.active ?? -1);
  const vulnsOf = (m: any): any[] => (Array.isArray(m?.topVulnerabilities) ? m.topVulnerabilities : []);

  try {
    await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3)`, [tenantA, `vulnq-A-${S}`, `a-${S}@example.test`]);
    await pool.query(`INSERT INTO users (id, email, first_name, last_name, tenant_id, role) VALUES ($1,$2,'Ada','Lovelace',$3,'analyst')`, [ada, `ada-${S}@example.test`, tenantA]);
    const cve = `CVE-2099-${S.slice(0, 4).toUpperCase()}`;
    const mk = (host: string, vuln: string, pkg: string, sev: string) =>
      pool.query(`INSERT INTO vulnerability_findings (id, tenant_id, hostname, source, vuln_id, cve_ids, package_name, severity, status) VALUES ($1,$2,$3,'osv',$4,$5::jsonb,$6,$7,'active')`,
        [randomUUID(), tenantA, host, vuln, JSON.stringify([vuln]), pkg, sev]);
    await mk(`web-${S}`, cve, "openssl", "critical");
    await mk(`db-${S}`, cve, "openssl", "high");
    await mk(`web-${S}`, `CVE-2098-1111`, "curl", "medium");
    await mk(`app-${S}`, `CVE-2098-2222`, "zlib", "low");

    console.log("\n=== 1. without q: every finding ===");
    const all = await report(``);
    ok(all.status === 200 && activeOf(all.model) === 4 && vulnsOf(all.model).length === 3, `four active findings, three distinct vulnerabilities  [got ${all.status}, ${activeOf(all.model)}/${vulnsOf(all.model).length}]`);
    ok(all.model?.filters?.q === null || all.model?.filters?.q === undefined, "…and no q recorded");

    console.log("\n=== 2. with q: only the matching findings, and the filter recorded ===");
    const byCve = await report(`&q=${encodeURIComponent(cve)}`);
    const vulns = vulnsOf(byCve.model);
    ok(byCve.status === 200 && activeOf(byCve.model) === 2 && vulns.length === 1 && vulns[0].vulnId === cve && vulns[0].hosts === 2, `q=${cve} → the two findings (one vulnerability on two hosts) for that CVE  [got ${byCve.status}, active ${activeOf(byCve.model)}, ${vulns.map((v) => v.vulnId).join(",")}]`);
    ok(byCve.model?.filters?.q === cve, `…the model records filters.q  [got ${JSON.stringify(byCve.model?.filters?.q)}]`);
    const byPkg = await report(`&q=zlib`);
    ok(byPkg.status === 200 && activeOf(byPkg.model) === 1 && vulnsOf(byPkg.model).length === 1 && (vulnsOf(byPkg.model)[0].packages ?? []).includes("zlib"), `q=zlib → the one zlib finding  [got active ${activeOf(byPkg.model)}]`);

    console.log("\n=== 3. source ===");
    const routes = stripComments(readRouteSource());
    ok(/source: q\("source"\),\s*q: q\("q"\),/.test(routes), "the report route reads q");
    const rep = read("server/vulnerabilityReport.ts");
    ok(/q\?: string \| null;\s*\}/.test(rep) && /q: opts\.q\?\.trim\(\) \|\| null,/.test(rep) && /q: filters\.q \?\? undefined,\s*limit: VULN_REPORT_MAX_FINDINGS,/.test(rep), "the builder applies q through the same store predicate the list uses");
    ok(/filters: \{ hostname: string \| null; severity: string \| null; source: string \| null; q: string \| null \};/.test(rep) && /Filtered to findings matching/.test(rep), "…records it on the model and names it in the narrative");
    const page = read("client/src/pages/vulnerabilities.tsx");
    ok(/if \(src\) params\.set\("source", src\);\s*if \(q\) params\.set\("q", q\);/.test(page), "the page's Report buttons send q");
    ok(/report carries the CVE\/package filter/.test(read("README.md")), "README says so");
  } finally {
    server.close();
    await purgeTenant(pool, tenantA);
    const res = await tenantResidue(pool, tenantA);
    console.log("\n=== 4. nothing leaked ===");
    ok(res.total === 0, `the scratch tenant is gone  [residue ${res.total}]`);
    await pool.end();
  }

  console.log(`\n${"═".repeat(60)}\n  vuln-report-carries-the-q-filter: ${passed} passed, ${failed} failed\n${"═".repeat(60)}`);
  if (failed) { for (const f of failures) console.log(`  ✗ ${f}`); process.exitCode = 1; }
}
main().catch((e) => { console.error(e); process.exit(1); });
