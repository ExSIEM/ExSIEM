/**
 * The SOAR approval queue sees every waiting run, not the newest 500.
 *
 * WHAT WAS WRONG. The SOAR page fetched /api/soar/executions with no
 * parameters — the tenant's newest 500 runs — and filtered the pending
 * approvals and the badge out of that window. A waiting_approval containment
 * run pushed past 500 newer automated runs vanished from the approval
 * section until its approval window expired. Nobody was told it was waiting.
 *
 * WHAT THIS PINS, live: 505 executions, the OLDEST waiting for approval; the
 * default fetch does not carry it; ?status=waiting_approval does, and only
 * waiting runs. Source: the page's approval section and badge come from the
 * status-filtered fetch.
 *
 * Run: DATABASE_URL=… npx tsx tests/soar-approvals-see-every-waiting-run.test.ts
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
    return { status: res.status, rows: (Array.isArray(json) ? json : []) as any[] };
  };

  try {
    await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3)`, [tenantA, `soarq-A-${S}`, `a-${S}@example.test`]);
    await pool.query(`INSERT INTO users (id, email, first_name, last_name, tenant_id, role) VALUES ($1,$2,'Ada','Lovelace',$3,'analyst')`, [ada, `ada-${S}@example.test`, tenantA]);
    const playbook = randomUUID();
    await pool.query(`INSERT INTO soar_playbooks (id, tenant_id, name, category, trigger_type) VALUES ($1,$2,$3,'threat_containment','manual')`, [playbook, tenantA, `Contain ${S}`]);
    const waiting = randomUUID();
    const now = Date.now();
    // The waiting run is the OLDEST; 504 newer completed runs bury it past the 500 window.
    await pool.query(`INSERT INTO soar_playbook_executions (id, playbook_id, status, trigger_source, tenant_id, created_at) VALUES ($1,$2,'waiting_approval','manual',$3,$4)`, [waiting, playbook, tenantA, new Date(now - 600_000)]);
    const ids: string[] = [];
    for (let i = 0; i < 504; i++) ids.push(randomUUID());
    for (let i = 0; i < ids.length; i += 168) {
      const chunk = ids.slice(i, i + 168);
      const values = chunk.map((_, k) => `($${k * 2 + 1},'${playbook}','completed','api','${tenantA}',$${k * 2 + 2})`).join(",");
      await pool.query(`INSERT INTO soar_playbook_executions (id, playbook_id, status, trigger_source, tenant_id, created_at) VALUES ${values}`, chunk.flatMap((id, k) => [id, new Date(now - (i + k) * 1000)]));
    }

    console.log("\n=== 1. the default fetch (newest 500) buries the waiting run ===");
    const dflt = await get(`/api/soar/executions`);
    ok(dflt.status === 200 && dflt.rows.length === 500, `default fetch is 500 rows  [got ${dflt.status}, ${dflt.rows.length}]`);
    ok(!dflt.rows.some((e) => e.id === waiting), "…and the waiting_approval run is not among them — the old approval section could never show it");

    console.log("\n=== 2. ?status=waiting_approval sees it ===");
    const w = await get(`/api/soar/executions?status=waiting_approval`);
    ok(w.status === 200 && w.rows.length === 1 && w.rows[0].id === waiting, `status=waiting_approval → exactly the waiting run  [got ${w.status}, ${w.rows.length}]`);
    ok(w.rows.every((e) => e.status === "waiting_approval"), "…and nothing else");
    const c = await get(`/api/soar/executions?status=completed`);
    ok(c.status === 200 && c.rows.length === 504 && !c.rows.some((e) => e.id === waiting), `status=completed → the 504 completed runs (under the 1000 cap of a status listing)  [got ${c.rows.length}]`);

    console.log("\n=== 3. source ===");
    const routes = stripComments(readRouteSource());
    ok(/const status = typeof req\.query\.status === "string" \? req\.query\.status\.trim\(\) : "";\s*if \(caseId \|\| entityId \|\| status\) \{/.test(routes) && /if \(status\) conds\.push\(eq\(soarPlaybookExecutions\.status, status as any\)\);/.test(routes),
      "the executions route accepts ?status= as a scoped listing");
    ok(/\.limit\(status && !caseId && !entityId \? 1000 : 100\);/.test(routes), "…capped at 1000 for a status listing, 100 for an entity listing as before");
    const page = read("client/src/pages/soar-playbooks.tsx");
    ok(/queryKey: \["\/api\/soar\/executions", "waiting_approval"\],\s*queryFn: \(\) => apiJson<Execution\[\]>\("\/api\/soar\/executions\?status=waiting_approval"\),/.test(page), "the page fetches the approval queue with the status filter");
    ok(/const pendingApprovals = Array\.isArray\(waitingData\) \? waitingData : \[\];/.test(page) && !/const pendingApprovals = executions\.filter\(\(e\) => e\.status === "waiting_approval"\);/.test(page), "…and the approval section and badge come from it, not from the newest-500 window");
    ok(/approval queue sees every waiting run/.test(read("README.md")), "README says so");
  } finally {
    server.close();
    await purgeTenant(pool, tenantA);
    const res = await tenantResidue(pool, tenantA);
    console.log("\n=== 4. nothing leaked ===");
    ok(res.total === 0, `the scratch tenant is gone  [residue ${res.total}]`);
    await pool.end();
  }

  console.log(`\n${"═".repeat(60)}\n  soar-approvals-see-every-waiting-run: ${passed} passed, ${failed} failed\n${"═".repeat(60)}`);
  if (failed) { for (const f of failures) console.log(`  ✗ ${f}`); process.exitCode = 1; }
}
main().catch((e) => { console.error(e); process.exit(1); });
