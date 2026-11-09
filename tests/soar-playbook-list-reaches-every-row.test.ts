/**
 * The SOAR playbook list reaches every row, and a run names its playbook.
 *
 * WHAT WAS WRONG. GET /api/soar/playbooks answered the newest 200 per tenant
 * as a bare array, and the Playbooks tab ran its search box, category and
 * state filters over that page in the browser. A playbook beyond the 200 was
 * armed — the engine never consults the list — but nothing on the page could
 * find, toggle or disable it. And the Executions tab named a run's playbook
 * by looking the id up in that same list, so a run of an older playbook read
 * "Unknown Playbook".
 *
 * WHAT THIS PINS, live: 260 playbooks, the OLDEST the needle; the bare fetch
 * is 200 of 260 without it; ?search finds it by name, description and
 * category; ?category, ?enabled and ?template narrow to it; limit/offset
 * page to the end; a LIKE wildcard means itself; the stats route lists every
 * category; the needle's run carries playbookName on both execution list
 * paths. Source: the page sends the term and filters to the route and pages
 * by offset, the browser-side filter is gone, the run row reads the name
 * from the server.
 *
 * Run: DATABASE_URL=… npx tsx tests/soar-playbook-list-reaches-every-row.test.ts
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
    return { status: res.status, rows: (Array.isArray(json) ? json : []) as any[], json, total: Number(res.headers.get("x-total-count")) };
  };

  try {
    await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3)`, [tenantA, `soarlist-${S}`, `a-${S}@example.test`]);
    await pool.query(`INSERT INTO users (id, email, first_name, last_name, tenant_id, role) VALUES ($1,$2,'Ada','Lovelace',$3,'analyst')`, [ada, `ada-${S}@example.test`, tenantA]);
    const N = 260, needle = randomUUID(), needleName = `needle-${S}`;
    // The needle is the OLDEST playbook: disabled, a template, in a category of its own.
    await pool.query(`INSERT INTO soar_playbooks (id, tenant_id, name, description, category, trigger_type, is_enabled, is_template, created_at) VALUES ($1,$2,$3,$4,'threat_containment','manual',false,true, now() - interval '2 days')`,
      [needle, tenantA, needleName, `haystack-${S} playbook for the gate`]);
    const rows: string[][] = [];
    for (let i = 1; i < N; i++) rows.push([randomUUID(), `pb-${i}-${S}`, i % 2 ? "incident_response" : "notification"]);
    for (let i = 0; i < rows.length; i += 130) {
      const chunk = rows.slice(i, i + 130);
      const values = chunk.map((_, k) => `($${k * 3 + 1},'${tenantA}',$${k * 3 + 2},'routine',$${k * 3 + 3},'manual',true,false, now() - (${i + k} || ' seconds')::interval)`).join(",");
      await pool.query(`INSERT INTO soar_playbooks (id, tenant_id, name, description, category, trigger_type, is_enabled, is_template, created_at) VALUES ${values}`, chunk.flat());
    }
    const run = randomUUID();
    await pool.query(`INSERT INTO soar_playbook_executions (id, playbook_id, status, trigger_source, tenant_id, created_at) VALUES ($1,$2,'completed','api',$3, now())`, [run, needle, tenantA]);

    console.log("\n=== 1. the bare fetch (what the page used to search) is the newest 200 of 260 ===");
    const page = await get("/api/soar/playbooks");
    ok(page.status === 200 && page.rows.length === 200, `200 rows  [got ${page.status}, ${page.rows.length}]`);
    ok(page.total === N, `…and X-Total-Count says ${N}  [got ${page.total}]`);
    ok(!page.rows.some((p) => p.id === needle), "…and the oldest playbook is not among them");

    console.log("\n=== 2. the server search and filters reach it ===");
    const byName = await get(`/api/soar/playbooks?search=${encodeURIComponent(needleName)}`);
    ok(byName.status === 200 && byName.rows.length === 1 && byName.rows[0].id === needle && byName.total === 1, `search by name finds it, count 1  [got ${byName.rows.length}, total ${byName.total}]`);
    const byDesc = await get(`/api/soar/playbooks?search=${encodeURIComponent(`haystack-${S}`)}`);
    ok(byDesc.rows.length === 1 && byDesc.rows[0].id === needle, `search by description finds it  [got ${byDesc.rows.length}]`);
    const byCatTerm = await get(`/api/soar/playbooks?search=threat_cont`);
    ok(byCatTerm.rows.some((p) => p.id === needle), "search by category text finds it — as the box always promised");
    const wild = await get(`/api/soar/playbooks?search=${encodeURIComponent(`needle_${S}`)}`);
    ok(wild.rows.length === 0, `…and a LIKE wildcard in the term means itself  [got ${wild.rows.length}]`);
    const byCat = await get(`/api/soar/playbooks?category=threat_containment`);
    ok(byCat.rows.length === 1 && byCat.rows[0].id === needle, `?category narrows to it  [got ${byCat.rows.length}]`);
    const disabled = await get(`/api/soar/playbooks?enabled=false`);
    ok(disabled.rows.length === 1 && disabled.rows[0].id === needle, `?enabled=false narrows to it  [got ${disabled.rows.length}]`);
    const enabled = await get(`/api/soar/playbooks?enabled=true&limit=1`);
    ok(enabled.rows.length === 1 && enabled.total === N - 1, `?enabled=true counts the other ${N - 1}  [got total ${enabled.total}]`);
    const templates = await get(`/api/soar/playbooks?template=true`);
    ok(templates.rows.length === 1 && templates.rows[0].id === needle, `?template=true narrows to it  [got ${templates.rows.length}]`);

    console.log("\n=== 3. paging reaches the end ===");
    const first = await get(`/api/soar/playbooks?limit=50`);
    ok(first.rows.length === 50 && first.total === N, `limit=50 is 50 rows of ${N}  [got ${first.rows.length}, total ${first.total}]`);
    const last = await get(`/api/soar/playbooks?limit=50&offset=250`);
    ok(last.rows.length === 10 && last.rows.some((p) => p.id === needle), `offset=250 is the last 10, the needle among them  [got ${last.rows.length}]`);
    const clamped = await get(`/api/soar/playbooks?limit=9999`);
    ok(clamped.rows.length === N, `limit clamps to 500, so every one of ${N} comes back  [got ${clamped.rows.length}]`);

    console.log("\n=== 4. the stats route lists every category for the filter ===");
    const stats = await get(`/api/soar/playbooks/stats`);
    const cats: string[] = Array.isArray(stats.json?.categories) ? stats.json.categories : [];
    ok(["incident_response", "notification", "threat_containment"].every((c) => cats.includes(c)), `stats.categories carries all three  [${cats.join(", ")}]`);

    console.log("\n=== 5. a run names its playbook, even one beyond the loaded page ===");
    const runs = await get(`/api/soar/executions`);
    const row = runs.rows.find((r) => r.id === run);
    ok(row && row.playbookName === needleName, `the default execution list carries playbookName  [got ${row?.playbookName}]`);
    const scoped = await get(`/api/soar/executions?status=completed`);
    const row2 = scoped.rows.find((r) => r.id === run);
    ok(row2 && row2.playbookName === needleName, `…and so does the status-scoped list  [got ${row2?.playbookName}]`);
    ok(row && !("executionLog" in row) && !("outputData" in row), "the list still omits the two JSONB blobs");

    console.log("\n=== 6. source ===");
    const src = read("client/src/pages/soar-playbooks.tsx");
    ok(/const t = setTimeout\(\(\) => setDebouncedPlaybookSearch\(playbookSearch\.trim\(\)\), 300\);/.test(src), "the page debounces the term");
    ok(/queryKey: \["\/api\/soar\/playbooks", "paged", debouncedPlaybookSearch, playbookCategoryFilter, playbookStatusFilter\],/.test(src), "…keys the list on the term and both filters");
    ok(/if \(debouncedPlaybookSearch\) params\.set\("search", debouncedPlaybookSearch\);\s*if \(playbookCategoryFilter !== "all"\) params\.set\("category", playbookCategoryFilter\);\s*if \(playbookStatusFilter !== "all"\) params\.set\("enabled", String\(playbookStatusFilter === "enabled"\)\);/.test(src), "…and sends all three to the route");
    ok(/const total = parseInt\(res\.headers\.get\("X-Total-Count"\) \|\| "0", 10\);/.test(src), "…reading X-Total-Count");
    ok(/const visiblePlaybooks = playbooks;/.test(src) && !/p\.name\.toLowerCase\(\)\.includes\(q\)/.test(src), "the browser-side filter is gone");
    ok(/data-testid="button-load-more-playbooks"/.test(src), "there is a Load more button");
    ok(/\{execution\.playbookName \|\| playbook\?\.name \|\| "Unknown Playbook"\}/.test(src), "the run row reads the name from the server first");
    ok(/queryFn: \(\) => apiJson<Playbook\[\]>\("\/api\/soar\/playbooks\?template=true&limit=500"\),/.test(src), "the template library is its own estate-wide fetch, not the filtered page");
    const st = read("server/storage.ts");
    ok(/\.where\(soarPlaybookWhere\(tenantId, f\)\)\.orderBy\(desc\(soarPlaybooks\.createdAt\)\)\.limit\(f\?\.limit \?\? \(tenantId \? 200 : 500\)\)\.offset\(f\?\.offset \?\? 0\);/.test(st), "storage applies the filter, limit and offset");
    const rt = read("server/routes.ts");
    ok(/app\.get\("\/api\/soar\/playbooks", apiLimiter, isAuthenticated, enforceTenantIsolation, soarPlaybookListHandler\);/.test(rt), "the route is the module's handler, behind the same guards");
    ok(/res\.json\(await withPlaybookNames\(executions\)\);/.test(rt) && /return res\.json\(await withPlaybookNames\(rows\)\);/.test(rt), "both execution list paths carry the name");
    const readme = read("README.md");
    ok(/playbook list searches and pages on the server/.test(readme) && /a run names its playbook/.test(readme), "README says so");
  } finally {
    server.close();
    await purgeTenant(pool, tenantA);
    const res = await tenantResidue(pool, tenantA);
    console.log("\n=== 7. nothing leaked ===");
    ok(res.total === 0, `the scratch tenant is gone  [residue ${res.total}]`);
    await pool.end();
  }

  console.log(`\n${"═".repeat(60)}\n  soar-playbook-list-reaches-every-row: ${passed} passed, ${failed} failed\n${"═".repeat(60)}`);
  if (failed) { for (const f of failures) console.log(`  ✗ ${f}`); process.exitCode = 1; }
}
main().catch((e) => { console.error(e); process.exit(1); });
