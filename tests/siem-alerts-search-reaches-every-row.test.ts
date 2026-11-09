/**
 * SIEM Alerts searches and pages on the server, and says how many there are.
 *
 * WHAT WAS WRONG. The page fetched the newest 200 alerts and ran the search box
 * over them in the browser. On a tenant with thousands of alerts a search for
 * "phishing" found only the matches among the newest 200, the header
 * "Alerts (N)" counted the loaded subset, and nothing on the page reached row
 * 201. GET /api/siem/alerts already searched title/description server-side,
 * paged by offset and answered X-Total-Count; the page used none of it.
 *
 * WHAT THIS PINS. Live over the real route: the search finds a row that is
 * not in the first page, the count header is the predicate's population, the
 * next page starts where the first ended, and a category matches (the
 * client-side search used to match it, so the move lost nothing). Source: the
 * page sends the debounced term, pages by offset, reports "N of M", and
 * offers to load the rest.
 *
 * Run: DATABASE_URL=… npx tsx tests/siem-alerts-search-reaches-every-row.test.ts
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
    return { status: res.status, json, total: Number(res.headers.get("x-total-count") ?? -1) };
  };

  try {
    await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3)`, [tenantA, `alerts-search-A-${S}`, `a-${S}@example.test`]);
    await pool.query(`INSERT INTO users (id, email, first_name, last_name, tenant_id, role) VALUES ($1,$2,'Ada','Lovelace',$3,'analyst')`, [ada, `ada-${S}@example.test`, tenantA]);

    // 230 alerts. The OLDEST one is the needle: newest-first paging at 200 never reaches it.
    const N = 230;
    const needle = `needle-${S}`;
    const ids: string[] = [];
    const now = Date.now();
    for (let i = 0; i < N; i++) {
      const id = randomUUID(); ids.push(id);
      const oldest = i === N - 1;
      await pool.query(
        `INSERT INTO alerts (id, tenant_id, title, description, severity, category, status, created_at) VALUES ($1,$2,$3,$4,'medium',$5,'new',$6)`,
        [id, tenantA, oldest ? `Suspicious login ${needle}` : `Routine alert ${i} ${S}`, "seeded", oldest ? "phishing" : "other", new Date(now - i * 1000)],
      );
    }

    console.log("\n=== 1. the first page does not carry the needle; the search does ===");
    const page1 = await get(`/api/siem/alerts?limit=200`);
    ok(page1.status === 200 && Array.isArray(page1.json) && page1.json.length === 200, `page 1 is 200 rows  [got ${page1.status}, ${page1.json?.length}]`);
    ok(page1.total === N, `X-Total-Count is the tenant's population, ${N}  [got ${page1.total}]`);
    ok(!page1.json.some((a: any) => String(a.title).includes(needle)), "…and the needle (the oldest alert) is not among them");
    const found = await get(`/api/siem/alerts?limit=200&search=${encodeURIComponent(needle)}`);
    ok(found.status === 200 && found.json?.length === 1 && String(found.json[0].title).includes(needle), `search=${needle} finds it  [got ${found.json?.length}]`);
    ok(found.total === 1, `…and X-Total-Count is the search's own count, 1  [got ${found.total}]`);

    console.log("\n=== 2. the next page starts where the first ended ===");
    const page2 = await get(`/api/siem/alerts?limit=200&offset=200`);
    ok(page2.status === 200 && page2.json?.length === N - 200, `offset=200 answers the remaining ${N - 200}  [got ${page2.json?.length}]`);
    ok(page2.json?.some((a: any) => String(a.title).includes(needle)), "…including the needle");
    ok(!page2.json?.some((a: any) => page1.json.some((b: any) => b.id === a.id)), "…and no row repeats from page 1");

    console.log("\n=== 3. a category matches, as the page's own search used to ===");
    const byCat = await get(`/api/siem/alerts?limit=200&search=phishing`);
    ok(byCat.status === 200 && byCat.json?.length === 1 && byCat.json[0].category === "phishing", `search=phishing matches the category column  [got ${byCat.json?.length}]`);

    console.log("\n=== 4. source ===");
    const page = read("client/src/pages/siem-alerts.tsx");
    ok(/const t = setTimeout\(\(\) => setSearchTerm\(searchQuery\.trim\(\)\), 300\);/.test(page), "the search term is debounced before it becomes a request");
    ok(/if \(searchTerm\) alertQueryParams\.set\("search", searchTerm\);/.test(page), "…and sent to the server as `search`");
    // The key may carry further filters after the term (the rule-id filter the
    // Correlation Rules page deep-links with), and a comment may sit between
    // the call and its key; what must hold is that the term is part of the key.
    ok(/useInfiniteQuery<\{ items: Alert\[\]; total: number \}>\(\{[\s\S]{0,300}?queryKey: \['\/api\/siem\/alerts', severityFilter, statusFilter, searchTerm(?:, \w+)*\],/.test(page), "the list is an infinite query keyed by the filters AND the term");
    ok(/apiRequest\(`\/api\/siem\/alerts\?\$\{alertQueryParams\}&offset=\$\{pageParam\}`, "GET"\)/.test(page) && /parseInt\(r\.headers\.get\("X-Total-Count"\) \|\| "0", 10\)/.test(page), "…pages by offset and reads X-Total-Count");
    ok(/return last\.items\.length === ALERTS_FETCH && loaded < last\.total \? loaded : undefined;/.test(page), "…and stops paging when the population is loaded");
    ok(!/const matchesSearch = \(alert\?\.title \|\| ''\)\.toLowerCase\(\)\.includes\(q\)/.test(page), "the client-side search over the loaded rows is gone");
    ok(/`Alerts \(\$\{filteredAlerts\.length\} of \$\{alertsTotal\}\)`/.test(page), "the header reads N of M when more exist on the server");
    ok(/data-testid="button-load-more-alerts"/.test(page) && /onClick=\{\(\) => void fetchNextPage\(\)\}/.test(page), "…and a Load more control fetches the next page");
    ok(/const kpiTotal = mAlerts\?\.total \?\? alertsTotal;/.test(page), "the Total tile's fallback is the population, not the loaded subset");
    // GET /alerts lives in server/routes/alertListRoutes.ts since the aggregated
    // tenant view (phase 3); it is registered on productionSiem's router.
    const srv = read("server/routes/alertListRoutes.ts");
    ok(/ilike\(alerts\.category, `%\$\{escapeLike\(String\(search\)\)\}%`\)/.test(srv), "the route's search covers category");
    const readme = read("README.md");
    ok(/The search box searches every alert the tenant has, on the server/.test(readme), "README says so");
  } finally {
    server.close();
    await purgeTenant(pool, tenantA);
    const res = await tenantResidue(pool, tenantA);
    console.log("\n=== 5. nothing leaked ===");
    ok(res.total === 0, `the scratch tenant is gone  [residue ${res.total}]`);
    await pool.end();
  }

  console.log(`\n${"═".repeat(60)}\n  siem-alerts-search-reaches-every-row: ${passed} passed, ${failed} failed\n${"═".repeat(60)}`);
  if (failed) { for (const f of failures) console.log(`  ✗ ${f}`); process.exitCode = 1; }
}
main().catch((e) => { console.error(e); process.exit(1); });
