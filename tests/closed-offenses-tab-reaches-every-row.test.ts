/**
 * The Artifacts page's Closed Offenses tab searches and pages on the server.
 *
 * WHAT WAS WRONG. The tab fetched the newest 200 closed offenses and ran the
 * search box and the status filter over them in the browser: "Closed
 * Offenses (200)" was the cap, not the count, and an older closed offense
 * could not be found. GET /api/offenses already took a status list, search,
 * limit/offset and answered X-Total-Count.
 *
 * WHAT THIS PINS, live: 230 closed offenses, the OLDEST carries the needle;
 * the first page does not, the search does, and the count header is the
 * population; the next page starts where the first ended. Source: the tab
 * sends the debounced term and the status to the server, pages by offset,
 * reads the count, shows "N of M" and offers Load more.
 *
 * Run: DATABASE_URL=… npx tsx tests/closed-offenses-tab-reaches-every-row.test.ts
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
    return { status: res.status, rows: (Array.isArray(json) ? json : []) as any[], total: Number(res.headers.get("x-total-count") ?? -1) };
  };

  try {
    await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3)`, [tenantA, `closed-A-${S}`, `a-${S}@example.test`]);
    await pool.query(`INSERT INTO users (id, email, first_name, last_name, tenant_id, role) VALUES ($1,$2,'Ada','Lovelace',$3,'analyst')`, [ada, `ada-${S}@example.test`, tenantA]);
    const N = 230, needle = randomUUID(), now = Date.now();
    const mk = (id: string, title: string, status: string, touched: Date) =>
      pool.query(`INSERT INTO offenses (id, tenant_id, title, description, severity, status, category, source, last_updated, created_at) VALUES ($1,$2,$3,'seeded','low',$4,'other','gate',$5,$5)`, [id, tenantA, title, status, touched]);
    await mk(needle, `Needle ${S} old closed`, "closed", new Date(now - N * 60_000));
    for (let i = 0; i < N - 1; i++) await mk(randomUUID(), `Routine ${i} ${S}`, ["resolved", "closed", "false_positive"][i % 3], new Date(now - i * 60_000));
    await mk(randomUUID(), `Open ${S}`, "open", new Date(now));

    console.log("\n=== 1. the first page (what the tab used to be) does not carry the needle ===");
    const page1 = await get(`/api/offenses?status=resolved,closed,false_positive&limit=200`);
    ok(page1.status === 200 && page1.rows.length === 200 && page1.total === N, `200 rows of ${N} closed  [got ${page1.status}, ${page1.rows.length}/${page1.total}]`);
    ok(!page1.rows.some((o) => o.id === needle), "…and the oldest closed offense is not among them");
    ok(!page1.rows.some((o) => o.status === "open"), "…and no open offense leaks in");

    console.log("\n=== 2. the search and the next page reach it ===");
    const found = await get(`/api/offenses?status=resolved,closed,false_positive&limit=200&search=${encodeURIComponent(`Needle ${S}`)}`);
    ok(found.status === 200 && found.rows.length === 1 && found.rows[0].id === needle && found.total === 1, `search finds the needle, X-Total-Count 1  [got ${found.rows.length}/${found.total}]`);
    const page2 = await get(`/api/offenses?status=resolved,closed,false_positive&limit=200&offset=200`);
    ok(page2.status === 200 && page2.rows.length === N - 200 && page2.rows.some((o) => o.id === needle), `offset=200 answers the remaining ${N - 200}, needle included  [got ${page2.rows.length}]`);
    const onlyFp = await get(`/api/offenses?status=false_positive&limit=200`);
    ok(onlyFp.status === 200 && onlyFp.rows.every((o) => o.status === "false_positive") && onlyFp.total === onlyFp.rows.length, `a single status filter is server-side too  [got ${onlyFp.total}]`);

    console.log("\n=== 3. source ===");
    const page = read("client/src/pages/artifacts.tsx");
    ok(/const t = setTimeout\(\(\) => setClosedSearch\(searchQuery\.trim\(\)\), 300\);/.test(page) && /if \(closedSearch\) params\.set\("search", closedSearch\);/.test(page), "the tab sends the debounced term as `search`");
    ok(/const closedStatusParam = offenseStatusFilter === "all" \? "resolved,closed,false_positive" : offenseStatusFilter;/.test(page), "…and the status filter as `status`");
    ok(/useInfiniteQuery<\{ items: Offense\[\]; total: number \}>\(\{\s*queryKey: \["\/api\/offenses", "closed-for-artifacts", closedStatusParam, closedSearch\],/.test(page) && /parseInt\(r\.headers\.get\("X-Total-Count"\) \|\| "0", 10\)/.test(page), "…as an infinite query keyed by both, reading X-Total-Count");
    ok(/return last\.items\.length === CLOSED_FETCH && loaded < last\.total \? loaded : undefined;/.test(page), "…that stops paging when the population is loaded");
    ok(/const filteredClosedOffenses = closedOffenses;/.test(page) && !/offense\.description\?\.toLowerCase\(\)\.includes\(searchQuery\.toLowerCase\(\)\)/.test(page), "the client-side search over the loaded rows is gone");
    ok(/`\$\{closedOffenses\.length\} of \$\{closedTotal\}`/.test(page) && /data-testid="button-load-more-closed-offenses"/.test(page), "the tab reads N of M and offers Load more");
    ok(/Closed Offenses tab searches and pages on the server/.test(read("README.md")), "README says so");
  } finally {
    server.close();
    await purgeTenant(pool, tenantA);
    const res = await tenantResidue(pool, tenantA);
    console.log("\n=== 4. nothing leaked ===");
    ok(res.total === 0, `the scratch tenant is gone  [residue ${res.total}]`);
    await pool.end();
  }

  console.log(`\n${"═".repeat(60)}\n  closed-offenses-tab-reaches-every-row: ${passed} passed, ${failed} failed\n${"═".repeat(60)}`);
  if (failed) { for (const f of failures) console.log(`  ✗ ${f}`); process.exitCode = 1; }
}
main().catch((e) => { console.error(e); process.exit(1); });
