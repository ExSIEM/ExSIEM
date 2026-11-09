/**
 * The log-source search reaches every row.
 *
 * WHAT WAS WRONG. log-sources.tsx fetched the bare /api/siem/log-sources
 * (the route's newest 500) and ran its search box over them in the browser,
 * over name and description, so an older source could not be found. The
 * route took ?search but matched the name only.
 *
 * WHAT THIS PINS, live: 600 sources, the OLDEST carries the needle; the
 * default answer is 500 without it; ?search finds it by name and by
 * description. Source: the page sends the debounced term as ?search, the
 * route matches name OR description, and the browser-side filter is gone.
 *
 * Run: DATABASE_URL=… npx tsx tests/log-sources-search-reaches-every-row.test.ts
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
const admin = randomUUID();

async function main() {
  const app = express();
  app.use(express.json());
  app.use((req: any, _res, next) => {
    req.session = { nativeUserId: admin, loginAt: Date.now(), destroy: (cb?: any) => cb && cb(), save: (cb?: any) => cb && cb() };
    next();
  });
  const { registerRoutes } = await import("../server/routes");
  await registerRoutes(app as any);
  const server = app.listen(0, "127.0.0.1");
  await new Promise<void>((r) => server.once("listening", () => r()));
  const base = `http://127.0.0.1:${(server.address() as any).port}`;
  const get = async (qs: string) => {
    const res = await fetch(`${base}/api/siem/log-sources${qs}`, { headers: { "x-requested-with": "XMLHttpRequest" } });
    const json: any = await res.json().catch(() => null);
    return { status: res.status, rows: (Array.isArray(json) ? json : []) as any[] };
  };

  try {
    await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3)`, [tenantA, `sources-${S}`, `a-${S}@example.test`]);
    await pool.query(`INSERT INTO users (id, email, first_name, last_name, tenant_id, role) VALUES ($1,$2,'Ada','Admin',$3,'admin')`, [admin, `admin-${S}@example.test`, tenantA]);
    const N = 600, needle = randomUUID();
    // The needle is the OLDEST source, so it sits last in the createdAt DESC order.
    await pool.query(`INSERT INTO log_ingestion_sources (id, tenant_id, name, description, source_type, is_enabled, status, events_received, created_at) VALUES ($1,$2,$3,$4,'syslog_udp',true,'active',0, now() - interval '2 days')`,
      [needle, tenantA, `needle-${S}`, `haystack-${S} collector for the gate`]);
    const rows: string[][] = [];
    for (let i = 1; i < N; i++) rows.push([randomUUID(), `src-${i}-${S}`, `routine ${i}`]);
    for (let i = 0; i < rows.length; i += 150) {
      const chunk = rows.slice(i, i + 150);
      const values = chunk.map((_, k) => `($${k * 3 + 1},'${tenantA}',$${k * 3 + 2},$${k * 3 + 3},'syslog_udp',true,'active',0, now() - (${i + k} || ' seconds')::interval)`).join(",");
      await pool.query(`INSERT INTO log_ingestion_sources (id, tenant_id, name, description, source_type, is_enabled, status, events_received, created_at) VALUES ${values}`, chunk.flat());
    }

    console.log("\n=== 1. the bare fetch (what the page used to search) is the newest 500 of 600 ===");
    const page = await get("");
    ok(page.status === 200 && page.rows.length === 500, `500 rows  [got ${page.status}, ${page.rows.length}]`);
    ok(!page.rows.some((s) => s.id === needle), "…and the oldest source is not among them");

    console.log("\n=== 2. the server search reaches it ===");
    const byName = await get(`?search=${encodeURIComponent(`needle-${S}`)}`);
    ok(byName.status === 200 && byName.rows.length === 1 && byName.rows[0].id === needle, `search by name finds it  [got ${byName.rows.length}]`);
    const byDesc = await get(`?search=${encodeURIComponent(`haystack-${S}`)}`);
    ok(byDesc.status === 200 && byDesc.rows.length === 1 && byDesc.rows[0].id === needle, `search by description finds it — as the page's box always promised  [got ${byDesc.rows.length}]`);
    const wild = await get(`?search=${encodeURIComponent(`needle_${S}`)}`);
    ok(wild.rows.length === 0, `…and a LIKE wildcard in the term means itself  [got ${wild.rows.length}]`);

    console.log("\n=== 3. source ===");
    const src = read("client/src/pages/log-sources.tsx");
    ok(/const t = setTimeout\(\(\) => setDebouncedSourceSearch\(searchQuery\.trim\(\)\), 300\);/.test(src), "the page debounces the term");
    ok(/queryKey: \['\/api\/siem\/log-sources', debouncedSourceSearch\],\s*queryFn: \(\) => apiJson<LogSource\[\]>\(`\/api\/siem\/log-sources\$\{debouncedSourceSearch \? `\?search=\$\{encodeURIComponent\(debouncedSourceSearch\)\}` : ""\}`\)/.test(src), "…and sends it to the server as ?search");
    ok(/const filteredSources = sources;/.test(src) && !/source\.name\.toLowerCase\(\)\.includes\(searchQuery\.toLowerCase\(\)\)/.test(src), "the browser-side filter is gone");
    const rt = read("server/routes/productionSiem.ts");
    ok(/if \(search\) conditions\.push\(or\(ilike\(logIngestionSources\.name, `%\$\{escapeLike\(String\(search\)\)\}%`\), ilike\(logIngestionSources\.description, `%\$\{escapeLike\(String\(search\)\)\}%`\)\)!\);/.test(rt), "the route matches name OR description");
    ok(/source search runs on the server/.test(read("README.md")), "README says so");
  } finally {
    server.close();
    await purgeTenant(pool, tenantA);
    const res = await tenantResidue(pool, tenantA);
    console.log("\n=== 4. nothing leaked ===");
    ok(res.total === 0, `the scratch tenant is gone  [residue ${res.total}]`);
    await pool.end();
  }

  console.log(`\n${"═".repeat(60)}\n  log-sources-search-reaches-every-row: ${passed} passed, ${failed} failed\n${"═".repeat(60)}`);
  if (failed) { for (const f of failures) console.log(`  ✗ ${f}`); process.exitCode = 1; }
}
main().catch((e) => { console.error(e); process.exit(1); });
