/**
 * The Roles page's user search reaches every row.
 *
 * WHAT WAS WRONG. roles.tsx's User Management tab fetched the bare
 * /api/users (the route's first 1,000 rows) and ran its search box over
 * them in the browser, so on a directory above 1,000 the 1,001st user read
 * as "No users found". The route has taken ?search (email, first name, last
 * name, role) since the Users page was fixed the same way.
 *
 * WHAT THIS PINS, live: 1,005 users; the default answer is 1,000 of 1,005
 * and ?search finds the needle. Source: the tab sends the debounced term as
 * ?search and no longer filters in the browser.
 *
 * Run: DATABASE_URL=… npx tsx tests/roles-user-search-reaches-every-row.test.ts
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
    const res = await fetch(`${base}/api/users${qs}`, { headers: { "x-requested-with": "XMLHttpRequest" } });
    const json: any = await res.json().catch(() => null);
    return { status: res.status, rows: (Array.isArray(json) ? json : []) as any[], total: Number(res.headers.get("x-total-count") ?? -1) };
  };

  try {
    await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3)`, [tenantA, `roles-${S}`, `a-${S}@example.test`]);
    await pool.query(`INSERT INTO users (id, email, first_name, last_name, tenant_id, role) VALUES ($1,$2,'Ada','Admin',$3,'admin')`, [admin, `admin-${S}@example.test`, tenantA]);
    const TOTAL = 1005, needle = randomUUID();
    const rows: string[][] = [[needle, `needle-${S}@example.test`, "Grace", "Needle", "analyst"]];
    for (let i = 1; i < TOTAL - 1; i++) rows.push([randomUUID(), `u${i}-${S}@example.test`, "Routine", `User${i}`, i % 7 ? "analyst" : "viewer"]);
    for (let i = 0; i < rows.length; i += 200) {
      const chunk = rows.slice(i, i + 200);
      const values = chunk.map((_, k) => `($${k * 5 + 1},$${k * 5 + 2},$${k * 5 + 3},$${k * 5 + 4},$${k * 5 + 5},'${tenantA}')`).join(",");
      await pool.query(`INSERT INTO users (id, email, first_name, last_name, role, tenant_id) VALUES ${values}`, chunk.flat());
    }

    console.log("\n=== 1. the bare fetch (what the tab used to search) is one page of a bigger directory ===");
    const page1 = await get("");
    ok(page1.status === 200 && page1.rows.length === 1000 && page1.total === TOTAL, `1,000 rows of ${TOTAL}, X-Total-Count says so  [got ${page1.status}, ${page1.rows.length}/${page1.total}]`);
    const all = await get("?limit=1000&offset=1000");
    ok(all.rows.length === TOTAL - 1000, `…and ${TOTAL - 1000} users sit beyond it  [got ${all.rows.length}]`);

    console.log("\n=== 2. the server search reaches the needle wherever it sits ===");
    for (const [what, term] of [["email", `needle-${S}`], ["last name", "Needle"]] as const) {
      const r = await get(`?search=${encodeURIComponent(term)}`);
      ok(r.status === 200 && r.rows.length === 1 && r.rows[0].id === needle && r.total === 1, `search by ${what} → the needle, X-Total-Count 1  [got ${r.rows.length}/${r.total}]`);
    }

    console.log("\n=== 3. source ===");
    // The tab is the Users screen now (users.tsx, embedded) — one user list,
    // one search. What has to hold is that the tab IS that screen, and that the
    // screen searches on the server.
    const page = read("client/src/pages/roles.tsx"), users = read("client/src/pages/users.tsx");
    ok(/<UsersPanel embedded \/>/.test(page) && !/input-search-users/.test(page) && !/queryKey: \["\/api\/users", "search"/.test(page), "the tab is the Users screen, not a second list with a second search");
    ok(/const t = setTimeout\(\(\) => setSearchQuery\(searchTerm\.trim\(\)\), 300\);/.test(users), "that screen debounces the term");
    ok(/search=\$\{encodeURIComponent\(searchQuery\)\}|params\.set\("search", searchQuery\)|\?search=/.test(users) && !/user\.email\?\.toLowerCase\(\)\.includes\(searchLower\)/.test(users), "…and sends it to the server rather than filtering the loaded page");
    ok(/User Management's Users tab is the Users screen itself/.test(read("README.md")), "README says so");
  } finally {
    server.close();
    await purgeTenant(pool, tenantA);
    const res = await tenantResidue(pool, tenantA);
    console.log("\n=== 4. nothing leaked ===");
    ok(res.total === 0, `the scratch tenant is gone  [residue ${res.total}]`);
    await pool.end();
  }

  console.log(`\n${"═".repeat(60)}\n  roles-user-search-reaches-every-row: ${passed} passed, ${failed} failed\n${"═".repeat(60)}`);
  if (failed) { for (const f of failures) console.log(`  ✗ ${f}`); process.exitCode = 1; }
}
main().catch((e) => { console.error(e); process.exit(1); });
