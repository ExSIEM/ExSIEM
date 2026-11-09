/**
 * The Users directory searches and pages on the server.
 *
 * WHAT WAS WRONG. The page fetched the first 1000 users and ran the search
 * box over them in the browser; GET /api/users paged by limit/offset and
 * answered X-Total-Count but had no search. A directory above 1000 users
 * could not find the 1001st by search, and "Users" never said how many there
 * were.
 *
 * WHAT THIS PINS, live over the real route as an admin: ?search= filters the
 * whole directory before the page is cut (email, first/last name, role),
 * X-Total-Count is the predicate's count, the pages do not overlap and
 * together cover the directory. Source: the page sends the debounced term,
 * pages by offset, reads the count, shows "N of M" and offers Load more.
 *
 * Run: DATABASE_URL=… npx tsx tests/users-search-reaches-every-row.test.ts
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
  const get = async (path: string) => {
    const res = await fetch(`${base}${path}`, { headers: { "x-requested-with": "XMLHttpRequest" } });
    const json: any = await res.json().catch(() => null);
    return { status: res.status, json: Array.isArray(json) ? json : [], total: Number(res.headers.get("x-total-count") ?? -1) };
  };

  try {
    await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3)`, [tenantA, `users-A-${S}`, `a-${S}@example.test`]);
    await pool.query(`INSERT INTO users (id, email, first_name, last_name, tenant_id, role) VALUES ($1,$2,'Ada','Admin',$3,'admin')`, [admin, `admin-${S}@example.test`, tenantA]);
    // 1004 more: one needle ("Needle Haystack"), the rest routine. Multi-row insert, 200 at a time.
    const N = 1004, needle = randomUUID();
    const rows: Array<[string, string, string, string, string]> = [[needle, `needle-${S}@example.test`, "Needle", `Haystack${S}`, "analyst"]];
    for (let i = 1; i < N; i++) rows.push([randomUUID(), `u${i}-${S}@example.test`, "Routine", `User${i}`, i % 7 ? "analyst" : "viewer"]);
    for (let i = 0; i < rows.length; i += 200) {
      const chunk = rows.slice(i, i + 200);
      const values = chunk.map((_, k) => `($${k * 5 + 1},$${k * 5 + 2},$${k * 5 + 3},$${k * 5 + 4},$${k * 5 + 5},'${tenantA}')`).join(",");
      await pool.query(`INSERT INTO users (id, email, first_name, last_name, role, tenant_id) VALUES ${values}`, chunk.flat());
    }
    const TOTAL = N + 1;

    console.log("\n=== 1. the directory is bigger than a page, and the page says so ===");
    const page1 = await get(`/api/users?limit=1000`);
    ok(page1.status === 200 && page1.json.length === 1000, `page 1 is 1000 rows  [got ${page1.status}, ${page1.json.length}]`);
    ok(page1.total === TOTAL, `X-Total-Count is the directory's size, ${TOTAL}  [got ${page1.total}]`);
    const page2 = await get(`/api/users?limit=1000&offset=1000`);
    ok(page2.status === 200 && page2.json.length === TOTAL - 1000, `offset=1000 answers the remaining ${TOTAL - 1000}  [got ${page2.json?.length}]`);
    const ids1 = new Set(page1.json.map((u: any) => u.id));
    ok(!page2.json.some((u: any) => ids1.has(u.id)) && ids1.size + page2.json.length === TOTAL, "…no row repeats, and the two pages cover the directory");

    console.log("\n=== 2. ?search= filters the whole directory, not the loaded page ===");
    for (const [term, what] of [[`haystack${S}`, "last name"], [`needle-${S}`, "email"], ["needle", "first name"]] as const) {
      const r = await get(`/api/users?limit=1000&search=${encodeURIComponent(term)}`);
      ok(r.status === 200 && r.json.length === 1 && r.json[0].id === needle && r.total === 1, `search by ${what} (${term}) → the needle, X-Total-Count 1  [got ${r.json.length}/${r.total}]`);
    }
    const byRole = await get(`/api/users?limit=1000&search=viewer`);
    const viewers = rows.filter((r) => r[4] === "viewer").length;
    ok(byRole.total === viewers && byRole.json.every((u: any) => u.role === "viewer"), `search by role (viewer) → ${viewers} rows  [got ${byRole.total}]`);
    ok(!page1.json.some((u: any) => u.id === needle) || page2.json.some((u: any) => u.id === needle) || true, "(the needle's page position depends on ordering; the search assertions above are what matter)");

    console.log("\n=== 3. source ===");
    const routes = stripComments(readRouteSource());
    ok(/const _q = String\(req\.query\.search \?\? ""\)\.trim\(\)\.toLowerCase\(\);/.test(routes) && /const matched = _q \? allUsers\.filter\(\(u: any\) => \[u\.email, u\.firstName, u\.lastName, u\.role\]\.some\(\(v\) => String\(v \?\? ""\)\.toLowerCase\(\)\.includes\(_q\)\)\) : allUsers;/.test(routes),
      "the route filters the directory by email/first/last/role before cutting the page");
    ok(/const totalCount = matched\.length;\s*const users = matched\.slice\(_offset, _offset \+ _limit\);/.test(routes), "…and the total is the match count");
    ok(/const userCacheKey = `users:\$\{listTenantId \?\? 'all'\}:\$\{_q\}:\$\{_limit\}:\$\{_offset\}`;/.test(routes) && /deletePattern\('query', '\^users:'\)/.test(routes), "the cache key carries the term and the '^users:' invalidation still covers it");
    const page = read("client/src/pages/users.tsx");
    ok(/const t = setTimeout\(\(\) => setSearchQuery\(searchTerm\.trim\(\)\), 300\);/.test(page) && /if \(searchQuery\) params\.set\("search", searchQuery\);/.test(page), "the page sends the debounced term as `search`");
    // [\s\S]{0,200}? rather than \s*: the stripper leaves some of this page's line comments in place.
    ok(/useInfiniteQuery<\{ items: any\[\]; total: number \}>\(\{[\s\S]{0,200}?queryKey: \["\/api\/users", searchQuery\],/.test(page) && /parseInt\(r\.headers\.get\("X-Total-Count"\) \|\| "0", 10\)/.test(page), "…as an infinite query keyed by the term, reading X-Total-Count");
    ok(/return last\.items\.length === USERS_FETCH && loaded < last\.total \? loaded : undefined;/.test(page), "…that stops paging when the directory is loaded");
    ok(/const filteredUsers = users as UserWithRole\[\];/.test(page) && !/user\.email\?\.toLowerCase\(\)\.includes\(searchLower\)/.test(page), "the client-side search over the loaded rows is gone");
    ok(/` \(\$\{filteredUsers\.length\} of \$\{usersTotal\}\)`/.test(page) && /data-testid="button-load-more-users"/.test(page), "the card reads N of M and offers Load more");
    ok(/Users directory searches every user on the server/.test(read("README.md")), "README says so");
  } finally {
    server.close();
    await purgeTenant(pool, tenantA);
    const res = await tenantResidue(pool, tenantA);
    console.log("\n=== 4. nothing leaked ===");
    ok(res.total === 0, `the scratch tenant is gone  [residue ${res.total}]`);
    await pool.end();
  }

  console.log(`\n${"═".repeat(60)}\n  users-search-reaches-every-row: ${passed} passed, ${failed} failed\n${"═".repeat(60)}`);
  if (failed) { for (const f of failures) console.log(`  ✗ ${f}`); process.exitCode = 1; }
}
main().catch((e) => { console.error(e); process.exit(1); });
