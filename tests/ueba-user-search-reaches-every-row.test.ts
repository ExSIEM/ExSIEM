/**
 * The UEBA User Profiles search reaches every profile.
 *
 * WHAT WAS WRONG. ueba.tsx fetched the first 500 profiles (riskScore DESC)
 * and ran its search box and risk filter over them in the browser; a tenant
 * with more than 500 profiles could not find the rest at all. The route
 * took riskLevel/limit/offset only and set no count header.
 *
 * WHAT THIS PINS, live: 600 profiles, the LOWEST-risk one carries the
 * needle in its department; a 50-row page does not carry it, ?search does
 * (X-Total-Count 1), offset paging reaches it, riskLevel + search combine,
 * a LIKE wildcard in the term means itself, and another tenant's identical
 * username is not counted. Source: the page sends the debounced term and
 * the risk level to the server, pages by offset, reads the count, and the
 * client-side filter is gone.
 *
 * Run: DATABASE_URL=… npx tsx tests/ueba-user-search-reaches-every-row.test.ts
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
const tenantB = randomUUID();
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
  const get = async (qs: string) => {
    const res = await fetch(`${base}/api/ueba/user-profiles?${qs}`, { headers: { "x-requested-with": "XMLHttpRequest" } });
    const json: any = await res.json().catch(() => null);
    return { status: res.status, rows: (Array.isArray(json) ? json : []) as any[], total: Number(res.headers.get("x-total-count") ?? -1) };
  };

  try {
    for (const [t, tag] of [[tenantA, "A"], [tenantB, "B"]] as const) {
      await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3)`, [t, `ueba-${tag}-${S}`, `${tag}-${S}@example.test`]);
    }
    await pool.query(`INSERT INTO users (id, email, first_name, last_name, tenant_id, role) VALUES ($1,$2,'Ada','Lovelace',$3,'analyst')`, [ada, `ada-${S}@example.test`, tenantA]);
    const N = 600, needle = randomUUID();
    const mk = (id: string, tenant: string, username: string, email: string | null, department: string | null, riskScore: number, riskLevel: string) =>
      pool.query(`INSERT INTO ueba_user_profiles (id, tenant_id, username, email, department, risk_score, risk_level) VALUES ($1,$2,$3,$4,$5,$6,$7)`, [id, tenant, username, email, department, riskScore, riskLevel]);
    // The needle: lowest risk of all, so it sits LAST in the riskScore DESC order.
    await mk(needle, tenantA, `needle-${S}`, null, `Dept 100%_${S}`, 0, "low");
    for (let i = 0; i < N - 1; i++) await mk(randomUUID(), tenantA, `routine-${i}-${S}`, `r${i}-${S}@example.test`, i % 7 === 0 ? "Finance" : "Ops", 1 + (i % 90), i % 4 === 0 ? "high" : "low");
    await mk(randomUUID(), tenantB, `needle-${S}`, null, "Other tenant", 99, "critical");

    console.log("\n=== 1. a page of 50 (what the tab loads first) does not carry the lowest-risk profile ===");
    const page1 = await get(`limit=50`);
    ok(page1.status === 200 && page1.rows.length === 50 && page1.total === N, `50 rows of ${N}, X-Total-Count is the population  [got ${page1.status}, ${page1.rows.length}/${page1.total}]`);
    ok(!page1.rows.some((p) => p.id === needle), "…and the needle is not among them");

    console.log("\n=== 2. the search and the paging reach it ===");
    const byName = await get(`limit=50&search=${encodeURIComponent(`needle-${S}`)}`);
    ok(byName.status === 200 && byName.rows.length === 1 && byName.rows[0].id === needle && byName.total === 1, `search by username finds it, X-Total-Count 1 (the other tenant's twin is not counted)  [got ${byName.rows.length}/${byName.total}]`);
    const byDept = await get(`limit=50&search=${encodeURIComponent(`dept 100%_${S}`)}`);
    ok(byDept.rows.length === 1 && byDept.rows[0].id === needle, `search by department, case-insensitive, with "%" and "_" meaning themselves  [got ${byDept.rows.length}]`);
    const wild = await get(`limit=50&search=${encodeURIComponent(`needle_${S}`)}`);
    ok(wild.rows.length === 0 && wild.total === 0, `…so "_" does not match "-"  [got ${wild.rows.length}/${wild.total}]`);
    const last = await get(`limit=50&offset=550`);
    ok(last.status === 200 && last.rows.length === 50 && last.rows[last.rows.length - 1].id === needle, `offset=550 answers the last 50, the needle last  [got ${last.rows.length}, last=${last.rows[last.rows.length - 1]?.id === needle}]`);
    const combined = await get(`limit=50&riskLevel=low&search=${encodeURIComponent(`needle-${S}`)}`);
    ok(combined.rows.length === 1 && combined.total === 1, `riskLevel and search combine  [got ${combined.rows.length}/${combined.total}]`);
    const highOnly = await get(`limit=50&riskLevel=high&search=${encodeURIComponent(`needle-${S}`)}`);
    ok(highOnly.rows.length === 0 && highOnly.total === 0, `…and the needle is not high  [got ${highOnly.rows.length}/${highOnly.total}]`);
    const finance = await get(`limit=50&search=finance`);
    ok(finance.total === Math.ceil((N - 1) / 7) && finance.rows.length === 50, `a broad term counts the whole population and pages  [got ${finance.rows.length}/${finance.total}]`);

    console.log("\n=== 3. source ===");
    const page = read("client/src/pages/ueba.tsx");
    ok(/const t = setTimeout\(\(\) => setProfileSearch\(searchQuery\.trim\(\)\), 300\);/.test(page) && /if \(profileSearch\) params\.set\("search", profileSearch\);/.test(page), "the tab sends the debounced term as `search`");
    ok(/if \(riskLevelFilter && riskLevelFilter !== "all"\) params\.set\("riskLevel", riskLevelFilter\);/.test(page), "…and the risk filter as `riskLevel`");
    ok(/useInfiniteQuery<\{ items: UserProfile\[\]; total: number \}>\(\{\s*queryKey: \["\/api\/ueba\/user-profiles", riskLevelFilter, profileSearch\],/.test(page) && /parseInt\(res\.headers\.get\("X-Total-Count"\) \|\| "0", 10\)/.test(page), "…as an infinite query keyed by both, reading X-Total-Count");
    ok(/return last\.items\.length === USERS_PAGE && loaded < last\.total \? loaded : undefined;/.test(page), "…that stops paging when the population is loaded");
    ok(/const filteredUsers = userProfiles;/.test(page) && !/user\.department\?\.toLowerCase\(\)\.includes\(searchQuery\.toLowerCase\(\)\)/.test(page), "the client-side search over the loaded rows is gone");
    ok(/Showing \{filteredUsers\.length\} of \{usersTotal\} profiles/.test(page) && /data-testid="button-load-more-users"/.test(page), "the tab reads N of M and offers Load more");
    const rt = read("server/routes/ueba.ts");
    ok(/storage\.getUebaUserProfiles\(tenantId, riskLevel, limit, offset, search\)/.test(rt) && /storage\.countUebaUserProfiles\(tenantId, riskLevel, search\)/.test(rt) && /res\.setHeader\("X-Total-Count", String\(total\)\)/.test(rt), "the route passes the term to storage and answers the count");
    ok(read("server/uebaProfileFilter.ts").includes('term.replace(/[\\\\%_]/g, "\\\\$&")'), "LIKE wildcards in the term are escaped");
    ok(/User Profiles search and risk filter run on the server/.test(read("README.md")), "README says so");
  } finally {
    server.close();
    await purgeTenant(pool, tenantA);
    await purgeTenant(pool, tenantB);
    const res = (await tenantResidue(pool, tenantA)).total + (await tenantResidue(pool, tenantB)).total;
    console.log("\n=== 4. nothing leaked ===");
    ok(res === 0, `the scratch tenants are gone  [residue ${res}]`);
    await pool.end();
  }

  console.log(`\n${"═".repeat(60)}\n  ueba-user-search-reaches-every-row: ${passed} passed, ${failed} failed\n${"═".repeat(60)}`);
  if (failed) { for (const f of failures) console.log(`  ✗ ${f}`); process.exitCode = 1; }
}
main().catch((e) => { console.error(e); process.exit(1); });
