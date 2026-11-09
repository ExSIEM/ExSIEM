/**
 * Every writer of IOC entries clears the cached IOC list.
 *
 * WHAT WAS WRONG. GET /api/iocs serves its default page from
 * `ioc:list:<tenant>` for five minutes. The IOC routes cleared that key on
 * their own create/update/delete — and nothing else did. A MISP sync, a MISP
 * attribute import, the SOC bulk import, Block IP / Unblock IP and every
 * threat-intel feed poll wrote rows the Threat Intel page then could not
 * see: "MISP sync successful: synced 120 IOCs" followed by the pre-sync
 * list, because the page's own invalidation was answered from the cache.
 *
 * WHAT THIS PINS, live: prime the cache with a GET, bulk-import through the
 * SOC API, GET again → the new rows, immediately. Source: one helper
 * (server/iocListCache.ts) and every writer calls it.
 *
 * Run: DATABASE_URL=… npx tsx tests/ioc-writers-clear-the-list-cache.test.ts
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
  console.error("DATABASE_URL must be set — this gate drives the real routes against a real database.");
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
  const call = async (method: string, path: string, body?: unknown) => {
    const res = await fetch(`${base}${path}`, {
      method, headers: { "content-type": "application/json", "x-requested-with": "XMLHttpRequest" },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    const json: any = await res.json().catch(() => null);
    return { status: res.status, json };
  };
  const listHas = async (value: string) => {
    const r = await call("GET", `/api/iocs`);
    const rows: any[] = Array.isArray(r.json) ? r.json : [];
    return { status: r.status, has: rows.some((x) => x.value === value), n: rows.length };
  };

  try {
    await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3)`, [tenantA, `ioccache-A-${S}`, `a-${S}@example.test`]);
    await pool.query(`INSERT INTO users (id, email, first_name, last_name, tenant_id, role) VALUES ($1,$2,'Ada','Admin',$3,'admin')`, [admin, `admin-${S}@example.test`, tenantA]);

    console.log("\n=== 1. prime the cache, write through the SOC bulk import, read again ===");
    const before = await listHas(`198.51.100.${S.charCodeAt(0) % 200 + 1}`);
    ok(before.status === 200, `GET /api/iocs primes the default-page cache  [got ${before.status}, ${before.n} rows]`);
    const ip = `203.0.113.${(S.charCodeAt(1) % 200) + 1}`;
    const imp = await call("POST", `/api/soc/iocs/bulk/import`, { iocs: [{ type: "IP", value: ip, threatLevel: "high", source: `gate-${S}`, description: `bulk ${S}` }] });
    ok(imp.status === 200 && Number(imp.json?.imported) === 1, `the SOC bulk import stored one IOC  [got ${imp.status}, ${JSON.stringify(imp.json)}]`);
    const after = await listHas(ip);
    ok(after.status === 200 && after.has, `…and the very next GET /api/iocs shows it (no five-minute stale window)  [has=${after.has}]`);

    console.log("\n=== 2. source: one helper, every writer ===");
    const helper = read("server/iocListCache.ts");
    ok(/export function invalidateIocList\(tenantId: string \| null \| undefined\): void \{\s*if \(tenantId\) CacheService\.getInstance\(\)\.delete\('ioc', iocListCacheKey\(tenantId\)\);/.test(helper), "server/iocListCache.ts drops the tenant's cached default page");
    const iocs = read("server/routes/iocs.ts");
    ok(/const cacheKey = iocListCacheKey\(tenantId\);/.test(iocs) && (iocs.match(/invalidateIocList\(\(req as any\)\.tenantId\);/g) ?? []).length === 3 && !/ioc:list:\$\{/.test(iocs), "the IOC routes read and clear through the helper (no private copy of the key)");
    const misp = read("server/routes/mispConfigs.ts");
    ok((misp.match(/invalidateIocList\(tenantId\);/g) ?? []).length === 2, "MISP sync and MISP attribute import clear it after their batch inserts");
    const soc = read("server/routes/socOperations.ts");
    ok((soc.match(/invalidateIocList\(tenantId\);/g) ?? []).length === 3, "Block IP, Unblock IP and the SOC bulk import clear it");
    const hub = read("server/threatIntelHub.ts");
    ok(/invalidateIocList\(tenantId\);\s*return inserted;\s*\}/.test(hub), "a threat-intel feed poll (upsertIOCs) clears it");
    ok(/Every write path that stores IOCs[^|]{0,200}clears the cached list/.test(read("README.md")), "README says so");
  } finally {
    server.close();
    await purgeTenant(pool, tenantA);
    const res = await tenantResidue(pool, tenantA);
    console.log("\n=== 3. nothing leaked ===");
    ok(res.total === 0, `the scratch tenant is gone  [residue ${res.total}]`);
    await pool.end();
  }

  console.log(`\n${"═".repeat(60)}\n  ioc-writers-clear-the-list-cache: ${passed} passed, ${failed} failed\n${"═".repeat(60)}`);
  if (failed) { for (const f of failures) console.log(`  ✗ ${f}`); process.exitCode = 1; }
}
main().catch((e) => { console.error(e); process.exit(1); });
