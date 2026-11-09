/**
 * The IOC page's Export covers the filtered set on the server.
 *
 * WHAT WAS WRONG. ioc-management.tsx built its CSV from the rows it had
 * loaded (5,000 by default, 2,000 on a search) and toasted "Exported N IOCs"
 * with that count, so on a feed-heavy tenant Export was silently partial and
 * called complete. GET /api/soc/iocs/export already applied the list's
 * type/threatLevel/search filters to the whole set (100,000-row ceiling,
 * audit record) — the page never used it. The page also read the loaded
 * count as the population in its "Showing the first 100 of N" note.
 *
 * WHAT THIS PINS, live: 5,201 indicators (one inactive needle, the oldest);
 * the list answers 5,000 and says 5,201 in X-Total-Count; the export answers
 * every row with X-Export-Row-Count, including the inactive one when asked as
 * the page asks; the search and the type/threat-level filters narrow it the
 * way the list narrows; another tenant's twin is not exported. Source: the
 * page calls the server export with the list's filters and includeInactive,
 * toasts the server's row count, flags the ceiling, reads X-Total-Count for
 * the note, and builds no CSV of its own.
 *
 * Run: DATABASE_URL=… npx tsx tests/ioc-export-covers-the-filtered-set.test.ts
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
  const H = { "x-requested-with": "XMLHttpRequest" };
  const list = async (qs: string) => {
    const res = await fetch(`${base}/api/iocs${qs ? `?${qs}` : ""}`, { headers: H });
    const json: any = await res.json().catch(() => null);
    return { status: res.status, rows: (Array.isArray(json) ? json : []) as any[], total: Number(res.headers.get("x-total-count") ?? -1) };
  };
  const exp = async (qs: string) => {
    const res = await fetch(`${base}/api/soc/iocs/export?${qs}`, { headers: H });
    const text = await res.text();
    const lines = text.split("\n").filter((l) => l.length > 0);
    return { status: res.status, type: res.headers.get("content-type") ?? "", header: lines[0] ?? "", rows: lines.slice(1), count: Number(res.headers.get("x-export-row-count") ?? -1), truncated: res.headers.get("x-export-truncated") };
  };

  try {
    for (const [t, tag] of [[tenantA, "A"], [tenantB, "B"]] as const) {
      await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3)`, [t, `ioc-${tag}-${S}`, `${tag}-${S}@example.test`]);
    }
    await pool.query(`INSERT INTO users (id, email, first_name, last_name, tenant_id, role) VALUES ($1,$2,'Ada','Lovelace',$3,'analyst')`, [ada, `ada-${S}@example.test`, tenantA]);
    const N = 5200, needle = `needle-${S}.example`;
    // 5,200 active IPs, a quarter of them high; one INACTIVE Domain needle, the oldest of all.
    await pool.query(
      `INSERT INTO ioc_entries (id, tenant_id, type, value, source, threat_level, is_active, created_at)
       SELECT gen_random_uuid(), $1, 'IP', '10.' || ((g / 65536) % 256) || '.' || ((g / 256) % 256) || '.' || (g % 256), 'gate',
              CASE WHEN g % 4 = 0 THEN 'high' ELSE 'low' END, true, now() - (g || ' seconds')::interval
       FROM generate_series(1, $2::int) g`, [tenantA, N]);
    await pool.query(`INSERT INTO ioc_entries (id, tenant_id, type, value, source, threat_level, is_active, created_at, description) VALUES (gen_random_uuid(), $1, 'Domain', $2, 'gate', 'critical', false, now() - interval '1 day', 'the needle')`, [tenantA, needle]);
    await pool.query(`INSERT INTO ioc_entries (id, tenant_id, type, value, source, threat_level, is_active, created_at) VALUES (gen_random_uuid(), $1, 'Domain', $2, 'gate', 'critical', true, now())`, [tenantB, needle]);

    console.log("\n=== 1. the list is capped and says so; the export is not ===");
    const page = await list("");
    ok(page.status === 200 && page.rows.length === 5000, `the list answers its 5,000-row default page  [got ${page.status}, ${page.rows.length}]`);
    ok(page.total === N + 1, `…and X-Total-Count is the population, ${N + 1}  [got ${page.total}]`);
    const all = await exp("format=csv&includeInactive=true");
    const loaded = new Set(page.rows.map((r) => String(r.value)));
    const exportedValues = all.rows.map((r) => (r.match(/^"[^"]*","([^"]*)"/) ?? [])[1]).filter((v): v is string => !!v);
    const beyond = exportedValues.filter((v) => !loaded.has(v)).length;
    ok(exportedValues.length === N + 1 && beyond === 201, `…so 201 indicators the export carries are not among the loaded rows  [got ${beyond} of ${exportedValues.length}]`);
    ok(all.status === 200 && all.type.startsWith("text/csv") && all.header === "type,value,threatLevel,source,description", `the export answers CSV with the documented header  [got ${all.status}, ${all.type}, ${all.header}]`);
    ok(all.rows.length === N + 1 && all.count === N + 1, `…with every row, ${N + 1}, and X-Export-Row-Count says so  [got ${all.rows.length}/${all.count}]`);
    ok(all.truncated === "false", `…and X-Export-Truncated is false below the ceiling  [got ${all.truncated}]`);
    ok(all.rows.some((r) => r.includes(`"${needle}"`)), "…and the inactive needle is in it, as the page asks (includeInactive mirrors the list)");
    ok(all.rows.filter((r) => r.includes(`"${needle}"`)).length === 1, "…once: the other tenant's twin is not exported");

    console.log("\n=== 2. the export narrows the way the list narrows ===");
    const bySearch = await exp(`format=csv&includeInactive=true&search=${encodeURIComponent(`needle-${S}`)}`);
    ok(bySearch.rows.length === 1 && bySearch.count === 1 && bySearch.rows[0].includes(`"${needle}"`), `search narrows it to the needle  [got ${bySearch.rows.length}/${bySearch.count}]`);
    const activeOnly = await exp(`format=csv&search=${encodeURIComponent(`needle-${S}`)}`);
    ok(activeOnly.rows.length === 0 && activeOnly.count === 0, `…and without includeInactive the inactive needle is left out — which is why the page sends it  [got ${activeOnly.rows.length}]`);
    const high = await exp("format=csv&includeInactive=true&type=ip&threatLevel=high");
    ok(high.rows.length === N / 4 && high.count === N / 4, `type + threat level narrow it to the ${N / 4} high IPs  [got ${high.rows.length}/${high.count}]`);
    const listHigh = await list("type=ip&threatLevel=high&limit=10");
    ok(listHigh.total === N / 4, `…the same ${N / 4} the list counts for those filters  [got ${listHigh.total}]`);

    console.log("\n=== 3. source ===");
    const src = read("client/src/pages/ioc-management.tsx");
    ok(/const r = await apiRequest\(`\/api\/soc\/iocs\/export\?\$\{params\.toString\(\)\}`, "GET"\);/.test(src) && /params\.set\("format", "csv"\);\s*params\.set\("includeInactive", "true"\);/.test(src), "Export calls the server export as CSV with includeInactive");
    ok(/const params = iocListParams\(\);\s*params\.set\("format"/.test(src) && /if \(debouncedSearch\) params\.append\('search', debouncedSearch\);/.test(src), "…with the list's own search/type/threat-level filters");
    ok(/const rows = parseInt\(r\.headers\.get\("X-Export-Row-Count"\) \|\| "", 10\);/.test(src) && /const truncated = r\.headers\.get\("X-Export-Truncated"\) === "true";/.test(src), "…and toasts the server's row count, flagging the ceiling");
    ok(!/toCsv\(/.test(src) && !/filteredIOCs\.map\(ioc => \[ioc\.type, ioc\.value/.test(src), "the browser-built CSV is gone");
    ok(/parseInt\(r\.headers\.get\("X-Total-Count"\) \|\| "0", 10\)/.test(src) && /\(\$\{formatNumber\(iocsTotal\)\} on the server\)/.test(src), "the list reads X-Total-Count and the note says how many are on the server");
    const rt = read("server/routes/socOperations.ts");
    ok(/res\.setHeader\("X-Export-Row-Count", String\(iocs\.length\)\);/.test(rt) && /res\.setHeader\("X-Export-Truncated", iocs\.length >= 100_000 \? "true" : "false"\);/.test(rt), "the export route names its row count and the ceiling");
    ok(/Export on the IOC list is the server's export/.test(read("README.md")), "README says so");
  } finally {
    server.close();
    await purgeTenant(pool, tenantA);
    await purgeTenant(pool, tenantB);
    const res = (await tenantResidue(pool, tenantA)).total + (await tenantResidue(pool, tenantB)).total;
    console.log("\n=== 4. nothing leaked ===");
    ok(res === 0, `the scratch tenants are gone  [residue ${res}]`);
    await pool.end();
  }

  console.log(`\n${"═".repeat(60)}\n  ioc-export-covers-the-filtered-set: ${passed} passed, ${failed} failed\n${"═".repeat(60)}`);
  if (failed) { for (const f of failures) console.log(`  ✗ ${f}`); process.exitCode = 1; }
}
main().catch((e) => { console.error(e); process.exit(1); });
