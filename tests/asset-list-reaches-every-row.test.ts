/**
 * The Network Assets list searches and pages on the server.
 *
 * WHAT WAS WRONG. GET /api/network-assets answered the newest 1,000 assets
 * as a bare array and assets.tsx rendered every one of them with only a
 * segment filter applied in the browser: on a larger estate the rest were
 * silently gone, and nothing could be found by name or IP.
 *
 * WHAT THIS PINS, live: 1,200 assets, the OLDEST carries the needle; the
 * default answer is 1,000 of 1,200 (X-Total-Count) without it, ?search finds
 * it by hostname and by IP, ?offset reaches it, ?segmentId filters on the
 * server, a LIKE wildcard in the term means itself, the risk-score join
 * still rides along, and another tenant's twin is not counted. Source: the
 * page sends the debounced term and the segment to the server, pages by
 * offset, reads the count, and the browser-side segment filter is gone.
 *
 * Run: DATABASE_URL=… npx tsx tests/asset-list-reaches-every-row.test.ts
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
    const res = await fetch(`${base}/api/network-assets${qs ? `?${qs}` : ""}`, { headers: { "x-requested-with": "XMLHttpRequest" } });
    const json: any = await res.json().catch(() => null);
    return { status: res.status, rows: (Array.isArray(json) ? json : []) as any[], total: Number(res.headers.get("x-total-count") ?? -1) };
  };

  try {
    for (const [t, tag] of [[tenantA, "A"], [tenantB, "B"]] as const) {
      await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3)`, [t, `assets-${tag}-${S}`, `${tag}-${S}@example.test`]);
    }
    await pool.query(`INSERT INTO users (id, email, first_name, last_name, tenant_id, role) VALUES ($1,$2,'Ada','Lovelace',$3,'analyst')`, [ada, `ada-${S}@example.test`, tenantA]);
    const segment = randomUUID();
    await pool.query(`INSERT INTO network_segments (id, tenant_id, name, network_range, segment_type) VALUES ($1,$2,$3,'10.99.0.0/16','internal')`, [segment, tenantA, `seg-${S}`]);
    const N = 1200, needle = randomUUID(), now = Date.now();
    const mk = (id: string, tenant: string, name: string, hostname: string | null, ip: string, seg: string | null, owner: string | null, createdAt: Date) =>
      pool.query(`INSERT INTO network_assets (id, tenant_id, name, asset_type, hostname, ip_address, segment_id, owner, created_at) VALUES ($1,$2,$3,'server',$4,$5,$6,$7,$8)`, [id, tenant, name, hostname, ip, seg, owner, createdAt]);
    // The needle is the OLDEST asset, so it sits last in the createdAt DESC order.
    await mk(needle, tenantA, `Needle ${S}`, `needle-${S}.corp`, "10.99.255.254", segment, `owner_100%_${S}`, new Date(now - (N + 10) * 1000));
    for (let i = 0; i < N - 1; i++) {
      await mk(randomUUID(), tenantA, `Routine ${i} ${S}`, `r${i}-${S}.corp`, `10.${100 + Math.floor(i / 250)}.${Math.floor((i % 250) / 1) % 256}.${(i * 7) % 250 + 1}`, i % 10 === 0 ? segment : null, null, new Date(now - i * 1000));
    }
    await mk(randomUUID(), tenantB, `Needle ${S}`, `needle-${S}.corp`, "10.99.255.254", null, null, new Date(now));
    // asset_risk_scores is not in the Drizzle schema — assetRiskEngine.ts
    // creates it lazily on its own first run (server/assetRiskEngine.ts,
    // updateAllAssetRiskScores), so a freshly-provisioned CI database never
    // has it yet. Mirror that same DDL here rather than depend on the
    // engine's 15-minute cycle having fired before this gate runs.
    await pool.query(`
      CREATE TABLE IF NOT EXISTS asset_risk_scores (
        asset_id    TEXT        NOT NULL,
        tenant_id   TEXT        NOT NULL,
        risk_score  INTEGER     NOT NULL DEFAULT 0,
        risk_category TEXT      NOT NULL DEFAULT 'minimal',
        breakdown   JSONB       NOT NULL DEFAULT '{}',
        calculated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        PRIMARY KEY (asset_id, tenant_id)
      )
    `);
    await pool.query(`INSERT INTO asset_risk_scores (tenant_id, asset_id, risk_score, risk_category, breakdown, calculated_at) VALUES ($1,$2,77,'high','{}',now())`, [tenantA, needle]);

    console.log("\n=== 1. the default answer is the cap, and says so ===");
    const all = await get("");
    ok(all.status === 200 && all.rows.length === 1000 && all.total === N, `1,000 rows of ${N}, X-Total-Count is the population  [got ${all.status}, ${all.rows.length}/${all.total}]`);
    ok(!all.rows.some((a) => a.id === needle), "…and the oldest asset is not among them");

    console.log("\n=== 2. the search, the offset and the segment reach it ===");
    const byHost = await get(`limit=50&search=${encodeURIComponent(`needle-${S}`)}`);
    ok(byHost.status === 200 && byHost.rows.length === 1 && byHost.rows[0].id === needle && byHost.total === 1, `search by hostname finds it, X-Total-Count 1 (the other tenant's twin is not counted)  [got ${byHost.rows.length}/${byHost.total}]`);
    const byIp = await get(`limit=50&search=10.99.255.254`);
    ok(byIp.rows.length === 1 && byIp.rows[0].id === needle, `search by IP finds it  [got ${byIp.rows.length}]`);
    const byOwner = await get(`limit=50&search=${encodeURIComponent(`owner_100%_${S}`)}`);
    ok(byOwner.rows.length === 1 && byOwner.rows[0].id === needle, `search by owner with "%" and "_" meaning themselves  [got ${byOwner.rows.length}]`);
    const wild = await get(`limit=50&search=${encodeURIComponent(`needle_${S}`)}`);
    ok(wild.rows.length === 0 && wild.total === 0, `…so "_" does not match "-"  [got ${wild.rows.length}/${wild.total}]`);
    const last = await get(`limit=50&offset=1150`);
    ok(last.status === 200 && last.rows.length === 50 && last.rows[last.rows.length - 1].id === needle, `offset=1150 answers the last 50, the needle last  [got ${last.rows.length}]`);
    const seg = await get(`limit=50&segmentId=${segment}`);
    ok(seg.status === 200 && seg.total === 121 && seg.rows.length === 50 && seg.rows.every((a) => a.segmentId === segment), `segmentId filters on the server: 121 in the segment (120 routine + the needle), paged  [got ${seg.rows.length}/${seg.total}]`);
    const segNeedle = await get(`limit=50&segmentId=${segment}&search=${encodeURIComponent(`needle-${S}`)}`);
    ok(segNeedle.rows.length === 1 && segNeedle.total === 1, `…and combines with the search  [got ${segNeedle.rows.length}/${segNeedle.total}]`);
    ok(byHost.rows[0]?.riskScore === 77 && byHost.rows[0]?.riskCategory === "high", `the risk-score join still rides along on a filtered page  [got ${byHost.rows[0]?.riskScore}/${byHost.rows[0]?.riskCategory}]`);

    console.log("\n=== 3. source ===");
    const page = read("client/src/pages/assets.tsx");
    ok(/const t = setTimeout\(\(\) => setAssetTerm\(assetSearch\.trim\(\)\), 300\);/.test(page) && /if \(assetTerm\) params\.set\("search", assetTerm\);/.test(page), "the page sends the debounced term as `search`");
    ok(/if \(selectedSegment !== "all"\) params\.set\("segmentId", selectedSegment\);/.test(page), "…and the segment filter as `segmentId`");
    ok(/useInfiniteQuery<\{ items: NetworkAsset\[\]; total: number \}>\(\{\s*queryKey: \["\/api\/network-assets", "paged", selectedSegment, assetTerm\],/.test(page) && /parseInt\(r\.headers\.get\("X-Total-Count"\) \|\| "0", 10\)/.test(page), "…as an infinite query keyed by both, reading X-Total-Count");
    ok(/return last\.items\.length === ASSET_PAGE && loaded < last\.total \? loaded : undefined;/.test(page), "…that stops paging when the population is loaded");
    ok(/const filteredAssets = assets;/.test(page) && !/assets\.filter\(asset => asset\.segmentId === selectedSegment\)/.test(page), "the browser-side segment filter is gone");
    ok(/data-testid="input-asset-search"/.test(page) && /Showing \{filteredAssets\.length\} of \{assetsTotal\} assets/.test(page) && /data-testid="button-load-more-assets"/.test(page), "the page has a search box, reads N of M and offers Load more");
    const rt = read("server/routes/networkAssets.ts");
    ok(/storage\.getNetworkAssets\(tenantId \?\? undefined, filter\)/.test(rt) && /storage\.countNetworkAssets\(tenantId \?\? undefined, filter\)/.test(rt) && /res\.setHeader\("X-Total-Count", String\(total\)\)/.test(rt), "the route passes the filter to storage and answers the count");
    ok(read("server/networkAssetFilter.ts").includes('term.replace(/[\\\\%_]/g, "\\\\$&")'), "LIKE wildcards in the term are escaped");
    ok(/asset list searches and pages on the server/.test(read("README.md")), "README says so");
  } finally {
    server.close();
    await pool.query(`DELETE FROM asset_risk_scores WHERE tenant_id = $1`, [tenantA]).catch(() => {});
    await purgeTenant(pool, tenantA);
    await purgeTenant(pool, tenantB);
    const res = (await tenantResidue(pool, tenantA)).total + (await tenantResidue(pool, tenantB)).total;
    console.log("\n=== 4. nothing leaked ===");
    ok(res === 0, `the scratch tenants are gone  [residue ${res}]`);
    await pool.end();
  }

  console.log(`\n${"═".repeat(60)}\n  asset-list-reaches-every-row: ${passed} passed, ${failed} failed\n${"═".repeat(60)}`);
  if (failed) { for (const f of failures) console.log(`  ✗ ${f}`); process.exitCode = 1; }
}
main().catch((e) => { console.error(e); process.exit(1); });
