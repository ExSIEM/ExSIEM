/**
 * The Log Management export covers the filtered set, honours the User ID
 * filter, and says how much it exported.
 *
 * WHAT WAS WRONG. The page's export copied every field of its query — the
 * table's limit (50) and offset included — into GET /api/logs/export, so the
 * "export" was one page of rows, announced as "Export Successful". The route
 * read level/timeRange/search/component/dates but not userId, which the list
 * route honours, so a user-filtered view exported every user's rows. And the
 * route already answered X-Export-Row-Count / X-Export-Total /
 * X-Export-Truncated, which the page never read.
 *
 * WHAT THIS PINS. Live over the real route: userId narrows the export to
 * that user's rows and the total says so; a small limit is reported as
 * truncated with the full total; a wide limit exports everything. Source:
 * the page drops limit/offset, asks for the ceiling, and its toast reads the
 * headers.
 *
 * Run: DATABASE_URL=… npx tsx tests/log-export-covers-the-filtered-set.test.ts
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
  const exp = async (qs: string) => {
    const res = await fetch(`${base}/api/logs/export?format=json&${qs}`, { headers: { "x-requested-with": "XMLHttpRequest" } });
    await res.text(); // the body is the file; the headers carry what the page reads
    return {
      status: res.status,
      rowCount: Number(res.headers.get("x-export-row-count") ?? -1),
      total: Number(res.headers.get("x-export-total") ?? -1),
      truncated: res.headers.get("x-export-truncated"),
    };
  };

  try {
    await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3)`, [tenantA, `logexp-A-${S}`, `a-${S}@example.test`]);
    await pool.query(`INSERT INTO users (id, email, first_name, last_name, tenant_id, role) VALUES ($1,$2,'Ada','Lovelace',$3,'analyst')`, [ada, `ada-${S}@example.test`, tenantA]);
    // 60 rows in the last hour: 20 by mallory, 40 by others.
    const now = Date.now();
    for (let i = 0; i < 60; i++) {
      await pool.query(`INSERT INTO security_logs (id, tenant_id, source, level, category, message, source_ip, "user", timestamp) VALUES ($1,$2,'gate','warn','network',$3,'10.0.0.1',$4,$5)`,
        [`le-${S}-${i}`, tenantA, `export row ${i} ${S}`, i % 3 === 0 ? `mallory-${S}` : `other-${i}-${S}`, new Date(now - i * 1000)]);
    }

    console.log("\n=== 1. the User ID filter narrows the export ===");
    const mine = await exp(`timeRange=1h&limit=10000&userId=${encodeURIComponent(`mallory-${S}`)}`);
    ok(mine.status === 200 && mine.total === 20 && mine.rowCount === 20 && mine.truncated === "false", `userId=mallory → 20 of 20, not truncated  [got ${mine.status}, ${mine.rowCount}/${mine.total}/${mine.truncated}]`);
    const all = await exp(`timeRange=1h&limit=10000`);
    ok(all.status === 200 && all.total >= 60 && all.rowCount >= 60 && all.truncated === "false", `no userId → at least the 60 seeded rows, not truncated  [got ${all.rowCount}/${all.total}]`);

    console.log("\n=== 2. a capped export says so, with the full total ===");
    const capped = await exp(`timeRange=1h&limit=5&userId=${encodeURIComponent(`mallory-${S}`)}`);
    ok(capped.status === 200 && capped.rowCount === 5 && capped.total === 20 && capped.truncated === "true", `limit=5 → 5 rows, total 20, X-Export-Truncated true (what the page's old limit=50 silently did)  [got ${capped.rowCount}/${capped.total}/${capped.truncated}]`);

    console.log("\n=== 3. source ===");
    const routes = stripComments(readRouteSource());
    const route = routes.slice(routes.indexOf('app.get("/api/logs/export"'), routes.indexOf('app.get("/api/logs/export"') + 4000);
    ok(/userId,\s*\} = req\.query;/.test(route) && /userFilter: userId \? String\(userId\) : undefined,/.test(route), "the export route reads userId and hands it to storage as userFilter");
    const page = read("client/src/pages/log-management.tsx");
    ok(/if \(key === 'limit' \|\| key === 'offset'\) return;/.test(page) && /params\.append\('limit', '10000'\);/.test(page), "the page exports the filters, not the page's limit/offset, and asks for the route's ceiling");
    ok(/parseInt\(response\.headers\.get\('X-Export-Row-Count'\) \|\| '0', 10\)/.test(page) && /response\.headers\.get\('X-Export-Truncated'\) === 'true'/.test(page), "…reads the row count, total and truncation headers");
    ok(/onSuccess: \(\{ rowCount, total, truncated, archiveRows, archiveIncomplete \}\) => \{/.test(page) && /toast\(truncated\s*\? \{ title: `Exported \$\{formatNumber\(rowCount\)\} of \$\{formatNumber\(total\)\} matching rows`/.test(page), "…and the toast says N of M when truncated");
    ok(/if \(truncated && total <= rowCount \+ 1\) \{\s*toast\(\{ title: `Exported \$\{formatNumber\(rowCount\)\} rows; more match`/.test(page), "…or \"more match\" when the rest is in the archive and the server knows only that there is more, not how many");
    ok(!/description: "Log export has been downloaded"/.test(page), "the unconditional 'Log export has been downloaded' is gone");
    ok(/The export covers the filtered set, not the page on screen/.test(read("README.md")), "README says so");
  } finally {
    server.close();
    await purgeTenant(pool, tenantA);
    const res = await tenantResidue(pool, tenantA);
    console.log("\n=== 4. nothing leaked ===");
    ok(res.total === 0, `the scratch tenant is gone  [residue ${res.total}]`);
    await pool.end();
  }

  console.log(`\n${"═".repeat(60)}\n  log-export-covers-the-filtered-set: ${passed} passed, ${failed} failed\n${"═".repeat(60)}`);
  if (failed) { for (const f of failures) console.log(`  ✗ ${f}`); process.exitCode = 1; }
}
main().catch((e) => { console.error(e); process.exit(1); });
