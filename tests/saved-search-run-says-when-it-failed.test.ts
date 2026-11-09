/**
 * A saved-search Run says when the query failed.
 *
 * WHAT WAS WRONG. executeExQL answers { success:false, totalCount:0, error }
 * on a parse error or a tier timeout rather than throwing. runSavedSearch
 * wrote lastRunResults = 0 for that run, and the page toasted "Search
 * executed — 0 results" and showed "Last results: 0": a broken query read
 * as an empty result.
 *
 * WHAT THIS PINS, live: a search whose query cannot run answers HTTP 200
 * with result.success:false and an error; its last good result count is
 * kept while runCount still advances. Source: the page toasts the failure
 * as a failure.
 *
 * Run: DATABASE_URL=… npx tsx tests/saved-search-run-says-when-it-failed.test.ts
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

const pool = new pg.Pool({ connectionString: DATABASE_URL, max: 4 });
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
  const H = { "content-type": "application/json", "x-requested-with": "XMLHttpRequest" };
  const call = async (method: string, path: string, body?: unknown) => {
    const res = await fetch(`${base}${path}`, { method, headers: H, body: body === undefined ? undefined : JSON.stringify(body) });
    const json: any = await res.json().catch(() => null);
    return { status: res.status, json };
  };

  try {
    await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3)`, [tenantA, `ss-${S}`, `a-${S}@example.test`]);
    await pool.query(`INSERT INTO users (id, email, first_name, last_name, tenant_id, role) VALUES ($1,$2,'Ada','Lovelace',$3,'analyst')`, [ada, `ada-${S}@example.test`, tenantA]);

    console.log("\n=== 1. a healthy run ===");
    const created = await call("POST", "/api/saved-searches", { name: `gate ${S}`, query: "logs | head 1" });
    const id = created.json?.id;
    ok((created.status === 201 || created.status === 200) && !!id, `the search is created  [got ${created.status}]`);
    const good = await call("POST", `/api/saved-searches/${id}/run`, {});
    ok(good.status === 200 && good.json?.result?.success === true, `a runnable query answers success:true  [got ${good.status}, success=${good.json?.result?.success}]`);
    // Stand in for a last good count the failed run must not overwrite.
    await pool.query(`UPDATE saved_searches SET last_run_results = 7 WHERE id = $1`, [id]);
    const before = await pool.query(`SELECT run_count FROM saved_searches WHERE id = $1`, [id]);

    console.log("\n=== 2. a query that cannot run ===");
    // >4000 chars: executeExQL refuses deterministically with success:false (no log data needed).
    const broken = await call("PATCH", `/api/saved-searches/${id}`, { query: "a".repeat(5000) });
    ok(broken.status === 200, `the query is updated  [got ${broken.status}]`);
    const bad = await call("POST", `/api/saved-searches/${id}/run`, {});
    ok(bad.status === 200 && bad.json?.result?.success === false, `the run answers 200 with result.success:false — the page's onSuccess sees it  [got ${bad.status}, success=${bad.json?.result?.success}]`);
    ok(typeof bad.json?.result?.error === "string" && bad.json.result.error.length > 0, `…and carries the error  [got "${String(bad.json?.result?.error ?? "").slice(0, 60)}"]`);
    const after = await pool.query(`SELECT run_count, last_run_results FROM saved_searches WHERE id = $1`, [id]);
    ok(Number(after.rows[0]?.last_run_results) === 7, `the last good result count is kept, not overwritten with 0  [got ${after.rows[0]?.last_run_results}]`);
    ok(Number(after.rows[0]?.run_count) === Number(before.rows[0]?.run_count) + 1, `…while runCount still advances  [${before.rows[0]?.run_count} → ${after.rows[0]?.run_count}]`);

    console.log("\n=== 3. source ===");
    const page = read("client/src/pages/saved-searches.tsx");
    ok(/if \(r && r\.success === false\) \{\s*toast\(\{ title: "Search failed", description: r\.error \|\| "The query did not run", variant: "destructive" \}\);/.test(page), "the page toasts a failed run as a failure, with the error");
    ok(/toast\(\{ title: "Search executed", description: `\$\{r\?\.totalCount \|\| 0\} results` \}\)/.test(page), "…and \"Search executed — N results\" only otherwise");
    const srv = read("server/savedSearches.ts");
    ok(/lastRunResults: result\.success \? result\.totalCount : sql`\$\{savedSearchesTable\.lastRunResults\}`/.test(srv), "the server keeps the last good count on a failed run");
    ok(/Run says when the query failed/.test(read("README.md")), "README says so");
  } finally {
    server.close();
    await purgeTenant(pool, tenantA);
    const res = await tenantResidue(pool, tenantA);
    console.log("\n=== 4. nothing leaked ===");
    ok(res.total === 0, `the scratch tenant is gone  [residue ${res.total}]`);
    await pool.end();
  }

  console.log(`\n${"═".repeat(60)}\n  saved-search-run-says-when-it-failed: ${passed} passed, ${failed} failed\n${"═".repeat(60)}`);
  if (failed) { for (const f of failures) console.log(`  ✗ ${f}`); process.exitCode = 1; }
}
main().catch((e) => { console.error(e); process.exit(1); });
