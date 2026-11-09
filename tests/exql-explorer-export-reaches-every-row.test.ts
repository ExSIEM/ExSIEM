/**
 * The ExQL Explorer's export reaches every row the query matched.
 *
 * WHAT WAS WRONG. exportCSV/exportJSON in client/src/pages/exql-explorer.tsx
 * serialised `result.rows` — whatever a single /api/exql/execute response
 * held — while the results table's own pager already showed "Showing
 * 1–200 of 2,150 results" with a working Next button. Exporting a query that
 * matched thousands of rows silently wrote one response's worth, with no
 * warning that the file was partial.
 *
 * A prior version of this gate assumed the server caps a plain query's
 * response at PAGE_SIZE (200) rows, matching the client's own display page.
 * Live testing against the real route disproved that: a plain query with no
 * explicit head/limit/tail pipe falls back to parseExQL's `limit: 1000`
 * default (server/exqlEngine.ts), so a single response can hold up to 1,000
 * rows. This gate now seeds past that real cap (2,150 rows) so the export
 * loop's follow-up requests are genuinely exercised, not just confirmed
 * unnecessary.
 *
 * WHAT THIS PINS. Live: 2,150 rows match one query; the first
 * /api/exql/execute response is capped at the server's real 1,000-row
 * default, not the client's 200-row display page; exportAll's algorithm —
 * a response at least PAGE_SIZE (200) long means ask for another, a shorter
 * or empty one means stop — replayed against the real route reaches every
 * row across genuine follow-up requests; an explicit `| head N` in the query
 * is respected (looping stops after N); an aggregation query's single
 * response already carries everything. Source: exportAll pages from the
 * already-loaded offset, cap EXPORT_MAX_ROWS, the truncated/complete toast
 * wording, the buttons wired to it, no bare `exportCSV(result)`/
 * `exportJSON(result)` (the defect) left, and the server's 1,000-row default
 * this gate's expected page/loop counts depend on is still what source says.
 *
 * Run: DATABASE_URL=… npx tsx tests/exql-explorer-export-reaches-every-row.test.ts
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

const PAGE_SIZE = 200;
// The server's default per-call row cap for a plain query (no explicit
// head/limit/tail pipe): parseExQL's `limit: 1000` fallback in
// server/exqlEngine.ts, NOT the client's PAGE_SIZE (200) display stride.
// Pinned against source in section 5 below so a change there is caught here
// too, since the expected page/loop counts below assume it.
const SERVER_DEFAULT_ROW_CAP = 1000;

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
  const exec = async (query: string, offset: number) => {
    const res = await fetch(`${base}/api/exql/execute`, {
      method: "POST",
      headers: { "content-type": "application/json", "x-requested-with": "XMLHttpRequest" },
      body: JSON.stringify({ query, offset }),
    });
    return { status: res.status, json: (await res.json().catch(() => null)) as any };
  };

  /** The exact algorithm exportAll runs, starting from an already-loaded first page. */
  async function exportAllViaHttp(query: string, firstPage: any, firstOffset: number): Promise<{ rows: any[]; loops: number }> {
    const rows = [...firstPage.rows];
    let off = firstOffset + firstPage.rows.length;
    const wholeInOnePage = !!(firstPage.aggregation || firstPage.timechart);
    let loops = 0;
    if (!wholeInOnePage && firstPage.rows.length >= PAGE_SIZE) {
      while (rows.length < 10_000) {
        loops++;
        const page = await exec(query, off);
        if (!page.json?.success || page.json.rows.length === 0) break;
        rows.push(...page.json.rows);
        if (page.json.rows.length < PAGE_SIZE) break;
        off += page.json.rows.length;
      }
    }
    return { rows, loops };
  }

  try {
    await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3)`, [tenantA, `exql-exp-${S}`, `a-${S}@example.test`]);
    await pool.query(`INSERT INTO users (id, email, first_name, last_name, tenant_id, role) VALUES ($1,$2,'Ada','Lovelace',$3,'analyst')`, [ada, `ada-${S}@example.test`, tenantA]);
    const source = `expsrc${S}`;
    // Past SERVER_DEFAULT_ROW_CAP (1000) so the first /api/exql/execute
    // response is genuinely short of the total and exportAll's follow-up
    // requests are actually exercised, not just confirmed unnecessary.
    const N = 2150;
    const now = new Date();
    for (let i = 0; i < N; i += 150) {
      const chunk = Array.from({ length: Math.min(150, N - i) }, (_, k) => i + k);
      const values = chunk.map((_, k) => `($${k * 3 + 1},'${tenantA}',$${k * 3 + 2},'${source}','info',$${k * 3 + 3},'general')`).join(",");
      await pool.query(
        `INSERT INTO security_logs (id, tenant_id, timestamp, source, level, message, category) VALUES ${values}`,
        chunk.flatMap((n) => [randomUUID(), new Date(now.getTime() - n * 1000), `row ${n} ${S}`]),
      );
    }

    console.log("\n=== 1. the bare first page (what the old export wrote) is short of the total ===");
    const first = await exec(`source=${source} last 24h`, 0);
    ok(first.status === 200 && first.json?.success && first.json.rows.length === SERVER_DEFAULT_ROW_CAP, `the first page is capped at the server's real default of ${SERVER_DEFAULT_ROW_CAP} rows — not the client's ${PAGE_SIZE}-row display page  [got ${first.json?.rows?.length}]`);
    ok(first.json.totalCount === N, `…of ${N} total  [got ${first.json.totalCount}]`);

    console.log("\n=== 2. exportAll's algorithm, replayed against the live route, reaches every row across real follow-up requests ===");
    const { rows: allRows, loops } = await exportAllViaHttp(`source=${source} last 24h`, first.json, 0);
    ok(allRows.length === N, `accumulated all ${N} rows  [got ${allRows.length}]`);
    // page 1 (already loaded, 1000 rows) -> +1000 (page 2, a real fetch) -> +150
    // (page 3, short of PAGE_SIZE, stops the loop) = 2 follow-up requests.
    const expectedLoops = 2;
    ok(loops === expectedLoops, `…in ${expectedLoops} follow-up requests actually reaching rows beyond the first page  [got ${loops}]`);
    const messages = new Set(allRows.map((r: any) => r.message));
    ok(messages.size === N, `every row is distinct — no page re-fetched or dropped  [got ${messages.size} unique]`);

    console.log("\n=== 3. an explicit head N in the query is respected (the loop asks once more and gets nothing) ===");
    const headFirst = await exec(`source=${source} last 24h | head 50`, 0);
    ok(headFirst.json?.rows?.length === 50, `head 50 returns exactly 50 in one page  [got ${headFirst.json?.rows?.length}]`);
    const { rows: headRows, loops: headLoops } = await exportAllViaHttp(`source=${source} last 24h | head 50`, headFirst.json, 0);
    ok(headRows.length === 50, `…and the export loop still stops at 50 (rows.length < PAGE_SIZE short-circuits)  [got ${headRows.length}]`);
    ok(headLoops === 0, `…with no follow-up request needed (50 < ${PAGE_SIZE})  [got ${headLoops} loops]`);

    console.log("\n=== 4. an aggregation query's single response already carries everything ===");
    const agg = await exec(`source=${source} last 24h | count by source`, 0);
    ok(agg.json?.success && !!agg.json.aggregation, `count by source returns an aggregation  [got ${JSON.stringify(agg.json?.aggregation ? "yes" : agg.json)}]`);
    const { rows: aggRows, loops: aggLoops } = await exportAllViaHttp(`source=${source} last 24h | count by source`, agg.json, 0);
    ok(aggLoops === 0, `the export loop never pages an aggregation result  [got ${aggLoops} loops]`);
    ok(aggRows.length === agg.json.rows.length, "…exporting exactly the one response's rows");

    console.log("\n=== 5. source ===");
    // parseExQL's default `limit:` appears three times (two early-return edge
    // cases plus the main return this plain query actually takes) — match the
    // main return's exact surrounding block, not just any occurrence of
    // `limit: 1000,`, or a change to the path this gate actually exercises
    // could hide behind an untouched edge-case copy.
    // The window on that return is built by buildTimeRange() since relative
    // windows began resolving at execution time (server/exqlTimeWindow.ts);
    // the limit beside it is what this pin is about.
    ok(/timeRange: buildTimeRange\(start, end, relative, implicitBase\),\s*\n\s*limit: 1000,\s*\n\s*\};\s*\n\}/.test(read("server/exqlEngine.ts")), `parseExQL's default limit on the main return path is still ${SERVER_DEFAULT_ROW_CAP} — this gate's expected page/loop counts assume that`);
    const src = read("client/src/pages/exql-explorer.tsx");
    ok(!/onClick=\{\(\) => exportCSV\(result\)\}/.test(src) && !/onClick=\{\(\) => exportJSON\(result\)\}/.test(src), "the bare single-page export handlers are gone");
    ok(/const EXPORT_MAX_ROWS = 10_000;/.test(src), "export is capped, not unbounded");
    ok(/const exportAll = useCallback\(async \(format: "csv" \| "json"\) => \{/.test(src), "exportAll is the async callback driving both formats");
    ok(/const wholeInOnePage = !!\(result\.aggregation \|\| result\.timechart\);/.test(src), "aggregation/timechart results are recognised as already complete");
    ok(/if \(page\.rows\.length < PAGE_SIZE\) break;/.test(src), "the loop stops on a short page — the same signal the Next button already uses");
    ok(/toCsv\(columns, rows\.map\(row => columns\.map\(col => row\[col\]\)\)\)/.test(src), "CSV still goes through the shared toCsv helper (no hand-rolled escaping)");
    ok(/title: truncated \? "Export Truncated" : "Export Complete",/.test(src), "the toast is truthful about truncation");
    ok(/onClick=\{\(\) => void exportAll\("csv"\)\}/.test(src) && /onClick=\{\(\) => void exportAll\("json"\)\}/.test(src), "both buttons call exportAll");
    ok(/data-testid="button-export-exql-csv"/.test(src) && /data-testid="button-export-exql-json"/.test(src), "…and are reachable by testid");
    ok(/ExQL Explorer's export reaches every row/.test(read("README.md")), "README says so");
  } finally {
    server.close();
    await purgeTenant(pool, tenantA);
    const res = await tenantResidue(pool, tenantA);
    console.log("\n=== 6. nothing leaked ===");
    ok(res.total === 0, `the scratch tenant is gone  [residue ${res.total}]`);
    await pool.end();
  }

  console.log(`\n${"═".repeat(60)}\n  exql-explorer-export-reaches-every-row: ${passed} passed, ${failed} failed\n${"═".repeat(60)}`);
  if (failed) { for (const f of failures) console.log(`  ✗ ${f}`); process.exitCode = 1; }
}
main().catch((e) => { console.error(e); process.exit(1); });
