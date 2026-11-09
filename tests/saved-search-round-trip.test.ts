/**
 * A saved search stores the ExQL that RAN — window and filters included — and
 * round-trips through load, the scheduler's run and the Saved Searches link.
 *
 * WHAT WAS WRONG (item 33). Log Search's Save button lived only in the Ask AI
 * block and saved the English question with no range or filters; loading a
 * team saved search only filled the Ask AI box; the scheduler
 * (server/savedSearches.ts runSavedSearch) ran the stored text verbatim as
 * ExQL. A saved "failed logins over 7 days" was therefore prose to the
 * scheduler and a textarea fill to the page.
 *
 * WHAT IS TRUE NOW. Save (in the results header, both modes) stores
 * searchResults.query — the executed ExQL the server returned, which already
 * carries the Time Range window and the Level/Category/Source dropdowns as
 * tokens. Running it anywhere reproduces the run. The page runs a team saved
 * search in one click, in Search mode, with the Time Range control set to
 * the preset the text carries; the Saved Searches page links to Log Search
 * with the query and that range.
 *
 * HOW IT IS CHECKED. The real routes over HTTP against a real database: a
 * Log Search run over 7 days finds a three-day-old event; the executed query
 * is saved exactly as the page saves it; the stored row carries it; the
 * scheduler's run endpoint executes it and finds the same event. The link
 * builder and the range reader are called directly.
 *
 * Run: DATABASE_URL=… npx tsx tests/saved-search-round-trip.test.ts
 *
 * #StumpIndustriesLLC;)
 */
import express from "express";
import { randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import pg from "pg";
import { stripCommentsUnlessProse } from "./_strip-comments";
import { purgeTenant, tenantResidue } from "./_tenant-cleanup";
import { presetRangeOf, logSearchHrefFor } from "../client/src/lib/exqlWindow";
import { decodeQueueState, LOG_SEARCH_SPEC } from "../client/src/lib/queueUrlState";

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

const pool = new pg.Pool({ connectionString: DATABASE_URL });
let SESSION: Record<string, any> | null = null;
const S = randomUUID().slice(0, 8);
const tenantId = randomUUID();
const userId = randomUUID();
const user = `carol-${S}`;

async function main() {
  const app = express();
  app.use(express.json());
  app.use((req: any, _res, next) => {
    req.session = { ...(SESSION ?? {}), destroy: (cb?: any) => cb && cb(), save: (cb?: any) => cb && cb() };
    next();
  });
  const { registerRoutes } = await import("../server/routes");
  await registerRoutes(app as any);
  const server = app.listen(0);
  await new Promise<void>((r) => server.once("listening", () => r()));
  const port = (server.address() as any).port;
  const api = async (method: string, path: string, body?: unknown) => {
    const res = await fetch(`http://127.0.0.1:${port}${path}`, {
      method, headers: { "content-type": "application/json", "x-requested-with": "XMLHttpRequest" },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    const text = await res.text();
    let json: any; try { json = JSON.parse(text); } catch { json = { raw: text }; }
    return { status: res.status, json };
  };

  try {
    await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3)`, [tenantId, `ss-${S}`, `ss-${S}@example.test`]);
    await pool.query(`INSERT INTO users (id, email, first_name, last_name, tenant_id, role, is_active) VALUES ($1,$2,'C','D',$3,'analyst',true)`,
      [userId, `ss-user-${S}@example.test`, tenantId]);
    await pool.query(
      `INSERT INTO security_logs (id, tenant_id, timestamp, source, level, message, category, "user") VALUES ($1,$2,$3,'sshd','warn',$4,'authentication',$5)`,
      [randomUUID(), tenantId, new Date(Date.now() - 3 * 86400000), `three days ago ${S}`, user]);
    SESSION = { nativeUserId: userId, loginAt: Date.now() };

    console.log("\n=== 1. the executed query carries the window and the dropdowns ===");
    const ran = await api("POST", "/api/logs/ai-search", { query: `where user = "${user}"`, timeRange: "7d", logLevel: "warn", executionMode: "deterministic" });
    ok(ran.status === 200 && ran.json.totalCount === 1, `the search finds the three-day-old event over 7 days  [${ran.status} / ${ran.json.totalCount}]`);
    const executed: string = ran.json.query;
    ok(executed === `level:warn last 7d | where user = "${user}"`, `…and hands back the executed ExQL with the window and level in its text  [${executed}]`);

    console.log("\n=== 2. Save stores that text; the stored row is what the page saved ===");
    const saved = await api("POST", "/api/saved-searches", { name: `Round trip ${S}`, query: executed, description: "Saved from Log Search — last 7d · level warn", tags: ["log-search"] });
    ok(saved.status === 201 && saved.json?.id, `the saved search is created  [${saved.status}]`);
    const id: string = saved.json.id;
    const got = await api("GET", `/api/saved-searches/${id}`);
    ok(got.status === 200 && got.json.query === executed, `…and reads back with the executed query, byte for byte  [${got.json.query}]`);
    const row = (await pool.query(`SELECT query FROM saved_searches WHERE id = $1`, [id])).rows[0];
    ok(row?.query === executed, "…stored verbatim");

    console.log("\n=== 3. the scheduler's run executes the same window and finds the same event ===");
    const run = await api("POST", `/api/saved-searches/${id}/run`);
    ok(run.status === 200 && run.json?.result?.success === true, `the run endpoint (the scheduler's path) succeeds  [${run.status}]`);
    ok(run.json?.query === executed, "…running the stored text as is");
    ok(run.json?.result?.totalCount === 1, `…and finds the three-day-old event — the 7-day window round-tripped  [${run.json?.result?.totalCount}]`);
    const rowAfter = (await pool.query(`SELECT last_run_results FROM saved_searches WHERE id = $1`, [id])).rows[0];
    ok(rowAfter?.last_run_results === 1, `…and the row records it  [${rowAfter?.last_run_results}]`);

    console.log("\n=== 4. the page reopens it on the range it carries ===");
    {
      ok(presetRangeOf(executed) === "7d", `presetRangeOf reads the preset from the text  [${presetRangeOf(executed)}]`);
      ok(presetRangeOf("sshd after 2026-01-01") === null && presetRangeOf("last 2w | count by level") === null, "…and names no preset for an absolute or non-preset window");
      const href = logSearchHrefFor(executed);
      const view = decodeQueueState(href.slice(href.indexOf("?")), LOG_SEARCH_SPEC);
      ok(href.startsWith("/log-search?") && view.q === executed && view.range === "7d" && view.mode === "search",
        `the Saved Searches link opens Log Search in Search mode with the query and its range  [${href}]`);
      const page = read("client/src/pages/log-search.tsx");
      ok(/saveSearchMutation\.mutate\(\{ name, query: ran \}\);/.test(page) && /const ran = searchResults\?\.query\?\.trim\(\);/.test(page),
        "Save posts the EXECUTED query (searchResults.query), never the Ask AI textarea");
      ok(!/query: searchQuery,\s*description: "Saved from Log Search"/.test(page), "…the old prose save is gone");
      ok(/const runSavedSearch = \(query: string\) => \{/.test(page) && /if \(preset\) setTimeRange\(preset\);/.test(page) && /onClick=\{\(\) => runSavedSearch\(saved\.query\)\}/.test(page),
        "a team saved search runs in one click, with the Time Range control set to the preset it carries");
      ok(/data-testid="team-saved-searches"/.test(page), "…from Search mode, not only the Ask AI box");
      const sp = read("client/src/pages/saved-searches.tsx");
      ok(/<Link href=\{logSearchHrefFor\(search\.query\)\}/.test(sp) && /Open in Log Search/.test(sp), "the Saved Searches page links each search to Log Search");
    }

    console.log("\n=== 5. README ===");
    ok(/\*\*Saved searches round-trip:\*\*/.test(read("README.md")) && /\*\*Open in Log Search\*\* runs a saved search/.test(read("README.md")), "README says so on both rows");

    console.log("\n=== cleanup ===");
    await purgeTenant(pool as any, tenantId);
    const residue = await tenantResidue(pool as any, tenantId);
    ok(residue.total === 0, `no residue  [${JSON.stringify(residue.byTable)}]`);
  } finally {
    await purgeTenant(pool as any, tenantId).catch(() => {});
    server.close();
    await pool.end();
  }

  console.log(`\n=== saved-search-round-trip: ${passed} passed, ${failed} failed ===`);
  if (failed) { for (const f of failures) console.log(`  ✗ ${f}`); process.exitCode = 1; }
}

main().catch((e) => { console.error(e); process.exitCode = 1; });
