/** ExSIEM — release regression test. */
/**
 * Log Search shows what the tiers did not answer (EXSIEM-109-011).
 *
 * The ExQL engine records on its query plan when a long-range answer is not
 * the whole one: a tier that failed or was not read (`degraded`), rows that
 * are not exhaustive (`incomplete`), a count that is a floor
 * (`totalCountIsLowerBound`). POST /api/logs/ai-search — what the Log Search
 * page calls — built its response from the rows and the count and dropped the
 * plan. Reproduced on 2.1400.0 through the real route: a 95-day search whose
 * ClickHouse leg was refused came back `reliability: "direct"`, no plan, no
 * warning, and the page printed "Total Logs: 1".
 *
 * Now the response carries `completeness` (shared/searchCompleteness.ts, one
 * reading of a plan for the server and the page), a sweep carries one per
 * tenant and a rolled-up one, and Log Search and the ExQL Explorer render it
 * with one component (client/src/components/SearchCompleteness.tsx).
 *
 * Sections:
 *   1. DB-free — the receipt from a plan, the sweep roll-up, the component
 *      rendered by react-dom/server, and the page/route wiring.
 *   2. The real route over HTTP (express + registerRoutes + a stand-in
 *      session): a 95-day search with the ClickHouse client enabled against a
 *      closed port (a REAL refused connection, the real fan-out); a cold-only
 *      search whose cold read throws (coldTierQuery's test hook); a hot-only
 *      search; a two-tenant sweep. Each response's receipt is rendered with the
 *      real component.
 *
 * NOT exercised: a browser. The page is checked by its source and the component
 * by a server render; no click-through was run.
 *
 * Run: npx tsx tests/log-search-shows-what-the-tiers-did-not-answer.test.ts
 */
import { randomUUID } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import React from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { requireLiveDb } from "./_require-live-db";

process.env.SESSION_SECRET ??= "x".repeat(48);
process.env.FIELD_ENCRYPTION_KEY ??= "x".repeat(64);
process.env.EXSIEM_OFFLINE ??= "true";
// A REAL refused connection: the client is enabled and every read fails.
process.env.CLICKHOUSE_URL = "http://127.0.0.1:59994";

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}
const read = (p: string) => fs.readFileSync(path.join(process.cwd(), p), "utf8");

// The client compiles JSX against the automatic runtime under Vite; tsx uses
// the classic one, which needs React in scope.
(globalThis as any).React = React;
const { searchCompleteness, sweepCompleteness } = await import("../shared/searchCompleteness");
const { SearchCompletenessReceipt, countWithBound } = await import("../client/src/components/SearchCompleteness");
const render = (c: any) => renderToStaticMarkup(React.createElement(SearchCompletenessReceipt, { completeness: c }));

console.log("\n── 1. the receipt, the roll-up, the component (no database) ──");
{
  const degradedPlan = { tiers: ["hot_warm"], reason: "ClickHouse FAILED", degraded: [{ tier: "clickhouse", error: "ECONNREFUSED" }], incomplete: true };
  const c = searchCompleteness(degradedPlan)!;
  ok(c.partial && !c.totalIsLowerBound && c.degraded[0].tier === "clickhouse" && c.tiers.join() === "hot_warm", "a failed tier makes the receipt partial and names it");
  ok(searchCompleteness({ tiers: ["hot_warm", "clickhouse"], reason: "r", totalCountIsLowerBound: true })!.totalIsLowerBound === true, "a floor is a floor");
  ok(searchCompleteness({ tiers: ["hot_warm"], reason: "r", degraded: [{ tier: "cold_parquet", error: "x" }] })!.partial === true, "a degraded tier is partial even without `incomplete`");
  ok(searchCompleteness(undefined) === null, "no plan (alerts, assets …), no receipt");
  const sweep = sweepCompleteness([
    { tenantName: "Acme", completeness: c },
    { tenantName: "Beta", completeness: searchCompleteness({ tiers: ["hot_warm"], reason: "ok" }) },
    { tenantName: "Gone", completeness: null },
  ])!;
  ok(sweep.partial && sweep.degraded.length === 1 && /^\[Acme\] /.test(sweep.degraded[0].error) && /\[Acme\] ClickHouse FAILED/.test(sweep.reason),
    `a sweep is partial when any tenant's answer is, and says whose  [${sweep.reason}]`);
  ok(sweepCompleteness([{ tenantName: "A", completeness: null }]) === null, "a sweep with no tiered plan has no receipt");

  const partialHtml = render(c);
  ok(/data-state="partial"/.test(partialHtml) && /Partial result/.test(partialHtml) && /Not answered: ClickHouse\./.test(partialHtml) && /role="status"/.test(partialHtml),
    "rendered: a partial answer reads as partial and names the tier that did not answer");
  const floorHtml = render({ ...c, partial: false, degraded: [], totalIsLowerBound: true });
  ok(/data-state="lower-bound"/.test(floorHtml) && /at least this many/.test(floorHtml), "rendered: a floor reads as a floor");
  ok(render(searchCompleteness({ tiers: ["hot_warm"], reason: "within the boundary" })) === "", "rendered: a complete hot-only answer adds nothing");
  ok(/Searched hot\/warm \(PostgreSQL\) \+ cold archive/.test(render(searchCompleteness({ tiers: ["hot_warm", "cold_parquet"], reason: "r" }))), "rendered: a complete multi-tier answer says which tiers answered, quietly");
  ok(countWithBound(1247, { ...c, totalIsLowerBound: true }) === "at least 1247" && countWithBound(5, c) === "5", "a count is written \"at least N\" exactly when it is a floor");

  const page = read("client/src/pages/log-search.tsx");
  ok(/completeness\?: SearchCompleteness \| null;/.test(page), "Log Search reads `completeness` from the search response");
  ok(/<SearchCompletenessReceipt completeness=\{searchResults\.completeness\} \/>/.test(page), "…renders the receipt above the result numbers");
  ok(/searchResults\.completeness\?\.totalIsLowerBound && !searchResults\.hotStoreFallback && \([\s\S]{0,160}?at least /.test(page),
    "…writes \"at least\" before Total Logs when the count is a floor");
  ok(/partialAnswer \? "Search completed — partial result" : "Search Completed"/.test(page) && /countWithBound\(data\.totalCount, data\.completeness\)/.test(page),
    "…and the toast no longer says a partial answer simply completed");
  const explorer = read("client/src/pages/exql-explorer.tsx");
  ok(/<SearchCompletenessReceipt className="mx-4 mt-4" completeness=\{searchCompleteness\(/.test(explorer), "the ExQL Explorer renders the same receipt from its plan");
  const routes = read("server/routes.ts");
  ok(/completeness: searchCompleteness\(result\.plan\),/.test(routes), "performAiLogSearch returns the receipt built from the executed plan");
  ok(/completeness: result\?\.completeness \?\? null,/.test(routes) && /completeness: sweepCompleteness\(tenantCounts\),/.test(routes),
    "a sweep returns each tenant's receipt and the roll-up");
  ok(read(".github/workflows/ci.yml").includes("tests/log-search-shows-what-the-tiers-did-not-answer.test.ts"), "wired into ci.yml");
}

if (!requireLiveDb("the Log Search route receipt")) {
  console.log(`\n  Log Search shows what the tiers did not answer: ${passed} passed, ${failed} failed (database half skipped)`);
  process.exit(failed > 0 ? 1 : 0);
}

const express = (await import("express")).default;
const pg = (await import("pg")).default;
const { purgeTenant, tenantResidue } = await import("./_tenant-cleanup");
const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL });
const S = randomUUID().slice(0, 8);
const tenantA = randomUUID(), tenantB = randomUUID();
const analystId = randomUUID(), superId = randomUUID();
const MARK = `R011-${S}`;
let SESSION: Record<string, any> | null = null;

const app = express();
app.use(express.json());
app.use((req: any, _res: any, next: any) => {
  req.session = { ...(SESSION ?? {}), destroy: (cb?: any) => cb && cb(), save: (cb?: any) => cb && cb() };
  next();
});
const { registerRoutes } = await import("../server/routes");
await registerRoutes(app as any);
const server = app.listen(0);
await new Promise<void>((r) => server.once("listening", () => r()));
const port = (server.address() as any).port;
const search = async (body: Record<string, unknown>) => {
  const res = await fetch(`http://127.0.0.1:${port}/api/logs/ai-search`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
  const text = await res.text();
  let parsed: any; try { parsed = JSON.parse(text); } catch { parsed = { raw: text }; }
  return { status: res.status, body: parsed };
};

try {
  await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3), ($4,$5,$6)`,
    [tenantA, `r011-a-${S}`, `a-${S}@example.test`, tenantB, `r011-b-${S}`, `b-${S}@example.test`]);
  await pool.query(`INSERT INTO users (id, email, first_name, last_name, tenant_id, role, is_active) VALUES ($1,$2,'A','B',$3,'analyst',true)`, [analystId, `r011-${S}@example.test`, tenantA]);
  await pool.query(`INSERT INTO users (id, email, first_name, last_name, role, is_active) VALUES ($1,$2,'Super','Admin','superadmin',true)`, [superId, `r011-super-${S}@example.test`]);
  for (const t of [tenantA, tenantB]) {
    await pool.query(`INSERT INTO security_logs (id, tenant_id, timestamp, source, level, category, message) VALUES ($1,$2,NOW(),'sshd','error','auth',$3)`, [randomUUID(), t, `${MARK} recent row`]);
  }

  console.log("\n── 2a. a 95-day search whose ClickHouse leg is refused (a real refused connection) ──");
  SESSION = { nativeUserId: analystId, loginAt: Date.now() };
  let { status, body } = await search({ query: `logs last 95d ${MARK}` });
  ok(status === 200 && body.totalCount === 1, `the search answers with what Postgres holds (${status}, total ${body.totalCount})`);
  ok(body.completeness?.partial === true && body.completeness?.degraded?.[0]?.tier === "clickhouse" && /ECONNREFUSED/.test(body.completeness?.degraded?.[0]?.error ?? ""),
    `the response says the answer is partial and that ClickHouse did not answer  [${JSON.stringify(body.completeness)}]`);
  ok(body.completeness?.tiers?.join() === "hot_warm" && /FAILED/.test(body.completeness?.reason ?? ""), "…lists only the tier that answered, and carries the engine's reason");
  let html = render(body.completeness);
  ok(/Partial result/.test(html) && /Not answered: ClickHouse\./.test(html), "…and the page's component renders it as partial, naming ClickHouse");

  console.log("\n── 2b. a cold-only search whose cold read throws ──");
  const { clickhouse } = await import("../server/clickhouseClient") as any;
  const { __setColdTierSearchForTests } = await import("../server/coldTierQuery");
  const realEnabled = Object.getOwnPropertyDescriptor(Object.getPrototypeOf(clickhouse), "isEnabled")!;
  Object.defineProperty(clickhouse, "isEnabled", { get: () => false, configurable: true });
  __setColdTierSearchForTests(async () => { throw new Error("cold store unreachable (forced by the gate)"); });
  try {
    ({ status, body } = await search({ query: `logs last 95d ${MARK}` }));
  } finally {
    __setColdTierSearchForTests(null);
  }
  ok(status === 200 && body.completeness?.partial === true && body.completeness?.degraded?.some((d: any) => d.tier === "cold_parquet"),
    `the receipt names the cold archive as not answered  [${JSON.stringify(body.completeness?.degraded)}]`);
  ok(/Not answered: cold archive\./.test(render(body.completeness)), "…rendered as such");

  console.log("\n── 2c. a hot-only search ──");
  ({ status, body } = await search({ query: `logs last 1h ${MARK}` }));
  ok(status === 200 && body.completeness?.partial === false && body.completeness?.totalIsLowerBound === false && body.completeness?.tiers?.join() === "hot_warm",
    `a complete hot-only answer carries a complete receipt  [${JSON.stringify(body.completeness)}]`);
  ok(render(body.completeness) === "", "…which renders nothing extra");

  console.log("\n── 2d. a two-tenant sweep (superadmin) ──");
  Object.defineProperty(clickhouse, "isEnabled", { get: realEnabled.get!.bind(clickhouse), configurable: true });
  SESSION = { nativeUserId: superId, loginAt: Date.now() };
  ({ status, body } = await search({ query: `logs last 95d ${MARK}`, tenantIds: [tenantA, tenantB] }));
  ok(status === 200 && body.sweep === true, `the sweep runs (${status})`);
  const legs = body.tenantCounts ?? [];
  ok(legs.length === 2 && legs.every((t: any) => t.completeness?.partial === true && t.completeness?.degraded?.[0]?.tier === "clickhouse"),
    "each tenant's leg carries its own receipt");
  ok(body.completeness?.partial === true && body.completeness?.degraded?.length === 2 && body.completeness.degraded.every((d: any) => /^\[r011-[ab]-/.test(d.error)),
    `the sweep's rolled-up receipt is partial and says whose tier did not answer  [${JSON.stringify(body.completeness?.degraded?.map((d: any) => d.error.slice(0, 40)))}]`);
  html = render(body.completeness);
  ok(/Partial result/.test(html), "…and renders as partial");
} finally {
  console.log("\n── cleanup ──");
  for (const t of [tenantA, tenantB]) await purgeTenant(pool as any, t).catch(() => undefined);
  await pool.query(`DELETE FROM users WHERE id = ANY($1)`, [[analystId, superId]]).catch(() => undefined);
  for (const t of [tenantA, tenantB]) {
    const residue = await tenantResidue(pool as any, t);
    ok(residue.total === 0, `no residue for ${t}  [${JSON.stringify(residue.byTable)}]`);
  }
  server.close();
  await pool.end();
}

console.log(`\n=== Log Search shows what the tiers did not answer: ${passed} passed, ${failed} failed ===`);
if (failed > 0) { for (const f of failures) console.log("  - " + f); process.exit(1); }
process.exit(0);
