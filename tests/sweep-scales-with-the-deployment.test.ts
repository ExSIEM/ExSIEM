/** ExSIEM — release regression test. */
/**
 * A cross-tenant sweep scales with the deployment: 20 tenants per data node,
 * a bounded pool of legs, and a time budget that names who it did not reach.
 *
 * WHAT WAS THERE. POST /api/logs/ai-search refused any sweep naming more than
 * 20 tenants (`const SWEEP_MAX_TENANTS = 20`), whatever the deployment, and ran
 * the ones it accepted with `Promise.all(validTenants.map(performAiLogSearch))`
 * — every tenant's full multi-tier search started at once on one worker's
 * connection pool, inside a request the browser abandons at 120 s and the
 * Compose nginx cut off at 60 s. The page refused a 21st tick in silence.
 *
 * WHAT THIS PINS.
 *   1. DB-free: the capacity rule (resolveSweepCapacity — server alone 20, each
 *      online data node +20, ClickHouse +20, a read replica +0, SWEEP_MAX_TENANTS
 *      replaces it, the concurrency it derives), the leg runner (bounded pool,
 *      order kept, budget + grace, unreached legs named), the receipt and the
 *      merge, the page's picker rendered by react-dom/server, and the wiring.
 *   2. The real route over HTTP (express + registerNodeRegistryRoutes +
 *      registerRoutes + a stand-in session) against PostgreSQL, 65 tenants with
 *      seeded rows:
 *        · single box: the capacity endpoint says 20 and why; 20 accepted, 21
 *          refused with the explanation;
 *        · data nodes registered through the real /api/cluster/nodes/register:
 *          two database nodes and a data node online, plus a stale database
 *          node, an offline one and an online INGEST node — the limit rises to
 *          exactly 80 (the last three do not count), and only after the cache
 *          lapses (it is not re-read per request);
 *        · all 65 accepted, every tenant searched and counted to its seeded
 *          rows; peak concurrent legs (observed twice: a hook around each leg,
 *          and the database's own view — tenants with a query in flight on the
 *          pool) never above the reported concurrency, which grew with the
 *          capacity and stays below the tenant count;
 *        · SWEEP_MAX_TENANTS overrides (31 refused at 30); SWEEP_CONCURRENCY=3
 *          holds at 3;
 *        · a tiny SWEEP_TIME_BUDGET_MS with slowed legs: a 200 (never a 504),
 *          every tenant still listed, the unreached ones as "not-searched —
 *          time budget reached", the receipt partial with that reason, and
 *          re-running for exactly those tenants completes the set — the
 *          page's own merge then reads complete, with every seeded row counted.
 *
 * NOT exercised here: a browser (see the screenshots in the change's report),
 * a real multi-host cluster (nodes are registered through the real API from
 * one host), and a live ClickHouse (its unit is checked through the pure rule
 * only). A read replica is "configured" by setting DATABASE_REPLICA_URL after
 * the pools exist — enough to prove the limit ignores it, since searches read
 * the primary and so a replica must add no unit.
 *
 * Run: npx tsx tests/sweep-scales-with-the-deployment.test.ts
 */
import { randomBytes, randomUUID } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import React from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { requireLiveDb } from "./_require-live-db";

process.env.SESSION_SECRET ??= randomBytes(32).toString("hex");
process.env.FIELD_ENCRYPTION_KEY ??= randomBytes(32).toString("hex");
process.env.EXSIEM_OFFLINE ??= "true";
// A single all-in-one box: no ClickHouse, no replica, no operator overrides.
delete process.env.CLICKHOUSE_URL;
delete process.env.DATABASE_REPLICA_URL;
for (const k of ["SWEEP_TENANTS_PER_NODE", "SWEEP_MAX_TENANTS", "SWEEP_CONCURRENCY", "SWEEP_TIME_BUDGET_MS"]) delete process.env[k];
process.env.CLUSTER_KEY = `sweep-gate-${randomUUID()}`;

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}
const read = (p: string) => fs.readFileSync(path.join(process.cwd(), p), "utf8");
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

(globalThis as any).React = React;
const { resolveSweepCapacity, runSweepLegs, DATA_NODE_TYPES } = await import("../server/lib/sweepRunner");
const { rollUpSweep, mergeSweepResults, sweepLimitRefusal, NOT_SEARCHED_TIME_BUDGET } = await import("../shared/sweep");
const { sweepCompleteness, searchCompleteness } = await import("../shared/searchCompleteness");
const { SearchCompletenessReceipt } = await import("../client/src/components/SearchCompleteness");
const { SweepTenantPickerBody, SweepNotSearchedPanel, selectUpTo } = await import("../client/src/components/SweepTenantPicker");
const renderReceipt = (c: any) => renderToStaticMarkup(React.createElement(SearchCompletenessReceipt, { completeness: c }));

const box = {
  perNode: 20, dataNodes: [] as Array<{ type: string; ip: string }>, clickhouseUrl: null as string | null,
  overrideLimit: null as number | null, overrideConcurrency: null as number | null, timeBudgetMs: 90_000, mainPoolMax: 50, workerSearchCap: 16,
};

console.log("\n── 1a. the capacity rule: 20 per data node ──");
{
  const one = resolveSweepCapacity(box);
  ok(one.limit === 20 && one.units === 1 && one.explanation === "20 per data node × 1: this server", `an all-in-one box sweeps 20  [${one.explanation}]`);
  const two = resolveSweepCapacity({ ...box, dataNodes: [{ type: "database", ip: "10.0.0.5" }] });
  ok(two.limit === 40 && two.explanation === "20 per data node × 2: this server + 1 database node", `a database node adds 20  [${two.explanation}]`);
  const four = resolveSweepCapacity({ ...box, dataNodes: [{ type: "database", ip: "10.0.0.5" }, { type: "database", ip: "10.0.0.6" }, { type: "data", ip: "10.0.0.7" }] });
  ok(four.limit === 80 && /this server \+ 1 data node \+ 2 database nodes/.test(four.explanation), `…and each further data node another 20  [${four.explanation}]`);
  const ch = resolveSweepCapacity({ ...box, clickhouseUrl: "http://10.0.0.10:8123" });
  ok(ch.limit === 40 && ch.explanation === "20 per data node × 2: this server + ClickHouse", `ClickHouse adds 20  [${ch.explanation}]`);
  ok(!/replica/i.test(read("server/lib/sweepRunner.ts").replace(/\/\*[\s\S]*?\*\/|\/\/[^\n]*/g, "")),
    "the capacity rule has no read-replica input at all (searches read the primary, so a replica adds nothing a sweep uses)");
  const same = resolveSweepCapacity({ ...box, dataNodes: [{ type: "clickhouse", ip: "10.0.0.10" }], clickhouseUrl: "http://10.0.0.10:8123" });
  ok(same.limit === 40, `ClickHouse registered as a node AND configured is one machine, counted once (limit ${same.limit})`);
  const ovr = resolveSweepCapacity({ ...box, overrideLimit: 150 });
  ok(ovr.limit === 150 && ovr.computedLimit === 20 && /SWEEP_MAX_TENANTS=150/.test(ovr.explanation), `SWEEP_MAX_TENANTS replaces the computed limit outright  [${ovr.explanation}]`);
  ok(resolveSweepCapacity({ ...box, perNode: 25 }).limit === 25, "SWEEP_TENANTS_PER_NODE changes the per-node figure");
  ok(DATA_NODE_TYPES.join() === "database,data,clickhouse,search" && !(DATA_NODE_TYPES as readonly string[]).includes("ingest"), "ingest (and manager) nodes are not data nodes");
  const refusal = sweepLimitRefusal(one, 21);
  ok(refusal.code === "SWEEP_TENANT_LIMIT" && /names 21 tenants/.test(refusal.message) && /at most 20/.test(refusal.message)
     && /20 per data node × 1: this server/.test(refusal.message) && /SWEEP_MAX_TENANTS/.test(refusal.message) && /data node/.test(refusal.message),
    `the refusal says the limit, how it was computed and how to raise it  [${refusal.message}]`);

  console.log("\n── 1b. concurrency: sized from the pool, scales with capacity, never all at once ──");
  ok(one.concurrency === 12, `single box, 50-connection pool: a quarter of it, 12 legs at once (got ${one.concurrency})`);
  ok(four.concurrency === 16 && four.concurrency > one.concurrency, `more capacity, more legs at once — up to the worker's own search bound, 16 (got ${four.concurrency})`);
  ok(resolveSweepCapacity({ ...box, workerSearchCap: 0, dataNodes: Array.from({ length: 9 }, (_, i) => ({ type: "database", ip: `10.1.0.${i}` })) }).concurrency === 25,
    "never more than half the worker's pool, however much capacity there is");
  ok(resolveSweepCapacity({ ...box, mainPoolMax: 6 }).concurrency === 2, "an 8-worker box (6 connections per worker): at least 2");
  ok(resolveSweepCapacity({ ...box, overrideConcurrency: 500 }).concurrency === 50 && resolveSweepCapacity({ ...box, overrideConcurrency: 3 }).concurrency === 3,
    "SWEEP_CONCURRENCY overrides it, clamped to the pool");
  ok(one.timeBudgetMs === 90_000 && one.graceMs === 9_000, `the default budget is 90 s + a 9 s grace — under the page's own 120 s fetch timeout`);
}

console.log("\n── 1c. the leg runner ──");
{
  const tenants = Array.from({ length: 30 }, (_, i) => ({ id: `t${i}`, name: `T${i}` }));
  let inFlight = 0, peak = 0;
  const run = await runSweepLegs(tenants, async (t) => {
    inFlight++; peak = Math.max(peak, inFlight);
    await sleep(15);
    inFlight--;
    if (t.id === "t7") throw new Error("boom");
    return { n: Number(t.id.slice(1)) };
  }, { concurrency: 4, timeBudgetMs: 60_000, graceMs: 1_000 });
  ok(peak === 4 && run.peakInFlight === 4 && run.workers === 4, `30 legs, concurrency 4: never more than 4 at once (observed ${peak}, reported ${run.peakInFlight})`);
  ok(run.legs.length === 30 && run.legs.every((l, i) => l.tenant.id === `t${i}`), "one leg per tenant, in the order given");
  ok(run.legs.filter((l) => l.status === "searched").length === 29 && run.legs[7].status === "error" && run.legs[7].error === "boom", "a thrown leg is an error leg, the rest searched");

  const slow = await runSweepLegs(tenants, async () => { await sleep(100); return 1; }, { concurrency: 3, timeBudgetMs: 250, graceMs: 25 });
  const searched = slow.legs.filter((l) => l.status === "searched").length;
  const unreached = slow.legs.filter((l) => l.status === "not-searched");
  ok(slow.budgetReached && searched >= 3 && searched < 30 && unreached.length === 30 - searched && slow.legs.length === 30,
    `a 250 ms budget over 100 ms legs: ${searched} searched, ${unreached.length} not searched — none dropped`);
  ok(unreached.every((l) => l.notSearchedReason === NOT_SEARCHED_TIME_BUDGET && l.result === null), "…each named with the reason");
  ok(slow.elapsedMs < 250 + 25 + 150, `…and the sweep answered at the budget + grace (${slow.elapsedMs} ms), not after every leg`);
  const hung = await runSweepLegs([{ id: "h", name: "H" }], () => new Promise((r) => setTimeout(() => r(1), 400)), { concurrency: 2, timeBudgetMs: 50, graceMs: 50 });
  ok(hung.legs[0].status === "not-searched", "a leg that does not finish within the grace is not searched, not waited for");
}

console.log("\n── 1d. the receipt, the roll-up, the merge ──");
{
  const legs = [
    { tenantId: "a", tenantName: "Acme", count: 3, status: "searched" as const, reliability: "direct", completeness: searchCompleteness({ tiers: ["hot_warm"], reason: "ok" }) },
    { tenantId: "b", tenantName: "Beta", count: 0, status: "not-searched" as const, notSearchedReason: NOT_SEARCHED_TIME_BUDGET, completeness: null },
    { tenantId: "c", tenantName: "Core", count: 0, status: "not-searched" as const, notSearchedReason: NOT_SEARCHED_TIME_BUDGET, completeness: null },
  ];
  const c = sweepCompleteness(legs)!;
  ok(c.partial === true && /2 of 3 tenant\(s\) not searched — time budget reached: \[Beta\], \[Core\]/.test(c.reason) && c.notSearched?.length === 2,
    `tenants not reached make the receipt partial, with the reason named  [${c.reason}]`);
  ok(sweepCompleteness([legs[1]])!.partial === true, "…even when no leg ran at all (it used to be no receipt)");
  const html = renderReceipt(c);
  ok(/Partial result/.test(html) && /Not searched: 2 tenants — time budget reached\./.test(html), "rendered: \"Partial result\" and \"Not searched: 2 tenants — time budget reached.\"");
  const r = rollUpSweep(legs);
  ok(r.reliability === "partial" && r.totalCount === 3 && r.notSearched.map((t) => t.tenantId).join() === "b,c", "the roll-up ranks an unreached leg as partial and lists who");
  const first = { sweep: true, logs: [{ id: "1", timestamp: "2026-10-01T00:00:00Z" }], totalCount: 3, tenantCounts: legs, executionTime: 5, aiSummary: "", reliability: "partial", completeness: c, notSearchedTenants: r.notSearched };
  const second = { sweep: true, logs: [{ id: "2", timestamp: "2026-10-02T00:00:00Z" }], totalCount: 4, executionTime: 7, aiSummary: "",
    tenantCounts: [{ tenantId: "b", tenantName: "Beta", count: 4, status: "searched" as const, reliability: "direct", completeness: searchCompleteness({ tiers: ["hot_warm"], reason: "ok" }) },
      { tenantId: "c", tenantName: "Core", count: 0, status: "not-searched" as const, notSearchedReason: NOT_SEARCHED_TIME_BUDGET, completeness: null }] };
  const m = mergeSweepResults(first as any, second as any);
  ok(m.totalCount === 7 && m.tenantCounts!.map((t: any) => `${t.tenantId}:${t.status}`).join() === "a:searched,b:searched,c:not-searched"
     && m.notSearchedTenants!.map((t) => t.tenantId).join() === "c" && m.logs[0].id === "2" && m.completeness!.partial === true,
    "merging a partial follow-up: the reached tenant replaces its entry, the one still unreached stays offered");
}

console.log("\n── 1e. the page: no fixed cap; the picker stops at the deployment's limit and says why ──");
{
  const opts = Array.from({ length: 60 }, (_, i) => ({ id: `t${i}`, name: `Customer ${i}` }));
  const cap = resolveSweepCapacity({ ...box, dataNodes: [{ type: "database", ip: "10.0.0.5" }] });
  const body = (selected: Set<string>, filter = "") => renderToStaticMarkup(React.createElement(SweepTenantPickerBody, { options: opts, selected, onChange: () => {}, capacity: cap, filter, onFilter: () => {} }));
  const empty = body(new Set());
  ok(/Sweep up to 40 tenants at once/.test(empty) && /20 per data node × 2: this server \+ 1 database node/.test(empty), "the picker shows the server's limit and how it was computed");
  ok((empty.match(/role="checkbox"/g) ?? []).length === 60 && !/disabled=""[^>]*role="checkbox"|role="checkbox"[^>]*disabled=""/.test(empty), "all 60 tenants are listed and tickable below the limit");
  ok(/Select all \(up to 40\)/.test(empty) && /data-testid="input-filter-tenants"/.test(empty) && /data-testid="button-clear-tenants"/.test(empty), "Select all says it stops at the limit; a filter box and Clear are there");
  const full = selectUpTo(new Set(), opts, cap.limit);
  ok(full.size === 40 && [...full].join() === opts.slice(0, 40).map((t) => t.id).join(), "Select all selects the first 40 — up to the limit, never past it");
  const at = body(full);
  const disabled = (at.match(/<button[^>]*role="checkbox"[^>]*disabled=""|<button[^>]*disabled=""[^>]*role="checkbox"/g) ?? []).length;
  ok(disabled === 20 && /Limit reached: 40 tenants per sweep on this deployment — 20 not selected\./.test(at) && /SWEEP_MAX_TENANTS/.test(at),
    `at the limit the other 20 are disabled under a note that says why and how to raise it (${disabled} disabled)`);
  ok((body(new Set(), "Customer 5").match(/role="checkbox"/g) ?? []).length === 11, "the filter narrows the list (\"Customer 5\" → 5 and 50–59: 11 of 60)");
  const panel = renderToStaticMarkup(React.createElement(SweepNotSearchedPanel, { notSearched: [{ tenantId: "b", tenantName: "Beta", reason: NOT_SEARCHED_TIME_BUDGET }], total: 3, onSearchRemaining: () => {}, pending: false }));
  ok(/1 of 3 tenants not searched — time budget reached\./.test(panel) && /Search the remaining 1 tenant/.test(panel), "the not-searched panel names them and offers \"Search the remaining 1 tenant\"");

  const page = read("client/src/pages/log-search.tsx");
  const picker = read("client/src/components/SweepTenantPicker.tsx");
  ok(!/next\.size < 20/.test(page + picker) && !/max 20/.test(page + picker) && !/Math\.min\(20/.test(page + picker), "no fixed 20 anywhere in the page or the picker");
  ok(/queryKey: \["\/api\/logs\/sweep-capacity"\]/.test(page) && /<SweepTenantPicker[\s\S]{0,200}capacity=\{sweepCapacity\}/.test(page), "the page reads the limit from GET /api/logs/sweep-capacity and hands it to the picker");
  ok(/const limit = sweepLimitOf\(capacity\);/.test(picker) && /sweepLimitOf[\s\S]{0,120}return capacity\?\.limit \?\? DEFAULT_SWEEP_TENANTS_PER_NODE;/.test(picker), "the picker's limit is the server's number");
  ok(/searchRemainingTenants[\s\S]{0,700}tenantIds: remaining/.test(page) && /mergeSweepResults\(mergeBase\.base, data\)/.test(page), "\"Search the remaining\" re-runs exactly the unreached tenants and merges the answer");

  const routes = read("server/routes.ts");
  ok(!/SWEEP_MAX_TENANTS = 20/.test(routes) && !/Promise\.all\(validTenants\.map/.test(routes), "the route has neither the fixed 20 nor the all-at-once fan-out");
  ok(/if \(ids\.length > sweepCapacity\.limit\) return res\.status\(400\)\.json\(sweepLimitRefusal\(sweepCapacity, ids\.length\)\);/.test(routes)
     && /runSweepLegs\(validTenants,[\s\S]{0,700}concurrency: sweepCapacity\.concurrency, timeBudgetMs: sweepCapacity\.timeBudgetMs, graceMs: sweepCapacity\.graceMs/.test(routes),
    "it enforces the computed limit and runs the legs through the bounded, budgeted runner");
  const nginx = read("deploy/nginx.conf");
  ok(/location = \/api\/logs\/ai-search \{[\s\S]{0,1500}?proxy_read_timeout\s+300s;/.test(nginx), "the Compose nginx gives the search route 300 s (its generic /api/ location defaulted to 60 s)");
  ok(read(".github/workflows/ci.yml").includes("tests/sweep-scales-with-the-deployment.test.ts"), "wired into ci.yml");
}

if (!requireLiveDb("the sweep over HTTP against PostgreSQL")) {
  console.log(`\n  sweep scales with the deployment: ${passed} passed, ${failed} failed (database half skipped)`);
  process.exit(failed > 0 ? 1 : 0);
}

const express = (await import("express")).default;
const pg = (await import("pg")).default;
const { purgeTenant, tenantResidue } = await import("./_tenant-cleanup");
const { pool: appPool } = await import("../server/db");
const { __setSweepLegHookForTests, __resetSweepCapacityCacheForTests } = await import("../server/lib/sweepRunner");
const { registerNodeRegistryRoutes, startNodeHealthMonitor, stopNodeHealthMonitor } = await import("../server/nodeRegistry");
const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL });
const S = randomUUID().slice(0, 8);
const MARK = `SWEEPGATE${S}`;
const N = 65;
const tenants = Array.from({ length: N }, (_, i) => ({ id: randomUUID(), name: `sweep-${S}-${String(i).padStart(2, "0")}`, rows: (i % 3) + 1 }));
const tenantIds = tenants.map((t) => t.id);
const expectedRows = new Map(tenants.map((t) => [t.id, t.rows]));
const superId = randomUUID(), analystId = randomUUID();
const nodeNames: string[] = [];
let SESSION: Record<string, any> | null = null;

const app = express();
app.use(express.json());
app.use((req: any, _res: any, next: any) => {
  req.session = { ...(SESSION ?? {}), destroy: (cb?: any) => cb && cb(), save: (cb?: any) => cb && cb() };
  next();
});
registerNodeRegistryRoutes(app as any);
const { registerRoutes } = await import("../server/routes");
await registerRoutes(app as any);
await startNodeHealthMonitor(); // ensures cluster_nodes exists, as boot does
stopNodeHealthMonitor();
const server = app.listen(0);
await new Promise<void>((r) => server.once("listening", () => r()));
const base = `http://127.0.0.1:${(server.address() as any).port}`;
const call = async (method: string, url: string, body?: unknown, headers: Record<string, string> = {}) => {
  const res = await fetch(base + url, { method, headers: { "content-type": "application/json", ...headers }, body: body ? JSON.stringify(body) : undefined });
  const text = await res.text();
  let parsed: any; try { parsed = JSON.parse(text); } catch { parsed = { raw: text }; }
  return { status: res.status, body: parsed };
};
const sweep = (ids: string[]) => call("POST", "/api/logs/ai-search", { query: `logs last 1h ${MARK}`, executionMode: "deterministic", tenantIds: ids });

// The database's own view of concurrency: which swept tenants have a query in
// flight on the app's pool at each moment (every hot-tier read binds its tenant).
const ours = new Set(tenantIds);
const inFlightByTenant = new Map<string, number>();
let pgPeak = 0;
const origQuery = appPool.query.bind(appPool);
(appPool as any).query = (...args: any[]) => {
  const vals: unknown[] = Array.isArray(args[1]) ? args[1] : Array.isArray(args[0]?.values) ? args[0].values : [];
  const t = vals.find((v) => typeof v === "string" && ours.has(v)) as string | undefined;
  if (!t) return origQuery(...args);
  inFlightByTenant.set(t, (inFlightByTenant.get(t) ?? 0) + 1);
  pgPeak = Math.max(pgPeak, inFlightByTenant.size);
  const done = () => { const n = (inFlightByTenant.get(t) ?? 1) - 1; if (n <= 0) inFlightByTenant.delete(t); else inFlightByTenant.set(t, n); };
  const p = origQuery(...args);
  if (p && typeof p.then === "function") p.then(done, done);
  else done();
  return p;
};
// …and the legs' own: a hook around each, which also slows them so they overlap.
let legDelay = 25, legsSeen = 0, hookInFlight = 0, hookPeak = 0;
__setSweepLegHookForTests(async (_tenantId, run) => {
  legsSeen++; hookInFlight++; hookPeak = Math.max(hookPeak, hookInFlight);
  try { await sleep(legDelay); return await run(); } finally { hookInFlight--; }
});
const resetObservers = () => { legsSeen = 0; hookPeak = 0; pgPeak = 0; };

const registerNode = async (name: string, nodeType: string, ip: string) => {
  nodeNames.push(name);
  return call("POST", "/api/cluster/nodes/register", { nodeName: name, nodeType, ipAddress: ip, port: 5432 }, { "x-cluster-key": process.env.CLUSTER_KEY! });
};

try {
  for (const t of tenants) {
    await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3)`, [t.id, t.name, `${t.name}@example.test`]);
    for (let k = 0; k < t.rows; k++) {
      await pool.query(`INSERT INTO security_logs (id, tenant_id, timestamp, source, level, category, message) VALUES ($1,$2,NOW() - ($3 * INTERVAL '1 second'),'sshd','error','auth',$4)`,
        [randomUUID(), t.id, k, `${MARK} row ${k} of ${t.name}`]);
    }
  }
  await pool.query(`INSERT INTO users (id, email, first_name, last_name, role, is_active) VALUES ($1,$2,'Sweep','Super','superadmin',true)`, [superId, `sweep-super-${S}@example.test`]);
  await pool.query(`INSERT INTO users (id, email, first_name, last_name, tenant_id, role, is_active) VALUES ($1,$2,'Sweep','Analyst',$3,'analyst',true)`, [analystId, `sweep-analyst-${S}@example.test`, tenants[0].id]);
  const preexisting = Number((await pool.query(`SELECT COUNT(*)::int AS n FROM cluster_nodes WHERE status = 'online' AND last_heartbeat > NOW() - INTERVAL '90 seconds' AND lower(node_type) IN ('database','data','clickhouse','search')`)).rows[0].n);
  ok(preexisting === 0, `the database starts as a single box: no online data nodes registered (${preexisting})`);

  console.log("\n── 2a. single box: 20 ──");
  SESSION = { nativeUserId: analystId, loginAt: Date.now() };
  let r = await call("GET", "/api/logs/sweep-capacity");
  ok(r.status === 403, `an analyst with no tenant grants cannot read the platform's capacity (${r.status})`);
  SESSION = { nativeUserId: superId, loginAt: Date.now() };
  __resetSweepCapacityCacheForTests();
  r = await call("GET", "/api/logs/sweep-capacity");
  const single = r.body;
  ok(r.status === 200 && single.limit === 20 && single.units === 1 && single.explanation === "20 per data node × 1: this server",
    `the capacity endpoint: ${single.limit}  [${single.explanation}]`);
  r = await sweep(tenantIds.slice(0, 21));
  ok(r.status === 400 && r.body.code === "SWEEP_TENANT_LIMIT" && r.body.limit === 20 && /names 21 tenants/.test(r.body.message ?? "")
     && /20 per data node × 1: this server/.test(r.body.message ?? "") && /SWEEP_MAX_TENANTS/.test(r.body.message ?? ""),
    `21 tenants on a single box are refused with the explanation  [${r.status}: ${r.body.message}]`);
  resetObservers();
  r = await sweep(tenantIds.slice(0, 20));
  ok(r.status === 200 && r.body.sweep === true && r.body.tenantCounts?.length === 20 && r.body.tenantCounts.every((t: any) => t.status === "searched" && t.count === expectedRows.get(t.tenantId)),
    `20 are accepted, and every one is searched and counted (${r.status}, ${r.body.tenantCounts?.filter((t: any) => t.status === "searched").length} searched)`);
  ok(r.body.sweepRun?.concurrency === single.concurrency && hookPeak <= single.concurrency && pgPeak <= single.concurrency,
    `single box: at most ${single.concurrency} legs at once (hook peak ${hookPeak}, database peak ${pgPeak}, reported ${r.body.sweepRun?.peakInFlight})`);

  console.log("\n── 2b. data nodes registered with the manager raise it ──");
  for (const [name, type, ip] of [
    [`db-a-${S}`, "database", "10.77.0.1"], [`db-b-${S}`, "database", "10.77.0.2"], [`data-c-${S}`, "data", "10.77.0.3"],
    [`db-stale-${S}`, "database", "10.77.0.4"], [`db-off-${S}`, "database", "10.77.0.5"], [`ingest-${S}`, "ingest", "10.77.0.6"],
  ] as const) {
    const reg = await registerNode(name, type, ip);
    ok(reg.status === 200 && !!reg.body.id, `registered ${type} node ${name} through the real endpoint (${reg.status})`);
  }
  await pool.query(`UPDATE cluster_nodes SET last_heartbeat = NOW() - INTERVAL '10 minutes' WHERE node_name = $1`, [`db-stale-${S}`]);
  await pool.query(`UPDATE cluster_nodes SET status = 'offline' WHERE node_name = $1`, [`db-off-${S}`]);
  r = await call("GET", "/api/logs/sweep-capacity");
  ok(r.body.limit === 20, `the node count is cached, not re-read per request: still ${r.body.limit} straight after registering`);
  __resetSweepCapacityCacheForTests();
  r = await call("GET", "/api/logs/sweep-capacity");
  const scaled = r.body;
  ok(scaled.limit === 80 && scaled.units === 4 && scaled.explanation === "20 per data node × 4: this server + 1 data node + 2 database nodes",
    `three online data nodes → 80; the stale, the offline and the ingest node do not count  [${scaled.explanation}]`);
  ok(scaled.concurrency > single.concurrency && scaled.concurrency < N, `concurrency scales with capacity (${single.concurrency} → ${scaled.concurrency}) and stays below the ${N} tenants`);
  // A read replica relieves dashboards and reports, but Log Search — every
  // sweep leg — reads the primary, so configuring one must not raise the limit.
  process.env.DATABASE_REPLICA_URL = "postgresql://exsiem:x@10.77.0.9:5432/exsiem";
  __resetSweepCapacityCacheForTests();
  r = await call("GET", "/api/logs/sweep-capacity");
  delete process.env.DATABASE_REPLICA_URL;
  __resetSweepCapacityCacheForTests();
  ok(r.body.limit === 80 && r.body.units === 4 && !/replica/i.test(JSON.stringify(r.body.parts)) && !/replica/i.test(r.body.explanation ?? ""),
    `a configured read replica adds no unit (searches read the primary): still ${r.body.limit}  [${r.body.explanation}]`);

  console.log(`\n── 2c. all ${N} tenants in one sweep ──`);
  resetObservers();
  r = await sweep(tenantIds);
  const all = r.body;
  const byId = new Map<string, any>((all.tenantCounts ?? []).map((t: any) => [t.tenantId, t]));
  ok(r.status === 200 && all.tenantCounts?.length === N && byId.size === N, `${N} tenants accepted, ${all.tenantCounts?.length} answered`);
  ok(tenants.every((t) => byId.get(t.id)?.status === "searched" && byId.get(t.id)?.count === t.rows),
    `every tenant searched and counted to its seeded rows (${tenants.filter((t) => byId.get(t.id)?.count === t.rows).length}/${N})`);
  const expectedTotal = tenants.reduce((n, t) => n + t.rows, 0);
  ok(all.totalCount === expectedTotal && all.reliability === "direct" && (all.notSearchedTenants ?? []).length === 0 && all.completeness?.partial === false,
    `total ${all.totalCount} of ${expectedTotal}, direct, complete, nobody left unsearched`);
  ok(legsSeen === N && hookPeak >= 2 && hookPeak <= scaled.concurrency && all.sweepRun?.peakInFlight <= scaled.concurrency,
    `legs ran through the pool: ${legsSeen} legs, peak ${hookPeak} at once (limit ${scaled.concurrency}, reported ${all.sweepRun?.peakInFlight})`);
  ok(pgPeak >= 1 && pgPeak <= scaled.concurrency, `the database never saw more than ${scaled.concurrency} swept tenants querying at once (peak ${pgPeak})`);

  console.log("\n── 2d. operator overrides ──");
  process.env.SWEEP_MAX_TENANTS = "30";
  r = await sweep(tenantIds.slice(0, 31));
  ok(r.status === 400 && r.body.limit === 30 && /SWEEP_MAX_TENANTS=30/.test(r.body.message ?? ""), `SWEEP_MAX_TENANTS=30 replaces the computed 80: 31 refused  [${r.body.message}]`);
  r = await sweep(tenantIds.slice(0, 30));
  ok(r.status === 200 && r.body.tenantCounts?.length === 30, "…and 30 accepted");
  delete process.env.SWEEP_MAX_TENANTS;
  process.env.SWEEP_CONCURRENCY = "3";
  resetObservers();
  r = await sweep(tenantIds);
  ok(r.status === 200 && r.body.sweepRun?.concurrency === 3 && hookPeak <= 3 && hookPeak >= 2 && pgPeak <= 3 && r.body.tenantCounts?.every((t: any) => t.status === "searched"),
    `SWEEP_CONCURRENCY=3: peak ${hookPeak} legs, database peak ${pgPeak}, all ${N} searched`);

  console.log("\n── 2e. the time budget: who was not reached is named, and can be finished ──");
  process.env.SWEEP_CONCURRENCY = "4";
  process.env.SWEEP_TIME_BUDGET_MS = "600";
  legDelay = 150;
  resetObservers();
  const t0 = Date.now();
  r = await sweep(tenantIds);
  const elapsed = Date.now() - t0;
  const part = r.body;
  const partCounts: any[] = part.tenantCounts ?? [];
  const reached = partCounts.filter((t) => t.status === "searched");
  const unreached = partCounts.filter((t) => t.status === "not-searched");
  ok(r.status === 200 && partCounts.length === N && reached.length >= 4 && unreached.length > 0 && reached.length + unreached.length === N,
    `a 600 ms budget answers 200 in ${elapsed} ms: ${reached.length} searched, ${unreached.length} not searched, none dropped`);
  ok(unreached.every((t) => t.notSearchedReason === "time budget reached" && t.count === 0 && !t.error),
    "every unreached tenant is in tenantCounts with status not-searched and the reason");
  ok(JSON.stringify((part.notSearchedTenants ?? []).map((t: any) => t.tenantId)) === JSON.stringify(unreached.map((t) => t.tenantId)),
    "notSearchedTenants lists exactly them, in order");
  ok(part.completeness?.partial === true && /not searched — time budget reached/.test(part.completeness?.reason ?? "") && part.completeness?.notSearched?.length === unreached.length
     && part.reliability === "partial" && part.sweepRun?.budgetReached === true,
    `the receipt says partial and why  [${(part.completeness?.reason ?? "").slice(0, 90)}…]`);
  const partHtml = renderReceipt(part.completeness);
  ok(/Partial result/.test(partHtml) && new RegExp(`Not searched: ${unreached.length} tenants — time budget reached\\.`).test(partHtml), "…and renders as partial, with the count of tenants not searched");
  ok(reached.every((t) => t.count === expectedRows.get(t.tenantId)), "the tenants it did reach are counted correctly");

  delete process.env.SWEEP_TIME_BUDGET_MS;
  legDelay = 5;
  await sleep(400); // legs abandoned at the grace finish their queries
  r = await sweep(unreached.map((t) => t.tenantId));
  const rest = r.body;
  ok(r.status === 200 && rest.tenantCounts?.length === unreached.length && rest.tenantCounts.every((t: any) => t.status === "searched"),
    `re-running for exactly the ${unreached.length} unreached tenants searches all of them`);
  const merged = mergeSweepResults(part, rest);
  const mergedIds = new Set<string>(merged.tenantCounts!.filter((t: any) => t.status === "searched").map((t: any) => t.tenantId));
  ok(mergedIds.size === N && tenantIds.every((id) => mergedIds.has(id)) && merged.totalCount === expectedTotal
     && (merged.notSearchedTenants ?? []).length === 0 && merged.completeness?.partial === false && merged.reliability === "direct",
    `the page's merge completes the set: ${mergedIds.size}/${N} tenants, total ${merged.totalCount} of ${expectedTotal}, complete, direct`);
} finally {
  console.log("\n── cleanup ──");
  __setSweepLegHookForTests(null);
  (appPool as any).query = origQuery;
  for (const k of ["SWEEP_MAX_TENANTS", "SWEEP_CONCURRENCY", "SWEEP_TIME_BUDGET_MS"]) delete process.env[k];
  await pool.query(`DELETE FROM cluster_nodes WHERE node_name = ANY($1)`, [nodeNames]).catch(() => undefined);
  await pool.query(`DELETE FROM users WHERE id = ANY($1)`, [[superId, analystId]]).catch(() => undefined);
  for (const t of tenants) await purgeTenant(pool as any, t.id).catch(() => undefined);
  let residue = 0;
  for (const t of tenants) residue += (await tenantResidue(pool as any, t.id)).total;
  ok(residue === 0, `no residue for the ${N} tenants (${residue} rows)`);
  server.close();
  await pool.end();
}

console.log(`\n=== sweep scales with the deployment: ${passed} passed, ${failed} failed ===`);
if (failed > 0) { for (const f of failures) console.log("  - " + f); process.exit(1); }
process.exit(0);
