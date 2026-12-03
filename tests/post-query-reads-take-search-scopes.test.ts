/** ExSIEM — release regression test. */
/**
 * Every POST that answers with log rows is authorized by the SEARCH read
 * scopes, not by the write floor.
 *
 * READ_VIA_POST_SEARCH_PATHS (server/apiKeyService.ts) was written for the Log
 * Search page's endpoints only. Every other query endpoint stayed on the write
 * floor, which inverted the scopes on it: an ingest key holding exactly
 * ["write:logs"] could POST /api/exql/execute, /api/logs/exql,
 * /api/siem/ai-log-search, /api/hunts/:id/run or /api/federated/search and read
 * the tenant's logs back, while a key holding read:search — "Execute ExQL
 * queries and run saved searches" — was refused (or, for /api/logs/exql,
 * refused because it captured the write:logs ingestion rule).
 *
 * Writes that run a query AND store what an analyst authored (a notebook cell
 * run, a threat-hunt query) are manage:search; saved searches, learned queries
 * and hunts — the surface manage:search advertises — are mapped to it as well,
 * instead of falling to the any-write-scope default.
 *
 * Three halves:
 *   1. The floor's decision for each path, per scope.
 *   2. Derived from the route inventory: no POST whose path names a query
 *      (…/search, …/exql, …/execute, …/run, …/queries) is reachable with an
 *      ingest-only key.
 *   3. Live, against a real server: the same keys over HTTP.
 *
 * RED-PROOF: delete "/api/exql/execute" from READ_VIA_POST_SEARCH_PATHS — half
 * 1 fails on both scopes, half 2 names POST /api/exql/execute, and half 3 sees
 * the write:logs key get 200 with rows and the read:search key get 403.
 */
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { keyAllowsWriteToPath } from "../server/apiKeyService";
import { requireLiveDb } from "./_require-live-db";
import { LiveServer } from "./_live-api-key-server";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: unknown, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

console.log("\n── 1. the floor, per path and scope ──");
const READS = [
  "/api/exql/execute", "/api/v1/exql/execute", "/api/logs/exql", "/api/siem/ai-log-search",
  "/api/hunts/h1/run", "/api/federated/search",
  // already right before this change; kept so a regression there shows here too
  "/api/logs/search", "/api/logs/ai-search", "/api/saved-searches/s1/run",
];
for (const p of READS) {
  ok(!keyAllowsWriteToPath(["write:logs"], p), `an ingest key (write:logs) cannot run POST ${p}`);
  ok(keyAllowsWriteToPath(["read:search"], p), `…a read:search key can`);
  ok(keyAllowsWriteToPath(["read:logs"], p), `…a read:logs key can`);
}
const SEARCH_WRITES = [
  "/api/threat-hunts/t1/queries", "/api/threat-hunts", "/api/hunts", "/api/hunts/h1",
  "/api/saved-searches", "/api/saved-searches/s1", "/api/exql/learned/l1",
  "/api/notebooks/n1/cells/c1/run",
];
for (const p of SEARCH_WRITES) {
  ok(!keyAllowsWriteToPath(["write:logs"], p) && !keyAllowsWriteToPath(["write:alerts"], p),
    `${p} is not reachable with an unrelated write scope`);
  ok(keyAllowsWriteToPath(["manage:search"], p), `…manage:search reaches ${p}`);
  ok(!keyAllowsWriteToPath(["read:search"], p), `…read:search does not (it writes)`);
}
ok(!keyAllowsWriteToPath(["write:logs"], "/api/logs/reparse") && keyAllowsWriteToPath(["manage:config"], "/api/logs/reparse"),
  "POST /api/logs/reparse (rewrites stored logs) is log administration: manage:config, not write:logs");
ok(keyAllowsWriteToPath(["write:logs"], "/api/logs/ingest") && keyAllowsWriteToPath(["write:logs"], "/api/v1/logs/ingest/batch"),
  "ingestion is unchanged: write:logs still pushes logs");

console.log("\n── 2. derived from the route inventory ──");
const inv = JSON.parse(readFileSync(join(ROOT, "tests/fixtures/route-inventory.json"), "utf8"));
const lines: string[] = Object.values(inv).flatMap((v: any) => (Array.isArray(v) ? v : [])).filter((x: any) => typeof x === "string");
const posts = [...new Set(lines.map((l) => /^\d+ POST (\/api\/\S+)/.exec(l)?.[1]).filter(Boolean) as string[])];
const QUERYISH = /\/(search|ai-search|ai-log-search|exql|execute|run|queries|search-attributes)$/i;
// Not log reads: each RUNS a simulation that injects fabricated telemetry
// through ingestion and answers with a score, not with stored rows. Which
// write scope should own them is a product decision, not this gate's.
const NOT_A_LOG_READ = new Set(["/api/purple-team/run", "/api/detection-validation/run"]);
const candidates = posts.filter((p) => QUERYISH.test(p) && !NOT_A_LOG_READ.has(p));
ok(candidates.length >= 15, `the inventory yields the query-shaped POST routes (${candidates.length})`);
const open = candidates.filter((p) => keyAllowsWriteToPath(["write:logs"], p.replace(/:[A-Za-z]+/g, "x")));
ok(open.length === 0, `no query-shaped POST is reachable with an ingest-only key${open.length ? ": " + open.join(", ") : ""}`);

if (requireLiveDb("post-query-reads-take-search-scopes (live half)")) {
  console.log("\n── 3. live ──");
  const srv = new LiveServer();
  try {
    ok(await srv.start(), "server boots");
    const t = await srv.tenant("pq");
    const analyst = await srv.user("pq-analyst", "analyst", t);
    const ingest = await srv.key(analyst.id, t, ["write:logs"], "analyst");
    const search = await srv.key(analyst.id, t, ["read:search"], "analyst");
    const logs = await srv.key(analyst.id, t, ["read:logs"], "analyst");
    await srv.client.query(
      `INSERT INTO security_logs (tenant_id, timestamp, level, source, category, message) VALUES ($1, now(), 'info', 'gate', 'system', $2)`,
      [t, `post-query gate ${srv.mark}`]);
    const q = { query: `"post-query gate ${srv.mark}"` };
    const denied = (r: { status: number; json: any }) => r.status === 403 && r.json?.error === "insufficient_scope";

    for (const p of ["/api/exql/execute", "/api/logs/exql"]) {
      const a = await srv.request("POST", p, { key: ingest }, q);
      ok(denied(a), `write:logs key is refused POST ${p} (got ${a.status})`);
      const b = await srv.request("POST", p, { key: search }, q);
      ok(b.status === 200 && JSON.stringify(b.json).includes(srv.mark), `read:search key runs POST ${p} and gets the row (got ${b.status})`);
      const c = await srv.request("POST", p, { key: logs }, q);
      ok(c.status === 200, `read:logs key runs POST ${p} (got ${c.status})`);
    }
    const ai = await srv.request("POST", "/api/siem/ai-log-search", { key: ingest }, { query: "gate" });
    ok(denied(ai), `write:logs key is refused POST /api/siem/ai-log-search (got ${ai.status})`);
    const ai2 = await srv.request("POST", "/api/siem/ai-log-search", { key: search }, { query: "gate" });
    ok(!denied(ai2), `read:search key passes the floor on /api/siem/ai-log-search (got ${ai2.status})`);
    const hr = await srv.request("POST", "/api/hunts/00000000-0000-0000-0000-000000000000/run", { key: ingest });
    ok(denied(hr), `write:logs key is refused POST /api/hunts/:id/run (got ${hr.status})`);
    const hr2 = await srv.request("POST", "/api/hunts/00000000-0000-0000-0000-000000000000/run", { key: search });
    ok(hr2.status === 404, `read:search key reaches the hunt run handler (404 for an unknown hunt, got ${hr2.status})`);
    const fd = { query: "gate", instanceIds: ["00000000-0000-0000-0000-000000000000"] };
    const fs1 = await srv.request("POST", "/api/federated/search", { key: ingest }, fd);
    ok(denied(fs1), `write:logs key is refused POST /api/federated/search (got ${fs1.status})`);
    const fs2 = await srv.request("POST", "/api/federated/search", { key: search }, fd);
    ok(fs2.status === 200 && Array.isArray(fs2.json?.instances), `read:search key runs POST /api/federated/search (got ${fs2.status})`);
    const th = await srv.request("POST", "/api/threat-hunts/00000000-0000-0000-0000-000000000000/queries", { key: ingest }, q);
    ok(denied(th), `write:logs key is refused POST /api/threat-hunts/:id/queries (got ${th.status})`);
  } finally {
    await srv.teardown();
  }
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed) { for (const f of fails) console.log(`  - ${f}`); process.exit(1); }
