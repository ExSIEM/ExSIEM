/** ExSIEM — release regression test. */
/**
 * Every route is asked for something that is not there, and none may answer
 * with a server error — or with a success.
 *
 * On 2026-12-26 each of the server's routes that takes a path parameter was
 * sent `nosuch-id-000` and an all-zero UUID, and every GET without one was sent
 * garbage query values. 32 routes answered HTTP 500 (the id column is a uuid,
 * PostgreSQL refused the text, the handler's catch-all said "Internal server
 * error"); one answered 502 with its SQL statement in the body; one threw a
 * TypeError; and five answered 200 — a breach assessment was created for an
 * offense that did not exist.
 *
 * This is that sweep, kept. The route list is the server's own
 * (GET /api/meta/routes), so a route added tomorrow is asked too.
 *
 *   1. no route answers 5xx for an id that is not one;
 *   2. no reply carries a database statement;
 *   3. the routes that acted on a missing offense, alert or maintenance alert
 *      answer 404.
 *
 * Only routes with a path parameter are sent a write, and only with ids that
 * cannot exist, so nothing real is changed.
 *
 *   npx tsx tests/no-route-fails-on-a-bad-id.test.ts
 */
import { requireLiveDb } from "./_require-live-db";
import { LiveServer } from "./_live-api-key-server";

let passed = 0, failed = 0;
const ok = (c: unknown, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; console.log(`  ✗ ${m}`); } };

if (!requireLiveDb("no-route-fails-on-a-bad-id")) {
  console.log("\n✅ no-route-fails-on-a-bad-id: skipped (no database)");
  process.exit(0);
}

const ZERO = "00000000-0000-0000-0000-000000000000";
const BOGUS = "nosuch-id-000";
// Not asked: streams that never end, sign-out and identity-provider hops, and
// routes whose job is to change the installation itself.
const SKIP = /stream|\/sse|events$|\/ws\b|download|\/exports?(?:\/|$)|backup|restore|logout|oauth|callback|saml|\/sso|_debug|shutdown|restart|upgrade|\/update\b|\/logs\/live/i;

const srv = new LiveServer();
try {
  if (!(await srv.start())) throw new Error("server did not start");
  const tenant = await srv.tenant("badid");
  const admin = await srv.user("badid-admin", "superadmin", tenant);
  const cookie = await srv.login(admin.email);

  const listed = await srv.request("GET", "/api/meta/routes", { cookie });
  const routes: Array<{ method: string; path: string }> = listed.json?.routes ?? [];
  ok(routes.length > 800, `the server lists its own routes  [${routes.length}]`);

  type Hit = { method: string; path: string; status: number; text: string };
  const hits: Hit[] = [];
  const ask = async (method: string, path: string) => {
    const controller = AbortSignal.timeout(30_000);
    try {
      const r = await fetch(`${srv.base}${path}`, { method, headers: { cookie, "x-requested-with": "XMLHttpRequest", ...(method === "GET" || method === "DELETE" ? {} : { "content-type": "application/json" }) }, body: method === "GET" || method === "DELETE" ? undefined : "{}", signal: controller, redirect: "manual" });
      hits.push({ method, path, status: r.status, text: (await r.text()).slice(0, 400) });
    } catch (e: any) { hits.push({ method, path, status: 0, text: String(e?.message ?? e).slice(0, 200) }); }
  };
  for (const r of routes) {
    if (SKIP.test(r.path)) continue;
    if (r.path.includes(":")) {
      await ask(r.method, r.path.replace(/:\w+\??/g, BOGUS));
      await ask(r.method, r.path.replace(/:\w+\??/g, ZERO));
    } else if (r.method === "GET") {
      await ask("GET", `${r.path}?limit=abc&offset=-1&page=zz&q=%27%22%3B--&from=notadate`);
    }
  }

  console.log(`\n1. ${hits.length} requests for things that do not exist`);
  const limited = hits.filter((h) => h.status === 429).length;
  ok(limited < hits.length / 10, `the sweep reached the handlers, not the rate limiter  [${limited} answered 429]`);
  // /api/readiness answers 503 while the rule library is still loading: that is its job.
  const broke = hits.filter((h) => (h.status >= 500 || h.status === 0) && !(h.status === 503 && /"status":"not_ready"/.test(h.text)));
  ok(broke.length === 0, `no route answers a server error  [${broke.length}]`);
  for (const h of broke.slice(0, 25)) console.log(`      ${h.status} ${h.method} ${h.path} — ${h.text.slice(0, 140).replace(/\s+/g, " ")}`);

  console.log("\n2. no reply carries a database statement");
  const leaks = hits.filter((h) => /Failed query:|invalid input syntax for type|\bSELECT\b[^"]{0,200}\bFROM\b[^"]{0,200}\bWHERE\b/.test(h.text));
  ok(leaks.length === 0, `no reply quotes SQL or a driver error  [${leaks.length}]`);
  for (const h of leaks.slice(0, 10)) console.log(`      ${h.status} ${h.method} ${h.path} — ${h.text.slice(0, 140).replace(/\s+/g, " ")}`);

  console.log("\n3. acting on a thing that is not there is a 404");
  const must404: Array<[string, string]> = [
    ["POST", "/api/breach-assessments/auto-detect/:id"], ["POST", "/api/offenses/:id/narrative"], ["POST", "/api/offenses/:id/export-forensic"],
    ["POST", "/api/investigate/alert/:id"], ["POST", "/api/investigate/offense/:id"], ["POST", "/api/maintenance-alerts/:id/ack"],
    ["POST", "/api/scheduled-reports/:id/run-now"], ["PATCH", "/api/system-security/:id"],
    ["GET", "/api/azure-collectors/:id"], ["GET", "/api/scheduled-reports/:id"], ["DELETE", "/api/firewall-connectors/:id"], ["PUT", "/api/data-export/webhooks/:id"],
  ];
  for (const [method, path] of must404) {
    const got = [BOGUS, ZERO].map((id) => hits.find((h) => h.method === method && h.path === path.replace(":id", id))?.status);
    ok(got.every((s) => s === 404), `${method} ${path}  [${got.join(" / ")}]`);
  }
  const made = await srv.client.query(`SELECT count(*)::int n FROM breach_assessments WHERE tenant_id = $1`, [tenant]).catch(() => ({ rows: [{ n: 0 }] }));
  ok(made.rows[0].n === 0, `and no breach assessment was stored for the offense that does not exist  [${made.rows[0].n}]`);
} catch (e: any) {
  ok(false, `sweep ran  [${String(e?.message ?? e).slice(0, 200)}]`);
} finally {
  await srv.teardown();
}

console.log(`\n${failed === 0 ? "✅" : "❌"} no-route-fails-on-a-bad-id: ${passed} passed, ${failed} failed`);
process.exit(failed === 0 ? 0 : 1);
