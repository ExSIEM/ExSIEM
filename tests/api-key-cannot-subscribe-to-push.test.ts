/** ExSIEM — release regression test. */
/**
 * An API key cannot register a Web Push subscription.
 *
 * POST /api/push/subscribe stores an endpoint and its keys against the caller,
 * and webPushService.broadcastToTenant then pushes every high/critical offense
 * in the tenant to it. The route carried only isAuthenticated, and /api/push is
 * in no write-floor rule, so any key holding one write-ish scope passed — an
 * ingest key scoped ["write:logs"] could register an endpoint it controls and
 * receive the tenant's offense titles from then on, a read its scope never
 * granted (and one that outlives the key's revocation, since the row belongs to
 * the owner, not the key).
 *
 * A subscription is a browser's (PushManager.subscribe in the Mobile App page),
 * so the route now takes the shared requireInteractiveSession guard.
 *
 * Two halves:
 *   1. Source: the route carries the guard.
 *   2. Live: a write:logs key is refused 403 interactive_session_required and
 *      no push_subscriptions row is written; the owner's session passes the
 *      guard (it reaches the handler's own endpoint validation).
 *
 * RED-PROOF: remove the requireInteractiveSession(...) argument from the route
 * in server/pushRoutes.ts — half 1 fails, and half 2 sees the key get past the
 * guard (400 "Invalid push endpoint" from the handler, not 403).
 */
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { requireLiveDb } from "./_require-live-db";
import { LiveServer } from "./_live-api-key-server";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: unknown, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

console.log("\n── 1. source ──");
const src = readFileSync(join(ROOT, "server/pushRoutes.ts"), "utf8");
const m = /app\.post\("\/api\/push\/subscribe",([^]*?)async \(req/.exec(src);
ok(m && /requireInteractiveSession\(/.test(m[1]), "POST /api/push/subscribe carries requireInteractiveSession");
ok(/from "\.\/middleware\/interactiveSession"/.test(src), "…the shared guard, not a copy");

if (requireLiveDb("api-key-cannot-subscribe-to-push (live half)")) {
  console.log("\n── 2. live ──");
  const srv = new LiveServer();
  try {
    ok(await srv.start(), "server boots");
    const t = await srv.tenant("ps");
    const analyst = await srv.user("ps-analyst", "analyst", t);
    const key = await srv.key(analyst.id, t, ["write:logs"], "analyst");
    const sub = { endpoint: `https://push.example.test/${srv.mark}`, keys: { p256dh: "BPa", auth: "x" } };

    const r = await srv.request("POST", "/api/push/subscribe", { key }, sub);
    ok(r.status === 403 && r.json?.error === "interactive_session_required", `a write:logs key is refused (got ${r.status} ${r.json?.error ?? r.json?.message ?? ""})`);
    const rows = (await srv.client.query(`SELECT count(*)::int AS n FROM push_subscriptions WHERE user_id = $1`, [analyst.id]).catch(() => ({ rows: [{ n: 0 }] }))).rows[0].n;
    ok(rows === 0, "no push_subscriptions row was written for the key's owner");

    const cookie = await srv.login(analyst.email);
    const s = await srv.request("POST", "/api/push/subscribe", { cookie }, sub);
    ok(s.json?.error !== "interactive_session_required" && s.status !== 401, `the owner's session passes the guard (got ${s.status} ${s.json?.message ?? ""})`);
  } finally {
    await srv.client.query(`DELETE FROM push_subscriptions WHERE endpoint = $1`, [`https://push.example.test/${srv.mark}`]).catch(() => {});
    await srv.teardown();
  }
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed) { for (const f of fails) console.log(`  - ${f}`); process.exit(1); }
