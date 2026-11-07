/**
 * "Enable Offense Alerts" claimed success even when the server saved nothing.
 *
 * WHAT THIS REPRODUCES. client/src/pages/mobile-dashboard.tsx's
 * subscribeToPush() POSTs the browser's push subscription to
 * POST /api/push/subscribe and then unconditionally `return true;` —
 * `fetch()` does not throw on a 4xx/5xx response, so any server-side
 * rejection (an invalid subscription object, the SSRF guard refusing the
 * push endpoint, missing tenant context, or a DB error) was silently
 * swallowed. handleEnableNotifications then set the page's notification
 * state to "granted" regardless, showing a green "Offense alerts enabled"
 * banner while no row exists in `push_subscriptions`. An on-call analyst
 * believed this device would page them for a critical offense when the
 * server had recorded nothing at all — a silent, unrecoverable-until-
 * noticed alerting outage.
 *
 * WHAT IT IS NOW. subscribeToPush() returns `res.ok`. handleEnableNotifications
 * shows a destructive toast on failure, so the "Enable" button visibly stays
 * (or reappears), rather than the page silently doing nothing while claiming
 * success.
 *
 * HOW IT IS CHECKED. Section 1 pins the source: the fetch result is captured
 * and its `.ok` is what the function returns, and the failure path shows a
 * toast. Section 2 drives the REAL /api/push/subscribe route over HTTP
 * against a real database — express + a stand-in session + registerRoutes,
 * the same harness as tests/offense-status-on-the-page.test.ts — proving the
 * two outcomes the fix actually distinguishes are real: an invalid
 * subscription body is refused with a non-2xx status and writes NO row,
 * while a valid one (a real public push-service host, so the SSRF guard's
 * DNS check passes without touching a flaky outbound proxy) succeeds with a
 * 2xx and writes exactly one row.
 *
 * Run: DATABASE_URL=… npx tsx tests/mobile-push-subscribe-honesty.test.ts
 */
import express from "express";
import { randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import pg from "pg";
import { stripComments } from "./_strip-comments";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");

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

console.log("\n=== 1. the source: the fetch result is checked, and a failure is shown, not just swallowed ===");
{
  const dash = stripComments(read("client/src/pages/mobile-dashboard.tsx"));

  // The key the subscription is made under is fetched ahead of the tap now
  // (iOS honours subscribe() only inside the tap's activation), so it arrives
  // as a parameter; the honesty of the result is what this gate is about.
  const fnStart = dash.indexOf("async function subscribeToPush(prefetchedKey?: string | null): Promise<boolean> {");
  const fnBody = dash.slice(fnStart, dash.indexOf("\n}", fnStart));
  ok(fnStart >= 0, "subscribeToPush() was found");
  ok(/const res = await fetch\("\/api\/push\/subscribe"/.test(fnBody),
    "…the POST /api/push/subscribe response is captured, not discarded");
  ok(/return res\.ok;/.test(fnBody),
    "…and the function's return value IS that response's ok flag — not an unconditional true");
  // fnBody is sliced up to (excluding) the function's closing "\n}", so its
  // own last statement is whatever the function actually returns.
  ok(!fnBody.trimEnd().endsWith("return true;"),
    "…the old unconditional success return is not the last statement in this function");

  const handlerStart = dash.indexOf("const handleEnableNotifications = useCallback(async () => {");
  const handlerBody = dash.slice(handlerStart, dash.indexOf("}, [notifLoading, toast, serverKey]);", handlerStart));
  ok(handlerStart >= 0, "handleEnableNotifications was found");
  ok(/if \(!ok\) \{\s*\n\s*toast\(\{/.test(handlerBody),
    "…and shows a toast specifically when subscribeToPush() reports failure");
  ok(/variant: "destructive"/.test(handlerBody),
    "…styled as a failure, not a neutral confirmation");
}

const pool = new pg.Pool({ connectionString: DATABASE_URL });
let SESSION: Record<string, any> | null = null;

const S = randomUUID().slice(0, 8);
const tenantA = randomUUID();
const userA = randomUUID();

async function cleanup() {
  try {
    await pool.query(`DELETE FROM push_subscriptions WHERE tenant_id = $1`, [tenantA]);
    await pool.query(`DELETE FROM users WHERE tenant_id = $1`, [tenantA]);
    await pool.query(`DELETE FROM tenants WHERE id = $1`, [tenantA]);
  } catch { /* best effort */ }
}

async function main() {
  const app = express();
  app.use(express.json());
  app.use((req: any, _res, next) => {
    req.session = { ...(SESSION ?? {}), destroy: (cb?: any) => cb && cb(), save: (cb?: any) => cb && cb() };
    next();
  });
  const { registerRoutes } = await import("../server/routes");
  await registerRoutes(app as any);
  // Push routes are registered separately, from server/index.ts, not from
  // registerRoutes() — mount them the same way the real server does.
  const { registerPushRoutes, initPushSchema } = await import("../server/pushRoutes");
  await initPushSchema();
  registerPushRoutes(app as any);
  const server = app.listen(0);
  await new Promise<void>((r) => server.once("listening", () => r()));
  const port = (server.address() as any).port;

  try {
    await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3)`,
      [tenantA, `push-honesty-${S}`, `ph-${S}@example.test`]);
    await pool.query(
      `INSERT INTO users (id, email, first_name, last_name, tenant_id, role)
       VALUES ($1,$2,'Ada','Lovelace',$3,'analyst')`,
      [userA, `ada-ph-${S}@example.test`, tenantA]);

    SESSION = { nativeUserId: userA, loginAt: Date.now() };

    async function subscribe(body: unknown) {
      const res = await fetch(`http://127.0.0.1:${port}/api/push/subscribe`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(body),
      });
      return { status: res.status, ok: res.ok, body: await res.json() };
    }
    const rowCount = async () =>
      (await pool.query(`SELECT count(*)::int AS n FROM push_subscriptions WHERE tenant_id = $1`, [tenantA]))
        .rows[0].n as number;

    console.log("\n=== 2. an invalid subscription: refused, and res.ok is what a real client would see ===");
    {
      ok((await rowCount()) === 0, "no subscription row exists yet");
      // Missing keys.p256dh / keys.auth — exactly the shape subscribeToPush()
      // would never itself construct, but proves the route's refusal really
      // produces a non-2xx status the client's `res.ok` check now catches.
      const r = await subscribe({ endpoint: "https://fcm.googleapis.com/fcm/send/abc", keys: {} });
      ok(!r.ok && r.status === 400, `the route refuses with a non-2xx status  [${r.status}]`);
      ok((await rowCount()) === 0,
        "…and writes NO row — this is exactly the case the old client code reported as \"Offense alerts enabled\"");
    }

    console.log("\n=== 3. a valid subscription: accepted, res.ok is true, and a row is actually written ===");
    {
      // A public IP literal, not a push-service hostname: the SSRF guard
      // resolves a hostname and fails closed when it cannot (correctly), so a
      // name made this gate depend on the runner having DNS — a host without
      // it got "Invalid push endpoint" (400) for a well-formed subscription.
      // A literal is still checked against the private/metadata ranges, and
      // nothing ever sends the endpoint a request.
      const endpoint = `https://142.250.80.10/fcm/send/${S}`;
      const r = await subscribe({ endpoint, keys: { p256dh: "test-p256dh-key", auth: "test-auth-secret" } });
      ok(r.ok && r.status === 200, `a well-formed subscription is accepted  [${r.status}]`);
      ok(r.body?.subscribed === true, "…with the shape the client's res.ok check treats as success");
      const row = await pool.query(
        `SELECT endpoint FROM push_subscriptions WHERE tenant_id = $1 AND user_id = $2`, [tenantA, userA]);
      ok(row.rows.length === 1 && row.rows[0].endpoint === endpoint,
        "…and the row genuinely exists — res.ok truthfully reflects what was saved");
    }
  } finally {
    server.close();
    await cleanup();
    await pool.end();
  }

  console.log(`\n${"═".repeat(60)}\n  mobile-push-subscribe-honesty: ${passed} passed, ${failed} failed\n${"═".repeat(60)}`);
  if (failed) { for (const f of failures) console.log(`  ✗ ${f}`); process.exitCode = 1; }
}

main().catch(async (e) => {
  console.error("gate crashed:", e);
  await cleanup().catch(() => {});
  await pool.end().catch(() => {});
  process.exitCode = 1;
});
