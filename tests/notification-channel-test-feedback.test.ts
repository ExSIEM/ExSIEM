/**
 * "Send Test" on a notification channel gave zero actionable feedback.
 *
 * WHAT THIS REPRODUCES. Three compounding defects in the "Send Test" path,
 * each of which alone would have made this useless:
 *
 * 1. GET /api/notification-channels (list and single) built `testStatus` from
 *    `ch.testStatus` — a field that never existed on the row (the real
 *    outcome lives in `lastTestOk`/`lastTestError`/`lastTestAt`, added for the
 *    readiness model). `ch.testStatus` was always `undefined`, so the page's
 *    "Last test: success/failed" badge (gated on `channel.testStatus`) could
 *    never render at all, regardless of how many tests were run.
 * 2. POST /api/notification-channels/:id/test computes a specific reason per
 *    provider ("No recipient configured (set config.to)", "HTTP 404", "SMS
 *    delivery failed", ...) but only ever put it in the response body's
 *    `details.message` — never the top-level `message` the client's shared
 *    error helper (extractMessage, client/src/lib/queryClient.ts) reads. The
 *    client's own `onError` compounded this by ignoring the thrown error
 *    entirely and showing a hardcoded "Failed to send test notification".
 *    Net effect: every failure looked identical, with no way to tell a
 *    missing recipient from a bad webhook URL from a provider outage.
 * 3. slack/discord/teams/telegram return the shared `IntegrationResult` shape
 *    (`{ success, provider, error }`) while email/webhook/sms/push use an
 *    inline `{ success, message }` — so reading only `.message` silently lost
 *    the reason for the first four, INCLUDING in the `last_test_error` DB
 *    write, which predates this fix and was never response-shape-dependent.
 * 4. The list endpoint caches its response for 5 minutes and nothing busted
 *    that cache when a test ran (create/update/delete already did), so even
 *    a client correctly reading `lastTestOk`/`lastTestError` would show the
 *    PREVIOUS test's outcome — or none — for up to 5 minutes afterward.
 *
 * WHAT IT IS NOW. testStatus is derived from lastTestOk on every GET. The
 * test route normalises `result.message ?? result.error` into one
 * `outcomeReason`, used for both the DB write and the top-level response
 * `message` on success and failure alike. The route busts the list cache
 * after recording an outcome. The client reads `error.message` in its toast
 * and shows the stored `lastTestError` on the persistent badge.
 *
 * HOW IT IS CHECKED. Section 1 pins the source shape of all four fixes.
 * Section 2 drives the REAL registered routes over HTTP against a real
 * database — express + a stand-in session + registerRoutes, the same harness
 * as tests/offense-status-on-the-page.test.ts — for two channel types whose
 * failure reason lives in a DIFFERENT field pre-fix (email: `.message`;
 * slack: `.error`), proving both paths surface a real, specific, non-generic
 * reason at the top level, persist it, and are visible on the very next GET
 * (not a stale cached one).
 *
 * Run: DATABASE_URL=… npx tsx tests/notification-channel-test-feedback.test.ts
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

console.log("\n=== 1. the source: testStatus is real, the reason reaches the top level, the cache is busted, the client reads it ===");
{
  const routes = stripComments(read("server/routes.ts"));
  const ui = stripComments(read("client/src/pages/notifications.tsx"));

  const derivation = 'ch.lastTestOk === true ? "success" : ch.lastTestOk === false ? "failed" : null';
  ok([...routes.matchAll(new RegExp(derivation.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"), "g"))].length === 2,
    "both the list and single GET handlers derive testStatus from lastTestOk, not a nonexistent ch.testStatus field");
  ok(!/testStatus: ch\.testStatus/.test(routes),
    "…and the old dead-field read is gone from the file entirely");

  const testHandler = routes.slice(routes.indexOf("'/api/notification-channels/:id/test'"));
  const testBody = testHandler.slice(0, testHandler.indexOf("\n  });"));
  ok(/const outcomeReason = result\.message \?\? result\.error;/.test(testBody),
    "the test route normalises .message and .error (slack/discord/teams/telegram use .error) into one reason");
  ok(/last_test_error = \$\{result\.success \? null : String\(outcomeReason/.test(testBody),
    "…and the persisted last_test_error uses that normalised reason, not .message alone");
  ok(/message: outcomeReason \|\| "Test notification sent successfully"/.test(testBody),
    "…the SUCCESS response puts the specific reason at the top level, where the client's error helper looks");
  ok(/message: outcomeReason \|\| "Test notification failed"/.test(testBody),
    "…and so does the FAILURE response — previously only in details.message, never read by extractMessage");
  ok(/CacheService\.getInstance\(\)\.delete\('query', `notif-channels:\$\{tenantId\}`\);/.test(testBody),
    "the test route busts the list cache after recording an outcome, matching create/update/delete");

  ok(/description: error\?\.message \|\| "Failed to send test notification"/.test(ui),
    "the client's onError toast reads the thrown error's message instead of a hardcoded string");
  ok(/channel\.testStatus === "failed" && channel\.lastTestError/.test(ui),
    "…and the persistent badge shows the stored failure reason, not just the bare word \"failed\"");
}

const pool = new pg.Pool({ connectionString: DATABASE_URL });
let SESSION: Record<string, any> | null = null;

const S = randomUUID().slice(0, 8);
const tenantA = randomUUID();
const adminA = randomUUID();
const emailChannel = randomUUID();
const slackChannel = randomUUID();

async function cleanup() {
  try {
    await pool.query(`DELETE FROM notification_channels WHERE tenant_id = $1`, [tenantA]);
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
  const server = app.listen(0);
  await new Promise<void>((r) => server.once("listening", () => r()));
  const port = (server.address() as any).port;

  try {
    await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3)`,
      [tenantA, `notif-feedback-${S}`, `nf-${S}@example.test`]);
    await pool.query(
      `INSERT INTO users (id, email, first_name, last_name, tenant_id, role)
       VALUES ($1,$2,'Ada','Lovelace',$3,'admin')`,
      [adminA, `ada-nf-${S}@example.test`, tenantA]);
    // config = {} for both: email has no recipient, slack has no webhook — both
    // fail, but through DIFFERENT result shapes (.message vs .error).
    await pool.query(
      `INSERT INTO notification_channels (id, tenant_id, name, type, config, is_enabled)
       VALUES ($1,$2,'no-recipient email','email','{}'::jsonb,true),
              ($3,$2,'unconfigured slack','slack','{}'::jsonb,true)`,
      [emailChannel, tenantA, slackChannel]);

    SESSION = { nativeUserId: adminA, loginAt: Date.now() };

    async function getJson(path: string) {
      const res = await fetch(`http://127.0.0.1:${port}${path}`);
      return { status: res.status, body: await res.json() };
    }
    async function postTest(id: string) {
      const res = await fetch(`http://127.0.0.1:${port}/api/notification-channels/${id}/test`, { method: "POST" });
      return { status: res.status, body: await res.json() };
    }
    const dbRow = async (id: string) =>
      (await pool.query(
        `SELECT last_test_ok, last_test_error FROM notification_channels WHERE id = $1`, [id],
      )).rows[0] as { last_test_ok: boolean | null; last_test_error: string | null };

    console.log("\n=== 2. before any test: the list has never seen an outcome, and this GET populates the 5-minute cache ===");
    {
      const before = await getJson("/api/notification-channels");
      const emailBefore = before.body.find((c: any) => c.id === emailChannel);
      const slackBefore = before.body.find((c: any) => c.id === slackChannel);
      ok(before.status === 200 && emailBefore && slackBefore, "both seeded channels are listed");
      ok(emailBefore.testStatus === null && slackBefore.testStatus === null,
        "…neither has a test outcome yet — this exact response is what a stale cache would keep serving");
    }

    console.log('\n=== 3. email (no recipient): its reason already lived in .message pre-fix — proves it now reaches the top level ===');
    {
      const r = await postTest(emailChannel);
      ok(r.status === 400, `the test fails, as an email channel with no recipient must  [${r.status}]`);
      ok(r.body.message === "No recipient configured (set config.to)",
        `…and the TOP-LEVEL response message is the specific reason, not "Test notification failed"  [${JSON.stringify(r.body.message)}]`);
      const row = await dbRow(emailChannel);
      ok(row.last_test_ok === false, "…the outcome is persisted as failed");
      ok(row.last_test_error === "No recipient configured (set config.to)",
        `…with the same specific reason stored  [${row.last_test_error}]`);
    }

    console.log('\n=== 4. slack (no config): its reason lives in .error, not .message — proves the normalisation fallback ===');
    {
      const r = await postTest(slackChannel);
      ok(r.status === 400, `the test fails, as an unconfigured slack channel must  [${r.status}]`);
      ok(typeof r.body.message === "string" && r.body.message.length > 0 && r.body.message !== "Test notification failed",
        `…and the top-level message is a REAL reason from result.error, not the generic fallback  [${JSON.stringify(r.body.message)}]`);
      const row = await dbRow(slackChannel);
      ok(row.last_test_ok === false, "…the outcome is persisted as failed");
      ok(row.last_test_error === r.body.message,
        "…with the SAME reason stored as was returned — the DB write and the response read the same normalised value");
    }

    console.log("\n=== 5. the very next GET reflects both outcomes — the cache was busted, not merely a lucky expiry ===");
    {
      const after = await getJson("/api/notification-channels");
      const emailAfter = after.body.find((c: any) => c.id === emailChannel);
      const slackAfter = after.body.find((c: any) => c.id === slackChannel);
      ok(emailAfter.testStatus === "failed", `the email channel's badge would now render "failed"  [${emailAfter.testStatus}]`);
      ok(emailAfter.lastTestError === "No recipient configured (set config.to)",
        "…and the page has the specific reason available to show alongside it");
      ok(slackAfter.testStatus === "failed", `the slack channel's badge would now render "failed" too  [${slackAfter.testStatus}]`);
      ok(typeof slackAfter.lastTestError === "string" && slackAfter.lastTestError.length > 0,
        "…with its own (different) reason available, not blank");

      const single = await getJson(`/api/notification-channels/${emailChannel}`);
      ok(single.status === 200 && single.body.testStatus === "failed",
        "the single-channel GET derives testStatus the same way as the list");
    }
  } finally {
    server.close();
    await cleanup();
    await pool.end();
  }

  console.log(`\n${"═".repeat(60)}\n  notification-channel-test-feedback: ${passed} passed, ${failed} failed\n${"═".repeat(60)}`);
  if (failed) { for (const f of failures) console.log(`  ✗ ${f}`); process.exitCode = 1; }
}

main().catch(async (e) => {
  console.error("gate crashed:", e);
  await cleanup().catch(() => {});
  await pool.end().catch(() => {});
  process.exitCode = 1;
});
