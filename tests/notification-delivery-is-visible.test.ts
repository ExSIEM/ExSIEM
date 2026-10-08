/**
 * A failed alert delivery is visible on its channel, and an SMS channel saved
 * from the form carries what the sender needs.
 *
 * WHAT WAS WRONG. dispatchAlertNotifications (server/realtimePipeline.ts)
 * inspected every sender's result but only plog.warn'd a failure; nothing was
 * persisted per channel, and the Notifications page showed the last TEST
 * result alone — so a Slack webhook revoked after a passing test kept its
 * green badge while every alert to it was dropped. The SMS form collected
 * `phoneNumber` only, while both the test route and the real path call
 * sendTwilioNotification, which refuses without accountSid, authToken and
 * fromNumber ("Twilio requires…"): every SMS channel created in the console
 * could never deliver. The push test's success toast ignored the server's
 * "Push delivered to N device(s)".
 *
 * WHAT THIS PINS. Section 1 creates a webhook channel through the REAL POST
 * route whose URL the SSRF guard refuses, dispatches a real alert through
 * dispatchAlertNotifications, and reads the outcome back both from the row
 * (last_delivery_ok false, a reason) and from the REAL list GET (the cache is
 * busted, so the page sees it at once). Section 2 saves an SMS channel through
 * the POST route with the four fields the form now sends: the row carries all
 * four, the GET masks authToken and keeps the rest, a PATCH that echoes the
 * mask preserves the real token, and after the dispatch the channel's failure
 * is Twilio's network answer — NOT "Twilio requires accountSid…", which is
 * what the old form produced. Section 3 pins the pipeline, the page, the
 * migration and README.
 *
 * Run: DATABASE_URL=… npx tsx tests/notification-delivery-is-visible.test.ts
 *
 * #StumpIndustriesLLC;)
 */
import express from "express";
import { randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import pg from "pg";
import { stripComments } from "./_strip-comments";
import { purgeTenant, tenantResidue } from "./_tenant-cleanup";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");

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
const tenant = randomUUID();
const admin = randomUUID();

async function cleanup() { await purgeTenant(pool, tenant).catch(() => {}); }

async function main() {
  const app = express();
  app.use(express.json());
  app.use((req: any, _res, next) => {
    req.session = { ...(SESSION ?? {}), destroy: (cb?: any) => cb && cb(), save: (cb?: any) => cb && cb() };
    next();
  });
  const { registerRoutes } = await import("../server/routes");
  const { dispatchAlertNotifications } = await import("../server/realtimePipeline");
  await registerRoutes(app as any);
  const server = app.listen(0);
  await new Promise<void>((r) => server.once("listening", () => r()));
  const port = (server.address() as any).port;

  const call = async (method: string, path: string, body?: unknown) => {
    const res = await fetch(`http://127.0.0.1:${port}${path}`, {
      method, headers: { "content-type": "application/json" }, body: body === undefined ? undefined : JSON.stringify(body),
    });
    const text = await res.text();
    let parsed: any; try { parsed = JSON.parse(text); } catch { parsed = { raw: text }; }
    return { status: res.status, body: parsed };
  };
  const row = async (id: string) => (await pool.query(
    `SELECT config, last_delivery_ok, last_delivery_error, last_delivery_at::text AS last_delivery_at FROM notification_channels WHERE id = $1`, [id])).rows[0];

  try {
    await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3)`, [tenant, `deliv-${S}`, `deliv-${S}@example.test`]);
    await pool.query(`INSERT INTO users (id, email, first_name, last_name, tenant_id, role) VALUES ($1,$2,'Ada','Lovelace',$3,'admin')`,
      [admin, `ada-deliv-${S}@example.test`, tenant]);
    SESSION = { nativeUserId: admin, loginAt: Date.now() };

    console.log("\n=== 1. a failed delivery is remembered on the channel and shown by the next GET ===");
    // A loopback URL: the SSRF guard refuses it, so the send fails without a network.
    const hook = await call("POST", "/api/notification-channels", {
      name: `dead hook ${S}`, type: "webhook", isEnabled: true, configuration: { webhookUrl: "http://127.0.0.1:9/hook" },
    });
    ok(hook.status === 200 && hook.body?.id, `the webhook channel is created  [${hook.status}]`);
    const hookId = hook.body.id as string;
    ok((await row(hookId)).last_delivery_ok === null, "before any alert, no delivery outcome is recorded");
    // Warm the 5-minute list cache, so the busting after delivery is what is tested.
    await call("GET", "/api/notification-channels");

    await dispatchAlertNotifications({ id: `probe-${S}`, title: "Ransomware behaviour on FS01", description: "Mass rename", severity: "critical", category: "malware" }, tenant);
    await new Promise((r) => setTimeout(r, 1500));
    const after = await row(hookId);
    ok(after.last_delivery_ok === false, `the row records the failed delivery  [${after.last_delivery_ok}]`);
    ok(typeof after.last_delivery_error === "string" && after.last_delivery_error.length > 0, `…with the sender's reason  [${after.last_delivery_error}]`);
    ok(after.last_delivery_at !== null, `…and when  [${after.last_delivery_at}]`);
    const list = await call("GET", "/api/notification-channels");
    const shown = (list.body as any[]).find((c) => c.id === hookId);
    ok(shown?.lastDeliveryOk === false && shown?.lastDeliveryError === after.last_delivery_error,
      `the list GET shows it at once — the cache was busted  [${shown?.lastDeliveryOk} / ${shown?.lastDeliveryError}]`);
    ok(shown?.testStatus === null, "…beside a test status that has never been set: delivery and test are two facts");

    console.log("\n=== 2. an SMS channel saved from the form carries what Twilio needs ===");
    const sms = await call("POST", "/api/notification-channels", {
      name: `oncall sms ${S}`, type: "sms", isEnabled: true,
      configuration: { phoneNumber: "+15551234567", accountSid: "ACprobe00000000000000000000000000", authToken: "tok-secret-1", fromNumber: "+15550000000" },
    });
    ok(sms.status === 200 && sms.body?.id, `the SMS channel is created  [${sms.status}]`);
    const smsId = sms.body.id as string;
    const stored = (await row(smsId)).config;
    ok(stored.phoneNumber === "+15551234567" && stored.accountSid === "ACprobe00000000000000000000000000" && stored.authToken === "tok-secret-1" && stored.fromNumber === "+15550000000",
      "the row stores recipient, account SID, auth token and sending number");
    const got = await call("GET", `/api/notification-channels/${smsId}`);
    ok(got.body?.configuration?.authToken === "••••••••", `the GET masks the auth token  [${got.body?.configuration?.authToken}]`);
    ok(got.body?.configuration?.accountSid === "ACprobe00000000000000000000000000" && got.body?.configuration?.fromNumber === "+15550000000", "…and leaves the SID and sending number readable");
    const patched = await call("PATCH", `/api/notification-channels/${smsId}`, { configuration: { ...got.body.configuration, fromNumber: "+15550000001" } });
    ok(patched.status === 200 && (await row(smsId)).config.authToken === "tok-secret-1" && (await row(smsId)).config.fromNumber === "+15550000001",
      "a PATCH that echoes the mask keeps the real token and applies the edit");

    await dispatchAlertNotifications({ id: `probe2-${S}`, title: "Second alert", description: "d", severity: "critical", category: "malware" }, tenant);
    await new Promise((r) => setTimeout(r, 1500));
    const smsAfter = await row(smsId);
    ok(smsAfter.last_delivery_ok === false, `the SMS delivery is recorded (no real Twilio here, so it fails at the network)  [${smsAfter.last_delivery_ok}]`);
    ok(!/Twilio requires accountSid/.test(String(smsAfter.last_delivery_error)),
      `…and the reason is NOT the sender refusing for missing fields — the form carried them  [${String(smsAfter.last_delivery_error).slice(0, 80)}]`);
  } finally {
    server.close();
    await cleanup();
  }

  console.log("\n=== 3. the pipeline, the page, the migration and README ===");
  {
    const pipe = stripComments(read("server/realtimePipeline.ts"));
    const helper = stripComments(read("server/notificationDeliveryOutcome.ts"));
    const ui = stripComments(read("client/src/pages/notifications.tsx"));
    const routes = stripComments(read("server/routes.ts"));

    ok(/const outcome = deliveryOutcomeOf\(chResult\);\s*if \(!chResult \|\| chResult\.success === false \|\| chResult\.ok === false\) \{[\s\S]{0,300}?\}\s*await recordChannelDelivery\(\(channel as any\)\.id, tenantId, outcome\);/.test(pipe),
      "the dispatch path records every channel's outcome, success or failure");
    ok(/catch \(chErr: any\) \{[\s\S]{0,300}?await recordChannelDelivery\(\(channel as any\)\.id, tenantId, \{ ok: false, error: String\(chErr\?\.message \?\? chErr\)\.slice\(0, 500\) \}\);/.test(pipe),
      "…and a sender that throws is recorded too");
    ok(/SET last_delivery_at = NOW\(\), last_delivery_ok = \$\{outcome\.ok\}, last_delivery_error = \$\{outcome\.error\}/.test(helper) && /delete\("query", `notif-channels:\$\{tenantId\}`\)/.test(helper),
      "the helper writes the three columns and busts the list cache");
    ok(/ADD COLUMN IF NOT EXISTS last_delivery_at timestamp;/.test(read("migrations/0036_channel_delivery_result.sql")) && /lastDeliveryError: text\("last_delivery_error"\)/.test(read("shared/schema.ts")),
      "the columns are in the migration and the schema");
    ok(/"apiToken", "authToken", "token"/.test(routes), "maskChannelSecrets masks authToken");

    ok(/data-testid="channel-last-delivery"/.test(ui) && /`Last alert delivery FAILED \$\{formatDateTime\(channel\.lastDeliveryAt\)\}\$\{channel\.lastDeliveryError \? ` — \$\{channel\.lastDeliveryError\}` : ""\}`/.test(ui),
      "the card shows the last delivery with its time and reason");
    ok(/"No alert has been delivered through this channel yet"/.test(ui), "…and says so when there has been none");
    for (const field of ["accountSid", "authToken", "fromNumber"]) {
      ok(new RegExp(`configuration: \\{ \\.\\.\\.formData\\.configuration, ${field}: e\\.target\\.value \\}`).test(ui), `the SMS form collects ${field}`);
    }
    ok(/id="authToken"\s*type="password"/.test(ui), "…the auth token field is a password input");
    ok(/description: data\?\.message \?\? "Test notification has been sent"/.test(ui), "the test toast repeats the server's answer (\"Push delivered to N device(s)\")");

    const readme = read("README.md");
    ok(/\| \*\*SMS \(Twilio\)\*\* \| Account SID \+ auth token \+ sending number \+ recipient number/.test(readme) && /\*\*Each channel card also shows its last real delivery\*\*/.test(readme),
      "README lists the SMS fields and the delivery outcome on the card");
  }

  const residue = await tenantResidue(pool, tenant);
  ok(residue.total === 0, `no residue  ${JSON.stringify(residue.byTable)}`);
  await pool.end();

  console.log(`\n=== notification-delivery-is-visible: ${passed} passed, ${failed} failed ===`);
  if (failed) { for (const f of failures) console.log(`  ✗ ${f}`); process.exitCode = 1; }
}

main().catch(async (e) => {
  console.error("gate crashed:", e);
  await cleanup().catch(() => {});
  await pool.end().catch(() => {});
  process.exitCode = 1;
});
