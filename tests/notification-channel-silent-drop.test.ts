/**
 * Regression: an "Enabled" notification channel that paged nobody, silently.
 *
 * DEFECT (server/realtimePipeline.ts, dispatchAlertNotifications): the per-channel
 * switch handled slack / discord / teams / telegram / email / webhook and had
 * **no `default` case**. `notification_channels.type` is an enum shared with the
 * settings UI — and the UI's own dropdown offers **SMS** and **Mobile Push**
 * (client/src/pages/notifications.tsx renders both, with a phone-number field for
 * SMS). Neither had a case. `chResult` stayed `null`, and the outcome check below
 * the switch only fires on an *explicit* failure, so the channel produced no
 * delivery, no warning, and no counter. The same silence covered an email channel
 * with no recipient and a webhook channel with no URL.
 *
 * Both senders were already present and hardened — `sendTwilioNotification` in
 * integrationService (SSRF-guarded, credential-validating) and `broadcastToTenant`
 * in webPushService (SSRF re-validation at send time, stale-subscription reaping).
 * They were simply wired to the integration-connector path and never to the
 * channel rows the UI creates. An operator adding an SMS channel for critical
 * alerts got a row that read "Enabled" forever.
 *
 * Measured before the fix — five enabled channels, one critical alert dispatched:
 *
 *   slack-real         -> "Notification channel slack delivery failed: Slack API error: 403"
 *   sms-oncall         -> (nothing)
 *   push-oncall        -> (nothing)
 *   email-no-recipient -> (nothing)
 *   webhook-no-url     -> (nothing)
 *
 * Second defect (server/routes.ts, POST /api/notification-channels/:id/test):
 * the email case was a bare literal —
 *
 *     result = { success: true, message: "Email test: check your configured email provider" };
 *
 * — with no send attempted and no condition that could make it false. "Send Test"
 * therefore reported *Test notification sent successfully* on a channel with no
 * recipient at all, and on a deployment with no mail provider configured (this
 * one logs `SENDGRID_API_KEY not set — email notifications disabled` at boot).
 * The operator ticks email alerting off the go-live checklist and nothing ever
 * arrives.
 *
 * FIX: wire sms → sendTwilioNotification and push → broadcastToTenant (which now
 * reports what it delivered instead of returning void); make the missing-recipient
 * and missing-URL branches explicit failures; add a `default` that fails loud on
 * any unrouted type; include the channel NAME in the warning. "Send Test" performs
 * a real email send and gained sms/push cases.
 *
 * Verified after the fix, same seven channels:
 *   unknown-type (pagerduty) -> "no sender is wired for channel type 'pagerduty'"
 *   sms-fully-config         -> "Twilio API error: 403"   (the sender is reached)
 *   sms-oncall               -> "Twilio requires accountSid, authToken, fromNumber and toNumber"
 *   push-oncall              -> "web push not initialised (VAPID keys not configured)"
 *   email-no-recipient       -> "email channel has no recipient configured"
 *   webhook-no-url           -> "webhook channel has no URL configured"
 *   slack-real               -> "Slack API error: 403"    (unchanged)
 *
 * Run:
 *   npx tsx tests/notification-channel-silent-drop.test.ts
 */
import { readFileSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";
import { sql, eq } from "drizzle-orm";
import Transport from "winston-transport";
import { logger } from "../server/logger";
import { db } from "../server/db";
import { notificationChannels, tenants } from "@shared/schema";
import { dispatchAlertNotifications } from "../server/realtimePipeline";
import { readRouteSource } from "./_route-source";
import dns from "node:dns";

// Where hooks.slack.com does not resolve (a sandbox with no DNS), the send-time
// SSRF guard fails closed before any request and the pipeline reports "Webhook
// URL is not allowed" — a reported failure, not a silent drop. Where it resolves
// (CI, a real host) the wording is the network's.
const SLACK_RESOLVES = await dns.promises.lookup("hooks.slack.com").then(() => true, () => false);

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) { if (cond) passed++; else { failed++; fails.push(msg); console.log("  ❌ " + msg); } }

const here = dirname(fileURLToPath(import.meta.url));
const read = (p: string) => readFileSync(join(here, "..", p), "utf8");
const strip = (s: string) => s.replace(/\/\*[\s\S]*?\*\//g, "").replace(/^\s*\/\/.*$/gm, "");

// ── 1. Source: every offered channel type has a sender, and nothing falls through ─
{
  const pipe = strip(read("server/realtimePipeline.ts"));
  const routes = strip(readRouteSource());
  const push = strip(read("server/webPushService.ts"));
  const ui = read("client/src/pages/notifications.tsx");

  // The UI really does offer these — this is what makes the gap reachable.
  ok(/<SelectItem value="sms">/.test(ui) && /<SelectItem value="push">/.test(ui),
    "the settings UI offers SMS and Mobile Push as channel types");

  ok(/case "sms":/.test(pipe) && /case "push":/.test(pipe),
    "dispatchAlertNotifications routes sms and push (it had no case for either)");
  ok(/sendTwilioNotification\(/.test(pipe),
    "…sms goes to the Twilio sender that already existed for the connector path");
  ok(/broadcastToTenant\(tenantId,/.test(pipe),
    "…push goes to the web-push sender that already existed");
  ok(/default: \{[\s\S]{0,400}?no sender is wired for channel type/.test(pipe),
    "an unrouted channel type fails LOUD instead of falling through the switch");
  ok(/if \(!chResult \|\| chResult\.success === false \|\| chResult\.ok === false\)/.test(pipe),
    "a null sender result counts as a failure, so a future branch cannot reintroduce a silent drop");
  ok(/email channel has no recipient configured/.test(pipe)
     && /webhook channel has no URL configured/.test(pipe),
    "a channel missing its recipient/URL is reported, not skipped in silence");

  // The push sender must report what it delivered, or "sent" is unfalsifiable.
  ok(/export interface PushBroadcastResult/.test(push)
     && /Promise<PushBroadcastResult>/.test(push),
    "broadcastToTenant returns a delivery outcome instead of void");
  ok(/no device has subscribed to push for this tenant/.test(push)
     && /web push not initialised/.test(push),
    "…naming the two ways a push channel reaches nobody");

  // "Send Test" must actually send.
  ok(!/result = \{ success: true, message: "Email test: check your configured email provider" \}/.test(routes),
    "the email 'Send Test' is no longer a hardcoded success");
  ok(/case "email": \{[\s\S]{0,900}?await sendEmailNotification\(/.test(routes),
    "…it performs a real send and reports the outcome");
  ok(/No recipient configured \(set config\.to\)/.test(routes),
    "…and fails when the channel has no recipient at all");
  ok(/case "sms": \{[\s\S]{0,600}?sendTwilioNotification\(/.test(routes)
     && /case "push": \{[\s\S]{0,600}?broadcastToTenant\(/.test(routes),
    "'Send Test' exercises the same senders the alert path now uses for sms/push");
}

// ── 2. Behaviour: dispatch a real alert and check every channel leaves a trace ─
const T = "___notify_silent_drop_probe___";

// Capture what the pipeline logger actually emits.
const captured: string[] = [];
class Capture extends Transport {
  log(info: any, next: () => void) { captured.push(String(info?.message ?? "")); next(); }
}
const tap = new Capture({ level: "warn" });
logger.add(tap as any);

const CHANNELS: Array<[string, string, any]> = [
  // Offered by the UI, in the schema enum, previously unrouted.
  ["sms-oncall",         "sms",       { phoneNumber: "+15551234567" }],
  ["push-oncall",        "push",      { deviceToken: "abc123" }],
  // Fully configured SMS: proves the sender is reached, not just validated.
  ["sms-fully-config",   "sms",       { accountSid: "ACprobe0000000000000000000000000", authToken: "tok", fromNumber: "+15550000000", phoneNumber: "+15551234567" }],
  // Supported types, but unusable config — previously also silent.
  ["email-no-recipient", "email",     { from: "alerts@exsiem.local" }],
  ["webhook-no-url",     "webhook",   {}],
  // A type nothing routes: must not be mistaken for a delivered page.
  ["unknown-type",       "pagerduty", { routingKey: "abc" }],
  // The one type that already logged — must keep doing so.
  ["slack-real",         "slack",     { slackWebhook: "https://hooks.slack.com/services/T0/B0/xxxxxxxx" }],
];

async function main() {
  await db.insert(tenants).values({
    id: T, name: T, slug: T, contactEmail: "probe@notify.test",
  } as any).onConflictDoNothing();
  await db.execute(sql`DELETE FROM notification_channels WHERE tenant_id = ${T}`);
  for (const [name, type, config] of CHANNELS) {
    await db.insert(notificationChannels).values({ name, type, config, isEnabled: true, tenantId: T } as any);
  }

  captured.length = 0;
  await dispatchAlertNotifications({
    id: "probe-alert-1",
    title: "Ransomware encryption behaviour on FS01",
    description: "Mass file rename by svchost.exe",
    severity: "critical",
    category: "malware",
  }, T);
  await new Promise((r) => setTimeout(r, 4000));

  const traceFor = (name: string) => captured.filter((l) => l.includes(`"${name}"`));

  for (const [name, type] of CHANNELS) {
    const lines = traceFor(name);
    ok(lines.length > 0,
      `channel "${name}" (${type}) leaves a trace — it delivered nothing and said nothing before the fix`);
    ok(lines.every((l) => l.includes(`(${type})`)),
      `…the trace names the channel type (${type})`);
  }

  // The specific outcomes, so a future change that logs something vague still fails.
  ok(traceFor("unknown-type").some((l) => /no sender is wired for channel type 'pagerduty'/.test(l)),
    "an unrouted type says exactly that, rather than passing as delivered");
  ok(traceFor("sms-oncall").some((l) => /Twilio requires accountSid, authToken, fromNumber and toNumber/.test(l)),
    "an SMS channel with only a phone number reports its missing credentials");
  ok(traceFor("sms-fully-config").some((l) => /Twilio API error|fetch|ENOTFOUND|timeout|blocked|refused|proxy/i.test(l)),
    "a fully-configured SMS channel reaches the Twilio sender — the request is actually attempted");
  ok(traceFor("push-oncall").some((l) => /web push not initialised|no device has subscribed/.test(l)),
    "a push channel reaching no device says which of the two reasons applies");
  ok(traceFor("email-no-recipient").some((l) => /no recipient configured/i.test(l)),
    "an email channel with no recipient is reported");
  ok(traceFor("webhook-no-url").some((l) => /no URL configured/i.test(l)),
    "a webhook channel with no URL is reported");
  // With no egress (a sandbox proxy refusing CONNECT) the send still reaches the
  // sender and reports the refusal; either wording proves the attempt was made.
  ok(traceFor("slack-real").some((l) => (SLACK_RESOLVES ? /Slack API error|refused|proxy|ENOTFOUND|timeout/i : /Slack API error|refused|proxy|ENOTFOUND|timeout|not allowed/i).test(l)),
    SLACK_RESOLVES ? "the pre-existing Slack failure reporting is unchanged" : "the pre-existing Slack failure reporting is unchanged (no DNS here: the SSRF guard's refusal is the reported failure)");

  // A disabled channel must still be skipped entirely — the fix must not turn
  // "Enabled: off" into a noisy failure.
  await db.execute(sql`UPDATE notification_channels SET is_enabled = false WHERE tenant_id = ${T}`);
  captured.length = 0;
  await dispatchAlertNotifications({ id: "probe-alert-2", title: "t", severity: "critical" }, T);
  await new Promise((r) => setTimeout(r, 1500));
  ok(CHANNELS.every(([name]) => traceFor(name).length === 0),
    "a DISABLED channel is still skipped silently — the fix does not warn about channels the operator turned off");

  await db.execute(sql`DELETE FROM notification_channels WHERE tenant_id = ${T}`);
  await db.delete(tenants).where(eq(tenants.id, T));

  console.log(`\n${passed} passed, ${failed} failed`);
  if (failed > 0) { console.log("FAILURES:\n - " + fails.join("\n - ")); process.exit(1); }
  console.log("ALL PASS");
  process.exit(0);
}

main().catch((e) => { console.error(e); process.exit(1); });
