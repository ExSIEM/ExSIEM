import webPush from "web-push";
import { db } from "./db";
import { sql } from "drizzle-orm";
import { createChildLogger } from "./logger";
import { guardedHttpsAgent, isPublicFetchUrlSafe } from "./lib/ssrfGuard";
import { apnsConfig, sendApns } from "./apnsSender";

const pushLog = createChildLogger("web-push");

interface PushPayload {
  title: string;
  body: string;
  url?: string;
  icon?: string;
  badge?: string;
  severity?: string;
  alertId?: string;
}

let initialized = false;
// The public key actually paired with the private key web-push signs with. Must
// be returned to clients as applicationServerKey — reading VAPID_PUBLIC_KEY
// directly returned "" in the ephemeral-key case, so subscriptions were created
// with a key that didn't match the server's signing key and every push was
// rejected as VapidPkHashMismatch.
let vapidPublicKey = "";

export function initWebPush(): void {
  const pub = process.env.VAPID_PUBLIC_KEY;
  const priv = process.env.VAPID_PRIVATE_KEY;
  const email = process.env.VAPID_EMAIL || "mailto:admin@exsiem.local";

  if (!pub || !priv) {
    const keys = webPush.generateVAPIDKeys();
    // Never log the private key — a VAPID signing secret in the logs is a secret
    // leak. Emit only the public key (safe to expose) plus a notice; operators can
    // read the private key from a one-off secure channel if they need to persist it.
    pushLog.warn("VAPID keys not set — generated ephemeral keys (lost on restart): every phone that enabled offense alerts before this boot is bound to the previous key, its sends will be refused and it will be asked to re-enable. Set VAPID_PUBLIC_KEY/VAPID_PRIVATE_KEY in .env to persist (install.sh mints them).", {
      VAPID_PUBLIC_KEY: keys.publicKey,
    });
    webPush.setVapidDetails(email, keys.publicKey, keys.privateKey);
    vapidPublicKey = keys.publicKey;
  } else {
    webPush.setVapidDetails(email, pub, priv);
    vapidPublicKey = pub;
  }

  initialized = true;
  pushLog.info("Web Push initialized");
}

export function getVapidPublicKey(): string {
  return vapidPublicKey;
}

interface StoredSubscription {
  endpoint: string;
  p256dh: string;
  auth: string;
}

/**
 * Outcome of a push broadcast. Reported (rather than swallowed) because the
 * alert-delivery path now routes UI-configured "Mobile Push" channels through
 * here, and a channel that reaches nobody must leave a trace instead of looking
 * like a successful page.
 */
export interface PushBroadcastResult {
  sent: number;
  failed: number;
  reason?: string;
  /** Per delivery path, when both were tried: Web Push (the installed Mobile App) and APNs (a native iOS app). */
  channels?: { webPush: PushBroadcastResult; iosApp: IosAppResult };
}

/** A native iOS app's share of a broadcast. `skipped`: APNs is not configured, so nothing was attempted. */
export interface IosAppResult { sent: number; failed: number; skipped?: boolean; reason?: string }

/**
 * One outcome from the two paths. "Sent" is the sum; the reason, when
 * nothing was delivered, names each path that was tried — an unconfigured
 * APNs is not a failure and adds nothing.
 */
export function mergePushResults(web: PushBroadcastResult, ios: IosAppResult): PushBroadcastResult {
  const sent = web.sent + ios.sent;
  const failed = web.failed + ios.failed;
  const channels = { webPush: web, iosApp: ios };
  if (sent > 0) return { sent, failed, channels };
  const reason = ios.skipped
    ? web.reason
    : `${web.reason ?? "nothing delivered"}; iOS app: ${ios.reason ?? "nothing delivered"}`;
  return { sent, failed, reason, channels };
}

/**
 * Offense alerts to the native iOS app tokens of the tenant's users
 * (POST /api/mobile/device-register), over APNs. The same audience rule as
 * Web Push: active users who belong to the tenant or hold a grant on it.
 * A token Apple says will never work is deactivated; the app's next
 * registration reactivates it.
 */
export async function iosAppBroadcast(tenantId: string, payload: PushPayload): Promise<IosAppResult> {
  const { config, problem } = apnsConfig();
  if (!config) return { sent: 0, failed: 0, skipped: true, reason: problem ?? "native iOS push (APNs) not configured" };
  let rows: Array<{ id: string; device_token: string }>;
  try {
    const r = await db.execute(sql`
      SELECT md.id, md.device_token FROM mobile_devices md
      JOIN users u ON u.id = md.user_id
      WHERE md.platform = 'ios' AND md.is_active IS NOT FALSE
        AND u.is_active IS NOT FALSE
        AND (u.tenant_id = ${tenantId}
             OR EXISTS (SELECT 1 FROM user_tenant_grants g WHERE g.user_id = u.id AND g.tenant_id = ${tenantId}))
      LIMIT 5000
    `);
    rows = r.rows as Array<{ id: string; device_token: string }>;
  } catch (err: any) {
    return { sent: 0, failed: 0, reason: `iOS device lookup failed: ${err?.message ?? String(err)}` };
  }
  if (rows.length === 0) return { sent: 0, failed: 0, reason: "no iOS app device is registered for this tenant" };
  const result = await sendApns(rows.map((r) => ({ id: r.id, token: r.device_token })), payload, { config });
  if (result.unregistered.length > 0) {
    try {
      await db.execute(sql`
        UPDATE mobile_devices SET is_active = false
        WHERE id IN (${sql.join(result.unregistered.map((id) => sql`${id}`), sql`, `)})
      `);
    } catch { /* non-fatal: the next send reports the same tokens again */ }
  }
  if (result.failed > 0) pushLog.warn(`APNs: ${result.sent} sent, ${result.failed} failed (${JSON.stringify(result.reasons)})`);
  return { sent: result.sent, failed: result.failed, reason: result.reason };
}

/**
 * An offense or alert to every phone of the tenant: Web Push to the installed
 * Mobile App, and APNs to a native iOS app's registered tokens when the server
 * holds an Apple push key. One outcome, so a "Mobile Push" channel and "Send
 * Test" report what actually went out on either path.
 */
export async function broadcastToTenant(tenantId: string, payload: PushPayload): Promise<PushBroadcastResult> {
  const web = await webPushBroadcast(tenantId, payload);
  let ios: IosAppResult;
  try {
    ios = await iosAppBroadcast(tenantId, payload);
  } catch (err: any) {
    ios = { sent: 0, failed: 0, reason: `iOS app delivery failed: ${err?.message ?? String(err)}` };
  }
  return mergePushResults(web, ios);
}

async function webPushBroadcast(tenantId: string, payload: PushPayload): Promise<PushBroadcastResult> {
  if (!initialized) return { sent: 0, failed: 0, reason: "web push not initialised (VAPID keys not configured)" };

  let subscriptions: StoredSubscription[] = [];
  try {
    // A subscription outlived the user's access: deactivated/deleted users and
    // MSSP analysts whose grant on this tenant was revoked kept receiving the
    // tenant's offense titles. Deliver only to active users who still belong
    // to the tenant, hold a grant on it, or are superadmins.
    const rows = await db.execute(sql`
      SELECT ps.endpoint, ps.p256dh, ps.auth FROM push_subscriptions ps
      JOIN users u ON u.id = ps.user_id
      WHERE ps.tenant_id = ${tenantId}
        AND u.is_active IS NOT FALSE
        AND (u.tenant_id = ps.tenant_id OR u.role = 'superadmin'
             OR EXISTS (SELECT 1 FROM user_tenant_grants g WHERE g.user_id = u.id AND g.tenant_id = ps.tenant_id))
    `);
    subscriptions = rows.rows as StoredSubscription[];
  } catch (err: any) {
    return { sent: 0, failed: 0, reason: `subscription lookup failed: ${err?.message ?? String(err)}` };
  }

  if (subscriptions.length === 0) return { sent: 0, failed: 0, reason: "no device has subscribed to push for this tenant" };

  const notification = JSON.stringify({
    title: payload.title,
    body: payload.body,
    icon: payload.icon || "/exsiem-icon.png",
    badge: payload.badge || "/favicon.png",
    severity: payload.severity || "medium",
    alertId: payload.alertId || null,
    data: { url: payload.url || "/offenses" },
  });

  const stale: string[] = [];
  let sent = 0, failed = 0;

  // Bounded concurrency: every subscription is one DNS resolve + one HTTPS
  // POST, and Promise.allSettled over the whole set opened them all at once.
  const PUSH_CONCURRENCY = 20;
  const sendOne = async (sub: StoredSubscription) => {
      try {
        // The stored endpoint is a tenant-user-supplied URL that this server POSTs
        // to. The subscribe-time isPublicFetchUrlSafe check is a pre-flight resolve,
        // so a public name whose DNS is later rebound to an internal/metadata IP
        // would otherwise be reached here (blind SSRF). Re-validate now (fails closed
        // on unresolvable / newly-private) AND pin the socket to the guarded resolver
        // via guardedHttpsAgent so the connected IP is the checked IP at connect time
        // — matching every other outbound sender (safeFetchJson / guardedFetch).
        if (!(await isPublicFetchUrlSafe(sub.endpoint))) {
          pushLog.warn(`Push endpoint failed SSRF re-validation, skipping: ${sub.endpoint.slice(0, 60)}`);
          failed++;
          return;
        }
        await webPush.sendNotification(
          { endpoint: sub.endpoint, keys: { p256dh: sub.p256dh, auth: sub.auth } },
          notification,
          { TTL: 86400, agent: guardedHttpsAgent, timeout: 10000 }
        );
        sent++;
      } catch (err: any) {
        failed++;
        if (err?.statusCode === 410 || err?.statusCode === 404) {
          stale.push(sub.endpoint);
        } else if (err?.statusCode === 401 || err?.statusCode === 403) {
          // The push service refuses this key for this subscription (Apple's
          // VapidPkHashMismatch, FCM's sender mismatch): it was created under a
          // key this server no longer signs with — the ephemeral pair of a
          // previous boot, or a rotated VAPID_PRIVATE_KEY. No retry can succeed,
          // so retire it like an expired one; the Mobile App then finds its
          // endpoint gone from /api/push/status and asks the user to re-enable.
          stale.push(sub.endpoint);
          pushLog.warn(`Push service refused the signing key for ${sub.endpoint.slice(0, 40)} (HTTP ${err.statusCode}); subscription retired — the device must re-enable alerts. Set VAPID_PUBLIC_KEY/VAPID_PRIVATE_KEY so the key survives restarts.`);
        } else {
          pushLog.warn(`Push send failed for ${sub.endpoint.slice(0, 40)}: ${err?.message ?? String(err)}`);
        }
      }
  };
  for (let i = 0; i < subscriptions.length; i += PUSH_CONCURRENCY) {
    await Promise.allSettled(subscriptions.slice(i, i + PUSH_CONCURRENCY).map(sendOne));
  }

  if (stale.length > 0) {
    try {
      await db.execute(sql`
        DELETE FROM push_subscriptions
        WHERE endpoint IN (${sql.join(stale.map((e: string) => sql`${e}`), sql`, `)})
      `);
    } catch { /* non-fatal */ }
  }

  return sent > 0
    ? { sent, failed }
    : { sent, failed, reason: `every subscription failed (${failed} endpoint(s))` };
}
