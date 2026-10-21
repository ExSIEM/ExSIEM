import webPush from "web-push";
import { db } from "./db";
import { sql } from "drizzle-orm";
import { createChildLogger } from "./logger";
import { guardedHttpsAgent, isPublicFetchUrlSafe } from "./lib/ssrfGuard";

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
export interface PushBroadcastResult { sent: number; failed: number; reason?: string }

export async function broadcastToTenant(tenantId: string, payload: PushPayload): Promise<PushBroadcastResult> {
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
