import webPush from "web-push";
import { db } from "./db";
import { sql } from "drizzle-orm";
import { createChildLogger } from "./logger";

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
    pushLog.warn("VAPID keys not set — generated ephemeral keys (lost on restart). Set VAPID_PUBLIC_KEY/VAPID_PRIVATE_KEY in .env to persist.", {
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

export async function broadcastToTenant(tenantId: string, payload: PushPayload): Promise<void> {
  if (!initialized) return;

  let subscriptions: StoredSubscription[] = [];
  try {
    const rows = await db.execute(sql`
      SELECT endpoint, p256dh, auth FROM push_subscriptions
      WHERE tenant_id = ${tenantId}
    `);
    subscriptions = rows.rows as StoredSubscription[];
  } catch {
    return;
  }

  if (subscriptions.length === 0) return;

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

  await Promise.allSettled(
    subscriptions.map(async (sub) => {
      try {
        await webPush.sendNotification(
          { endpoint: sub.endpoint, keys: { p256dh: sub.p256dh, auth: sub.auth } },
          notification,
          { TTL: 86400 }
        );
      } catch (err: any) {
        if (err?.statusCode === 410 || err?.statusCode === 404) {
          stale.push(sub.endpoint);
        } else {
          pushLog.warn(`Push send failed for ${sub.endpoint.slice(0, 40)}: ${err?.message ?? String(err)}`);
        }
      }
    })
  );

  if (stale.length > 0) {
    try {
      await db.execute(sql`
        DELETE FROM push_subscriptions
        WHERE endpoint IN (${sql.join(stale.map((e: string) => sql`${e}`), sql`, `)})
      `);
    } catch { /* non-fatal */ }
  }
}
