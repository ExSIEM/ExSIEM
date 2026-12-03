import type { Express, Request, Response } from "express";
import { db } from "./db";
import { sql } from "drizzle-orm";
import { isAuthenticated } from "./auth";
import { enforceTenantIsolation, requestTenantId } from "./security";
import { getVapidPublicKey } from "./webPushService";
import { isPublicFetchUrlSafe } from "./lib/ssrfGuard";
import { requireInteractiveSession } from "./middleware/interactiveSession";
import { createChildLogger } from "./logger";

const pushLog = createChildLogger("push-routes");

export async function initPushSchema(): Promise<void> {
  try {
    await db.execute(sql`
      CREATE TABLE IF NOT EXISTS push_subscriptions (
        id TEXT PRIMARY KEY DEFAULT gen_random_uuid()::text,
        tenant_id TEXT NOT NULL,
        user_id TEXT NOT NULL,
        endpoint TEXT NOT NULL UNIQUE,
        p256dh TEXT NOT NULL,
        auth TEXT NOT NULL,
        user_agent TEXT,
        created_at TIMESTAMPTZ DEFAULT NOW()
      )
    `);
    await db.execute(sql`
      CREATE INDEX IF NOT EXISTS idx_push_subs_tenant ON push_subscriptions(tenant_id)
    `);
  } catch (err: any) {
    pushLog.warn(`push_subscriptions schema init skipped: ${err?.message ?? String(err)}`, { stack: err?.stack });
  }
}

export function registerPushRoutes(app: Express): void {
  // No auth — client needs this before subscribing
  app.get("/api/push/vapid-public-key", (_req: Request, res: Response) => {
    const key = getVapidPublicKey();
    res.json({ publicKey: key });
  });

  const MAX_PUSH_SUBSCRIPTIONS_PER_USER = 10;
  // A push subscription is a BROWSER's endpoint and keys (PushManager.subscribe
  // in the Mobile App page), and every high/critical offense in the tenant is
  // then pushed to it. Registered with an API key, it was a standing feed of the
  // tenant's offense titles to an endpoint the key holder chose — reachable by
  // any key holding a write scope (an ingest key's write:logs passed the floor,
  // /api/push being unmapped) and needing no read:offenses at all.
  app.post("/api/push/subscribe", isAuthenticated, requireInteractiveSession("Push notifications are subscribed from a signed-in browser, not with an API key."), enforceTenantIsolation, async (req: any, res: Response) => {
    try {
      const { endpoint, keys } = req.body;
      if (!endpoint || !keys?.p256dh || !keys?.auth) {
        return res.status(400).json({ message: "Invalid subscription object" });
      }
      // The endpoint is later POSTed to by the push service — validate it is a
      // public URL so a user can't register an internal/metadata address (SSRF).
      if (!(await isPublicFetchUrlSafe(endpoint))) {
        return res.status(400).json({ message: "Invalid push endpoint" });
      }

      const tenantId = requestTenantId(req);
      if (!tenantId) return res.status(400).json({ message: "Tenant context required" });
      const userId = req.user?.claims?.sub;

      // Scope the conflict update to the row's existing owner. Endpoints are
      // UNIQUE, so without the WHERE any authenticated user who submits an
      // endpoint that already exists would silently reassign that row's
      // tenant_id/user_id to themselves — hijacking another user's push
      // subscription (the victim stops receiving their own alerts and instead
      // gets the attacker's tenant's broadcasts). Only the original owner may
      // update their own subscription row.
      await db.execute(sql`
        INSERT INTO push_subscriptions (tenant_id, user_id, endpoint, p256dh, auth, user_agent)
        VALUES (${tenantId}, ${userId}, ${endpoint}, ${keys.p256dh}, ${keys.auth}, ${req.headers["user-agent"] || null})
        ON CONFLICT (endpoint) DO UPDATE SET
          tenant_id = EXCLUDED.tenant_id,
          user_id = EXCLUDED.user_id,
          p256dh = EXCLUDED.p256dh,
          auth = EXCLUDED.auth,
          user_agent = EXCLUDED.user_agent
        WHERE push_subscriptions.user_id = EXCLUDED.user_id
      `);

      // A user keeps at most MAX_PUSH_SUBSCRIPTIONS_PER_USER endpoints (oldest
      // dropped): every distinct endpoint was a new row, and every high/critical
      // offense then made the SIEM open one outbound connection per row.
      await db.execute(sql`
        DELETE FROM push_subscriptions WHERE user_id = ${userId} AND id IN (
          SELECT id FROM push_subscriptions WHERE user_id = ${userId}
          ORDER BY created_at DESC OFFSET ${MAX_PUSH_SUBSCRIPTIONS_PER_USER}
        )`);

      res.json({ subscribed: true });
    } catch (err: any) {
      pushLog.error(`POST /api/push/subscribe failed: ${err?.message ?? String(err)}`, { stack: err?.stack });
      res.status(500).json({ message: "Failed to save subscription" });
    }
  });

  app.delete("/api/push/unsubscribe", isAuthenticated, async (req: any, res: Response) => {
    try {
      const { endpoint } = req.body;
      if (!endpoint) return res.status(400).json({ message: "endpoint required" });

      const userId = req.user?.claims?.sub;
      await db.execute(sql`
        DELETE FROM push_subscriptions
        WHERE endpoint = ${endpoint} AND user_id = ${userId}
      `);
      res.json({ unsubscribed: true });
    } catch (err: any) {
      pushLog.error(`DELETE /api/push/unsubscribe failed: ${err?.message ?? String(err)}`, { stack: err?.stack });
      res.status(500).json({ message: "Failed to remove subscription" });
    }
  });

  // What the server holds for this user, and the key it signs with, so the
  // Mobile App can judge the subscription the browser holds (shared/
  // pushSubscriptionState.ts): bound to another key, or no longer on this list,
  // it is stale and the page says so instead of "enabled". The endpoints are the
  // user's own rows, nothing another user could learn from.
  app.get("/api/push/status", isAuthenticated, async (req: any, res: Response) => {
    const publicKey = getVapidPublicKey();
    try {
      const userId = req.user?.claims?.sub;
      const rows = await db.execute(sql`
        SELECT endpoint FROM push_subscriptions WHERE user_id = ${userId}
      `);
      const endpoints = rows.rows.map((r: any) => String(r.endpoint));
      res.json({ subscribed: endpoints.length > 0, count: endpoints.length, endpoints, publicKey });
    } catch {
      // Unknown, not empty: an empty list would read as "the server dropped
      // this device" and send the phone through Re-enable for a database hiccup.
      res.json({ subscribed: false, count: 0, endpoints: null, publicKey });
    }
  });
}
