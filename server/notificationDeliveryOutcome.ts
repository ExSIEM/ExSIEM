/**
 * Remember how a notification channel's last REAL delivery went.
 *
 * WHAT WAS WRONG. dispatchAlertNotifications (server/realtimePipeline.ts)
 * inspected each sender's result and, on failure, wrote one plog.warn line.
 * Nothing was persisted per channel, so the Notifications page — which shows
 * the last TEST result only — kept a green "Last test: success" on a Slack
 * webhook that had since been revoked, while every alert to it was dropped.
 *
 * WHAT IT IS NOW. Every delivery, success or failure, is written to the
 * channel's row (last_delivery_at / last_delivery_ok / last_delivery_error —
 * migrations/0036) and the list cache is busted, so the next GET shows it.
 * Best-effort: a failure to record is logged and never fails the dispatch.
 *
 * #StumpIndustriesLLC;)
 */
import { sql } from "drizzle-orm";
import { db } from "./db";
import { CacheService } from "./cacheService";
import { createChildLogger } from "./logger";

const log = createChildLogger("notification-delivery");

export interface DeliveryOutcome {
  ok: boolean;
  /** The sender's reason, kept short; null on success. */
  error: string | null;
}

/** The sender results this codebase produces: `{success}` from the senders, `{ok,status}` from safeFetchJson, or nothing. */
export function deliveryOutcomeOf(chResult: any): DeliveryOutcome {
  if (!chResult) return { ok: false, error: "sender produced no result" };
  if (chResult.success === false || chResult.ok === false) {
    const why = chResult.error ?? (chResult.status !== undefined ? `HTTP ${chResult.status}` : null) ?? "non-ok response";
    return { ok: false, error: String(why).slice(0, 500) };
  }
  return { ok: true, error: null };
}

export async function recordChannelDelivery(channelId: string, tenantId: string | null | undefined, outcome: DeliveryOutcome): Promise<void> {
  try {
    await db.execute(sql`
      UPDATE notification_channels
         SET last_delivery_at = NOW(), last_delivery_ok = ${outcome.ok}, last_delivery_error = ${outcome.error}
       WHERE id = ${channelId}`);
    // The list GET caches for 5 minutes; without this the page shows the
    // previous delivery (or none) until the cache turns over.
    if (tenantId) CacheService.getInstance().delete("query", `notif-channels:${tenantId}`);
  } catch (e: any) {
    log.warn(`could not record delivery outcome for channel ${channelId}: ${e?.message ?? String(e)}`);
  }
}
