/**
 * Settling a case settles the offense it was opened for — when asked to.
 *
 * The case PATCH never touched the linked offense and the offense PATCH only
 * auto-created cases, so a case resolved as a false positive left its offense
 * open in the queue, and the analyst went to the offense page to say the
 * same thing again. The Resolve dialog now offers "also settle the linked
 * offense"; when the request carries `settleOffense: true` and the case is
 * being resolved or closed, this runs in the same request:
 *
 *   disposition false_positive → offense false_positive (terminal, like the
 *   page's own control makes it); any other disposition → resolved.
 *
 * Under the case's tenant, through the one transition rule the offense PATCH
 * uses (server/routes/offenseStatusTransition.ts), recorded in the offense's
 * own feed (server/offenseActivityLog.ts) as coming from the case. An
 * offense already closed or marked a false positive is left alone — that is
 * not an error, it is "nothing to do".
 */
import { and, eq } from "drizzle-orm";
import { db } from "./db";
import { offenses } from "@shared/schema";
import { applyOffenseStatusChange } from "./routes/offenseStatusTransition";
import { recordOffenseChanges } from "./offenseActivityLog";
import { CacheService } from "./cacheService";

export type OffenseSettlement =
  | { changed: true; from: string | null; to: "resolved" | "false_positive" }
  | { changed: false; reason: string };

/** What the offense becomes for a given case disposition. */
export function offenseStatusForDisposition(disposition: string | null | undefined): "resolved" | "false_positive" {
  return disposition === "false_positive" ? "false_positive" : "resolved";
}

export async function settleLinkedOffense(opts: {
  tenantId: string;
  offenseId: string;
  disposition: string | null | undefined;
  actorUserId: string | null;
}): Promise<OffenseSettlement> {
  const { tenantId, offenseId } = opts;
  const [offense] = await db.select().from(offenses)
    .where(and(eq(offenses.id, offenseId), eq(offenses.tenantId, tenantId))).limit(1);
  if (!offense) return { changed: false, reason: "offense not found in this tenant" };
  const target = offenseStatusForDisposition(opts.disposition);
  if (offense.status === target) return { changed: false, reason: `offense already ${target}` };
  const updateData: Record<string, any> = {};
  const refused = applyOffenseStatusChange(offense, target, updateData);
  if (refused) return { changed: false, reason: refused };
  await db.update(offenses)
    .set({ ...updateData, lastUpdated: new Date() })
    .where(and(eq(offenses.id, offenseId), eq(offenses.tenantId, tenantId)));
  await recordOffenseChanges(offenseId, opts.actorUserId, offense, updateData, "case");
  const cache = CacheService.getInstance();
  cache.delete("query", `offenses:${tenantId}`);
  cache.delete("query", `offenses:counts:${tenantId}`);
  return { changed: true, from: offense.status ?? null, to: target };
}
