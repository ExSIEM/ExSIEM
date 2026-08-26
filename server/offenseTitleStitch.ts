/**
 * Universal exact-title offense stitch: one issue, one open offense.
 *
 * The offense storm left a second lesson behind the rate breaker. Dedup was
 * per-engine — the correlation engine keys on its rule, BLADE and the AI batch
 * on their own (tenant, title) guards — but two automated creators had NONE
 * (SOAR create_ticket and the AI-analyst create_ticket tool: the affected
 * estate held 1,843 open `soar_playbook` offenses, overwhelmingly identical
 * titles from the same re-triggering playbook), and no creator recognized an
 * identical incident already opened by a DIFFERENT engine. An issue that keeps
 * firing therefore kept minting byte-identical offenses — each with its own
 * auto-created case — and the queue flooded with copies of one problem.
 *
 * This module is the shared find-or-create every automated creator now goes
 * through (or mirrors inline, for the two engines whose creation lives inside
 * a larger transaction): before INSERTing a new offense, absorb into the
 * open/investigating offense with the EXACT same (tenant, title) from the
 * last `windowHours` (default 24) — severity rolled UP, never down, and
 * last_updated refreshed so the incident visibly re-fired. Titles are
 * engine-prefixed ("Auto:", "SOAR:", "AI:", "BLADE:"), so an exact-title match
 * across sources is the same issue reported again, not a coincidence. The
 * existing offense already owns its auto-created case, so absorbing the
 * recurrence also stops the case flood — nothing new lands in the case queue
 * for an issue an analyst already has open.
 *
 * Serialization: one pg_advisory_xact_lock on (tenant, ":title-stitch:",
 * title) around the probe + insert, the same pattern as every other
 * find-or-create guard here. Callers that already hold the pipeline's
 * source-log / rule locks take this lock AFTER them — one global order
 * (log → rule → title), so the paths stay deadlock-free.
 *
 * The offense storm breaker still gates the INSERT branch: stitching into an
 * existing offense is never rate-limited, creating a new one always asks.
 *
 * #StumpIndustriesLLC;)
 */

import { db } from "./db";
import { sql } from "drizzle-orm";
import { offenses } from "@shared/schema";
import { offenseCreationAllowed } from "./offenseStormBreaker";
import { createChildLogger } from "./logger";

const slog = createChildLogger("title-stitch");

export const TITLE_STITCH_WINDOW_HOURS = 24;

export interface TitleStitchOutcome {
  id: string;
  /** false = absorbed into an existing open offense (nothing new created). */
  created: boolean;
}

const sevRank = (s: string): number =>
  s === "critical" ? 4 : s === "high" ? 3 : s === "medium" ? 2 : s === "low" ? 1 : 0;

/**
 * Find-or-create an offense by exact (tenant, title), serialized per key.
 *
 * `row` is the complete insert row used only when no open same-title offense
 * exists; it must carry tenantId, title, severity, status and source. Returns
 * null when creation was required but the storm breaker refused it (the
 * caller must treat that as "no offense" without failing its own operation).
 */
export async function findOrCreateOffenseByTitle(
  tenantId: string,
  title: string,
  row: Record<string, unknown>,
  opts?: { windowHours?: number; breakerSource?: string },
): Promise<TitleStitchOutcome | null> {
  const windowHours = opts?.windowHours ?? TITLE_STITCH_WINDOW_HOURS;
  const severity = String((row as any).severity ?? "medium");
  const incomingRank = sevRank(severity);
  try {
    return await db.transaction(async (tx: typeof db) => {
      await tx.execute(sql`SELECT pg_advisory_xact_lock(hashtext(${tenantId + ":title-stitch:" + title}))`);
      const existing: any = await tx.execute(sql`
        SELECT id FROM offenses
        WHERE tenant_id = ${tenantId} AND title = ${title}
          AND status IN ('open','investigating')
          AND last_updated >= NOW() - (${windowHours} * INTERVAL '1 hour')
        ORDER BY last_updated DESC
        LIMIT 1`);
      const rows = (existing.rows ?? existing ?? []) as any[];
      if (rows.length > 0) {
        const id = rows[0].id as string;
        // Roll severity UP (never down) + refresh last_updated, gated on the
        // offense still being active — a concurrent close between the SELECT
        // and here updates 0 rows, and we then create fresh rather than bury
        // the recurrence in a settled incident (same guard as the pipeline's
        // stitch branches).
        const rolled: any = await tx.execute(sql`
          UPDATE offenses SET
            severity = CASE
              WHEN (CASE severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END) >= ${incomingRank}
              THEN severity ELSE ${severity} END,
            last_updated = NOW()
          WHERE id = ${id} AND status IN ('open', 'investigating')`);
        if ((rolled?.rowCount ?? 0) > 0) return { id, created: false };
      }
      // Storm backstop: only the INSERT of a NEW offense is gated.
      if (!offenseCreationAllowed(tenantId, opts?.breakerSource ?? String((row as any).source ?? "unknown"))) return null;
      const [inserted] = await tx.insert(offenses).values(row as any).returning();
      return inserted ? { id: inserted.id as string, created: true } : null;
    });
  } catch (e: any) {
    slog.warn(`findOrCreateOffenseByTitle failed for "${title}": ${e?.message ?? String(e)}`);
    return null;
  }
}
