import { cycleWatch, LONG_CYCLE_LIMIT_MS } from "./cycleWatch";
import { createChildLogger } from "./logger";
import { wsManager } from "./websocket";
const alog = createChildLogger("artifact-lifecycle");
/**
 * ExSIEM Artifact Correlation & Lifecycle Engine v0.1.0
 *
 * Three jobs that run on a schedule:
 *
 * 1. RELEVANCE DECAY (every hour)
 *    Fresh artifacts start at relevance=100. After 24h they begin decaying.
 *    - Days 0-1:   100 (full relevance — active threat)
 *    - Days 1-7:   90-70 (still hot, analyst should investigate)
 *    - Days 7-30:  70-40 (cooling, lower priority)
 *    - Days 30-90: 40-15 (cold, historical context only)
 *    - Days 90-365: 15-1 (frozen, retained for compliance)
 *    - Day 365+:   auto-deleted (max retention)
 *
 * 2. CROSS-CASE CORRELATION (every 5 minutes)
 *    When a new artifact is created, check if the same value (IP, domain,
 *    hash, email) appears in OTHER offenses. If so:
 *    - Link the offenses as "related" via relatedOffenses[]
 *    - Bump both artifacts' relevance (recurrence = more dangerous)
 *    - Update linkedOffenseCount on all matching artifacts
 *    - Add an activity note to each offense about the connection
 *
 * 3. ARTIFACT RETENTION (every hour, in retention engine)
 *    - Set expiresAt = createdAt + retentionDays on artifacts that lack it
 *    - Delete artifacts past expiresAt
 */

import { db } from "./db";
import {
  offenseArtifacts, offenses, offenseActivities,
} from "@shared/schema";
import { eq, and, desc, sql, lt, isNull, ne, inArray } from "drizzle-orm";
import { purgeableTenantIds } from "./retentionEngine";

// ── Relevance Decay Curve ────────────────────────────────────────────────────

function calculateRelevance(createdAt: Date, lastSeen: Date, isMalicious: boolean, linkedCount: number): number {
  const ageMs = Date.now() - createdAt.getTime();
  const ageDays = ageMs / (24 * 60 * 60 * 1000);
  const freshnessMs = Date.now() - lastSeen.getTime();
  const freshnessDays = freshnessMs / (24 * 60 * 60 * 1000);

  // Use the more recent of "last seen" vs "age" for decay
  const effectiveDays = Math.min(ageDays, freshnessDays);

  let score: number;

  if (effectiveDays <= 1) {
    score = 100;                                           // Day 0-1: full relevance
  } else if (effectiveDays <= 7) {
    score = 100 - ((effectiveDays - 1) / 6) * 30;         // Days 1-7: 100 → 70
  } else if (effectiveDays <= 30) {
    score = 70 - ((effectiveDays - 7) / 23) * 30;         // Days 7-30: 70 → 40
  } else if (effectiveDays <= 90) {
    score = 40 - ((effectiveDays - 30) / 60) * 25;        // Days 30-90: 40 → 15
  } else if (effectiveDays <= 365) {
    score = 15 - ((effectiveDays - 90) / 275) * 14;       // Days 90-365: 15 → 1
  } else {
    score = 0;                                             // Past 365 days: expired
  }

  // Malicious artifacts decay slower (stay relevant longer)
  if (isMalicious) score = Math.min(100, score * 1.3);

  // Cross-case artifacts get a boost (seen in multiple offenses = more relevant)
  if (linkedCount > 1) score = Math.min(100, score + Math.log2(linkedCount) * 5);

  return Math.max(0, Math.round(score * 10) / 10);
}

// ── Job 1: Relevance Decay ───────────────────────────────────────────────────

async function updateRelevanceScores(): Promise<number> {
  try {
    // Single bulk UPDATE: recalculate relevance in SQL for all stale artifacts.
    // Mirrors calculateRelevance() — days are derived from GREATEST(created_at, last_seen).
    const result = await db.execute(sql`
      UPDATE offense_artifacts
      SET
        relevance_score = GREATEST(0, ROUND(CAST(
          LEAST(100,
            CASE
              WHEN d <= 1   THEN 100.0
              WHEN d <= 7   THEN 100.0 - (d - 1.0) / 6.0 * 30.0
              WHEN d <= 30  THEN 70.0  - (d - 7.0) / 23.0 * 30.0
              WHEN d <= 90  THEN 40.0  - (d - 30.0) / 60.0 * 25.0
              WHEN d <= 365 THEN 15.0  - (d - 90.0) / 275.0 * 14.0
              ELSE 0.0
            END
            * CASE WHEN is_malicious THEN 1.3 ELSE 1.0 END
            + CASE WHEN linked_offense_count > 1
                   THEN LOG(2, linked_offense_count::numeric) * 5.0
                   ELSE 0.0
              END
          ) AS numeric) * 10) / 10),
        last_relevance_update = NOW()
      FROM (
        SELECT id,
               EXTRACT(EPOCH FROM (NOW() - GREATEST(
                 COALESCE(last_seen, created_at, NOW()),
                 COALESCE(created_at, NOW())
               ))) / 86400.0 AS d
        FROM offense_artifacts
        WHERE last_relevance_update < NOW() - INTERVAL '1 hour'
           OR last_relevance_update IS NULL
        LIMIT 5000
      ) sub
      WHERE offense_artifacts.id = sub.id
    `);
    return Number((result as any).rowCount ?? 0);
  } catch (err: any) {
    const cause = (err as any)?.cause?.message ?? '';
    alog.error(` Relevance update error: ${err?.message ?? String(err)}${cause ? ` | cause: ${cause}` : ''}`, { stack: err?.stack });
    return 0;
  }
}

// ── Job 2: Cross-Case Correlation ────────────────────────────────────────────

// Runtime schema upkeep: both the GROUP BY (value, artifact_type, tenant_id)
// discovery query and the per-value UPDATE loop below scan offense_artifacts
// with no supporting index — every 5-min correlation pass was a sequential
// scan (N+1 of them for the UPDATEs) over a hot table. Idempotent,
// once-per-process ensure matching the pattern used by
// storageTieringEngine.ensureLogObjectReferencesUncompressedColumn; new
// installs get the index here too since it lives outside drizzle-kit push.
let _artifactValueIndexEnsured = false;
async function ensureArtifactValueIndex(): Promise<void> {
  if (_artifactValueIndexEnsured) return;
  try {
    await db.execute(sql`
      CREATE INDEX IF NOT EXISTS idx_offense_artifacts_tenant_type_value
      ON offense_artifacts (tenant_id, artifact_type, value)
    `);
    _artifactValueIndexEnsured = true;
  } catch (err: any) {
    // Not fatal — correlation still works without the index, just slower.
    alog.warn(`Could not ensure offense_artifacts index: ${err?.message ?? String(err)}`);
  }
}

async function correlateArtifactsAcrossCases(): Promise<{ correlated: number; offensesLinked: number }> {
  let correlated = 0;
  let offensesLinked = 0;

  try {
    await ensureArtifactValueIndex();
    // Find artifact values that appear in multiple offenses
    const sharedArtifacts = await db.execute(sql`
      SELECT value, artifact_type, tenant_id, 
             count(DISTINCT offense_id) as offense_count,
             array_agg(DISTINCT offense_id) as offense_ids
      FROM offense_artifacts
      WHERE offense_id IS NOT NULL
      GROUP BY value, artifact_type, tenant_id
      HAVING count(DISTINCT offense_id) > 1
         AND count(DISTINCT offense_id) <> max(coalesce(linked_offense_count, 0))
      LIMIT 200
    `);

    const rows = (sharedArtifacts as any).rows || sharedArtifacts || [];

    // Batch pre-fetch all involved offense IDs in one query (N SELECT → 1)
    const validRows = rows.filter((row: any) => row.tenant_id && (row.offense_ids || []).length >= 2);
    const allOffenseIds: string[] = [...new Set<string>(validRows.flatMap((row: any) => (row.offense_ids as string[]) ?? []))];
    const offenseMap = new Map<string, any>();
    if (allOffenseIds.length > 0) {
      const offenseRows = await db.select().from(offenses).where(inArray(offenses.id, allOffenseIds));
      for (const o of offenseRows) offenseMap.set(o.id, o);
    }

    const activityRows: any[] = [];

    for (const row of validRows) {
      const offenseIds: string[] = row.offense_ids || [];

      // Update linkedOffenseCount on all artifacts with this value.
      // Do NOT bump last_seen here: this correlation job runs every ~5 min and
      // would otherwise reset last_seen = NOW() for every cross-case artifact on
      // each pass, pinning its age at ~0 so the relevance-decay curve never
      // decays (relevance stuck at 100 forever, and the cleanup path unreachable).
      // Recurrence is already rewarded by the linked_offense_count boost in the
      // relevance score; last_seen must reflect genuine last observation only.
      await db.execute(sql`
        UPDATE offense_artifacts
        SET linked_offense_count = ${offenseIds.length}
        WHERE value = ${row.value}
          AND artifact_type = ${row.artifact_type}
          AND tenant_id = ${row.tenant_id}
          AND tenant_id IS NOT NULL
      `);

      correlated++;

      // Build related offense links in-memory, then batch-update (was N+1: one per offense)
      const pendingUpdates: Array<{ id: string; related: string[]; tenantId: string }> = [];
      for (const offenseId of offenseIds) {
        const otherIds = offenseIds.filter(id => id !== offenseId);
        const offense = offenseMap.get(offenseId);
        if (!offense) continue;

        const currentRelated = new Set(offense.relatedOffenses || []);
        let newLinks = false;
        for (const otherId of otherIds) {
          if (!currentRelated.has(otherId)) { currentRelated.add(otherId); newLinks = true; }
        }

        if (newLinks) {
          pendingUpdates.push({ id: offenseId, related: Array.from(currentRelated) as string[], tenantId: offense.tenantId || row.tenant_id || "" });

          // Collect activity for batch insert
          activityRows.push({
            offenseId,
            activityType: "comment_added",
            description: `Cross-case correlation: artifact ${row.artifact_type} "${row.value}" also found in ${otherIds.length} other offense(s). Offenses linked automatically.`,
            metadata: {
              artifactType: row.artifact_type,
              artifactValue: row.value,
              linkedOffenses: otherIds,
              correlationSource: "artifact_lifecycle_engine",
            },
          });
        }
      }

      // Parallel batch update all affected offenses
      await Promise.all(pendingUpdates.map(({ id, related, tenantId }) => {
        wsManager.notifyOffenseUpdated(tenantId, {
          id,
          relatedOffenses: related,
          event: "cross_case_correlation",
          artifactValue: row.value,
          artifactType: row.artifact_type,
        });
        offensesLinked++;
        return db.update(offenses).set({
          relatedOffenses: related,
          lastUpdated: new Date(),
        }).where(eq(offenses.id, id));
      }));
    }

    // Batch insert all activity notes (N inserts → 1)
    if (activityRows.length > 0) {
      await db.insert(offenseActivities).values(activityRows as any).onConflictDoNothing();
    }
  } catch (err: any) {
    const _cause = (err as any)?.cause?.message ?? '';
    alog.error(` Cross-case correlation error: ${err?.message ?? String(err)}${_cause ? ` | cause: ${_cause}` : ''}`, { stack: err?.stack });
  }

  return { correlated, offensesLinked };
}

// ── Job 3: Artifact Retention & Cleanup ──────────────────────────────────────

// Batch size per DELETE, and a per-cycle ceiling so one run can't hold locks on
// offense_artifacts indefinitely. The loop DRAINS: a single 1000-row batch per
// hour could never keep up with the 60s stitching cycle that creates one artifact
// row per distinct IOC per offense, so the expiry queue grew monotonically and
// the configured retention window was never actually enforced.
const ARTIFACT_PURGE_BATCH = 1000;
const ARTIFACT_PURGE_MAX_BATCHES = 50; // ≤ 50k rows per path per cycle

async function enforceArtifactRetention(): Promise<{ expired: number; expiresSet: number; skippedTenants: number }> {
  let expired = 0;
  let expiresSet = 0;
  let skippedTenants = 0;

  try {
    // Destructive purge is opt-in per tenant and always yields to a legal hold.
    // offense_artifacts are forensic EVIDENCE (attacker IPs, domains, URLs, file
    // hashes, email addresses attached to an offense), and this job used to
    // delete them with no tenant lookup whatsoever — so a tenant under
    // litigation hold had retentionEngine log "purge SKIPPED — legal-hold
    // active" and storageTieringEngine log "frozen purge SKIPPED" while this job
    // destroyed that same tenant's evidence in the same hour, hourly, for the
    // life of the hold. One shared gate now decides for every engine.
    const allowedTenants = await purgeableTenantIds();
    const totalTenants = (await db.select({ id: offenseArtifacts.tenantId })
      .from(offenseArtifacts).groupBy(offenseArtifacts.tenantId)).length;
    skippedTenants = Math.max(0, totalTenants - allowedTenants.length);

    // expires_at is a derived retention DATE, not a deletion — stamping it is
    // non-destructive and stays unconditional so the column is populated for
    // every tenant (the UI and the purge both read it). Only the DELETEs below
    // are gated.
    const setResult = await db.execute(sql`
      UPDATE offense_artifacts
      SET expires_at = created_at + (COALESCE(retention_days, 365) || ' days')::interval
      WHERE expires_at IS NULL
    `);
    expiresSet = (setResult as any).rowCount || 0;

    if (allowedTenants.length === 0) {
      if (skippedTenants > 0) {
        alog.info(`Artifact retention purge SKIPPED for all ${skippedTenants} tenant(s) — auto-delete not enabled, or legal-hold/WORM active`);
      }
      return { expired, expiresSet, skippedTenants };
    }

    // A JS array cannot be bound to `= ANY($1)` through drizzle's sql template
    // (the parameter arrives untyped and the comparison errors), so the eligible
    // tenant set travels as ONE json parameter and is expanded server-side. Still
    // fully parameterised — no identifier is ever interpolated into the text.
    const tenantIn = (col: string) => sql`${sql.raw(col)} IN (SELECT value FROM json_array_elements_text(${JSON.stringify(allowedTenants)}::json))`;

    // Offences that actually lost an artifact, so the artifact_count refresh can
    // be scoped to them. The old code re-derived artifact_count for EVERY offense
    // with artifact_count > 0 across ALL tenants, one correlated subquery per
    // row, every hour anything expired — a recurring full-table rewrite of a hot
    // table that runs concurrently with the 60s stitching cycle's INSERT/UPDATE
    // traffic and retentionEngine's batched offense DELETEs.
    const touchedOffenses = new Set<string>();

    const drain = async (label: string, build: () => any) => {
      for (let i = 0; i < ARTIFACT_PURGE_MAX_BATCHES; i++) {
        const res: any = await db.execute(build());
        const rows: any[] = res.rows ?? res ?? [];
        for (const r of rows) if (r?.offense_id) touchedOffenses.add(String(r.offense_id));
        const n = rows.length;
        expired += n;
        if (n < ARTIFACT_PURGE_BATCH) return;
        if (i === ARTIFACT_PURGE_MAX_BATCHES - 1) {
          alog.warn(`Artifact retention (${label}): hit the ${ARTIFACT_PURGE_MAX_BATCHES}-batch per-cycle ceiling (${ARTIFACT_PURGE_MAX_BATCHES * ARTIFACT_PURGE_BATCH} rows) — backlog remains, continuing next cycle`);
        }
      }
    };

    // Path 1 — genuinely expired artifacts, for purge-eligible tenants only.
    await drain("expired", () => sql`
      DELETE FROM offense_artifacts
      WHERE id IN (
        SELECT id FROM offense_artifacts
        WHERE expires_at IS NOT NULL AND expires_at < NOW()
          AND ${tenantIn("tenant_id")}
        LIMIT ${ARTIFACT_PURGE_BATCH}
      )
      RETURNING offense_id
    `);

    // Path 2 — stale zero-relevance artifacts, but ONLY once genuinely expired.
    // relevance_score is a prioritization/decay signal, not the retention
    // authority, and the decay curve hard-caps at 365 days (ELSE 0), so EVERY
    // single-offense artifact past a year reads relevance 0 regardless of its
    // configured retention. Without the expiry guard this deleted artifacts with
    // a long retention (e.g. a 730-day evidence item) ~330 days before
    // expires_at — silent evidence loss. Gate on expires_at so this can never
    // remove an unexpired artifact (Path 1 is the real retention delete; this
    // stays a safe subset of it).
    await drain("zero-relevance", () => sql`
      DELETE FROM offense_artifacts
      WHERE id IN (
        SELECT id FROM offense_artifacts
        WHERE relevance_score <= 0
          AND created_at < NOW() - INTERVAL '365 days'
          AND expires_at IS NOT NULL
          AND expires_at < NOW()
          AND ${tenantIn("tenant_id")}
        LIMIT ${ARTIFACT_PURGE_BATCH}
      )
      RETURNING offense_id
    `);

    // Refresh artifact_count on exactly the offenses that lost an artifact.
    if (touchedOffenses.size > 0) {
      const ids = [...touchedOffenses];
      for (let i = 0; i < ids.length; i += 500) {
        const chunk = ids.slice(i, i + 500);
        await db.execute(sql`
          UPDATE offenses o SET artifact_count = (
            SELECT count(*) FROM offense_artifacts a WHERE a.offense_id = o.id
          )
          WHERE o.id IN (SELECT value FROM json_array_elements_text(${JSON.stringify(chunk)}::json))
        `);
      }
    }

    if (skippedTenants > 0) {
      alog.info(`Artifact retention purge SKIPPED for ${skippedTenants} tenant(s) — auto-delete not enabled, or legal-hold/WORM active`);
    }
  } catch (err: any) {
    const _cause2 = (err as any)?.cause?.message ?? '';
    alog.error(` Retention error: ${err?.message ?? String(err)}${_cause2 ? ` | cause: ${_cause2}` : ''}`, { stack: err?.stack });
  }

  return { expired, expiresSet, skippedTenants };
}

/** Test-only entry point for the retention job (behavioural coverage of the
 *  legal-hold / auto-delete gate against a real database). */
export const _enforceArtifactRetentionForTest = enforceArtifactRetention;

// ── Combined Cycle ───────────────────────────────────────────────────────────

async function runArtifactLifecycle(): Promise<void> {
  try {
    const relevanceUpdated = await updateRelevanceScores();
    const { correlated, offensesLinked } = await correlateArtifactsAcrossCases();
    const { expired, expiresSet } = await enforceArtifactRetention();

    if (relevanceUpdated + correlated + expired > 0) {
      alog.info(
        `[ArtifactLifecycle] relevance: ${relevanceUpdated}, cross-case: ${correlated} artifacts/${offensesLinked} offenses linked, retention: ${expired} expired, ${expiresSet} expiry dates set`
      );
    }
  } catch (err: any) {
    const _cause3 = (err as any)?.cause?.message ?? '';
    alog.error(` Cycle error: ${err?.message ?? String(err)}${_cause3 ? ` | cause: ${_cause3}` : ''}`, { stack: err?.stack });
  }
}

// ── Periodic Runners ─────────────────────────────────────────────────────────

let correlationTimer: NodeJS.Timeout | null = null;
let lifecycleTimer: NodeJS.Timeout | null = null;

// Reentrancy guard for the 5-min correlation timer (same pattern as
// alertStitchingEngine): a correlation pass issues one UPDATE per shared
// artifact value plus offense/activity writes, so on a busy install it can
// exceed the 5-min interval. Without this, setInterval fired a second
// concurrent run over the same GROUP BY result — duplicate offense links and
// doubled DB load. Skip a tick if the prior one is still in flight.
let correlationRunning = false;
/** Notices this job if a run never finishes, and lets the next tick run it (server/cycleWatch.ts). */
const _watch_cross_case_correlation = cycleWatch("cross-case-correlation", { limitMs: LONG_CYCLE_LIMIT_MS });
function runCorrelationTick(): void {
  if (_watch_cross_case_correlation.busy(correlationRunning)) {
    alog.info("Cross-case correlation still running — skipping this 5-min tick");
    return;
  }
  correlationRunning = true;
  correlateArtifactsAcrossCases()
    .catch((e: any) => alog.debug(`Background task failed: ${e?.message ?? String(e)}`))
    .finally(() => { correlationRunning = false; });
}

export function startArtifactLifecycle(): void {
  // Double-start guard: a second call would orphan the prior intervals —
  // stopArtifactLifecycle can only clear the most-recent handles.
  if (correlationTimer || lifecycleTimer) return;
  // Cross-case correlation: every 5 minutes
  const CORRELATION_INTERVAL = 5 * 60 * 1000;
  setTimeout(runCorrelationTick, 45_000).unref();
  correlationTimer = setInterval(runCorrelationTick, CORRELATION_INTERVAL);
  correlationTimer.unref();

  // Relevance decay + retention: every hour
  const LIFECYCLE_INTERVAL = 60 * 60 * 1000;
  setTimeout(runArtifactLifecycle, 3 * 60 * 1000).unref();
  lifecycleTimer = setInterval(runArtifactLifecycle, LIFECYCLE_INTERVAL);
  lifecycleTimer.unref();

  alog.info(" Engine started — correlation (5min), decay + retention (hourly), max retention 1 year");
}

export function stopArtifactLifecycle(): void {
  if (correlationTimer) { clearInterval(correlationTimer); correlationTimer = null; }
  if (lifecycleTimer) { clearInterval(lifecycleTimer); lifecycleTimer = null; }
}

// ── API Helpers ──────────────────────────────────────────────────────────────

export async function getRelatedOffensesForArtifact(value: string, tenantId: string): Promise<any[]> {
  const artifacts = await db.select({
    offenseId: offenseArtifacts.offenseId,
    artifactType: offenseArtifacts.artifactType,
    confidence: offenseArtifacts.confidence,
    relevanceScore: offenseArtifacts.relevanceScore,
    firstSeen: offenseArtifacts.firstSeen,
    lastSeen: offenseArtifacts.lastSeen,
  }).from(offenseArtifacts)
    .where(and(
      eq(offenseArtifacts.value, value),
      eq(offenseArtifacts.tenantId, tenantId),
    ))
    .orderBy(desc(offenseArtifacts.lastSeen))
    .limit(100);

  const offenseIds = artifacts
    .map((a: { offenseId: string | null }) => a.offenseId)
    .filter((id: string | null): id is string => !!id);
  if (offenseIds.length === 0) return [];

  const offenseRows = await db.select({
    id: offenses.id,
    title: offenses.title,
    severity: offenses.severity,
    status: offenses.status,
    riskScore: offenses.riskScore,
  }).from(offenses).where(inArray(offenses.id, offenseIds));

  const offenseMap = new Map(offenseRows.map((o: { id: string; title: string | null; severity: string | null; status: string | null; riskScore: number | null }) => [o.id, o]));
  const results = [];
  for (const a of artifacts) {
    if (!a.offenseId) continue;
    const offense = offenseMap.get(a.offenseId);
    if (offense) results.push({ offense, artifact: a });
  }

  return results;
}

export { calculateRelevance, correlateArtifactsAcrossCases, updateRelevanceScores, enforceArtifactRetention };
