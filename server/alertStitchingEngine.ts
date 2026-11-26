/**
 * ExSIEM Alert Stitching & SmartScore Engine v0.1.0
 *
 * ExSIEM alert stitching features:
 *   1. Alert Stitching — groups related alerts into unified offenses
 *   2. Causality Chains — links events into attack narratives
 *   3. SmartScore — AI-driven risk prioritization (0-100)
 *   4. Auto-enrichment — MITRE ATT&CK mapping, IOC extraction
 *   5. Deduplication — fingerprint-based alert dedup
 *
 * Stitching rules:
 *   - Same source IP within time window → group
 *   - Same MITRE technique within time window → group
 *   - Same target asset within time window → group
 *   - Alerts referencing same IOC → group
 *   - Sequential MITRE tactics (recon → initial access → execution) → chain
 *
 * #StumpIndustriesLLC;)
 */

import { cycleWatch } from "./cycleWatch";
import { db } from "./db";
import {
  alerts, offenses, offenseArtifacts, offenseActivities,
  correlationRules, securityLogs, DEFAULT_TENANT_ID,
} from "@shared/schema";
import { eq, and, asc, desc, sql, gte, inArray } from "drizzle-orm";
import { createHash } from "crypto";
import { extractIOCs, MITRE_TACTICS } from "./mitreAttackLibrary";
import { wsManager } from "./websocket";
import { createChildLogger } from "./logger";
import { recordOffenseLogMappings } from "./offenseEvidence";
import { offenseCreationAllowed } from "./offenseStormBreaker";
import { titleStitchEnabled } from "./offenseTitleStitch";
import { invalidateOffenseListCache } from "./cacheService";

const log = createChildLogger("alert-stitching");

// ── Stitching Configuration ──────────────────────────────────────────────────

const STITCH_WINDOW_MS = 30 * 60 * 1000;  // 30-minute stitching window
const STITCH_CYCLE_MS = 60 * 1000;         // Run stitching every 60 seconds
const MAX_ALERTS_PER_OFFENSE = 500;        // Cap to prevent mega-offenses

// pg advisory-lock key derivation — MUST stay byte-identical to realtimePipeline's
// createOffenseFromAlert (same seed strings, same hash/slice/mod) so the two engines
// serialize on the SAME lock and never double-create an offense for one incident.
const stitchAdvisoryLock = (seed: string): number =>
  parseInt(createHash("sha256").update(seed).digest("hex").slice(0, 15), 16) % 9007199254740991;

// Ordinal severity ranking, so an offense's severity can only ever be rolled UP
// when a higher-severity alert is stitched onto it (never silently downgraded).
const SEVERITY_RANK: Record<string, number> = { critical: 4, high: 3, medium: 2, low: 1 };
const NORMALIZED_SEVERITY: Record<string, string> = {
  critical: "critical", high: "high", medium: "medium", low: "low", informational: "low",
};
const MAX_CONCURRENT_CAUSALITY = 3;        // Max parallel analyzeOffense calls

let causalityInFlight = 0;

// MITRE tactic kill chain order for causality chain detection
const TACTIC_ORDER: Record<string, number> = {
  "TA0043": 1,  // Reconnaissance
  "TA0042": 2,  // Resource Development
  "TA0001": 3,  // Initial Access
  "TA0002": 4,  // Execution
  "TA0003": 5,  // Persistence
  "TA0004": 6,  // Privilege Escalation
  "TA0005": 7,  // Defense Evasion
  "TA0006": 8,  // Credential Access
  "TA0007": 9,  // Discovery
  "TA0008": 10, // Lateral Movement
  "TA0009": 11, // Collection
  "TA0011": 12, // Command and Control
  "TA0010": 13, // Exfiltration
  "TA0040": 14, // Impact
};

// Technique ID → tactic ID, built once from the ATT&CK library. Alerts carry
// mitreTechniqueIds (there is no mitreTactics column), so tactics for scoring
// must be derived from the techniques.
const TECHNIQUE_TO_TACTIC: Record<string, string> = (() => {
  const m: Record<string, string> = {};
  for (const tactic of MITRE_TACTICS) {
    for (const tech of tactic.techniques) {
      m[tech.id] = tactic.id;
      const base = tech.id.split(".")[0];
      if (!m[base]) m[base] = tactic.id;
    }
  }
  return m;
})();

// Derive the tactic IDs represented by an alert's mitreTechniqueIds
function tacticsForAlert(alert: { mitreTechniqueIds?: string[] | null }): string[] {
  const out = new Set<string>();
  for (const t of alert.mitreTechniqueIds || []) {
    const id = String(t);
    const tacticId = TECHNIQUE_TO_TACTIC[id] || TECHNIQUE_TO_TACTIC[id.split(".")[0]];
    if (tacticId) out.add(tacticId);
  }
  return [...out];
}

// ── SmartScore Calculation ───────────────────────────────────────────────────

interface SmartScoreFactors {
  severityWeight: number;
  alertCount: number;
  uniqueSources: number;
  mitreProgression: number;  // How far along the kill chain (1-14)
  iocDensity: number;        // IOCs per alert
  timeCompression: number;   // How fast events are happening (0-1)
  affectedAssets: number;
  hasCredentialAccess: boolean;
  hasLateralMovement: boolean;
  hasExfiltration: boolean;
  hasPersistence?: boolean;
  hasExecution?: boolean;
  hasImpact?: boolean;
  distinctTacticCount?: number;
}

function calculateSmartScore(factors: SmartScoreFactors): number {
  let score = 0;

  // Base severity (0-30 points)
  score += factors.severityWeight * 30;

  // Alert volume (0-15 points) — log scale
  score += Math.min(15, Math.log2(factors.alertCount + 1) * 3);

  // MITRE progression (0-20 points) — further along kill chain = higher risk
  score += Math.min(20, factors.mitreProgression * 1.4);

  // Multi-source correlation (0-10 points)
  score += Math.min(10, factors.uniqueSources * 3);

  // Blast radius — distinct assets/IPs the incident touches (0-8 points), log-scaled
  // so a single-host incident adds nothing and a wide multi-host intrusion scores
  // higher. This factor was declared and passed in (allIPs.size) but never read, so
  // the number of affected assets had zero effect on the risk score.
  score += Math.min(8, Math.log2(Math.max(0, (factors.affectedAssets || 1) - 1) + 1) * 3);

  // IOC density (0-10 points)
  score += Math.min(10, factors.iocDensity * 5);

  // Time compression — many events in short window (0-5 points). timeCompression is
  // normalized to [0,1] by contract (see SmartScoreFactors), so the multiplier must be
  // 5 for a maximally-compressed burst to span the documented 0-5 band and reach the
  // Math.min(5, …) cap. A 2.5 multiplier capped the factor at 2.5 (making the min(5)
  // clamp unreachable dead code) — every OTHER factor's multiplier is calibrated to hit
  // its min() cap, so rapid burst incidents were the sole factor scored at half weight.
  score += Math.min(5, factors.timeCompression * 5);

  // Tactic breadth bonus — multiple tactics indicate sophisticated attack (0-5 points)
  if (factors.distinctTacticCount && factors.distinctTacticCount > 2) {
    score += Math.min(5, factors.distinctTacticCount * 1.5);
  }

  // Critical technique bonuses
  if (factors.hasCredentialAccess) score += 5;
  if (factors.hasLateralMovement) score += 5;
  if (factors.hasExfiltration) score += 10;
  if (factors.hasPersistence) score += 3;
  if (factors.hasExecution) score += 2;
  if (factors.hasImpact) score += 8; // ransomware/destruction = very high

  return Math.min(100, Math.round(score));
}

// ── Alert Fingerprinting ─────────────────────────────────────────────────────

function computeAlertFingerprint(alert: any): string {
  // Fingerprint = hash of (rule + severity + category)
  // Used for deduplication — identical fingerprints merge instead of creating new alerts
  const parts = [
    alert.correlationRuleId || alert.title || "",
    alert.severity || "",
    alert.category || "",
  ].join("|");

  let hash = 0;
  for (let i = 0; i < parts.length; i++) {
    const char = parts.charCodeAt(i);
    hash = ((hash << 5) - hash) + char;
    hash = hash & hash; // Convert to 32-bit integer
  }
  return `fp_${Math.abs(hash).toString(36)}`;
}

// ── Stitching Key Generation ─────────────────────────────────────────────────

function getStitchingKeys(alert: any): string[] {
  const keys: string[] = [];
  // tenantId must be a real value — never fall back to "default" which would
  // cause cross-tenant key collisions and merge unrelated tenants' alerts.
  const tenantId = alert.tenantId;
  if (!tenantId) return keys; // caller skips if keys is empty

  // All coarse keys are time-bucketed so only alerts within the same stitching
  // window merge. Without this, a single MITRE technique / correlation rule /
  // category / IP / user acts as an all-time collector, folding unrelated
  // incidents months apart into one perpetual mega-offense (and hiding a fresh
  // incident inside a stale one). The stitch index already expires entries after
  // ~2 windows, but the KEY itself must also be window-scoped or two live windows
  // still collide.
  const timeBucket = Math.floor(Date.now() / STITCH_WINDOW_MS);

  // Key 1: Same source IP within the window (extracted from alert description —
  // alerts don't have a sourceIp column). Must carry :timeBucket like the others;
  // a continuously-active IP would otherwise fold unrelated incidents together.
  const ipMatch = (alert.description || "").match(/\b(\d+\.\d+\.\d+\.\d+)\b/);
  if (ipMatch) {
    keys.push(`${tenantId}:ip:${ipMatch[1]}:${timeBucket}`);
  }

  // Key 2: Same MITRE technique (within the window)
  const techniqueIds = alert.mitreTechniqueIds || [];
  for (const tid of techniqueIds) {
    keys.push(`${tenantId}:mitre:${tid}:${timeBucket}`);
  }

  // Key 3: Same correlation rule (within the window)
  if (alert.correlationRuleId) {
    keys.push(`${tenantId}:rule:${alert.correlationRuleId}:${timeBucket}`);
  }

  // NOTE: category is deliberately NOT a stitch key. stitchAlerts links on ANY
  // matching key, and category is far too coarse to be an identity: the primary
  // producers emit a constant category (every correlation-engine alert is "other",
  // every IOC match is "intrusion"), so a `cat:<category>:<bucket>` key folded
  // essentially ALL of a tenant's correlation offenses within a 30-min window into
  // one — an analyst closing that offense would bury every unrelated incident
  // merged into it. The documented stitch criteria (module header) are IP / MITRE
  // technique / target asset / IOC / correlation rule / user — not category.

  // Key 5: Same affected user (extracted from alert title/description)
  const userMatch = (alert.title || alert.description || "").match(/\buser[:\s]+["']?(\w[\w.\-@]+)/i);
  if (userMatch) {
    keys.push(`${tenantId}:user:${userMatch[1].toLowerCase()}:${timeBucket}`);
  }

  return keys;
}

// ── Main Stitching Engine ────────────────────────────────────────────────────

// In-memory stitching index: key → offenseId
const stitchIndex = new Map<string, { offenseId: string; lastSeen: number }>();

async function stitchAlerts(): Promise<{ stitched: number; newOffenses: number; scored: number }> {
  let stitched = 0;
  let newOffenses = 0;
  let scored = 0;

  try {
    const since = new Date(Date.now() - STITCH_WINDOW_MS);

    // Get unstitched alerts (not yet linked to an offense)
    const unstitchedAlerts = await db.select().from(alerts)
      .where(and(
        sql`${alerts.offenseId} IS NULL`,
        gte(alerts.createdAt, since),
      ))
      .orderBy(alerts.createdAt)
      .limit(200);

    if (unstitchedAlerts.length === 0) return { stitched: 0, newOffenses: 0, scored: 0 };

    // Clean stale stitch index entries
    const now = Date.now();
    for (const [key, entry] of stitchIndex) {
      if (now - entry.lastSeen > STITCH_WINDOW_MS * 2) {
        stitchIndex.delete(key);
      }
    }

    for (const alert of unstitchedAlerts) {
      // Skip alerts without a tenant — stitching them with "default" would
      // merge data across tenants and break multi-tenant isolation.
      if (!alert.tenantId) {
        log.warn("Skipping alert with null tenantId", { alertId: alert.id });
        continue;
      }

      const keys = getStitchingKeys(alert);
      let matchedOffenseId: string | null = null;

      // Check if any stitching key matches an existing offense
      for (const key of keys) {
        const entry = stitchIndex.get(key);
        if (entry) {
          matchedOffenseId = entry.offenseId;
          break;
        }
      }

      // A matched offense is only eligible to absorb the alert if it is still
      // active and under the alert cap. Otherwise stitching would (a) silently
      // reopen a closed/resolved/false-positive incident by adding new alerts
      // to it, or (b) grow an unbounded "mega-offense" — the very thing
      // MAX_ALERTS_PER_OFFENSE is meant to prevent but never actually enforced
      // on the stitch path. If ineligible, drop the stale mapping and fall
      // through to create a fresh offense.
      if (matchedOffenseId) {
        const [target] = await db.select({ status: offenses.status, logCount: offenses.logCount })
          .from(offenses).where(eq(offenses.id, matchedOffenseId)).limit(1);
        const terminal = target && (target.status === "closed" || target.status === "resolved" || target.status === "false_positive");
        const full = target && (target.logCount ?? 0) >= MAX_ALERTS_PER_OFFENSE;
        if (!target || terminal || full) {
          for (const key of keys) {
            const e = stitchIndex.get(key);
            if (e && e.offenseId === matchedOffenseId) stitchIndex.delete(key);
          }
          matchedOffenseId = null;
        }
      }

      if (matchedOffenseId) {
        // Severity to roll the offense UP to (never down): the incoming alert's
        // normalized severity vs the offense's stored one. Without this, a
        // critical alert stitched onto a "low" offense leaves it "low" forever —
        // SmartScore (below) reads the STORED offense.severity, so the incident's
        // score stays suppressed. Incident-hiding, so we escalate on attach.
        const incomingSeverity = NORMALIZED_SEVERITY[alert.severity] || "medium";
        const incomingRank = SEVERITY_RANK[incomingSeverity] ?? 2;

        // Wrap both writes in a transaction so a mid-flight crash can't leave
        // an alert linked but the offense log_count un-incremented. Order the
        // offense UPDATE FIRST and gate it on a still-active status: the
        // eligibility read above is outside the transaction (TOCTOU), so the
        // offense may have been closed/resolved in between. If the guarded
        // UPDATE matches 0 rows the offense went terminal — link nothing and
        // leave the alert unstitched so the next cycle opens a fresh offense
        // (no detection is dropped).
        const linked = await db.transaction(async (tx: typeof db) => {
          // log_count is NOT bumped here — it is incremented after commit only by the
          // number of NEWLY-mapped unique source logs (recordOffenseLogMappings), so a
          // source log producing several stitched alerts counts once, not once per alert
          // (FIND-02). The severity roll-up + eligibility gate stay in the transaction.
          const res: any = await tx.execute(sql`
            UPDATE offenses SET
              severity = CASE
                WHEN (CASE severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END) >= ${incomingRank}
                THEN severity ELSE ${incomingSeverity} END,
              last_updated = NOW()
            WHERE id = ${matchedOffenseId}
              AND status NOT IN ('closed', 'resolved', 'false_positive')
          `);
          if ((res?.rowCount ?? 0) === 0) return false;
          // Only link if the alert is STILL unlinked. The batch was snapshotted
          // at cycle start and this loop runs many awaited round-trips, while
          // realtimePipeline.createOffenseFromAlert (every worker; stitching is
          // leader-only) links alerts concurrently. An unconditional write here
          // silently migrated an already-linked alert to a different offense,
          // orphaning the first one's evidence. Mirrors the guard the
          // create-new branch below already has for this exact interleaving.
          // Throwing (not returning) rolls the severity roll-up above back too —
          // the offense must not absorb a severity from an alert it never got.
          const linkRes = await tx.update(alerts).set({
            offenseId: matchedOffenseId,
          }).where(and(eq(alerts.id, alert.id), sql`${alerts.offenseId} IS NULL`))
            .returning({ id: alerts.id });
          if (linkRes.length === 0) throw new Error("__alert_already_linked__");
          return true;
        }).catch((e: any) => {
          if (e?.message === "__alert_already_linked__") {
            log.debug(`stitch: alert ${alert.id} was linked by another worker mid-cycle — leaving it`);
            return false;
          }
          throw e;
        });

        // Map this alert's source logs to the offense, counting only unique newly-mapped
        // evidence (a repeated log from another stitched alert is a no-op, FIND-02).
        if (linked) {
          const stitchLogIds = (alert as any).sourceLogIds as string[] | null;
          if (Array.isArray(stitchLogIds) && stitchLogIds.length > 0) {
            await recordOffenseLogMappings(stitchLogIds, matchedOffenseId as string, "supporting", 70)
              .catch((e: any) => log.debug(`stitch log-mapping failed: ${e?.message ?? String(e)}`));
          }
        }

        if (!linked) {
          // Offense is no longer eligible — drop its stale mappings so this and
          // later alerts don't keep matching it, and leave this alert unlinked.
          for (const key of keys) {
            const e = stitchIndex.get(key);
            if (e && e.offenseId === matchedOffenseId) stitchIndex.delete(key);
          }
          continue;
        }

        // Extract and add any new IOCs as artifacts, counting only the rows that
        // genuinely INSERT so we can bump the offense's ioc/artifact counters by
        // that amount. Those counters feed SmartScore's iocDensity.
        //
        // offense_artifacts has NO unique constraint on (offense_id,
        // artifact_type, value) — only the id PK — so the previous
        // `.onConflictDoNothing()` (no target) never fired: every stitch cycle
        // re-inserted the same recurring IOC (duplicate rows piling up) and
        // counted it as new (ioc_count/artifact_count inflating each cycle).
        // Guard with NOT EXISTS so a repeated IOC neither re-inserts nor
        // re-counts. Dedupe (type,value) within this alert first to avoid two
        // concurrent inserts of the same pair both passing the NOT EXISTS check.
        const iocs = extractIOCs(alert.description || "");
        const artifactPairs = new Map<string, { artifactType: string; value: string }>();
        for (const [type, values] of Object.entries(iocs)) {
          for (const value of (values as string[]).slice(0, 5)) {
            const artifactType = type === "ip" ? "ip_address" : type === "domain" ? "domain" : type === "url" ? "url" : type === "email" ? "email" : "file_hash";
            artifactPairs.set(`${artifactType}\x00${value}`, { artifactType, value });
          }
        }
        const artifactInserts = Array.from(artifactPairs.values()).map(({ artifactType, value }) =>
          db.execute(sql`
            INSERT INTO offense_artifacts (id, offense_id, artifact_type, value, source, confidence, tenant_id)
            SELECT gen_random_uuid(), ${matchedOffenseId}, ${artifactType}, ${value}, 'alert_stitching', 75, ${alert.tenantId}
            WHERE NOT EXISTS (
              SELECT 1 FROM offense_artifacts
              WHERE offense_id = ${matchedOffenseId} AND artifact_type = ${artifactType} AND value = ${value}
            )
            RETURNING id
          `)
        );
        // Run artifact inserts in parallel — each returns a row only if it inserted.
        let newArtifacts = 0;
        if (artifactInserts.length > 0) {
          const settled = await Promise.allSettled(artifactInserts);
          for (const s of settled) {
            if (s.status === "fulfilled") {
              const rows = (s.value as any)?.rows ?? [];
              newArtifacts += Array.isArray(rows) ? rows.length : 0;
            }
          }
        }
        if (newArtifacts > 0) {
          await db.execute(sql`
            UPDATE offenses SET
              ioc_count = COALESCE(ioc_count, 0) + ${newArtifacts},
              artifact_count = COALESCE(artifact_count, 0) + ${newArtifacts}
            WHERE id = ${matchedOffenseId}
          `).catch((e: any) => log.debug(`ioc/artifact count bump failed: ${e?.message ?? String(e)}`));
        }

        // Update stitch index timestamps only after DB commits succeed
        for (const key of keys) {
          stitchIndex.set(key, { offenseId: matchedOffenseId, lastSeen: now });
        }

        stitched++;
      } else {
        // Create new offense from this alert.
        // Guard against race condition in multi-worker deployments: wrap in a
        // transaction and re-check that the alert is still unlinked before inserting.
        const severityMap: Record<string, string> = {
          critical: "critical", high: "high", medium: "medium", low: "low", informational: "low",
        };
        const severity = severityMap[alert.severity] || "medium";

        let offense: any;
        try {
          [offense] = await db.transaction(async (tx: typeof db) => {
            // Re-check inside transaction — another worker may have linked this alert already
            const [fresh] = await tx.select({ offenseId: alerts.offenseId })
              .from(alerts).where(eq(alerts.id, alert.id)).limit(1);
            if (fresh?.offenseId) {
              // Already claimed by another worker — add to stitch index and skip
              stitchIndex.set(keys[0] ?? `${alert.tenantId}:alert:${alert.id}`, {
                offenseId: fresh.offenseId, lastSeen: now,
              });
              return [null];
            }

            // ── Cross-engine serialization with the correlation pipeline ──────────
            // realtimePipeline.createOffenseFromAlert find-or-creates the offense under a
            // pg_advisory_xact_lock keyed on (tenant, source-log) then (tenant, rule). This
            // engine ran a LOCK-FREE find-or-create, so an alert visible here with
            // offense_id NULL could be given a brand-new offense by BOTH engines
            // concurrently → duplicate/split offense for one incident (double SLA timers,
            // double AI-narrative jobs, an orphan offense). Take the SAME locks in the SAME
            // order (log before rule — deadlock-free) and re-run the SAME existing-open-
            // offense lookups here; if one already exists, link to it and skip the insert.
            const stTenant = alert.tenantId;
            const stLogIds = (alert as any).sourceLogIds as string[] | null;
            const stPrimaryLogId = Array.isArray(stLogIds) && stLogIds.length > 0 ? stLogIds[0] : null;
            const stRank = alert.severity === "critical" ? 4 : alert.severity === "high" ? 3
              : alert.severity === "medium" ? 2 : alert.severity === "low" ? 1 : 0;
            const linkToExisting = async (existingId: string): Promise<boolean> => {
              // Roll the existing offense's severity UP (never down) + refresh last_updated,
              // then re-point this alert — mirrors the pipeline's stitch branches. The
              // roll-up is gated on status IN ('open','investigating'); its rowCount tells
              // us whether the offense is still active. The lookups below are not FOR
              // UPDATE, and a concurrent close/resolve (which does NOT take this advisory
              // lock) can settle the offense between the SELECT and here — the roll-up then
              // matches 0 rows. Re-pointing the alert anyway would bury a fresh detection +
              // its evidence inside a CLOSED offense. Report no-link so the caller falls
              // through to open a new offense instead (mirrors the main stitch path's guard).
              const rolled: any = await tx.execute(sql`
                UPDATE offenses SET
                  severity = CASE
                    WHEN (CASE severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END) >= ${stRank}
                    THEN severity ELSE ${alert.severity} END,
                  last_updated = NOW()
                WHERE id = ${existingId} AND status IN ('open', 'investigating')`);
              if ((rolled?.rowCount ?? 0) === 0) return false;
              await tx.execute(sql`UPDATE alerts SET offense_id = ${existingId} WHERE id = ${alert.id}`);
              for (const k of keys) stitchIndex.set(k, { offenseId: existingId, lastSeen: now });
              return true;
            };
            // Query shape (audit F-003): drive from the SMALL set of recent open
            // offenses and probe each via the idx_alerts_offense_id index, instead
            // of joining the huge alerts table on `source_log_ids && …` — Postgres
            // cannot estimate text[] && selectivity and, under LIMIT 1, preferred a
            // full seq scan of alerts (measured 139 ms vs 13 ms at 600k alerts,
            // up to 400×/min INSIDE this advisory lock). ORDER BY last_updated
            // makes the pick deterministic (most-recent) as a bonus.
            if (stPrimaryLogId) {
              await tx.execute(sql`SELECT pg_advisory_xact_lock(${stitchAdvisoryLock(`offense:${stTenant}:log:${stPrimaryLogId}`)})`);
              const s = await tx.execute(sql`
                SELECT o.id FROM offenses o
                WHERE o.tenant_id = ${stTenant}
                  AND o.status IN ('open','investigating') AND o.last_updated >= NOW() - INTERVAL '15 minutes'
                  AND EXISTS (SELECT 1 FROM alerts a WHERE a.offense_id = o.id
                    AND a.source_log_ids && ${sql`ARRAY[${stPrimaryLogId}]::text[]`})
                ORDER BY o.last_updated DESC LIMIT 1`);
              const sr = (s as any).rows ?? (s as any) ?? [];
              if (sr.length > 0 && await linkToExisting(sr[0].id)) return [null];
            }
            if (alert.correlationRuleId) {
              await tx.execute(sql`SELECT pg_advisory_xact_lock(${stitchAdvisoryLock(`offense:${stTenant}:${alert.correlationRuleId}`)})`);
              const e = await tx.execute(sql`
                SELECT o.id FROM offenses o
                WHERE o.tenant_id = ${stTenant}
                  AND o.status IN ('open','investigating') AND o.last_updated >= NOW() - INTERVAL '24 hours'
                  AND EXISTS (SELECT 1 FROM alerts a WHERE a.offense_id = o.id
                    AND a.correlation_rule_id = ${alert.correlationRuleId})
                ORDER BY o.last_updated DESC LIMIT 1`);
              const er = (e as any).rows ?? (e as any) ?? [];
              if (er.length > 0 && await linkToExisting(er[0].id)) return [null];
            }

            // Evidence counters on this row, both deliberately:
            //
            // iocCount — IOC-derived alerts now carry the indicator that matched
            // (fireIocAlert persists `iocs`), so an offense that exists SOLELY
            // because of an IOC hit stops reporting zero of them (IOC-003).
            //
            // logCount — starts at 0 and is set by recordOffenseLogMappings
            // below to the unique source logs actually mapped (FIND-02), rather
            // than a flat 1 the Logs tab may not be able to substantiate.
            //
            // Kept ABOVE the literal rather than inline: security-regression
            // invariant 248 asserts `createdBy: "system"` appears within 400
            // characters of `source: "alert_stitching"` — the narrative engine
            // early-returns on a null author, so a stitched offense that loses
            // createdBy silently stops generating narratives. Comments inline
            // here pushed that distance to 492 and turned a live invariant red.
            // Universal exact-title stitch: an identical incident already
            // OPEN — whichever engine raised it — absorbs this alert instead
            // of a new row. linkToExisting rolls severity, re-points the
            // alert and refreshes the stitch index, exactly as the log/rule
            // branches above. Lock key matches offenseTitleStitch so every
            // title-stitch user serializes on the same guard; taken AFTER
            // the log and rule locks (global order log → rule → title).
            if (titleStitchEnabled()) {
              await tx.execute(sql`SELECT pg_advisory_xact_lock(hashtext(${stTenant + ":title-stitch:" + alert.title}))`);
              const t = await tx.execute(sql`
                SELECT id FROM offenses
                WHERE tenant_id = ${stTenant} AND title = ${alert.title}
                  AND status IN ('open','investigating')
                  AND last_updated >= NOW() - INTERVAL '24 hours'
                ORDER BY last_updated DESC LIMIT 1`);
              const tr = ((t as any).rows ?? (t as any) ?? []) as any[];
              if (tr.length > 0 && await linkToExisting(tr[0].id)) return [null];
            }
            // Storm backstop: only the INSERT of a NEW offense is gated — the
            // linkToExisting branches above keep working while the breaker is
            // open, so a storm's alerts still stitch onto existing incidents.
            if (!offenseCreationAllowed(alert.tenantId, "alert_stitching")) return [null];
            const alertIocs = (alert as any).iocs;
            const stitchedIocCount = Array.isArray(alertIocs) ? alertIocs.length : 0;
            const [newOffense] = await tx.insert(offenses).values({
              title: alert.title,
              description: buildOffenseNarrative(alert),
              severity: severity as any,
              status: "open",
              source: "alert_stitching",
              category: alert.category || "other",
              riskScore: 0,
              iocCount: stitchedIocCount,
              logCount: 0,
              artifactCount: 0,
              tenantId: alert.tenantId,
              // System-attributed so the incident-narrative engine can run: it skips
              // any offense whose createdBy/assignedTo is null (offense_notes.author_id
              // is NOT NULL). Without this the R119 enqueueNarrativeGeneration call
              // below is INERT — auto-stitched offenses never get an AI narrative,
              // the exact symptom R119 set out to fix (mirrors realtimePipeline's
              // correlation-engine offense creation).
              createdBy: "system",
              firstSeen: alert.createdAt,
              lastUpdated: new Date(),
            } as any).returning();
            invalidateOffenseListCache(alert.tenantId);
            // Link alert to offense atomically within the same transaction
            await tx.update(alerts).set({
              offenseId: newOffense.id,
            }).where(eq(alerts.id, alert.id));
            return [newOffense];
          });
        } catch (txErr: any) {
          log.warn(`Offense creation transaction failed for alert ${alert.id}: ${txErr?.message ?? String(txErr)}`, { stack: txErr?.stack });
          continue;
        }

        // Was claimed by another worker inside the transaction
        if (!offense) continue;

        // Link source logs to offense so the offense detail "Logs" tab is populated,
        // counting unique newly-mapped evidence into log_count (FIND-02) and deferring
        // any not-yet-persisted log to the flush reconciler (FIND-04).
        const sourceLogIds = (alert as any).sourceLogIds as string[] | null;
        if (Array.isArray(sourceLogIds) && sourceLogIds.length > 0) {
          await recordOffenseLogMappings(sourceLogIds, offense.id, "primary", 80)
            .catch((e: any) => log.debug(`new-offense log-mapping failed: ${e?.message ?? String(e)}`));
        }

        // Add to stitch index
        for (const key of keys) {
          stitchIndex.set(key, { offenseId: offense.id, lastSeen: now });
        }

        // Create timeline activity
        await db.insert(offenseActivities).values({
          offenseId: offense.id,
          activityType: "created",
          description: `Offense auto-created from alert: ${alert.title}`,
          metadata: {
            alertId: alert.id,
            severity: alert.severity,
            source: "alert_stitching_engine",
          },
        } as any);

        newOffenses++;

        // Broadcast to real-time dashboard
        // No socket is ever bucketed under "" (ws.tenantId falls back to the
        // default tenant), so offenses from tenant-less alerts were never broadcast.
        wsManager.notifyOffenseCreated(alert.tenantId || DEFAULT_TENANT_ID, offense);

        // Auto-trigger causality analysis for high/critical offenses
        // This chains related events together into the offense automatically
        if ((severity === "critical" || severity === "high") && causalityInFlight < MAX_CONCURRENT_CAUSALITY) {
          try {
            const { analyzeOffense } = await import("./causalityEngine");
            causalityInFlight++;
            analyzeOffense(offense.id, alert.tenantId || "")
              .catch((e: any) => log.warn(`Causality analysis failed for offense ${offense.id}: ${e?.message ?? String(e)}`, { stack: e?.stack }))
              .finally(() => { causalityInFlight--; });
          } catch (e) { log.warn(`Failed to load causalityEngine: ${(e as any)?.message ?? String(e)}`, { stack: (e as any)?.stack }); }
        }

        // Enqueue the AI incident narrative for high/critical offenses. Every OTHER
        // offense creator does this — REST POST /api/offenses (routes.ts), the
        // threat-detection loop, correlation + AI-batch offenses (realtimePipeline),
        // and BLADE (uebaEngine) — but the stitching engine, the PRIMARY automated
        // offense generator, omitted it, so most real high/critical offenses had a
        // permanently empty "AI Incident Narrative". The queue is bounded with
        // drop-on-full, so this is a missed wiring, not a deliberate cost exclusion.
        if (severity === "critical" || severity === "high") {
          try {
            const { enqueueNarrativeGeneration } = await import("./incidentNarrativeEngine");
            enqueueNarrativeGeneration(offense.id, alert.tenantId || "");
          } catch (e) { log.warn(`Failed to enqueue incident narrative for offense ${offense.id}: ${(e as any)?.message ?? String(e)}`, { stack: (e as any)?.stack }); }
          // Auto-open the investigation case, matching every other offense
          // creator. Advisory-lock deduped and fail-soft inside the helper.
          try {
            const { autoCreateCaseForOffense } = await import("./caseRoutes");
            autoCreateCaseForOffense(offense.id, alert.tenantId || "", severity).catch((e: any) =>
              log.warn(`auto-case for offense ${offense.id} failed: ${e?.message ?? String(e)}`));
          } catch (e) { log.warn(`Failed to load caseRoutes for auto-case: ${(e as any)?.message ?? String(e)}`); }
        }
      }
    }

    // Run SmartScore on recently updated offenses
    scored = await updateSmartScores();

  } catch (err: any) {
    const _cause = err?.cause?.message ?? '';
    log.error(`Alert stitching error: ${err?.message ?? String(err)}${_cause ? ` | cause: ${_cause}` : ''}`, { stack: err?.stack });
  }

  return { stitched, newOffenses, scored };
}

// ── Offense Narrative Builder ────────────────────────────────────────────────

function buildOffenseNarrative(alert: any): string {
  const parts: string[] = [];

  parts.push(alert.description || alert.title || "Security incident detected");

  // Add MITRE context if available
  const techniques = alert.mitreTechniqueIds || [];
  if (techniques.length > 0) {
    parts.push(`\n\nMITRE ATT&CK: ${techniques.join(", ")}`);
  }

  // Add IOC summary
  const iocs = extractIOCs(alert.description || "");
  const iocSummary: string[] = [];
  if (iocs.ip?.length) iocSummary.push(`${iocs.ip.length} IP(s): ${iocs.ip.slice(0, 3).join(", ")}`);
  if (iocs.domain?.length) iocSummary.push(`${iocs.domain.length} domain(s): ${iocs.domain.slice(0, 3).join(", ")}`);
  if (iocs.url?.length) iocSummary.push(`${iocs.url.length} URL(s)`);
  if (iocs.cve?.length) iocSummary.push(`CVEs: ${iocs.cve.join(", ")}`);

  if (iocSummary.length > 0) {
    parts.push(`\n\nIndicators: ${iocSummary.join(" | ")}`);
  }

  return parts.join("");
}

// ── SmartScore Updater ───────────────────────────────────────────────────────

async function updateSmartScores(): Promise<number> {
  let scored = 0;

  try {
    // Open offenses that were recently updated — PLUS any open offense still
    // sitting at an unscored 0.
    //
    // The five-minute window is the right sweep for keeping fresh incidents'
    // scores current, and the wrong one for ever scoring an offense at all: it is
    // best-effort, so an offense that misses it once (a busy tick, a leader
    // change, a create landing just after a pass) is never eligible again and
    // keeps whatever score it was born with, forever. Offenses are now seeded
    // with a severity floor at creation, so a 0 here means genuinely unscored —
    // the state Build 60's SOC handoff surfaced as critical offenses presented at
    // 0/100 risk with eight linked alerts each. Bounded by the same LIMIT, and
    // ordered so fresh work is never starved by a backlog of stale zeros.
    const recentOffenses = await db.select().from(offenses)
      .where(and(
        sql`${offenses.status} IN ('open', 'investigating')`,
        sql`(${offenses.lastUpdated} >= ${new Date(Date.now() - 5 * 60 * 1000)}
             OR ${offenses.riskScore} IS NULL OR ${offenses.riskScore} = 0)`,
      ))
      .orderBy(desc(offenses.lastUpdated))
      .limit(50);

    if (recentOffenses.length === 0) return 0;

    // Batch-load all alerts for all offenses in a single query (avoids N+1)
    const offenseIds = recentOffenses.map((o: { id: string }) => o.id);
    const allRelatedAlerts = await db.select().from(alerts)
      .where(inArray(alerts.offenseId, offenseIds))
      .orderBy(asc(alerts.createdAt))
      .limit(MAX_ALERTS_PER_OFFENSE * recentOffenses.length);

    // Group alerts by offenseId in memory
    const alertsByOffense = new Map<string, typeof allRelatedAlerts>();
    for (const alert of allRelatedAlerts) {
      if (!alert.offenseId) continue;
      const list = alertsByOffense.get(alert.offenseId) ?? [];
      list.push(alert);
      alertsByOffense.set(alert.offenseId, list);
    }

    for (const offense of recentOffenses) {
      const relatedAlerts = (alertsByOffense.get(offense.id) ?? []).slice(0, MAX_ALERTS_PER_OFFENSE);

      // Source engines that create offenses directly and self-assign an authoritative
      // riskScore must NOT be re-scored by SmartScore. BLADE/UEBA (createBladeOffense,
      // source "blade_engine") self-assigns riskScore 90/70 for behavioral anomalies.
      // It used to leave its alert unlinked (relying on the alert-less guard below to
      // skip it), but the F-002 hardening now LINKS the single BLADE alert to the
      // offense (uebaEngine.linkAlert → alerts.offense_id) so the offense is no longer
      // alert-less. Recomputing from that one behavioral alert collapses every
      // data-driven factor (no correlationRuleId → uniqueSources 0, iocCount 0, etc.)
      // and clobbers the engine score downward (90 → ~35), mis-prioritizing genuine
      // critical behavioral incidents. Guard by SOURCE, not by alert count.
      if (offense.source === "blade_engine") { scored++; continue; }

      // SmartScore is a stitched-offense metric: it recomputes risk from the alerts
      // that were correlated into the offense. When an offense has NO linked alerts,
      // every data-driven factor collapses to zero and only the base severity term
      // survives (critical → 0.30*100 ≈ 30, high → ≈ 23). Skip alert-less offenses:
      // SmartScore has no data to recompute them.
      if (relatedAlerts.length === 0) { scored++; continue; }

      // Gather scoring factors
      const severityWeights: Record<string, number> = {
        critical: 1.0, high: 0.75, medium: 0.5, low: 0.25,
      };

      const allTechniques = new Set<string>();
      const allSources = new Set<string>();
      const allIPs = new Set<string>();
      let hasCredAccess = false;
      let hasLateral = false;
      let hasExfil = false;
      let hasPersistence = false;
      let hasExecution = false;
      let hasImpact = false;

      for (const alert of relatedAlerts) {
        // Collect MITRE techniques
        for (const t of (alert.mitreTechniqueIds || [])) {
          allTechniques.add(t);
          // Credential Access
          if (t.startsWith("T1003") || t.startsWith("T1110") || t.startsWith("T1558") || t.startsWith("T1040")) hasCredAccess = true;
          // Lateral Movement
          if (t.startsWith("T1021") || t.startsWith("T1550") || t.startsWith("T1563")) hasLateral = true;
          // Exfiltration
          if (t.startsWith("T1048") || t.startsWith("T1567") || t.startsWith("T1537")) hasExfil = true;
          // Persistence
          if (t.startsWith("T1053") || t.startsWith("T1543") || t.startsWith("T1547") || t.startsWith("T1136")) hasPersistence = true;
          // Execution
          if (t.startsWith("T1059") || t.startsWith("T1047") || t.startsWith("T1055")) hasExecution = true;
          // Impact
          if (t.startsWith("T1486") || t.startsWith("T1485") || t.startsWith("T1496")) hasImpact = true;
        }

        // Collect source IPs from descriptions
        const ips = (alert.description || "").match(/\b\d+\.\d+\.\d+\.\d+\b/g) || [];
        ips.forEach((ip: string) => allIPs.add(ip));

        // Collect unique sources
        if (alert.correlationRuleId) allSources.add(alert.correlationRuleId);
      }

      // Calculate MITRE progression — derive tactics from the alert's structured
      // mitreTechniqueIds (there is no mitreTactics column), description fallback
      let maxTacticStage = 0;
      for (const alert of relatedAlerts) {
        // Primary: tactics derived from structured technique IDs
        const tactics: string[] = tacticsForAlert(alert as any);
        for (const tacticId of tactics) {
          const stage = TACTIC_ORDER[tacticId as keyof typeof TACTIC_ORDER];
          if (stage) maxTacticStage = Math.max(maxTacticStage, stage);
        }
        // Fallback: scan description for tactic IDs if array not populated
        if (tactics.length === 0) {
          const desc = alert.description || "";
          for (const [tacticId, stage] of Object.entries(TACTIC_ORDER)) {
            if (desc.includes(tacticId)) maxTacticStage = Math.max(maxTacticStage, stage);
          }
        }
      }

      // Time compression: how many alerts per minute
      const timeSpanMs = relatedAlerts.length > 1
        ? Math.max(1, Math.abs(new Date(relatedAlerts[0].createdAt!).getTime() - new Date(relatedAlerts[relatedAlerts.length - 1].createdAt!).getTime()))
        : STITCH_WINDOW_MS;
      const alertsPerMinute = relatedAlerts.length / (timeSpanMs / 60000);

      // Count distinct tactics across all alerts (derived from technique IDs)
      const allTactics = new Set<string>();
      for (const alert of relatedAlerts) {
        for (const tactic of tacticsForAlert(alert as any)) allTactics.add(tactic);
      }

      const score = calculateSmartScore({
        severityWeight: severityWeights[offense.severity] || 0.5,
        alertCount: relatedAlerts.length,
        uniqueSources: allSources.size,
        mitreProgression: maxTacticStage,
        iocDensity: (offense.iocCount || 0) / Math.max(1, relatedAlerts.length),
        timeCompression: Math.min(1, alertsPerMinute / 10),
        affectedAssets: allIPs.size,
        hasCredentialAccess: hasCredAccess,
        hasLateralMovement: hasLateral,
        hasExfiltration: hasExfil,
        hasPersistence,
        hasExecution,
        hasImpact,
        distinctTacticCount: allTactics.size,
      });

      // Update offense with SmartScore — scope by both id and tenantId to prevent
      // cross-tenant writes. Do NOT bump lastUpdated: this is a background rescore, not
      // genuine incident activity. Bumping it kept every touched offense perpetually
      // "fresh" — it never aged out of the 5-min rescore window, and the 24h
      // correlation-dedup guard (createOffenseFromAlert) then merged a days-later
      // recurrence into the stale offense instead of opening a new one. (Same anti-pattern
      // artifactLifecycle explicitly warns against for last_seen.) Write only when the
      // score actually changed.
      if (score !== (offense.riskScore ?? -1)) {
        await db.update(offenses).set({ riskScore: score })
          .where(and(eq(offenses.id, offense.id), eq(offenses.tenantId, (offense as any).tenantId)));
      }

      scored++;
    }
  } catch (err: any) {
    log.error(`Scoring error: ${err?.message ?? String(err)}`, { stack: err?.stack });
  }

  return scored;
}

// ── Periodic Runner ──────────────────────────────────────────────────────────

let stitchTimer: NodeJS.Timeout | null = null;

// Seed stitchIndex from DB on startup so existing offenses aren't duplicated after restart.
async function seedStitchIndex(): Promise<void> {
  try {
    const since = new Date(Date.now() - STITCH_WINDOW_MS * 2);
    // Load alerts that were recently linked to offenses
    const linkedAlerts = await db.select({
      id: alerts.id,
      offenseId: alerts.offenseId,
      tenantId: alerts.tenantId,
      description: alerts.description,
      mitreTechniqueIds: alerts.mitreTechniqueIds,
      correlationRuleId: alerts.correlationRuleId,
      category: alerts.category,
      title: alerts.title,
      createdAt: alerts.createdAt,
    }).from(alerts)
      .where(and(
        sql`${alerts.offenseId} IS NOT NULL`,
        gte(alerts.createdAt, since),
      ))
      .limit(2000);

    const now = Date.now();
    for (const alert of linkedAlerts) {
      if (!alert.offenseId || !alert.tenantId) continue;
      const keys = getStitchingKeys(alert);
      for (const key of keys) {
        if (!stitchIndex.has(key)) {
          stitchIndex.set(key, { offenseId: alert.offenseId, lastSeen: now });
        }
      }
    }
    log.info("Stitch index seeded from DB", { entries: stitchIndex.size });
  } catch (e: any) {
    log.warn(`Failed to seed stitch index: ${e?.message ?? String(e)}`, { stack: e?.stack });
  }
}

let stitchRunning = false;

/** Notices this job if a run never finishes, and lets the next tick run it (server/cycleWatch.ts). */
const _watch_alert_stitching = cycleWatch("alert-stitching");
export function startAlertStitching(): void {
  // Double-start guard: a second call would orphan the prior interval —
  // stopAlertStitching can only clear the most-recent handle.
  if (stitchTimer) return;
  function cycle() {
    // Reentrancy guard: stitchAlerts processes up to 200 alerts with several
    // sequential DB round-trips each, so a cycle can exceed the 60s interval.
    // Without this, setInterval fired a second concurrent run — both saw the same
    // `offense_id IS NULL` alerts and inserted DUPLICATE offenses / double-counted
    // log_count. Skip a tick if the prior one is still in flight.
    if (_watch_alert_stitching.busy(stitchRunning)) return;
    stitchRunning = true;
    stitchAlerts().then(result => {
      if (result.stitched > 0 || result.newOffenses > 0) {
        log.info(`Stitched ${result.stitched} alerts into existing offenses, created ${result.newOffenses} new offenses, scored ${result.scored}`);
      }
    }).catch((e: any) => {
      const _c = e?.cause?.message ?? '';
      log.error(`Alert stitching cycle error: ${e?.message ?? String(e)}${_c ? ` | cause: ${_c}` : ''}`, { stack: e?.stack });
    }).finally(() => { stitchRunning = false; });
  }

  // Seed in-memory index from DB before first cycle to prevent post-restart duplicates
  seedStitchIndex().then(() => {
    setTimeout(cycle, 15_000).unref();
  }).catch(() => {
    setTimeout(cycle, 15_000).unref();
  });

  stitchTimer = setInterval(cycle, STITCH_CYCLE_MS);
  stitchTimer.unref();

  log.info("Alert stitching engine started (60-second cycle)");
}

export function stopAlertStitching(): void {
  if (stitchTimer) { clearInterval(stitchTimer); stitchTimer = null; }
}

export { stitchAlerts, updateSmartScores, calculateSmartScore };
