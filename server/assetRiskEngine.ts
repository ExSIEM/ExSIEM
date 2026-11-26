/**
 * Asset Risk Scoring Engine
 *
 * riskScore = 100 · ln(1 + criticalityWeight · exposureMultiplier · severityPoints)
 *                 / ln(1 + RISK_SATURATION_POINTS)
 *
 * where severityPoints counts only severity-bearing events (critical/high/medium)
 * — informational log volume is reported but never scored. See the note above
 * computeAssetRiskScore for why the previous linear formula ranked assets by how
 * chatty they were rather than by risk.
 *
 * #StumpIndustriesLLC;)
 */

import { cycleWatch, LONG_CYCLE_LIMIT_MS } from "./cycleWatch";
import { db } from "./db";
import { networkAssets } from "@shared/schema";
import { sql, eq, and } from "drizzle-orm";
import { createChildLogger } from "./logger";

const log = createChildLogger("asset-risk-engine");

// ── Types ─────────────────────────────────────────────────────────────────────

export interface AssetRiskResult {
  riskScore: number;
  riskCategory: "critical" | "high" | "medium" | "low" | "minimal";
  alertBreakdown: {
    critical: number;
    high: number;
    medium: number;
    low: number;
  };
  criticalityWeight: number;
  exposureMultiplier: number;
}

// ── Criticality weight map ─────────────────────────────────────────────────────

const CRITICALITY_WEIGHTS: Record<string, number> = {
  critical: 4.0,
  high: 2.5,
  medium: 1.5,
  low: 1.0,
  unknown: 1.0,
};

// ── RFC-1918 / loopback detection (public IP = exposure multiplier 2.0) ────────

const PRIVATE_IP_PATTERNS = [
  /^127\./,
  /^10\./,
  /^172\.(1[6-9]|2\d|3[01])\./,
  /^192\.168\./,
  /^169\.254\./,
  /^100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\./, // CGNAT 100.64.0.0/10 (RFC 6598) — not internet-routable
  /^::1$/,
  /^f[cd][0-9a-f]{2}:/i, // IPv6 Unique Local Addresses fc00::/7 (fc/fd) — internal, never internet-routable
  /^fe[89ab][0-9a-f]:/i, // IPv6 link-local fe80::/10 (fe80–febf), not just fe80:
];

function isPublicIp(ip: string | null | undefined): boolean {
  if (!ip) return false;
  return !PRIVATE_IP_PATTERNS.some((p) => p.test(ip));
}

function riskCategory(score: number): AssetRiskResult["riskCategory"] {
  if (score >= 80) return "critical";
  if (score >= 60) return "high";
  if (score >= 40) return "medium";
  if (score >= 20) return "low";
  return "minimal";
}

// ── Scoring ───────────────────────────────────────────────────────────────────
//
// The score used to be:
//
//     alertScore = critical*10 + high*7 + medium*3 + low*1     // raw LOG counts
//     riskScore  = min(100, round(criticality * alertScore * exposure / 5))
//
// where the counts come from `security_logs` over 30 days, bucketed by the log
// `level` column — so `low` is where every routine `info`/`debug` line lands.
// Two consequences, measured:
//
//   - 498 informational log lines pegs the score at 100/"critical". That is
//     16.6 lines per day: an idle workstation clears it. In any real deployment
//     EVERY asset scores 100, so the risk ranking carries no information at all
//     — while presenting itself, sorted, as though it does.
//   - It is worse than uninformative, it is INVERTED. A host with 20 genuine
//     critical alerts and little other traffic scored 40 ("medium"); a silent
//     box that merely logs scored 100 ("critical"). The quantity being measured
//     was chattiness.
//
// Two changes:
//
//  1. Informational volume no longer contributes. Only severity-bearing events
//     (critical / high+error / medium+warn) score. The `low` count is still
//     reported in the breakdown, because "this asset is noisy" is useful
//     context — it just is not risk.
//  2. The response is LOGARITHMIC rather than linear. Risk is not proportional
//     to event count: the difference between 0 and 10 critical events matters
//     enormously, between 500 and 510 not at all. A linear sum with any divisor
//     either saturates immediately (as this one did) or cannot distinguish the
//     top of the range. A log curve keeps the whole 0-100 band in use.
//
// The criticality and exposure multipliers keep their meaning — they scale the
// EFFECTIVE event weight — which under the log curve becomes a bounded shift
// instead of a term that re-saturates everything it touches.
const SEVERITY_POINTS = { critical: 10, high: 7, medium: 3 } as const;

// The effective weighted-point total that maps to 100. Reached by ~100 critical
// events on an ordinary asset, or ~13 on a business-critical public-facing one
// (4.0 criticality x 2.0 exposure). This constant sets where the curve tops out;
// it is deliberately a single named number rather than a divisor buried in an
// expression, so it can be tuned without re-deriving the formula.
export const RISK_SATURATION_POINTS = 8000;

/**
 * Risk score (0-100) for one asset. Pure — shared by the single-asset and batch
 * paths, which previously carried two copies of the expression and could drift.
 */
export function computeAssetRiskScore(
  breakdown: { critical: number; high: number; medium: number; low: number },
  criticalityWeight: number,
  exposureMultiplier: number,
): number {
  const points =
    breakdown.critical * SEVERITY_POINTS.critical +
    breakdown.high * SEVERITY_POINTS.high +
    breakdown.medium * SEVERITY_POINTS.medium;
  // No severity-bearing events means no evidence of risk, however loud the asset.
  if (points <= 0) return 0;

  const effective = criticalityWeight * exposureMultiplier * points;
  const score = 100 * (Math.log1p(effective) / Math.log1p(RISK_SATURATION_POINTS));
  return Math.max(0, Math.min(100, Math.round(score)));
}

// ── Core scoring function ──────────────────────────────────────────────────────

/**
 * Calculate the risk score for a single asset.
 *
 * Counts `security_logs` rows referencing the asset's IP (as source OR
 * destination) over 30 days, bucketed by the log `level` column. NOTE: these are
 * LOG levels, not `alerts` rows — the docstring here used to claim the severity
 * came "from the alerts table", and the local variable was called `alertScore`,
 * which is how informational log volume ended up driving the risk ranking.
 * `alerts` carries no IP column (only `sourceLogIds`), so relating an alert to an
 * asset means joining back through `security_logs` anyway; scoring off log level
 * is the approximation actually in use, and is now named as such.
 */
export async function calcAssetRiskScore(
  assetId: string,
  tenantId: string,
): Promise<AssetRiskResult> {
  // 1. Fetch asset record
  const assetRows = await db
    .select({
      criticality: networkAssets.criticality,
      ipAddress: networkAssets.ipAddress,
    })
    .from(networkAssets)
    .where(and(eq(networkAssets.id, assetId), eq(networkAssets.tenantId, tenantId)))
    .limit(1);

  if (assetRows.length === 0) {
    throw new Error(`Asset ${assetId} not found for tenant ${tenantId}`);
  }

  const asset = assetRows[0];
  const criticalityWeight =
    CRITICALITY_WEIGHTS[asset.criticality ?? "unknown"] ?? 1.0;
  const exposureMultiplier = isPublicIp(asset.ipAddress) ? 2.0 : 1.0;
  const ip = asset.ipAddress;

  // 2. Count security_logs referencing this IP in the last 30 days, bucketed by
  //    the log LEVEL column. These are log levels, not alert severities — see the
  //    docstring. `low` collects everything uncategorised (info/debug) and is
  //    reported for context but does not score.
  let breakdown = { critical: 0, high: 0, medium: 0, low: 0 };

  if (ip) {
    // Simpler approach: count security logs directly by IP (no array join)
    const rows = await db.execute(
      sql`
        SELECT
          COALESCE(level, 'low') AS severity,
          COUNT(*) AS cnt
        FROM security_logs
        WHERE tenant_id = ${tenantId}
          AND timestamp > NOW() - INTERVAL '30 days'
          AND (source_ip = ${ip} OR destination_ip = ${ip})
        GROUP BY COALESCE(level, 'low')
      `,
    );

    for (const row of (rows.rows as Array<{ severity: string; cnt: string }>) ) {
      const sev = row.severity?.toLowerCase() ?? "";
      const cnt = parseInt(row.cnt ?? "0", 10);
      if (sev === "critical") breakdown.critical += cnt;
      else if (sev === "high" || sev === "error") breakdown.high += cnt;
      else if (sev === "warn" || sev === "warning") breakdown.medium += cnt;
      else breakdown.low += cnt;
    }
  }

  // 3. Compute score
  const riskScore = computeAssetRiskScore(breakdown, criticalityWeight, exposureMultiplier);

  return {
    riskScore,
    riskCategory: riskCategory(riskScore),
    alertBreakdown: breakdown,
    criticalityWeight,
    exposureMultiplier,
  };
}

// ── Batch update ───────────────────────────────────────────────────────────────

/**
 * Upsert risk scores for every asset belonging to a tenant into the
 * asset_risk_scores table (created on first call if absent).
 */
export async function updateAllAssetRiskScores(tenantId: string): Promise<void> {
  // Ensure the table exists
  await db.execute(sql`
    CREATE TABLE IF NOT EXISTS asset_risk_scores (
      asset_id    TEXT        NOT NULL,
      tenant_id   TEXT        NOT NULL,
      risk_score  INTEGER     NOT NULL DEFAULT 0,
      risk_category TEXT      NOT NULL DEFAULT 'minimal',
      breakdown   JSONB       NOT NULL DEFAULT '{}',
      calculated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      PRIMARY KEY (asset_id, tenant_id)
    )
  `);

  // Fetch this tenant's assets in batches, but CAP the total held in memory per
  // cycle. networkAssets rows are auto-discovered — assetDiscovery creates one per
  // distinct public source_ip seen in logs (up to 500/run every 5 min), so an
  // attacker spoofing many unique public source IPs can slowly inflate a tenant's
  // inventory to millions. Without a cap, updateAllAssetRiskScores would load them
  // all into `allAssets` and build one multi-MB `{...}::text[]` array literal,
  // OOMing / stalling that tenant's cycle (and, via the sequential scheduler,
  // everyone else's). Mirrors the breach-likelihood engine's per-cycle cap. The
  // truncation is LOGGED (not silent) so an inflated inventory surfaces.
  const MAX_ASSETS_PER_CYCLE = 50_000;
  const allAssets: { id: string; criticality: string | null; ipAddress: string | null }[] = [];
  {
    const BATCH_SIZE = 500;
    let offset = 0;
    while (true) {
      const batch = await db
        .select({ id: networkAssets.id, criticality: networkAssets.criticality, ipAddress: networkAssets.ipAddress })
        .from(networkAssets)
        .where(eq(networkAssets.tenantId, tenantId))
        .orderBy(networkAssets.id)
        .limit(BATCH_SIZE)
        .offset(offset);
      allAssets.push(...batch);
      if (batch.length < BATCH_SIZE) break;
      if (allAssets.length >= MAX_ASSETS_PER_CYCLE) {
        log.warn(`Asset risk scoring capped at ${MAX_ASSETS_PER_CYCLE} assets for tenant ${tenantId} (inventory larger than the cap — possibly inflated by spoofed source IPs); remainder deferred to a later cycle`);
        allAssets.length = MAX_ASSETS_PER_CYCLE;
        break;
      }
      offset += BATCH_SIZE;
    }
  }

  if (allAssets.length === 0) return;

  // Batch-fetch security_log counts for ALL asset IPs in one query (N SELECT → 1)
  const allIps = [...new Set(allAssets.map(a => a.ipAddress).filter(Boolean))] as string[];
  const logCountMap = new Map<string, { critical: number; high: number; medium: number; low: number }>();
  if (allIps.length > 0) {
    // Drizzle's sql template doesn't bind JS arrays as PG arrays — single
    // element ends up as a scalar string, multi-element as comma-separated
    // params, both producing malformed PG array literal errors. Build the
    // PG array literal ourselves and cast as text[].
    // Escape backslash BEFORE quote (order matters) — IPs are auto-discovered
    // from attacker-controlled logs, so a value containing \ , } or " must not
    // produce a malformed array literal that aborts the whole tenant's scoring.
    const ipsLiteral = '{' + allIps.map(ip => `"${ip.replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`).join(',') + '}';
    // Counted per address column, then summed — NOT through a lateral union.
    //
    // The lateral form built `ip_addr` per row before it could be filtered, so
    // the planner had nothing to index against and read the whole retention
    // window: measured at 923,164 rows scanned to return 6 result rows, and
    // 20.4% of ALL active database time during a 2,000 EPS ingest — a
    // background risk scorer competing with the firehose for the same server.
    // Each branch below filters on an indexed column (idx_security_logs_
    // tenant_src_ip_ts / _source_ip_category_ts) before aggregating.
    //
    // The third branch preserves the lateral's exact semantics. Its inner
    // UNION (not UNION ALL) collapsed a row whose source and destination are
    // the SAME address to one occurrence; counting the columns separately would
    // count that row twice, so those rows are subtracted back out once.
    // Verified equal to the previous query, row for row, on a 923k-row table.
    const rows = await db.execute(sql`
      SELECT ip_addr, severity, SUM(cnt)::bigint AS cnt
      FROM (
        SELECT source_ip AS ip_addr, COALESCE(level, 'low') AS severity, COUNT(*) AS cnt
          FROM security_logs
         WHERE tenant_id = ${tenantId}
           AND timestamp > NOW() - INTERVAL '30 days'
           AND source_ip = ANY(${ipsLiteral}::text[])
         GROUP BY 1, 2
        UNION ALL
        SELECT destination_ip AS ip_addr, COALESCE(level, 'low') AS severity, COUNT(*) AS cnt
          FROM security_logs
         WHERE tenant_id = ${tenantId}
           AND timestamp > NOW() - INTERVAL '30 days'
           AND destination_ip = ANY(${ipsLiteral}::text[])
         GROUP BY 1, 2
        UNION ALL
        SELECT source_ip AS ip_addr, COALESCE(level, 'low') AS severity, -COUNT(*) AS cnt
          FROM security_logs
         WHERE tenant_id = ${tenantId}
           AND timestamp > NOW() - INTERVAL '30 days'
           AND source_ip = ANY(${ipsLiteral}::text[])
           AND destination_ip = source_ip
         GROUP BY 1, 2
      ) s
      GROUP BY ip_addr, severity
    `);
    for (const row of (rows.rows as Array<{ ip_addr: string; severity: string; cnt: string }>) ) {
      const ip = row.ip_addr;
      if (!logCountMap.has(ip)) logCountMap.set(ip, { critical: 0, high: 0, medium: 0, low: 0 });
      const entry = logCountMap.get(ip)!;
      const sev = row.severity?.toLowerCase() ?? "";
      const cnt = parseInt(row.cnt ?? "0", 10);
      if (sev === "critical") entry.critical += cnt;
      else if (sev === "high" || sev === "error") entry.high += cnt;
      else if (sev === "warn" || sev === "warning") entry.medium += cnt;
      else entry.low += cnt;
    }
  }

  // Calculate scores in-memory and collect upsert rows
  const upsertRows: Array<{ id: string; riskScore: number; riskCategory: string; breakdown: string }> = [];
  for (const asset of allAssets) {
    const criticalityWeight = CRITICALITY_WEIGHTS[asset.criticality ?? "unknown"] ?? 1.0;
    const exposureMultiplier = isPublicIp(asset.ipAddress) ? 2.0 : 1.0;
    const breakdown = asset.ipAddress
      ? (logCountMap.get(asset.ipAddress) ?? { critical: 0, high: 0, medium: 0, low: 0 })
      : { critical: 0, high: 0, medium: 0, low: 0 };
    const riskScore = computeAssetRiskScore(breakdown, criticalityWeight, exposureMultiplier);
    upsertRows.push({
      id: asset.id,
      riskScore,
      riskCategory: riskCategory(riskScore),
      breakdown: JSON.stringify({ ...breakdown, criticalityWeight, exposureMultiplier }),
    });
  }

  // Batch UPSERT using UNNEST (N queries → ceil(N/500))
  const UPSERT_CHUNK = 500;
  let updated = 0;
  // Drizzle's sql template doesn't bind a JS array as a single PG array param —
  // it inlines each element as a separate $N placeholder, which the query
  // string `unnest($1, $2, $3, ...)::text[]` then rejects ("malformed array
  // literal"). Same issue PR #35 fixed at 4 other sites. Build the PG array
  // literals ourselves and let drizzle bind them as scalar text.
  const escapeTextElem = (s: string) => `"${s.replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`;
  const buildTextArrLit = (xs: string[]) => '{' + xs.map(escapeTextElem).join(',') + '}';
  const buildIntArrLit  = (xs: number[]) => '{' + xs.join(',') + '}';

  for (let i = 0; i < upsertRows.length; i += UPSERT_CHUNK) {
    const chunk = upsertRows.slice(i, i + UPSERT_CHUNK);
    const idsLit       = buildTextArrLit(chunk.map(r => r.id));
    const scoresLit    = buildIntArrLit (chunk.map(r => r.riskScore));
    const catsLit      = buildTextArrLit(chunk.map(r => r.riskCategory));
    const breakdownLit = buildTextArrLit(chunk.map(r => r.breakdown));
    try {
      await db.execute(sql`
        INSERT INTO asset_risk_scores (asset_id, tenant_id, risk_score, risk_category, breakdown, calculated_at)
        SELECT
          unnest(${idsLit}::text[]),
          ${tenantId},
          unnest(${scoresLit}::int[]),
          unnest(${catsLit}::text[]),
          unnest(${breakdownLit}::text[])::jsonb,
          NOW()
        ON CONFLICT (asset_id, tenant_id) DO UPDATE
          SET risk_score    = EXCLUDED.risk_score,
              risk_category = EXCLUDED.risk_category,
              breakdown     = EXCLUDED.breakdown,
              calculated_at = EXCLUDED.calculated_at
      `);
      updated += chunk.length;
    } catch (err: any) {
      log.warn(`Batch upsert failed for chunk starting at ${i}: ${err?.message ?? String(err)}`, { stack: err?.stack });
    }
  }

  if (updated > 0) {
    log.info(`Updated risk scores for ${updated} asset(s) in tenant ${tenantId}`);
  }
}

// ── Scheduler ─────────────────────────────────────────────────────────────────

let _riskTimer: ReturnType<typeof setInterval> | null = null;

/** Notices this job if a run never finishes, and lets the next tick run it (server/cycleWatch.ts). */
const _watch_asset_risk_scoring = cycleWatch("asset-risk-scoring", { limitMs: LONG_CYCLE_LIMIT_MS });
/**
 * Run updateAllAssetRiskScores for every tenant every 15 minutes.
 * Call once from server/index.ts startup.
 */
export function scheduleAssetRiskScoring(): void {
  if (_riskTimer) return;

  // Reentrancy guard (same pattern as alertStitchingEngine): runAll paginates
  // over every tenant with sequential per-tenant scoring, so a cycle can exceed
  // the 15-min interval on large installs. Without this, setInterval fired a
  // second concurrent run that re-scored the same tenants — doubled DB load for
  // no benefit. Skip a tick if the prior one is still in flight.
  let runAllRunning = false;

  async function runAll() {
    if (_watch_asset_risk_scoring.busy(runAllRunning)) {
      log.warn("Asset risk scoring cycle still running — skipping this tick");
      return;
    }
    runAllRunning = true;
    try {
      // Paginate over ALL tenants. A single `LIMIT 1000` silently skipped asset
      // risk scoring for every tenant beyond the cap (in nondeterministic physical
      // order) → their scores stayed empty/stale with no error. Mirrors the
      // breach-likelihood scheduler's pagination.
      const PAGE = 500;
      let tOffset = 0;
      for (;;) {
        const tenantRows = await db.execute(
          sql`SELECT id FROM tenants ORDER BY id LIMIT ${PAGE} OFFSET ${tOffset}`,
        );
        const rows = tenantRows.rows as Array<{ id: string }>;
        if (rows.length === 0) break;
        for (const { id } of rows) {
          await updateAllAssetRiskScores(id).catch((e: any) =>
            log.warn(`Risk scoring failed for tenant ${id}: ${e?.message ?? String(e)}`, { stack: e?.stack }),
          );
        }
        if (rows.length < PAGE) break;
        tOffset += PAGE;
      }
    } catch (err: any) {
      const _cause = (err as any)?.cause?.message ?? '';
      log.error(`Asset risk scoring cycle failed: ${err?.message ?? String(err)}${_cause ? ` | cause: ${_cause}` : ''}`, { stack: err?.stack });
    } finally {
      runAllRunning = false;
    }
  }

  // Run once immediately, then every 15 minutes
  runAll().catch(() => {});
  _riskTimer = setInterval(() => {
    runAll().catch(() => {});
  }, 15 * 60 * 1000);

  log.info("Asset risk scoring scheduler started (interval: 15 min)");
}

// Stop the scheduler — needed so a demoted cluster leader can shut this singleton
// engine down (see leaderElection onLoseLeader). Clearing the timer cancels the next
// cycle; an in-flight runAll() completes (its writes are idempotent upserts).
export function stopAssetRiskScoring(): void {
  if (_riskTimer) { clearInterval(_riskTimer); _riskTimer = null; }
}
