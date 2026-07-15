/**
 * Asset Risk Scoring Engine
 * Formula: riskScore = criticalityWeight × alertScore × exposureMultiplier
 * Normalized to 0–100.
 */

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

// ── Core scoring function ──────────────────────────────────────────────────────

/**
 * Calculate the risk score for a single asset.
 * Uses securityLogs (which has source_ip / destination_ip) joined via alert severity
 * from the alerts table via the tenant's recent alert counts against this IP.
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

  // 2. Count alerts linked to this asset's IP in the last 30 days (by severity).
  //    We query securityLogs (which carries source_ip / destination_ip) and aggregate
  //    via the same tenant + 30-day window used in the task spec.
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
  const alertScore =
    breakdown.critical * 10 +
    breakdown.high * 7 +
    breakdown.medium * 3 +
    breakdown.low * 1;

  const rawScore = criticalityWeight * alertScore * exposureMultiplier;
  const riskScore = Math.min(100, Math.round(rawScore / 5));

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
    const rows = await db.execute(sql`
      SELECT
        ip_addr,
        COALESCE(level, 'low') AS severity,
        COUNT(*) AS cnt
      FROM security_logs
      CROSS JOIN LATERAL (
        SELECT source_ip AS ip_addr WHERE source_ip IS NOT NULL
        UNION
        SELECT destination_ip AS ip_addr WHERE destination_ip IS NOT NULL
      ) AS t
      WHERE tenant_id = ${tenantId}
        AND timestamp > NOW() - INTERVAL '30 days'
        AND ip_addr = ANY(${ipsLiteral}::text[])
      GROUP BY ip_addr, COALESCE(level, 'low')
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
    const alertScore = breakdown.critical * 10 + breakdown.high * 7 + breakdown.medium * 3 + breakdown.low;
    const rawScore = criticalityWeight * alertScore * exposureMultiplier;
    const riskScore = Math.min(100, Math.round(rawScore / 5));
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

/**
 * Run updateAllAssetRiskScores for every tenant every 15 minutes.
 * Call once from server/index.ts startup.
 */
export function scheduleAssetRiskScoring(): void {
  if (_riskTimer) return;

  async function runAll() {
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
