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
  /^::1$/,
  /^fe80:/i,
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

  // Fetch asset IDs for this tenant in batches to avoid loading all rows into memory
  const BATCH_SIZE = 500;
  let offset = 0;
  const assets: { id: string }[] = [];
  while (true) {
    const batch = await db
      .select({ id: networkAssets.id })
      .from(networkAssets)
      .where(eq(networkAssets.tenantId, tenantId))
      .limit(BATCH_SIZE)
      .offset(offset);
    assets.push(...batch);
    if (batch.length < BATCH_SIZE) break;
    offset += BATCH_SIZE;
  }

  let updated = 0;
  for (const { id } of assets) {
    try {
      const result = await calcAssetRiskScore(id, tenantId);
      await db.execute(sql`
        INSERT INTO asset_risk_scores (asset_id, tenant_id, risk_score, risk_category, breakdown, calculated_at)
        VALUES (
          ${id},
          ${tenantId},
          ${result.riskScore},
          ${result.riskCategory},
          ${JSON.stringify({
            ...result.alertBreakdown,
            criticalityWeight: result.criticalityWeight,
            exposureMultiplier: result.exposureMultiplier,
          })}::jsonb,
          NOW()
        )
        ON CONFLICT (asset_id, tenant_id) DO UPDATE
          SET risk_score    = EXCLUDED.risk_score,
              risk_category = EXCLUDED.risk_category,
              breakdown     = EXCLUDED.breakdown,
              calculated_at = EXCLUDED.calculated_at
      `);
      updated++;
    } catch (err: any) {
      log.warn(`Failed to score asset ${id} (tenant=${tenantId}): ${err?.message ?? String(err)}`, { stack: err?.stack });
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
      const tenantRows = await db.execute(
        sql`SELECT id FROM tenants LIMIT 1000`,
      );
      for (const { id } of (tenantRows.rows as Array<{ id: string }>) ) {
        await updateAllAssetRiskScores(id).catch((e: any) =>
          log.warn(`Risk scoring failed for tenant ${id}: ${e?.message ?? String(e)}`, { stack: e?.stack }),
        );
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
