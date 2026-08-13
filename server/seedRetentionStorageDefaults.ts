import { db } from "./db";
import { sql } from "drizzle-orm";
import { createChildLogger } from "./logger";

const seedLog = createChildLogger("seed-retention-storage");

/**
 * Out-of-box retention policy + storage config.
 *
 * A fresh install had NO retention_policies row and NO log_storage_configs row.
 * Everything still ran — the retention engine falls back to hardcoded windows
 * and GET /api/storage/config synthesizes an unsaved local-backend default —
 * but the consoles showed it as absence: the Retention page rendered no
 * "Active Policy" card and an empty policy list, and the Storage page's config
 * was a phantom that only became a real row once an admin pressed Save. An
 * operator reading either page concluded retention and storage were not
 * configured at all, when in truth undocumented defaults were governing their
 * data.
 *
 * Seed both as REAL rows so what governs the data is visible and editable:
 *
 * - One platform-wide default retention policy (tenant_id NULL, is_default
 *   true). The day windows are exactly the schema column defaults, which are
 *   also the retention engine's resolveRetention() fallbacks — so seeding
 *   changes NO enforcement behavior. auto_delete_enabled stays false: purging
 *   remains an explicit opt-in, never something a seeder turns on.
 *
 * - One local-backend log_storage_configs row per tenant that lacks one, all
 *   columns taking their schema defaults (local backend, encryption +
 *   compression on, parquet, hot 7d / cold 90d / archive 365d) — the same
 *   values the GET route was already synthesizing.
 *
 * Both statements are idempotent single INSERT … WHERE NOT EXISTS, safe to run
 * on every boot (and cheap: they no-op after the first run). The policy insert
 * also refuses to run when ANY platform-wide or default policy exists — if an
 * admin deliberately reshaped the policy landscape, a restart must not
 * resurrect "Platform Default" behind their back.
 */
export async function seedRetentionAndStorageDefaults(): Promise<{ policySeeded: boolean; configsSeeded: number }> {
  const rowCountOf = (r: any): number => Number(r?.rowCount ?? 0);

  const polRes = await db.execute(sql`
    INSERT INTO retention_policies (
      name, description, is_default, tenant_id,
      ioc_retention_days, offense_retention_days, log_retention_days,
      hot_retention_hours, warm_retention_days, cold_retention_days, frozen_retention_days,
      alert_retention_days, report_retention_days, ai_insight_retention_days,
      auto_delete_enabled, created_by
    )
    SELECT
      'Platform Default',
      'Out-of-box retention windows applied to every tenant without its own policy. Auto-delete is OFF: nothing is purged until an admin explicitly enables it.',
      true, NULL,
      90, 365, 90,
      24, 7, 180, 0,
      180, 730, 365,
      false, 'system'
    WHERE NOT EXISTS (
      SELECT 1 FROM retention_policies
      WHERE is_default = true OR tenant_id IS NULL OR name = 'Platform Default'
    )
  `);
  const policySeeded = rowCountOf(polRes) > 0;
  if (policySeeded) seedLog.info("Seeded platform-default retention policy (auto-delete off)");

  const cfgRes = await db.execute(sql`
    INSERT INTO log_storage_configs (tenant_id)
    SELECT t.id FROM tenants t
    WHERE NOT EXISTS (
      SELECT 1 FROM log_storage_configs c WHERE c.tenant_id = t.id
    )
  `);
  const configsSeeded = rowCountOf(cfgRes);
  if (configsSeeded > 0) seedLog.info(`Seeded default local-storage config for ${configsSeeded} tenant(s)`);

  return { policySeeded, configsSeeded };
}
