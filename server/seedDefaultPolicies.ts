import { db } from "./db";
import { sql } from "drizzle-orm";
import { createChildLogger } from "./logger";

const log = createChildLogger("seed-policies");

/**
 * Install-time defaults for retention + log storage configuration.
 *
 * Before this, a fresh install had NO persisted policy rows at all: the
 * retention/tiering engines silently fell back to hard-coded defaults, the
 * Retention Settings page listed nothing (operators couldn't see — let alone
 * edit — the windows actually being enforced), and GET /api/storage/config
 * fabricated an unsaved in-memory config on every request.
 *
 * Seeded values MIRROR the engines' fallback defaults exactly
 * (retentionEngine.resolveRetention, storageTieringEngine.DEFAULT_CONFIG,
 * shared/schema.ts column defaults), so seeding changes no enforcement
 * behavior — it makes the existing behavior visible and editable.
 * auto_delete_enabled stays FALSE: destructive purge remains an explicit
 * operator opt-in, exactly as the engines' fail-safe demands.
 */

/** Fixed id so concurrent workers racing at boot can't create duplicates. */
const DEFAULT_RETENTION_POLICY_ID = "default-retention-policy";

export async function seedDefaultRetentionPolicy(): Promise<void> {
  try {
    // Seed ONLY into an empty table (true fresh install). An operator who
    // deleted the default policy — or built their own set — is respected:
    // we never re-add rows to a table they've touched.
    await db.execute(sql`
      INSERT INTO retention_policies (
        id, name, description, is_default, tenant_id,
        ioc_retention_days, offense_retention_days, log_retention_days,
        hot_retention_hours, warm_retention_days, cold_retention_days, frozen_retention_days,
        alert_retention_days, report_retention_days, ai_insight_retention_days,
        auto_delete_enabled, created_by
      )
      SELECT
        ${DEFAULT_RETENTION_POLICY_ID}, 'Default Retention Policy',
        'Platform default seeded at install. Governs every tenant without a tenant-specific policy. Auto-delete is OFF: nothing is purged until an operator explicitly enables it.',
        true, NULL,
        90, 365, 90,
        24, 7, 180, 0,
        180, 730, 365,
        false, 'system'
      WHERE NOT EXISTS (SELECT 1 FROM retention_policies)
      ON CONFLICT (id) DO NOTHING
    `);
  } catch (err: any) {
    log.warn(`default retention policy seed skipped: ${err?.message ?? String(err)}`);
  }
}

export async function seedDefaultStorageConfig(tenantId: string): Promise<void> {
  if (!tenantId) return;
  try {
    // One config row per tenant. Enforce that with a unique index (best-effort:
    // a legacy install with duplicate rows just skips the index and relies on
    // the NOT EXISTS guard + limit(1) readers).
    await db.execute(sql`
      CREATE UNIQUE INDEX IF NOT EXISTS log_storage_configs_tenant_uniq
      ON log_storage_configs (tenant_id)
    `).catch(() => {});
    // Every other column has a schema default (local backend, /logs, encryption
    // on, compression on at level 3, hot 7d / cold 90d / archive 365d,
    // auto-tiering on) — the same values GET /api/storage/config previously
    // invented per-request without persisting.
    await db.execute(sql`
      INSERT INTO log_storage_configs (tenant_id)
      SELECT ${tenantId}
      WHERE NOT EXISTS (SELECT 1 FROM log_storage_configs WHERE tenant_id = ${tenantId})
      ON CONFLICT DO NOTHING
    `);
  } catch (err: any) {
    log.warn(`default storage config seed skipped for tenant ${tenantId}: ${err?.message ?? String(err)}`);
  }
}

/** Boot-time entry point: global retention default + default tenant's storage config. */
export async function seedDefaultPolicies(defaultTenantId: string): Promise<void> {
  await seedDefaultRetentionPolicy();
  await seedDefaultStorageConfig(defaultTenantId);
}
