import { createChildLogger } from "./logger";
const dlog = createChildLogger("db-optimize");
/**
 * ExSIEM Database Auto-Optimization v0.1.0
 *
 * Runs on server startup to ensure performance indexes exist.
 * Safe to run multiple times — all statements use IF NOT EXISTS.
 * Also enables pg_trgm extension for fast text search.
 */

import { db } from "./db";
import { sql } from "drizzle-orm";

const CRITICAL_INDEXES = [
  // pg_trgm extension for ILIKE performance
  `CREATE EXTENSION IF NOT EXISTS pg_trgm`,

  // securityLogs — the most queried table
  `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_security_logs_level ON security_logs (level)`,
  `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_security_logs_source ON security_logs (source)`,
  `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_security_logs_source_ip ON security_logs (source_ip) WHERE source_ip IS NOT NULL`,
  `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_security_logs_category ON security_logs (category)`,
  `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_security_logs_tenant_level_ts ON security_logs (tenant_id, level, timestamp DESC)`,
  `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_security_logs_message_trgm ON security_logs USING gin (message gin_trgm_ops)`,
  `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_security_logs_errors_only ON security_logs (tenant_id, timestamp DESC) WHERE level IN ('error', 'warn')`,

  // IOC entries
  `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_ioc_entries_tenant ON ioc_entries (tenant_id)`,
  `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_ioc_entries_value ON ioc_entries (value)`,
  `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_ioc_entries_type ON ioc_entries (type)`,

  // Correlation rules
  `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_correlation_rules_tenant_enabled ON correlation_rules (tenant_id, is_enabled) WHERE is_enabled = true`,

  // SOAR
  `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_soar_playbooks_tenant ON soar_playbooks (tenant_id, is_enabled)`,
  `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_soar_playbooks_trigger ON soar_playbooks (trigger_type) WHERE is_enabled = true`,
  `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_soar_exec_tenant ON soar_playbook_executions (tenant_id, created_at DESC)`,

  // UEBA
  `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_ueba_profiles_tenant ON ueba_user_profiles (tenant_id)`,
  `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_ueba_profiles_risk ON ueba_user_profiles (risk_score DESC)`,
  `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_ueba_anomalies_tenant ON ueba_anomalies (tenant_id, detected_at DESC)`,
  `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_ueba_anomalies_status ON ueba_anomalies (status) WHERE status = 'new'`,

  // Credential breaches
  `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_cred_breaches_domain ON credential_breaches (domain_id, discovered_at DESC)`,
  `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_cred_breaches_dedup ON credential_breaches (domain_id, breach_source, email_hash)`,
  `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_cred_domains_next_check ON credential_monitoring_domains (next_check_at) WHERE is_active = true`,

  // Alerts
  `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_alerts_created_at ON alerts (created_at DESC)`,
  `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_alerts_dashboard ON alerts (tenant_id, status, severity, created_at DESC)`,

  // Network assets
  `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_network_assets_tenant ON network_assets (tenant_id)`,
  `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_network_assets_ip ON network_assets (ip_address)`,

  // Login events (UEBA reads these every 5 min)
  `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_login_events_tenant_created ON login_events (tenant_id, created_at DESC)`,

  // Auto-vacuum tuning for high-write tables
  `ALTER TABLE security_logs SET (autovacuum_vacuum_scale_factor = 0.01, autovacuum_analyze_scale_factor = 0.005)`,
  `ALTER TABLE login_events SET (autovacuum_vacuum_scale_factor = 0.05, autovacuum_analyze_scale_factor = 0.02)`,
  `ALTER TABLE alerts SET (autovacuum_vacuum_scale_factor = 0.05, autovacuum_analyze_scale_factor = 0.02)`,
];

export async function optimizeDatabase(): Promise<{ applied: number; errors: number }> {
  let applied = 0;
  let errors = 0;

  for (const stmt of CRITICAL_INDEXES) {
    try {
      // CONCURRENTLY can't run inside a transaction, so use raw execute
      await db.execute(sql.raw(stmt));
      applied++;
    } catch (err: any) {
      // "already exists" is fine — that's the IF NOT EXISTS working
      if (!err.message?.includes("already exists") && !err.message?.includes("CONCURRENTLY")) {
        errors++;
        // Don't log pg_trgm failures (might not be available)
        if (!stmt.includes("pg_trgm")) {
          dlog.warn(`${stmt.substring(0, 80)}... → ${err.message}`);
        }
      }
    }
  }

  if (applied > 0) {
    dlog.info(`Applied ${applied} database optimizations (${errors} skipped)`);
  }

  return { applied, errors };
}

// Additional artifact indexes added in artifact lifecycle update
const ARTIFACT_INDEXES = [
  `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_offense_artifacts_value ON offense_artifacts (value)`,
  `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_offense_artifacts_tenant_value ON offense_artifacts (tenant_id, value)`,
  `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_offense_artifacts_expires ON offense_artifacts (expires_at) WHERE expires_at IS NOT NULL`,
  `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_offense_artifacts_relevance ON offense_artifacts (relevance_score DESC)`,
];

// Run after main optimization
export async function optimizeArtifactIndexes(): Promise<void> {
  for (const stmt of ARTIFACT_INDEXES) {
    try {
      await db.execute(sql.raw(stmt));
    } catch {}
  }
}
