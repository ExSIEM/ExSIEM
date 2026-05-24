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
  `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_security_logs_user_trgm ON security_logs USING gin (\"user\" gin_trgm_ops) WHERE \"user\" IS NOT NULL`,
  `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_security_logs_category_trgm ON security_logs USING gin (category gin_trgm_ops)`,
  `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_security_logs_errors_only ON security_logs (tenant_id, timestamp DESC) WHERE level IN ('error', 'warn')`,
  `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_security_logs_tenant_user_ts ON security_logs (tenant_id, \"user\", timestamp DESC) WHERE \"user\" IS NOT NULL`,
  `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_security_logs_tenant_srcip_ts ON security_logs (tenant_id, source_ip, timestamp DESC) WHERE source_ip IS NOT NULL`,
  `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_security_logs_threat_score ON security_logs (tenant_id, threat_score DESC) WHERE threat_score IS NOT NULL`,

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
  // Deduplication: unique partial index on fingerprint (non-NULL only) prevents duplicate
  // alert rows when multiple cluster workers fire for the same rule+IP in the same 5-min window
  `CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS idx_alerts_fingerprint_uniq ON alerts (fingerprint) WHERE fingerprint IS NOT NULL`,

  // Network assets — unique per (tenant, ip) prevents duplicate discovery records
  `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_network_assets_tenant ON network_assets (tenant_id)`,
  `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_network_assets_ip ON network_assets (ip_address)`,
  `CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS idx_network_assets_tenant_ip ON network_assets (tenant_id, ip_address) WHERE tenant_id IS NOT NULL AND ip_address IS NOT NULL`,

  // Entity profiles — unique lookup by (tenant, type, value) for O(1) lookup and race-safe upsert
  `CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS idx_entity_profiles_tenant_type_value ON entity_profiles (tenant_id, entity_type, normalized_value)`,

  // Credential breaches — unique per (domain, source, email_hash) to prevent duplicate breach records
  `CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS idx_cred_breaches_dedup ON credential_breaches (domain_id, breach_source, email_hash) WHERE email_hash IS NOT NULL`,

  // Login events (UEBA reads these every 5 min)
  `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_login_events_tenant_created ON login_events (tenant_id, created_at DESC)`,

  // Auto-vacuum tuning for high-write tables
  `ALTER TABLE security_logs SET (autovacuum_vacuum_scale_factor = 0.01, autovacuum_analyze_scale_factor = 0.005)`,
  `ALTER TABLE login_events SET (autovacuum_vacuum_scale_factor = 0.05, autovacuum_analyze_scale_factor = 0.02)`,
  `ALTER TABLE alerts SET (autovacuum_vacuum_scale_factor = 0.05, autovacuum_analyze_scale_factor = 0.02)`,

  // Cloud API polling columns (added in v0.9 — safe to run on existing DBs)
  `ALTER TABLE log_ingestion_sources ADD COLUMN IF NOT EXISTS poll_interval_minutes integer DEFAULT 5`,
  `ALTER TABLE log_ingestion_sources ADD COLUMN IF NOT EXISTS last_polled_at timestamp`,
  `ALTER TABLE log_ingestion_sources ADD COLUMN IF NOT EXISTS poll_cursor text`,
  `ALTER TABLE log_ingestion_sources ADD COLUMN IF NOT EXISTS poll_credentials jsonb`,
  // Device IP/CIDR metadata for shared syslog listeners (added when port uniqueness was removed)
  `ALTER TABLE log_ingestion_sources ADD COLUMN IF NOT EXISTS source_ip text`,
  `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_log_sources_poll ON log_ingestion_sources (last_polled_at) WHERE source_type = 'cloud_api' AND is_active = true`,

  // Composite trgm indexes for ExQL multi-field full-text searches
  `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_security_logs_source_trgm ON security_logs USING gin (source gin_trgm_ops)`,
  `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_ioc_entries_value_trgm ON ioc_entries USING gin (value gin_trgm_ops)`,
  `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_alerts_title_trgm ON alerts USING gin (title gin_trgm_ops) WHERE title IS NOT NULL`,
  `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_offenses_title_trgm ON offenses USING gin (title gin_trgm_ops) WHERE title IS NOT NULL`,

  // Covering indexes for the most common ExQL log list query pattern:
  // tenant_id + timestamp DESC + (level, category, source) — avoids heap fetches for filter-only queries
  `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_security_logs_cover_list ON security_logs (tenant_id, timestamp DESC) INCLUDE (level, category, source, source_ip, message)`,

  // Partial index for active/recent high-severity data (most frequent dashboard query)
  `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_security_logs_hot_critical ON security_logs (tenant_id, timestamp DESC) WHERE level IN ('error', 'warn') AND ai_priority_score > 0.7`,

  // Covering index for category-based queries (ExQL category filter)
  `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_security_logs_tenant_cat_ts ON security_logs (tenant_id, category, timestamp DESC) INCLUDE (source, source_ip, level, message)`,

  // Composite for source IP + tenant (CIDR / IP lookups)
  `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_security_logs_tenant_srcip_cat ON security_logs (tenant_id, source_ip, category, timestamp DESC) WHERE source_ip IS NOT NULL`,

  // Protocol + action filters (firewall, network queries)
  `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_security_logs_proto_action ON security_logs (tenant_id, protocol, action, timestamp DESC) WHERE protocol IS NOT NULL`,

  // Port-based queries (port range lookups)
  `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_security_logs_port ON security_logs (tenant_id, port, timestamp DESC) WHERE port IS NOT NULL`,

  // Alerts: status + tenant for dashboard COUNT queries
  `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_alerts_tenant_status_sev ON alerts (tenant_id, status, severity, created_at DESC)`,

  // Offenses: status for dashboard COUNT queries
  `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_offenses_tenant_status ON offenses (tenant_id, status, created_at DESC)`,
];

// PostgreSQL session-level performance settings applied once at startup.
// These configure the connected role/database for optimal SIEM query performance.
const PG_PERF_SETTINGS = [
  // Allow in-memory sorts for ExQL aggregations up to 256 MB before spilling to disk
  `ALTER DATABASE CURRENT_DATABASE() SET work_mem = '${process.env.PG_WORK_MEM ?? "64MB"}'`,
  // Improve planner accuracy for large tables
  `ALTER DATABASE CURRENT_DATABASE() SET default_statistics_target = 200`,
  // SSD hint: random I/O is nearly as cheap as sequential (reduces planner's seq-scan preference)
  `ALTER DATABASE CURRENT_DATABASE() SET random_page_cost = 1.2`,
  // Larger WAL buffers absorb write bursts; especially valuable at high EPS
  `ALTER DATABASE CURRENT_DATABASE() SET wal_buffers = '${process.env.PG_WAL_BUFFERS ?? "64MB"}'`,
  // Spread checkpoints smoothly (reduces I/O spikes during checkpoint)
  `ALTER DATABASE CURRENT_DATABASE() SET checkpoint_completion_target = 0.9`,
  `ALTER DATABASE CURRENT_DATABASE() SET effective_cache_size = '${process.env.PG_EFFECTIVE_CACHE ?? "8GB"}'`,
  `ALTER DATABASE CURRENT_DATABASE() SET max_parallel_workers_per_gather = 4`,
  `ALTER DATABASE CURRENT_DATABASE() SET max_parallel_workers = 8`,
  `ALTER DATABASE CURRENT_DATABASE() SET parallel_tuple_cost = 0.01`,
  `ALTER DATABASE CURRENT_DATABASE() SET parallel_setup_cost = 100`,
  `ALTER DATABASE CURRENT_DATABASE() SET enable_partitionwise_aggregate = on`,
  `ALTER DATABASE CURRENT_DATABASE() SET jit = on`,
  `ALTER DATABASE CURRENT_DATABASE() SET synchronous_commit = 'off'`,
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
          dlog.warn(`${stmt.substring(0, 80)}... → ${err instanceof Error ? err.message : String(err)}`);
        }
      }
    }
  }

  if (applied > 0) {
    dlog.info(`Applied ${applied} database optimizations (${errors} skipped)`);
  }

  // Apply PostgreSQL performance settings (fail silently — may require superuser)
  for (const stmt of PG_PERF_SETTINGS) {
    try {
      await db.execute(sql.raw(stmt));
    } catch { /* requires superuser or not supported on managed DB */ }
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

// ── BRIN index for time-range queries ─────────────────────────────────────────
// BRIN is 100-1000x smaller than BTree for append-only timestamp columns and
// gives fast range scans when data is physically ordered by insert time.
const BRIN_INDEXES = [
  `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_security_logs_ts_brin ON security_logs USING BRIN (timestamp) WITH (pages_per_range = 32)`,
  `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_security_logs_created_brin ON security_logs USING BRIN (created_at) WITH (pages_per_range = 32)`,
];

export async function optimizeBrinIndexes(): Promise<void> {
  for (const stmt of BRIN_INDEXES) {
    try { await db.execute(sql.raw(stmt)); } catch {}
  }
}

// ── Daily partition manager ────────────────────────────────────────────────────
// Creates child partitions for security_logs by day (if table is already partitioned).
// Runs on startup and again every night at midnight.
// Safely no-ops if table is not partitioned (default install).

export async function ensureDailyPartitions(daysAhead = 7): Promise<void> {
  try {
    // Check if security_logs is a partitioned table
    const [{ isPartitioned }] = await db.execute(sql.raw(`
      SELECT EXISTS(
        SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE c.relname = 'security_logs' AND c.relkind = 'p' AND n.nspname = 'public'
      ) AS "isPartitioned"
    `)) as any;
    if (!isPartitioned) return; // not partitioned — nothing to do

    const DATE_RE = /^\d{4}-\d{2}-\d{2}$/;
    for (let i = 0; i <= daysAhead; i++) {
      const d = new Date();
      d.setDate(d.getDate() + i);
      const start = d.toISOString().slice(0, 10);
      const end   = new Date(d.getTime() + 86_400_000).toISOString().slice(0, 10);
      // Validate date format before embedding in DDL — partition bounds cannot be parameterized
      if (!DATE_RE.test(start) || !DATE_RE.test(end)) continue;
      const safeName = `security_logs_${start.replace(/-/g, '_')}`;
      if (!/^security_logs_\d{4}_\d{2}_\d{2}$/.test(safeName)) continue;
      await db.execute(sql.raw(
        `CREATE TABLE IF NOT EXISTS ${safeName} PARTITION OF security_logs FOR VALUES FROM ('${start}') TO ('${end}')`
      )).catch(() => {}); // already exists = fine
    }
  } catch { /* non-partitioned or pg error — silently skip */ }
}

let _partitionTimer: NodeJS.Timeout | null = null;

/** Schedule nightly partition creation. Call once on server startup. */
export function startPartitionScheduler(): void {
  if (_partitionTimer) return;
  ensureDailyPartitions(7).catch(() => {});
  const msUntilMidnight = () => {
    const now = new Date();
    const midnight = new Date(now); midnight.setHours(24, 0, 0, 0);
    return midnight.getTime() - now.getTime();
  };
  const scheduleNext = () => {
    _partitionTimer = setTimeout(() => {
      ensureDailyPartitions(7).catch(() => {});
      scheduleNext();
    }, msUntilMidnight());
    _partitionTimer.unref();
  };
  scheduleNext();
}
