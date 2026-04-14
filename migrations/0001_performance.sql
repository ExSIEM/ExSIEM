-- ExSIEM v0.1.0 Database Performance Optimization
-- Run this after initial schema creation: psql -d exsiem_db -f migrations/0001_performance.sql
-- 
-- This migration adds:
--   1. Missing indexes on 14+ tables (SIEM query patterns)
--   2. GIN trigram index for full-text search on security_logs.message
--   3. Partial indexes for hot-path queries
--   4. Composite indexes for multi-column filters
--   5. PostgreSQL configuration recommendations (as comments)
--
-- At 100K+ EPS, these indexes are the difference between
-- millisecond queries and multi-second table scans.

-- ══════════════════════════════════════════════════════════════════════════════
-- EXTENSION: pg_trgm for fast ILIKE text search
-- ══════════════════════════════════════════════════════════════════════════════

CREATE EXTENSION IF NOT EXISTS pg_trgm;

-- ══════════════════════════════════════════════════════════════════════════════
-- security_logs — THE critical table (billions of rows at scale)
-- ══════════════════════════════════════════════════════════════════════════════

-- Existing: idx_security_logs_tenant_timestamp, idx_security_logs_storage_tier, idx_security_logs_priority

-- Fast filtering by level (error/warn/info/debug)
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_security_logs_level 
  ON security_logs (level);

-- Fast filtering by source
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_security_logs_source 
  ON security_logs (source);

-- IP-based lookups (incident investigation)
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_security_logs_source_ip 
  ON security_logs (source_ip) WHERE source_ip IS NOT NULL;

CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_security_logs_dest_ip 
  ON security_logs (destination_ip) WHERE destination_ip IS NOT NULL;

-- Category filtering
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_security_logs_category 
  ON security_logs (category);

-- Composite: tenant + level + timestamp (most common query pattern)
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_security_logs_tenant_level_ts 
  ON security_logs (tenant_id, level, timestamp DESC);

-- Composite: tenant + source + timestamp 
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_security_logs_tenant_source_ts 
  ON security_logs (tenant_id, source, timestamp DESC);

-- GIN trigram index for ILIKE text search on message (the BIG one)
-- This turns "WHERE message ILIKE '%brute force%'" from full table scan to index scan
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_security_logs_message_trgm 
  ON security_logs USING gin (message gin_trgm_ops);

-- Partial index: only error/warn logs (most queried subset, ~10% of total)
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_security_logs_errors_only 
  ON security_logs (tenant_id, timestamp DESC) 
  WHERE level IN ('error', 'warn');

-- Ingestion batch tracking
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_security_logs_batch_id 
  ON security_logs (ingest_batch_id) WHERE ingest_batch_id IS NOT NULL;

-- AI triage status
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_security_logs_ai_triage 
  ON security_logs (ai_triaged_at) WHERE ai_triaged_at IS NULL AND is_security_relevant = true;

-- ══════════════════════════════════════════════════════════════════════════════
-- ioc_entries — Indicator of Compromise lookups must be instant
-- ══════════════════════════════════════════════════════════════════════════════

CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_ioc_entries_tenant 
  ON ioc_entries (tenant_id);

CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_ioc_entries_type 
  ON ioc_entries (type);

CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_ioc_entries_value 
  ON ioc_entries (value);

CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_ioc_entries_tenant_type 
  ON ioc_entries (tenant_id, type);

CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_ioc_entries_last_seen 
  ON ioc_entries (last_seen DESC);

CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_ioc_entries_value_trgm 
  ON ioc_entries USING gin (value gin_trgm_ops);

-- ══════════════════════════════════════════════════════════════════════════════
-- correlation_rules — loaded every 30 seconds by the pipeline
-- ══════════════════════════════════════════════════════════════════════════════

CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_correlation_rules_tenant_enabled 
  ON correlation_rules (tenant_id, is_enabled) WHERE is_enabled = true;

CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_correlation_rules_type 
  ON correlation_rules (rule_type);

-- ══════════════════════════════════════════════════════════════════════════════
-- alerts — queried by severity, status, tenant constantly
-- ══════════════════════════════════════════════════════════════════════════════

-- Existing: idx_alerts_tenant_status, idx_alerts_severity, idx_alerts_fingerprint

CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_alerts_created_at 
  ON alerts (created_at DESC);

CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_alerts_correlation_rule 
  ON alerts (correlation_rule_id) WHERE correlation_rule_id IS NOT NULL;

CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_alerts_offense 
  ON alerts (offense_id) WHERE offense_id IS NOT NULL;

-- Composite for dashboard: tenant + status + severity + time
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_alerts_dashboard 
  ON alerts (tenant_id, status, severity, created_at DESC);

-- ══════════════════════════════════════════════════════════════════════════════
-- SOAR playbooks and executions
-- ══════════════════════════════════════════════════════════════════════════════

CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_soar_playbooks_tenant_enabled 
  ON soar_playbooks (tenant_id, is_enabled);

CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_soar_playbooks_trigger 
  ON soar_playbooks (trigger_type) WHERE is_enabled = true;

CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_soar_executions_playbook 
  ON soar_playbook_executions (playbook_id, created_at DESC);

CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_soar_executions_tenant 
  ON soar_playbook_executions (tenant_id, created_at DESC);

CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_soar_executions_status 
  ON soar_playbook_executions (status);

CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_soar_steps_playbook 
  ON soar_playbook_steps (playbook_id, step_order);

-- ══════════════════════════════════════════════════════════════════════════════
-- UEBA tables
-- ══════════════════════════════════════════════════════════════════════════════

CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_ueba_profiles_tenant 
  ON ueba_user_profiles (tenant_id);

CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_ueba_profiles_risk 
  ON ueba_user_profiles (risk_score DESC);

CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_ueba_profiles_risk_level 
  ON ueba_user_profiles (tenant_id, risk_level);

CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_ueba_profiles_user 
  ON ueba_user_profiles (user_id);

CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_ueba_anomalies_tenant 
  ON ueba_anomalies (tenant_id, detected_at DESC);

CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_ueba_anomalies_profile 
  ON ueba_anomalies (user_profile_id, detected_at DESC);

CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_ueba_anomalies_type 
  ON ueba_anomalies (anomaly_type);

CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_ueba_anomalies_status 
  ON ueba_anomalies (status) WHERE status = 'new';

CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_ueba_risk_rules_tenant 
  ON ueba_risk_rules (tenant_id, is_enabled);

-- ══════════════════════════════════════════════════════════════════════════════
-- Credential monitoring / Dark web
-- ══════════════════════════════════════════════════════════════════════════════

CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_cred_domains_tenant 
  ON credential_monitoring_domains (tenant_id);

CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_cred_domains_next_check 
  ON credential_monitoring_domains (next_check_at) WHERE is_active = true;

CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_cred_breaches_domain 
  ON credential_breaches (domain_id, discovered_at DESC);

CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_cred_breaches_tenant 
  ON credential_breaches (tenant_id, status);

CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_cred_breaches_dedup 
  ON credential_breaches (domain_id, breach_source, email_hash);

CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_dark_web_mentions_tenant 
  ON dark_web_mentions (tenant_id, discovered_at DESC);

-- ══════════════════════════════════════════════════════════════════════════════
-- Network assets & agents
-- ══════════════════════════════════════════════════════════════════════════════

CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_network_assets_tenant 
  ON network_assets (tenant_id);

CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_network_assets_ip 
  ON network_assets (ip_address);

CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_network_segments_tenant 
  ON network_segments (tenant_id);

CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_agents_tenant 
  ON agents (tenant_id);

CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_agents_api_key 
  ON agents (api_key_hash) WHERE api_key_hash IS NOT NULL;

-- ══════════════════════════════════════════════════════════════════════════════
-- Notification & alert rules
-- ══════════════════════════════════════════════════════════════════════════════

CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_notification_channels_tenant 
  ON notification_channels (tenant_id);

CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_alert_rules_tenant_enabled 
  ON alert_rules (tenant_id, is_enabled) WHERE is_enabled = true;

-- ══════════════════════════════════════════════════════════════════════════════
-- MISP configurations
-- ══════════════════════════════════════════════════════════════════════════════

CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_misp_configs_tenant 
  ON misp_configurations (tenant_id);

-- ══════════════════════════════════════════════════════════════════════════════
-- Login events (queried by UEBA engine every 5 minutes)
-- ══════════════════════════════════════════════════════════════════════════════

-- Existing: idx_login_events_user, idx_login_events_tenant, idx_login_events_created, idx_login_events_ip

CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_login_events_tenant_created 
  ON login_events (tenant_id, created_at DESC);

CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_login_events_user_created 
  ON login_events (user_id, created_at DESC);

-- ══════════════════════════════════════════════════════════════════════════════
-- Table maintenance: auto-vacuum tuning for high-write tables
-- ══════════════════════════════════════════════════════════════════════════════

-- security_logs: aggressive vacuum (high insert rate)
ALTER TABLE security_logs SET (
  autovacuum_vacuum_scale_factor = 0.01,
  autovacuum_analyze_scale_factor = 0.005,
  autovacuum_vacuum_cost_delay = 5
);

-- login_events: moderate vacuum
ALTER TABLE login_events SET (
  autovacuum_vacuum_scale_factor = 0.05,
  autovacuum_analyze_scale_factor = 0.02
);

-- alerts: moderate vacuum
ALTER TABLE alerts SET (
  autovacuum_vacuum_scale_factor = 0.05,
  autovacuum_analyze_scale_factor = 0.02
);

-- ueba_anomalies: moderate vacuum
ALTER TABLE ueba_anomalies SET (
  autovacuum_vacuum_scale_factor = 0.05,
  autovacuum_analyze_scale_factor = 0.02
);

-- Force initial ANALYZE on all tables for query planner accuracy
ANALYZE security_logs;
ANALYZE alerts;
ANALYZE offenses;
ANALYZE ioc_entries;
ANALYZE correlation_rules;
ANALYZE login_events;
ANALYZE ueba_user_profiles;
ANALYZE ueba_anomalies;
ANALYZE credential_breaches;
ANALYZE soar_playbook_executions;

-- ══════════════════════════════════════════════════════════════════════════════
-- Offense Artifacts — cross-case correlation + lifecycle management
-- ══════════════════════════════════════════════════════════════════════════════

-- Value lookup for cross-case matching (same IP/domain/hash across offenses)
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_offense_artifacts_value 
  ON offense_artifacts (value);

-- Tenant + value composite for scoped cross-case queries
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_offense_artifacts_tenant_value 
  ON offense_artifacts (tenant_id, value);

-- Expiration tracking for retention enforcement
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_offense_artifacts_expires 
  ON offense_artifacts (expires_at) WHERE expires_at IS NOT NULL;

-- Relevance score for analyst prioritization
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_offense_artifacts_relevance 
  ON offense_artifacts (relevance_score DESC);

-- Auto-vacuum tuning for artifacts table
ALTER TABLE offense_artifacts SET (
  autovacuum_vacuum_scale_factor = 0.05,
  autovacuum_analyze_scale_factor = 0.02
);

ANALYZE offense_artifacts;
