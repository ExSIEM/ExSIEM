import { createChildLogger } from "./logger";
const dlog = createChildLogger("db-optimize");
/**
 * ExSIEM Database Auto-Optimization v0.1.0
 *
 * Runs on server startup to ensure performance indexes exist.
 * Safe to run multiple times — all statements use IF NOT EXISTS.
 * Also enables pg_trgm extension for fast text search.
 */

// Every statement in this module runs on the DDL pool: no statement_timeout,
// so an index build on a large table can finish instead of being cancelled at
// 30 s and left INVALID for the next boot to drop and retry (see db.ts).
import { keywordIndexMode, decideKeywordIndexBuild, KEYWORD_INDEX_NAME, KEYWORD_TEXT_FUNCTION_SQL, KEYWORD_INDEX_SQL, refreshKeywordIndexState } from "./lib/keywordSearchIndex";
import { ensureDurableStagingTable } from "./lib/stagingDurability";
import { ddlDb as db } from "./db";
import { sql } from "drizzle-orm";

// GIN trigram indexes dramatically slow down COPY FROM STDIN (each row must update
// thousands of trigram entries). They are created only when explicitly enabled via
// ENABLE_TRGM_INDEXES=true. In FAST_LANE / high-EPS mode, keep them disabled.
const TRGM_INDEXES_ENABLED = process.env.ENABLE_TRGM_INDEXES === "true";

const CRITICAL_INDEXES = [
  // pg_trgm extension — always create the extension (cheap; needed even without trgm indexes)
  `CREATE EXTENSION IF NOT EXISTS pg_trgm`,

  // Query observability. Having this already collecting when an incident starts is
  // the difference between "which query is slow" being a measurement and being
  // guesswork.
  //
  // Two verified behaviours, because both intuitive guesses are wrong:
  //
  // 1. Missing preload does NOT make this fail. CREATE EXTENSION succeeds even
  //    when the module is absent from shared_preload_libraries — it is only
  //    SELECTing from the view that then errors with "pg_stat_statements must be
  //    loaded via shared_preload_libraries". Consumers must tolerate that error
  //    rather than read the extension's presence as the data's presence.
  //
  // 2. As the APPLICATION role this usually fails anyway, with "permission denied
  //    to create extension" (SQLSTATE 42501). pg_stat_statements is not a trusted
  //    extension, so it needs superuser — and ExSIEM's own role is not one. The
  //    error is swallowed by the caller's catch, so the statement is harmless, but
  //    it earns its place only on superuser deployments. Everywhere else the
  //    extension arrives via scripts/pg-tune.sh, which runs as postgres and adds
  //    the preload in the same pass.
  `CREATE EXTENSION IF NOT EXISTS pg_stat_statements`,

  // securityLogs — the most queried table (btree only; GIN trgm in TRGM_INDEXES below)
  `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_security_logs_tenant_level_ts ON security_logs (tenant_id, level, timestamp DESC)`,
  `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_security_logs_errors_only ON security_logs (tenant_id, timestamp DESC) WHERE level IN ('error', 'warn')`,
  `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_security_logs_tenant_user_ts ON security_logs (tenant_id, \"user\", timestamp DESC) WHERE \"user\" IS NOT NULL`,

  // IOC entries
  // No bare (tenant_id) index: ioc_entries_tenant_type_value_unique leads with it.
  `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_ioc_entries_value ON ioc_entries (value)`,
  // The ingest hot path. realtimePipeline bumps a matched indicator with
  //   WHERE tenant_id = $1 AND lower(value) = $2 AND is_active = true
  // and `lower(value)` cannot use idx_ioc_entries_value (that index is on the
  // raw column), so EVERY IOC match sequentially scanned the whole table. On a
  // field install with 17k indicators that measured 5.105 ms per bump against
  // 0.008 ms with this index — 638x — and at ingest rates it ran per matched
  // event, saturating the database: COPY security_logs was taking 56 SECONDS
  // and every page queued behind it. Expression + partial, matching the
  // predicate exactly.
  //
  // Declared HERE ONLY, not in shared/schema.ts: Drizzle cannot express an
  // expression+partial index natively, and this boot-time path already creates
  // it on every install and upgrade. Keeping it out of the schema also avoids
  // adding a construct to the migration path that could not be verified.
  `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_ioc_entries_tenant_lower_value_active ON ioc_entries (tenant_id, lower(value)) WHERE is_active`,
  `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_ioc_entries_type ON ioc_entries (type)`,

  // Correlation rules — two complementary indexes:
  // 1. Composite for tenant-scoped queries  2. Partial for global enabled-only scan (realtime pipeline)
  `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_correlation_rules_tenant_enabled ON correlation_rules (tenant_id, is_enabled) WHERE is_enabled = true`,
  `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_correlation_rules_enabled_only ON correlation_rules (id) WHERE is_enabled = true`,
  // The Sigma importer's duplicate check filters on a JSONB expression
  // (rule_logic->>'sigmaId'), which no plain column index can serve, so every
  // import batch fell back to a parallel sequential scan of the whole table.
  // Measured on a seeded install (97k rules): 84 MB of buffers and ~28 ms per
  // call, and the content hub polls hourly — 7,743 such scans read 432 M rows
  // during one seeding run. An expression index turns it into a lookup.
  // NOT partial: a `WHERE rule_logic ? 'sigmaId'` predicate cannot be proven to
  // follow from the query's `rule_logic->>'sigmaId' = ANY(...)`, so the planner
  // ignored the index and kept the sequential scan. Measured after: 9 buffers
  // and 0.085 ms in place of 10,760 buffers and 28 ms.
  `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_correlation_rules_sigma_id ON correlation_rules (tenant_id, (rule_logic->>'sigmaId'))`,

  // Attack chains / paths (causalityEngine queries by tenant)
  `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_attack_chains_tenant ON attack_chains (tenant_id, last_activity_at DESC)`,
  `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_attack_paths_tenant ON attack_paths (tenant_id)`,

  // Log ingestion sources (sourceHealthMonitor queries by tenant+enabled)
  `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_log_ingestion_tenant_enabled ON log_ingestion_sources (tenant_id, is_enabled)`,

  // SOAR
  `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_soar_playbooks_tenant ON soar_playbooks (tenant_id, is_enabled)`,
  `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_soar_playbooks_trigger ON soar_playbooks (trigger_type) WHERE is_enabled = true`,
  // Named to match migrations/0001_performance.sql, which builds the same shape.
  // Declaring it here under a SHORTER name (idx_soar_exec_tenant) achieved nothing:
  // shared/schema.ts had already claimed that name for a bare (tenant_id) index and
  // won the race, so this statement could never run while the short index sat there
  // as pure write cost beside the composite the migration had already built.
  `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_soar_executions_tenant ON soar_playbook_executions (tenant_id, created_at DESC)`,

  // UEBA
  // No bare (tenant_id) index: four (tenant_id, …) composites below lead with it.
  `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_ueba_profiles_risk ON ueba_user_profiles (risk_score DESC)`,
  // Composite (tenant_id, risk_score DESC) — covers WHERE tenant_id=? ORDER BY risk_score DESC
  `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_ueba_profiles_tenant_risk ON ueba_user_profiles (tenant_id, risk_score DESC)`,
  // Composite (tenant_id, risk_level, risk_score DESC) — covers WHERE tenant_id=? AND risk_level=? ORDER BY risk_score DESC
  `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_ueba_profiles_tenant_level_risk ON ueba_user_profiles (tenant_id, risk_level, risk_score DESC)`,
  `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_ueba_profiles_tenant_username ON ueba_user_profiles (tenant_id, username)`,
  `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_ueba_profiles_tenant_user_id ON ueba_user_profiles (tenant_id, user_id)`,
  `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_ueba_anomalies_tenant ON ueba_anomalies (tenant_id, detected_at DESC)`,
  // Declared here as well as in migrations/0001_performance.sql so the boot-time
  // reconciler can repair installs where shared/schema.ts's bare (user_profile_id)
  // version claimed the name first. getUebaAnomaliesForProfile is
  // `WHERE user_profile_id = ? ORDER BY detected_at DESC LIMIT n`.
  `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_ueba_anomalies_profile ON ueba_anomalies (user_profile_id, detected_at DESC)`,
  `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_ueba_anomalies_status ON ueba_anomalies (status) WHERE status = 'new'`,

  // Credential breaches. NOTE: the dedup index is defined ONLY as the UNIQUE
  // partial index further below (idx_cred_breaches_dedup). A second, non-unique
  // index of the same name used to sit here and ran first, so the UNIQUE
  // `IF NOT EXISTS` silently no-op'd and the dedup guarantee was never enforced.
  // (idx_cred_breaches_domain already covers the domain_id-prefixed query path.)
  `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_cred_breaches_domain ON credential_breaches (domain_id, discovered_at DESC)`,
  `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_cred_domains_next_check ON credential_monitoring_domains (next_check_at) WHERE is_active = true`,

  // System metrics. Declared in shared/schema.ts too, but declared there ALONE is
  // not enough on an existing install: drizzle push runs against a fresh schema,
  // while this list is what every boot applies. The table had only its primary
  // key, so getLatestSystemMetrics' `WHERE tenant_id = ? ORDER BY recorded_at
  // DESC LIMIT 1` was a sequential scan, and the unindexed tenant_id FK made
  // deleting a tenant scan the whole child table.
  `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_system_metrics_tenant_recorded ON system_metrics (tenant_id, recorded_at DESC)`,

  // Alerts
  `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_alerts_created_at ON alerts (created_at DESC)`,
  // NOTE: the (tenant_id, status, severity, created_at DESC) dashboard index is
  // defined ONCE, below, as idx_alerts_tenant_status_sev. A byte-identical
  // idx_alerts_dashboard used to sit here — a pure duplicate that added an index
  // write per alert insert for no query benefit. Dropped in DROP_HEAVY_INDEXES.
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
  // MISP config free-text description — the UI wrote+rendered it but the column
  // never existed, so it was silently dropped. Backfill it on existing installs.
  `ALTER TABLE misp_configurations ADD COLUMN IF NOT EXISTS description text`,
  `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_log_sources_poll ON log_ingestion_sources (last_polled_at) WHERE source_type = 'cloud_api' AND is_enabled = true`,

  // Lean indexes for ExQL log list query pattern: no INCLUDE clause.
  // The old covering versions (idx_security_logs_cover_list, idx_security_logs_tenant_cat_ts)
  // stored 'message' in INCLUDE, ballooning to 217-219 MB each and halving COPY throughput.
  // These lean versions are 30-35 MB each; the planner fetches additional columns from the heap.
  `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_security_logs_tenant_ts ON security_logs (tenant_id, timestamp DESC)`,
  `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_security_logs_tenant_cat_ts ON security_logs (tenant_id, category, timestamp DESC)`,

  // Protocol + action filters (firewall, network queries)
  `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_security_logs_proto_action ON security_logs (tenant_id, protocol, action, timestamp DESC) WHERE protocol IS NOT NULL`,

  // Alerts: status + tenant for dashboard COUNT queries
  `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_alerts_tenant_status_sev ON alerts (tenant_id, status, severity, created_at DESC)`,

  // Offenses: status for dashboard COUNT queries
  `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_offenses_tenant_status ON offenses (tenant_id, status, created_at DESC)`,

  // log_offense_mapping — (offense_id) and (log_id) are already created by the
  // schema (idx_log_offense_mapping_offense / _log via drizzle-kit push). The
  // idx_log_offense_map_offense / _log pair here was a byte-identical duplicate
  // set on a different name, doubling the index writes on this join table for no
  // query benefit. Dropped in DROP_HEAVY_INDEXES.
  //
  // UNIQUE (log_id, offense_id): dedup guarantee so ON CONFLICT DO NOTHING works and
  // offense.log_count reflects unique mapped evidence, not a per-alert running counter
  // (FIND-02). Partial (both non-null) so legacy NULL-keyed rows don't block it.
  // Duplicate rows are removed just above (in optimizeDatabase) before this builds.
  `CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS uq_log_offense_mapping_log_offense ON log_offense_mapping (log_id, offense_id) WHERE log_id IS NOT NULL AND offense_id IS NOT NULL`,

  // ai_models — queried by tenant_id + is_enabled (no index previously)
  `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_ai_models_tenant_enabled ON ai_models (tenant_id, is_enabled)`,

  // detection_rules — queried by tenant_id + is_enabled
  `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_detection_rules_tenant_enabled ON detection_rules (tenant_id, is_enabled)`,

  // cluster_nodes — queried by status + heartbeat
  `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_cluster_nodes_status ON cluster_nodes (status, last_heartbeat DESC)`,

  // custom_parsers — queried by tenant + enabled
  `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_custom_parsers_tenant_enabled ON custom_parsers (tenant_id, is_enabled)`,

  // supply_chain_allowlist — queried by tenant
  `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_supply_chain_allowlist_tenant ON supply_chain_allowlist (tenant_id)`,

  // roles — queried by tenant_id
  `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_roles_tenant ON roles (tenant_id)`,

  // users — tenant membership. No email index here: users.email carries the
  // users_email_unique constraint, whose btree already serves the login and
  // password-reset lookups. A plain idx_users_email duplicated it and was
  // dropped by migrations/0035; tests/schema-index-prefix-redundancy.test.ts
  // refuses it back in all three places an index can come from.
  `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_users_tenant ON users (tenant_id)`,

  // ioc_entries — queried by tenant + type for enrichment pipelines
  // No (tenant_id, type) index: ioc_entries_tenant_type_value_unique is (tenant_id, type, value).

  // login_events — queried by user_id for UEBA behavioral analysis
  // Same as idx_soar_executions_tenant: the migration's name, because the short
  // one was taken by a bare (user_id) declaration in shared/schema.ts.
  `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_login_events_user_created ON login_events (user_id, created_at DESC)`,

  // alerts — by rule_id for false-positive rate tracking (backtest endpoint)
  `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_alerts_rule_created ON alerts (correlation_rule_id, created_at DESC) WHERE correlation_rule_id IS NOT NULL`,

  // (Removed a stale index on the non-existent table "deception_tokens" — the
  // deception engine uses the honeypots/deception_events tables.)

  // soar_playbook_executions — by playbook_id for audit history
  `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_soar_executions_playbook ON soar_playbook_executions (playbook_id, created_at DESC)`,

  // ai_model_status — unique per model_id so health upserts are O(1)
  `CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS idx_ai_model_status_model_id ON ai_model_status (model_id)`,
  // security_audit_events — the paginated audit list + its count (declared in shared/schema.ts too)
  `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_security_events_tenant_created ON security_audit_events (tenant_id, created_at, id)`,

  // offenses — the main list (getOffenses) is WHERE tenant_id=? ORDER BY
  // last_updated DESC, id DESC LIMIT/OFFSET. Existing offense indexes cover
  // (tenant_id, status) and (created_at) but none match this sort, so the list
  // did a per-page sort of the tenant's offenses. This composite serves it directly.
  `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_offenses_tenant_updated ON offenses (tenant_id, last_updated DESC, id DESC)`,

  // agents — authenticateAgent resolves WHERE api_key_hash = $1 on EVERY agent
  // poll (config, pending actions/queries, heartbeats, log batches). No index
  // existed on the column, so each poll sequential-scanned agents — load that
  // grows with fleet size on the same table the fleet dashboard reads. Name
  // matches the declaration in shared/schema.ts so drizzle-pushed DBs no-op.
  `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_agents_api_key_hash ON agents (api_key_hash)`,

  // alerts — alerts.offense_id is an unindexed FK (Postgres does not auto-index
  // them). The alert-stitching cycle joins `offenses o JOIN alerts a ON
  // a.offense_id = o.id` every 60s inside an advisory lock, and socOperations /
  // incidentNarrativeEngine / forensicExporter all filter `tenant_id = ? AND
  // offense_id = ?`. Name matches the declaration in shared/schema.ts so a
  // drizzle-pushed database makes this a no-op.
  `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_alerts_offense_tenant ON alerts (offense_id, tenant_id) WHERE offense_id IS NOT NULL`,

  // attack_paths — getAttackPaths(offenseId) is WHERE offense_id=? ORDER BY
  // created_at DESC (no index on offense_id previously → seq scan of the table).
  `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_attack_paths_offense ON attack_paths (offense_id, created_at DESC) WHERE offense_id IS NOT NULL`,

  // webhook_logs — delivery history is WHERE webhook_id=? ORDER BY created_at
  // DESC (no index on webhook_id previously → seq scan of a high-write log table).
  `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_webhook_logs_webhook_created ON webhook_logs (webhook_id, created_at DESC)`,

  // ── Unindexed foreign keys (see `npm run verify:pg-indexes`) ────────────────
  // PostgreSQL does NOT index a foreign key automatically. Every DELETE (or key
  // UPDATE) of a PARENT row must then prove no child references it — a full scan
  // of the child table, per FK, per parent row.
  //
  // Added SELECTIVELY. Last round removed redundant indexes precisely because an
  // index is a write cost, so each of these carries its measurement rather than
  // being added on principle:
  //
  // correlation_rules.created_by → users. The child is 74 MB / 76,734 rows and
  // grows with every tenant (seedOutOfBoxRules tops each one up), so deleting a
  // user — tenant offboarding, the cleanup tools — was a Parallel Seq Scan of
  // 9,413 buffers taking 60 ms on 4 workers, and getting linearly worse. Measured
  // on a same-shape 76k-row clone:
  //     FK check                    7.02 ms  ->  0.16 ms   (44x faster)
  //     last_triggered UPDATE      0.516    ->  0.383 ms/row  (NO regression)
  // The write path is unaffected because created_by never changes, so the
  // realtime pipeline's last_triggered/trigger_count bumps stay HOT (heap-only)
  // updates that skip index maintenance entirely.
  `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_correlation_rules_created_by ON correlation_rules (created_by) WHERE created_by IS NOT NULL`,
  // attack_path_edges → attack_path_nodes / attack_paths, all ON DELETE CASCADE.
  // A cascade MUST locate the children, so these scans are on the delete path
  // itself: the causality engine creates and expires attack paths continuously,
  // and each expiry seq-scanned the edge table three times (once per FK).
  `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_attack_path_edges_path ON attack_path_edges (attack_path_id)`,
  `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_attack_path_edges_source ON attack_path_edges (source_node_id)`,
  `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_attack_path_edges_target ON attack_path_edges (target_node_id)`,
  // DELIBERATELY NOT ADDED — the audit reports them; these are the judgement:
  //   alerts.{assigned_to, escalated_to, source_rule_id} — alerts is written on
  //     every detection, so three more indexes there is a permanent ingest cost
  //     paid for user/rule deletions that are rare and already bounded by the
  //     table's own retention. Revisit if rule deletion becomes routine.
  //   soar_playbooks.{created_by, last_modified_by} — a 1 MB table; the scan the
  //     index would replace is cheaper than the index.

  // integration_connectors — sendNotificationToAllIntegrations runs
  // WHERE tenant_id=? AND is_enabled AND status='active' on the per-alert
  // notification hot path, but the table had no index → a seq scan per dispatch.
  `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_integration_connectors_tenant_active ON integration_connectors (tenant_id) WHERE is_enabled AND status = 'active'`,

  // ai_inference_events — the AI-harness metrics dashboard (GET /api/ai/harness/metrics)
  // fires ~6 aggregates WHERE tenant_id=? AND created_at >= since, plus a trailing
  // WHERE tenant_id=? ORDER BY created_at DESC LIMIT 50. The existing indexes cover
  // (tenant_id, task_type) and (tenant_id, escalated, selected_model) — NEITHER
  // carries created_at, so every load scanned the tenant's entire (fast-growing,
  // one row per inference) partition and sorted it for the recent-50. This composite
  // serves both the time-window aggregates and the recent-N sort.
  `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_ai_inference_tenant_created ON ai_inference_events (tenant_id, created_at DESC)`,
];

// GIN trigram indexes for text search (ILIKE / ExQL free-text).
// Created only when ENABLE_TRGM_INDEXES=true — they halve COPY throughput.
// Use ClickHouse full-text search instead for 500k+ EPS deployments.
const TRGM_INDEXES = [
  `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_security_logs_message_trgm ON security_logs USING gin (message gin_trgm_ops)`,
  `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_security_logs_source_trgm ON security_logs USING gin (source gin_trgm_ops)`,
  `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_security_logs_category_trgm ON security_logs USING gin (category gin_trgm_ops)`,
  `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_security_logs_user_trgm ON security_logs USING gin (\"user\" gin_trgm_ops) WHERE \"user\" IS NOT NULL`,
  `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_ioc_entries_value_trgm ON ioc_entries USING gin (value gin_trgm_ops)`,
  `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_alerts_title_trgm ON alerts USING gin (title gin_trgm_ops) WHERE title IS NOT NULL`,
  `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_offenses_title_trgm ON offenses USING gin (title gin_trgm_ops) WHERE title IS NOT NULL`,
];

// GIN indexes for structured columns that benched as seq scans:
//   - iocs (text[]): IOC hunt queries like `iocs @> ARRAY['evil.com']`.
//   - normalized_payload (jsonb): parser-extracted field lookups
//     (`normalized_payload @> '{"mitreTag":"T1078"}'`).
//
// jsonb_path_ops is ~30% the size of default jsonb_ops and supports
// the @> operator — the one we actually use. Default ops also handle
// ?, ?|, ?&, but we don't run those at scale.
//
// Always-on (not gated behind ENABLE_TRGM_INDEXES): write impact is
// far smaller than trigrams because iocs is sparse (most rows NULL)
// and normalized_payload writes happen at parse time, not at every
// log insert.
const STRUCTURED_GIN_INDEXES = [
  `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_security_logs_iocs_gin ON security_logs USING gin (iocs) WHERE iocs IS NOT NULL`,
  `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_security_logs_norm_payload_gin ON security_logs USING gin (normalized_payload jsonb_path_ops) WHERE normalized_payload IS NOT NULL`,
  // (There was a third: a tsvector GIN on `message`, "for single-keyword
  // search". Nothing ever queried it — no to_tsquery / @@ exists anywhere in
  // the server; every message search is ILIKE — and it could not simply be
  // wired in, because a word match is not a substring match ("fail" finds
  // "failed" with ILIKE and not with a tsvector). It was the largest single
  // cost of an insert on a default install. Retired in DROP_HEAVY_INDEXES;
  // tests/log-table-indexes-are-queried.test.ts keeps it from coming back.)
];

// PostgreSQL session-level performance settings applied once at startup.
// These configure the connected role/database for optimal SIEM query performance.
const PG_PERF_SETTINGS = [
  // Allow in-memory sorts for ExQL aggregations up to 256 MB before spilling to disk
  `SET work_mem = '${process.env.PG_WORK_MEM ?? "64MB"}'`,
  // Improve planner accuracy for large tables
  `SET default_statistics_target = 200`,
  // SSD hint: random I/O is nearly as cheap as sequential (reduces planner's seq-scan preference)
  `SET random_page_cost = 1.2`,
  // NOTE: wal_buffers and checkpoint_completion_target are cluster-wide
  // (postmaster/SIGHUP) settings — they can't be set per-database via
  // ALTER DATABASE, so they belong in postgresql.conf (install.sh tunes them).
  `SET effective_cache_size = '${process.env.PG_EFFECTIVE_CACHE ?? "8GB"}'`,
  `SET max_parallel_workers_per_gather = 4`,
  `SET max_parallel_workers = 8`,
  `SET parallel_tuple_cost = 0.01`,
  `SET parallel_setup_cost = 100`,
  `SET enable_partitionwise_aggregate = on`,
  `SET jit = on`,
  // NOTE: synchronous_commit is deliberately NOT set database-wide — that would
  // risk losing committed alerts/audit/lockout rows on a crash. It is scoped to
  // the high-throughput COPY ingest pool only (see db.ts copyPool options).
  //
  // That scoping is now actually enforced. It was described here as done while
  // db.ts set the flag on all three pools — main and interactive included — so
  // the alerts/audit/lockout rows this note claims to protect carried the full
  // crash-loss risk. Measured: a hard kill mid-ingest silently lost 379
  // acknowledged events with the flag on, zero with it off.
];

// Old covering indexes that carried 'message' in their INCLUDE clause (217-219 MB each).
// Drop them on startup if they still exist from a previous install.
const DROP_HEAVY_INDEXES = [
  `DROP INDEX CONCURRENTLY IF EXISTS idx_security_logs_cover_list`,
  // An index no query can use. Measured on a copy of security_logs with the
  // default index set (no trigram), 150,000 rows per run: 14.4–15.2 s with it,
  // 9.4–9.5 s without — a third of insert time, for nothing (2026-11-15).
  `DROP INDEX CONCURRENTLY IF EXISTS idx_security_logs_message_tsv`,
  // Five single-column indexes each shadowed by one that leads with tenant_id
  // and then the same column. Every read of security_logs names its tenant, so
  // across eight query shapes per column the planner picked the bare index only
  // when NO tenant was named. Paired insert runs with and without the five:
  // 5–15% less time (2026-11-15). shared/schema.ts no longer declares them.
  `DROP INDEX CONCURRENTLY IF EXISTS idx_security_logs_level`,
  `DROP INDEX CONCURRENTLY IF EXISTS idx_security_logs_source`,
  `DROP INDEX CONCURRENTLY IF EXISTS idx_security_logs_category`,
  `DROP INDEX CONCURRENTLY IF EXISTS idx_security_logs_protocol`,
  `DROP INDEX CONCURRENTLY IF EXISTS idx_security_logs_user`,
  // Redundant index pairs — confirmed structural duplicates. Dropping
  // these removes ~71 MB and 3 index updates per insert (~10% ingest gain).
  //
  // destination_ip: keep the partial (WHERE IS NOT NULL) — strictly
  // smaller and serves the same queries. Drop the full-table version.
  `DROP INDEX CONCURRENTLY IF EXISTS idx_security_logs_destination_ip`,
  // ingest_batch_id: two identical partials. Keep "batch_id" naming.
  `DROP INDEX CONCURRENTLY IF EXISTS idx_security_logs_ingest_batch`,
  // tenant_category_ts ASC vs tenant_cat_ts DESC — SIEM queries want
  // newest-first, so DESC wins. Postgres can still scan DESC backwards
  // efficiently if a query ever needs ASC.
  `DROP INDEX CONCURRENTLY IF EXISTS idx_security_logs_tenant_category_ts`,
  // Byte-identical duplicate indexes removed from CRITICAL_INDEXES above. Drop
  // any that were created by a previous install so the redundant write cost goes
  // away. idx_alerts_dashboard === idx_alerts_tenant_status_sev; the
  // idx_log_offense_map_* pair === the schema's idx_log_offense_mapping_* pair.
  `DROP INDEX CONCURRENTLY IF EXISTS idx_alerts_dashboard`,
  `DROP INDEX CONCURRENTLY IF EXISTS idx_log_offense_map_offense`,
  `DROP INDEX CONCURRENTLY IF EXISTS idx_log_offense_map_log`,

  // ── Round: measured against a live 627k-row security_logs (see
  // `npm run verify:pg-indexes`, which re-derives all of this from pg_index and
  // fails when a new redundancy appears). security_logs carried 31 indexes —
  // more index bytes than heap — and it is the 500k-EPS ingest path, so every
  // redundant index is write amplification on the hottest write in the product.
  //
  // (tenant_id, timestamp) is redundant with (tenant_id, timestamp DESC): a
  // btree is scanned backwards at no cost, so with the leading column pinned by
  // equality the two are interchangeable. Keep the DESC one created above —
  // SIEM reads are newest-first. The schema.ts declaration is removed too, or
  // db:push would just recreate it.
  `DROP INDEX CONCURRENTLY IF EXISTS idx_security_logs_tenant_timestamp`,
  // (source_ip) is a strict PREFIX of (source_ip, category, timestamp), which
  // the planner uses for a bare `source_ip = ?` lookup just as well.
  `DROP INDEX CONCURRENTLY IF EXISTS idx_security_logs_source_ip`,
  // Orphans: present in deployed databases but declared NOWHERE in the current
  // code — leftovers from renames (idx_soar_exec_status and
  // idx_soar_playbooks_tenant are the surviving definitions). They can never be
  // recreated, so this is a one-way cleanup.
  `DROP INDEX CONCURRENTLY IF EXISTS idx_soar_executions_status`,
  `DROP INDEX CONCURRENTLY IF EXISTS idx_soar_playbooks_tenant_enabled`,

  // Three single-column indexes that are strict PREFIXES of a composite the
  // migration already built under a different name. They were declared in
  // shared/schema.ts as bare `(key)` while this file and
  // migrations/0001_performance.sql both asked for `(key, created_at DESC)`;
  // schema.ts ran first and claimed the name, so the composite could only ever
  // exist under the migration's longer name — leaving the short index behind as
  // an index write per row that the planner has a strictly better option than.
  `DROP INDEX CONCURRENTLY IF EXISTS idx_soar_exec_tenant`,
  `DROP INDEX CONCURRENTLY IF EXISTS idx_soar_exec_playbook`,
  `DROP INDEX CONCURRENTLY IF EXISTS idx_login_events_user`,

  // ── Prefix-redundant indexes ────────────────────────────────────────────────
  // Each of these is a strict PREFIX of another index on the same table with the
  // same access method and predicate, so the longer one serves every lookup the
  // short one does. Measured on a 500k-row alerts-shaped table: keeping the short
  // index buys 8% on the narrow count it optimises (0.66 ms, 10/10 paired rounds)
  // and costs 24.7% of insert time. Their shared/schema.ts declarations are gone
  // too — leaving them there re-created each index on every db:push, so the drop
  // and the declaration would fight forever.
  //
  // Coverage was proven before dropping: for every name below, an index that is
  // NOT in this list still leads with the same columns and carries the same
  // predicate (tools/pg-index-audit.mjs, --explain-coverage).

  `DROP INDEX CONCURRENTLY IF EXISTS idx_agent_activity_agent`,   // ⊂ idx_agent_activity_agent_ts
  `DROP INDEX CONCURRENTLY IF EXISTS idx_agent_detection_rules_tenant`,   // ⊂ idx_agent_detection_rules_tenant_target
  `DROP INDEX CONCURRENTLY IF EXISTS idx_agent_groups_tenant`,   // ⊂ agent_groups_tenant_name_unique
  `DROP INDEX CONCURRENTLY IF EXISTS idx_agents_tenant`,   // ⊂ agents_tenant_name_unique
  `DROP INDEX CONCURRENTLY IF EXISTS idx_ai_model_user_access_user`,   // ⊂ idx_ai_model_user_access_uniq
  `DROP INDEX CONCURRENTLY IF EXISTS idx_ai_task_user_access_user`,   // ⊂ idx_ai_task_user_access_uniq
  `DROP INDEX CONCURRENTLY IF EXISTS idx_alerts_correlation_rule`,   // ⊂ idx_alerts_rule_created
  `DROP INDEX CONCURRENTLY IF EXISTS idx_alerts_offense`,   // ⊂ idx_alerts_offense_tenant
  `DROP INDEX CONCURRENTLY IF EXISTS idx_alerts_tenant_status`,   // ⊂ idx_alerts_tenant_status_sev
  `DROP INDEX CONCURRENTLY IF EXISTS idx_community_shares_tenant`,   // ⊂ idx_community_shares_received
  `DROP INDEX CONCURRENTLY IF EXISTS idx_custom_parsers_tenant`,   // ⊂ idx_custom_parsers_tenant_enabled
  `DROP INDEX CONCURRENTLY IF EXISTS idx_detection_content_tenant`,   // ⊂ idx_detection_content_tenant_url
  `DROP INDEX CONCURRENTLY IF EXISTS idx_entity_profiles_tenant`,   // ⊂ idx_entity_profiles_tenant_type_value
  `DROP INDEX CONCURRENTLY IF EXISTS idx_exql_learned_tenant`,   // ⊂ idx_exql_learned_uniq
  `DROP INDEX CONCURRENTLY IF EXISTS idx_hunt_results_hunt`,   // ⊂ idx_hunt_results_ran_at
  `DROP INDEX CONCURRENTLY IF EXISTS idx_ioc_entries_tenant`,   // ⊂ ioc_entries_tenant_type_value_unique
  `DROP INDEX CONCURRENTLY IF EXISTS idx_ioc_entries_tenant_type`,   // ⊂ ioc_entries_tenant_type_value_unique
  `DROP INDEX CONCURRENTLY IF EXISTS idx_log_pipeline_rules_tenant`,   // ⊂ idx_log_pipeline_rules_tenant_priority
  `DROP INDEX CONCURRENTLY IF EXISTS idx_login_events_tenant`,   // ⊂ idx_login_events_tenant_created
  `DROP INDEX CONCURRENTLY IF EXISTS idx_offense_artifacts_tenant`,   // ⊂ idx_offense_artifacts_tenant_value
  `DROP INDEX CONCURRENTLY IF EXISTS idx_saved_hunts_tenant`,   // ⊂ idx_saved_hunts_active
  `DROP INDEX CONCURRENTLY IF EXISTS idx_saved_searches_tenant`,   // ⊂ idx_saved_searches_tenant_enabled
  `DROP INDEX CONCURRENTLY IF EXISTS idx_storage_buckets_tenant`,   // ⊂ idx_storage_buckets_role
  `DROP INDEX CONCURRENTLY IF EXISTS idx_threat_rules_tenant`,   // ⊂ idx_threat_rules_tenant_kind
  `DROP INDEX CONCURRENTLY IF EXISTS idx_ueba_profiles_risk_level`,   // ⊂ idx_ueba_profiles_tenant_level_risk
  `DROP INDEX CONCURRENTLY IF EXISTS idx_ueba_profiles_tenant`,   // ⊂ idx_ueba_profiles_tenant_risk
  `DROP INDEX CONCURRENTLY IF EXISTS reference_set_entries_set_idx`,   // ⊂ reference_set_entries_set_value_uidx
  `DROP INDEX CONCURRENTLY IF EXISTS sso_configs_tenant_idx`,   // ⊂ sso_configs_tenant_protocol_uniq
];

/**
 * Drop INVALID indexes this module manages, so the CREATE below rebuilds them.
 *
 * `CREATE INDEX CONCURRENTLY` that fails — a duplicate-key violation on a UNIQUE
 * index, a cancelled session, a deadlock, an OOM mid-build — leaves the index
 * behind marked `indisvalid = false`. Postgres then does the worst possible
 * thing with it: the planner will never USE an invalid index, but every
 * subsequent INSERT and UPDATE still MAINTAINS it. Pure write amplification,
 * zero query benefit.
 *
 * And it is permanent, because `CREATE INDEX CONCURRENTLY IF NOT EXISTS` on the
 * next startup sees a relation with that name and no-ops. The index never gets
 * repaired, nothing reports it, and the operator sees a schema that looks
 * correct in \di while the index it names does nothing but slow down ingest.
 * This module's own error handler made it worse by explicitly ignoring any error
 * mentioning "CONCURRENTLY" — exactly the class that leaves one behind.
 *
 * Scoped deliberately to names this file creates: an invalid index is
 * indistinguishable by catalog flags from one a DBA is building RIGHT NOW
 * (`indisready = true, indisvalid = false` in both cases), so an unscoped sweep
 * could sabotage a live build. Ours cannot be mid-build here — optimizeDatabase
 * is leader-gated and its statements are serialized.
 */
async function dropInvalidManagedIndexes(stmts: string[]): Promise<number> {
  const managed = new Set<string>();
  for (const stmt of stmts) {
    const m = stmt.match(/CREATE\s+(?:UNIQUE\s+)?INDEX\s+CONCURRENTLY\s+IF\s+NOT\s+EXISTS\s+([A-Za-z0-9_]+)/i);
    if (m) managed.add(m[1].toLowerCase());
  }
  if (managed.size === 0) return 0;

  let dropped = 0;
  try {
    const res: any = await db.execute(sql`
      SELECT i.relname AS name
      FROM pg_index x
      JOIN pg_class i ON i.oid = x.indexrelid
      JOIN pg_namespace n ON n.oid = i.relnamespace
      WHERE NOT x.indisvalid
        AND n.nspname = ANY (current_schemas(false))
    `);
    const invalid: string[] = (res.rows ?? res ?? []).map((r: any) => String(r.name).toLowerCase());
    for (const name of invalid) {
      if (!managed.has(name)) continue;
      try {
        // CONCURRENTLY so the drop does not take an ACCESS EXCLUSIVE lock on a
        // hot table at startup.
        await db.execute(sql.raw(`DROP INDEX CONCURRENTLY IF EXISTS ${name}`));
        dropped++;
        dlog.warn(
          `Dropped INVALID index ${name} left by a failed CREATE INDEX CONCURRENTLY. ` +
          `It was never used by the planner but was still maintained on every write, and ` +
          `IF NOT EXISTS meant it would never have been rebuilt. Recreating it below.`,
        );
      } catch (e: any) {
        dlog.warn(`could not drop invalid index ${name}: ${e?.message ?? String(e)}`);
      }
    }
  } catch (e: any) {
    // Not fatal: without the sweep we are exactly where we were before.
    dlog.warn(`invalid-index sweep skipped: ${e?.message ?? String(e)}`);
  }
  return dropped;
}

/**
 * Rebuild managed indexes whose live definition lost the predicate this file
 * declares for them.
 *
 * The failure this repairs: ExSIEM declares indexes in two places — Drizzle in
 * `shared/schema.ts` (applied by db:push) and the raw statements here (applied at
 * every boot). When both declare the same NAME but only one declares a WHERE
 * clause, whichever runs first wins permanently, because `CREATE INDEX ... IF NOT
 * EXISTS` matches on the name alone. It does not compare definitions; it emits a
 * notice and skips. So the partial index is never built and nothing ever says so.
 *
 * Measured on a 627,775-row `security_logs`: `idx_security_logs_tenant_user_ts`
 * is declared partial here (`WHERE "user" IS NOT NULL`) and was live as a full
 * index at 19.8 MB. Only 5 rows have a non-NULL user, so 19.8 MB of that index is
 * NULL entries — maintained on every INSERT into the 500k-EPS ingest table, and
 * unusable by every query that reads the column (all of them are `=` or ILIKE,
 * neither of which can match NULL).
 *
 * Scoped to the one unambiguous case: DECLARED partial, LIVE full. A live index
 * that is partial with a *different* predicate is a judgement call, so it is left
 * alone and reported by `tools/pg-index-audit.mjs` instead.
 *
 * Build-then-swap rather than drop-then-build: three of these are UNIQUE, and
 * dropping first would leave a window at startup where the uniqueness they
 * enforce is not enforced. The new index is built under a temporary name while
 * the old one still guards the table, and only then swapped in.
 */
const RP_SUFFIX = "_rp";
const repairName = (name: string) => `${name.slice(0, 63 - RP_SUFFIX.length)}${RP_SUFFIX}`;

/**
 * Key columns declared by a managed CREATE statement, or null when the column
 * list is anything this parser cannot read with certainty.
 *
 * Deliberately conservative. It accepts only a plain comma-separated list of
 * identifiers with optional ASC/DESC/NULLS decoration — the shape of every
 * composite this file declares. Expression indexes (`lower(source_ip)`), operator
 * classes (`gin (message gin_trgm_ops)`), and `INCLUDE` lists all return null and
 * are left alone rather than guessed at, because a wrong guess here rebuilds the
 * wrong index. `tools/pg-index-audit.mjs` reports how many statements fall into
 * that gap, so the blind spot is visible rather than silent.
 */
function declaredKeyColumns(stmt: string): string[] | null {
  const m = stmt.match(/\sON\s+[A-Za-z0-9_."]+\s*\(([^)]*)\)/i);
  if (!m) return null;
  if (/\sINCLUDE\s*\(/i.test(stmt) || /\sUSING\s+(?!btree\b)/i.test(stmt)) return null;
  const cols: string[] = [];
  for (const raw of m[1].split(",")) {
    const t = raw.trim().replace(/\s+(ASC|DESC)\b/gi, "").replace(/\s+NULLS\s+(FIRST|LAST)\b/gi, "").trim();
    const id = t.match(/^"?([A-Za-z_][A-Za-z0-9_]*)"?$/);
    if (!id) return null;             // an expression or operator class — do not guess
    cols.push(id[1].toLowerCase());
  }
  return cols.length ? cols : null;
}

async function reconcileDivergentIndexes(stmts: string[]): Promise<number> {
  // name -> { stmt, wantsPredicate, wantKeys }
  const declared = new Map<string, { stmt: string; wantsPredicate: boolean; wantKeys: string[] | null }>();
  for (const stmt of stmts) {
    const m = stmt.match(/CREATE\s+(?:UNIQUE\s+)?INDEX\s+CONCURRENTLY\s+IF\s+NOT\s+EXISTS\s+([A-Za-z0-9_]+)/i);
    if (!m) continue;
    declared.set(m[1].toLowerCase(), {
      stmt,
      wantsPredicate: /\sWHERE\s/i.test(stmt),
      wantKeys: declaredKeyColumns(stmt),
    });
  }
  if (declared.size === 0) return 0;

  let repaired = 0;
  try {
    const res: any = await db.execute(sql`
      SELECT i.relname AS name,
             (x.indpred IS NULL) AS is_full,
             x.indrelid::regclass::text AS tbl,
             am.amname AS am,
             -- ::text is load-bearing: array_agg over attname yields name[], which
             -- node-postgres has no parser for and returns as the raw string
             -- "{tenant_id,status}". text[] it parses into a real array.
             (SELECT array_agg(a.attname::text ORDER BY k.ord)
                FROM unnest(x.indkey[0:x.indnkeyatts-1]) WITH ORDINALITY k(attnum, ord)
                JOIN pg_attribute a ON a.attrelid = x.indrelid AND a.attnum = k.attnum) AS keys
      FROM pg_index x
      JOIN pg_class i ON i.oid = x.indexrelid
      JOIN pg_am am ON am.oid = i.relam
      JOIN pg_namespace n ON n.oid = i.relnamespace
      WHERE n.nspname = ANY (current_schemas(false))
    `);
    type Live = { isFull: boolean; tbl: string; am: string; keys: string[] };
    const live = new Map<string, Live>();
    for (const r of ((res?.rows ?? res ?? []) as any[])) {
      live.set(String(r.name).toLowerCase(), {
        isFull: r.is_full === true,
        tbl: String(r.tbl),
        am: String(r.am),
        keys: Array.isArray(r.keys) ? r.keys.map((k: any) => String(k).toLowerCase()) : [],
      });
    }

    for (const [name, want] of declared) {
      const cur = live.get(name);
      const tmp = repairName(name);
      // A leftover temporary index means a previous repair died between build and
      // swap. Drop it before reusing the name — never adopt it, since we cannot
      // tell whether its build completed.
      if (live.has(tmp)) {
        try { await db.execute(sql.raw(`DROP INDEX CONCURRENTLY IF EXISTS ${tmp}`)); } catch { /* next boot retries */ }
      }
      if (!cur) continue;             // absent → the CREATE loop below builds it correctly

      // (a) Declared partial, live full. The declaration is strictly narrower, so
      //     rebuilding can only remove index entries no predicate could have used.
      const predicateLost = want.wantsPredicate && cur.isFull;

      // (b) Declared with more key columns than are live, the live keys being a
      //     PREFIX of the declared ones — a `(k)` index where `(k, ts DESC)` was
      //     asked for. Restricted to that direction on purpose: a live index with
      //     EXTRA or DIFFERENT columns may be serving a query this file does not
      //     know about, which is a judgement rather than a mechanical finding.
      const keysTruncated = !!want.wantKeys && cur.am === "btree"
        && cur.keys.length < want.wantKeys.length
        && cur.keys.every((k, i) => k === want.wantKeys![i]);

      // …and never when some OTHER index already has exactly the declared key
      // list on the same table. Three of these short indexes turned out to sit
      // beside a composite of the right shape under a different name, and
      // rebuilding those would have manufactured an exact duplicate on a table
      // that already had one too many indexes.
      const alreadyCovered = keysTruncated && [...live.entries()].some(([n, l]) =>
        n !== name && l.tbl === cur.tbl && l.am === "btree"
        && l.keys.length === want.wantKeys!.length
        && l.keys.every((k, i) => k === want.wantKeys![i]));

      if (!predicateLost && !(keysTruncated && !alreadyCovered)) continue;

      const why = predicateLost
        ? "it lost the declared WHERE clause"
        : `it is live as (${cur.keys.join(", ")}) but declared as (${want.wantKeys!.join(", ")})`;
      try {
        await db.execute(sql.raw(want.stmt.replace(
          /(CREATE\s+(?:UNIQUE\s+)?INDEX\s+CONCURRENTLY\s+)IF\s+NOT\s+EXISTS\s+[A-Za-z0-9_]+/i,
          `$1${tmp}`,
        )));
        await db.execute(sql.raw(`DROP INDEX CONCURRENTLY IF EXISTS ${name}`));
        await db.execute(sql.raw(`ALTER INDEX ${tmp} RENAME TO ${name}`));
        repaired++;
        dlog.info(
          `Rebuilt ${name} to its declared definition — ${why}. CREATE INDEX IF NOT EXISTS ` +
          `matches on name only, so another declaration site's definition had been kept silently.`,
        );
      } catch (e: any) {
        dlog.warn(`could not rebuild divergent index ${name}: ${e?.message ?? String(e)}`);
      }
    }
  } catch (e: any) {
    // Not fatal: without the sweep we are exactly where we were before.
    dlog.warn(`divergent-index sweep skipped: ${e?.message ?? String(e)}`);
  }
  return repaired;
}

export async function optimizeDatabase(): Promise<{ applied: number; errors: number }> {
  let applied = 0;
  let errors = 0;

  // Drop any legacy heavy indexes before creating lean replacements
  for (const stmt of DROP_HEAVY_INDEXES) {
    try { await db.execute(sql.raw(stmt)); } catch { /* ignore */ }
  }

  // The staging table of SYSLOG_STAGING_TABLE mode: created when the mode is on,
  // and made write-ahead logged whenever it exists (lib/stagingDurability.ts).
  await ensureDurableStagingTable(process.env.SYSLOG_STAGING_TABLE === "true");

  // STRUCTURED_GIN_INDEXES always-on — modest write cost, big query win
  // on IOC + JSONB lookups (benched 0ms vs 24-33ms seq scans on 200k rows).
  const stmts = TRGM_INDEXES_ENABLED
    ? [...CRITICAL_INDEXES, ...STRUCTURED_GIN_INDEXES, ...TRGM_INDEXES]
    : [...CRITICAL_INDEXES, ...STRUCTURED_GIN_INDEXES];

  // The whole-event search index (lib/keywordSearchIndex.ts): makes a bare
  // keyword an index lookup instead of a read of every event in the window, at
  // about twice the insert cost. On unless the operator says otherwise — except
  // on a log table that is already large, which is asked first (the rule and
  // its reason are in decideKeywordIndexBuild). The text function has to exist
  // before the index that is built on it.
  try {
    const st: any = await db.execute(sql.raw(
      `SELECT pg_total_relation_size('security_logs')::float8 AS bytes, ` +
      `EXISTS (SELECT 1 FROM pg_class c JOIN pg_index i ON i.indexrelid = c.oid JOIN pg_class t ON t.oid = i.indrelid ` +
      `WHERE c.relname = '${KEYWORD_INDEX_NAME}' AND t.relname = 'security_logs') AS present`));
    const row = (st.rows ?? st)[0] ?? {};
    const decision = decideKeywordIndexBuild({ mode: keywordIndexMode(), indexExists: row.present === true, tableBytes: Number(row.bytes ?? 0) });
    if (decision.build) {
      await db.execute(sql.raw(`CREATE EXTENSION IF NOT EXISTS pg_trgm`));
      await db.execute(sql.raw(KEYWORD_TEXT_FUNCTION_SQL));
      stmts.push(KEYWORD_INDEX_SQL);
      dlog.info(`${decision.reason} — bare-keyword search is an index lookup; every insert costs about twice as much (ENABLE_KEYWORD_SEARCH_INDEX=false to opt out)`);
    } else if (keywordIndexMode() === "auto") {
      dlog.warn(decision.reason);
    } else {
      dlog.info(decision.reason);
    }
  } catch (e: any) {
    dlog.warn(`Whole-event search index not created: ${e?.message ?? String(e)} — keyword search stays on the exact scan, which is correct but slow`);
  }

  if (TRGM_INDEXES_ENABLED) {
    dlog.info("ENABLE_TRGM_INDEXES=true — GIN trigram indexes will be created (reduces write throughput)");
  } else {
    dlog.info("GIN trigram indexes disabled (set ENABLE_TRGM_INDEXES=true to enable — halves COPY throughput)");
  }

  // One-time reconciliation: earlier builds created idx_cred_breaches_dedup as a
  // plain (non-unique) index. Because the UNIQUE definition below shares that
  // name, its `IF NOT EXISTS` no-ops and the dedup guarantee stays unenforced on
  // existing deployments. If a NON-unique index by that name exists, drop it so
  // the UNIQUE one gets built. Guarded on non-uniqueness so this doesn't churn
  // the index every startup once it's correct. (CONCURRENTLY can't run in a txn,
  // hence a bare execute.)
  try {
    const idxRes: any = await db.execute(sql`
      SELECT indexdef FROM pg_indexes WHERE indexname = 'idx_cred_breaches_dedup'
    `);
    const idxDef = (idxRes?.rows?.[0]?.indexdef ?? idxRes?.[0]?.indexdef) as string | undefined;
    if (idxDef && !/CREATE UNIQUE/i.test(idxDef)) {
      await db.execute(sql.raw(`DROP INDEX CONCURRENTLY IF EXISTS idx_cred_breaches_dedup`));
      dlog.info("Dropped legacy non-unique idx_cred_breaches_dedup so the UNIQUE dedup index can be created");
    }
  } catch (e: any) {
    dlog.warn(`cred_breaches dedup index reconciliation skipped: ${e?.message ?? String(e)}`);
  }

  // log_offense_mapping: build the UNIQUE (log_id, offense_id) index that makes
  // ON CONFLICT DO NOTHING a real dedup (FIND-02). Existing deployments already
  // accumulated duplicate mapping rows (the flat "+1 per alert" bug), so a plain
  // CREATE UNIQUE INDEX would fail — delete the duplicates first (keep one row per
  // pair via ctid), then build the partial-unique index. Guarded on the index not
  // yet existing so the dedup DELETE only runs once. (CONCURRENTLY can't run in a
  // txn, hence bare executes.)
  try {
    const uidx: any = await db.execute(sql`
      SELECT 1 AS present FROM pg_indexes WHERE indexname = 'uq_log_offense_mapping_log_offense'
    `);
    const present = ((uidx?.rows ?? uidx ?? []) as any[]).length > 0;
    if (!present) {
      const dedup: any = await db.execute(sql`
        DELETE FROM log_offense_mapping a
        USING log_offense_mapping b
        WHERE a.ctid > b.ctid
          AND a.log_id = b.log_id
          AND a.offense_id = b.offense_id
      `);
      const removed = (dedup?.rowCount ?? 0);
      if (removed > 0) dlog.info(`log_offense_mapping: removed ${removed} duplicate (log,offense) rows before building the unique index`);
    }
  } catch (e: any) {
    dlog.warn(`log_offense_mapping dedup reconciliation skipped: ${e?.message ?? String(e)}`);
  }

  // Reclaim anything a previous run left INVALID before trying to create it —
  // otherwise IF NOT EXISTS finds the broken relation and skips the repair.
  const reclaimed = await dropInvalidManagedIndexes(stmts);

  // Same class of problem as the sweep above — IF NOT EXISTS finding a relation
  // it will not inspect — but for definitions rather than validity.
  await reconcileDivergentIndexes(stmts);

  for (const stmt of stmts) {
    try {
      // CONCURRENTLY can't run inside a transaction, so use raw execute
      await execIndexStatement(stmt);
      applied++;
    } catch (err: any) {
      // "already exists" is fine — that's the IF NOT EXISTS working
      if (!err.message?.includes("already exists")) {
        errors++;
        // Don't log pg_trgm failures (might not be available)
        if (!stmt.includes("pg_trgm")) {
          // A failed CONCURRENTLY build leaves an INVALID index behind. It used
          // to be filtered out of this branch entirely — the one error class
          // that has a lasting cost was the one class nobody heard about. Say so
          // explicitly, and note that the next startup reclaims it.
          const leavesInvalid = /CONCURRENTLY/i.test(stmt);
          dlog.warn(
            `${stmt.substring(0, 80)}... → ${err instanceof Error ? err.message : String(err)}` +
            (leavesInvalid ? " (this leaves an INVALID index behind; it is dropped and rebuilt on the next startup)" : ""),
          );
        }
      }
    }
  }
  if (reclaimed > 0) dlog.info(`Reclaimed ${reclaimed} invalid index(es) left by earlier failed builds`);

  // Whether keyword search may use the whole-event index is a fact about the
  // database, not about this process's settings: an index built by an earlier
  // run is used even with the setting off, and one still building is not.
  const kwUsable = await refreshKeywordIndexState((q) => db.execute(sql.raw(q)));
  if (kwUsable) dlog.info("Whole-event search index is built and valid — bare-keyword search uses it");

  if (applied > 0) {
    dlog.info(`Applied ${applied} database optimizations (${errors} skipped)`);
  }

  // Apply database-level performance settings. These are persistent
  // (ALTER DATABASE), applied to the actual current database — the previous
  // `ALTER DATABASE CURRENT_DATABASE() …` is invalid SQL (a function can't name
  // the database) and silently failed on every setting, so none of this tuning
  // ever took effect. Resolve and quote the real db name.
  try {
    const dbres: any = await db.execute(sql`SELECT current_database() AS db`);
    const dbName = (dbres?.rows?.[0]?.db ?? dbres?.[0]?.db) as string | undefined;
    if (dbName) {
      const ident = '"' + dbName.replace(/"/g, '""') + '"';
      for (const setting of PG_PERF_SETTINGS) {
        try {
          await db.execute(sql.raw(`ALTER DATABASE ${ident} ${setting}`));
          applied++;
        } catch (e: any) {
          // Managed DBs (RDS/Neon) reject some ALTER DATABASE settings without
          // superuser — non-fatal, but log so it's not silently lost.
          errors++;
          dlog.warn(`perf setting skipped (${setting.slice(0, 40)}): ${e?.message ?? String(e)}`);
        }
      }
    }
  } catch (e: any) {
    dlog.warn(`could not resolve current_database for perf tuning: ${e?.message ?? String(e)}`);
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
  // These are managed statements too, so they are subject to the same
  // name-collision-beats-definition problem optimizeDatabase() repairs.
  await reconcileDivergentIndexes(ARTIFACT_INDEXES);
  for (const stmt of ARTIFACT_INDEXES) {
    try {
      await db.execute(sql.raw(stmt));
    } catch (err: any) {
      dlog.debug(`optimizeArtifactIndexes: ${err?.message ?? String(err)}`);
    }
  }
}

/**
 * Run one CREATE INDEX statement, retrying without CONCURRENTLY when the target
 * is a partitioned parent. Postgres refuses `CREATE INDEX CONCURRENTLY` on a
 * partitioned table outright ("cannot create index on partitioned table …
 * concurrently"), so on a PG_PARTITION_SECURITY_LOGS install every boot-time
 * index on security_logs was silently skipped — the catch below logs at debug.
 * The plain form holds a SHARE lock on the parent for the build (blocks writes),
 * which is acceptable at boot and is announced. Exported for the gate.
 */
export async function execIndexStatement(stmt: string): Promise<void> {
  try {
    await db.execute(sql.raw(stmt));
  } catch (err: any) {
    const msg = String(err?.message ?? err);
    if (/cannot create index on partitioned table .* concurrently/i.test(msg) && /\bCONCURRENTLY\b/.test(stmt)) {
      dlog.warn(`partitioned parent: re-running without CONCURRENTLY (SHARE lock for the build): ${stmt.slice(0, 90)}`);
      await db.execute(sql.raw(stmt.replace(/\bCONCURRENTLY\s+/i, "")));
      return;
    }
    throw err;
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
    try { await execIndexStatement(stmt); } catch (err: any) {
      dlog.debug(`optimizeBrinIndexes: ${err?.message ?? String(err)}`);
    }
  }
}

// ── Daily partition manager ────────────────────────────────────────────────────
// Creates child partitions for security_logs by day (if table is already partitioned).
// Runs on startup and again every night at midnight.
// Safely no-ops if table is not partitioned (default install).
//
// WHAT IT DOES NOT DO: convert the table. security_logs is created by
// drizzle-kit push from shared/schema.ts as a plain table with PRIMARY KEY (id)
// and an incoming FK from log_offense_mapping. A partitioned table needs the
// partition key in its primary key — (id, timestamp) — and cannot be the target
// of that FK at all; and drizzle-kit (0.31) does not introspect partitioned
// parents: against a converted table `db:push` tried to CREATE TABLE
// security_logs (42P07) and to re-add the FK, so every unattended upgrade would
// fail. Reproduced in a throwaway database before this comment was written. The
// conversion is therefore an operator maintenance-window procedure documented
// in docs/POSTGRES_PERFORMANCE.md (roadmap item 5), never something this code
// does to a database on its own — not even an empty one.
//
// PG_PARTITION_SECURITY_LOGS=on is the operator's statement that the procedure
// has been done. It enables the partition-aware retention path
// (retentionEngine.dropExpiredLogPartitions) and makes this scheduler verify
// the claim at boot — loudly, because an install that believes it is
// partitioned and is not gets neither the DROP PARTITION retention nor a
// warning without this check.

/** PG_PARTITION_SECURITY_LOGS: the operator has converted security_logs to a partitioned table. */
export function partitionSecurityLogsEnabled(): boolean {
  return /^(1|on|true)$/i.test(process.env.PG_PARTITION_SECURITY_LOGS ?? "");
}

const PARTITION_PARENT_RE = /^[a-z_][a-z0-9_]{0,62}$/;

/** True when `table` (public schema) is a partitioned parent (relkind 'p'). */
export async function isPartitionedTable(table = "security_logs"): Promise<boolean> {
  if (!PARTITION_PARENT_RE.test(table)) return false;
  // `db.execute` resolves to a pg Result (rows under `.rows`), not to an array —
  // destructuring it directly threw "(intermediate value) is not iterable" on
  // EVERY call, so the partition-drop path died before it read a single
  // partition. `(r.rows ?? r)` is the shape every other caller in this codebase
  // uses, and tolerates a driver that does return rows directly.
  const r: any = await db.execute(sql`
    SELECT EXISTS(
      SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
      WHERE c.relname = ${table} AND c.relkind = 'p' AND n.nspname = 'public'
    ) AS "isPartitioned"
  `);
  return (r.rows ?? r)[0]?.isPartitioned === true;
}

/**
 * Create the daily partition of `table` covering the UTC day that starts at
 * `dayStart` (any time inside the day is accepted). Name is
 * `<table>_YYYY_MM_DD`, validated before it reaches DDL. Exported so the live
 * gate can build a past-day fixture the way production builds future days.
 */
export async function createDailyPartition(table: string, dayStart: Date, tablespaceClause = ""): Promise<string | null> {
  if (!PARTITION_PARENT_RE.test(table)) return null;
  const start = dayStart.toISOString().slice(0, 10);
  const end = new Date(Date.parse(start + "T00:00:00Z") + 86_400_000).toISOString().slice(0, 10);
  const DATE_RE = /^\d{4}-\d{2}-\d{2}$/;
  // Validate date format before embedding in DDL — partition bounds cannot be parameterized
  if (!DATE_RE.test(start) || !DATE_RE.test(end)) return null;
  const safeName = `${table}_${start.replace(/-/g, "_")}`;
  if (!new RegExp(`^${table}_\\d{4}_\\d{2}_\\d{2}$`).test(safeName)) return null;
  await db.execute(sql.raw(
    `CREATE TABLE IF NOT EXISTS ${safeName} PARTITION OF ${table} FOR VALUES FROM ('${start}') TO ('${end}')${tablespaceClause}`
  ));
  return safeName;
}

export async function ensureDailyPartitions(daysAhead = 7, table = "security_logs"): Promise<void> {
  try {
    if (!(await isPartitionedTable(table))) return; // not partitioned — nothing to do

    // When IOPS-based disk tiering is enabled and a hot tablespace is provisioned,
    // place NEW daily partitions on the hot (fastest-disk) tablespace. Resolved once
    // (not per-day). Empty string when the feature is off → DDL unchanged.
    let hotClause = "";
    try {
      const { hotPartitionTablespaceClause } = await import("./storageDiskTiers");
      hotClause = await hotPartitionTablespaceClause();
    } catch { hotClause = ""; }

    for (let i = 0; i <= daysAhead; i++) {
      const d = new Date();
      d.setUTCDate(d.getUTCDate() + i);
      await createDailyPartition(table, d, hotClause).catch(() => {}); // already exists = fine
    }

    // When disk tiering is on, age partitions that fell out of the hot window down
    // to the warm disk. Self-guards (no-op when the feature is off / no warm disk).
    try {
      const { ageOutHotPartitions } = await import("./storageDiskTiers");
      await ageOutHotPartitions();
    } catch { /* best-effort */ }
  } catch { /* non-partitioned or pg error — silently skip */ }
}

/**
 * Boot-time check behind PG_PARTITION_SECURITY_LOGS=on: the flag is a claim,
 * and a claim that is false must be said out loud. Returns what it found.
 */
export async function verifySecurityLogsPartitioning(): Promise<{ enabled: boolean; partitioned: boolean }> {
  const enabled = partitionSecurityLogsEnabled();
  if (!enabled) return { enabled, partitioned: false };
  let partitioned: boolean;
  try { partitioned = await isPartitionedTable("security_logs"); } catch { partitioned = false; }
  if (!partitioned) {
    dlog.error(
      "PG_PARTITION_SECURITY_LOGS=on but security_logs is NOT a partitioned table. " +
      "Nothing converts it automatically (drizzle-kit push cannot manage a partitioned parent); " +
      "retention will keep deleting rows in batches and no daily partitions are created. " +
      "Follow the maintenance-window procedure in docs/POSTGRES_PERFORMANCE.md (roadmap item 5), or unset the flag.",
    );
  } else {
    dlog.info("security_logs is partitioned by day: daily partition pre-creation and DROP PARTITION retention are active");
  }
  return { enabled, partitioned };
}

let _partitionTimer: NodeJS.Timeout | null = null;

/** Schedule nightly partition creation. Call once on server startup. */
export function startPartitionScheduler(): void {
  if (_partitionTimer) return;
  verifySecurityLogsPartitioning().catch(() => {});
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
