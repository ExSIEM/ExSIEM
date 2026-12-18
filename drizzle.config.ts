import { defineConfig } from "drizzle-kit";
import pg from "pg";
// Two of the statements drizzle-kit uses to read the live schema back give it
// a wrong picture, and each wrong picture ends in a statement PostgreSQL
// refuses — which drizzle-kit prints, skips past and exits 0 on:
//   - a composite key's columns, read with no ORDER BY, so in whatever order
//     the plan gives (table order on PostgreSQL 16, the reverse on 18): the key
//     looks changed and is dropped and re-added on every push;
//   - every sequence in the schema, including the ones SERIAL columns of
//     boot-created tables own: they look like stray sequences to drop.
// tools/lib/drizzle-kit-readback.cjs corrects both for the drizzle-kit process.
import drizzleKitReadback from "./tools/lib/drizzle-kit-readback.cjs";
drizzleKitReadback.patchDrizzleReadback(pg);

if (!process.env.DATABASE_URL) {
  throw new Error("DATABASE_URL, ensure the database is provisioned");
}

// Tables that exist in the live database but are deliberately NOT declared in
// shared/schema.ts: schema_migrations belongs to the SQL-migration applier
// (tools/apply-sql-migrations.cjs), and the rest are created at boot by server
// modules via CREATE TABLE IF NOT EXISTS. drizzle-kit push diffs the live
// database against shared/schema.ts alone, so every one of these looks like a
// table to DROP: populated ones raise a data-loss prompt — which the non-TTY
// guard in tools/db-push.cjs turns into a hard failure on every unattended
// upgrade (Docker migrate service, CI, install.sh update helper) — and an
// interactive "yes" would destroy them (honeypot definitions, case-deletion
// audit trails, node metrics, backup records, ...).
//
// This list is pinned both directions by tests/deploy-migration-lifecycle.test.ts,
// which re-derives the boot-created set from the server source: a module that
// grows a new CREATE TABLE IF NOT EXISTS fails the test until its table is
// either declared in shared/schema.ts or protected here, and a stale entry
// (table no longer created anywhere, or newly promoted into the schema) fails
// it too.
const BOOT_CREATED_TABLES = [
  "ai_agent_decisions",
  "ai_agent_instances",
  "ai_agent_revocations",
  "ai_agent_tokens",
  "ai_token_budget",
  "ai_token_usage",
  "asset_risk_scores",
  "attack_chains",
  "auth_replay_guard",
  "azure_collectors",
  "backup_records",
  "blade_anomaly_feedback",
  "breach_assessments",
  "breach_likelihood_scores",
  "case_activities",
  // Boot-created by server/caseRoutes.ts alongside its sibling case tables.
  "case_info_requests",
  "case_deletions",
  "case_attachments",
  "case_evidence",
  // Case ↔ external ticket links (Jira/ServiceNow), boot-created by caseRoutes.
  "case_ticket_links",
  "cases",
  "cloudtrail_collectors",
  // Assurance: the ingest ledger (server/ingestLedger.ts), source clocks
  // (server/sourceClock.ts), past replays (server/ruleRetro.ts) and the alert
  // creation records and seals (server/alertSeal.ts).
  "alert_creation",
  "alert_seals",
  "ingest_ledger",
  "ingest_refusals",
  // One row per statement that changed a correlation rule (server/rulesChangeLog.ts).
  "correlation_rules_changes",
  "content_pack_trusted_signers",
  "content_pack_platform_signers",
  "capacity_history",
  "rule_retro",
  "source_clock",
  "source_clock_correction",
  // Time-bounded containment leases, created by server/containmentDispatch.ts.
  // Dropping it would silently make every automated block permanent again.
  "containment_leases",
  "cluster_enrollment_tokens",
  "cluster_nodes",
  "community_feed_config",
  "community_shares",
  // Correlation debt recorded by the ingest-queue drain in its own CTE and
  // swept by the same module (2.1313.0 audit, M-11); queue mode only.
  "correlation_outbox",
  "correlation_outbox_dead",
  "darkweb_provider_state",
  "data_export_hec",
  "data_export_otlp",
  "data_export_webhooks",
  "deception_events",
  "detection_content_sources",
  // server/configGitBackup.ts — configuration backup to Git
  "config_git_backups",
  "config_git_backup_runs",
  "edr_collectors",
  "exql_learned_queries",
  "federated_instances",
  "federated_search_results",
  "file_watch_sources",
  "firewall_connectors",
  "geoip_networks",
  "honeypots",
  "ingest_queue",
  // Dead-letter quarantine for ingest rows that fail the queue drain,
  // created by server/ingestQueueDrain.ts. It holds the poison rows an
  // operator still has to look at, so a db:push must never propose it
  // for DROP.
  "ingest_queue_dead",
  // Streaming threshold engine (server/thresholdCounters.ts): event-time bucket
  // counters, distinct members and cluster-wide firing marks, created at pipeline
  // start under the queue's serialized-DDL helper.
  "threshold_buckets",
  "threshold_members",
  "threshold_fired",
  "investigation_reports",
  "maintenance_alerts",
  "maintenance_check_config",
  "maintenance_check_state",
  "node_metrics",
  "push_subscriptions",
  "scheduled_reports",
  "schema_migrations",
  // The staging table of SYSLOG_STAGING_TABLE mode (server/lib/stagingDurability.ts).
  // It was created with `CREATE UNLOGGED TABLE`, which the check that keeps this
  // list complete could not see, so a schema push on an install with the mode on
  // proposed DROPping it — with whatever accepted rows it still held.
  "security_logs_staging",
  // Indexes a failed db:push rebuild still owes (tools/db-push.cjs, OPS-02).
  // Created before the push, so without this entry drizzle-kit would ask
  // whether a brand-new schema table is a rename of it.
  "schema_index_debt",
  "soc_achievements",
  "soc_analyst_metrics",
  // The verified-scoring ledger (server/socGamificationRoutes.ts): one row per
  // (tenant, user, action, entity) that has ALREADY been scored, which is what
  // stops the same verified action being claimed twice. Created at boot beside
  // the two tables above and, like them, declared in server/ rather than
  // shared/schema.ts — so db:push would propose DROPping it, taking the
  // double-claim protection with it.
  "soc_scored_actions",
  "sso_configs",
  "storage_disk_tiers",
  "supply_chain_allowlist",
  "supply_chain_risks",
  "supply_chain_scans",
  "suppression_rules",
  "tenant_content_seed",
  "tenant_session_policy",
  "threat_hunts",
  "zero_trust_assessments",
];

// Views that belong to an EXTENSION, not to ExSIEM. drizzle-kit push sees a
// view shared/schema.ts does not declare and issues DROP VIEW; PostgreSQL
// refuses ("cannot drop view pg_stat_statements_info because extension
// pg_stat_statements requires it"), and drizzle-kit prints that, skips every
// statement after it and exits 0. server/dbOptimize.ts creates this extension
// at boot wherever the role may, so on those installs every push stopped there
// — silently until 2.1405.0 taught db:migrate to see the swallowed error, and
// as a failed upgrade after it.
const EXTENSION_OWNED_VIEWS = ["pg_stat_statements", "pg_stat_statements_info"];

export default defineConfig({
  out: "./migrations",
  schema: "./shared/schema.ts",
  dialect: "postgresql",
  dbCredentials: {
    url: process.env.DATABASE_URL,
  },
  tablesFilter: BOOT_CREATED_TABLES.map((t) => `!${t}`).concat(EXTENSION_OWNED_VIEWS.map((v) => `!${v}`)),
});
