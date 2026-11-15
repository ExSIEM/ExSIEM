/**
 * Closed vocabularies that both the database schema and the screens need.
 *
 * They are here, and not in shared/schema.ts where they are used to constrain
 * columns, because a screen that imports a VALUE from shared/schema.ts downloads
 * every table definition and the database library with it (427 KB, 95 KB
 * gzipped) to show a dozen strings. shared/schema.ts imports these and
 * re-exports them, so the server and the tests read them from either place.
 *
 * This module must stay free of imports: tests/screens-do-not-load-the-database-schema.test.ts.
 */

// Schema enum, provider routing, the task-test route, and the UI all derive
// from THIS list. It has drifted twice, in both directions: the provider kept
// a hand-copied narrower list that rejected persistable report_generation /
// triage assignments as "Unknown task type" (V70), and after that was unified
// the table's own enum still carried entity_profiling that this list lacked —
// persistable again, unroutable again (V71). The aiTaskAssignments table's enum
// references it directly; nothing may list task types by hand anywhere else.
export const AI_TASK_TYPES = [
  "log_ingestion",           // Preprocessing and parsing incoming logs
  "log_search",              // Natural language log queries
  "threat_analysis_low",     // Threat analysis for low severity (score 1-3)
  "threat_analysis_medium",  // Threat analysis for medium severity (score 4-6)
  "threat_analysis_high",    // Threat analysis for high severity (score 7-8)
  "threat_analysis_critical",// Threat analysis for critical severity (score 9-10)
  "ioc_extraction",          // Extract indicators of compromise
  "rule_generation",         // Generate correlation rules / SOAR playbooks from descriptions
  "correlation_rule_generation", // Generate correlation rules from patterns
  "report_generation",       // Generate security reports
  "anomaly_detection",       // Detect anomalies in patterns
  "misp_correlation",        // Correlate with MISP threat intel
  "triage",                  // Initial alert triage and categorization
  "incident_response",       // Incident response recommendations
  "compliance_checking",     // Compliance posture checking
  "vulnerability_assessment",// Vulnerability assessment narratives
  "forensic_analysis",       // Forensic analysis assistance
  "entity_profiling",        // ML entity profiling and artifact stitching
  "parser_generation",       // Generate custom log parsers from sample lines
  "dashboard_generation",    // Design a custom dashboard from a plain-English brief
  "agent_run",               // Autonomous agent runs spawned by playbooks (ai_agent) and POST /api/ai-agent/runs
] as const;

export type AiTaskType = typeof AI_TASK_TYPES[number];

/**
 * The asset vocabulary is closed, and it includes what the platform itself
 * writes: asset discovery writes `unknown`, the seeders write
 * `domain_controller`, agent registration writes `endpoint`. (The history is
 * with insertNetworkAssetSchema in shared/schema.ts.)
 */
export const NETWORK_ASSET_TYPES = [
  "server", "workstation", "router", "switch", "firewall", "load_balancer",
  "database", "application", "iot_device", "mobile_device",
  "domain_controller", "endpoint", "unknown",
] as const;

export const NETWORK_ASSET_CRITICALITIES = ["critical", "high", "medium", "low"] as const;
export const NETWORK_ASSET_STATUSES = ["active", "inactive", "maintenance", "decommissioned"] as const;
