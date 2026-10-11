/**
 * The table columns ExQL executes against, as data.
 *
 * Lifted out of server/exqlEngine.ts, which is at its module-size baseline
 * (tests/module-size-ratchet.test.ts), and because the column SET is the thing
 * that decides whether a field can be GROUPED BY: a name the engine accepts in
 * a `where` filter may be a text shortcut over several columns rather than a
 * column a row carries one value of, and grouping by one of those put every
 * matched row in a single unlabelled bucket. server/exqlGroupKeyWarnings.ts
 * reads this set to say so; keeping one definition is what stops the two
 * answers from drifting.
 */

// Actual columns that exist on the security_logs table — used to distinguish computed pipe
// outputs (riskScore from risk pipe, running_count from streamstats, etc.) from real DB columns.
export const SECURITY_LOG_DB_FIELDS: ReadonlySet<string> = new Set([
  "id", "timestamp", "source", "level", "message", "sourceIp", "destinationIp",
  "port", "protocol", "action", "user", "category", "threatScore", "tenantId",
  "storageTier", "aiPriorityScore", "isSecurityRelevant", "createdAt",
  "iocs", "objectKey", "encryptionKeyId", "compressionFormat",
  "aiTriageModel", "aiTriagedAt", "sourceAgentType", "sourceAgentId",
  "ingestBatchId", "rawPayload", "normalizedPayload",
]);

export const FIELD_TO_DB_COL: Readonly<Record<string, string>> = {
  sourceIp:           "source_ip",
  destinationIp:      "destination_ip",
  threatScore:        "threat_score",
  aiPriorityScore:    "ai_priority_score",
  isSecurityRelevant: "is_security_relevant",
  storageTier:        "storage_tier",
  tenantId:           "tenant_id",
  createdAt:          "created_at",
  aiTriageModel:      "ai_triage_model",
  aiTriagedAt:        "ai_triaged_at",
  compressionFormat:  "compression_format",
  encryptionKeyId:    "encryption_key_id",
  ingestBatchId:      "ingest_batch_id",
  normalizedPayload:  "normalized_payload",
  objectKey:          "object_key",
  rawPayload:         "raw_payload",
  sourceAgentId:      "source_agent_id",
  sourceAgentType:    "source_agent_type",
  riskScore:          "risk_score",
  riskLevel:          "risk_level",
  anomalyType:        "anomaly_type",
  anomalyCategory:    "anomaly_category",
  anomalyCount:       "anomaly_count",
  assignedTo:         "assigned_to",
  threatLevel:        "threat_level",
  isActive:           "is_active",
  isEnabled:          "is_enabled",
  ruleType:           "rule_type",
  outputSeverity:     "output_severity",
  triggerCount:       "trigger_count",
  lastTriggered:      "last_triggered",
  assetType:          "asset_type",
  ipAddress:          "ip_address",
  macAddress:         "mac_address",
  operatingSystem:    "operating_system",
  lastSeen:           "last_seen",
  discoveredAt:       "discovered_at",
  firstName:          "first_name",
  lastName:           "last_name",
  mfaEnabled:         "mfa_enabled",
  lastLoginAt:        "last_login_at",
  loginAttempts:      "login_attempts",
  triggerType:        "trigger_type",
  executionCount:     "execution_count",
  successCount:       "success_count",
  failureCount:       "failure_count",
  lastExecutedAt:     "last_executed_at",
  agentVersion:       "agent_version",
};

/**
 * Fields the engine PROJECTS onto every log row that are not table columns.
 *
 * `severity` is derived from `level` on the way out (exqlEngine's row mapping),
 * so `count by severity` groups correctly even though security_logs has no such
 * column — verified against the live table, whose 29 columns are exactly
 * SECURITY_LOG_DB_FIELDS. Without this set the group-key check called a working
 * grouping broken, which is the one way a warning is worse than no warning.
 */
export const LOG_DERIVED_ROW_FIELDS: ReadonlySet<string> = new Set(["severity"]);

/** Every name a log row can be grouped by without an earlier pipe computing it. */
export const LOG_GROUPABLE_FIELDS: ReadonlySet<string> =
  new Set([...SECURITY_LOG_DB_FIELDS, ...LOG_DERIVED_ROW_FIELDS]);
