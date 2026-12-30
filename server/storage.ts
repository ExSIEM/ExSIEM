import { createChildLogger } from "./logger";
import { stagingWritesAllowed } from "./lib/stagingDurability";
import { uebaProfileWhere } from "./uebaProfileFilter";
import { networkAssetWhere, type NetworkAssetFilter } from "./networkAssetFilter";
import { soarPlaybookWhere, type SoarPlaybookFilter } from "./soarPlaybookFilter";
import { rmSync } from "fs";
import { invalidateIngestAuthCache } from "./ingestAuthCache";
import type { VulnerabilityOverview } from "@shared/vulnerabilityOverview";
const dbLog = createChildLogger("db");

import { 
  type User, 
  type UserWithRole,
  type InsertUser,
  type UpsertUser,
  type UploadedFile, 
  type InsertUploadedFile,
  type AiInsight,
  type InsertAiInsight,
  type Report,
  type InsertReport,
  type SystemMetrics,
  type InsertSystemMetrics,
  type AiModelStatus,
  type InsertAiModelStatus,
  type AiModel,
  type InsertAiModel,
  type ModelConfiguration,
  type InsertModelConfiguration,
  type AiTaskAssignment,
  type InsertAiTaskAssignment,
  aiTaskAssignments,
  type Tenant,
  type InsertTenant,
  type Role,
  type InsertRole,
  type SystemSecurity,
  type InsertSystemSecurity,
  type NotificationChannel,
  type InsertNotificationChannel,
  type AlertRule,
  type InsertAlertRule,
  type NetworkAsset,
  type InsertNetworkAsset,
  type NetworkSegment,
  type InsertNetworkSegment,
  type MobileDevice,
  type InsertMobileDevice,
  type SecurityLog,
  type InsertSecurityLog,
  type Offense,
  type InsertOffense,
  type OffenseDeletion,
  type OffenseArtifact,
  type InsertOffenseArtifact,
  type LogOffenseMapping,
  type InsertLogOffenseMapping,
  type OffenseActivity,
  type InsertOffenseActivity,
  type OffenseNote,
  type InsertOffenseNote,
  type NoteAttachment,
  type InsertNoteAttachment,
  noteAttachments,
  type OnboardingProgress,
  type InsertOnboardingProgress,
  type MispConfiguration,
  type InsertMispConfiguration,
  type IocEntry,
  type InsertIocEntry,
  type ReferenceSet,
  type InsertReferenceSet,
  type IocReferenceSetMapping,
  type InsertIocReferenceSetMapping,
  type Agent,
  type InsertAgent,
  type AgentActivity,
  type InsertAgentActivity,
  users,
  tenants,
  uploadedFiles,
  aiInsights,
  reports,
  systemMetrics,
  aiModelStatus,
  aiModels,
  modelConfigurations,
  roles,
  systemSecurity,
  notificationChannels,
  alertRules,
  alertRuleChannels,
  networkAssets,
  networkSegments,
  assetSegmentMapping,
  mobileDevices,
  securityLogs,
  offenses,
  offenseDeletions,
  offenseArtifacts,
  logOffenseMapping,
  offenseActivities,
  offenseNotes,
  onboardingProgress,
  agents,
  agentGroups,
  type AgentGroup, type InsertAgentGroup,
  agentEnrollmentTokens,
  type AgentEnrollmentToken,
  agentHealthPolicies,
  type AgentHealthPolicy, type InsertAgentHealthPolicy,
  agentActivity,
  agentArtifacts,
  type AgentArtifact,
  type InsertAgentArtifact,
  agentActions,
  agentUpgradeRollouts,
  agentUpgradeRolloutMembers,
  type AgentUpgradeRollout, type InsertAgentUpgradeRollout,
  type AgentUpgradeRolloutMember, type InsertAgentUpgradeRolloutMember,
  agentQueries,
  type AgentQuery, type InsertAgentQuery,
  agentQueryBatches,
  type AgentQueryBatch, type InsertAgentQueryBatch, type AgentQueryBatchStatus,
  threatRules,
  type ThreatRule, type InsertThreatRule,
  logPipelineRules,
  type LogPipelineRule, type InsertLogPipelineRule,
  agentDetectionRules,
  type AgentDetectionRule, type InsertAgentDetectionRule,
  type AgentAction, type InsertAgentAction,
  customDashboards,
  dashboardWidgets,
  dashboardSharedAccess,
  type AiQueryCache, type InsertAiQueryCache, aiQueryCache,
  type CustomDashboard, type InsertCustomDashboard,
  type DashboardWidget, type InsertDashboardWidget,
  type DashboardSharedAccess, type InsertDashboardSharedAccess,
  mispConfigurations,
  iocEntries,
  referencesets,
  referenceSetEntries,
  type ReferenceSetEntry,
  iocReferenceSetMapping,
  type BrandingConfiguration, type InsertBrandingConfiguration, brandingConfigurations,
  type CustomTheme, type InsertCustomTheme, customThemes,
  type DetectionRule, type InsertDetectionRule, detectionRules,
  type ReportTemplate, type InsertReportTemplate, reportTemplates,
  type AutomationPlaybook, type InsertAutomationPlaybook, automationPlaybooks,
  type PlaybookExecution, type InsertPlaybookExecution, playbookExecutions,
  type IntegrationWebhook, type InsertIntegrationWebhook, integrationWebhooks,
  type WebhookLog, type InsertWebhookLog, webhookLogs,
  type LogStorageConfig, type InsertLogStorageConfig, logStorageConfigs,
  type LogStorageBucket, type InsertLogStorageBucket, logStorageBuckets,
  type LogEncryptionKey, type InsertLogEncryptionKey, logEncryptionKeys,
  type LogAgentConfig, type InsertLogAgentConfig, logAgentConfigs,
  type LogObjectReference, type InsertLogObjectReference, logObjectReferences,
  type AiLogTriageConfig, type InsertAiLogTriageConfig, aiLogTriageConfigs,
  type LogIngestionSource, type InsertLogIngestionSource, logIngestionSources,
  type Alert, type InsertAlert, alerts,
  type AlertNote, type InsertAlertNote, alertNotes,
  type CorrelationRule, type InsertCorrelationRule, correlationRules,
  type MitreAttackTechnique, mitreAttackTechniques,
  type ComplianceReport, type InsertComplianceReport, complianceReports,
  type ComplianceReportRun, type InsertComplianceReportRun, complianceReportRuns,
  type IntegrationConnector, type InsertIntegrationConnector, integrationConnectors,
  type SystemHealthMetric, type InsertSystemHealthMetric, systemHealthMetrics,
  type SlaConfiguration, type InsertSlaConfiguration, slaConfigurations,
  type RetentionPolicy, type InsertRetentionPolicy, retentionPolicies,
  type SoarPlaybook, type InsertSoarPlaybook, soarPlaybooks,
  type SoarPlaybookStep, type InsertSoarPlaybookStep, soarPlaybookSteps,
  type SoarPlaybookExecution, type InsertSoarPlaybookExecution, soarPlaybookExecutions,
  type AttackPath, type InsertAttackPath, attackPaths,
  type AttackPathNode, type InsertAttackPathNode, attackPathNodes,
  type AttackPathEdge, type InsertAttackPathEdge, attackPathEdges,
  type CostMetric, type InsertCostMetric, costMetrics,
  type ThreatValueEstimate, type InsertThreatValueEstimate, threatValueEstimates,
  type CredentialMonitoringDomain, type InsertCredentialMonitoringDomain, credentialMonitoringDomains,
  type CredentialBreach, type InsertCredentialBreach, credentialBreaches,
  type DarkWebMention, type InsertDarkWebMention, darkWebMentions,
  type UebaUserProfile, type InsertUebaUserProfile, uebaUserProfiles,
  type UebaAnomaly, type InsertUebaAnomaly, uebaAnomalies,
  type UebaRiskRule, type InsertUebaRiskRule, uebaRiskRules,
  type LoginEvent, type InsertLoginEvent, loginEvents,
  type AccountLockout, type InsertAccountLockout, accountLockouts,
  type SecurityAuditEvent, type InsertSecurityAuditEvent, securityAuditEvents,
  type SessionAuditRecord, type InsertSessionAudit, sessionAudit,
  type ApiKey, type InsertApiKey, apiKeys,
  type IpAccessRule, type InsertIpAccessRule, ipAccessRules,
  type ComplianceFramework, type InsertComplianceFramework, complianceFrameworks,
  type EntityProfile, type InsertEntityProfile, entityProfiles,
  type EntitySighting, type InsertEntitySighting, entitySightings,
  type EntityProfilingConfig, type InsertEntityProfilingConfig, entityProfilingConfigs,
  type VulnerabilityFinding, type InsertVulnerabilityFinding, vulnerabilityFindings
} from "@shared/schema";
import { db, pool, copyPool, isConnectionError } from "./db";
// Shared retention-policy precedence, so this reader and the retention/tiering
// engines can never resolve a tenant to different policy rows.
import { POLICY_PRECEDENCE_SQL, pickPolicyPerTenant } from "./retentionPolicyResolution";
import { IPV4_SEARCH_RE } from "./lib/searchTerms";
import { vulnQCondition } from "./vulnerabilityQuery";
import { logTypeWhere } from "./logManagementFilters";
import { eq, desc, asc, and, or, sql, gt, gte, lt, lte, count, ilike, isNull, ne, inArray, getTableColumns } from "drizzle-orm";

/**
 * How many AI models one getAiModels call will return.
 *
 * The cap exists so a runaway registration cannot pull an unbounded set into
 * memory on every routing decision. Paired with ORDER BY priority it degrades
 * sanely — the models that fall off the end are the worst-ranked — but a tenant
 * that hits it has models the router can no longer reach, so it says so instead of
 * truncating in silence.
 */
export const AI_MODEL_FETCH_CAP = 200;

function warnIfAiModelsTruncated(returned: number, tenantId: string | undefined): void {
  if (returned < AI_MODEL_FETCH_CAP) return;
  console.warn(
    `[storage] getAiModels hit the ${AI_MODEL_FETCH_CAP}-row cap${tenantId ? ` for tenant ${tenantId}` : ""} — `
    + `models ranked below the top ${AI_MODEL_FETCH_CAP} by priority are not visible to model routing. `
    + `Disable or delete unused models, or raise AI_MODEL_FETCH_CAP.`,
  );
}

/** Ascending priority, then name. The single ordering both storage backends use. */
function byAiModelPriority(a: { priority?: number | null; name: string }, b: { priority?: number | null; name: string }): number {
  const d = (a.priority ?? 999) - (b.priority ?? 999);
  return d !== 0 ? d : a.name.localeCompare(b.name);
}
import { randomUUID, createHash, randomBytes } from "crypto";
import bcrypt from "bcrypt";
import { ipAllowed } from "./apiKeyService";
import { from as pgCopyFrom } from 'pg-copy-streams';
import { pipeline } from 'stream/promises';
import { computeThreatScore } from "./ingestThreatScoring";

// Evaluate a client IP against a tenant's IP access rules. Pure/synchronous so both the
// storage method and the request-time gate (server/security.ts, which caches the rules)
// share one implementation. Matching upgraded from exact string equality to proper
// CIDR/IPv4-mapped-IPv6 matching (reuses apiKeyService.ipAllowed). Semantics preserved:
// an active allowlist with no match denies (implicit deny-all); an explicit block denies;
// otherwise allow. Callers pass only ACTIVE, non-expired rules.
export function evaluateIpAccessRules(
  rules: Array<{ ruleType: string; ipAddress?: string | null; cidrRange?: string | null }>,
  clientIp: string,
): { allowed: boolean; rule?: any } {
  let hasAllow = false;
  let matchedAllow: any;
  let matchedBlock: any;
  for (const r of rules) {
    const patterns = [r.ipAddress, r.cidrRange].filter(Boolean) as string[];
    const matches = patterns.length > 0 && ipAllowed(patterns, clientIp);
    if (r.ruleType === "allow") {
      hasAllow = true;
      if (!matchedAllow && matches) matchedAllow = r;
    } else if (r.ruleType === "block") {
      if (!matchedBlock && matches) matchedBlock = r;
    }
  }
  if (hasAllow && !matchedAllow) return { allowed: false };            // allowlist → implicit deny
  if (matchedBlock) return { allowed: false, rule: matchedBlock };     // explicit block
  return { allowed: true };
}
import { Readable } from 'stream';
import { encryptField, decryptField, isEncrypted, withKeysDerived } from "./security";
import { jsonArrayLength, windowsPatchColumns, windowsPatchFacts } from "./windowsPatchFacts";

// AI-model apiKey at-rest crypto. The key is a bearer credential to a paid
// third-party API; storing it plaintext meant any DB read/replica/backup leaked it.
// Encrypt on write (skip empty, the "***hidden***" mask, and already-ciphertext);
// decrypt on read with dual-read so pre-encryption rows keep working until re-saved.
const AI_KEY_MASK = "***hidden***";
function encryptAiKey<T extends { apiKey?: string | null }>(m: T): T {
  const k = m?.apiKey;
  if (typeof k === "string" && k.length > 0 && k !== AI_KEY_MASK && !isEncrypted(k)) {
    return { ...m, apiKey: encryptField(k) };
  }
  return m;
}
function decryptAiKey<T extends { apiKey?: string | null }>(m: T | undefined): T | undefined {
  if (m && typeof m.apiKey === "string" && isEncrypted(m.apiKey)) {
    try {
      return { ...m, apiKey: decryptField(m.apiKey) };
    } catch (err: any) {
      // A stored API key that can't be decrypted (FIELD_ENCRYPTION_KEY rotated
      // or the ciphertext is corrupt) must NOT take down the whole endpoint.
      // getAiModels()/getAiModelStatuses() map this over every row, so one bad
      // key would otherwise throw and 500 the AI-models list AND everything
      // built on it (system-status, ai/stats, model-status). Degrade to a null
      // key (the operator re-enters it) and keep the rest of the model usable.
      dbLog.warn(`AI model key decrypt failed (${(m as any).id ?? "?"}) — returning null key: ${err?.message ?? err}`);
      return { ...m, apiKey: null };
    }
  }
  return m;
}

// MISP configurations carry a MISP server API key in the same `{ apiKey }` shape and
// use the identical encrypt-on-write / dual-read-on-read scheme as AI-model keys
// (threat-intel follow-up: the MISP key was stored PLAINTEXT, so any DB read/replica/
// backup leaked it — the GET routes masked it in responses, but the row at rest did
// not). Reuse the generic helpers; the mask + already-ciphertext + legacy-plaintext
// cases are handled the same way.
const encryptMispKey = encryptAiKey;
const decryptMispKey = decryptAiKey;

// Escape PostgreSQL LIKE/ILIKE special characters so search terms are treated
// literally. Without this, user input containing % or _ expands unexpectedly.
export function escapeLike(s: string): string {
  return s.replace(/[\\%_]/g, '\\$&');
}

// Free-text predicate for the Login Events table. The UI ships a box labelled
// "Search by email, IP address, location…", but when Round 421 moved filtering
// server-side the logins tab's term was never threaded through — so the control
// looked like it worked (debounce fired, table reset to page 1) and silently
// returned the SAME unfiltered page. During an incident that is worse than an
// absent feature: an admin searching a suspicious sign-in gets a confident wrong
// answer. Shared by getLoginEvents and getLoginEventCount so the rows and the
// X-Total-Count always agree.
export function buildLoginEventSearch(search?: string) {
  const term = typeof search === 'string' ? search.trim() : '';
  if (!term) return null;
  const like = `%${escapeLike(term)}%`;
  return or(
    ilike(loginEvents.email, like),
    ilike(loginEvents.ipAddress, like),
    ilike(loginEvents.userId, like),
    ilike(loginEvents.geoLocation, like),
  );
}

// Derive a fleet-broadcast batch's rollup status from its child per-agent
// queries. Compute-on-read (see routes) keeps the machine result callback
// untouched — a broadcast is just N normal per-agent queries. Semantics:
//   no children               -> 'pending'
//   any child still in-flight -> 'in_progress'  (pending/sent, not yet answered)
//   all children terminal:
//     every one completed     -> 'completed'
//     none completed          -> 'expired'      (nobody answered before TTL)
//     some completed          -> 'partial'      (some answered, some expired/failed)
export function computeBatchRollupStatus(childStatuses: string[]): AgentQueryBatchStatus {
  if (!childStatuses || childStatuses.length === 0) return "pending";
  const inFlight = childStatuses.filter((s) => s === "pending" || s === "sent").length;
  if (inFlight > 0) return "in_progress";
  const completed = childStatuses.filter((s) => s === "completed").length;
  if (completed === childStatuses.length) return "completed";
  if (completed === 0) return "expired";
  return "partial";
}

/**
 * One action the TTL sweep gave up on. Carries enough to name the failure in an
 * alert: which tenant, which endpoint, and which verb never ran.
 */
export interface ExpiredAgentAction {
  id: string;
  agentId: string;
  tenantId: string;
  actionType: string;
  status: string;
}

export interface IStorage {
  // Tenant operations
  createTenant(tenant: InsertTenant): Promise<Tenant>;
  getTenants(): Promise<Tenant[]>;
  getTenantById(id: string): Promise<Tenant | undefined>;
  getTenantByBindplaneAgentId(agentId: string): Promise<Tenant | undefined>;
  getTenantByFluentbitAgentId(agentId: string): Promise<Tenant | undefined>;
  updateTenant(id: string, tenant: Partial<Tenant>): Promise<Tenant>;
  ensureTenantForUser(userId: string, name: string, email: string): Promise<Tenant>;

  // User operations (authentication required)
  getUser(id: string): Promise<UserWithRole | undefined>;
  getUsersByIds(ids: string[]): Promise<User[]>;
  getUserByEmail(email: string): Promise<UserWithRole | undefined>;
  upsertUser(user: UpsertUser, opts?: { emailVerified?: boolean; defaultRole?: string }): Promise<User>;
  getAllUsers(tenantId?: string): Promise<User[]>;
  createUser(user: InsertUser): Promise<User>;
  updateUser(id: string, user: Partial<User>): Promise<User>;
  registerAuthFailure(id: string, threshold?: number, lockMs?: number): Promise<{ loginAttempts: number; lockedUntil: Date | null }>;
  deleteUser(id: string): Promise<void>;
  
  // File operations (tenant-aware)
  createUploadedFile(file: InsertUploadedFile): Promise<UploadedFile>;
  getUploadedFiles(tenantId?: string): Promise<UploadedFile[]>;
  updateFileStatus(id: string, status: string): Promise<UploadedFile | undefined>;
  
  // AI Insights operations (tenant-aware)
  createAiInsight(insight: InsertAiInsight): Promise<AiInsight>;
  getAiInsights(tenantId?: string, limit?: number): Promise<AiInsight[]>;
  getRecentInsights(limit?: number, tenantId?: string): Promise<AiInsight[]>;
  getHighSeverityInsights(tenantId: string, threshold: string): Promise<AiInsight[]>;
  
  // Reports operations (tenant-aware)
  createReport(report: InsertReport): Promise<Report>;
  getReports(tenantId?: string): Promise<Report[]>;
  getRecentReports(limit?: number, tenantId?: string): Promise<Report[]>;
  
  // System metrics operations (tenant-aware)
  getLatestSystemMetrics(tenantId?: string): Promise<SystemMetrics | undefined>;
  updateSystemMetrics(metrics: InsertSystemMetrics): Promise<SystemMetrics>;
  
  // AI Model status operations
  getAiModelStatuses(): Promise<AiModelStatus[]>;
  updateAiModelStatus(modelName: string, status: InsertAiModelStatus): Promise<AiModelStatus>;

  // System security and lockdown operations
  getSystemSecurity(tenantId?: string): Promise<SystemSecurity | undefined>;
  createSystemSecurity(security: InsertSystemSecurity): Promise<SystemSecurity>;
  updateSystemSecurity(id: string, security: Partial<SystemSecurity>): Promise<SystemSecurity>;
  enableSystemLockdown(tenantId: string, userId: string, allowSelfDeletion?: boolean): Promise<SystemSecurity & { emergencyUnlockCodePlaintext: string }>;
  disableSystemLockdown(tenantId: string, opts?: { emergencyCode?: string; bypass?: boolean }): Promise<SystemSecurity>;

  // Role management operations
  createRole(role: InsertRole): Promise<Role>;
  getRoles(tenantId?: string): Promise<Role[]>;
  getRole(id: string): Promise<Role | undefined>;
  updateRole(id: string, role: Partial<Role>, tenantId?: string): Promise<Role>;
  deleteRole(id: string, tenantId?: string): Promise<void>;

  // Notification channel operations
  createNotificationChannel(channel: InsertNotificationChannel): Promise<NotificationChannel>;
  getNotificationChannels(tenantId?: string): Promise<NotificationChannel[]>;
  getNotificationChannel(id: string): Promise<NotificationChannel | undefined>;
  updateNotificationChannel(id: string, channel: Partial<NotificationChannel>): Promise<NotificationChannel>;
  deleteNotificationChannel(id: string, tenantId?: string): Promise<void>;

  // Alert operations (security alerts — created by detection/correlation and the
  // fleet-health sweep so findings flow through the normal triage pipeline).
  createAlert(alert: InsertAlert): Promise<Alert>;
  getAlerts(tenantId?: string, limit?: number): Promise<Alert[]>;

  // Alert rule operations
  createAlertRule(rule: InsertAlertRule): Promise<AlertRule>;
  getAlertRules(tenantId?: string): Promise<AlertRule[]>;
  getAlertRule(id: string): Promise<AlertRule | undefined>;
  updateAlertRule(id: string, rule: Partial<AlertRule>): Promise<AlertRule>;
  deleteAlertRule(id: string, tenantId?: string): Promise<void>;

  // Network asset operations
  createNetworkAsset(asset: InsertNetworkAsset): Promise<NetworkAsset>;
  getNetworkAssets(tenantId?: string, filter?: NetworkAssetFilter): Promise<NetworkAsset[]>;
  countNetworkAssets(tenantId?: string, filter?: NetworkAssetFilter): Promise<number>;
  getNetworkAsset(id: string): Promise<NetworkAsset | undefined>;
  getNetworkAssetByHostname(tenantId: string, hostname: string): Promise<NetworkAsset | undefined>;
  updateNetworkAsset(id: string, asset: Partial<NetworkAsset>): Promise<NetworkAsset>;
  deleteNetworkAsset(id: string, tenantId?: string): Promise<void>;
  getAssetsBySegment(segmentId: string): Promise<NetworkAsset[]>;

  // Vulnerability finding operations (agent-inventory CVE correlation)
  getVulnerabilityFindings(tenantId: string, filters?: { severity?: string; hostname?: string; status?: string; source?: string; q?: string; limit?: number; offset?: number }): Promise<VulnerabilityFinding[]>;
  getVulnerabilityFindingSummary(tenantId: string, filters?: { severity?: string; hostname?: string; status?: string; source?: string; q?: string }): Promise<{ total: number; critical: number; high: number; medium: number; low: number; hostsAffected: number }>;
  /** Active findings rolled up per hostname — the Agent Hub's per-agent posture (server/agentHubStatus.ts). */
  getVulnerabilityFindingsByHost(tenantId: string): Promise<import("./agentHubStatus").HostFindingSummary[]>;
  /** The newest inventory snapshot per hostname, summarised (counts and timestamps, never the package list). */
  getVulnerabilityOverview(tenantId: string, opts?: { days?: number; topN?: number }): Promise<VulnerabilityOverview>;
  getNetworkAssetInventoryByHostnames(tenantId: string, hostnames: string[]): Promise<import("./agentHubStatus").HostInventorySummary[]>;
  createVulnerabilityFinding(finding: InsertVulnerabilityFinding): Promise<VulnerabilityFinding>;
  updateVulnerabilityFinding(id: string, finding: Partial<VulnerabilityFinding>): Promise<VulnerabilityFinding>;

  // Network segment operations
  createNetworkSegment(segment: InsertNetworkSegment): Promise<NetworkSegment>;
  getNetworkSegments(tenantId?: string): Promise<NetworkSegment[]>;
  getNetworkSegment(id: string): Promise<NetworkSegment | undefined>;
  updateNetworkSegment(id: string, segment: Partial<NetworkSegment>): Promise<NetworkSegment>;
  setNetworkSegmentsParent(ids: string[], parentId: string, tenantId?: string): Promise<void>;
  deleteNetworkSegment(id: string, tenantId?: string): Promise<void>;

  // Mobile device operations
  registerMobileDevice(device: InsertMobileDevice): Promise<MobileDevice>;
  getMobileDevices(userId: string): Promise<MobileDevice[]>;
  updateMobileDevice(id: string, device: Partial<MobileDevice>): Promise<MobileDevice>;
  deleteMobileDevice(id: string): Promise<void>;

  // Offense operations
  createOffense(offense: InsertOffense): Promise<Offense>;
  createOffenses(offenses: InsertOffense[]): Promise<Offense[]>;
  getOffenses(tenantId?: string, limit?: number, offset?: number): Promise<Offense[]>;
  getOffense(id: string): Promise<Offense | undefined>;
  updateOffense(id: string, offense: Partial<Offense>): Promise<Offense>;
  deleteOffense(id: string, tenantId?: string, deletedBy?: string): Promise<void>;
  listDeletedOffenses(tenantId?: string, limit?: number): Promise<OffenseDeletion[]>;
  restoreOffense(offenseId: string, tenantId?: string): Promise<boolean>;
  getOffensesByThreatId(threatId: string, tenantId?: string): Promise<Offense[]>;
  linkLogToOffense(logId: string, offenseId: string): Promise<void>;
  getLogsByOffense(offenseId: string, opts?: { limit?: number; offset?: number }): Promise<SecurityLog[]>;
  getLogsByOffenseCount(offenseId: string): Promise<number>;
  
  // Offense Notes operations (for case management)
  createOffenseNote(note: InsertOffenseNote): Promise<OffenseNote>;
  getOffenseNotes(offenseId: string, tenantId?: string): Promise<OffenseNote[]>;
  getOffenseNote(id: string): Promise<OffenseNote | undefined>;
  updateOffenseNote(id: string, note: Partial<OffenseNote>): Promise<OffenseNote>;
  deleteOffenseNote(id: string, tenantId?: string): Promise<void>;
  getAiAccessibleNotes(tenantId?: string): Promise<OffenseNote[]>; // For AI learning

  // Note Attachment operations (file uploads for case management notes)
  createNoteAttachment(attachment: InsertNoteAttachment): Promise<NoteAttachment>;
  getNoteAttachments(noteId: string): Promise<NoteAttachment[]>;
  getNoteAttachment(id: string): Promise<NoteAttachment | undefined>;
  deleteNoteAttachment(id: string): Promise<void>;
  getAttachmentsByOffense(offenseId: string): Promise<NoteAttachment[]>;

  // Offense Artifact operations
  createOffenseArtifact(artifact: InsertOffenseArtifact): Promise<OffenseArtifact>;
  getOffenseArtifacts(offenseId: string): Promise<OffenseArtifact[]>;
  getAllArtifacts(tenantId?: string, opts?: { limit?: number; offset?: number }): Promise<OffenseArtifact[]>;
  getArtifactStats(tenantId?: string): Promise<{ total: number; malicious: number; threatIntelMatches: number; expiringSoon: number }>;
  getOffenseArtifact(id: string): Promise<OffenseArtifact | undefined>;
  updateOffenseArtifact(id: string, artifact: Partial<OffenseArtifact>): Promise<OffenseArtifact>;
  deleteOffenseArtifact(id: string, tenantId?: string): Promise<void>;

  // Retention Policy operations
  createRetentionPolicy(policy: InsertRetentionPolicy): Promise<RetentionPolicy>;
  getRetentionPolicies(tenantId?: string): Promise<RetentionPolicy[]>;
  getRetentionPolicyForTenant(tenantId: string): Promise<RetentionPolicy | undefined>;
  getEffectiveRetentionPolicies(tenantIds: string[]): Promise<Map<string, RetentionPolicy | undefined>>;
  getDefaultRetentionPolicy(): Promise<RetentionPolicy | undefined>;
  getRetentionPolicy(id: string): Promise<RetentionPolicy | undefined>;
  updateRetentionPolicy(id: string, policy: Partial<RetentionPolicy>): Promise<RetentionPolicy>;
  deleteRetentionPolicy(id: string, tenantId?: string): Promise<void>;
  updateRetentionPolicyWithTenantCheck(id: string, tenantId: string, policy: Partial<RetentionPolicy>): Promise<RetentionPolicy | undefined>;
  deleteRetentionPolicyWithTenantCheck(id: string, tenantId: string, isSuperAdmin?: boolean): Promise<RetentionPolicy | undefined>;

  // Security Log operations
  createSecurityLog(log: InsertSecurityLog): Promise<SecurityLog>;
  createSecurityLogBatch(logs: InsertSecurityLog[], opts?: { idempotent?: boolean }): Promise<SecurityLog[]>;
  getSecurityLogs(tenantId?: string, limit?: number): Promise<SecurityLog[]>;
  getSecurityLogsPaginated(options: {
    tenantId?: string;
    page?: number;
    limit?: number;
    maxLimit?: number;
    level?: string;
    search?: string;
    startDate?: Date;
    endDate?: Date;
    component?: string;
  }): Promise<{ logs: SecurityLog[]; total: number; page: number; totalPages: number }>;
  getSecurityLog(id: string): Promise<SecurityLog | undefined>;
  updateSecurityLog(id: string, log: Partial<SecurityLog>): Promise<SecurityLog>;
  deleteSecurityLog(id: string, tenantId?: string): Promise<void>;

  // Onboarding operations
  createOnboardingProgress(progress: InsertOnboardingProgress): Promise<OnboardingProgress>;
  getOnboardingProgress(userId: string): Promise<OnboardingProgress | undefined>;
  updateOnboardingProgress(userId: string, updates: Partial<OnboardingProgress>): Promise<OnboardingProgress>;
  completeOnboardingStep(userId: string, stepNumber: number, stepData?: any): Promise<OnboardingProgress>;
  resetOnboardingProgress(userId: string): Promise<OnboardingProgress>;

  // Agent Management operations
  /** `executor`: a transaction to insert in (enrolment holds a hostname lock in one). */
  createAgent(agent: InsertAgent, executor?: typeof db): Promise<Agent>;
  getAgents(tenantId?: string, filters?: { search?: string; conn?: "online" | "offline"; heartbeatCutoff?: Date; limit?: number; offset?: number }): Promise<Agent[]>;
  getAgentCount(tenantId: string, filters?: { search?: string; conn?: "online" | "offline"; heartbeatCutoff?: Date }): Promise<number>;
  getAgentFleetSummary(tenantId: string, heartbeatCutoff?: Date): Promise<{ total: number; online: number; offline: number; byVersion: Record<string, number> }>;
  getAgentById(id: string): Promise<Agent | undefined>;
  getAgentByApiKey(apiKey: string): Promise<Agent | undefined>;
  rotateAgentApiKey(id: string): Promise<string | null>;
  updateAgent(id: string, agent: Partial<Agent>): Promise<Agent>;
  revokeAgent(id: string, revokedBy: string): Promise<Agent>;
  // Certificate pinning (mTLS defense-in-depth): pin a client-cert SHA-256
  // fingerprint on the agent (fingerprint set, authMethod 'mtls') or clear it
  // (fingerprint null, authMethod back to 'api_key' — revert to Bearer-only).
  setAgentCertPin(id: string, fingerprint: string | null, authMethod: string): Promise<Agent>;
  deleteAgent(id: string): Promise<void>;

  // Agent enrollment tokens (fleet deployment). The shared credential that lets
  // one deployment artifact enrol many endpoints, each receiving its own unique
  // agent key. See shared/schema.ts agentEnrollmentTokens for the security
  // properties this is required to preserve.
  createAgentEnrollmentToken(input: {
    tenantId: string;
    name: string;
    description?: string | null;
    defaultGroupId?: string | null;
    expiresInDays: number;
    maxUses?: number | null;
    createdBy?: string | null;
  }): Promise<{ token: AgentEnrollmentToken; plaintext: string }>;
  getAgentEnrollmentTokens(tenantId: string): Promise<AgentEnrollmentToken[]>;
  revokeAgentEnrollmentToken(id: string, revokedBy: string | null): Promise<AgentEnrollmentToken | undefined>;
  /**
   * Validate and atomically consume one use of an enrollment token.
   *
   * Returns the token row on success, or null when the token is unknown,
   * revoked, expired, or has exhausted maxUses. The bounds live in the UPDATE's
   * WHERE clause rather than in a read-then-write, because a fleet rollout is a
   * thundering herd by construction: a whole OU powering on at 09:00 enrols
   * concurrently, and a check-then-increment would let maxUses be overshot by
   * however many requests are in flight.
   */
  consumeAgentEnrollmentToken(plaintext: string): Promise<AgentEnrollmentToken | null>;

  // Fleet health SLA (Wave 8b) — cross-tenant list for the health sweep + the
  // per-tenant SLA policy (one row per tenant, upserted).
  listAllAgents(): Promise<Agent[]>;
  getAgentHealthPolicy(tenantId: string): Promise<AgentHealthPolicy | undefined>;
  upsertAgentHealthPolicy(tenantId: string, updates: Partial<InsertAgentHealthPolicy>): Promise<AgentHealthPolicy>;

  // Agent groups (fleet ergonomics — shared config templates)
  getAgentGroups(tenantId: string): Promise<AgentGroup[]>;
  getAgentGroupById(id: string): Promise<AgentGroup | undefined>;
  createAgentGroup(group: InsertAgentGroup): Promise<AgentGroup>;
  updateAgentGroup(id: string, updates: Partial<AgentGroup>): Promise<AgentGroup>;
  deleteAgentGroup(id: string, tenantId?: string): Promise<void>;
  getAgentGroupMemberCounts(tenantId: string): Promise<Record<string, number>>;
  assignAgentToGroup(agentId: string, groupId: string | null): Promise<Agent>;

  // Agent Activity operations
  recordAgentActivity(activity: InsertAgentActivity): Promise<AgentActivity>;
  getAgentActivity(agentId: string, limit?: number): Promise<AgentActivity[]>;
  updateAgentLastSeen(agentId: string, ipAddress?: string): Promise<void>;

  // Active Response (server-commanded agent actions)
  createAgentAction(action: InsertAgentAction): Promise<AgentAction>;
  // Artefacts an endpoint sent back — a collected file, a diagnostics bundle, or
  // the record of a quarantine. The bytes live on disk; these rows are the index.
  createAgentArtifact(a: InsertAgentArtifact): Promise<AgentArtifact>;
  getAgentArtifactById(id: string): Promise<AgentArtifact | undefined>;
  getAgentArtifacts(tenantId: string, filters?: { agentId?: string; limit?: number }): Promise<AgentArtifact[]>;
  updateAgentArtifactStatus(id: string, status: string): Promise<AgentArtifact | undefined>;
  countRecentAgentActions(tenantId: string, actionTypes: string[], windowMinutes: number): Promise<number>;
  getAgentActionById(id: string): Promise<AgentAction | undefined>;
  getPendingAgentActions(agentId: string): Promise<AgentAction[]>;
  getAgentActions(tenantId: string, filters?: { agentId?: string; status?: string; limit?: number }): Promise<AgentAction[]>;
  updateAgentActionStatus(id: string, status: string, result?: any): Promise<AgentAction>;
  markAgentActionsSent(ids: string[]): Promise<void>;
  // Returns the rows it expired, not a count. A response action that expired
  // never ran, and the operator who dispatched it is not told unless the caller
  // can name which agent and which verb — see server/index.ts.
  expireStaleAgentActions(): Promise<ExpiredAgentAction[]>;

  // Staged rollout for fleet updates — see server/agentRollout.ts. The rollout
  // row and its member rows are created in ONE transaction: a rollout whose
  // members only partly exist would gate on a wave that is missing half the
  // fleet and call it healthy.
  createAgentRollout(rollout: InsertAgentUpgradeRollout, members: Omit<InsertAgentUpgradeRolloutMember, "rolloutId">[]): Promise<AgentUpgradeRollout>;
  getAgentRolloutById(id: string): Promise<AgentUpgradeRollout | undefined>;
  getAgentRollouts(tenantId: string, filters?: { limit?: number }): Promise<AgentUpgradeRollout[]>;
  getAgentRolloutMembers(rolloutId: string): Promise<AgentUpgradeRolloutMember[]>;
  listActiveAgentRollouts(): Promise<AgentUpgradeRollout[]>;
  updateAgentRollout(id: string, patch: Record<string, unknown>): Promise<AgentUpgradeRollout | undefined>;
  updateAgentRolloutMember(id: string, patch: Record<string, unknown>): Promise<AgentUpgradeRolloutMember | undefined>;
  // Expire named actions that the agent has NOT collected yet. Halting a
  // rollout has to reach the updates already in flight, or "stop" only stops
  // the waves that had not started. Anything already 'acknowledged' or
  // 'completed' is left alone — it cannot be recalled and must not be
  // misreported as cancelled.
  cancelPendingAgentActions(actionIds: string[]): Promise<number>;

  // Live Query (osquery-style on-demand READ-ONLY endpoint interrogation)
  createAgentQuery(query: InsertAgentQuery): Promise<AgentQuery>;
  createAgentQueries(queries: InsertAgentQuery[]): Promise<AgentQuery[]>;
  bumpAgentsConfig(tenantId: string, agentIds: string[]): Promise<void>;
  getAgentQueryById(id: string): Promise<AgentQuery | undefined>;
  getPendingAgentQueries(agentId: string): Promise<AgentQuery[]>;
  getAgentQueries(tenantId: string, filters?: { agentId?: string; status?: string; queryBatchId?: string; limit?: number }): Promise<AgentQuery[]>;
  getAgentQueryStatusesByBatch(tenantId: string, batchIds: string[]): Promise<Array<{ queryBatchId: string | null; status: string; rowCount: number | null }>>;
  updateAgentQueryStatus(id: string, status: string, result?: any, rowCount?: number): Promise<AgentQuery>;
  markAgentQueriesSent(ids: string[]): Promise<void>;
  expireStaleAgentQueries(): Promise<number>;

  // Fleet-wide live query broadcast: a batch fans out into N per-agent queries.
  createAgentQueryBatch(batch: InsertAgentQueryBatch): Promise<AgentQueryBatch>;
  getAgentQueryBatchById(id: string): Promise<AgentQueryBatch | undefined>;
  getAgentQueryBatches(tenantId: string, filters?: { limit?: number }): Promise<AgentQueryBatch[]>;

  // Endpoint threat-scan rules (hash + YARA-subset, distributed to agents)
  getThreatRules(tenantId?: string, enabledOnly?: boolean): Promise<ThreatRule[]>;
  getThreatRuleById(id: string): Promise<ThreatRule | undefined>;
  createThreatRule(rule: InsertThreatRule): Promise<ThreatRule>;
  updateThreatRule(id: string, updates: Partial<ThreatRule>): Promise<ThreatRule>;
  deleteThreatRule(id: string, tenantId?: string): Promise<void>;
  // Edge log-pipeline rules (drop/sample/redact/enrich distributed to agents).
  getLogPipelineRules(tenantId?: string, enabledOnly?: boolean): Promise<LogPipelineRule[]>;
  getLogPipelineRuleById(id: string): Promise<LogPipelineRule | undefined>;
  createLogPipelineRule(rule: InsertLogPipelineRule): Promise<LogPipelineRule>;
  updateLogPipelineRule(id: string, updates: Partial<LogPipelineRule>): Promise<LogPipelineRule>;
  deleteLogPipelineRule(id: string, tenantId?: string): Promise<void>;

  getAgentDetectionRules(tenantId?: string, enabledOnly?: boolean): Promise<AgentDetectionRule[]>;
  getAgentDetectionRuleById(id: string): Promise<AgentDetectionRule | undefined>;
  createAgentDetectionRule(rule: InsertAgentDetectionRule): Promise<AgentDetectionRule>;
  updateAgentDetectionRule(id: string, updates: Partial<AgentDetectionRule>): Promise<AgentDetectionRule>;
  deleteAgentDetectionRule(id: string, tenantId?: string): Promise<void>;

  // AI Model operations
  createAiModel(model: InsertAiModel): Promise<AiModel>;
  getAiModels(tenantId?: string): Promise<AiModel[]>;
  getAiModel(id: string): Promise<AiModel | undefined>;
  updateAiModel(id: string, model: Partial<AiModel>): Promise<AiModel>;
  deleteAiModel(id: string): Promise<void>;

  // AI Task Assignment operations
  createAiTaskAssignment(assignment: InsertAiTaskAssignment): Promise<AiTaskAssignment>;
  getAiTaskAssignments(tenantId: string, taskType?: string): Promise<AiTaskAssignment[]>;
  getAiTaskAssignment(id: string): Promise<AiTaskAssignment | undefined>;
  updateAiTaskAssignment(id: string, assignment: Partial<AiTaskAssignment>, tenantId?: string): Promise<AiTaskAssignment>;
  deleteAiTaskAssignment(id: string, tenantId?: string): Promise<void>;

  // Ori.co GPU hosting operations
  getOriConfiguration(tenantId: string): Promise<any>;
  upsertOriConfiguration(tenantId: string, config: any): Promise<void>;
  createOriInstance(instance: any): Promise<string>;
  getOriInstance(instanceId: string): Promise<any>;
  updateOriInstance(instanceId: string, updates: any): Promise<void>;
  getOriInstancesByTenant(tenantId: string): Promise<any[]>;

  // AI Query Cache operations
  getCachedAiQuery(queryHash: string, tenantId?: string): Promise<AiQueryCache | null>;
  createCachedAiQuery(cache: InsertAiQueryCache): Promise<AiQueryCache>;
  updateCacheHit(cacheId: string): Promise<void>;
  deleteCachedAiQuery(cacheId: string): Promise<void>;
  clearExpiredAiCache(tenantId?: string): Promise<number>;
  getCacheStats(tenantId: string, days: number): Promise<{
    totalQueries: number;
    cacheHits: number;
    cacheMisses: number;
    hitRate: number;
    estimatedSavings: number;
    topQueries: Array<{
      query: string;
      hitCount: number;
      contextType: string;
      lastAccessed: Date;
    }>;
  }>;
  invalidateContextCache(contextType: string, contextId: string, tenantId: string): Promise<void>;

  // Custom Dashboard operations
  createCustomDashboard(dashboard: InsertCustomDashboard): Promise<CustomDashboard>;
  getCustomDashboards(tenantId?: string, userId?: string): Promise<CustomDashboard[]>;
  getCustomDashboard(id: string): Promise<CustomDashboard | undefined>;
  updateCustomDashboard(id: string, dashboard: Partial<CustomDashboard>): Promise<CustomDashboard>;
  deleteCustomDashboard(id: string, tenantId?: string): Promise<void>;
  
  // Dashboard Widget operations
  createDashboardWidget(widget: InsertDashboardWidget): Promise<DashboardWidget>;
  getDashboardWidgets(dashboardId: string): Promise<DashboardWidget[]>;
  getDashboardWidget(id: string): Promise<DashboardWidget | undefined>;
  updateDashboardWidget(id: string, widget: Partial<DashboardWidget>): Promise<DashboardWidget>;
  deleteDashboardWidget(id: string): Promise<void>;
  deleteDashboardWidgets(dashboardId: string): Promise<void>;
  
  // Dashboard Sharing operations
  shareDashboard(access: InsertDashboardSharedAccess): Promise<DashboardSharedAccess>;
  getDashboardShares(dashboardId: string): Promise<DashboardSharedAccess[]>;
  getUserDashboardAccess(userId: string, tenantId?: string): Promise<DashboardSharedAccess[]>;
  revokeDashboardShare(id: string): Promise<void>;
  updateDashboardShare(id: string, access: Partial<DashboardSharedAccess>): Promise<DashboardSharedAccess>;

  // Platform Branding operations
  getBrandingConfiguration(tenantId: string): Promise<BrandingConfiguration | undefined>;
  createBrandingConfiguration(config: InsertBrandingConfiguration): Promise<BrandingConfiguration>;
  updateBrandingConfiguration(tenantId: string, config: Partial<BrandingConfiguration>): Promise<BrandingConfiguration>;
  
  // Custom Theme operations
  createCustomTheme(theme: InsertCustomTheme): Promise<CustomTheme>;
  getCustomThemes(tenantId?: string): Promise<CustomTheme[]>;
  getCustomTheme(id: string): Promise<CustomTheme | undefined>;
  updateCustomTheme(id: string, theme: Partial<CustomTheme>): Promise<CustomTheme>;
  deleteCustomTheme(id: string): Promise<void>;
  
  // Detection Rule operations
  createDetectionRule(rule: InsertDetectionRule): Promise<DetectionRule>;
  getDetectionRules(tenantId?: string): Promise<DetectionRule[]>;
  getDetectionRule(id: string): Promise<DetectionRule | undefined>;
  updateDetectionRule(id: string, rule: Partial<DetectionRule>): Promise<DetectionRule>;
  deleteDetectionRule(id: string): Promise<void>;
  
  // Report Template operations
  createReportTemplate(template: InsertReportTemplate): Promise<ReportTemplate>;
  getReportTemplates(tenantId?: string): Promise<ReportTemplate[]>;
  getReportTemplate(id: string): Promise<ReportTemplate | undefined>;
  updateReportTemplate(id: string, template: Partial<ReportTemplate>): Promise<ReportTemplate>;
  deleteReportTemplate(id: string): Promise<void>;
  
  // DEPRECATED: Automation Playbook operations - Use SOAR Playbook operations instead
  // createAutomationPlaybook(playbook: InsertAutomationPlaybook): Promise<AutomationPlaybook>;
  // getAutomationPlaybooks(tenantId?: string): Promise<AutomationPlaybook[]>;
  // getAutomationPlaybook(id: string): Promise<AutomationPlaybook | undefined>;
  // updateAutomationPlaybook(id: string, playbook: Partial<AutomationPlaybook>): Promise<AutomationPlaybook>;
  // deleteAutomationPlaybook(id: string): Promise<void>;
  // executePlaybook(playbookId: string, triggeredBy?: string, triggerEvent?: any): Promise<PlaybookExecution>;
  // getPlaybookExecutions(playbookId: string): Promise<PlaybookExecution[]>;
  
  // Integration Webhook operations
  createIntegrationWebhook(webhook: InsertIntegrationWebhook): Promise<IntegrationWebhook>;
  getIntegrationWebhooks(tenantId?: string): Promise<IntegrationWebhook[]>;
  getIntegrationWebhook(id: string): Promise<IntegrationWebhook | undefined>;
  updateIntegrationWebhook(id: string, webhook: Partial<IntegrationWebhook>): Promise<IntegrationWebhook>;
  deleteIntegrationWebhook(id: string, tenantId?: string): Promise<void>;
  logWebhookExecution(log: InsertWebhookLog): Promise<WebhookLog>;
  getWebhookLogs(webhookId: string): Promise<WebhookLog[]>;
  
  // Log Storage Config operations
  createLogStorageConfig(config: InsertLogStorageConfig): Promise<LogStorageConfig>;
  getLogStorageConfig(tenantId: string): Promise<LogStorageConfig | undefined>;
  updateLogStorageConfig(tenantId: string, config: Partial<LogStorageConfig>): Promise<LogStorageConfig>;
  
  // Log Storage Bucket operations (multi-bucket per tenant)
  createLogStorageBucket(bucket: InsertLogStorageBucket): Promise<LogStorageBucket>;
  getLogStorageBuckets(tenantId: string): Promise<LogStorageBucket[]>;
  getLogStorageBucket(id: string): Promise<LogStorageBucket | undefined>;
  getLogStorageBucketByRole(tenantId: string, role: string, isPrimary?: boolean): Promise<LogStorageBucket | undefined>;
  updateLogStorageBucket(id: string, bucket: Partial<LogStorageBucket>): Promise<LogStorageBucket>;
  deleteLogStorageBucket(id: string): Promise<void>;
  setPrimaryBucketForRole(bucketId: string, tenantId: string, role: string): Promise<void>;
  
  // Log Encryption Key operations
  createLogEncryptionKey(key: InsertLogEncryptionKey): Promise<LogEncryptionKey>;
  getLogEncryptionKeys(tenantId: string): Promise<LogEncryptionKey[]>;
  getLogEncryptionKeyById(keyId: string): Promise<LogEncryptionKey | undefined>;
  updateLogEncryptionKeyStatus(keyId: string, status: string): Promise<void>;
  updateLogEncryptionKeyRotation(keyId: string, previousKeyId: string): Promise<void>;
  
  // Log Agent Config operations
  createLogAgentConfig(config: InsertLogAgentConfig): Promise<LogAgentConfig>;
  getLogAgentConfigs(tenantId: string): Promise<LogAgentConfig[]>;
  getLogAgentConfig(id: string): Promise<LogAgentConfig | undefined>;
  getAgentByTokenHash(tokenHash: string): Promise<LogAgentConfig | undefined>;
  updateLogAgentConfig(id: string, config: Partial<LogAgentConfig>): Promise<LogAgentConfig>;
  deleteLogAgentConfig(id: string): Promise<void>;
  
  // Log Object Reference operations
  createLogObjectReference(ref: InsertLogObjectReference): Promise<LogObjectReference>;
  getLogObjectsByTier(tenantId: string, tier: string): Promise<LogObjectReference[]>;
  getLogObjectsByDateRange(tenantId: string, startDate: Date, endDate: Date): Promise<LogObjectReference[]>;
  updateLogObjectTier(id: string, tier: string): Promise<void>;
  updateLogObjectTiers(ids: string[], tier: string): Promise<void>;
  deleteLogObjectReference(id: string): Promise<void>;
  deleteLogObjectReferences(ids: string[]): Promise<void>;
  getAllLogObjects(tenantId: string): Promise<LogObjectReference[]>;
  
  // AI Log Triage Config operations
  createAiLogTriageConfig(config: InsertAiLogTriageConfig): Promise<AiLogTriageConfig>;
  getAiLogTriageConfig(tenantId: string): Promise<AiLogTriageConfig | undefined>;
  updateAiLogTriageConfig(tenantId: string, config: Partial<AiLogTriageConfig>): Promise<AiLogTriageConfig>;

  // SOAR Playbook operations
  createSoarPlaybook(playbook: InsertSoarPlaybook): Promise<SoarPlaybook>;
  getSoarPlaybooks(tenantId?: string, f?: SoarPlaybookFilter): Promise<SoarPlaybook[]>;
  countSoarPlaybooks(tenantId?: string, f?: SoarPlaybookFilter): Promise<number>;
  getSoarPlaybook(id: string): Promise<SoarPlaybook | undefined>;
  updateSoarPlaybook(id: string, playbook: Partial<SoarPlaybook>): Promise<SoarPlaybook>;
  deleteSoarPlaybook(id: string, tenantId?: string): Promise<void>;
  
  // SOAR Playbook Step operations
  createSoarPlaybookStep(step: InsertSoarPlaybookStep): Promise<SoarPlaybookStep>;
  createSoarPlaybookSteps(steps: InsertSoarPlaybookStep[]): Promise<void>;
  getSoarPlaybookSteps(playbookId: string): Promise<SoarPlaybookStep[]>;
  updateSoarPlaybookStep(id: string, step: Partial<SoarPlaybookStep>): Promise<SoarPlaybookStep>;
  deleteSoarPlaybookStep(id: string): Promise<void>;
  
  // SOAR Playbook Execution operations
  createSoarPlaybookExecution(execution: InsertSoarPlaybookExecution): Promise<SoarPlaybookExecution>;
  getSoarPlaybookExecutions(playbookId?: string, tenantId?: string): Promise<SoarPlaybookExecution[]>;
  updateSoarPlaybookExecution(id: string, execution: Partial<SoarPlaybookExecution>): Promise<SoarPlaybookExecution>;
  updateSoarPlaybookExecutionIfStatus(id: string, expectedStatus: string, execution: Partial<SoarPlaybookExecution>): Promise<SoarPlaybookExecution | undefined>;

  // Attack Path operations
  createAttackPath(path: InsertAttackPath): Promise<AttackPath>;
  getAttackPaths(offenseId?: string, tenantId?: string): Promise<AttackPath[]>;
  getAttackPathStats(offenseId?: string, tenantId?: string): Promise<AttackPathStats>;
  getAttackPath(id: string): Promise<AttackPath | undefined>;
  updateAttackPath(id: string, path: Partial<AttackPath>): Promise<AttackPath>;
  deleteAttackPath(id: string, tenantId?: string): Promise<void>;
  
  // Attack Path Node operations
  createAttackPathNode(node: InsertAttackPathNode): Promise<AttackPathNode>;
  getAttackPathNodes(attackPathId: string): Promise<AttackPathNode[]>;
  updateAttackPathNode(id: string, node: Partial<AttackPathNode>): Promise<AttackPathNode>;
  deleteAttackPathNode(id: string): Promise<void>;
  
  // Attack Path Edge operations
  createAttackPathEdge(edge: InsertAttackPathEdge): Promise<AttackPathEdge>;
  getAttackPathEdges(attackPathId: string): Promise<AttackPathEdge[]>;
  deleteAttackPathEdge(id: string): Promise<void>;

  // Cost Metrics operations (ROI Dashboard)
  createCostMetric(metric: InsertCostMetric): Promise<CostMetric>;
  getCostMetrics(tenantId?: string, periodType?: string): Promise<CostMetric[]>;
  
  // Threat Value Estimates operations
  getThreatValueEstimates(): Promise<ThreatValueEstimate[]>;
  upsertThreatValueEstimate(estimate: InsertThreatValueEstimate): Promise<ThreatValueEstimate>;

  // Credential Monitoring operations (Dark Web)
  createCredentialMonitoringDomain(domain: InsertCredentialMonitoringDomain): Promise<CredentialMonitoringDomain>;
  getCredentialMonitoringDomains(tenantId?: string): Promise<CredentialMonitoringDomain[]>;
  updateCredentialMonitoringDomain(id: string, domain: Partial<CredentialMonitoringDomain>): Promise<CredentialMonitoringDomain>;
  
  // Credential Breach operations
  createCredentialBreach(breach: InsertCredentialBreach): Promise<CredentialBreach>;
  getCredentialBreaches(tenantId?: string, status?: string): Promise<CredentialBreach[]>;
  updateCredentialBreach(id: string, breach: Partial<CredentialBreach>): Promise<CredentialBreach>;
  
  // Dark Web Mention operations
  createDarkWebMention(mention: InsertDarkWebMention): Promise<DarkWebMention>;
  getDarkWebMentions(tenantId?: string, status?: string): Promise<DarkWebMention[]>;

  // UEBA User Profile operations
  createUebaUserProfile(profile: InsertUebaUserProfile): Promise<UebaUserProfile>;
  getUebaUserProfiles(tenantId?: string, riskLevel?: string, limit?: number, offset?: number, search?: string): Promise<UebaUserProfile[]>;
  countUebaUserProfiles(tenantId?: string, riskLevel?: string, search?: string): Promise<number>;
  getUebaUserProfile(id: string): Promise<UebaUserProfile | undefined>;
  updateUebaUserProfile(id: string, profile: Partial<UebaUserProfile>): Promise<UebaUserProfile>;
  
  // UEBA Anomaly operations
  createUebaAnomaly(anomaly: InsertUebaAnomaly): Promise<UebaAnomaly>;
  getUebaAnomalies(userProfileId?: string, tenantId?: string, status?: string | string[], limit?: number): Promise<UebaAnomaly[]>;
  updateUebaAnomaly(id: string, anomaly: Partial<UebaAnomaly>): Promise<UebaAnomaly>;
  
  // UEBA Risk Rule operations
  createUebaRiskRule(rule: InsertUebaRiskRule): Promise<UebaRiskRule>;
  getUebaRiskRules(tenantId?: string): Promise<UebaRiskRule[]>;
  updateUebaRiskRule(id: string, rule: Partial<UebaRiskRule>): Promise<UebaRiskRule>;

  // Security Hardening - Login Events
  createLoginEvent(event: InsertLoginEvent): Promise<LoginEvent>;
  getLoginEvents(tenantId?: string, filters?: { userId?: string; success?: boolean; suspicious?: boolean; limit?: number; offset?: number }): Promise<LoginEvent[]>;
  getLoginEventCount(tenantId?: string, filters?: { userId?: string; success?: boolean; suspicious?: boolean; since?: Date }): Promise<number>;
  getRecentLoginsByUser(userId: string, limit?: number): Promise<LoginEvent[]>;

  // Security Hardening - Account Lockouts
  getAccountLockout(userId: string): Promise<AccountLockout | undefined>;
  incrementFailedLogin(userId: string, tenantId?: string): Promise<AccountLockout>;
  lockAccount(userId: string, reason: string, durationMinutes?: number, tenantId?: string): Promise<AccountLockout>;
  unlockAccount(userId: string, unlockedBy: string): Promise<AccountLockout | undefined>;
  resetFailedAttempts(userId: string): Promise<void>;
  isAccountLocked(userId: string): Promise<boolean>;

  // Security Hardening - Security Audit Events (DB-backed)
  createSecurityAuditEvent(event: InsertSecurityAuditEvent): Promise<SecurityAuditEvent>;
  getSecurityAuditEvents(tenantId?: string, filters?: { eventType?: string; severity?: string; userId?: string; outcome?: string; search?: string; limit?: number; offset?: number; startDate?: Date; endDate?: Date }): Promise<SecurityAuditEvent[]>;
  getSecurityAuditEventCount(tenantId?: string, filters?: { eventType?: string; severity?: string; userId?: string; outcome?: string; search?: string; startDate?: Date; endDate?: Date; since?: Date }): Promise<number>;
  getSecurityAuditEventFacets(tenantId?: string): Promise<{ eventTypes: string[]; outcomes: string[] }>;
  getSecurityEventSummary(tenantId?: string, since?: Date): Promise<{ eventType: string; count: number; severity: string }[]>;

  // Security Hardening - Session Audit
  createSessionAudit(session: InsertSessionAudit): Promise<SessionAuditRecord>;
  getActiveSessions(userId: string): Promise<SessionAuditRecord[]>;
  getSessionAuditByTenant(tenantId: string): Promise<SessionAuditRecord[]>;
  countActiveSessionsByTenant(tenantId: string): Promise<number>;
  updateSessionLastSeen(sessionId: string): Promise<void>;
  revokeSession(sessionId: string, revokedBy: string, reason?: string): Promise<void>;
  revokeAllUserSessions(userId: string, revokedBy: string, excludeSessionId?: string): Promise<number>;

  // API Key Management
  createApiKey(key: InsertApiKey): Promise<ApiKey>;
  getApiKeys(tenantId: string): Promise<ApiKey[]>;
  getApiKeyByHash(keyHash: string): Promise<ApiKey | undefined>;
  revokeApiKey(id: string, revokedBy: string): Promise<void>;
  updateApiKeyLastUsed(id: string): Promise<void>;

  // IP Access Rules
  createIpAccessRule(rule: InsertIpAccessRule): Promise<IpAccessRule>;
  getIpAccessRules(tenantId: string): Promise<IpAccessRule[]>;
  getActiveIpAccessRules(tenantId: string): Promise<IpAccessRule[]>;
  updateIpAccessRule(id: string, rule: Partial<IpAccessRule>): Promise<IpAccessRule | undefined>;
  deleteIpAccessRule(id: string): Promise<void>;
  checkIpAccess(tenantId: string, ipAddress: string): Promise<{ allowed: boolean; rule?: IpAccessRule }>;

  // Compliance Frameworks
  getComplianceFrameworks(tenantId?: string): Promise<ComplianceFramework[]>;
  createComplianceFramework(framework: InsertComplianceFramework): Promise<ComplianceFramework>;
  getComplianceReports(tenantId?: string): Promise<ComplianceReport[]>;
  createComplianceReport(report: InsertComplianceReport): Promise<ComplianceReport>;
  updateComplianceReport(id: string, data: Partial<ComplianceReport>): Promise<ComplianceReport | undefined>;

  // Entity Profiling
  getEntityProfiles(tenantId: string, filters?: { entityType?: string; riskLevel?: string; status?: string; limit?: number; offset?: number }): Promise<EntityProfile[]>;
  getEntityProfileCount(tenantId: string, filters?: { entityType?: string; riskLevel?: string; status?: string }): Promise<number>;
  getEntityProfile(id: string): Promise<EntityProfile | undefined>;
  getEntityProfileByValue(tenantId: string, entityType: string, normalizedValue: string): Promise<EntityProfile | undefined>;
  getEntityProfilesByValues(tenantId: string, entityType: string, normalizedValues: string[]): Promise<EntityProfile[]>;
  createEntityProfile(profile: InsertEntityProfile): Promise<EntityProfile>;
  updateEntityProfile(id: string, data: Partial<EntityProfile>): Promise<EntityProfile>;
  deleteEntityProfile(id: string): Promise<void>;
  getEntitySightings(entityProfileId: string): Promise<EntitySighting[]>;
  createEntitySighting(sighting: InsertEntitySighting): Promise<EntitySighting>;
  createEntitySightings(sightings: InsertEntitySighting[]): Promise<EntitySighting[]>;
  getEntityProfilingConfigs(tenantId: string): Promise<EntityProfilingConfig[]>;
  getEntityProfilingConfig(id: string): Promise<EntityProfilingConfig | undefined>;
  createEntityProfilingConfig(config: InsertEntityProfilingConfig): Promise<EntityProfilingConfig>;
  updateEntityProfilingConfig(id: string, data: Partial<EntityProfilingConfig>): Promise<EntityProfilingConfig>;
  deleteEntityProfilingConfig(id: string): Promise<void>;
}

/**
 * Estate-wide attack-path totals, counted in the database.
 *
 * The Attack Path Analysis page used to compute its four headline numbers in the
 * browser by folding over whatever `getAttackPaths()` returned — and that call
 * ends in `.limit(500)`. So the cards did not report the estate, they reported
 * the page: "500 Attack Paths" on a tenant with any number above 500, and
 * "Affected Nodes" as a SUM over an arbitrary most-recent-500 slice. Worse, the
 * list is ordered by `created_at DESC`, so the visible slice is biased toward
 * whatever was generated last rather than being a fair sample.
 *
 * The same defect was found and fixed for UEBA (`/api/ueba/stats`), whose own
 * comment records the identical 500-cap skew. A headline that silently means
 * "of the ones we happened to load" is the shape to look for.
 *
 * Counted with COUNT/SUM over the full table so the number means what the label
 * says. The predicates mirror what the UI used to compute in JS, exactly:
 *   highSeverity  severity IN ('critical','high')
 *   activeThreats is_active true  (NULL is not true — matched the JS truthiness)
 *   affectedNodes SUM(total_nodes), NULLs treated as 0 (matched `|| 0`)
 */
export interface AttackPathStats {
  total: number;
  highSeverity: number;
  affectedNodes: number;
  activeThreats: number;
  /** How many rows the list endpoint will actually return, so the UI can say so. */
  returnedByList: number;
}

/** Rows the list endpoint returns, by call shape. Kept beside the stats query so
 *  the "showing N of M" disclosure cannot drift away from the real cap. */
export const ATTACK_PATH_LIST_LIMIT = 500;
export const ATTACK_PATH_LIST_LIMIT_BY_OFFENSE = 200;

async function queryAttackPathStats(offenseId?: string, tenantId?: string): Promise<AttackPathStats> {
  const where = offenseId
    ? (tenantId
        ? sql`WHERE offense_id = ${offenseId} AND tenant_id = ${tenantId}`
        : sql`WHERE offense_id = ${offenseId}`)
    : (tenantId ? sql`WHERE tenant_id = ${tenantId}` : sql``);

  const rows: any = await db.execute(sql`
    SELECT
      COUNT(*)::int                                                    AS total,
      COUNT(*) FILTER (WHERE severity IN ('critical','high'))::int     AS high_severity,
      COALESCE(SUM(total_nodes), 0)::int                               AS affected_nodes,
      COUNT(*) FILTER (WHERE is_active)::int                           AS active_threats
    FROM attack_paths
    ${where}
  `);
  const r = ((rows as any).rows ?? rows)[0] ?? {};
  const total = Number(r.total) || 0;
  const cap = offenseId ? ATTACK_PATH_LIST_LIMIT_BY_OFFENSE : ATTACK_PATH_LIST_LIMIT;
  return {
    total,
    highSeverity: Number(r.high_severity) || 0,
    affectedNodes: Number(r.affected_nodes) || 0,
    activeThreats: Number(r.active_threats) || 0,
    returnedByList: Math.min(total, cap),
  };
}

export class DatabaseStorage implements IStorage {
  // Tenant operations
  async createTenant(tenant: InsertTenant): Promise<Tenant> {
    const [result] = await db.insert(tenants).values(tenant).returning();
    return result;
  }

  async getTenants(limit = 500): Promise<Tenant[]> {
    return await db.select().from(tenants).orderBy(desc(tenants.createdAt)).limit(Math.min(limit, 2000));
  }

  async getTenantById(id: string): Promise<Tenant | undefined> {
    const [result] = await db.select().from(tenants).where(eq(tenants.id, id));
    return result;
  }

  async getTenantByBindplaneAgentId(agentId: string): Promise<Tenant | undefined> {
    const [result] = await db.select().from(tenants).where(eq(tenants.bindplaneAgentId, agentId));
    return result;
  }

  async getTenantByFluentbitAgentId(agentId: string): Promise<Tenant | undefined> {
    const [result] = await db.select().from(tenants).where(eq(tenants.fluentbitAgentId, agentId));
    return result;
  }

  async updateTenant(id: string, tenant: Partial<Tenant>): Promise<Tenant> {
    const [result] = await db.update(tenants).set(tenant).where(eq(tenants.id, id)).returning();
    return result;
  }

  async ensureTenantForUser(userId: string, name: string, email: string): Promise<Tenant> {
    // Check if tenant with this ID already exists
    const existing = await this.getTenantById(userId);
    if (existing) {
      return existing;
    }
    
    // Create a new tenant with the user's ID as the tenant ID
    // This ensures the user can be linked to their tenant
    const [result] = await db.insert(tenants).values({
      id: userId,
      name: name,
      contactEmail: email,
    } as any).onConflictDoNothing().returning();
    
    // If insert didn't return (conflict), get the existing tenant
    if (!result) {
      const [existingTenant] = await db.select().from(tenants).where(eq(tenants.id, userId));
      if (!existingTenant) throw new Error(`Tenant ${userId} could not be created or found`);
      return existingTenant;
    }

    return result;
  }

  // User operations (authentication required)
  async getUser(id: string): Promise<UserWithRole | undefined> {
    const [result] = await db
      .select({
        id: users.id,
        email: users.email,
        firstName: users.firstName,
        lastName: users.lastName,
        profileImageUrl: users.profileImageUrl,
        roleId: users.roleId,
        mfaEnabled: users.mfaEnabled,
        mfaSecret: users.mfaSecret,
        backupCodes: users.backupCodes,
        lastLoginAt: users.lastLoginAt,
        loginAttempts: users.loginAttempts,
        lockedUntil: users.lockedUntil,
        // isActive MUST be projected: every deactivation guard on the OIDC, SAML,
        // and API-key paths is written `(dbUser as any).isActive === false`. When
        // this column is omitted the field is `undefined`, so `undefined === false`
        // is always false and NONE of those guards ever fire — a deactivated /
        // offboarded user could re-login via SSO and their API keys kept
        // authenticating. (Native login reads the full row separately, which masked
        // the bug.) Select it so those checks work as written.
        isActive: users.isActive,
        eulaAcceptedAt: users.eulaAcceptedAt,
        eulaVersion: users.eulaVersion,
        tenantId: users.tenantId,
        createdAt: users.createdAt,
        updatedAt: users.updatedAt,
        // Include role information — prefer the roles table name; fall back to
        // the direct users.role text column for users without a roleId set.
        role: sql<string>`COALESCE(${roles.name}, ${users.role})`,
        roleDisplayName: roles.displayName,
        rolePermissions: roles.permissions,
      })
      .from(users)
      .leftJoin(roles, eq(users.roleId, roles.id))
      .where(eq(users.id, id));

    return result;
  }

  // Batch fetch by id — one query for many users (e.g. resolving the distinct
  // authors of an offense's notes) instead of one getUser per id.
  async getUsersByIds(ids: string[]): Promise<User[]> {
    if (ids.length === 0) return [];
    return await db.select().from(users).where(inArray(users.id, ids));
  }

  /**
   * Resolve a user by email. Used by the offense-assignment endpoint to
   * translate the UI's chosen email back to a UUID before persisting to
   * the assignedTo FK column (which is users.id, not users.email).
   *
   * Returns the same shape as getUser (with role join) so callers can
   * use it interchangeably.
   */
  async getUserByEmail(email: string): Promise<UserWithRole | undefined> {
    const [result] = await db
      .select({
        id: users.id,
        email: users.email,
        firstName: users.firstName,
        lastName: users.lastName,
        profileImageUrl: users.profileImageUrl,
        roleId: users.roleId,
        mfaEnabled: users.mfaEnabled,
        mfaSecret: users.mfaSecret,
        backupCodes: users.backupCodes,
        lastLoginAt: users.lastLoginAt,
        loginAttempts: users.loginAttempts,
        lockedUntil: users.lockedUntil,
        // See getUser: isActive must be projected or deactivation guards are dead.
        isActive: users.isActive,
        eulaAcceptedAt: users.eulaAcceptedAt,
        eulaVersion: users.eulaVersion,
        tenantId: users.tenantId,
        createdAt: users.createdAt,
        updatedAt: users.updatedAt,
        role: sql<string>`COALESCE(${roles.name}, ${users.role})`,
        roleDisplayName: roles.displayName,
      } as any)
      .from(users)
      .leftJoin(roles, eq(users.roleId, roles.id))
      .where(eq(users.email, email))
      .limit(1);
    return result as any;
  }

  async upsertUser(userData: UpsertUser, opts?: { emailVerified?: boolean; defaultRole?: string }): Promise<User> {
    // Honor an explicitly-provided tenantId (e.g. the bootstrap superadmin joins
    // the shared "default" tenant); otherwise fall back to a per-user tenant
    // (the MSSP auto-provision pattern for OIDC logins).
    const resolvedTenant = (userData as any).tenantId || (userData.id as string);
    // Ensure tenant exists before inserting user (tenant_id is a FK to tenants.id)
    await this.ensureTenantForUser(
      resolvedTenant,
      (userData as any).firstName || (userData as any).email || userData.id as string,
      (userData as any).email || `${userData.id}@local`
    );

    const dataWithTenant = {
      ...userData,
      tenantId: resolvedTenant,
      // Provisioning role for a NEW SSO user only. Applied to the INSERT values,
      // NOT the onConflictDoUpdate set (which spreads userData) — so an existing
      // user's role is never touched by a login (no downgrade), while a brand-new
      // JIT-provisioned account gets the fail-closed default the caller chose
      // (viewer) instead of the schema default (analyst). An admin elevates later.
      ...(opts?.defaultRole ? { role: opts.defaultRole } : {}),
    } as any;

    // First try upsert by id
    try {
      const [user] = await db
        .insert(users)
        .values(dataWithTenant as any)
        .onConflictDoUpdate({
          target: users.id,
          set: {
            ...userData,
            // Only an EXPLICIT tenantId moves an existing user. The per-user
            // fallback (resolvedTenant = userData.id) is a provisioning default
            // for a brand-new SSO account; applying it on the conflict branch
            // rewrote an admin-provisioned user's tenant to a fresh per-user
            // tenant on their second OIDC login, silently undoing the assignment.
            ...((userData as any).tenantId ? { tenantId: resolvedTenant } : {}),
            updatedAt: new Date(),
          } as any,
        })
        .returning();
      return user;
    } catch (err: any) {
      // If email unique constraint violated, find existing user by email and update
      if (err?.code === '23505' && err?.constraint === 'users_email_unique') {
        const existing = await db.select().from(users)
          .where(eq(users.email, userData.email as string))
          .limit(1);
        if (existing.length > 0) {
          // SECURITY: this branch rewrites users.id to the caller-supplied (OIDC
          // sub) id while keeping the existing row's role/tenant — so an OIDC login
          // presenting sub=<attacker> + email=<victim> could REBIND the victim's
          // account to the attacker's id and inherit the victim's role/tenant
          // (account takeover; for the bootstrap superadmin, full superadmin),
          // bypassing password/lockout/MFA. Two guards:
          //  1. NEVER rebind a PASSWORD-based local account by email (the SAML path
          //     refuses this too).
          //  2. Only rebind an SSO-managed account when the IdP asserted the email as
          //     VERIFIED. A permissive/rogue IdP that omits email_verified (or lets a
          //     user self-set an arbitrary email) must not be able to collide with a
          //     real user's address and take it over. An id/sub migration for an
          //     unverified-email IdP must be reconciled by an admin, not auto-linked.
          if ((existing[0] as any).passwordHash) {
            throw Object.assign(
              new Error("This email belongs to a password-based account; SSO auto-link is not permitted"),
              { code: 'SSO_LINK_REFUSED' },
            );
          }
          if (opts?.emailVerified !== true) {
            throw Object.assign(
              new Error("An account with this email already exists under a different identity; SSO auto-link by email requires a verified email"),
              { code: 'SSO_LINK_REFUSED' },
            );
          }
          const [updated] = await db.update(users)
            .set({ ...userData, updatedAt: new Date() } as any)
            .where(eq(users.email, userData.email as string))
            .returning();
          return updated;
        }
      }
      throw err;
    }
  }

  async getAllUsers(tenantId?: string): Promise<User[]> {
    if (tenantId) {
      return await db.select().from(users)
        .where(eq(users.tenantId, tenantId))
        .orderBy(desc(users.createdAt))
        .limit(5000);
    }
    return await db.select().from(users).orderBy(desc(users.createdAt)).limit(5000);
  }

  async createUser(userData: InsertUser): Promise<User> {
    const [user] = await db.insert(users).values(userData).returning();
    if (!user) throw new Error(`User creation failed for ${userData.email}`);
    return user;
  }

  async updateUser(id: string, userData: Partial<User>): Promise<User> {
    const [user] = await db
      .update(users)
      .set({ ...userData, updatedAt: new Date() })
      .where(eq(users.id, id))
      .returning();
    if (!user) throw new Error(`User ${id} not found for update`);
    return user;
  }

  // Atomically increment the failed-attempt counter and lock the account once the
  // threshold is reached, in a SINGLE UPDATE. A JS read-modify-write (SELECT then blind
  // SET login_attempts = N) races under a concurrent burst — every request reads the same
  // stale count, computes N=1, and the "5 strikes → lock" backstop never fires, defeating
  // the cross-IP brute-force / MFA-lockout control. Postgres serializes row updates, so N
  // concurrent failures produce login_attempts = N and the lock trips at the threshold.
  async registerAuthFailure(id: string, threshold = 5, lockMs = 30 * 60 * 1000): Promise<{ loginAttempts: number; lockedUntil: Date | null }> {
    const lockAt = new Date(Date.now() + lockMs);
    const result: any = await db.execute(sql`
      UPDATE users
      SET login_attempts = COALESCE(login_attempts, 0) + 1,
          locked_until = CASE WHEN COALESCE(login_attempts, 0) + 1 >= ${threshold}
                              THEN ${lockAt} ELSE locked_until END,
          updated_at = NOW()
      WHERE id = ${id}
      RETURNING login_attempts, locked_until
    `);
    const row = (result.rows ?? result)[0] ?? {};
    return {
      loginAttempts: Number(row.login_attempts ?? 0),
      lockedUntil: row.locked_until ? new Date(row.locked_until) : null,
    };
  }

  async deleteUser(id: string): Promise<void> {
    // 52 of 56 FK constraints on users.id are NO ACTION (the default) —
    // direct DELETE used to fail with "violates foreign key constraint"
    // on any user who'd ever been assigned an offense, created a rule,
    // or owned anything else. v9 QA report bug #7.
    //
    // Auditing data (audit_logs, security_events) intentionally stores
    // user_id as TEXT (not FK) so it survives this delete. Everything
    // else: NULL out the reference inside a transaction, then delete.
    // pg_constraint introspection picks up new tables automatically — no
    // hand-maintained list to fall out of sync.
    //
    // BUT some FK columns are NOT NULL (offense_notes.author_id,
    // custom_dashboards.created_by, note_attachments.uploaded_by,
    // dashboard_shared_access.granted_by). We can't NULL them — the
    // operator has to reassign / delete those rows first. Pre-flight
    // those before any UPDATE so we can return a useful error listing
    // what's blocking instead of a generic FK-violation 400.
    //
    // Identifier safety: table_name / column_name come from pg_catalog,
    // not user input. We still validate against a tight regex before
    // interpolating to keep the surface clean even if pg_catalog rows
    // ever got injected.
    const ident = /^[a-z_][a-z0-9_]*$/;

    // ── Pre-check NOT NULL FKs ──────────────────────────────────────────
    const notNullCols = await db.execute(sql`
      SELECT cls.relname AS table_name, att.attname AS column_name
      FROM pg_constraint con
      JOIN pg_class cls ON cls.oid = con.conrelid
      JOIN pg_namespace ns ON ns.oid = cls.relnamespace
      JOIN pg_attribute att ON att.attrelid = con.conrelid AND att.attnum = ANY(con.conkey)
      WHERE con.confrelid = (SELECT oid FROM pg_class WHERE relname = 'users' AND relnamespace = (SELECT oid FROM pg_namespace WHERE nspname = 'public'))
        AND con.contype = 'f'
        AND con.confdeltype = 'a'
        AND ns.nspname = 'public'
        AND att.attnotnull
    `);
    const notNullRows = ((notNullCols as any).rows ?? notNullCols) as Array<{ table_name: string; column_name: string }>;
    const blockers: Array<{ table: string; column: string; count: number }> = [];
    for (const r of notNullRows) {
      if (!ident.test(r.table_name) || !ident.test(r.column_name)) continue;
      const tableSql = sql.raw(`"${r.table_name}"`);
      const colSql = sql.raw(`"${r.column_name}"`);
      const c = await db.execute(sql`SELECT count(*)::int AS n FROM ${tableSql} WHERE ${colSql} = ${id}`);
      const n = Number(((c as any).rows ?? c)?.[0]?.n ?? 0);
      if (n > 0) blockers.push({ table: r.table_name, column: r.column_name, count: n });
    }
    if (blockers.length > 0) {
      const summary = blockers.map(b => `${b.count} row(s) in ${b.table}.${b.column}`).join(", ");
      const err: any = new Error(
        `Cannot delete user: ${summary}. Reassign or delete those rows first.`
      );
      err.code = "USER_DELETE_BLOCKED_BY_FK";
      err.blockers = blockers;
      throw err;
    }

    // ── All nullable FKs: NULL them out + DELETE inside a transaction ─
    await db.transaction(async (tx: any) => {
      const result = await tx.execute(sql`
        SELECT cls.relname AS table_name, att.attname AS column_name
        FROM pg_constraint con
        JOIN pg_class cls ON cls.oid = con.conrelid
        JOIN pg_namespace ns ON ns.oid = cls.relnamespace
        JOIN pg_attribute att ON att.attrelid = con.conrelid AND att.attnum = ANY(con.conkey)
        WHERE con.confrelid = (SELECT oid FROM pg_class WHERE relname = 'users' AND relnamespace = (SELECT oid FROM pg_namespace WHERE nspname = 'public'))
          AND con.contype = 'f'
          AND con.confdeltype = 'a'
          AND ns.nspname = 'public'
          AND NOT att.attnotnull
      `);
      const rows = ((result as any).rows ?? result) as Array<{ table_name: string; column_name: string }>;
      for (const r of rows) {
        if (!ident.test(r.table_name) || !ident.test(r.column_name)) continue;
        const tableSql = sql.raw(`"${r.table_name}"`);
        const colSql = sql.raw(`"${r.column_name}"`);
        await tx.execute(sql`UPDATE ${tableSql} SET ${colSql} = NULL WHERE ${colSql} = ${id}`);
      }
      // 4 cascading constraints (ai_dashboard_requests, dashboard_shared_access.user_id,
      // any user-scoped own data) handle themselves on DELETE.
      await tx.delete(users).where(eq(users.id, id));
    });
  }

  // File operations (tenant-aware)
  async createUploadedFile(file: InsertUploadedFile): Promise<UploadedFile> {
    const [result] = await db.insert(uploadedFiles).values(file).returning();
    return result;
  }

  async getUploadedFiles(tenantId?: string): Promise<UploadedFile[]> {
    if (tenantId) {
      return await db.select().from(uploadedFiles)
        .where(eq(uploadedFiles.tenantId, tenantId))
        .orderBy(desc(uploadedFiles.uploadedAt))
        .limit(500);
    }
    return await db.select().from(uploadedFiles).orderBy(desc(uploadedFiles.uploadedAt)).limit(500);
  }

  async updateFileStatus(id: string, status: string): Promise<UploadedFile | undefined> {
    const [result] = await db.update(uploadedFiles).set({ status }).where(eq(uploadedFiles.id, id)).returning();
    return result;
  }

  // AI Insights operations (tenant-aware)
  async createAiInsight(insight: InsertAiInsight): Promise<AiInsight> {
    const [result] = await db.insert(aiInsights).values(insight).returning();
    return result;
  }

  async getAiInsights(tenantId?: string, limit: number = 500): Promise<AiInsight[]> {
    if (tenantId) {
      return await db.select().from(aiInsights)
        .where(eq(aiInsights.tenantId, tenantId))
        .orderBy(desc(aiInsights.createdAt))
        .limit(limit);
    }
    return await db.select().from(aiInsights).orderBy(desc(aiInsights.createdAt)).limit(limit);
  }

  async getRecentInsights(limit: number = 10, tenantId?: string): Promise<AiInsight[]> {
    if (tenantId) {
      return await db.select().from(aiInsights)
        .where(eq(aiInsights.tenantId, tenantId))
        .orderBy(desc(aiInsights.createdAt))
        .limit(limit);
    }
    return await db.select().from(aiInsights)
      .orderBy(desc(aiInsights.createdAt))
      .limit(limit);
  }

  async getHighSeverityInsights(tenantId: string, threshold: string): Promise<AiInsight[]> {
    const severityOrder = { critical: 4, high: 3, medium: 2, low: 1 };
    const minSeverity = severityOrder[threshold as keyof typeof severityOrder] || 1;
    void minSeverity; // threshold filtering applied by caller

    return await db.select().from(aiInsights)
      .where(and(
        eq(aiInsights.tenantId, tenantId),
        eq(aiInsights.emailSent, false)
      ))
      .orderBy(desc(aiInsights.createdAt))
      .limit(500);
  }

  // Reports operations (tenant-aware)
  async createReport(report: InsertReport): Promise<Report> {
    const [result] = await db.insert(reports).values(report).returning();
    return result;
  }

  async getReports(tenantId?: string): Promise<Report[]> {
    if (!tenantId) throw new Error("tenantId required for getReports");
    return await db.select().from(reports)
      .where(eq(reports.tenantId, tenantId))
      .orderBy(desc(reports.generatedAt))
      .limit(200);
  }

  async getRecentReports(limit: number = 10, tenantId?: string): Promise<Report[]> {
    if (tenantId) {
      return await db.select().from(reports)
        .where(eq(reports.tenantId, tenantId))
        .orderBy(desc(reports.generatedAt))
        .limit(limit);
    }
    return await db.select().from(reports)
      .orderBy(desc(reports.generatedAt))
      .limit(limit);
  }

  // System metrics operations (tenant-aware)
  async getLatestSystemMetrics(tenantId?: string): Promise<SystemMetrics | undefined> {
    if (tenantId) {
      const [tenantRow] = await db.select().from(systemMetrics)
        .where(eq(systemMetrics.tenantId, tenantId))
        .orderBy(desc(systemMetrics.recordedAt))
        .limit(1);
      if (tenantRow) return tenantRow;
      // Fall back to the most recent GLOBAL (null tenantId) snapshot only.
      // The unfiltered query below would return whichever tenant recorded metrics
      // most recently — leaking another tenant's system metrics to a tenant that
      // has none of its own.
      const [globalRow] = await db.select().from(systemMetrics)
        .where(isNull(systemMetrics.tenantId))
        .orderBy(desc(systemMetrics.recordedAt))
        .limit(1);
      return globalRow;
    }
    // No tenant scope requested (intentional platform-wide lookup).
    const [result] = await db.select().from(systemMetrics)
      .orderBy(desc(systemMetrics.recordedAt))
      .limit(1);
    return result;
  }

  async updateSystemMetrics(metrics: InsertSystemMetrics): Promise<SystemMetrics> {
    const [result] = await db.insert(systemMetrics).values(metrics).returning();
    return result;
  }

  // AI Model status operations
  async getAiModelStatuses(): Promise<AiModelStatus[]> {
    return await db.select().from(aiModelStatus).orderBy(desc(aiModelStatus.updatedAt)).limit(200);
  }

  async updateAiModelStatus(modelId: string, status: InsertAiModelStatus): Promise<AiModelStatus> {
    const [result] = await db.insert(aiModelStatus)
      .values({ ...status, modelId } as any)
      .onConflictDoUpdate({
        target: aiModelStatus.modelId,
        set: { ...status, updatedAt: new Date() },
      })
      .returning();
    return result;
  }

  // System security and lockdown operations
  async getSystemSecurity(tenantId?: string): Promise<SystemSecurity | undefined> {
    if (tenantId) {
      const [result] = await db.select().from(systemSecurity)
        .where(eq(systemSecurity.tenantId, tenantId))
        .orderBy(desc(systemSecurity.createdAt))
        .limit(1);
      return result;
    }
    const [result] = await db.select().from(systemSecurity)
      .orderBy(desc(systemSecurity.createdAt))
      .limit(1);
    return result;
  }

  async createSystemSecurity(security: InsertSystemSecurity): Promise<SystemSecurity> {
    const [result] = await db.insert(systemSecurity).values(security).returning();
    return result;
  }

  async updateSystemSecurity(id: string, security: Partial<SystemSecurity>): Promise<SystemSecurity> {
    const [result] = await db.update(systemSecurity)
      .set({ ...security, updatedAt: new Date() })
      .where(eq(systemSecurity.id, id))
      .returning();
    return result;
  }

  async enableSystemLockdown(tenantId: string, userId: string, allowSelfDeletion = false): Promise<SystemSecurity & { emergencyUnlockCodePlaintext: string }> {
    // Check if system security record exists for tenant
    const existing = await this.getSystemSecurity(tenantId);

    // Generate a high-entropy break-glass unlock code and store ONLY its bcrypt hash.
    // The plaintext is returned to the caller exactly once (the enable route surfaces
    // it to the operator); it is never persisted or retrievable again. Previously
    // enable stored no code at all and disable ignored the supplied one, so the
    // "emergency unlock code" was pure theater — anyone with admin could unlock.
    const emergencyUnlockCodePlaintext = randomBytes(18).toString("base64url"); // 144-bit
    const emergencyUnlockCode = await bcrypt.hash(emergencyUnlockCodePlaintext, 12);

    const lockdownData = {
      isLocked: true,
      lockdownEnabledAt: new Date(),
      lockdownEnabledBy: userId,
      allowSelfDeletion,
      maintenanceMode: false,
      emergencyUnlockCode,
      failedUnlockAttempts: 0,
      lockdownUntil: null,
      tenantId,
      updatedAt: new Date(),
    };

    const record = existing
      ? await this.updateSystemSecurity(existing.id, lockdownData)
      : await this.createSystemSecurity(lockdownData);
    return { ...record, emergencyUnlockCodePlaintext };
  }

  async disableSystemLockdown(tenantId: string, opts?: { emergencyCode?: string; bypass?: boolean }): Promise<SystemSecurity> {
    const emergencyCode = opts?.emergencyCode;
    const bypass = opts?.bypass === true; // superadmin recovery authority — see route
    const existing = await this.getSystemSecurity(tenantId);
    if (!existing) {
      throw new Error("No system security configuration found");
    }

    const unlockData = {
      isLocked: false,
      lockdownEnabledAt: null,
      lockdownEnabledBy: null,
      allowSelfDeletion: false,
      maintenanceMode: false,
      emergencyUnlockCode: null,     // clear the break-glass code on unlock
      failedUnlockAttempts: 0,
      lockdownUntil: null,
      updatedAt: new Date(),
    };

    // Superadmin bypass: the recovery path so a lost code can never permanently brick
    // a tenant. (A compromised superadmin session can already do anything, so this
    // does not weaken the second-factor's threat model, which is a compromised *admin*
    // session.) Audited as a forced unlock by the route.
    if (bypass) {
      return await this.updateSystemSecurity(existing.id, unlockData);
    }

    // Cooldown: after too many bad attempts we set lockdownUntil; reject until it lapses
    // (rate-limits brute force of the code). Superadmin bypass above skips this.
    const now = Date.now();
    if (existing.lockdownUntil && new Date(existing.lockdownUntil).getTime() > now) {
      const secs = Math.ceil((new Date(existing.lockdownUntil).getTime() - now) / 1000);
      throw new Error(`LOCKDOWN_COOLDOWN:${secs}`);
    }

    // Backward-compat: a lockdown enabled before this fix (or by the legacy path) has
    // no stored code. Nothing to verify — allow the unlock so those tenants aren't
    // bricked. (New lockdowns always store a code, so this only affects legacy rows.)
    if (!existing.emergencyUnlockCode) {
      return await this.updateSystemSecurity(existing.id, unlockData);
    }

    // Verify the supplied code (constant-time via bcrypt.compare). Always run a compare
    // even when the code is absent/blank, against the real hash, to keep timing uniform.
    const candidate = typeof emergencyCode === "string" ? emergencyCode : "";
    const ok = await bcrypt.compare(candidate, existing.emergencyUnlockCode);
    if (ok) {
      return await this.updateSystemSecurity(existing.id, unlockData);
    }

    // Wrong code — increment the failed-attempt counter; on reaching the ceiling, start
    // a cooldown window and reset the counter (temporary lock, never a permanent brick).
    const failed = (existing.failedUnlockAttempts ?? 0) + 1;
    const maxAttempts = existing.maxFailedUnlockAttempts ?? 5;
    if (failed >= maxAttempts) {
      const COOLDOWN_MS = 15 * 60 * 1000;
      await this.updateSystemSecurity(existing.id, {
        failedUnlockAttempts: 0,
        lockdownUntil: new Date(now + COOLDOWN_MS),
        updatedAt: new Date(),
      });
      throw new Error("LOCKDOWN_MAX_ATTEMPTS");
    }
    await this.updateSystemSecurity(existing.id, { failedUnlockAttempts: failed, updatedAt: new Date() });
    throw new Error("LOCKDOWN_BAD_CODE");
  }

  // Notification Channels operations
  async getNotificationChannels(tenantId?: string): Promise<NotificationChannel[]> {
    if (!tenantId) throw new Error("tenantId required for getNotificationChannels");
    return await db.select().from(notificationChannels)
      .where(eq(notificationChannels.tenantId, tenantId))
      .orderBy(desc(notificationChannels.createdAt))
      .limit(200);
  }

  async getNotificationChannel(id: string): Promise<NotificationChannel | undefined> {
    const [result] = await db.select().from(notificationChannels).where(eq(notificationChannels.id, id));
    return result;
  }

  async createNotificationChannel(channel: InsertNotificationChannel): Promise<NotificationChannel> {
    const [result] = await db.insert(notificationChannels).values(channel).returning();
    return result;
  }

  async updateNotificationChannel(id: string, channel: Partial<NotificationChannel>): Promise<NotificationChannel> {
    const [result] = await db.update(notificationChannels)
      .set({ ...channel, updatedAt: new Date() })
      .where(eq(notificationChannels.id, id))
      .returning();
    return result;
  }

  async deleteNotificationChannel(id: string, tenantId?: string): Promise<void> {
    const whereClause = tenantId
      ? and(eq(notificationChannels.id, id), eq(notificationChannels.tenantId, tenantId))
      : eq(notificationChannels.id, id);
    await db.delete(notificationChannels).where(whereClause);
  }

  async createAlert(alert: InsertAlert): Promise<Alert> {
    const [result] = await db.insert(alerts).values(alert as any).returning();
    // Kick the automatic enrichment pipeline (tenant-scoped IOC match, high-risk
    // GeoIP flag, MITRE mapping, threat-score uplift). The pipeline was fully
    // implemented and documented as "called after alert creation" but its only
    // entrypoint, enqueueAlertEnrichment, had no callers anywhere — so new
    // alerts were never auto-enriched and known-bad-IOC alerts looked identical
    // to benign ones until an analyst manually hit /enrich. This is the central
    // creation helper, so wiring it here covers every path that goes through
    // storage.createAlert. Fire-and-forget + dynamic import: enrichment runs in
    // the background and must never block or fail alert creation, and the
    // dynamic import avoids a module load-order cycle (storage is imported very
    // early and widely).
    if (result?.id && result?.tenantId) {
      void import("./alertEnrichmentPipeline")
        .then(m => m.enqueueAlertEnrichment(result.id, result.tenantId as string))
        .catch(e => dbLog.warn(`alert enrichment enqueue failed: ${(e as any)?.message ?? String(e)}`));
    }
    return result;
  }

  async getAlerts(tenantId?: string, limit: number = 200): Promise<Alert[]> {
    const q = db.select().from(alerts);
    const rows = tenantId
      ? await q.where(eq(alerts.tenantId, tenantId)).orderBy(desc(alerts.createdAt)).limit(limit)
      : await q.orderBy(desc(alerts.createdAt)).limit(limit);
    return rows;
  }

  async createAlertRule(rule: InsertAlertRule): Promise<AlertRule> {
    const [result] = await db.insert(alertRules).values(rule).returning();
    return result;
  }

  async getAlertRules(tenantId?: string): Promise<AlertRule[]> {
    if (!tenantId) throw new Error("tenantId required for getAlertRules");
    return await db.select().from(alertRules)
      .where(eq(alertRules.tenantId, tenantId))
      .orderBy(desc(alertRules.createdAt))
      .limit(500);
  }

  async getAlertRule(id: string): Promise<AlertRule | undefined> {
    const [result] = await db.select().from(alertRules).where(eq(alertRules.id, id));
    return result;
  }

  async updateAlertRule(id: string, rule: Partial<AlertRule>): Promise<AlertRule> {
    const [result] = await db.update(alertRules)
      .set({ ...rule, updatedAt: new Date() })
      .where(eq(alertRules.id, id))
      .returning();
    return result;
  }

  async deleteAlertRule(id: string, tenantId?: string): Promise<void> {
    const whereClause = tenantId
      ? and(eq(alertRules.id, id), eq(alertRules.tenantId, tenantId))
      : eq(alertRules.id, id);
    await db.delete(alertRules).where(whereClause);
  }

  async createRole(role: InsertRole): Promise<Role> {
    const [result] = await db.insert(roles).values(role).returning();
    return result;
  }

  async getRoles(tenantId?: string): Promise<Role[]> {
    if (tenantId) {
      return await db.select().from(roles)
        .where(eq(roles.tenantId, tenantId))
        .orderBy(desc(roles.createdAt))
        .limit(200);
    }
    return await db.select().from(roles).orderBy(desc(roles.createdAt)).limit(200);
  }

  async getRole(id: string): Promise<Role | undefined> {
    const [result] = await db.select().from(roles).where(eq(roles.id, id));
    return result;
  }

  async updateRole(id: string, role: Partial<Role>, tenantId?: string): Promise<Role> {
    const whereClause = tenantId
      ? and(eq(roles.id, id), eq(roles.tenantId, tenantId))
      : eq(roles.id, id);
    const [result] = await db.update(roles)
      .set({ ...role, updatedAt: new Date() })
      .where(whereClause)
      .returning();
    return result;
  }

  async deleteRole(id: string, tenantId?: string): Promise<void> {
    const whereClause = tenantId
      ? and(eq(roles.id, id), eq(roles.tenantId, tenantId))
      : eq(roles.id, id);
    await db.delete(roles).where(whereClause);
  }

  async registerMobileDevice(device: InsertMobileDevice): Promise<MobileDevice> {
    // Idempotent on the device token: a handset re-registering (app relaunch,
    // token refresh, a user re-logging-in on the same phone) must NOT accumulate
    // duplicate rows — a push dispatcher iterating mobile_devices would then fan
    // out N identical notifications to the one device. The FCM/APNS token
    // identifies the physical device, so upsert on it (and re-point userId, since
    // a token can move to a new account on reinstall/login).
    const [existing] = await db.select().from(mobileDevices)
      .where(eq(mobileDevices.deviceToken, device.deviceToken)).limit(1);
    if (existing) {
      // A token that already belongs to a DIFFERENT user is not re-pointed by
      // whoever submits it: the caller gets a conflict instead of silently
      // taking over another account's device row.
      if (existing.userId && device.userId && existing.userId !== device.userId) {
        const err: any = new Error("Device token is registered to another user");
        err.code = "DEVICE_TOKEN_CONFLICT";
        throw err;
      }
      const [updated] = await db.update(mobileDevices)
        .set({
          userId: device.userId,
          platform: device.platform,
          deviceInfo: device.deviceInfo ?? existing.deviceInfo,
          isActive: true,
          lastUsed: new Date(),
        })
        .where(eq(mobileDevices.id, existing.id))
        .returning();
      return updated;
    }
    const [result] = await db.insert(mobileDevices).values(device).returning();
    return result;
  }

  async getMobileDevices(userId: string): Promise<MobileDevice[]> {
    return await db.select().from(mobileDevices)
      .where(eq(mobileDevices.userId, userId))
      .orderBy(desc(mobileDevices.createdAt))
      .limit(100);
  }

  async updateMobileDevice(id: string, device: Partial<MobileDevice>): Promise<MobileDevice> {
    const [result] = await db.update(mobileDevices)
      .set({ ...device, updatedAt: new Date() })
      .where(eq(mobileDevices.id, id))
      .returning();
    return result;
  }

  async deleteMobileDevice(id: string): Promise<void> {
    await db.delete(mobileDevices).where(eq(mobileDevices.id, id));
  }

  // Security Log operations
  async createSecurityLog(log: InsertSecurityLog): Promise<SecurityLog> {
    const [result] = await db.insert(securityLogs).values(log).returning();
    return result;
  }

  async createSecurityLogBatch(logs: InsertSecurityLog[], opts?: { idempotent?: boolean }): Promise<SecurityLog[]> {
    if (logs.length === 0) return [];

    // Idempotent mode (durable-spool replay): a crash mid-flush can re-present
    // rows already written, so replay must dedup by id. COPY FROM STDIN CANNOT
    // express ON CONFLICT (a duplicate id aborts the whole batch), so skip the
    // COPY fast path and use the unnest path below, which is idempotent via
    // ON CONFLICT (id) DO NOTHING. Steady-state ingest (idempotent unset) keeps
    // the fast raw COPY — zero perf change.
    const idempotent = opts?.idempotent === true;

    // Inline anomaly score on every event before persistence. ~5µs/log
    // statistical heuristic. Stamps aiPriorityScore so downstream
    // alerters/dashboards can threshold without an LLM call. Only
    // computes if caller didn't already supply a score.
    for (const l of logs as any[]) {
      if (l.aiPriorityScore === null || l.aiPriorityScore === undefined) {
        try {
          const r = computeThreatScore(l);
          l.aiPriorityScore = r.score;
        } catch {/* never fail ingest on scoring */}
      }
    }

    // Helper: escape a value for PostgreSQL COPY CSV format (FORMAT csv, NULL '')
    // Empty string = NULL. Strings containing comma/quote/newline are double-quoted.
    const csvf = (val: string | null | undefined): string => {
      if (val === null || val === undefined) return '';
      const s = String(val);
      if (s === '') return '""'; // empty string is different from NULL
      if (s.includes(',') || s.includes('"') || s.includes('\n') || s.includes('\r') || s.includes('\t')) {
        return '"' + s.replace(/"/g, '""') + '"';
      }
      return s;
    };
    const csvBool = (v: boolean | null | undefined): string =>
      v === null || v === undefined ? '' : (v ? 'true' : 'false');
    const csvNum  = (v: number | null | undefined): string =>
      v === null || v === undefined ? '' : String(v);
    const csvTs   = (v: Date | null | undefined): string =>
      v == null ? '' : v.toISOString();
    const csvIocs = (v: any): string => {
      if (v == null) return '';
      const arr = v as string[];
      if (arr.length === 0) return '{}';
      // Build the Postgres array literal, then CSV-quote the WHOLE field. The
      // literal's inter-element commas would otherwise be read as column
      // delimiters (extra columns → COPY aborts on every IOC-bearing batch →
      // silent fall-through to the slow unnest path, a hot-path throughput cliff).
      const literal = '{' + arr.map(x => '"' + String(x).replace(/\\/g, '\\\\').replace(/"/g, '\\"') + '"').join(',') + '}';
      return '"' + literal.replace(/"/g, '""') + '"';
    };
    const csvJson = (v: any): string => {
      if (v == null) return '';
      const s = typeof v === 'string' ? v : JSON.stringify(v);
      // JSON may contain comma/quote/newline — always wrap in CSV quotes
      return '"' + s.replace(/"/g, '""') + '"';
    };

    // COPY path: primary fast path using PostgreSQL COPY FROM STDIN (CSV format).
    // Skipped for idempotent replay (COPY can't do ON CONFLICT — see above).
    if (!idempotent) try {
      const now = new Date();
      const rows = logs.map(l => {
        const id = (l as any).id ?? randomUUID();
        const parts = [
          csvf(id),
          csvTs(l.timestamp ?? now),
          csvf(l.source ?? 'unknown'),
          csvf(l.level ?? 'info'),
          csvf(l.message ?? ''),
          csvf((l as any).sourceIp ?? null),
          csvf((l as any).destinationIp ?? null),
          csvNum((l as any).port ?? null),
          csvf((l as any).protocol ?? null),
          csvf((l as any).action ?? null),
          csvf((l as any).user ?? null),
          csvf(l.category ?? 'general'),
          csvNum((l as any).threatScore ?? null),
          csvIocs(l.iocs),
          csvf((l as any).tenantId ?? null),
          // 'hot', not null: COPY writes the column EXPLICITLY, so the schema's
          // DEFAULT 'hot' never applies — a NULL here makes the row invisible to
          // the storage tiering engine (its transitions match storage_tier='hot'),
          // permanently exempting every batch-ingested log from the hot→warm→cold
          // retention lifecycle (no rawPayload strip, no cold export, no purge).
          csvf((l as any).storageTier ?? 'hot'),
          csvf((l as any).objectKey ?? null),
          csvf((l as any).encryptionKeyId ?? null),
          csvf((l as any).compressionFormat ?? null),
          csvNum((l as any).aiPriorityScore ?? null),
          csvBool((l as any).isSecurityRelevant ?? null),
          csvf((l as any).aiTriageModel ?? null),
          csvTs((l as any).aiTriagedAt ?? null),
          csvf((l as any).sourceAgentType ?? null),
          csvf((l as any).sourceAgentId ?? null),
          csvf((l as any).ingestBatchId ?? null),
          csvJson((l as any).rawPayload ?? null),
          csvJson((l as any).normalizedPayload ?? null),
          csvTs(now),
        ];
        return parts.join(',');
      });

      const csvData = rows.join('\n') + '\n';
      // SYSLOG_STAGING_TABLE=true: COPY into the index-free staging table, which a background
      // worker drains into the indexed one — only once that table is known to be write-ahead logged.
      const targetTable = (await stagingWritesAllowed()) ? "security_logs_staging" : "security_logs";
      // Use dedicated COPY pool — never competes with API route connections.
      // This eliminates the 400ms pool-wait overhead when the main pool is busy.
      const client = await copyPool.connect();
      try {
        const copyStream = client.query(pgCopyFrom(
          `COPY ${targetTable} (
            id, timestamp, source, level, message,
            source_ip, destination_ip, port, protocol, action, "user",
            category, threat_score, iocs, tenant_id,
            storage_tier, object_key, encryption_key_id, compression_format,
            ai_priority_score, is_security_relevant, ai_triage_model, ai_triaged_at,
            source_agent_type, source_agent_id, ingest_batch_id,
            raw_payload, normalized_payload, created_at
          ) FROM STDIN WITH (FORMAT csv, NULL '')`
        ));
        await pipeline(Readable.from(csvData), copyStream);
      } finally {
        client.release();
      }
      return [];
    } catch (copyErr: any) {
      dbLog.warn(`[createSecurityLogBatch] COPY failed, falling back to unnest: ${copyErr?.message ?? String(copyErr)}`, { stack: copyErr?.stack });
    }

    // Unnest fallback: single round-trip for any batch size
    try {
      const ids          = logs.map(l => (l as any).id ?? randomUUID());
      const timestamps   = logs.map(l => l.timestamp ?? new Date());
      const sources      = logs.map(l => l.source ?? 'unknown');
      const levels       = logs.map(l => l.level ?? 'info');
      const messages     = logs.map(l => l.message ?? '');
      const sourceIps    = logs.map(l => l.sourceIp ?? null);
      const destIps      = logs.map(l => l.destinationIp ?? null);
      const ports        = logs.map(l => l.port ?? null);
      const protocols    = logs.map(l => l.protocol ?? null);
      const actions      = logs.map(l => l.action ?? null);
      const users        = logs.map(l => l.user ?? null);
      const categories   = logs.map(l => l.category ?? 'general');
      const threatScores = logs.map(l => l.threatScore ?? null);
      const iocArrays    = logs.map(l =>
        // Each element must be wrapped in BOTH quotes; the missing closing quote
        // produced an unparseable text[] literal (e.g. {"a,"b}), throwing at
        // insert and forcing the slow chunked fallback for any log carrying iocs.
        l.iocs == null ? null : `{${(l.iocs as string[]).map(v => `"${String(v).replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`).join(',')}}`
      );
      const tenantIds    = logs.map(l => l.tenantId ?? null);
      // 'hot', not null — same tiering-lifecycle reasoning as the COPY path above
      // (unnest also inserts the column explicitly, bypassing the schema default).
      const storageTiers = logs.map(l => l.storageTier ?? 'hot');
      const objectKeys   = logs.map(l => l.objectKey ?? null);
      const encKeyIds    = logs.map(l => l.encryptionKeyId ?? null);
      const compFmts     = logs.map(l => l.compressionFormat ?? null);
      const aiScores     = logs.map(l => l.aiPriorityScore ?? null);
      const isSecRel     = logs.map(l => l.isSecurityRelevant ?? null);
      const aiModels     = logs.map(l => l.aiTriageModel ?? null);
      const aiTriagedAts = logs.map(l => l.aiTriagedAt ?? null);
      const agentTypes   = logs.map(l => l.sourceAgentType ?? null);
      const agentIds     = logs.map(l => l.sourceAgentId ?? null);
      const batchIds     = logs.map(l => l.ingestBatchId ?? null);
      const rawPayloads  = logs.map(l => l.rawPayload != null ? JSON.stringify(l.rawPayload) : null);
      const normPayloads = logs.map(l => l.normalizedPayload != null ? JSON.stringify(l.normalizedPayload) : null);
      const createdAts   = logs.map(() => new Date());

      await pool.query(`
        INSERT INTO security_logs (
          id, timestamp, source, level, message,
          source_ip, destination_ip, port, protocol, action, "user",
          category, threat_score, iocs, tenant_id,
          storage_tier, object_key, encryption_key_id, compression_format,
          ai_priority_score, is_security_relevant, ai_triage_model, ai_triaged_at,
          source_agent_type, source_agent_id, ingest_batch_id,
          raw_payload, normalized_payload, created_at
        )
        SELECT
          unnest($1::uuid[]),  unnest($2::timestamptz[]), unnest($3::text[]),
          unnest($4::text[]),  unnest($5::text[]),
          unnest($6::text[]),  unnest($7::text[]),  unnest($8::int4[]),
          unnest($9::text[]),  unnest($10::text[]), unnest($11::text[]),
          unnest($12::text[]), unnest($13::int4[]), unnest($14::text[])::text[],
          unnest($15::text[]),
          unnest($16::text[]), unnest($17::text[]), unnest($18::text[]),
          unnest($19::text[]),
          unnest($20::float4[]), unnest($21::bool[]), unnest($22::text[]),
          unnest($23::timestamptz[]),
          unnest($24::text[]), unnest($25::text[]), unnest($26::text[]),
          unnest($27::jsonb[]), unnest($28::jsonb[]), unnest($29::timestamptz[])
        ON CONFLICT (id) DO NOTHING
      `, [ids, timestamps, sources, levels, messages, sourceIps, destIps, ports, protocols, actions, users, categories, threatScores, iocArrays, tenantIds, storageTiers, objectKeys, encKeyIds, compFmts, aiScores, isSecRel, aiModels, aiTriagedAts, agentTypes, agentIds, batchIds, rawPayloads, normPayloads, createdAts]);
      return [];
    } catch (err: any) {
      // A connection/transport failure (DB down, pool exhausted, socket reset)
      // is NOT a per-row data problem — every row would fail. Rethrow so the
      // batchLogWriter's catch engages (requeue + durable spill) instead of
      // silently dead-lettering the whole batch in the bisect tier below. This
      // is the load-bearing distinction for the zero-drop guarantee: without it
      // a transient PG outage makes every insert throw, the bisect recurses to
      // single rows and "dead-letters" each one, and createSecurityLogBatch
      // resolves normally — so nothing spills and the events are lost.
      if (isConnectionError(err)) throw err;
      dbLog.warn(`[createSecurityLogBatch] unnest failed, falling back to chunked insert: ${err?.message ?? String(err)}`, { stack: err?.stack });
      const CHUNK = 1500;
      // Bisect-on-failure quarantine (last tier). Reaching here means BOTH the
      // COPY and unnest paths failed for a NON-connection reason — most often
      // because ONE row is genuinely unrecoverable (e.g. a tenant_id violating
      // the FK, a value too long for its column). A plain chunked insert would
      // still throw the whole batch to the writer, which re-queues it every
      // cycle and eventually sheds the legitimate co-located logs (evidence loss).
      // Instead, insert with bisection so only the offending row(s) are dropped
      // -and-counted while every good row is persisted. No transaction wrapper —
      // partial success is the goal. Runs only on an already-failing batch, so it
      // never touches the healthy hot path.
      const insertBisect = async (rows: any[]): Promise<number> => {
        if (rows.length === 0) return 0;
        try {
          await db.insert(securityLogs).values(rows).onConflictDoNothing();
          return 0;
        } catch (rowErr: any) {
          // The connection can also drop mid-bisect (e.g. unnest failed on a
          // genuine bad row, then PG fails over while we isolate it). Rethrow a
          // transport error rather than dead-lettering good rows as poison — the
          // writer will spill and replay the whole batch.
          if (isConnectionError(rowErr)) throw rowErr;
          if (rows.length === 1) {
            dbLog.error(`[createSecurityLogBatch] dead-lettering uninsertable row: ${rowErr?.message ?? String(rowErr)}`);
            return 1;
          }
          const mid = Math.floor(rows.length / 2);
          return (await insertBisect(rows.slice(0, mid))) + (await insertBisect(rows.slice(mid)));
        }
      };
      let quarantined = 0;
      for (let i = 0; i < logs.length; i += CHUNK) {
        quarantined += await insertBisect(logs.slice(i, i + CHUNK));
      }
      if (quarantined > 0) {
        dbLog.warn(`[createSecurityLogBatch] quarantined ${quarantined} uninsertable row(s); ${logs.length - quarantined} persisted`);
      }
      return [];
    }
  }

  async getSecurityLogs(tenantId?: string, limit: number = 500): Promise<SecurityLog[]> {
    // Exclude sentinel/test timestamps far in the future (year > 9000 covers
    // 9999-12-31 test values). Use a direct timestamp comparison instead of
    // `EXTRACT(YEAR FROM timestamp) < 9000` — EXTRACT is a function applied
    // per row that the planner can't push down to the (tenant_id, timestamp)
    // composite index, so the prior form forced a full index scan even when
    // tenantId narrowed the result set tightly.
    const noSentinel = sql`${securityLogs.timestamp} < '9000-01-01'::timestamp`;
    if (tenantId) {
      return await db.select().from(securityLogs)
        .where(and(eq(securityLogs.tenantId, tenantId), noSentinel))
        .orderBy(desc(securityLogs.timestamp))
        .limit(limit);
    }
    return await db.select().from(securityLogs).where(noSentinel).orderBy(desc(securityLogs.timestamp)).limit(limit);
  }

  async getSecurityLog(id: string): Promise<SecurityLog | undefined> {
    const [result] = await db.select().from(securityLogs).where(eq(securityLogs.id, id));
    return result;
  }

  async updateSecurityLog(id: string, log: Partial<SecurityLog>): Promise<SecurityLog> {
    const [result] = await db.update(securityLogs)
      .set({ ...log })
      .where(eq(securityLogs.id, id))
      .returning();
    return result;
  }

  async deleteSecurityLog(id: string, tenantId?: string): Promise<void> {
    const whereClause = tenantId
      ? and(eq(securityLogs.id, id), eq(securityLogs.tenantId, tenantId))
      : eq(securityLogs.id, id);
    await db.delete(securityLogs).where(whereClause);
  }

  async getSecurityLogsPaginated(options: {
    tenantId?: string;
    page?: number;
    limit?: number;
    maxLimit?: number;
    level?: string;
    search?: string;
    startDate?: Date;
    endDate?: Date;
    component?: string;
    userFilter?: string;
    sourceIp?: string;
    storageTier?: string;
    logType?: string; // a Log Management tab (shared/logTypes.ts) — logTypeWhere says what it selects
    /** Skip the indexed address fast path and always run the full text search. */
    exhaustiveSearch?: boolean;
    /**
     * Skip the count(*). Callers that render a list without a page count (e.g.
     * GET /api/security-logs, which returns `result.logs` and throws `total`
     * away) were paying for a SECOND full evaluation of the same predicate on
     * every search — measured at 583k rows, the count was the larger half of a
     * 75 ms filtered search. `total` comes back as the number of rows returned.
     */
    skipTotal?: boolean;
  }): Promise<{ logs: SecurityLog[]; total: number; page: number; totalPages: number }> {
    // Clamp defensively: a negative/zero page would produce a negative OFFSET
    // (Postgres error → 500). Callers already clamp, but keep the method safe on
    // its own so a future caller can't reintroduce the bug. The default ceiling
    // is 500 (the paginated management view pages through with ?page=), but a
    // bulk one-shot caller (e.g. /api/logs/export) can raise it via maxLimit so
    // its request isn't silently truncated to 500.
    const page = Math.max(1, Math.floor(options.page || 1));
    const limit = Math.min(Math.max(1, options.limit || 50), Math.max(1, options.maxLimit ?? 500));
    const offset = (page - 1) * limit;

    const conditions: any[] = [];
    // Set when an address-shaped search took the indexed fast path, so the
    // caller can widen to the full text search if the page came up short.
    let ipFastPath = false;
    let textSearchTerm = "";

    if (options.tenantId) {
      conditions.push(eq(securityLogs.tenantId, options.tenantId));
    }
    if (options.level && options.level !== 'all') {
      conditions.push(eq(securityLogs.level, options.level as any));
    }
    if (options.search) {
      // Previous version ILIKE'd FIVE columns (message + category + source +
      // user + sourceIp). With 2.7M+ rows that's a sequential scan with
      // five expensive substring comparisons per row — 1.8s+ on the bench
      // box. The much faster approach: try equality on the SMALL indexed
      // columns first (category/source/user/sourceIp/level all have btrees),
      // OR'd with ILIKE on `message` ONLY. Substring search on the small
      // columns was almost always overkill anyway — operators searching
      // "ssh" really mean "source = 'ssh'" or "message contains ssh".
      const raw  = options.search.trim();
      const like = '%' + escapeLike(raw) + '%';
      textSearchTerm = raw;
      // An IP is a STRUCTURED value, and searching one is the most common query
      // a SOC runs. Leaving it in the OR-chain above meant the un-indexable
      // `message ILIKE '%…%'` branch decided the plan for the whole predicate:
      // measured at 583k rows, `search=203.0.113.5` was a parallel seq scan —
      // 33,006 buffers, 247 ms in the database and 357 ms through the API, run
      // TWICE because the count(*) below shares the predicate. The same answer
      // from the source_ip btree takes 2.1 ms.
      //
      // So an address-shaped term goes to the indexed columns only. Recall is
      // preserved by the caller: when this narrow predicate does not fill the
      // requested page, the full text search is re-run (see `searchFellShort`
      // below), which costs exactly what the query cost before and returns
      // exactly what it returned before. The only case that behaves differently
      // is the one where the fast path already filled the page with exact
      // address matches — and those are better answers, not fewer.
      if (!options.exhaustiveSearch && IPV4_SEARCH_RE.test(raw)) {
        ipFastPath = true;
        conditions.push(
          sql`(${securityLogs.sourceIp}      = ${raw}
            OR ${securityLogs.destinationIp} = ${raw})`
        );
      } else {
        conditions.push(
          sql`(${securityLogs.message} ILIKE ${like}
            OR ${securityLogs.source}     = ${raw}
            OR ${securityLogs.category}   = ${raw}
            OR ${securityLogs.user}       = ${raw}
            OR ${securityLogs.sourceIp}   = ${raw})`
        );
      }
    }
    // Guard against Invalid Date: a caller that did `new Date("not-a-date")`
    // hands us an Invalid Date object, which is truthy but binds as NaN and
    // 500s at the DB. Skip the filter (fall back to the default range) rather
    // than crash the whole list/export request on one bad query param.
    if (options.startDate && !isNaN(options.startDate.getTime())) {
      conditions.push(sql`${securityLogs.timestamp} >= ${options.startDate}`);
    }
    if (options.endDate && !isNaN(options.endDate.getTime())) {
      conditions.push(sql`${securityLogs.timestamp} <= ${options.endDate}`);
    }
    if (options.component) {
      conditions.push(ilike(securityLogs.source, `%${escapeLike(options.component)}%`));
    }
    if (options.userFilter) {
      conditions.push(ilike(securityLogs.user, `%${escapeLike(options.userFilter)}%`));
    }
    if (options.sourceIp) conditions.push(eq(securityLogs.sourceIp, options.sourceIp));
    if (options.storageTier) conditions.push(eq(securityLogs.storageTier, options.storageTier as any));
    const logTypeCondition = logTypeWhere(options.logType);
    if (logTypeCondition) conditions.push(logTypeCondition);

    const whereClause = conditions.length > 0 ? and(...conditions) : undefined;

    let total = 0;
    if (!options.skipTotal) {
      const [countResult] = await db.select({ count: sql<number>`count(*)::int` })
        .from(securityLogs)
        .where(whereClause);
      total = countResult?.count || 0;
    }

    // `id` tiebreaker → strict total order. security_logs has heavy
    // same-timestamp collisions (batch ingestion stamps thousands of rows with
    // an identical timestamp), so ordering by timestamp alone made LIMIT/OFFSET
    // pages overlap and skip rows — a paginating client saw duplicates and
    // missed logs.
    const logs = await db.select()
      .from(securityLogs)
      .where(whereClause)
      .orderBy(desc(securityLogs.timestamp), desc(securityLogs.id))
      .limit(limit)
      .offset(offset);

    if (options.skipTotal) total = logs.length;
    const totalPages = Math.ceil(total / limit);

    // The fast path is allowed to be narrow, never lossy: if it did not fill the
    // page, re-run the original full-text predicate so the result set is the one
    // callers had before. Costs a second query only in the case that used to
    // cost a full scan anyway. Keyed on rows RETURNED, so it works identically
    // whether or not the caller asked for a count.
    if (ipFastPath && logs.length < limit) {
      return this.getSecurityLogsPaginated({ ...options, search: textSearchTerm, exhaustiveSearch: true });
    }

    return { logs, total, page, totalPages };
  }

  // Offense operations
  async createOffense(offense: InsertOffense): Promise<Offense> {
    const [result] = await db.insert(offenses).values(offense).returning();
    if (!result) throw new Error("Offense creation returned no row");
    return result;
  }

  async createOffenses(offenseRows: InsertOffense[]): Promise<Offense[]> {
    if (offenseRows.length === 0) return [];
    return await db.insert(offenses).values(offenseRows).returning();
  }

  async getOffenses(tenantId?: string, limit: number = 500, offset: number = 0): Promise<Offense[]> {
    // `id` tiebreaker makes the sort a strict total order. Without it, rows
    // sharing a lastUpdated value (e.g. created together in one batch) order
    // non-deterministically, so LIMIT/OFFSET pages overlap or skip rows.
    if (tenantId) {
      return await db.select().from(offenses)
        .where(eq(offenses.tenantId, tenantId))
        .orderBy(desc(offenses.lastUpdated), desc(offenses.id))
        .limit(limit).offset(offset);
    }
    return await db.select().from(offenses).orderBy(desc(offenses.lastUpdated), desc(offenses.id)).limit(limit).offset(offset);
  }

  async getOffense(id: string): Promise<Offense | undefined> {
    const [result] = await db.select().from(offenses).where(eq(offenses.id, id));
    return result;
  }

  async updateOffense(id: string, offense: Partial<Offense>): Promise<Offense> {
    const [result] = await db.update(offenses)
      .set({ ...offense, lastUpdated: new Date() })
      .where(eq(offenses.id, id))
      .returning();
    if (!result) throw new Error(`Offense ${id} not found for update`);
    return result;
  }

  async deleteOffense(id: string, tenantId?: string, deletedBy?: string): Promise<void> {
    const whereClause = tenantId
      ? and(eq(offenses.id, id), eq(offenses.tenantId, tenantId))
      : eq(offenses.id, id);
    // Three tables reference offenses WITHOUT onDelete cascade/set-null — alerts,
    // ueba_anomalies and cases (the last added by a raw migration, so it isn't in
    // the Drizzle schema). A bare delete of an offense that has any correlated
    // alert, anomaly, or linked case therefore fails with a foreign-key violation
    // (HTTP 500). Detach all three first, in a transaction (raw SQL so it also
    // covers the non-Drizzle `cases` table), preserving those independent records.
    await db.transaction(async (tx: typeof db) => {
      // Confirm the caller actually owns this offense BEFORE detaching. The
      // detaches key only on offense_id (no tenant scope), so without this guard
      // calling deleteOffense with another tenant's id left their offense intact
      // (the guarded delete matches 0 rows) but still nulled that tenant's
      // alerts/anomalies/case links — a cross-tenant mutation.
      // Snapshot the offense row as DB-column (snake_case) JSON via to_jsonb, NOT a
      // Drizzle select(): restore re-inserts with jsonb_populate_record(NULL::offenses,
      // …), which matches JSON keys against snake_case column names case-sensitively.
      // A camelCase Drizzle object would leave tenant_id/log_count/created_at/… unmatched
      // → NULL on restore (orphaning the offense from its tenant). to_jsonb keys are the
      // real column names, so every column round-trips. Doubles as the ownership check.
      const ownRes: any = await tx.execute(
        tenantId
          ? sql`SELECT to_jsonb(o) AS j FROM offenses o WHERE o.id = ${id} AND o.tenant_id = ${tenantId}`
          : sql`SELECT to_jsonb(o) AS j FROM offenses o WHERE o.id = ${id}`,
      );
      const ownJson = (ownRes.rows ?? ownRes)[0]?.j;
      if (!ownJson) return;

      // F-014: snapshot the offense + its links + evidence mappings into the
      // immutable deletion archive BEFORE the hard delete, so chain-of-custody is
      // preserved and the offense is restorable. Captured while the links still exist.
      const alertIds = (await tx.execute(sql`SELECT id FROM alerts WHERE offense_id = ${id}`)).rows?.map((r: any) => r.id) ?? [];
      const anomalyIds = (await tx.execute(sql`SELECT id FROM ueba_anomalies WHERE linked_offense_id = ${id}`)).rows?.map((r: any) => r.id) ?? [];
      const caseIds = (await tx.execute(sql`SELECT id FROM cases WHERE offense_id = ${id}`)).rows?.map((r: any) => r.id) ?? [];
      const logMappings = (await tx.execute(sql`SELECT log_id, relevance, confidence FROM log_offense_mapping WHERE offense_id = ${id}`)).rows ?? [];
      // The children cascade on delete (offense_notes, note_attachments,
      // offense_artifacts, offense_activities) and were NOT in the snapshot, so
      // "restore" brought back a bare offense: analyst notes, uploaded evidence
      // metadata, extracted IOC artifacts and the timeline were gone for good.
      // Captured as snake_case JSON so restore can jsonb_populate_record them.
      const childRows = async (table: string) =>
        ((await tx.execute(sql`SELECT to_jsonb(t) AS j FROM ${sql.raw(table)} t WHERE t.offense_id = ${id}`)).rows ?? []).map((r: any) => r.j);
      const [notes, attachments, artifacts, activities] = await Promise.all([
        childRows("offense_notes"), childRows("note_attachments"), childRows("offense_artifacts"), childRows("offense_activities"),
      ]);
      await tx.insert(offenseDeletions).values({
        offenseId: id,
        tenantId: ownJson.tenant_id ?? tenantId ?? null,
        deletedBy: deletedBy ?? null,
        snapshot: { offense: ownJson, alertIds, anomalyIds, caseIds, logMappings, notes, attachments, artifacts, activities },
      } as any);

      await tx.execute(sql`UPDATE alerts SET offense_id = NULL WHERE offense_id = ${id}`);
      await tx.execute(sql`UPDATE ueba_anomalies SET linked_offense_id = NULL WHERE linked_offense_id = ${id}`);
      await tx.execute(sql`UPDATE cases SET offense_id = NULL WHERE offense_id = ${id}`);
      await tx.delete(offenses).where(whereClause);
    });
  }

  // F-014: recycle bin — list archived (deleted) offenses for a tenant.
  async listDeletedOffenses(tenantId?: string, limit = 200): Promise<OffenseDeletion[]> {
    const rows = tenantId
      ? await db.select().from(offenseDeletions).where(eq(offenseDeletions.tenantId, tenantId)).orderBy(desc(offenseDeletions.deletedAt)).limit(limit)
      : await db.select().from(offenseDeletions).orderBy(desc(offenseDeletions.deletedAt)).limit(limit);
    return rows;
  }

  // F-014: restore a deleted offense from the archive. Re-inserts the offense row
  // (same id), re-links alerts/anomalies/cases and evidence mappings that still
  // exist, then removes the archive row. Tenant-scoped and idempotent-safe.
  async restoreOffense(offenseId: string, tenantId?: string): Promise<boolean> {
    return await db.transaction(async (tx: typeof db) => {
      const whereArchive = tenantId
        ? and(eq(offenseDeletions.offenseId, offenseId), eq(offenseDeletions.tenantId, tenantId))
        : eq(offenseDeletions.offenseId, offenseId);
      const [archived] = await tx.select().from(offenseDeletions).where(whereArchive).orderBy(desc(offenseDeletions.deletedAt)).limit(1);
      if (!archived) return false;
      const snap = (archived as any).snapshot ?? {};
      const off = snap.offense;
      if (!off) return false;
      // The snapshot's tenant may have been deleted since (offenses.tenant_id → tenants
      // ON DELETE CASCADE). Re-inserting into a vanished tenant would FK-abort the whole
      // restore, so refuse cleanly (the caller returns a 404-style "cannot restore").
      if (off.tenant_id) {
        const t: any = await tx.execute(sql`SELECT 1 FROM tenants WHERE id = ${off.tenant_id} LIMIT 1`);
        if (!((t.rows ?? t).length)) return false;
      }
      // Re-insert the offense (skip if it already exists — restore is idempotent).
      // Use jsonb_populate_record so Postgres coerces every column from the JSONB
      // snapshot — snake_case keys from to_jsonb match every column, and timestamp
      // strings coerce back to the offenses row type (a typed drizzle insert would
      // choke on the stringified dates).
      await tx.execute(sql`
        INSERT INTO offenses
        SELECT * FROM jsonb_populate_record(NULL::offenses, ${JSON.stringify(off)}::jsonb)
        ON CONFLICT (id) DO NOTHING`);
      // Re-link the alerts/anomalies/cases that still exist (best-effort).
      for (const aId of (snap.alertIds ?? [])) await tx.execute(sql`UPDATE alerts SET offense_id = ${offenseId} WHERE id = ${aId}`);
      for (const anId of (snap.anomalyIds ?? [])) await tx.execute(sql`UPDATE ueba_anomalies SET linked_offense_id = ${offenseId} WHERE id = ${anId}`);
      for (const cId of (snap.caseIds ?? [])) await tx.execute(sql`UPDATE cases SET offense_id = ${offenseId} WHERE id = ${cId}`);
      for (const m of (snap.logMappings ?? [])) {
        await tx.execute(sql`INSERT INTO log_offense_mapping (log_id, offense_id, relevance, confidence) VALUES (${m.log_id}, ${offenseId}, ${m.relevance ?? 'primary'}, ${m.confidence ?? 80}) ON CONFLICT DO NOTHING`);
      }
      // Children, in FK order (notes before their attachments). Snapshots taken
      // before this round carry none of these; they restore as they always did.
      const restoreChildren = async (table: string, rows: unknown[]) => {
        for (const row of rows) {
          await tx.execute(sql`
            INSERT INTO ${sql.raw(table)}
            SELECT * FROM jsonb_populate_record(NULL::${sql.raw(table)}, ${JSON.stringify(row)}::jsonb)
            ON CONFLICT (id) DO NOTHING`);
        }
      };
      await restoreChildren("offense_notes", snap.notes ?? []);
      await restoreChildren("note_attachments", snap.attachments ?? []);
      await restoreChildren("offense_artifacts", snap.artifacts ?? []);
      await restoreChildren("offense_activities", snap.activities ?? []);
      await tx.delete(offenseDeletions).where(eq(offenseDeletions.id, (archived as any).id));
      return true;
    });
  }

  async getOffensesByThreatId(threatId: string, tenantId?: string): Promise<Offense[]> {
    const tenantFilter = tenantId ? eq(offenses.tenantId, tenantId) : undefined;
    return await db.select().from(offenses)
      .where(tenantFilter
        ? and(tenantFilter, sql`${offenses.relatedOffenses} @> ARRAY[${threatId}]::text[]`)
        : sql`${offenses.relatedOffenses} @> ARRAY[${threatId}]::text[]`)
      .limit(500);
  }

  async linkLogToOffense(logId: string, offenseId: string): Promise<void> {
    await this.linkLogsToOffense([logId], offenseId);
  }

  async linkLogsToOffense(logIds: string[], offenseId: string): Promise<void> {
    if (logIds.length === 0) return;
    await db.transaction(async (tx: typeof db) => {
      // Dedup in application code: log_offense_mapping has no unique
      // (log_id, offense_id) constraint, so onConflictDoNothing (PK target)
      // never fired — duplicate mappings were inserted and log_count was bumped
      // by the full length on every re-link (correlation re-evaluations inflated
      // the count and duplicated the evidence list unbounded). Only insert the
      // genuinely-new links and bump log_count by that count.
      const uniqueIds = [...new Set(logIds)];
      // Defense-in-depth cross-tenant guard: only link logs that belong to the
      // offense's own tenant. The offense-create route passes caller-supplied logIds
      // verbatim, so without this a crafted body could map another tenant's log id.
      const [own] = await tx.select({ tenantId: offenses.tenantId }).from(offenses).where(eq(offenses.id, offenseId)).limit(1);
      if (!own) return;
      const sameTenant = own.tenantId
        ? await tx.select({ id: securityLogs.id }).from(securityLogs)
            .where(and(inArray(securityLogs.id, uniqueIds), eq(securityLogs.tenantId, own.tenantId)))
        : [];
      const allowed = new Set(sameTenant.map((r: { id: string }) => r.id));
      const scopedIds = uniqueIds.filter(id => allowed.has(id));
      if (scopedIds.length === 0) return;
      const existing = await tx.select({ logId: logOffenseMapping.logId })
        .from(logOffenseMapping)
        .where(and(eq(logOffenseMapping.offenseId, offenseId), inArray(logOffenseMapping.logId, scopedIds)));
      const existingSet = new Set(existing.map((e: { logId: string | null }) => e.logId));
      const newLogIds = scopedIds.filter(id => !existingSet.has(id));
      if (newLogIds.length === 0) return;
      await tx.insert(logOffenseMapping).values(
        newLogIds.map(logId => ({ logId, offenseId, relevance: "related", confidence: 75 }))
      );
      await tx.execute(
        sql`UPDATE offenses SET log_count = COALESCE(log_count, 0) + ${newLogIds.length}, last_updated = NOW() WHERE id = ${offenseId}`
      );
    });
  }

  async getLogsByOffenseCount(offenseId: string): Promise<number> {
    // Same tenant-guarded join as getLogsByOffense so the total can never include
    // a log the list itself would refuse to return.
    const [row] = await db.select({ n: sql<number>`count(*)::int` })
      .from(logOffenseMapping)
      .innerJoin(offenses, eq(logOffenseMapping.offenseId, offenses.id))
      .innerJoin(securityLogs, and(eq(logOffenseMapping.logId, securityLogs.id), eq(securityLogs.tenantId, offenses.tenantId)))
      .where(eq(logOffenseMapping.offenseId, offenseId));
    return Number((row as any)?.n ?? 0);
  }

  async getLogsByOffense(offenseId: string, opts?: { limit?: number; offset?: number }): Promise<SecurityLog[]> {
    // Cross-tenant guard (authoritative): only return logs whose tenant matches the
    // offense's tenant. `POST /api/offenses {logIds:[…]}` links raw caller-supplied log
    // ids with no tenant check, so a mapping row can point at ANOTHER tenant's log;
    // joining securityLogs on (id AND tenant = the offense's tenant) means such a row
    // never surfaces a foreign log here — and neutralises any pre-existing bad mapping.
    const mappings = await db.select({
      log: securityLogs
    })
    .from(logOffenseMapping)
    .innerJoin(offenses, eq(logOffenseMapping.offenseId, offenses.id))
    .innerJoin(securityLogs, and(eq(logOffenseMapping.logId, securityLogs.id), eq(securityLogs.tenantId, offenses.tenantId)))
    .where(eq(logOffenseMapping.offenseId, offenseId))
    // Deterministic order + paging so the modal can walk a noisy offense's logs
    // instead of silently truncating at the first 500.
    .orderBy(desc(securityLogs.timestamp), desc(securityLogs.id))
    .limit(Math.min(Math.max(opts?.limit ?? 500, 1), 500))
    .offset(Math.max(opts?.offset ?? 0, 0));

    return mappings.map((m: any) => m.log).filter(Boolean) as SecurityLog[];
  }

  // Offense Notes operations (for case management).
  // Note insert + activity log are wrapped in a transaction so a failed activity
  // insert doesn't leave an orphan note (audit trail must stay consistent with notes).
  async createOffenseNote(note: InsertOffenseNote): Promise<OffenseNote> {
    return await db.transaction(async (tx: any) => {
      const [result] = await tx.insert(offenseNotes).values(note).returning();
      if (!result) throw new Error("OffenseNote creation returned no row");
      await tx.insert(offenseActivities).values({
        offenseId: note.offenseId,
        activityType: "note_added",
        description: `Note added: ${note.title}`,
        userId: note.authorId,
        metadata: { noteId: result.id, noteType: note.noteType }
      });
      return result;
    });
  }

  async getOffenseNotes(offenseId: string, tenantId?: string): Promise<OffenseNote[]> {
    let query = db.select().from(offenseNotes)
      .where(eq(offenseNotes.offenseId, offenseId));
    
    if (tenantId) {
      query = query.where(and(
        eq(offenseNotes.offenseId, offenseId),
        eq(offenseNotes.tenantId, tenantId)
      ));
    }
    
    return await query.orderBy(desc(offenseNotes.createdAt)).limit(500);
  }

  async getOffenseNote(id: string): Promise<OffenseNote | undefined> {
    const [result] = await db.select().from(offenseNotes).where(eq(offenseNotes.id, id));
    return result;
  }

  async updateOffenseNote(id: string, note: Partial<OffenseNote>): Promise<OffenseNote> {
    const [result] = await db.update(offenseNotes)
      .set({ ...note, updatedAt: new Date() })
      .where(eq(offenseNotes.id, id))
      .returning();
    return result;
  }

  async deleteOffenseNote(id: string, tenantId?: string): Promise<void> {
    const whereClause = tenantId
      ? and(eq(offenseNotes.id, id), eq(offenseNotes.tenantId, tenantId))
      : eq(offenseNotes.id, id);
    await db.delete(offenseNotes).where(whereClause);
  }

  async getAiAccessibleNotes(tenantId?: string): Promise<OffenseNote[]> {
    let query = db.select().from(offenseNotes)
      .where(eq(offenseNotes.aiAccessible, true));
    
    if (tenantId) {
      query = query.where(and(
        eq(offenseNotes.aiAccessible, true),
        eq(offenseNotes.tenantId, tenantId)
      ));
    }
    
    return await query.orderBy(desc(offenseNotes.createdAt)).limit(1000);
  }

  // Note Attachments operations (file uploads for case management notes)
  async createNoteAttachment(attachment: InsertNoteAttachment): Promise<NoteAttachment> {
    const [result] = await db.insert(noteAttachments).values(attachment).returning();
    return result;
  }

  async getNoteAttachments(noteId: string): Promise<NoteAttachment[]> {
    return await db.select().from(noteAttachments)
      .where(eq(noteAttachments.noteId, noteId))
      .orderBy(desc(noteAttachments.createdAt))
      .limit(200);
  }

  async getNoteAttachment(id: string): Promise<NoteAttachment | undefined> {
    const [result] = await db.select().from(noteAttachments).where(eq(noteAttachments.id, id));
    return result;
  }

  async deleteNoteAttachment(id: string): Promise<void> {
    await db.delete(noteAttachments).where(eq(noteAttachments.id, id));
  }

  async getAttachmentsByOffense(offenseId: string): Promise<NoteAttachment[]> {
    return await db.select().from(noteAttachments)
      .where(eq(noteAttachments.offenseId, offenseId))
      .orderBy(desc(noteAttachments.createdAt))
      .limit(200);
  }

  // Offense Artifact operations.
  // Artifact insert + offense counter increment are wrapped in a transaction so a
  // partial failure can't leave artifact_count out of sync with the actual rows.
  async createOffenseArtifact(artifact: InsertOffenseArtifact): Promise<OffenseArtifact> {
    return await db.transaction(async (tx: any) => {
      const [result] = await tx.insert(offenseArtifacts).values(artifact).returning();
      if (artifact.offenseId) {
        await tx.execute(sql`
          UPDATE offenses SET artifact_count = COALESCE(artifact_count, 0) + 1 WHERE id = ${artifact.offenseId}
        `);
      }
      return result;
    });
  }

  async getOffenseArtifacts(offenseId: string): Promise<OffenseArtifact[]> {
    return await db.select().from(offenseArtifacts)
      .where(eq(offenseArtifacts.offenseId, offenseId))
      .orderBy(desc(offenseArtifacts.createdAt))
      .limit(200);
  }

  // The 2000-row limit is a per-call page bound, not the reachable universe:
  // callers page past it with `offset`. Legacy callers that pass no opts (entity
  // profiling) keep the old newest-2000 window unchanged.
  async getAllArtifacts(tenantId?: string, opts?: { limit?: number; offset?: number }): Promise<OffenseArtifact[]> {
    const limit = Math.min(Math.max(Math.floor(opts?.limit ?? 2000) || 2000, 1), 2000);
    const offset = Math.max(Math.floor(opts?.offset ?? 0) || 0, 0);
    if (tenantId) {
      return await db.select().from(offenseArtifacts)
        .where(eq(offenseArtifacts.tenantId, tenantId))
        .orderBy(desc(offenseArtifacts.createdAt))
        .limit(limit)
        .offset(offset);
    }
    return await db.select().from(offenseArtifacts).orderBy(desc(offenseArtifacts.createdAt)).limit(limit).offset(offset);
  }

  // Tenant-wide artifact totals in one aggregate pass, so the Artifacts page can
  // show true counts instead of counts capped at whatever page happens to be
  // loaded. expiringSoon mirrors the UI's definition: expires within 7 days
  // (already-expired rows included).
  async getArtifactStats(tenantId?: string): Promise<{ total: number; malicious: number; threatIntelMatches: number; expiringSoon: number }> {
    const where = tenantId ? sql`WHERE tenant_id = ${tenantId}` : sql``;
    const result: any = await db.execute(sql`
      SELECT
        COUNT(*)::int AS total,
        COUNT(*) FILTER (WHERE is_malicious)::int AS malicious,
        COUNT(*) FILTER (WHERE threat_intel_match)::int AS threat_intel_matches,
        COUNT(*) FILTER (WHERE expires_at IS NOT NULL AND expires_at <= NOW() + INTERVAL '7 days')::int AS expiring_soon
      FROM offense_artifacts ${where}
    `);
    const row = (result.rows ?? result)[0] ?? {};
    return {
      total: Number(row.total) || 0,
      malicious: Number(row.malicious) || 0,
      threatIntelMatches: Number(row.threat_intel_matches) || 0,
      expiringSoon: Number(row.expiring_soon) || 0,
    };
  }

  async getOffenseArtifact(id: string): Promise<OffenseArtifact | undefined> {
    const [result] = await db.select().from(offenseArtifacts).where(eq(offenseArtifacts.id, id));
    return result;
  }

  async updateOffenseArtifact(id: string, artifact: Partial<OffenseArtifact>): Promise<OffenseArtifact> {
    const [result] = await db.update(offenseArtifacts)
      .set({ ...artifact, lastSeen: new Date() })
      .where(eq(offenseArtifacts.id, id))
      .returning();
    return result;
  }

  async deleteOffenseArtifact(id: string, tenantId?: string): Promise<void> {
    const artifact = await this.getOffenseArtifact(id);
    if (tenantId && artifact && (artifact as any).tenantId && (artifact as any).tenantId !== tenantId) {
      return; // refuse cross-tenant delete
    }
    // Match on id AND (tenant matches OR the row's tenant is NULL). The cross-tenant
    // guard above already rejects a delete when the row carries a DIFFERENT non-null
    // tenant, so a NULL-tenant row (legacy user-added artifacts persisted before the
    // POST route stamped tenantId) is safely reachable here — previously
    // eq(tenantId, caller) never matched it, leaving the row undeletable while the
    // decrement below still ran (counter drift).
    const whereClause = tenantId
      ? and(eq(offenseArtifacts.id, id), or(eq(offenseArtifacts.tenantId, tenantId), isNull(offenseArtifacts.tenantId)))
      : eq(offenseArtifacts.id, id);
    // Delete + decrement counter in a single transaction so the count can't
    // drift from reality if the second statement fails. Only decrement when the
    // delete ACTUALLY removed a row — otherwise a no-op delete (row already gone,
    // or filtered out) would still walk artifact_count below the true count.
    await db.transaction(async (tx: any) => {
      const del = await tx.delete(offenseArtifacts).where(whereClause);
      const removed = (del?.rowCount ?? del?.count ?? 0) > 0;
      if (removed && artifact?.offenseId) {
        await tx.execute(sql`
          UPDATE offenses SET artifact_count = GREATEST(COALESCE(artifact_count, 0) - 1, 0) WHERE id = ${artifact.offenseId}
        `);
      }
    });
  }

  // Retention Policy operations
  async createRetentionPolicy(policy: InsertRetentionPolicy): Promise<RetentionPolicy> {
    const [result] = await db.insert(retentionPolicies).values(policy).returning();
    return result;
  }

  async getRetentionPolicies(tenantId?: string): Promise<RetentionPolicy[]> {
    if (tenantId) {
      return await db.select().from(retentionPolicies)
        .where(sql`${retentionPolicies.tenantId} = ${tenantId} OR ${retentionPolicies.tenantId} IS NULL`)
        .orderBy(desc(retentionPolicies.createdAt))
        .limit(200);
    }
    return await db.select().from(retentionPolicies).orderBy(desc(retentionPolicies.createdAt)).limit(200);
  }

  async getRetentionPolicyForTenant(tenantId: string): Promise<RetentionPolicy | undefined> {
    // Shared precedence (newest wins, id breaks a same-instant tie, NULLS LAST).
    // `created_at DESC` alone is non-deterministic when two policies are created
    // in one transaction — `defaultNow()` gives them the identical timestamp —
    // and the engines resolved the tie differently from this reader.
    const [result] = await db.select().from(retentionPolicies)
      .where(eq(retentionPolicies.tenantId, tenantId))
      .orderBy(POLICY_PRECEDENCE_SQL)
      .limit(1);
    if (result) return result;
    return this.getDefaultRetentionPolicy();
  }

  /**
   * getRetentionPolicyForTenant, for many tenants, in ONE query.
   *
   * The /tenants page renders a retention line per tenant card. Asking the
   * single-tenant reader once per card meant N HTTP round trips and up to 2N
   * database queries to paint one screen — measured at 79 of the page's 87
   * requests on a 79-tenant deployment.
   *
   * Resolution is delegated to the SAME precedence helpers the single-tenant
   * reader uses (pickPolicyPerTenant / getDefaultRetentionPolicy), because a
   * bulk reader that ranked rows differently is exactly the class of bug
   * retentionPolicyResolution.ts exists to prevent: the console would show one
   * policy while the engine enforced another.
   */
  async getEffectiveRetentionPolicies(tenantIds: string[]): Promise<Map<string, RetentionPolicy | undefined>> {
    const out = new Map<string, RetentionPolicy | undefined>();
    const ids = Array.from(new Set((tenantIds ?? []).filter(Boolean)));
    if (ids.length === 0) return out;

    const rows = await db.select().from(retentionPolicies)
      .where(inArray(retentionPolicies.tenantId, ids));
    const byTenant = pickPolicyPerTenant(rows);
    // One default lookup for the whole batch, not one per tenant.
    const fallback = await this.getDefaultRetentionPolicy();
    for (const id of ids) out.set(id, (byTenant.get(id) as RetentionPolicy | undefined) ?? fallback);
    return out;
  }

  async getDefaultRetentionPolicy(): Promise<RetentionPolicy | undefined> {
    // `is_default` has no unique constraint either — order so the platform-wide
    // fallback is the same row for every reader instead of heap order.
    const [result] = await db.select().from(retentionPolicies)
      .where(eq(retentionPolicies.isDefault, true))
      .orderBy(POLICY_PRECEDENCE_SQL)
      .limit(1);
    return result;
  }

  async getRetentionPolicy(id: string): Promise<RetentionPolicy | undefined> {
    const [result] = await db.select().from(retentionPolicies)
      .where(eq(retentionPolicies.id, id));
    return result;
  }

  async updateRetentionPolicy(id: string, policy: Partial<RetentionPolicy>): Promise<RetentionPolicy> {
    const [result] = await db.update(retentionPolicies)
      .set({ ...policy, updatedAt: new Date() })
      .where(eq(retentionPolicies.id, id))
      .returning();
    return result;
  }

  async deleteRetentionPolicy(id: string, tenantId?: string): Promise<void> {
    const whereClause = tenantId
      ? and(eq(retentionPolicies.id, id), eq(retentionPolicies.tenantId, tenantId))
      : eq(retentionPolicies.id, id);
    await db.delete(retentionPolicies).where(whereClause);
  }

  // Atomic update with tenant check - prevents TOCTOU race conditions
  async updateRetentionPolicyWithTenantCheck(id: string, tenantId: string, policy: Partial<RetentionPolicy>, isSuperAdmin = false): Promise<RetentionPolicy | undefined> {
    // Atomic update with tenant predicate in WHERE clause. The platform-wide
    // default (tenantId IS NULL) is the fallback for EVERY tenant without its own
    // policy, so editing it (e.g. logRetentionDays=1, autoDeleteEnabled=true) would
    // cause cross-tenant premature deletion. Only a superadmin may reach the NULL
    // row; a tenant admin is confined to their own tenant's policies.
    const tenantPredicate = isSuperAdmin
      ? sql`(${retentionPolicies.tenantId} = ${tenantId} OR ${retentionPolicies.tenantId} IS NULL)`
      : sql`${retentionPolicies.tenantId} = ${tenantId}`;
    const [result] = await db.update(retentionPolicies)
      .set({ ...policy, updatedAt: new Date() })
      .where(sql`${retentionPolicies.id} = ${id} AND ${tenantPredicate}`)
      .returning();
    return result;
  }

  // Atomic delete with tenant check - prevents TOCTOU race conditions and blocks default policy deletion
  async deleteRetentionPolicyWithTenantCheck(id: string, tenantId: string, isSuperAdmin = false): Promise<RetentionPolicy | undefined> {
    // First get the policy to return it on success
    const [existing] = await db.select().from(retentionPolicies).where(eq(retentionPolicies.id, id));
    if (!existing || existing.isDefault) {
      return undefined; // Cannot delete default or non-existent policy
    }
    // A tenant-owned policy: only that tenant may delete it. A platform-wide policy
    // (tenantId IS NULL) is NOT a tenant admin's to delete — mirror the update path,
    // which confines the NULL row to a superadmin. Previously the NULL case slipped
    // past this check, letting a tenant admin delete a global (non-default) policy that
    // every other tenant falls back to.
    if (existing.tenantId ? existing.tenantId !== tenantId : !isSuperAdmin) {
      return undefined; // Access denied
    }
    // Defense-in-depth: re-assert the same predicate in the DELETE WHERE so a TOCTOU
    // race between SELECT and DELETE can't drop another tenant's (or the platform's) policy.
    const tenantPredicate = isSuperAdmin
      ? or(eq(retentionPolicies.tenantId, tenantId), isNull(retentionPolicies.tenantId))
      : eq(retentionPolicies.tenantId, tenantId);
    await db.delete(retentionPolicies).where(and(eq(retentionPolicies.id, id), tenantPredicate));
    return existing;
  }

  // Network Segments operations
  async getNetworkSegments(tenantId?: string): Promise<NetworkSegment[]> {
    if (tenantId) {
      return await db.select().from(networkSegments)
        .where(eq(networkSegments.tenantId, tenantId))
        .orderBy(desc(networkSegments.createdAt))
        .limit(500);
    }
    return await db.select().from(networkSegments).orderBy(desc(networkSegments.createdAt)).limit(500);
  }

  async createNetworkSegment(segment: InsertNetworkSegment): Promise<NetworkSegment> {
    const [result] = await db.insert(networkSegments).values(segment).returning();
    return result;
  }

  async updateNetworkSegment(id: string, segment: Partial<NetworkSegment>): Promise<NetworkSegment> {
    const [result] = await db.update(networkSegments)
      .set({ ...segment, updatedAt: new Date() })
      .where(eq(networkSegments.id, id))
      .returning();
    return result;
  }

  async setNetworkSegmentsParent(ids: string[], parentId: string, tenantId?: string): Promise<void> {
    if (ids.length === 0) return;
    // Scope the batch UPDATE to the caller's tenant, like deleteNetworkSegment.
    // Today the only caller passes ids of segments it just created in its own
    // tenant, so this isn't reachable cross-tenant — but the method must be safe
    // on its own so a future caller can't turn `id IN (…)` into a mass
    // cross-tenant parent-rewrite. When tenantId is supplied, a foreign id in
    // the set is simply not updated.
    const whereClause = tenantId
      ? and(inArray(networkSegments.id, ids), eq(networkSegments.tenantId, tenantId))
      : inArray(networkSegments.id, ids);
    await db.update(networkSegments)
      .set({ parentSegmentId: parentId, updatedAt: new Date() })
      .where(whereClause);
  }

  async deleteNetworkSegment(id: string, tenantId?: string): Promise<void> {
    const whereClause = tenantId
      ? and(eq(networkSegments.id, id), eq(networkSegments.tenantId, tenantId))
      : eq(networkSegments.id, id);
    await db.delete(networkSegments).where(whereClause);
  }

  async getNetworkSegment(id: string): Promise<NetworkSegment | undefined> {
    const [result] = await db.select().from(networkSegments).where(eq(networkSegments.id, id));
    return result;
  }

  // Network Assets operations
  async getNetworkAssets(tenantId?: string, f?: NetworkAssetFilter): Promise<NetworkAsset[]> {
    return await db.select().from(networkAssets).where(networkAssetWhere(tenantId, f)).orderBy(desc(networkAssets.createdAt), desc(networkAssets.id)).limit(f?.limit ?? 1000).offset(f?.offset ?? 0);
  }
  async countNetworkAssets(tenantId?: string, f?: NetworkAssetFilter): Promise<number> {
    const [r] = await db.select({ n: count() }).from(networkAssets).where(networkAssetWhere(tenantId, f));
    return Number(r?.n ?? 0);
  }

  async createNetworkAsset(asset: InsertNetworkAsset): Promise<NetworkAsset> {
    // Idempotent on (tenantId, ipAddress) — the table's unique key. Every other
    // writer to this table upserts (assetDiscovery) or ignores conflicts
    // (demoSeeder); a plain INSERT here made re-running an asset-inventory import
    // (a routine recurring sync) throw a unique-violation on every already-known
    // IP, which the CSV/import loops catch per-row and report as "failed" — so
    // existing assets were never refreshed (lastSeen/status/os/hostname went
    // stale) instead of being updated. Refresh current-state columns on conflict;
    // preserve the original discoveredAt. The targetWhere mirrors the arbiter
    // assetDiscovery.ts relies on; a null ipAddress (agent inventory) doesn't
    // match, so those rows still insert rather than collapsing together.
    const [result] = await db.insert(networkAssets).values(asset)
      .onConflictDoUpdate({
        target: [networkAssets.tenantId, networkAssets.ipAddress],
        targetWhere: sql`${networkAssets.tenantId} IS NOT NULL AND ${networkAssets.ipAddress} IS NOT NULL`,
        set: {
          name: asset.name,
          assetType: asset.assetType,
          macAddress: asset.macAddress,
          hostname: asset.hostname,
          operatingSystem: asset.operatingSystem,
          status: asset.status,
          segmentId: asset.segmentId,
          lastSeen: asset.lastSeen ?? new Date(),
          updatedAt: new Date(),
        },
      })
      .returning();
    return result;
  }

  async updateNetworkAsset(id: string, asset: Partial<NetworkAsset>): Promise<NetworkAsset> {
    const [result] = await db.update(networkAssets)
      .set({ ...asset, updatedAt: new Date() })
      .where(eq(networkAssets.id, id))
      .returning();
    return result;
  }

  async deleteNetworkAsset(id: string, tenantId?: string): Promise<void> {
    const whereClause = tenantId
      ? and(eq(networkAssets.id, id), eq(networkAssets.tenantId, tenantId))
      : eq(networkAssets.id, id);
    await db.delete(networkAssets).where(whereClause);
  }

  async getNetworkAsset(id: string): Promise<NetworkAsset | undefined> {
    const [result] = await db.select().from(networkAssets).where(eq(networkAssets.id, id));
    return result;
  }

  // Targeted (tenant, hostname) lookup for agent inventory check-ins. The old path
  // scanned getNetworkAssets() (capped at 1000, newest-first) and .find()'d by
  // hostname, so past 1000 assets an existing host wasn't found and every check-in
  // INSERTed a duplicate row (the (tenant,ip) unique index doesn't fire for the
  // null-IP inventory insert).
  async getNetworkAssetByHostname(tenantId: string, hostname: string): Promise<NetworkAsset | undefined> {
    const [result] = await db.select().from(networkAssets)
      .where(and(eq(networkAssets.tenantId, tenantId), eq(networkAssets.hostname, hostname)))
      .orderBy(desc(networkAssets.createdAt))
      .limit(1);
    return result;
  }

  async getAssetsBySegment(segmentId: string): Promise<NetworkAsset[]> {
    return await db.select().from(networkAssets)
      .where(eq(networkAssets.segmentId, segmentId))
      .orderBy(desc(networkAssets.createdAt))
      .limit(500);
  }

  // Vulnerability finding operations (agent-inventory CVE correlation)
  async getVulnerabilityFindings(
    tenantId: string,
    filters?: { severity?: string; hostname?: string; status?: string; source?: string; q?: string; limit?: number; offset?: number },
  ): Promise<VulnerabilityFinding[]> {
    const conditions = [eq(vulnerabilityFindings.tenantId, tenantId)];
    if (filters?.severity) conditions.push(eq(vulnerabilityFindings.severity, filters.severity as any));
    if (filters?.hostname) conditions.push(eq(vulnerabilityFindings.hostname, filters.hostname));
    if (filters?.status) conditions.push(eq(vulnerabilityFindings.status, filters.status as any));
    if (filters?.source) conditions.push(eq(vulnerabilityFindings.source, filters.source));
    if (filters?.q) conditions.push(vulnQCondition(filters.q));
    const q = db.select().from(vulnerabilityFindings)
      .where(and(...conditions))
      // Severity rank (critical first), then most recently seen, then id as a
      // UNIQUE tiebreaker. The id is required now that this query is paginated:
      // a scan stamps one `const now` onto every still-present finding on a host,
      // so after any re-scan an entire severity block shares a byte-identical
      // lastSeen. With no unique key the order inside that block is whatever plan
      // Postgres picks per query, so paging 1 -> 2 can repeat some CVEs and skip
      // others entirely — a silent coverage gap, with the summary cards still
      // insisting the rows exist.
      .orderBy(
        sql`CASE ${vulnerabilityFindings.severity} WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END`,
        desc(vulnerabilityFindings.lastSeen),
        desc(vulnerabilityFindings.id),
      );
    // `limit` defaults to 1000 for the display/API path. The vuln-scan reconcile
    // (runAssetScan) passes limit:0 to read the FULL host+source-scoped active set:
    // with the cap, a host exceeding 1000 active findings left the overflow rows
    // permanently unresolved (never flipped to `resolved` when patched) and, because
    // vulnerability_findings has no unique key on (tenant,vuln,package,source), a
    // still-present match beyond the window was re-inserted as a duplicate every scan.
    const max = filters?.limit ?? 1000;
    const off = Math.max(filters?.offset ?? 0, 0);
    if (max > 0) return await (off > 0 ? q.limit(max).offset(off) : q.limit(max));
    return off > 0 ? await q.offset(off) : await q;
  }

  /**
   * Severity/host summary computed in SQL over the WHOLE filtered set.
   *
   * The vulnerabilities page used to derive its summary from the returned
   * findings, which are capped (default 1000) — so on a large estate the totals
   * and "hosts affected" silently under-reported. Aggregating in the database
   * keeps them correct regardless of the page the UI is showing.
   */
  async getVulnerabilityFindingSummary(
    tenantId: string,
    filters?: { severity?: string; hostname?: string; status?: string; source?: string; q?: string },
  ): Promise<{ total: number; critical: number; high: number; medium: number; low: number; hostsAffected: number }> {
    const conditions = [eq(vulnerabilityFindings.tenantId, tenantId)];
    if (filters?.severity) conditions.push(eq(vulnerabilityFindings.severity, filters.severity as any));
    if (filters?.hostname) conditions.push(eq(vulnerabilityFindings.hostname, filters.hostname));
    if (filters?.status) conditions.push(eq(vulnerabilityFindings.status, filters.status as any));
    if (filters?.source) conditions.push(eq(vulnerabilityFindings.source, filters.source));
    if (filters?.q) conditions.push(vulnQCondition(filters.q));
    const [row] = await db.select({
      total: sql<number>`count(*)::int`,
      critical: sql<number>`count(*) FILTER (WHERE ${vulnerabilityFindings.severity} = 'critical')::int`,
      high: sql<number>`count(*) FILTER (WHERE ${vulnerabilityFindings.severity} = 'high')::int`,
      medium: sql<number>`count(*) FILTER (WHERE ${vulnerabilityFindings.severity} = 'medium')::int`,
      low: sql<number>`count(*) FILTER (WHERE ${vulnerabilityFindings.severity} = 'low')::int`,
      hostsAffected: sql<number>`count(DISTINCT ${vulnerabilityFindings.hostname})::int`,
    }).from(vulnerabilityFindings).where(and(...conditions));
    return {
      total: Number(row?.total ?? 0),
      critical: Number(row?.critical ?? 0),
      high: Number(row?.high ?? 0),
      medium: Number(row?.medium ?? 0),
      low: Number(row?.low ?? 0),
      hostsAffected: Number(row?.hostsAffected ?? 0),
    };
  }

  async getVulnerabilityFindingsByHost(tenantId: string): Promise<import("./agentHubStatus").HostFindingSummary[]> {
    const vf = vulnerabilityFindings;
    const rows = await db.select({
      hostname: vf.hostname,
      total: sql<number>`count(*)::int`,
      critical: sql<number>`count(*) FILTER (WHERE ${vf.severity} = 'critical')::int`,
      high: sql<number>`count(*) FILTER (WHERE ${vf.severity} = 'high')::int`,
      medium: sql<number>`count(*) FILTER (WHERE ${vf.severity} = 'medium')::int`,
      low: sql<number>`count(*) FILTER (WHERE ${vf.severity} = 'low')::int`,
      unknown: sql<number>`count(*) FILTER (WHERE ${vf.severity} = 'unknown')::int`,
      withCve: sql<number>`count(*) FILTER (WHERE jsonb_typeof(${vf.cveIds}) = 'array' AND jsonb_array_length(${vf.cveIds}) > 0)::int`,
      withFix: sql<number>`count(*) FILTER (WHERE ${vf.fixedIn} IS NOT NULL)::int`,
      maxCvss: sql<number | null>`max(${vf.cvssScore})`,
      lastScanAt: sql<Date | null>`max(${vf.lastSeen})`,
      newLast7d: sql<number>`count(*) FILTER (WHERE ${vf.firstSeen} >= now() - interval '7 days')::int`,
      osv: sql<number>`count(*) FILTER (WHERE ${vf.source} = 'osv')::int`,
      osvDep: sql<number>`count(*) FILTER (WHERE ${vf.source} = 'osv-dep')::int`,
      windowsUpdate: sql<number>`count(*) FILTER (WHERE ${vf.source} = 'windows-update')::int`, nvd: sql<number>`count(*) FILTER (WHERE ${vf.source} = 'nvd')::int`,
    }).from(vf)
      .where(and(eq(vf.tenantId, tenantId), eq(vf.status, "active")))
      .groupBy(vf.hostname)
      .orderBy(sql`count(*) DESC`)
      .limit(5000);
    return rows.map((r: any) => ({
      hostname: String(r.hostname ?? ""),
      total: Number(r.total) || 0, critical: Number(r.critical) || 0, high: Number(r.high) || 0,
      medium: Number(r.medium) || 0, low: Number(r.low) || 0, unknown: Number(r.unknown) || 0,
      withCve: Number(r.withCve) || 0, withFix: Number(r.withFix) || 0,
      maxCvss: r.maxCvss == null ? null : Number(r.maxCvss),
      lastScanAt: r.lastScanAt ?? null,
      newLast7d: Number(r.newLast7d) || 0,
      osv: Number(r.osv) || 0, osvDep: Number(r.osvDep) || 0, windowsUpdate: Number(r.windowsUpdate) || 0, nvd: Number(r.nvd) || 0,
    }));
  }

  /**
   * Estate-wide vulnerability aggregates for the overview screen.
   *
   * The findings TABLE answers "what is wrong with this host". None of the
   * questions an operator opens the module for are answerable from a paginated
   * list: which CVE is on the most machines, which package carries the most
   * exposure, is the number going up or down, and how much of it can be fixed
   * today. Those are group-bys over the whole tenant, so they run in SQL rather
   * than folding a capped page in the browser — the mistake the severity
   * summary already had to be moved out of.
   *
   * Counts are over ACTIVE findings, except the trend, which needs resolved
   * rows to show anything going down.
   *
   * What this deliberately does NOT do is say the estate is clean. It counts
   * findings, and a host nothing ever scanned produces none, so the route pairs
   * it with the assessment state — "no findings" and "never assessed" must not
   * render as the same thing.
   */
  async getVulnerabilityOverview(
    tenantId: string,
    opts?: { days?: number; topN?: number },
  ): Promise<VulnerabilityOverview> {
    const vf = vulnerabilityFindings;
    const days = Math.min(Math.max(opts?.days ?? 30, 1), 365);
    const topN = Math.min(Math.max(opts?.topN ?? 10, 1), 50);
    const active = and(eq(vf.tenantId, tenantId), eq(vf.status, "active"));

    // cveIds is a jsonb array of aliases; one finding can carry several and the
    // same CVE lands on many hosts. Unnest so "hosts" counts machines rather
    // than rows — a CVE on one host across four packages is one host, and
    // ranking by rows would put it above a CVE on three machines.
    const topCves: any = await db.execute(sql`
      SELECT alias AS cve,
             COUNT(DISTINCT hostname)::int AS hosts,
             COUNT(*)::int AS findings,
             (ARRAY_AGG(severity ORDER BY CASE severity
                WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2
                WHEN 'low' THEN 3 ELSE 4 END))[1] AS severity,
             MAX(cvss_score) AS max_cvss
        FROM vulnerability_findings, LATERAL jsonb_array_elements_text(
               CASE WHEN jsonb_typeof(cve_ids) = 'array' THEN cve_ids ELSE '[]'::jsonb END) AS alias
       WHERE tenant_id = ${tenantId} AND status = 'active'
       GROUP BY alias
       ORDER BY hosts DESC, findings DESC, alias
       LIMIT ${topN}
    `);

    const topPackages = await db.select({
      packageName: vf.packageName,
      ecosystem: sql<string | null>`max(${vf.packageEcosystem})`,
      hosts: sql<number>`count(DISTINCT ${vf.hostname})::int`,
      findings: sql<number>`count(*)::int`,
      critical: sql<number>`count(*) FILTER (WHERE ${vf.severity} = 'critical')::int`,
      high: sql<number>`count(*) FILTER (WHERE ${vf.severity} = 'high')::int`,
    }).from(vf).where(active)
      .groupBy(vf.packageName)
      .orderBy(sql`count(DISTINCT ${vf.hostname}) DESC, count(*) DESC`)
      .limit(topN);

    const topHosts = await db.select({
      hostname: vf.hostname,
      total: sql<number>`count(*)::int`,
      critical: sql<number>`count(*) FILTER (WHERE ${vf.severity} = 'critical')::int`,
      high: sql<number>`count(*) FILTER (WHERE ${vf.severity} = 'high')::int`,
      maxCvss: sql<number | null>`max(${vf.cvssScore})`,
    }).from(vf).where(active)
      .groupBy(vf.hostname)
      .orderBy(sql`count(*) FILTER (WHERE ${vf.severity} = 'critical') DESC, count(*) FILTER (WHERE ${vf.severity} = 'high') DESC, count(*) DESC`)
      .limit(topN);

    const bySource = await db.select({
      source: vf.source,
      findings: sql<number>`count(*)::int`,
      hosts: sql<number>`count(DISTINCT ${vf.hostname})::int`,
      critical: sql<number>`count(*) FILTER (WHERE ${vf.severity} = 'critical')::int`,
      high: sql<number>`count(*) FILTER (WHERE ${vf.severity} = 'high')::int`,
    }).from(vf).where(active).groupBy(vf.source).orderBy(sql`count(*) DESC`);

    // Discovered and resolved per day. A finding is discovered at first_seen and
    // resolved at last_seen once its status flipped, so the two series come from
    // different columns and cannot be one group-by. The day spine is generated
    // so a quiet day is a zero rather than a gap the chart interpolates over.
    const trend: any = await db.execute(sql`
      WITH d AS (
        SELECT generate_series(
          (now() AT TIME ZONE 'UTC')::date - (${days}::int - 1),
          (now() AT TIME ZONE 'UTC')::date, '1 day')::date AS day
      ),
      disc AS (
        SELECT first_seen::date AS day, COUNT(*)::int AS n FROM vulnerability_findings
         WHERE tenant_id = ${tenantId} AND first_seen >= now() - (${days}::int || ' days')::interval
         GROUP BY 1
      ),
      res AS (
        SELECT last_seen::date AS day, COUNT(*)::int AS n FROM vulnerability_findings
         WHERE tenant_id = ${tenantId} AND status = 'resolved'
           AND last_seen >= now() - (${days}::int || ' days')::interval
         GROUP BY 1
      )
      SELECT to_char(d.day, 'YYYY-MM-DD') AS day,
             COALESCE(disc.n, 0)::int AS discovered,
             COALESCE(res.n, 0)::int AS resolved
        FROM d LEFT JOIN disc ON disc.day = d.day LEFT JOIN res ON res.day = d.day
       ORDER BY d.day
    `);

    // "Fixable" belongs next to the severity tiles: a critical with a published
    // fixed version is work someone can do this afternoon; one without is a risk
    // decision. Collapsing both into "criticals" hides which is which.
    const [fix] = await db.select({
      withFix: sql<number>`count(*) FILTER (WHERE ${vf.fixedIn} IS NOT NULL AND ${vf.fixedIn} <> '')::int`,
      withoutFix: sql<number>`count(*) FILTER (WHERE ${vf.fixedIn} IS NULL OR ${vf.fixedIn} = '')::int`,
      criticalWithFix: sql<number>`count(*) FILTER (WHERE ${vf.severity} = 'critical' AND ${vf.fixedIn} IS NOT NULL AND ${vf.fixedIn} <> '')::int`,
      highWithFix: sql<number>`count(*) FILTER (WHERE ${vf.severity} = 'high' AND ${vf.fixedIn} IS NOT NULL AND ${vf.fixedIn} <> '')::int`,
    }).from(vf).where(active);

    // Age is what a severity count hides: ten criticals found this morning is a
    // different estate from ten open since spring.
    const oldest = await db.select({
      hostname: vf.hostname, vulnId: vf.vulnId, packageName: vf.packageName,
      severity: vf.severity, firstSeen: vf.firstSeen,
    }).from(vf)
      .where(and(active, sql`${vf.severity} IN ('critical','high')`))
      .orderBy(sql`${vf.firstSeen} ASC NULLS LAST`)
      .limit(topN);

    const rowsOf = (r: any): any[] => Array.isArray(r) ? r : (r?.rows ?? []);
    return {
      topCves: rowsOf(topCves).map((r: any) => ({
        cve: String(r.cve), hosts: Number(r.hosts) || 0, findings: Number(r.findings) || 0,
        severity: String(r.severity ?? "unknown"), maxCvss: r.max_cvss == null ? null : Number(r.max_cvss),
      })),
      topPackages: topPackages.map((r: any) => ({
        packageName: String(r.packageName ?? ""), ecosystem: r.ecosystem ?? null,
        hosts: Number(r.hosts) || 0, findings: Number(r.findings) || 0,
        critical: Number(r.critical) || 0, high: Number(r.high) || 0,
      })),
      topHosts: topHosts.map((r: any) => ({
        hostname: String(r.hostname ?? ""), total: Number(r.total) || 0,
        critical: Number(r.critical) || 0, high: Number(r.high) || 0,
        maxCvss: r.maxCvss == null ? null : Number(r.maxCvss),
      })),
      bySource: bySource.map((r: any) => ({
        source: String(r.source ?? "unknown"), findings: Number(r.findings) || 0,
        hosts: Number(r.hosts) || 0, critical: Number(r.critical) || 0, high: Number(r.high) || 0,
      })),
      trend: rowsOf(trend).map((r: any) => ({
        day: String(r.day), discovered: Number(r.discovered) || 0, resolved: Number(r.resolved) || 0,
      })),
      fixability: {
        withFix: Number(fix?.withFix) || 0, withoutFix: Number(fix?.withoutFix) || 0,
        criticalWithFix: Number(fix?.criticalWithFix) || 0, highWithFix: Number(fix?.highWithFix) || 0,
      },
      oldest: oldest.map((r: any) => ({
        hostname: String(r.hostname ?? ""), vulnId: String(r.vulnId ?? ""),
        packageName: String(r.packageName ?? ""), severity: String(r.severity ?? "unknown"),
        firstSeen: r.firstSeen ?? null,
      })),
    };
  }

  async getNetworkAssetInventoryByHostnames(tenantId: string, hostnames: string[]): Promise<import("./agentHubStatus").HostInventorySummary[]> {
    const wanted = [...new Set(hostnames.filter((h) => typeof h === "string" && h.trim()))];
    if (wanted.length === 0) return [];
    const na = networkAssets;
    const out: import("./agentHubStatus").HostInventorySummary[] = [];
    const seen = new Set<string>();
    for (let i = 0; i < wanted.length; i += 500) {
      const rows = await db.select({
        hostname: na.hostname,
        assetId: na.id,
        collectedAt: sql<string | null>`${na.metadata}->>'collectedAt'`,
        packages: jsonArrayLength(sql`${na.metadata}->'packages'`),
        dependencies: jsonArrayLength(sql`${na.metadata}->'dependencies'`),
        pendingUpdates: jsonArrayLength(sql`${na.metadata}->'patches'->'pending'`),
        pendingAvailable: sql<boolean | null>`CASE ${na.metadata}->'patches'->>'pendingAvailable' WHEN 'true' THEN true WHEN 'false' THEN false ELSE NULL END`,
        packagesComplete: sql<boolean | null>`CASE ${na.metadata}->>'packagesComplete' WHEN 'true' THEN true WHEN 'false' THEN false ELSE NULL END`, createdAt: na.createdAt, ...windowsPatchColumns(na.metadata),
      }).from(na)
        .where(and(eq(na.tenantId, tenantId), inArray(na.hostname, wanted.slice(i, i + 500))))
        .orderBy(desc(na.createdAt))
        .limit(2000);
      // Newest row per hostname wins — the same choice getNetworkAssetByHostname makes.
      for (const r of rows as any[]) {
        const h = String(r.hostname ?? "");
        if (!h || seen.has(h)) continue;
        seen.add(h);
        out.push({
          hostname: h,
          assetId: String(r.assetId),
          collectedAt: r.collectedAt ?? null,
          packages: Number(r.packages) || 0,
          dependencies: Number(r.dependencies) || 0,
          pendingUpdates: Number(r.pendingUpdates) || 0,
          pendingAvailable: typeof r.pendingAvailable === "boolean" ? r.pendingAvailable : null, packagesComplete: typeof r.packagesComplete === "boolean" ? r.packagesComplete : null, windows: windowsPatchFacts(r),
        });
      }
    }
    return out;
  }

  async createVulnerabilityFinding(finding: InsertVulnerabilityFinding): Promise<VulnerabilityFinding> {
    const [result] = await db.insert(vulnerabilityFindings).values(finding).returning();
    return result;
  }

  async updateVulnerabilityFinding(id: string, finding: Partial<VulnerabilityFinding>): Promise<VulnerabilityFinding> {
    const [result] = await db.update(vulnerabilityFindings)
      .set(finding)
      .where(eq(vulnerabilityFindings.id, id))
      .returning();
    return result;
  }

  // MISP configuration operations
  async createMispConfiguration(config: InsertMispConfiguration): Promise<MispConfiguration> {
    // Encrypt the MISP API key at rest (dual-read handles legacy plaintext on read).
    const [result] = await db.insert(mispConfigurations).values(encryptMispKey(config as any) as any).returning();
    return decryptMispKey(result)!;
  }

  async getMispConfigurations(tenantId?: string): Promise<MispConfiguration[]> {
    if (tenantId) {
      const rows = await db.select().from(mispConfigurations)
        .where(eq(mispConfigurations.tenantId, tenantId))
        .orderBy(desc(mispConfigurations.createdAt))
        .limit(100);
      return (await withKeysDerived<MispConfiguration>(rows)).map((r: MispConfiguration) => decryptMispKey(r)!);
    }
    const rows = await db.select().from(mispConfigurations).orderBy(desc(mispConfigurations.createdAt)).limit(100);
    return (await withKeysDerived<MispConfiguration>(rows)).map((r: MispConfiguration) => decryptMispKey(r)!);
  }

  async getMispConfiguration(id: string): Promise<MispConfiguration | undefined> {
    const [result] = await db.select().from(mispConfigurations).where(eq(mispConfigurations.id, id));
    return decryptMispKey(result);
  }

  async updateMispConfiguration(id: string, config: Partial<MispConfiguration>): Promise<MispConfiguration> {
    // Encrypt the API key if this update includes one (the "***hidden***" mask and
    // already-ciphertext are skipped by encryptMispKey, so a save that didn't touch
    // the key doesn't double-encrypt or persist the mask).
    const [result] = await db.update(mispConfigurations)
      .set({ ...(encryptMispKey(config as any) as any), updatedAt: new Date() })
      .where(eq(mispConfigurations.id, id))
      .returning();
    return decryptMispKey(result)!;
  }

  async deleteMispConfiguration(id: string, tenantId?: string): Promise<void> {
    const whereClause = tenantId
      ? and(eq(mispConfigurations.id, id), eq(mispConfigurations.tenantId, tenantId))
      : eq(mispConfigurations.id, id);
    await db.delete(mispConfigurations).where(whereClause);
  }

  // IOC management operations
  async createIocEntry(ioc: InsertIocEntry): Promise<IocEntry> {
    // Normalize a Domain value so it can actually match. A Domain IOC may carry a
    // leading "*." wildcard or a trailing "." (FQDN root) — copy-pasted from a
    // threat report. Stored verbatim, "*.evil.com" / "evil.com." never
    // string-equals a log host: the live matcher (realtimePipeline.matchDomainIocs)
    // lowercases the cache key but does NOT strip these, so the indicator silently
    // never fires — an imported known-bad zone that detects nothing. Mirror the
    // MISP ingest path (mispService.mispAttributeToIoc), which strips them for
    // exactly this reason; the live matcher then covers the whole zone incl.
    // subdomains. Domain only — a URL value is a full URL matched differently and
    // a hash is character-significant.
    const normalized: InsertIocEntry = ioc.type === "Domain" && typeof (ioc as any).value === "string"
      ? { ...ioc, value: (ioc as any).value.trim().replace(/^\*\./, "").replace(/\.$/, "") }
      : ioc;
    const [result] = await db.insert(iocEntries).values(normalized).returning();
    return result;
  }

  async getIocEntries(tenantId?: string, limit = 5000, offset = 0, filters?: { type?: string; threatLevel?: string }): Promise<IocEntry[]> {
    const cap = Math.min(limit, 10000);
    // Apply type/threatLevel filters IN SQL (before the row cap) — the list endpoint
    // forwards them but the client's own re-filter only narrows what it received, so
    // matches beyond the cap were silently dropped.
    const conds: any[] = [];
    if (tenantId) conds.push(eq(iocEntries.tenantId, tenantId));
    if (filters?.type) conds.push(eq(iocEntries.type, filters.type as any));
    if (filters?.threatLevel) conds.push(eq(iocEntries.threatLevel, filters.threatLevel as any));
    // `id` tiebreaker → strict total order so LIMIT/OFFSET pages don't overlap
    // or skip when rows share a lastSeen value.
    return await db.select().from(iocEntries)
      .where(conds.length ? and(...conds) : undefined)
      .orderBy(desc(iocEntries.lastSeen), desc(iocEntries.id))
      .limit(cap).offset(offset);
  }

  async getIocEntry(id: string): Promise<IocEntry | undefined> {
    const [result] = await db.select().from(iocEntries).where(eq(iocEntries.id, id));
    return result;
  }

  async updateIocEntry(id: string, ioc: Partial<IocEntry>): Promise<IocEntry> {
    const [result] = await db.update(iocEntries)
      .set({ ...ioc, updatedAt: new Date() })
      .where(eq(iocEntries.id, id))
      .returning();
    return result;
  }

  async deleteIocEntry(id: string, tenantId?: string): Promise<void> {
    const whereClause = tenantId
      ? and(eq(iocEntries.id, id), eq(iocEntries.tenantId, tenantId))
      : eq(iocEntries.id, id);
    await db.delete(iocEntries).where(whereClause);
  }

  async searchIocEntries(query: string, tenantId?: string, filters?: { type?: string; threatLevel?: string }): Promise<IocEntry[]> {
    const q = '%' + escapeLike(query) + '%';
    let condition = sql`${iocEntries.value} ILIKE ${q} OR ${iocEntries.description} ILIKE ${q}`;

    if (tenantId) {
      condition = sql`(${condition}) AND ${iocEntries.tenantId} = ${tenantId}`;
    }
    // Filter type/threatLevel in SQL before the 2000-row cap (see getIocEntries).
    if (filters?.type) {
      condition = sql`(${condition}) AND ${iocEntries.type} = ${filters.type}`;
    }
    if (filters?.threatLevel) {
      condition = sql`(${condition}) AND ${iocEntries.threatLevel} = ${filters.threatLevel}`;
    }

    return await db.select().from(iocEntries)
      .where(condition)
      .orderBy(desc(iocEntries.lastSeen))
      .limit(2000);
  }

  // Reference set operations
  async createReferenceSet(refSet: InsertReferenceSet): Promise<ReferenceSet> {
    const [result] = await db.insert(referencesets).values(refSet).returning();
    return result;
  }

  async getReferenceSets(tenantId?: string): Promise<ReferenceSet[]> {
    if (tenantId) {
      return await db.select().from(referencesets)
        .where(eq(referencesets.tenantId, tenantId))
        .orderBy(desc(referencesets.createdAt))
        .limit(500);
    }
    return await db.select().from(referencesets).orderBy(desc(referencesets.createdAt)).limit(500);
  }

  // The by-id reference-set methods take an OPTIONAL tenantId. When a caller
  // supplies it, the query is scoped so a foreign id can't be read/updated/deleted
  // across tenants (a latent cross-tenant primitive — these are the only refset
  // methods without a tenant filter). Any route that wires these up MUST pass the
  // request's tenantId; the param is optional only for privileged/system callers.
  async getReferenceSet(id: string, tenantId?: string): Promise<ReferenceSet | undefined> {
    const [result] = await db.select().from(referencesets)
      .where(tenantId
        ? and(eq(referencesets.id, id), eq(referencesets.tenantId, tenantId))
        : eq(referencesets.id, id));
    return result;
  }

  async updateReferenceSet(id: string, refSet: Partial<ReferenceSet>, tenantId?: string): Promise<ReferenceSet> {
    const [result] = await db.update(referencesets)
      .set({ ...refSet, updatedAt: new Date() })
      .where(tenantId
        ? and(eq(referencesets.id, id), eq(referencesets.tenantId, tenantId))
        : eq(referencesets.id, id))
      .returning();
    return result;
  }

  async deleteReferenceSet(id: string, tenantId?: string): Promise<void> {
    await db.delete(referencesets).where(tenantId
      ? and(eq(referencesets.id, id), eq(referencesets.tenantId, tenantId))
      : eq(referencesets.id, id));
  }

  /**
   * A tenant's set by name, case-insensitively — the key rules and ExQL use.
   * The schema does not make names unique per tenant; the routes use this to
   * refuse a second set with the same name, because two sets one rule cannot
   * tell apart is an ambiguity, not a feature.
   */
  async findReferenceSetByName(tenantId: string, name: string): Promise<ReferenceSet | undefined> {
    const key = String(name ?? "").trim().toLowerCase();
    if (!key) return undefined;
    const [row] = await db.select().from(referencesets)
      .where(and(eq(referencesets.tenantId, tenantId), sql`lower(trim(${referencesets.name})) = ${key}`))
      .limit(1);
    return row;
  }

  // ── Reference-set entries (membership values) ──────────────────────────────
  /**
   * Page through a set's values, optionally filtered by a case-insensitive
   * substring (`q`). The Reference Sets page drives this; the defaults keep the
   * original "first 10,000, newest first" contract for callers that pass nothing.
   */
  async listReferenceSetEntries(
    referenceSetId: string,
    tenantId: string,
    opts: { q?: string; limit?: number; offset?: number } = {},
  ): Promise<ReferenceSetEntry[]> {
    const limit = Math.min(Math.max(1, Math.floor(opts.limit ?? 10000)), 10000);
    const offset = Math.max(0, Math.floor(opts.offset ?? 0));
    const q = (opts.q ?? "").trim();
    const where = q
      ? and(
          eq(referenceSetEntries.referenceSetId, referenceSetId),
          eq(referenceSetEntries.tenantId, tenantId),
          ilike(referenceSetEntries.value, `%${escapeLike(q)}%`),
        )
      : and(eq(referenceSetEntries.referenceSetId, referenceSetId), eq(referenceSetEntries.tenantId, tenantId));
    return await db.select().from(referenceSetEntries)
      .where(where)
      .orderBy(desc(referenceSetEntries.createdAt), asc(referenceSetEntries.value))
      .limit(limit)
      .offset(offset);
  }

  /** Number of values in a set (optionally those matching `q`), tenant-scoped. */
  async countReferenceSetEntries(referenceSetId: string, tenantId: string, q?: string): Promise<number> {
    const term = (q ?? "").trim();
    const where = term
      ? and(
          eq(referenceSetEntries.referenceSetId, referenceSetId),
          eq(referenceSetEntries.tenantId, tenantId),
          ilike(referenceSetEntries.value, `%${escapeLike(term)}%`),
        )
      : and(eq(referenceSetEntries.referenceSetId, referenceSetId), eq(referenceSetEntries.tenantId, tenantId));
    const [row] = await db.select({ n: sql<number>`count(*)::int` }).from(referenceSetEntries).where(where);
    return Number(row?.n ?? 0);
  }

  /** Entry count per set for one tenant, in one query — the list page's "entries" column. */
  async getReferenceSetEntryCounts(tenantId: string): Promise<Map<string, number>> {
    const rows = await db
      .select({ setId: referenceSetEntries.referenceSetId, n: sql<number>`count(*)::int` })
      .from(referenceSetEntries)
      .where(eq(referenceSetEntries.tenantId, tenantId))
      .groupBy(referenceSetEntries.referenceSetId);
    const out = new Map<string, number>();
    for (const r of rows) out.set(String(r.setId), Number(r.n));
    return out;
  }

  /**
   * Which correlation rules reference which set — keyed by the set NAME the
   * rule names (lower-cased, trimmed, exactly as the engine resolves it), so the
   * list page can say "used by N rules" and a delete can warn before it orphans
   * a rule. Reads both places a rule's conditions can live (`conditions`, and
   * `rule_logic->'conditions'` for rules authored before the column existed),
   * and tolerates a non-array value in either — one malformed row must not take
   * the whole page down (the engine's refresh had exactly that failure once).
   */
  async getReferenceSetRuleUsage(tenantId: string): Promise<Map<string, Array<{ id: string; name: string; isEnabled: boolean }>>> {
    const result: any = await db.execute(sql`
      SELECT DISTINCT r.id, r.name, r.is_enabled AS "isEnabled", lower(trim(c->>'value')) AS "setName"
      FROM correlation_rules r
      CROSS JOIN LATERAL jsonb_array_elements(
        (CASE WHEN jsonb_typeof(r.conditions) = 'array' THEN r.conditions ELSE '[]'::jsonb END)
        || (CASE WHEN jsonb_typeof(r.rule_logic->'conditions') = 'array' THEN r.rule_logic->'conditions' ELSE '[]'::jsonb END)
      ) AS c
      WHERE r.tenant_id = ${tenantId}
        AND c->>'operator' IN ('in_referenceset', 'not_in_referenceset')
        AND coalesce(trim(c->>'value'), '') <> ''
      ORDER BY r.name
    `);
    const rows = ((result as any).rows ?? result) as Array<{ id: string; name: string; isEnabled: boolean; setName: string }>;
    const out = new Map<string, Array<{ id: string; name: string; isEnabled: boolean }>>();
    for (const r of rows) {
      const list = out.get(r.setName) ?? [];
      if (!list.some((x) => x.id === r.id)) list.push({ id: String(r.id), name: String(r.name), isEnabled: !!r.isEnabled });
      out.set(r.setName, list);
    }
    return out;
  }

  /** Bulk add values to a set, idempotent per (set, value). Returns rows inserted. */
  async addReferenceSetEntries(referenceSetId: string, tenantId: string, values: string[], addedBy?: string): Promise<number> {
    // Cap each value's length (every value is held in the in-process membership
    // Set on every worker node, so multi-MB values are a memory-pressure DoS) as
    // well as the per-call count. A reference-set member is an IOC/host/user/CIDR —
    // 1 KiB is far beyond any legitimate value.
    const MAX_VALUE_LEN = 1024;
    const clean = Array.from(new Set(values.map(v => String(v ?? "").trim().slice(0, MAX_VALUE_LEN)).filter(Boolean))).slice(0, 100000);
    if (clean.length === 0) return 0;
    const rows = clean.map(value => ({ referenceSetId, tenantId, value, addedBy: addedBy ?? null }));
    const inserted = await db.insert(referenceSetEntries).values(rows as any).onConflictDoNothing().returning({ id: referenceSetEntries.id });
    return inserted.length;
  }

  /** Remove one value from a set (tenant-scoped). Returns true if a row was deleted. */
  async removeReferenceSetEntry(referenceSetId: string, tenantId: string, value: string): Promise<boolean> {
    const deleted = await db.delete(referenceSetEntries)
      .where(and(
        eq(referenceSetEntries.referenceSetId, referenceSetId),
        eq(referenceSetEntries.tenantId, tenantId),
        eq(referenceSetEntries.value, value),
      ))
      .returning({ id: referenceSetEntries.id });
    return deleted.length > 0;
  }

  /**
   * All (tenantId, referenceSetName, value) triples — used by the detection
   * pipeline to build its per-tenant membership cache. Joined to referencesets
   * so rules can reference a set by its human name, not its uuid.
   */
  async getAllReferenceSetValues(): Promise<Array<{ tenantId: string | null; name: string; value: string }>> {
    // Per-tenant cap so one tenant cannot starve others' membership cache. The old
    // query took a flat LIMIT 1000000 across ALL tenants with NO ordering, so once
    // total entries exceeded the global cap the truncation dropped an arbitrary,
    // nondeterministic subset — including OTHER tenants' entries — silently
    // disabling their in_referenceset / not_in_referenceset detections (a
    // cross-tenant detection bypass a single tenant could trigger by bulk-loading
    // its own sets). ROW_NUMBER() PARTITION BY tenant_id bounds each tenant
    // independently and orders deterministically, so growth in one tenant can only
    // ever truncate that tenant's own tail.
    const PER_TENANT_CAP = 200000;
    const result: any = await db.execute(sql`
      SELECT "tenantId", name, value FROM (
        SELECT rse.tenant_id AS "tenantId", rs.name AS name, rse.value AS value,
               ROW_NUMBER() OVER (PARTITION BY rse.tenant_id ORDER BY rse.created_at, rse.id) AS rn
        FROM reference_set_entries rse
        INNER JOIN referencesets rs ON rse.reference_set_id = rs.id
      ) t WHERE t.rn <= ${PER_TENANT_CAP}
    `);
    const rows = ((result as any).rows ?? result) as Array<{ tenantId: string | null; name: string; value: string }>;
    return rows.map(r => ({ tenantId: (r as any).tenantId ?? null, name: r.name, value: r.value }));
  }

  // Custom Dashboard operations
  async createCustomDashboard(dashboard: InsertCustomDashboard): Promise<CustomDashboard> {
    const [result] = await db.insert(customDashboards).values(dashboard).returning();
    return result;
  }

  async getCustomDashboards(tenantId?: string, userId?: string): Promise<CustomDashboard[]> {
    let query = db.select().from(customDashboards);
    
    if (tenantId && userId) {
      // Dashboards created by the user OR shared, WITHIN this tenant. The OR must
      // be its own parenthesized group: a raw `created_by = U OR is_shared = true`
      // fragment inside and() emits `tenant_id = T AND created_by = U OR
      // is_shared = true`, and since AND binds tighter than OR that is
      // `(tenant_id = T AND created_by = U) OR is_shared = true` — the is_shared
      // branch loses the tenant filter and leaks every tenant's shared dashboards.
      query = db.select().from(customDashboards).where(
        and(
          eq(customDashboards.tenantId, tenantId),
          or(
            eq(customDashboards.createdBy, userId),
            eq(customDashboards.isShared, true),
          )
        )
      );
    } else if (tenantId) {
      query = db.select().from(customDashboards).where(eq(customDashboards.tenantId, tenantId));
    } else if (userId) {
      query = db.select().from(customDashboards).where(eq(customDashboards.createdBy, userId));
    }
    
    return await (query as any).orderBy(desc(customDashboards.updatedAt)).limit(200);
  }

  async getCustomDashboard(id: string): Promise<CustomDashboard | undefined> {
    const [result] = await db.select().from(customDashboards).where(eq(customDashboards.id, id));
    return result;
  }

  async updateCustomDashboard(id: string, dashboard: Partial<CustomDashboard>): Promise<CustomDashboard> {
    const [result] = await db.update(customDashboards)
      .set({ ...dashboard, updatedAt: new Date() })
      .where(eq(customDashboards.id, id))
      .returning();
    return result;
  }

  async deleteCustomDashboard(id: string, tenantId?: string): Promise<void> {
    const whereClause = tenantId
      ? and(eq(customDashboards.id, id), eq(customDashboards.tenantId, tenantId))
      : eq(customDashboards.id, id);
    await db.delete(customDashboards).where(whereClause);
  }

  // Dashboard Widget operations
  async createDashboardWidget(widget: InsertDashboardWidget): Promise<DashboardWidget> {
    const [result] = await db.insert(dashboardWidgets).values(widget).returning();
    return result;
  }

  async getDashboardWidgets(dashboardId: string): Promise<DashboardWidget[]> {
    return await db.select().from(dashboardWidgets)
      .where(eq(dashboardWidgets.dashboardId, dashboardId))
      .orderBy(dashboardWidgets.position)
      .limit(100);
  }

  async getDashboardWidget(id: string): Promise<DashboardWidget | undefined> {
    const [result] = await db.select().from(dashboardWidgets).where(eq(dashboardWidgets.id, id));
    return result;
  }

  async updateDashboardWidget(id: string, widget: Partial<DashboardWidget>): Promise<DashboardWidget> {
    const [result] = await db.update(dashboardWidgets)
      .set({ ...widget, updatedAt: new Date() })
      .where(eq(dashboardWidgets.id, id))
      .returning();
    return result;
  }

  async deleteDashboardWidget(id: string): Promise<void> {
    await db.delete(dashboardWidgets).where(eq(dashboardWidgets.id, id));
  }

  async deleteDashboardWidgets(dashboardId: string): Promise<void> {
    await db.delete(dashboardWidgets).where(eq(dashboardWidgets.dashboardId, dashboardId));
  }

  // Dashboard Sharing operations
  async shareDashboard(access: InsertDashboardSharedAccess): Promise<DashboardSharedAccess> {
    const [result] = await db.insert(dashboardSharedAccess).values(access).returning();
    return result;
  }

  async getDashboardShares(dashboardId: string): Promise<DashboardSharedAccess[]> {
    return await db.select().from(dashboardSharedAccess)
      .where(eq(dashboardSharedAccess.dashboardId, dashboardId))
      .orderBy(desc(dashboardSharedAccess.grantedAt))
      .limit(100);
  }

  async getUserDashboardAccess(userId: string, tenantId?: string): Promise<DashboardSharedAccess[]> {
    let query = db.select().from(dashboardSharedAccess).where(eq(dashboardSharedAccess.userId, userId));
    
    if (tenantId) {
      // Join with customDashboards to filter by tenant
      query = db.select()
        .from(dashboardSharedAccess)
        .innerJoin(customDashboards, eq(dashboardSharedAccess.dashboardId, customDashboards.id))
        .where(
          and(
            eq(dashboardSharedAccess.userId, userId),
            eq(customDashboards.tenantId, tenantId)
          )
        );
    }
    
    return await (query as any).orderBy(desc(dashboardSharedAccess.grantedAt)).limit(200);
  }

  async revokeDashboardShare(id: string): Promise<void> {
    await db.delete(dashboardSharedAccess).where(eq(dashboardSharedAccess.id, id));
  }

  async updateDashboardShare(id: string, access: Partial<DashboardSharedAccess>): Promise<DashboardSharedAccess> {
    const [result] = await db.update(dashboardSharedAccess)
      .set(access)
      .where(eq(dashboardSharedAccess.id, id))
      .returning();
    return result;
  }

  // Minimal stubs for missing interface methods to fix compilation
  async createOnboardingProgress(progress: any): Promise<any> {
    const [result] = await db.insert(onboardingProgress).values(progress).returning();
    return result;
  }
  async getOnboardingProgress(userId: string): Promise<any> {
    const [result] = await db.select().from(onboardingProgress).where(eq(onboardingProgress.userId, userId)).limit(1);
    return result || null;
  }
  async updateOnboardingProgress(userId: string, updates: any): Promise<any> {
    const [result] = await db.update(onboardingProgress).set({ ...updates, lastActivityAt: new Date() }).where(eq(onboardingProgress.userId, userId)).returning();
    return result;
  }
  async completeOnboardingStep(userId: string, stepNumber: number, stepData?: any): Promise<any> {
    const existing = await this.getOnboardingProgress(userId);
    if (!existing) return null;
    const completed = [...new Set([...(existing.completedSteps || []), stepNumber])];
    const newStepData = { ...(existing.stepData || {}), [stepNumber]: stepData || {} };
    const totalSteps = existing.totalSteps || 8;
    const isCompleted = completed.length >= totalSteps;
    return this.updateOnboardingProgress(userId, {
      completedSteps: completed,
      stepData: newStepData,
      // The step AFTER the last one does not exist. Advancing past totalSteps
      // made a finished record render "Step 9 of 8" with an empty wizard body
      // on the next reload — the completed state has to point at the final
      // valid step, not at the one past the end.
      currentStep: isCompleted ? totalSteps : Math.max(stepNumber + 1, existing.currentStep || 1),
      isCompleted,
      ...(isCompleted ? { completedAt: new Date() } : {}),
    });
  }
  async resetOnboardingProgress(userId: string): Promise<any> {
    return this.updateOnboardingProgress(userId, {
      currentStep: 1, completedSteps: [], stepData: {}, isCompleted: false, completedAt: null,
    });
  }

  // Agent Management - Real database implementations
  /**
   * Shared predicate builder for the agent fleet list and its counts.
   *
   * `conn` maps the UI's online/offline state to SQL using the tenant's heartbeat
   * SLA cutoff, so filtering a large fleet happens in the database instead of
   * fetching every agent and filtering in the browser (which also meant the
   * filter only ever saw the first 1000 agents).
   */
  private buildAgentConditions(tenantId: string, filters?: { search?: string; conn?: "online" | "offline"; heartbeatCutoff?: Date }): any[] {
    const conditions: any[] = [eq(agents.tenantId, tenantId)];
    if (filters?.search) {
      const like = `%${filters.search.replace(/[%_]/g, (m: string) => "\\" + m)}%`;
      conditions.push(or(
        ilike(agents.name, like),
        ilike(agents.hostname, like),
        ilike(agents.ipAddress, like),
      ));
    }
    if (filters?.conn && filters.heartbeatCutoff && !isNaN(filters.heartbeatCutoff.getTime())) {
      if (filters.conn === "online") {
        conditions.push(gte(agents.lastHeartbeatAt, filters.heartbeatCutoff));
      } else {
        // Offline = past the SLA window OR never checked in at all.
        conditions.push(or(
          lt(agents.lastHeartbeatAt, filters.heartbeatCutoff),
          isNull(agents.lastHeartbeatAt),
        ));
      }
    }
    return conditions;
  }

  async getAgents(tenantId: string, filters?: { search?: string; conn?: "online" | "offline"; heartbeatCutoff?: Date; limit?: number; offset?: number }): Promise<Agent[]> {
    const conditions = this.buildAgentConditions(tenantId, filters);
    const limit = Math.min(Math.max(filters?.limit ?? 1000, 1), 1000);
    const offset = Math.max(filters?.offset ?? 0, 0);
    // Worst-first (never-checked-in, then oldest heartbeat) matches the page's
    // sort intent; `id` keeps the order total so pages can't overlap or skip.
    return await db.select().from(agents)
      .where(and(...conditions))
      .orderBy(sql`${agents.lastHeartbeatAt} ASC NULLS FIRST`, desc(agents.id))
      .limit(limit).offset(offset);
  }

  async getAgentCount(tenantId: string, filters?: { search?: string; conn?: "online" | "offline"; heartbeatCutoff?: Date }): Promise<number> {
    const conditions = this.buildAgentConditions(tenantId, filters);
    const [row] = await db.select({ n: sql<number>`count(*)::int` }).from(agents).where(and(...conditions));
    return Number((row as any)?.n ?? 0);
  }

  /**
   * Fleet summary for the stat cards, computed over ALL agents (not the page on
   * screen). `byVersion` lets the client apply its semver "outdated" rule without
   * downloading every agent row.
   */
  async getAgentFleetSummary(tenantId: string, heartbeatCutoff?: Date): Promise<{ total: number; online: number; offline: number; byVersion: Record<string, number> }> {
    const cutoffOk = heartbeatCutoff && !isNaN(heartbeatCutoff.getTime());
    const [totals] = await db.select({
      total: sql<number>`count(*)::int`,
      online: cutoffOk
        ? sql<number>`count(*) FILTER (WHERE ${agents.lastHeartbeatAt} >= ${heartbeatCutoff})::int`
        : sql<number>`0::int`,
    }).from(agents).where(eq(agents.tenantId, tenantId));
    const versionRows = await db.select({
      v: agents.agentVersion,
      n: sql<number>`count(*)::int`,
    }).from(agents).where(eq(agents.tenantId, tenantId)).groupBy(agents.agentVersion).limit(200);
    const byVersion: Record<string, number> = {};
    for (const r of versionRows as any[]) byVersion[String(r.v ?? "unknown")] = Number(r.n) || 0;
    const total = Number((totals as any)?.total ?? 0);
    const online = Number((totals as any)?.online ?? 0);
    return { total, online, offline: Math.max(0, total - online), byVersion };
  }

  // Cross-tenant agent list for the fleet-health sweep (server/agentHealth.ts).
  async listAllAgents(): Promise<Agent[]> {
    return await db.select().from(agents).limit(10000);
  }

  async getAgentHealthPolicy(tenantId: string): Promise<AgentHealthPolicy | undefined> {
    const [row] = await db.select().from(agentHealthPolicies)
      .where(eq(agentHealthPolicies.tenantId, tenantId));
    return row;
  }

  // One policy per tenant — upsert on the unique tenantId index.
  async upsertAgentHealthPolicy(tenantId: string, updates: Partial<InsertAgentHealthPolicy>): Promise<AgentHealthPolicy> {
    const existing = await this.getAgentHealthPolicy(tenantId);
    if (existing) {
      const [row] = await db.update(agentHealthPolicies)
        .set({ ...updates, tenantId, updatedAt: new Date() } as any)
        .where(eq(agentHealthPolicies.tenantId, tenantId))
        .returning();
      return row;
    }
    const [row] = await db.insert(agentHealthPolicies)
      .values({ ...updates, tenantId } as any)
      .returning();
    return row;
  }

  async createAgent(agent: InsertAgent, executor: typeof db = db): Promise<Agent> {
    const crypto = await import('crypto');
    const apiKey = `exs_${crypto.randomBytes(32).toString('hex')}`;
    const apiKeyHash = crypto.createHash('sha256').update(apiKey).digest('hex');

    // Store ONLY the SHA-256 hash at rest — never the plaintext secret. A DB
    // dump / backup leak / SQLi therefore yields no usable agent credential.
    // The plaintext is surfaced to the caller once (below) so the POST /api/agents
    // response can show it, mirroring the enterprise api_keys design.
    const [result] = await executor.insert(agents).values({
      ...agent,
      apiKey: null,
      apiKeyHash,
    }).returning();
    return { ...result, apiKey };
  }

  async getAgentById(id: string): Promise<Agent | undefined> {
    const [result] = await db.select().from(agents).where(eq(agents.id, id));
    return result;
  }

  async rotateAgentApiKey(id: string): Promise<string | null> {
    // Mint a fresh key, persist only its hash, and return the plaintext ONCE.
    // Used by installer generation: the plaintext key exists only inside the
    // downloaded installer, never at rest — so an installer download issues a
    // working credential without ever storing a retrievable secret. The prior
    // key stops working, which is the intended "latest installer wins" behavior.
    const crypto = await import('crypto');
    const apiKey = `exs_${crypto.randomBytes(32).toString('hex')}`;
    const apiKeyHash = crypto.createHash('sha256').update(apiKey).digest('hex');
    const [result] = await db.update(agents)
      .set({ apiKey: null, apiKeyHash, updatedAt: new Date() })
      .where(eq(agents.id, id))
      .returning();
    return result ? apiKey : null;
  }

  async updateAgent(id: string, agent: Partial<Agent>): Promise<Agent> {
    const [result] = await db.update(agents)
      .set({ ...agent, updatedAt: new Date() })
      .where(eq(agents.id, id))
      .returning();
    return result;
  }

  async setAgentCertPin(id: string, fingerprint: string | null, authMethod: string): Promise<Agent> {
    const [result] = await db.update(agents)
      .set({ certificateFingerprint: fingerprint, authMethod, updatedAt: new Date() })
      .where(eq(agents.id, id))
      .returning();
    return result;
  }

  /**
   * Delete an agent record.
   *
   * agent_activity.agent_id references agents.id with NO onDelete cascade, and
   * every agent accumulates activity rows from its registration onward — so the
   * bare `delete(agents)` this used to be would throw a foreign-key violation
   * the first time it was called on a real agent. It never was: the method
   * existed and no route used it. Clearing that table first, in ONE
   * transaction, is what makes deletion actually work; agent_actions and
   * agent_queries already cascade.
   *
   * The agent's SECURITY LOGS are deliberately untouched. They carry agentId as
   * a plain column with no foreign key, so removing an endpoint never erases
   * what it reported — which is the whole point of keeping them.
   */
  async deleteAgent(id: string): Promise<void> {
    // The artifact ROWS cascade with the agent, but the BYTES they index sit on
    // disk and would be orphaned there forever — no row, no listing, no way to
    // find them again, and they never shrink. Read the paths before the cascade
    // takes the rows away, then remove the files after the transaction commits:
    // deleting files inside it would leave them gone if the transaction rolled
    // back. Anything worth keeping should be downloaded before an agent is
    // removed, which is what the console says.
    let storagePaths: string[] = [];
    try {
      const rows = await db.select({ p: agentArtifacts.storagePath }).from(agentArtifacts).where(eq(agentArtifacts.agentId, id));
      storagePaths = rows.map((r: any) => r.p).filter((x: any): x is string => typeof x === "string" && x.length > 0);
    } catch { /* no artifacts, or the table is not there yet on an older install */ }

    await db.transaction(async (tx: any) => {
      await tx.delete(agentActivity).where(eq(agentActivity.agentId, id));
      await tx.delete(agents).where(eq(agents.id, id));
    });

    for (const p of storagePaths) {
      try { rmSync(p, { force: true }); } catch { /* already gone, or not ours to remove */ }
    }
  }

  // ── Agent enrollment tokens ─────────────────────────────────────────────────
  async createAgentEnrollmentToken(input: {
    tenantId: string;
    name: string;
    description?: string | null;
    defaultGroupId?: string | null;
    expiresInDays: number;
    maxUses?: number | null;
    createdBy?: string | null;
  }): Promise<{ token: AgentEnrollmentToken; plaintext: string }> {
    const crypto = await import('crypto');
    // `exse_` rather than the agents' `exs_` so a leaked string is identifiable
    // on sight as a fleet enrollment credential and not one agent's key — they
    // have very different blast radii and a responder should not have to look
    // it up to tell them apart.
    const plaintext = `exse_${crypto.randomBytes(32).toString('hex')}`;
    const tokenHash = crypto.createHash('sha256').update(plaintext).digest('hex');
    const expiresAt = new Date(Date.now() + input.expiresInDays * 86400_000);
    const [token] = await db.insert(agentEnrollmentTokens).values({
      tenantId: input.tenantId,
      name: input.name,
      description: input.description ?? null,
      defaultGroupId: input.defaultGroupId ?? null,
      tokenHash,
      tokenPrefix: plaintext.slice(0, 8),
      maxUses: input.maxUses ?? null,
      expiresAt,
      createdBy: input.createdBy ?? null,
    }).returning();
    return { token, plaintext };
  }

  async getAgentEnrollmentTokens(tenantId: string): Promise<AgentEnrollmentToken[]> {
    return await db.select().from(agentEnrollmentTokens)
      .where(eq(agentEnrollmentTokens.tenantId, tenantId))
      .orderBy(desc(agentEnrollmentTokens.createdAt), desc(agentEnrollmentTokens.id))
      .limit(1000);
  }

  async revokeAgentEnrollmentToken(id: string, revokedBy: string | null): Promise<AgentEnrollmentToken | undefined> {
    const [result] = await db.update(agentEnrollmentTokens)
      .set({ revokedAt: new Date(), revokedBy: revokedBy ?? null, updatedAt: new Date() })
      .where(eq(agentEnrollmentTokens.id, id))
      .returning();
    return result;
  }

  async consumeAgentEnrollmentToken(plaintext: string): Promise<AgentEnrollmentToken | null> {
    if (!plaintext || plaintext.trim().length === 0) return null;
    const { createHash } = await import('crypto');
    const tokenHash = createHash('sha256').update(plaintext.trim()).digest('hex');
    try {
      // Every bound is in the WHERE clause so the whole check-and-consume is one
      // atomic statement. Splitting it into a SELECT then an UPDATE would let N
      // concurrent enrolments all read use_count = maxUses - 1 and all proceed.
      const r = await db.execute(sql`
        UPDATE agent_enrollment_tokens
        SET use_count = use_count + 1, last_used_at = NOW(), updated_at = NOW()
        WHERE token_hash = ${tokenHash}
          AND revoked_at IS NULL
          AND expires_at > NOW()
          AND (max_uses IS NULL OR use_count < max_uses)
        RETURNING *
      `);
      const row = (r.rows as any[])[0];
      if (!row) return null;
      // db.execute returns raw snake_case columns; map to the camelCase shape the
      // rest of the codebase expects rather than leaking two shapes of the same row.
      return {
        id: row.id,
        tenantId: row.tenant_id,
        name: row.name,
        description: row.description,
        tokenHash: row.token_hash,
        tokenPrefix: row.token_prefix,
        defaultGroupId: row.default_group_id,
        maxUses: row.max_uses,
        useCount: row.use_count,
        expiresAt: row.expires_at,
        lastUsedAt: row.last_used_at,
        revokedAt: row.revoked_at,
        revokedBy: row.revoked_by,
        createdBy: row.created_by,
        createdAt: row.created_at,
        updatedAt: row.updated_at,
      } as AgentEnrollmentToken;
    } catch {
      return null;
    }
  }

  // ── Agent groups ────────────────────────────────────────────────────────────
  async getAgentGroups(tenantId: string): Promise<AgentGroup[]> {
    return await db.select().from(agentGroups)
      .where(eq(agentGroups.tenantId, tenantId))
      .orderBy(desc(agentGroups.createdAt), desc(agentGroups.id))
      .limit(1000);
  }

  async getAgentGroupById(id: string): Promise<AgentGroup | undefined> {
    const [result] = await db.select().from(agentGroups).where(eq(agentGroups.id, id));
    return result;
  }

  async createAgentGroup(group: InsertAgentGroup): Promise<AgentGroup> {
    const [result] = await db.insert(agentGroups).values({
      ...group,
      configUpdatedAt: new Date(),
    } as any).returning();
    return result;
  }

  async updateAgentGroup(id: string, updates: Partial<AgentGroup>): Promise<AgentGroup> {
    const [result] = await db.update(agentGroups)
      .set({ ...updates, updatedAt: new Date() })
      .where(eq(agentGroups.id, id))
      .returning();
    return result;
  }

  async deleteAgentGroup(id: string, tenantId?: string): Promise<void> {
    // Unassign members first (the FK is ON DELETE SET NULL, but do it
    // explicitly so behavior is identical across storage backends and never
    // deletes agents). Then remove the group.
    const memberWhere = tenantId
      ? and(eq(agents.groupId, id), eq(agents.tenantId, tenantId))
      : eq(agents.groupId, id);
    await db.update(agents).set({ groupId: null, updatedAt: new Date() }).where(memberWhere);
    const whereClause = tenantId
      ? and(eq(agentGroups.id, id), eq(agentGroups.tenantId, tenantId))
      : eq(agentGroups.id, id);
    await db.delete(agentGroups).where(whereClause);
  }

  async getAgentGroupMemberCounts(tenantId: string): Promise<Record<string, number>> {
    const rows = await db.select({ groupId: agents.groupId })
      .from(agents)
      .where(eq(agents.tenantId, tenantId));
    const counts: Record<string, number> = {};
    for (const r of rows) {
      if (r.groupId) counts[r.groupId] = (counts[r.groupId] ?? 0) + 1;
    }
    return counts;
  }

  async assignAgentToGroup(agentId: string, groupId: string | null): Promise<Agent> {
    const [result] = await db.update(agents)
      .set({ groupId, updatedAt: new Date() })
      .where(eq(agents.id, agentId))
      .returning();
    return result;
  }

  // ── Endpoint threat-scan rules ──────────────────────────────────────────────
  async getThreatRules(tenantId?: string, enabledOnly = false): Promise<ThreatRule[]> {
    const conds = [] as any[];
    if (tenantId) conds.push(eq(threatRules.tenantId, tenantId));
    if (enabledOnly) conds.push(eq(threatRules.enabled, true));
    const q = db.select().from(threatRules);
    const rows = conds.length
      ? await q.where(conds.length === 1 ? conds[0] : and(...conds)).orderBy(desc(threatRules.createdAt), desc(threatRules.id))
      : await q.orderBy(desc(threatRules.createdAt), desc(threatRules.id));
    return rows;
  }

  async getThreatRuleById(id: string): Promise<ThreatRule | undefined> {
    const [result] = await db.select().from(threatRules).where(eq(threatRules.id, id));
    return result;
  }

  async createThreatRule(rule: InsertThreatRule): Promise<ThreatRule> {
    const [result] = await db.insert(threatRules).values(rule).returning();
    return result;
  }

  async updateThreatRule(id: string, updates: Partial<ThreatRule>): Promise<ThreatRule> {
    const [result] = await db.update(threatRules)
      .set({ ...updates, updatedAt: new Date() })
      .where(eq(threatRules.id, id))
      .returning();
    return result;
  }

  async deleteThreatRule(id: string, tenantId?: string): Promise<void> {
    const whereClause = tenantId
      ? and(eq(threatRules.id, id), eq(threatRules.tenantId, tenantId))
      : eq(threatRules.id, id);
    await db.delete(threatRules).where(whereClause);
  }

  // ── Edge log-pipeline rules ─────────────────────────────────────────────────
  async getLogPipelineRules(tenantId?: string, enabledOnly = false): Promise<LogPipelineRule[]> {
    const conds: any[] = [];
    if (tenantId) conds.push(eq(logPipelineRules.tenantId, tenantId));
    if (enabledOnly) conds.push(eq(logPipelineRules.enabled, true));
    const q = db.select().from(logPipelineRules);
    // Ascending priority is the agent apply order; id breaks ties stably.
    return conds.length
      ? await q.where(conds.length === 1 ? conds[0] : and(...conds)).orderBy(asc(logPipelineRules.priority), asc(logPipelineRules.id))
      : await q.orderBy(asc(logPipelineRules.priority), asc(logPipelineRules.id));
  }

  async getLogPipelineRuleById(id: string): Promise<LogPipelineRule | undefined> {
    const [result] = await db.select().from(logPipelineRules).where(eq(logPipelineRules.id, id));
    return result;
  }

  async createLogPipelineRule(rule: InsertLogPipelineRule): Promise<LogPipelineRule> {
    const [result] = await db.insert(logPipelineRules).values(rule).returning();
    return result;
  }

  async updateLogPipelineRule(id: string, updates: Partial<LogPipelineRule>): Promise<LogPipelineRule> {
    const [result] = await db.update(logPipelineRules)
      .set({ ...updates, updatedAt: new Date() })
      .where(eq(logPipelineRules.id, id))
      .returning();
    return result;
  }

  async deleteLogPipelineRule(id: string, tenantId?: string): Promise<void> {
    const whereClause = tenantId
      ? and(eq(logPipelineRules.id, id), eq(logPipelineRules.tenantId, tenantId))
      : eq(logPipelineRules.id, id);
    await db.delete(logPipelineRules).where(whereClause);
  }

  async getAgentDetectionRules(tenantId?: string, enabledOnly = false): Promise<AgentDetectionRule[]> {
    const conds = [] as any[];
    if (tenantId) conds.push(eq(agentDetectionRules.tenantId, tenantId));
    if (enabledOnly) conds.push(eq(agentDetectionRules.enabled, true));
    const q = db.select().from(agentDetectionRules);
    const rows = conds.length
      ? await q.where(conds.length === 1 ? conds[0] : and(...conds)).orderBy(desc(agentDetectionRules.createdAt), desc(agentDetectionRules.id))
      : await q.orderBy(desc(agentDetectionRules.createdAt), desc(agentDetectionRules.id));
    return rows;
  }

  async getAgentDetectionRuleById(id: string): Promise<AgentDetectionRule | undefined> {
    const [result] = await db.select().from(agentDetectionRules).where(eq(agentDetectionRules.id, id));
    return result;
  }

  async createAgentDetectionRule(rule: InsertAgentDetectionRule): Promise<AgentDetectionRule> {
    const [result] = await db.insert(agentDetectionRules).values(rule).returning();
    return result;
  }

  async updateAgentDetectionRule(id: string, updates: Partial<AgentDetectionRule>): Promise<AgentDetectionRule> {
    const [result] = await db.update(agentDetectionRules)
      .set({ ...updates, updatedAt: new Date() })
      .where(eq(agentDetectionRules.id, id))
      .returning();
    return result;
  }

  async deleteAgentDetectionRule(id: string, tenantId?: string): Promise<void> {
    const whereClause = tenantId
      ? and(eq(agentDetectionRules.id, id), eq(agentDetectionRules.tenantId, tenantId))
      : eq(agentDetectionRules.id, id);
    await db.delete(agentDetectionRules).where(whereClause);
  }

  async revokeAgent(id: string, revokedBy: string): Promise<Agent> {
    const [result] = await db.update(agents)
      .set({ 
        status: 'revoked', 
        revokedAt: new Date(), 
        revokedBy,
        updatedAt: new Date() 
      })
      .where(eq(agents.id, id))
      .returning();
    return result;
  }

  async getAgentByApiKey(apiKey: string): Promise<Agent | undefined> {
    // Look up by SHA-256 hash — the plaintext key is no longer stored (see
    // createAgent). Agents authenticate by presenting the plaintext, which we
    // hash and match against the persisted apiKeyHash.
    const { createHash } = await import('crypto');
    const apiKeyHash = createHash('sha256').update(apiKey).digest('hex');
    const [result] = await db.select().from(agents).where(eq(agents.apiKeyHash, apiKeyHash));
    return result;
  }

  async updateAgentLastSeen(agentId: string, ipAddress?: string): Promise<void> {
    await db.update(agents)
      .set({ 
        lastSeen: new Date(), 
        lastIpAddress: ipAddress,
        updatedAt: new Date() 
      })
      .where(eq(agents.id, agentId));
  }

  async recordAgentActivity(activity: InsertAgentActivity): Promise<AgentActivity> {
    const [result] = await db.insert(agentActivity).values(activity).returning();
    return result;
  }

  async getAgentActivity(agentId: string, limit: number = 100): Promise<AgentActivity[]> {
    return await db.select()
      .from(agentActivity)
      .where(eq(agentActivity.agentId, agentId))
      .orderBy(desc(agentActivity.timestamp))
      .limit(limit);
  }

  // ── Active Response (server-commanded agent actions) ────────────────────
  async createAgentAction(action: InsertAgentAction): Promise<AgentAction> {
    const [result] = await db.insert(agentActions).values(action as any).returning();
    return result;
  }

  async createAgentArtifact(a: InsertAgentArtifact): Promise<AgentArtifact> {
    const [row] = await db.insert(agentArtifacts).values(a as any).returning();
    return row;
  }

  async getAgentArtifactById(id: string): Promise<AgentArtifact | undefined> {
    const [row] = await db.select().from(agentArtifacts).where(eq(agentArtifacts.id, id)).limit(1);
    return row;
  }

  async getAgentArtifacts(tenantId: string, filters: { agentId?: string; limit?: number } = {}): Promise<AgentArtifact[]> {
    const where = filters.agentId
      ? and(eq(agentArtifacts.tenantId, tenantId), eq(agentArtifacts.agentId, filters.agentId))
      : eq(agentArtifacts.tenantId, tenantId);
    return await db.select().from(agentArtifacts).where(where)
      .orderBy(desc(agentArtifacts.createdAt)).limit(Math.min(filters.limit ?? 200, 1000));
  }

  async updateAgentArtifactStatus(id: string, status: string): Promise<AgentArtifact | undefined> {
    const [row] = await db.update(agentArtifacts).set({ status }).where(eq(agentArtifacts.id, id)).returning();
    return row;
  }

  async getAgentActionById(id: string): Promise<AgentAction | undefined> {
    const [result] = await db.select().from(agentActions).where(eq(agentActions.id, id));
    return result;
  }

  // Actions the agent still needs to act on: pending or already-sent (so a
  // dropped poll response re-delivers), and not past their TTL.
  async getPendingAgentActions(agentId: string): Promise<AgentAction[]> {
    const nowSec = sql`EXTRACT(EPOCH FROM (now() - ${agentActions.createdAt}))`;
    return await db.select()
      .from(agentActions)
      .where(and(
        eq(agentActions.agentId, agentId),
        inArray(agentActions.status, ["pending", "sent"]),
        sql`${nowSec} < ${agentActions.ttlSecs}`,
      ))
      .orderBy(agentActions.createdAt)
      .limit(100);
  }

  async getAgentActions(tenantId: string, filters: { agentId?: string; status?: string; limit?: number } = {}): Promise<AgentAction[]> {
    const conds = [eq(agentActions.tenantId, tenantId)];
    if (filters.agentId) conds.push(eq(agentActions.agentId, filters.agentId));
    if (filters.status) conds.push(eq(agentActions.status, filters.status));
    return await db.select()
      .from(agentActions)
      .where(and(...conds))
      .orderBy(desc(agentActions.createdAt))
      .limit(Math.min(filters.limit ?? 200, 1000));
  }

  // Count a tenant's actions of the given types created within the last N minutes.
  // Backs the active-response blast-radius breaker (bounds a rogue/compromised
  // admin session mass-isolating/killing a fleet).
  async countRecentAgentActions(tenantId: string, actionTypes: string[], windowMinutes: number): Promise<number> {
    if (!actionTypes.length) return 0;
    const since = new Date(Date.now() - windowMinutes * 60_000);
    const [row] = await db.select({ n: count() })
      .from(agentActions)
      .where(and(
        eq(agentActions.tenantId, tenantId),
        inArray(agentActions.actionType, actionTypes as any),
        sql`${agentActions.createdAt} >= ${since}`,
      ));
    return Number((row as any)?.n ?? 0);
  }

  async updateAgentActionStatus(id: string, status: string, result?: any): Promise<AgentAction> {
    const patch: any = { status };
    if (result !== undefined) patch.result = result;
    if (status === "sent") patch.sentAt = new Date();
    if (status === "completed" || status === "failed") patch.completedAt = new Date();
    // A terminal transition (from the agent result callback) may only advance an
    // action that is still in flight — never overwrite an already-terminal or
    // expired action. Blocks status-downgrade / post-expiry "completion" via a
    // replayed or duplicate result report from the (owning, signed) agent.
    const isTerminal = status === "completed" || status === "failed";
    const whereClause = isTerminal
      ? and(eq(agentActions.id, id), inArray(agentActions.status, ["pending", "sent", "acknowledged"]))
      : eq(agentActions.id, id);
    const [updated] = await db.update(agentActions)
      .set(patch)
      .where(whereClause)
      .returning();
    if (updated) return updated;
    // Guarded update matched nothing (already terminal/expired): return the
    // current row unchanged so callers still get a valid record, not undefined.
    const [current] = await db.select().from(agentActions).where(eq(agentActions.id, id)).limit(1);
    return current;
  }

  // Bulk pending→sent flip on the agent poll path — one UPDATE for the whole batch
  // instead of one updateAgentActionStatus per pending row (a per-poll N+1 that ran
  // for every agent every interval). The `status='pending'` guard keeps it
  // idempotent (re-polls of already-sent rows are untouched).
  async markAgentActionsSent(ids: string[]): Promise<void> {
    if (ids.length === 0) return;
    await db.update(agentActions)
      .set({ status: "sent", sentAt: new Date() })
      .where(and(inArray(agentActions.id, ids), eq(agentActions.status, "pending")));
  }

  // Sweep: mark pending/sent actions whose TTL elapsed as expired so a
  // long-offline agent never executes a stale command. Returns count expired.
  async expireStaleAgentActions(): Promise<ExpiredAgentAction[]> {
    const nowSec = sql`EXTRACT(EPOCH FROM (now() - ${agentActions.createdAt}))`;
    // RETURNING carries the agent, tenant and verb, not just the id: the caller
    // has to say WHICH containment never ran, on WHICH host, or the alert is
    // useless. The count this used to return was discarded by its only caller.
    const updated = await db.update(agentActions)
      .set({ status: "expired" })
      .where(and(
        inArray(agentActions.status, ["pending", "sent"]),
        sql`${nowSec} >= ${agentActions.ttlSecs}`,
      ))
      .returning({
        id: agentActions.id,
        agentId: agentActions.agentId,
        tenantId: agentActions.tenantId,
        actionType: agentActions.actionType,
        status: agentActions.status,
      });
    return updated as ExpiredAgentAction[];
  }

  // ── Staged rollout for fleet updates ───────────────────────────────────
  async createAgentRollout(
    rollout: InsertAgentUpgradeRollout,
    members: Omit<InsertAgentUpgradeRolloutMember, "rolloutId">[],
  ): Promise<AgentUpgradeRollout> {
    return await db.transaction(async (tx: typeof db) => {
      const [row] = await tx.insert(agentUpgradeRollouts).values(rollout as any).returning();
      if (members.length) {
        await tx.insert(agentUpgradeRolloutMembers)
          .values(members.map((m) => ({ ...m, rolloutId: row.id })) as any);
      }
      return row;
    });
  }

  async getAgentRolloutById(id: string): Promise<AgentUpgradeRollout | undefined> {
    const [row] = await db.select().from(agentUpgradeRollouts).where(eq(agentUpgradeRollouts.id, id)).limit(1);
    return row;
  }

  async getAgentRollouts(tenantId: string, filters: { limit?: number } = {}): Promise<AgentUpgradeRollout[]> {
    return await db.select().from(agentUpgradeRollouts)
      .where(eq(agentUpgradeRollouts.tenantId, tenantId))
      .orderBy(desc(agentUpgradeRollouts.createdAt))
      .limit(Math.min(filters.limit ?? 50, 200));
  }

  async getAgentRolloutMembers(rolloutId: string): Promise<AgentUpgradeRolloutMember[]> {
    return await db.select().from(agentUpgradeRolloutMembers)
      .where(eq(agentUpgradeRolloutMembers.rolloutId, rolloutId))
      .orderBy(agentUpgradeRolloutMembers.wave);
  }

  async listActiveAgentRollouts(): Promise<AgentUpgradeRollout[]> {
    return await db.select().from(agentUpgradeRollouts)
      .where(eq(agentUpgradeRollouts.status, "in_progress"))
      .orderBy(agentUpgradeRollouts.createdAt);
  }

  async updateAgentRollout(id: string, patch: Record<string, unknown>): Promise<AgentUpgradeRollout | undefined> {
    const [row] = await db.update(agentUpgradeRollouts)
      .set({ ...(patch as any), updatedAt: new Date() })
      .where(eq(agentUpgradeRollouts.id, id)).returning();
    return row;
  }

  async updateAgentRolloutMember(id: string, patch: Record<string, unknown>): Promise<AgentUpgradeRolloutMember | undefined> {
    const [row] = await db.update(agentUpgradeRolloutMembers)
      .set(patch as any)
      .where(eq(agentUpgradeRolloutMembers.id, id)).returning();
    return row;
  }

  async cancelPendingAgentActions(actionIds: string[]): Promise<number> {
    if (!actionIds.length) return 0;
    const rows = await db.update(agentActions)
      .set({ status: "expired" })
      .where(and(
        inArray(agentActions.id, actionIds),
        inArray(agentActions.status, ["pending", "sent"]),
      ))
      .returning({ id: agentActions.id });
    return rows.length;
  }

  // ── Live Query (on-demand READ-ONLY endpoint interrogation) ─────────────
  async createAgentQuery(query: InsertAgentQuery): Promise<AgentQuery> {
    const [result] = await db.insert(agentQueries).values(query as any).returning();
    return result;
  }

  // Bulk insert — one INSERT for the whole fleet-broadcast fan-out instead of one
  // per agent. Atomic: either every per-agent query row is created or none is, so
  // a failure can't leave a partial fan-out (batch row present but only a prefix
  // of agents got queries).
  async createAgentQueries(queries: InsertAgentQuery[]): Promise<AgentQuery[]> {
    if (queries.length === 0) return [];
    return await db.insert(agentQueries).values(queries as any).returning();
  }

  // Bump config_updated_at for a whole target set in ONE UPDATE (so each agent
  // polls promptly on its next heartbeat) instead of one UPDATE per agent. Scoped
  // to the tenant as defense-in-depth even though the ids were already resolved
  // within the caller's tenant.
  async bumpAgentsConfig(tenantId: string, agentIds: string[]): Promise<void> {
    if (agentIds.length === 0) return;
    const now = new Date();
    await db.update(agents)
      .set({ configUpdatedAt: now, updatedAt: now })
      .where(and(eq(agents.tenantId, tenantId), inArray(agents.id, agentIds)));
  }

  async getAgentQueryById(id: string): Promise<AgentQuery | undefined> {
    const [result] = await db.select().from(agentQueries).where(eq(agentQueries.id, id));
    return result;
  }

  // Queries the agent still needs to answer: pending or already-sent (so a
  // dropped poll response re-delivers), and not past their TTL.
  async getPendingAgentQueries(agentId: string): Promise<AgentQuery[]> {
    const nowSec = sql`EXTRACT(EPOCH FROM (now() - ${agentQueries.createdAt}))`;
    return await db.select()
      .from(agentQueries)
      .where(and(
        eq(agentQueries.agentId, agentId),
        inArray(agentQueries.status, ["pending", "sent"]),
        sql`${nowSec} < ${agentQueries.ttlSecs}`,
      ))
      .orderBy(agentQueries.createdAt)
      .limit(100);
  }

  async getAgentQueries(tenantId: string, filters: { agentId?: string; status?: string; queryBatchId?: string; limit?: number } = {}): Promise<AgentQuery[]> {
    const conds = [eq(agentQueries.tenantId, tenantId)];
    if (filters.agentId) conds.push(eq(agentQueries.agentId, filters.agentId));
    if (filters.status) conds.push(eq(agentQueries.status, filters.status));
    if (filters.queryBatchId) conds.push(eq(agentQueries.queryBatchId, filters.queryBatchId));
    return await db.select()
      .from(agentQueries)
      .where(and(...conds))
      .orderBy(desc(agentQueries.createdAt))
      .limit(Math.min(filters.limit ?? 200, 2000));
  }

  // Batched status rollup for many query batches at once — one projected query
  // (query_batch_id, status) instead of one getAgentQueries per batch (the N+1 in
  // the /api/agents/queries/batches list). Returns rows the caller groups per batch.
  async getAgentQueryStatusesByBatch(tenantId: string, batchIds: string[]): Promise<Array<{ queryBatchId: string | null; status: string; rowCount: number | null }>> {
    if (batchIds.length === 0) return [];
    return await db.select({ queryBatchId: agentQueries.queryBatchId, status: agentQueries.status, rowCount: agentQueries.rowCount })
      .from(agentQueries)
      .where(and(eq(agentQueries.tenantId, tenantId), inArray(agentQueries.queryBatchId, batchIds)));
  }

  async createAgentQueryBatch(batch: InsertAgentQueryBatch): Promise<AgentQueryBatch> {
    const [result] = await db.insert(agentQueryBatches).values(batch as any).returning();
    return result;
  }

  async getAgentQueryBatchById(id: string): Promise<AgentQueryBatch | undefined> {
    const [result] = await db.select().from(agentQueryBatches).where(eq(agentQueryBatches.id, id));
    return result;
  }

  async getAgentQueryBatches(tenantId: string, filters: { limit?: number } = {}): Promise<AgentQueryBatch[]> {
    return await db.select()
      .from(agentQueryBatches)
      .where(eq(agentQueryBatches.tenantId, tenantId))
      .orderBy(desc(agentQueryBatches.createdAt))
      .limit(Math.min(filters.limit ?? 100, 500));
  }

  async updateAgentQueryStatus(id: string, status: string, result?: any, rowCount?: number): Promise<AgentQuery> {
    const patch: any = { status };
    if (result !== undefined) patch.result = result;
    if (rowCount !== undefined) patch.rowCount = rowCount;
    if (status === "sent") patch.sentAt = new Date();
    if (status === "completed" || status === "failed") patch.completedAt = new Date();
    // Mirror updateAgentActionStatus's terminal-state guard: a terminal transition
    // (from the agent's result callback) may only advance a query still in flight.
    // Without this, a query the TTL sweep already flipped to "expired" could be
    // silently RESURRECTED to "completed" by a late/replayed result (the HMAC covers
    // only agentId|type|params|createdAt, not the rows or the status, and there is
    // no nonce), and a compromised agent transport could overwrite the result
    // repeatedly (result-spoofing within the agent's own query).
    const isTerminal = status === "completed" || status === "failed";
    const whereClause = isTerminal
      ? and(eq(agentQueries.id, id), inArray(agentQueries.status, ["pending", "sent"]))
      : eq(agentQueries.id, id);
    const [updated] = await db.update(agentQueries)
      .set(patch)
      .where(whereClause)
      .returning();
    if (updated) return updated;
    // Guarded update matched nothing (already terminal/expired) — return the
    // current row so callers still get a valid record, not undefined.
    const [current] = await db.select().from(agentQueries).where(eq(agentQueries.id, id)).limit(1);
    return current;
  }

  // Bulk pending→sent flip on the agent query-poll path — one UPDATE for the whole
  // batch instead of one updateAgentQueryStatus per pending row. Idempotent via the
  // status='pending' guard.
  async markAgentQueriesSent(ids: string[]): Promise<void> {
    if (ids.length === 0) return;
    await db.update(agentQueries)
      .set({ status: "sent", sentAt: new Date() })
      .where(and(inArray(agentQueries.id, ids), eq(agentQueries.status, "pending")));
  }

  // Sweep: mark pending/sent queries whose TTL elapsed as expired so a
  // long-offline agent never answers a stale question. Returns count expired.
  async expireStaleAgentQueries(): Promise<number> {
    const nowSec = sql`EXTRACT(EPOCH FROM (now() - ${agentQueries.createdAt}))`;
    const updated = await db.update(agentQueries)
      .set({ status: "expired" })
      .where(and(
        inArray(agentQueries.status, ["pending", "sent"]),
        sql`${nowSec} >= ${agentQueries.ttlSecs}`,
      ))
      .returning({ id: agentQueries.id });
    return updated.length;
  }

  /**
   * ORDER BY is load-bearing, not tidiness.
   *
   * This query had no ordering and a bare `LIMIT 200`, so BOTH the order and the
   * membership of the result were unspecified. Two consequences, both measured:
   *
   *  - Callers treat position as meaning something. aiModelProvider takes
   *    `enabledModels[0]` as the fallback client and getModelsForTask sorts by tier
   *    with a STABLE sort, which preserves whatever order arrived — so within a
   *    tier the model offered first was whichever the heap happened to yield. With
   *    rows at priority 99 and 11, the 99 came first.
   *  - Worse, the cap truncated an UNORDERED set. Seeded with 220 models for one
   *    tenant, the best (priority 2) was simply absent from the 200 returned:
   *    getModelsForTask could not reach it, and the console showed it as missing.
   *
   * Ordering by priority makes the cap a sane degradation — what falls off the end
   * is the worst-ranked, not an arbitrary slice — and `name` breaks ties so the
   * result is reproducible between calls rather than merely usually-stable.
   */
  async getAiModels(tenantId?: string): Promise<AiModel[]> {
    if (tenantId) {
      // Return tenant-owned models PLUS platform-wide models (tenantId IS NULL).
      // Auto-discovered models (server/localAiDiscovery.ts) and operator-
      // configured platform defaults are inserted without a tenantId. Without
      // the IS NULL branch every tenant-scoped lookup would miss them and the
      // pilot install (which relies on auto-discovered mock-AI / Ollama)
      // would behave as if no model exists.
      const rows = await db.select().from(aiModels)
        .where(or(eq(aiModels.tenantId, tenantId), isNull(aiModels.tenantId)))
        .orderBy(asc(aiModels.priority), asc(aiModels.name))
        .limit(AI_MODEL_FETCH_CAP);
      warnIfAiModelsTruncated(rows.length, tenantId);
      return (await withKeysDerived<AiModel>(rows)).map((r: AiModel) => decryptAiKey(r)!);
    }
    const rows = await db.select().from(aiModels)
      .orderBy(asc(aiModels.priority), asc(aiModels.name))
      .limit(AI_MODEL_FETCH_CAP);
    warnIfAiModelsTruncated(rows.length, undefined);
    return (await withKeysDerived<AiModel>(rows)).map((r: AiModel) => decryptAiKey(r)!);
  }

  async createAiModel(model: InsertAiModel): Promise<AiModel> {
    model = encryptAiKey(model);
    const [result] = await db.insert(aiModels).values(model).onConflictDoNothing().returning();
    if (result) return decryptAiKey(result)!;
    // The insert hit the unique index: THIS tenant already has a model of this
    // name at this endpoint (ai_models_tenant_name_endpoint_uniq). Hand back that
    // row and no other — the lookup is on the same three columns the index is, so
    // it can never return another tenant's model, whose endpoint and headers are
    // not this caller's to see.
    const [existing] = await db.select().from(aiModels)
      .where(and(
        eq(aiModels.name, model.name),
        model.tenantId ? eq(aiModels.tenantId, model.tenantId) : isNull(aiModels.tenantId),
        model.endpoint ? eq(aiModels.endpoint, model.endpoint) : or(isNull(aiModels.endpoint), eq(aiModels.endpoint, "")),
      ))
      .limit(1);
    if (!existing) {
      throw new Error(`AI model "${model.name}" could not be created`);
    }
    return decryptAiKey(existing)!;
  }

  async getAiModel(id: string): Promise<AiModel | undefined> {
    const [result] = await db.select().from(aiModels).where(eq(aiModels.id, id));
    return decryptAiKey(result);
  }

  async updateAiModel(id: string, model: Partial<AiModel>): Promise<AiModel> {
    model = encryptAiKey(model as any) as any;
    const [result] = await db.update(aiModels)
      .set({ ...model, updatedAt: new Date() })
      .where(eq(aiModels.id, id))
      .returning();
    return decryptAiKey(result)!;
  }

  async deleteAiModel(id: string): Promise<void> {
    await db.delete(aiModels).where(eq(aiModels.id, id));
  }
  async createAiTaskAssignment(assignment: InsertAiTaskAssignment): Promise<any> {
    const [result] = await db.insert(aiTaskAssignments).values(assignment).returning();
    return result;
  }

  async getAiTaskAssignments(tenantId: string, taskType?: string): Promise<any[]> {
    const conditions: any[] = [eq(aiTaskAssignments.tenantId, tenantId)];
    if (taskType) conditions.push(eq(aiTaskAssignments.taskType, taskType as any));
    return await db.select().from(aiTaskAssignments).where(and(...conditions)).orderBy(aiTaskAssignments.priority);
  }

  async getAiTaskAssignment(id: string): Promise<any> {
    const [result] = await db.select().from(aiTaskAssignments).where(eq(aiTaskAssignments.id, id));
    return result ?? null;
  }

  async updateAiTaskAssignment(id: string, assignment: Partial<AiTaskAssignment>, tenantId?: string): Promise<any> {
    // Scope by tenant when provided so a caller can't mutate another tenant's
    // routing row by enumerating the id (defense in depth alongside the route).
    const where = tenantId
      ? and(eq(aiTaskAssignments.id, id), eq(aiTaskAssignments.tenantId, tenantId))
      : eq(aiTaskAssignments.id, id);
    const [result] = await db.update(aiTaskAssignments)
      .set({ ...assignment, updatedAt: new Date() })
      .where(where)
      .returning();
    return result ?? null;
  }

  async deleteAiTaskAssignment(id: string, tenantId?: string): Promise<void> {
    const where = tenantId
      ? and(eq(aiTaskAssignments.id, id), eq(aiTaskAssignments.tenantId, tenantId))
      : eq(aiTaskAssignments.id, id);
    await db.delete(aiTaskAssignments).where(where);
  }
  async searchIocs(): Promise<any[]> { return []; }
  async createAiQueryCache(): Promise<any> { return null; }
  async getAiQueryCache(): Promise<any> { return null; }
  async updateAiQueryCacheHitCount(): Promise<void> { }

  // ==========================================
  // Security Hardening Implementations
  // ==========================================

  async createLoginEvent(event: InsertLoginEvent): Promise<LoginEvent> {
    const [result] = await db.insert(loginEvents).values(event).returning();
    return result;
  }

  async getLoginEvents(tenantId?: string, filters?: { userId?: string; success?: boolean; suspicious?: boolean; search?: string; limit?: number; offset?: number }): Promise<LoginEvent[]> {
    const conditions: any[] = [];
    if (tenantId) conditions.push(eq(loginEvents.tenantId, tenantId));
    if (filters?.userId) conditions.push(eq(loginEvents.userId, filters.userId));
    if (filters?.success !== undefined) conditions.push(eq(loginEvents.success, filters.success));
    if (filters?.suspicious !== undefined) conditions.push(eq(loginEvents.suspicious, filters.suspicious));
    const _loginSearch = buildLoginEventSearch(filters?.search);
    if (_loginSearch) conditions.push(_loginSearch);

    const query = db.select().from(loginEvents);
    const filtered = conditions.length > 0 ? query.where(and(...conditions)) : query;
    return await filtered.orderBy(desc(loginEvents.createdAt), desc(loginEvents.id)).limit(filters?.limit || 100).offset(filters?.offset || 0);
  }

  async getLoginEventCount(tenantId?: string, filters?: { userId?: string; success?: boolean; suspicious?: boolean; search?: string; since?: Date }): Promise<number> {
    const conditions: any[] = [];
    if (tenantId) conditions.push(eq(loginEvents.tenantId, tenantId));
    // userId/suspicious/search mirror getLoginEvents so a paged list and its
    // X-Total-Count are computed over exactly the same predicate.
    if (filters?.userId) conditions.push(eq(loginEvents.userId, filters.userId));
    if (filters?.success !== undefined) conditions.push(eq(loginEvents.success, filters.success));
    if (filters?.suspicious !== undefined) conditions.push(eq(loginEvents.suspicious, filters.suspicious));
    const _loginSearchC = buildLoginEventSearch(filters?.search);
    if (_loginSearchC) conditions.push(_loginSearchC);
    if (filters?.since && !isNaN(filters.since.getTime())) conditions.push(gte(loginEvents.createdAt, filters.since));
    const query = db.select({ count: count() }).from(loginEvents);
    const filtered = conditions.length > 0 ? query.where(and(...conditions)) : query;
    const [result] = await filtered;
    return result?.count || 0;
  }

  async getRecentLoginsByUser(userId: string, limit: number = 10): Promise<LoginEvent[]> {
    return await db.select().from(loginEvents).where(eq(loginEvents.userId, userId)).orderBy(desc(loginEvents.createdAt)).limit(limit);
  }

  async getAccountLockout(userId: string): Promise<AccountLockout | undefined> {
    const [result] = await db.select().from(accountLockouts).where(eq(accountLockouts.userId, userId)).orderBy(desc(accountLockouts.createdAt)).limit(1);
    return result;
  }

  async incrementFailedLogin(userId: string, tenantId?: string): Promise<AccountLockout> {
    const MAX_ATTEMPTS = 5;
    const LOCKOUT_MINUTES = 30;
    return await db.transaction(async (tx: typeof db) => {
      const rows = await tx.execute(sql`
        SELECT * FROM account_lockouts WHERE user_id = ${userId} ORDER BY created_at DESC LIMIT 1 FOR UPDATE
      `);
      const existing = ((rows as any).rows ?? rows)[0] as AccountLockout | undefined;
      if (existing) {
        const newAttempts = (existing.failedAttempts || 0) + 1;
        const updates: Partial<AccountLockout> = { failedAttempts: newAttempts, lastFailedAt: new Date() };
        if (newAttempts >= MAX_ATTEMPTS) {
          updates.lockedUntil = new Date(Date.now() + LOCKOUT_MINUTES * 60 * 1000);
          updates.lockReason = `Account locked after ${newAttempts} failed login attempts`;
        }
        const [result] = await tx.update(accountLockouts).set(updates).where(eq(accountLockouts.id, existing.id)).returning();
        return result;
      }
      const [result] = await tx.insert(accountLockouts).values({
        userId, tenantId, failedAttempts: 1, lastFailedAt: new Date(),
      }).returning();
      return result;
    });
  }

  async lockAccount(userId: string, reason: string, durationMinutes: number = 30, tenantId?: string): Promise<AccountLockout> {
    const lockedUntil = new Date(Date.now() + durationMinutes * 60 * 1000);
    return await db.transaction(async (tx: typeof db) => {
      const rows = await tx.execute(sql`
        SELECT * FROM account_lockouts WHERE user_id = ${userId} ORDER BY created_at DESC LIMIT 1 FOR UPDATE
      `);
      const existing = ((rows as any).rows ?? rows)[0] as AccountLockout | undefined;
      if (existing) {
        const [result] = await tx.update(accountLockouts).set({ lockedUntil, lockReason: reason })
          .where(eq(accountLockouts.id, existing.id)).returning();
        return result;
      }
      const [result] = await tx.insert(accountLockouts).values({
        userId, tenantId, lockedUntil, lockReason: reason, failedAttempts: 0,
      }).returning();
      return result;
    });
  }

  async unlockAccount(userId: string, unlockedBy: string): Promise<AccountLockout | undefined> {
    // The login path enforces the lock from users.locked_until (registerAuthFailure
    // writes it; localAuth reads it). account_lockouts is a reporting table that
    // nothing on the login path writes — so an unlock that touched only
    // account_lockouts returned success and left the user locked for the full
    // 30 minutes. Clear the column the lock is actually read from, too.
    await db.execute(sql`
      UPDATE users SET locked_until = NULL, login_attempts = 0, updated_at = NOW()
      WHERE id = ${userId}
    `);
    const rows = await db.execute(sql`
      UPDATE account_lockouts SET locked_until = NULL, unlocked_by = ${unlockedBy},
        unlocked_at = NOW(), failed_attempts = 0
      WHERE user_id = ${userId} RETURNING *
    `);
    return ((rows as any).rows ?? rows)[0] as AccountLockout | undefined;
  }

  async resetFailedAttempts(userId: string): Promise<void> {
    await db.execute(sql`UPDATE account_lockouts SET failed_attempts = 0 WHERE user_id = ${userId}`);
  }

  async isAccountLocked(userId: string): Promise<boolean> {
    const lockout = await this.getAccountLockout(userId);
    if (!lockout || !lockout.lockedUntil) return false;
    return new Date(lockout.lockedUntil) > new Date();
  }

  async createSecurityAuditEvent(event: InsertSecurityAuditEvent): Promise<SecurityAuditEvent> {
    const [result] = await db.insert(securityAuditEvents).values(event).returning();
    return result;
  }

  /**
   * Shared predicate builder for the security-audit-event LIST and its COUNT, so
   * a paged response and its X-Total-Count can never disagree about what
   * "filtered" means (the audit page used to filter client-side over a capped
   * fetch, which both under-reported and hid matches beyond the cap).
   */
  private buildAuditEventConditions(tenantId?: string, filters?: { eventType?: string; severity?: string; userId?: string; outcome?: string; search?: string; startDate?: Date; endDate?: Date; since?: Date }): any[] {
    const conditions: any[] = [];
    if (tenantId) conditions.push(eq(securityAuditEvents.tenantId, tenantId));
    if (filters?.eventType) conditions.push(eq(securityAuditEvents.eventType, filters.eventType));
    if (filters?.severity) conditions.push(eq(securityAuditEvents.severity, filters.severity));
    if (filters?.userId) conditions.push(eq(securityAuditEvents.userId, filters.userId));
    if (filters?.outcome) conditions.push(eq(securityAuditEvents.outcome, filters.outcome));
    if (filters?.search) {
      // Escape LIKE wildcards so a literal % / _ in the term can't broaden the match.
      // escapeLike (not a local [%_] regex): the backslash must be escaped FIRST,
      // since it is Postgres' default LIKE escape character — otherwise input
      // `a\%` yields `a\\%`, where `\\` is a literal backslash and the trailing
      // `%` stays an ACTIVE wildcard, defeating the escaping entirely.
      const like = `%${escapeLike(filters.search)}%`;
      conditions.push(or(
        ilike(securityAuditEvents.eventType, like),
        ilike(securityAuditEvents.description, like),
        ilike(securityAuditEvents.userId, like),
        ilike(securityAuditEvents.ipAddress, like),
        ilike(securityAuditEvents.resourceType, like),
        ilike(securityAuditEvents.resourceId, like),
        // `source` is advertised in the search box's own placeholder ("Search
        // events by type, description, source, IP…") and the pre-Round-421
        // client-side filter did cover it — omitting it here made searches by
        // source return nothing while looking like a legitimate empty result.
        ilike(securityAuditEvents.source, like),
      ));
    }
    // Ignore Invalid Date (e.g. ?startDate=not-a-date) — truthy but binds as
    // NaN and 500s the query; skip the filter instead of crashing.
    if (filters?.since && !isNaN(filters.since.getTime())) conditions.push(gte(securityAuditEvents.createdAt, filters.since));
    if (filters?.startDate && !isNaN(filters.startDate.getTime())) conditions.push(gte(securityAuditEvents.createdAt, filters.startDate));
    if (filters?.endDate && !isNaN(filters.endDate.getTime())) conditions.push(lte(securityAuditEvents.createdAt, filters.endDate));
    return conditions;
  }

  async getSecurityAuditEvents(tenantId?: string, filters?: { eventType?: string; severity?: string; userId?: string; outcome?: string; search?: string; limit?: number; offset?: number; startDate?: Date; endDate?: Date }): Promise<SecurityAuditEvent[]> {
    const conditions = this.buildAuditEventConditions(tenantId, filters);
    const query = db.select().from(securityAuditEvents);
    const filtered = conditions.length > 0 ? query.where(and(...conditions)) : query;
    // Clamp paging so a negative limit/offset can't reach Postgres. `id` is a
    // tiebreaker so equal timestamps can't make pages overlap or skip rows.
    const auditLimit = Math.max(1, Math.min(filters?.limit || 100, 1000));
    const auditOffset = Math.max(0, filters?.offset || 0);
    return await filtered.orderBy(desc(securityAuditEvents.createdAt), desc(securityAuditEvents.id)).limit(auditLimit).offset(auditOffset);
  }

  /**
   * Distinct event types / outcomes across the tenant's whole audit table, for
   * the filter dropdowns. Derived from the DB rather than from a loaded page, so
   * server-side paging can't hide options that live on other pages.
   */
  async getSecurityAuditEventFacets(tenantId?: string): Promise<{ eventTypes: string[]; outcomes: string[] }> {
    const where = tenantId ? eq(securityAuditEvents.tenantId, tenantId) : undefined;
    const [typeRows, outcomeRows] = await Promise.all([
      db.selectDistinct({ v: securityAuditEvents.eventType }).from(securityAuditEvents).where(where).limit(500),
      db.selectDistinct({ v: securityAuditEvents.outcome }).from(securityAuditEvents).where(where).limit(100),
    ]);
    const clean = (rows: Array<{ v: string | null }>) =>
      rows.map((r) => r.v).filter((v): v is string => !!v).sort();
    return { eventTypes: clean(typeRows as any), outcomes: clean(outcomeRows as any) };
  }

  async getSecurityAuditEventCount(tenantId?: string, filters?: { eventType?: string; severity?: string; userId?: string; outcome?: string; search?: string; startDate?: Date; endDate?: Date; since?: Date }): Promise<number> {
    const conditions = this.buildAuditEventConditions(tenantId, filters);
    const query = db.select({ count: count() }).from(securityAuditEvents);
    const filtered = conditions.length > 0 ? query.where(and(...conditions)) : query;
    const [result] = await filtered;
    return result?.count || 0;
  }

  async getSecurityEventSummary(tenantId?: string, since?: Date): Promise<{ eventType: string; count: number; severity: string }[]> {
    const conditions: any[] = [];
    if (tenantId) conditions.push(eq(securityAuditEvents.tenantId, tenantId));
    // Defensive NaN-guard so this method is safe on its own even if a future
    // caller forgets to validate — an Invalid Date binds as NaN and 500s the
    // query. Matches buildAuditEventConditions / getLoginEventCount on this table.
    if (since && !isNaN(since.getTime())) conditions.push(gte(securityAuditEvents.createdAt, since));

    const query = db.select({
      eventType: securityAuditEvents.eventType,
      severity: securityAuditEvents.severity,
      count: count(),
    }).from(securityAuditEvents);

    const filtered = conditions.length > 0 ? query.where(and(...conditions)) : query;
    return await filtered.groupBy(securityAuditEvents.eventType, securityAuditEvents.severity);
  }

  async createSessionAudit(session: InsertSessionAudit): Promise<SessionAuditRecord> {
    const [result] = await db.insert(sessionAudit).values(session).returning();
    return result;
  }

  async getActiveSessions(userId: string): Promise<SessionAuditRecord[]> {
    return await db.select().from(sessionAudit).where(and(eq(sessionAudit.userId, userId), isNull(sessionAudit.revokedAt))).orderBy(desc(sessionAudit.lastSeenAt)).limit(500);
  }

  async getSessionAuditByTenant(tenantId: string): Promise<SessionAuditRecord[]> {
    return await db.select().from(sessionAudit).where(and(eq(sessionAudit.tenantId, tenantId), isNull(sessionAudit.revokedAt))).orderBy(desc(sessionAudit.lastSeenAt)).limit(1000);
  }

  /** Live session count. The list above caps at 1000, so its length is a page
   *  size — the roles console's "Active Sessions" tile folded over it and
   *  stopped counting there. Same predicate, counted in the database. */
  async countActiveSessionsByTenant(tenantId: string): Promise<number> {
    const [row] = await db.select({ n: sql<number>`COUNT(*)::int` }).from(sessionAudit)
      .where(and(eq(sessionAudit.tenantId, tenantId), isNull(sessionAudit.revokedAt)));
    return Number(row?.n) || 0;
  }

  async updateSessionLastSeen(sessionId: string): Promise<void> {
    await db.update(sessionAudit).set({ lastSeenAt: new Date() }).where(eq(sessionAudit.sessionId, sessionId));
  }

  async revokeSession(sessionId: string, revokedBy: string, reason?: string): Promise<void> {
    await db.update(sessionAudit).set({
      revokedAt: new Date(),
      revokedBy,
      revokeReason: reason || 'Manual revocation',
    }).where(eq(sessionAudit.sessionId, sessionId));
  }

  async revokeAllUserSessions(userId: string, revokedBy: string, excludeSessionId?: string): Promise<number> {
    const conditions: any[] = [eq(sessionAudit.userId, userId), isNull(sessionAudit.revokedAt)];
    if (excludeSessionId) conditions.push(ne(sessionAudit.sessionId, excludeSessionId));
    const countRows = await db.select({ id: sessionAudit.id }).from(sessionAudit).where(and(...conditions));
    if (countRows.length === 0) return 0;
    await db.update(sessionAudit).set({
      revokedAt: new Date(),
      revokedBy,
      revokeReason: 'Bulk session revocation',
    }).where(and(...conditions));
    // Marking sessionAudit.revokedAt alone does NOT log the other devices out —
    // isAuthenticated validates the connect-pg-simple session row, not the audit
    // marker. Actually delete the user's session-store rows (except the current
    // one) so "log out all other devices" takes effect immediately. Mirrors the
    // proven password-change revocation in localAuth (native + passport shapes).
    try {
      if (excludeSessionId) {
        await db.execute(sql`
          DELETE FROM sessions
          WHERE sid <> ${excludeSessionId}
            AND (sess->>'nativeUserId' = ${userId} OR sess->'passport'->>'user' = ${userId} OR sess->'passport'->'user'->'claims'->>'sub' = ${userId})
        `);
      } else {
        await db.execute(sql`
          DELETE FROM sessions
          WHERE sess->>'nativeUserId' = ${userId} OR sess->'passport'->>'user' = ${userId} OR sess->'passport'->'user'->'claims'->>'sub' = ${userId}
        `);
      }
    } catch (err: any) {
      // Best-effort: the audit rows are already marked; a store-cleanup failure
      // must not fail the whole revoke-all.
      dbLog.warn(`revokeAllUserSessions: session-store cleanup failed: ${err?.message ?? String(err)}`);
    }
    return countRows.length;
  }

  // API Key Management
  async createApiKey(key: InsertApiKey): Promise<ApiKey> {
    const [result] = await db.insert(apiKeys).values(key).returning();
    // A fresh key may sit behind a cached negative lookup on the ingest paths.
    invalidateIngestAuthCache();
    return result;
  }

  async getApiKeys(tenantId: string): Promise<ApiKey[]> {
    return await db.select().from(apiKeys).where(eq(apiKeys.tenantId, tenantId)).orderBy(desc(apiKeys.createdAt)).limit(200);
  }

  async getApiKeyByHash(keyHash: string): Promise<ApiKey | undefined> {
    const [result] = await db.select().from(apiKeys).where(eq(apiKeys.keyHash, keyHash));
    return result;
  }

  async revokeApiKey(id: string, revokedBy: string): Promise<void> {
    await db.update(apiKeys).set({ isActive: false, revokedAt: new Date(), revokedBy }).where(eq(apiKeys.id, id));
    // Kill switch must bite the ingest hot paths immediately on this node.
    invalidateIngestAuthCache();
  }

  async updateApiKeyLastUsed(id: string): Promise<void> {
    await db.update(apiKeys).set({ lastUsedAt: new Date() }).where(eq(apiKeys.id, id));
  }

  // IP Access Rules
  async createIpAccessRule(rule: InsertIpAccessRule): Promise<IpAccessRule> {
    const [result] = await db.insert(ipAccessRules).values(rule).returning();
    return result;
  }

  async getIpAccessRules(tenantId: string): Promise<IpAccessRule[]> {
    return await db.select().from(ipAccessRules).where(eq(ipAccessRules.tenantId, tenantId)).orderBy(desc(ipAccessRules.createdAt));
  }

  async updateIpAccessRule(id: string, rule: Partial<IpAccessRule>): Promise<IpAccessRule | undefined> {
    const [result] = await db.update(ipAccessRules).set(rule).where(eq(ipAccessRules.id, id)).returning();
    return result;
  }

  async deleteIpAccessRule(id: string): Promise<void> {
    await db.delete(ipAccessRules).where(eq(ipAccessRules.id, id));
  }

  // Active, non-expired IP access rules for a tenant. Split out so the request-time
  // gate (server/security.ts) can cache these per tenant instead of querying on every
  // request across all routes.
  async getActiveIpAccessRules(tenantId: string): Promise<IpAccessRule[]> {
    const rules = await db.select().from(ipAccessRules)
      .where(and(eq(ipAccessRules.tenantId, tenantId), eq(ipAccessRules.isActive, true)))
      .limit(1000);
    const now = Date.now();
    // Honor expiresAt — an expired rule must not keep enforcing (was ignored before).
    return (rules as IpAccessRule[]).filter(r => !r.expiresAt || new Date(r.expiresAt).getTime() > now);
  }

  async checkIpAccess(tenantId: string, ipAddress: string): Promise<{ allowed: boolean; rule?: IpAccessRule }> {
    return evaluateIpAccessRules(await this.getActiveIpAccessRules(tenantId), ipAddress);
  }

  // Compliance Frameworks
  async getComplianceFrameworks(tenantId?: string): Promise<ComplianceFramework[]> {
    if (!tenantId) throw new Error("tenantId required for getComplianceFrameworks");
    return await db.select().from(complianceFrameworks)
      .where(eq(complianceFrameworks.tenantId, tenantId))
      .orderBy(desc(complianceFrameworks.createdAt));
  }

  async createComplianceFramework(framework: InsertComplianceFramework): Promise<ComplianceFramework> {
    const [result] = await db.insert(complianceFrameworks).values(framework).returning();
    return result;
  }

  async getComplianceReports(tenantId?: string): Promise<ComplianceReport[]> {
    if (!tenantId) throw new Error("tenantId required for getComplianceReports");
    return await db.select().from(complianceReports)
      .where(eq(complianceReports.tenantId, tenantId))
      .orderBy(desc(complianceReports.createdAt))
      .limit(500);
  }

  async createComplianceReport(report: InsertComplianceReport): Promise<ComplianceReport> {
    const [result] = await db.insert(complianceReports).values(report).returning();
    return result;
  }

  async updateComplianceReport(id: string, data: Partial<ComplianceReport>): Promise<ComplianceReport | undefined> {
    const [result] = await db.update(complianceReports).set(data).where(eq(complianceReports.id, id)).returning();
    return result;
  }

  // Entity Profiling
  /** Shared predicate builder so the profile page and its count always agree. */
  private buildEntityProfileConditions(tenantId: string, filters?: { entityType?: string; riskLevel?: string; status?: string }): any[] {
    const conditions = [eq(entityProfiles.tenantId, tenantId)];
    if (filters?.entityType) conditions.push(eq(entityProfiles.entityType, filters.entityType as any));
    if (filters?.riskLevel) conditions.push(eq(entityProfiles.riskLevel, filters.riskLevel as any));
    if (filters?.status) conditions.push(eq(entityProfiles.status, filters.status as any));
    return conditions;
  }

  async getEntityProfiles(tenantId: string, filters?: { entityType?: string; riskLevel?: string; status?: string; limit?: number; offset?: number }): Promise<EntityProfile[]> {
    const conditions = this.buildEntityProfileConditions(tenantId, filters);
    // `id` tiebreaker keeps the sort a strict total order so LIMIT/OFFSET pages
    // can't overlap or skip rows when several profiles share a risk score.
    const limit = Math.min(Math.max(filters?.limit ?? 500, 1), 500);
    const offset = Math.max(filters?.offset ?? 0, 0);
    return await db.select().from(entityProfiles)
      .where(and(...conditions))
      .orderBy(desc(entityProfiles.riskScore), desc(entityProfiles.id))
      .limit(limit).offset(offset);
  }

  async getEntityProfileCount(tenantId: string, filters?: { entityType?: string; riskLevel?: string; status?: string }): Promise<number> {
    const conditions = this.buildEntityProfileConditions(tenantId, filters);
    const [row] = await db.select({ n: sql<number>`count(*)::int` }).from(entityProfiles).where(and(...conditions));
    return Number((row as any)?.n ?? 0);
  }

  async getEntityProfile(id: string): Promise<EntityProfile | undefined> {
    const [result] = await db.select().from(entityProfiles).where(eq(entityProfiles.id, id));
    return result;
  }

  async getEntityProfileByValue(tenantId: string, entityType: string, normalizedValue: string): Promise<EntityProfile | undefined> {
    const [result] = await db.select().from(entityProfiles)
      .where(and(
        eq(entityProfiles.tenantId, tenantId),
        eq(entityProfiles.entityType, entityType as any),
        eq(entityProfiles.normalizedValue, normalizedValue as any)
      ));
    return result;
  }

  async getEntityProfilesByValues(tenantId: string, entityType: string, normalizedValues: string[]): Promise<EntityProfile[]> {
    if (normalizedValues.length === 0) return [];
    return await db.select().from(entityProfiles)
      .where(and(
        eq(entityProfiles.tenantId, tenantId),
        eq(entityProfiles.entityType, entityType as any),
        inArray(entityProfiles.normalizedValue, normalizedValues as any)
      ));
  }

  async createEntityProfile(profile: InsertEntityProfile): Promise<EntityProfile> {
    // ON CONFLICT on the unique (tenantId, entityType, normalizedValue) index —
    // prevents duplicate rows when two workers process the same entity simultaneously.
    const [result] = await db.insert(entityProfiles).values(profile)
      .onConflictDoUpdate({
        target: [entityProfiles.tenantId, entityProfiles.entityType, entityProfiles.normalizedValue],
        set: {
          riskScore: profile.riskScore,
          riskLevel: profile.riskLevel,
          confidence: profile.confidence,
          totalSightings: profile.totalSightings,
          sourceSummary: profile.sourceSummary,
          lastSeen: profile.lastSeen ?? new Date(),
          updatedAt: new Date(),
        },
      })
      .returning();
    return result;
  }

  async updateEntityProfile(id: string, data: Partial<EntityProfile>): Promise<EntityProfile> {
    const [result] = await db.update(entityProfiles)
      .set({ ...data, updatedAt: new Date() })
      .where(eq(entityProfiles.id, id))
      .returning();
    return result;
  }

  async deleteEntityProfile(id: string): Promise<void> {
    await db.delete(entityProfiles).where(eq(entityProfiles.id, id));
  }

  async getEntitySightings(entityProfileId: string): Promise<EntitySighting[]> {
    return await db.select().from(entitySightings)
      .where(eq(entitySightings.entityProfileId, entityProfileId))
      .orderBy(desc(entitySightings.seenAt))
      .limit(200);
  }

  async createEntitySighting(sighting: InsertEntitySighting): Promise<EntitySighting> {
    const [result] = await db.insert(entitySightings).values(sighting).returning();
    return result;
  }

  async createEntitySightings(sightings: InsertEntitySighting[]): Promise<EntitySighting[]> {
    if (sightings.length === 0) return [];
    return await db.insert(entitySightings).values(sightings).returning();
  }

  async getEntityProfilingConfigs(tenantId: string): Promise<EntityProfilingConfig[]> {
    return await db.select().from(entityProfilingConfigs)
      .where(eq(entityProfilingConfigs.tenantId, tenantId))
      .limit(500);
  }

  async getEntityProfilingConfig(id: string): Promise<EntityProfilingConfig | undefined> {
    const [result] = await db.select().from(entityProfilingConfigs).where(eq(entityProfilingConfigs.id, id));
    return result;
  }

  async createEntityProfilingConfig(config: InsertEntityProfilingConfig): Promise<EntityProfilingConfig> {
    const [result] = await db.insert(entityProfilingConfigs).values(config).returning();
    return result;
  }

  async updateEntityProfilingConfig(id: string, data: Partial<EntityProfilingConfig>): Promise<EntityProfilingConfig> {
    const [result] = await db.update(entityProfilingConfigs)
      .set({ ...data, updatedAt: new Date() })
      .where(eq(entityProfilingConfigs.id, id))
      .returning();
    return result;
  }

  async deleteEntityProfilingConfig(id: string): Promise<void> {
    await db.delete(entityProfilingConfigs).where(eq(entityProfilingConfigs.id, id));
  }

  async createIntegrationWebhook(webhook: InsertIntegrationWebhook): Promise<IntegrationWebhook> {
    const [result] = await db.insert(integrationWebhooks).values(webhook).returning();
    return result;
  }

  async getIntegrationWebhooks(tenantId?: string): Promise<IntegrationWebhook[]> {
    if (tenantId) {
      return await db
        .select()
        .from(integrationWebhooks)
        .where(eq(integrationWebhooks.tenantId, tenantId))
        .orderBy(desc(integrationWebhooks.createdAt))
        .limit(200);
    }
    return await db.select().from(integrationWebhooks).orderBy(desc(integrationWebhooks.createdAt)).limit(200);
  }

  async getIntegrationWebhook(id: string): Promise<IntegrationWebhook | undefined> {
    const [result] = await db.select().from(integrationWebhooks).where(eq(integrationWebhooks.id, id));
    return result;
  }

  async updateIntegrationWebhook(id: string, webhook: Partial<IntegrationWebhook>): Promise<IntegrationWebhook> {
    const [result] = await db
      .update(integrationWebhooks)
      .set({ ...webhook, updatedAt: new Date() })
      .where(eq(integrationWebhooks.id, id))
      .returning();
    return result;
  }


  async deleteIntegrationWebhook(id: string, tenantId?: string): Promise<void> {
    const whereClause = tenantId
      ? and(eq(integrationWebhooks.id, id), eq(integrationWebhooks.tenantId, tenantId))
      : eq(integrationWebhooks.id, id);
    await db.delete(integrationWebhooks).where(whereClause);
  }


  async logWebhookExecution(log: InsertWebhookLog): Promise<WebhookLog> {
    const [result] = await db.insert(webhookLogs).values(log).returning();
    return result;
  }


  async getWebhookLogs(webhookId: string): Promise<WebhookLog[]> {
    return await db
      .select()
      .from(webhookLogs)
      .where(eq(webhookLogs.webhookId, webhookId))
      .orderBy(desc(webhookLogs.createdAt))
      .limit(200);
  }

  // Log Storage Config operations

  async createLogStorageConfig(config: InsertLogStorageConfig): Promise<LogStorageConfig> {
    const [result] = await db.insert(logStorageConfigs).values(config).returning();
    return result;
  }


  async getLogStorageConfig(tenantId: string): Promise<LogStorageConfig | undefined> {
    const [result] = await db
      .select()
      .from(logStorageConfigs)
      .where(eq(logStorageConfigs.tenantId, tenantId));
    return result;
  }


  async updateLogStorageConfig(tenantId: string, config: Partial<LogStorageConfig>): Promise<LogStorageConfig> {
    const [result] = await db
      .update(logStorageConfigs)
      .set({ ...config, updatedAt: new Date() })
      .where(eq(logStorageConfigs.tenantId, tenantId))
      .returning();
    return result;
  }

  // Log Storage Bucket operations (multi-bucket per tenant)

  async createLogStorageBucket(bucket: InsertLogStorageBucket): Promise<LogStorageBucket> {
    const [result] = await db.insert(logStorageBuckets).values(bucket).returning();
    return result;
  }


  async getLogStorageBuckets(tenantId: string): Promise<LogStorageBucket[]> {
    return await db
      .select()
      .from(logStorageBuckets)
      .where(eq(logStorageBuckets.tenantId, tenantId))
      .orderBy(desc(logStorageBuckets.createdAt));
  }


  async getLogStorageBucket(id: string): Promise<LogStorageBucket | undefined> {
    const [result] = await db.select().from(logStorageBuckets).where(eq(logStorageBuckets.id, id));
    return result;
  }


  async getLogStorageBucketByRole(tenantId: string, role: string, isPrimary?: boolean): Promise<LogStorageBucket | undefined> {
    const conditions = [
      eq(logStorageBuckets.tenantId, tenantId),
      eq(logStorageBuckets.role, role as any)
    ];
    if (isPrimary !== undefined) {
      conditions.push(eq(logStorageBuckets.isPrimary, isPrimary as any));
    }
    const [result] = await db.select().from(logStorageBuckets).where(and(...conditions));
    return result;
  }


  async updateLogStorageBucket(id: string, bucket: Partial<LogStorageBucket>): Promise<LogStorageBucket> {
    const [result] = await db
      .update(logStorageBuckets)
      .set({ ...bucket, updatedAt: new Date() })
      .where(eq(logStorageBuckets.id, id))
      .returning();
    return result;
  }


  async deleteLogStorageBucket(id: string): Promise<void> {
    await (await import("./lib/storageBucketDeletion")).deleteBucketUnlessReferenced(id); // refuses while objects live in it
  }


  async setPrimaryBucketForRole(bucketId: string, tenantId: string, role: string): Promise<void> {
    // First, unset any existing primary bucket for this role
    await db
      .update(logStorageBuckets)
      .set({ isPrimary: false })
      .where(and(
        eq(logStorageBuckets.tenantId, tenantId),
        eq(logStorageBuckets.role, role as any)
      ));
    
    // Then set the new primary bucket
    await db
      .update(logStorageBuckets)
      .set({ isPrimary: true })
      .where(eq(logStorageBuckets.id, bucketId));
  }

  // Log Encryption Key operations

  async createLogEncryptionKey(key: InsertLogEncryptionKey): Promise<LogEncryptionKey> {
    const [result] = await db.insert(logEncryptionKeys).values(key).returning();
    return result;
  }


  async getLogEncryptionKeys(tenantId: string): Promise<LogEncryptionKey[]> {
    return await db
      .select()
      .from(logEncryptionKeys)
      .where(eq(logEncryptionKeys.tenantId, tenantId))
      .orderBy(desc(logEncryptionKeys.createdAt))
      .limit(200);
  }


  async getLogEncryptionKeyById(keyId: string): Promise<LogEncryptionKey | undefined> {
    const [result] = await db
      .select()
      .from(logEncryptionKeys)
      .where(eq(logEncryptionKeys.keyId, keyId));
    return result;
  }


  async updateLogEncryptionKeyStatus(keyId: string, status: string): Promise<void> {
    await db
      .update(logEncryptionKeys)
      .set({ status })
      .where(eq(logEncryptionKeys.keyId, keyId));
  }


  async updateLogEncryptionKeyRotation(keyId: string, previousKeyId: string): Promise<void> {
    await db
      .update(logEncryptionKeys)
      .set({ rotatedFromKeyId: previousKeyId, rotatedAt: new Date() })
      .where(eq(logEncryptionKeys.keyId, keyId));
  }

  // Log Agent Config operations

  async createLogAgentConfig(config: InsertLogAgentConfig): Promise<LogAgentConfig> {
    const [result] = await db.insert(logAgentConfigs).values(config).returning();
    invalidateIngestAuthCache();
    return result;
  }


  async getLogAgentConfigs(tenantId: string): Promise<LogAgentConfig[]> {
    return await db
      .select()
      .from(logAgentConfigs)
      .where(eq(logAgentConfigs.tenantId, tenantId))
      .orderBy(desc(logAgentConfigs.createdAt));
  }


  async getLogAgentConfig(id: string): Promise<LogAgentConfig | undefined> {
    const [result] = await db.select().from(logAgentConfigs).where(eq(logAgentConfigs.id, id));
    return result;
  }


  async getAgentByTokenHash(tokenHash: string): Promise<LogAgentConfig | undefined> {
    // Resolve the agent bearer token ONLY when it is still live. The token
    // lifecycle columns (isEnabled/isActive/tokenRevokedAt/tokenExpiresAt) are
    // enforced here so that revoke/disable/expire are real kill switches on the
    // Bearer machine-ingest path — matching authorizeIngestApiKey for the
    // X-API-Key path. Without this, a revoked/expired/disabled agent token kept
    // ingesting (revocation was a phantom control; hard-delete was the only kill).
    const [result] = await db
      .select()
      .from(logAgentConfigs)
      .where(and(
        eq(logAgentConfigs.authTokenHash, tokenHash),
        ne(logAgentConfigs.isEnabled, false),
        ne(logAgentConfigs.isActive, false),
        isNull(logAgentConfigs.tokenRevokedAt),
        or(isNull(logAgentConfigs.tokenExpiresAt), gt(logAgentConfigs.tokenExpiresAt, new Date())),
      ));
    return result;
  }


  async updateLogAgentConfig(id: string, config: Partial<LogAgentConfig>): Promise<LogAgentConfig> {
    const [result] = await db
      .update(logAgentConfigs)
      .set({ ...config, updatedAt: new Date() })
      .where(eq(logAgentConfigs.id, id))
      .returning();
    // Token rotation / disable must not keep serving from the ingest cache.
    invalidateIngestAuthCache();
    return result;
  }


  async deleteLogAgentConfig(id: string): Promise<void> {
    await db.delete(logAgentConfigs).where(eq(logAgentConfigs.id, id));
    invalidateIngestAuthCache();
  }

  // Log Object Reference operations

  async createLogObjectReference(ref: InsertLogObjectReference): Promise<LogObjectReference> {
    const [result] = await db.insert(logObjectReferences).values(ref).returning();
    return result;
  }


  async getLogObjectsByTier(tenantId: string, tier: string): Promise<LogObjectReference[]> {
    return await db
      .select()
      .from(logObjectReferences)
      .where(and(
        eq(logObjectReferences.tenantId, tenantId),
        eq(logObjectReferences.storageTier, tier as any)
      ))
      .orderBy(desc(logObjectReferences.createdAt));
  }


  async getLogObjectsByDateRange(tenantId: string, startDate: Date, endDate: Date): Promise<LogObjectReference[]> {
    return await db
      .select()
      .from(logObjectReferences)
      .where(and(
        eq(logObjectReferences.tenantId, tenantId),
        // Interval OVERLAP, not containment: each object spans
        // [minTimestamp, maxTimestamp], so return every object that overlaps
        // the query window. The prior containment predicate
        // (min >= start AND max <= end) dropped any object whose span wasn't
        // fully nested in the window — e.g. a week-long cold object queried for
        // a single day returned nothing. Matches coldTierQuery's semantics.
        sql`${logObjectReferences.minTimestamp} <= ${endDate}`,
        sql`${logObjectReferences.maxTimestamp} >= ${startDate}`
      ))
      .orderBy(desc(logObjectReferences.partitionDate));
  }


  async updateLogObjectTier(id: string, tier: string): Promise<void> {
    await db
      .update(logObjectReferences)
      .set({ storageTier: tier })
      .where(eq(logObjectReferences.id, id));
  }

  async updateLogObjectTiers(ids: string[], tier: string): Promise<void> {
    if (ids.length === 0) return;
    await db
      .update(logObjectReferences)
      .set({ storageTier: tier })
      .where(inArray(logObjectReferences.id, ids));
  }


  async deleteLogObjectReference(id: string): Promise<void> {
    await db.delete(logObjectReferences).where(eq(logObjectReferences.id, id));
  }

  async deleteLogObjectReferences(ids: string[]): Promise<void> {
    if (ids.length === 0) return;
    await db.delete(logObjectReferences).where(inArray(logObjectReferences.id, ids));
  }


  async getAllLogObjects(tenantId: string): Promise<LogObjectReference[]> {
    return await db
      .select()
      .from(logObjectReferences)
      .where(eq(logObjectReferences.tenantId, tenantId))
      .orderBy(desc(logObjectReferences.createdAt))
      .limit(5000);
  }

  // AI Log Triage Config operations

  async createAiLogTriageConfig(config: InsertAiLogTriageConfig): Promise<AiLogTriageConfig> {
    const [result] = await db.insert(aiLogTriageConfigs).values(config).returning();
    return result;
  }


  async getAiLogTriageConfig(tenantId: string): Promise<AiLogTriageConfig | undefined> {
    const [result] = await db
      .select()
      .from(aiLogTriageConfigs)
      .where(eq(aiLogTriageConfigs.tenantId, tenantId));
    return result;
  }


  async updateAiLogTriageConfig(tenantId: string, config: Partial<AiLogTriageConfig>): Promise<AiLogTriageConfig> {
    const [result] = await db
      .update(aiLogTriageConfigs)
      .set({ ...config, updatedAt: new Date() })
      .where(eq(aiLogTriageConfigs.tenantId, tenantId))
      .returning();
    return result;
  }

  // SOAR Playbook operations

  async createSoarPlaybook(playbook: InsertSoarPlaybook): Promise<SoarPlaybook> {
    const [result] = await db.insert(soarPlaybooks).values(playbook).returning();
    return result;
  }


  async getSoarPlaybooks(tenantId?: string, f?: SoarPlaybookFilter): Promise<SoarPlaybook[]> {
    return await db.select().from(soarPlaybooks).where(soarPlaybookWhere(tenantId, f)).orderBy(desc(soarPlaybooks.createdAt)).limit(f?.limit ?? (tenantId ? 200 : 500)).offset(f?.offset ?? 0);
  }
  async countSoarPlaybooks(tenantId?: string, f?: SoarPlaybookFilter): Promise<number> {
    const [r] = await db.select({ n: count() }).from(soarPlaybooks).where(soarPlaybookWhere(tenantId, f));
    return Number(r?.n ?? 0);
  }

  async getSoarPlaybook(id: string): Promise<SoarPlaybook | undefined> {
    const [result] = await db.select().from(soarPlaybooks).where(eq(soarPlaybooks.id, id));
    return result;
  }


  async updateSoarPlaybook(id: string, playbook: Partial<SoarPlaybook>): Promise<SoarPlaybook> {
    const [result] = await db.update(soarPlaybooks).set({ ...playbook, updatedAt: new Date() }).where(eq(soarPlaybooks.id, id)).returning();
    return result;
  }


  async deleteSoarPlaybook(id: string, tenantId?: string): Promise<void> {
    // soar_playbook_executions FKs the playbook without ON DELETE CASCADE,
    // so a plain DELETE fails with 23503 the moment a user has ever
    // executed the playbook. Drop dependent executions first — but only
    // once ownership is established, inside one transaction: the execution
    // delete used to run unconditionally BEFORE the tenant-scoped playbook
    // delete, so called with a foreign id the playbook survived while its
    // history vanished (the shape deleteOffense already fixed).
    // soar_playbook_steps already cascades via its own FK definition.
    await db.transaction(async (tx: any) => {
      const whereClause = tenantId
        ? and(eq(soarPlaybooks.id, id), eq(soarPlaybooks.tenantId, tenantId))
        : eq(soarPlaybooks.id, id);
      const owned = await tx.select({ id: soarPlaybooks.id }).from(soarPlaybooks).where(whereClause).limit(1);
      if (owned.length === 0) return;
      await tx.delete(soarPlaybookExecutions).where(eq(soarPlaybookExecutions.playbookId, id));
      await tx.delete(soarPlaybooks).where(whereClause);
    });
  }


  async createSoarPlaybookStep(step: InsertSoarPlaybookStep): Promise<SoarPlaybookStep> {
    const [result] = await db.insert(soarPlaybookSteps).values(step).returning();
    return result;
  }

  async createSoarPlaybookSteps(steps: InsertSoarPlaybookStep[]): Promise<void> {
    if (steps.length === 0) return;
    await db.insert(soarPlaybookSteps).values(steps);
  }


  async getSoarPlaybookSteps(playbookId: string): Promise<SoarPlaybookStep[]> {
    return await db.select().from(soarPlaybookSteps).where(eq(soarPlaybookSteps.playbookId, playbookId)).orderBy(soarPlaybookSteps.stepOrder);
  }


  async updateSoarPlaybookStep(id: string, step: Partial<SoarPlaybookStep>): Promise<SoarPlaybookStep> {
    const [result] = await db.update(soarPlaybookSteps).set(step).where(eq(soarPlaybookSteps.id, id)).returning();
    return result;
  }


  async deleteSoarPlaybookStep(id: string): Promise<void> {
    await db.delete(soarPlaybookSteps).where(eq(soarPlaybookSteps.id, id));
  }


  async createSoarPlaybookExecution(execution: InsertSoarPlaybookExecution): Promise<SoarPlaybookExecution> {
    const [result] = await db.insert(soarPlaybookExecutions).values(execution).returning();
    return result;
  }


  async getSoarPlaybookExecutions(playbookId?: string, tenantId?: string, limit = 500): Promise<SoarPlaybookExecution[]> {
    // The LIST omits the two JSONB blobs (executionLog, outputData — up to ~2 MB
    // each): 500 full rows per list call was tens of MB per page load. The
    // single-execution route still returns everything.
    const cols = Object.fromEntries(
      Object.entries(getTableColumns(soarPlaybookExecutions)).filter(([k]) => k !== "executionLog" && k !== "outputData"),
    ) as any;
    if (playbookId) {
      // ALWAYS AND the tenant filter when supplied — a user-controlled playbookId
      // must not read another tenant's executions (inputData/outputData/executionLog
      // carry alert contents, IPs, hostnames). The old branch ignored tenantId here.
      const cond = tenantId
        ? and(eq(soarPlaybookExecutions.playbookId, playbookId), eq(soarPlaybookExecutions.tenantId, tenantId))
        : eq(soarPlaybookExecutions.playbookId, playbookId);
      return await db.select(cols).from(soarPlaybookExecutions).where(cond).orderBy(desc(soarPlaybookExecutions.createdAt)).limit(limit) as any;
    }
    if (tenantId) {
      return await db.select(cols).from(soarPlaybookExecutions).where(eq(soarPlaybookExecutions.tenantId, tenantId)).orderBy(desc(soarPlaybookExecutions.createdAt)).limit(limit) as any;
    }
    return await db.select(cols).from(soarPlaybookExecutions).orderBy(desc(soarPlaybookExecutions.createdAt)).limit(limit) as any;
  }


  async updateSoarPlaybookExecution(id: string, execution: Partial<SoarPlaybookExecution>): Promise<SoarPlaybookExecution> {
    const [result] = await db.update(soarPlaybookExecutions).set(execution).where(eq(soarPlaybookExecutions.id, id)).returning();
    return result;
  }

  // Atomic status transition: only applies the update if the execution is still in
  // `expectedStatus`. Returns the updated row, or undefined if no row matched
  // (i.e. another request already transitioned it). This is the concurrency guard
  // that prevents a double-approval from resuming a playbook twice.
  async updateSoarPlaybookExecutionIfStatus(
    id: string,
    expectedStatus: string,
    execution: Partial<SoarPlaybookExecution>,
  ): Promise<SoarPlaybookExecution | undefined> {
    const [result] = await db
      .update(soarPlaybookExecutions)
      .set(execution)
      .where(and(eq(soarPlaybookExecutions.id, id), eq(soarPlaybookExecutions.status, expectedStatus)))
      .returning();
    return result;
  }

  // Attack Path operations

  async createAttackPath(path: InsertAttackPath): Promise<AttackPath> {
    const [result] = await db.insert(attackPaths).values(path).returning();
    return result;
  }


  async getAttackPaths(offenseId?: string, tenantId?: string): Promise<AttackPath[]> {
    if (offenseId) {
      // Tenant-scope the offenseId lookup too. Without the tenantId predicate a caller
      // authenticated to tenant A could pass tenant B's offense UUID and read B's
      // attack-path rows (name/description/affectedAssets/killChainPhases) — a
      // cross-tenant IDOR. The route runs enforceTenantIsolation and passes tenantId;
      // honor it here (the /:id sibling already guards with assertTenantAccess).
      return await db.select().from(attackPaths)
        .where(tenantId ? and(eq(attackPaths.offenseId, offenseId), eq(attackPaths.tenantId, tenantId)) : eq(attackPaths.offenseId, offenseId))
        .orderBy(desc(attackPaths.createdAt)).limit(200);
    }
    if (tenantId) {
      return await db.select().from(attackPaths).where(eq(attackPaths.tenantId, tenantId)).orderBy(desc(attackPaths.createdAt)).limit(500);
    }
    return await db.select().from(attackPaths).orderBy(desc(attackPaths.createdAt)).limit(500);
  }

  async getAttackPathStats(offenseId?: string, tenantId?: string): Promise<AttackPathStats> {
    return queryAttackPathStats(offenseId, tenantId);
  }


  async getAttackPath(id: string): Promise<AttackPath | undefined> {
    const [result] = await db.select().from(attackPaths).where(eq(attackPaths.id, id));
    return result;
  }


  async updateAttackPath(id: string, path: Partial<AttackPath>): Promise<AttackPath> {
    const [result] = await db.update(attackPaths).set({ ...path, updatedAt: new Date() }).where(eq(attackPaths.id, id)).returning();
    return result;
  }


  async deleteAttackPath(id: string, tenantId?: string): Promise<void> {
    const whereClause = tenantId
      ? and(eq(attackPaths.id, id), eq(attackPaths.tenantId, tenantId))
      : eq(attackPaths.id, id);
    await db.delete(attackPaths).where(whereClause);
  }


  async createAttackPathNode(node: InsertAttackPathNode): Promise<AttackPathNode> {
    const [result] = await db.insert(attackPathNodes).values(node).returning();
    return result;
  }


  async getAttackPathNodes(attackPathId: string): Promise<AttackPathNode[]> {
    // Bound the payload — the client graph (AttackPathGraph) caps what it renders,
    // so a huge path shouldn't ship megabytes of rows the UI will only truncate.
    return await db.select().from(attackPathNodes).where(eq(attackPathNodes.attackPathId, attackPathId)).limit(1000);
  }


  async updateAttackPathNode(id: string, node: Partial<AttackPathNode>): Promise<AttackPathNode> {
    const [result] = await db.update(attackPathNodes).set(node).where(eq(attackPathNodes.id, id)).returning();
    return result;
  }


  async deleteAttackPathNode(id: string): Promise<void> {
    await db.delete(attackPathNodes).where(eq(attackPathNodes.id, id));
  }


  async createAttackPathEdge(edge: InsertAttackPathEdge): Promise<AttackPathEdge> {
    const [result] = await db.insert(attackPathEdges).values(edge).returning();
    return result;
  }


  async getAttackPathEdges(attackPathId: string): Promise<AttackPathEdge[]> {
    // Bound the payload (see getAttackPathNodes) — the client graph caps rendering.
    return await db.select().from(attackPathEdges).where(eq(attackPathEdges.attackPathId, attackPathId)).limit(1000);
  }


  async deleteAttackPathEdge(id: string): Promise<void> {
    await db.delete(attackPathEdges).where(eq(attackPathEdges.id, id));
  }

  // Cost & ROI operations

  async createCostMetric(metric: InsertCostMetric): Promise<CostMetric> {
    const [result] = await db.insert(costMetrics).values(metric).returning();
    return result;
  }


  async getCostMetrics(tenantId?: string, periodType?: string): Promise<CostMetric[]> {
    if (tenantId && periodType) {
      return await db.select().from(costMetrics).where(and(eq(costMetrics.tenantId, tenantId), eq(costMetrics.periodType, periodType))).orderBy(desc(costMetrics.periodEnd)).limit(500);
    }
    if (tenantId) {
      return await db.select().from(costMetrics).where(eq(costMetrics.tenantId, tenantId)).orderBy(desc(costMetrics.periodEnd)).limit(500);
    }
    return await db.select().from(costMetrics).orderBy(desc(costMetrics.periodEnd)).limit(500);
  }


  async updateCostMetric(id: string, metric: Partial<CostMetric>): Promise<CostMetric> {
    const [result] = await db.update(costMetrics).set({ ...metric, updatedAt: new Date() }).where(eq(costMetrics.id, id)).returning();
    return result;
  }


  async getThreatValueEstimates(): Promise<ThreatValueEstimate[]> {
    return await db.select().from(threatValueEstimates);
  }


  async upsertThreatValueEstimate(estimate: InsertThreatValueEstimate): Promise<ThreatValueEstimate> {
    const [result] = await db.insert(threatValueEstimates).values(estimate).onConflictDoUpdate({
      target: threatValueEstimates.threatCategory,
      set: { ...estimate, lastUpdated: new Date() }
    }).returning();
    return result;
  }

  // Credential Monitoring operations

  async createCredentialMonitoringDomain(domain: InsertCredentialMonitoringDomain): Promise<CredentialMonitoringDomain> {
    const [result] = await db.insert(credentialMonitoringDomains).values(domain).returning();
    return result;
  }


  async getCredentialMonitoringDomains(tenantId?: string): Promise<CredentialMonitoringDomain[]> {
    if (tenantId) {
      return await db.select().from(credentialMonitoringDomains).where(eq(credentialMonitoringDomains.tenantId, tenantId)).orderBy(desc(credentialMonitoringDomains.createdAt));
    }
    return await db.select().from(credentialMonitoringDomains).orderBy(desc(credentialMonitoringDomains.createdAt));
  }


  async updateCredentialMonitoringDomain(id: string, domain: Partial<CredentialMonitoringDomain>): Promise<CredentialMonitoringDomain> {
    const [result] = await db.update(credentialMonitoringDomains).set({ ...domain, updatedAt: new Date() }).where(eq(credentialMonitoringDomains.id, id)).returning();
    return result;
  }


  async deleteCredentialMonitoringDomain(id: string, tenantId?: string): Promise<void> {
    const whereClause = tenantId
      ? and(eq(credentialMonitoringDomains.id, id), eq(credentialMonitoringDomains.tenantId, tenantId))
      : eq(credentialMonitoringDomains.id, id);
    await db.delete(credentialMonitoringDomains).where(whereClause);
  }


  async createCredentialBreach(breach: InsertCredentialBreach): Promise<CredentialBreach> {
    const [result] = await db.insert(credentialBreaches).values(breach).returning();
    return result;
  }


  async getCredentialBreaches(tenantId?: string, status?: string, limit = 1000): Promise<CredentialBreach[]> {
    if (tenantId && status) {
      return await db.select().from(credentialBreaches).where(and(eq(credentialBreaches.tenantId, tenantId), eq(credentialBreaches.status, status))).orderBy(desc(credentialBreaches.discoveredAt)).limit(limit);
    }
    if (tenantId) {
      return await db.select().from(credentialBreaches).where(eq(credentialBreaches.tenantId, tenantId)).orderBy(desc(credentialBreaches.discoveredAt)).limit(limit);
    }
    return await db.select().from(credentialBreaches).orderBy(desc(credentialBreaches.discoveredAt)).limit(limit);
  }


  async updateCredentialBreach(id: string, breach: Partial<CredentialBreach>): Promise<CredentialBreach> {
    const [result] = await db.update(credentialBreaches).set(breach).where(eq(credentialBreaches.id, id)).returning();
    return result;
  }


  async createDarkWebMention(mention: InsertDarkWebMention): Promise<DarkWebMention> {
    const [result] = await db.insert(darkWebMentions).values(mention).returning();
    return result;
  }


  async getDarkWebMentions(tenantId?: string, status?: string, limit = 1000): Promise<DarkWebMention[]> {
    if (tenantId && status) {
      return await db.select().from(darkWebMentions).where(and(eq(darkWebMentions.tenantId, tenantId), eq(darkWebMentions.status, status))).orderBy(desc(darkWebMentions.discoveredAt)).limit(limit);
    }
    if (tenantId) {
      return await db.select().from(darkWebMentions).where(eq(darkWebMentions.tenantId, tenantId)).orderBy(desc(darkWebMentions.discoveredAt)).limit(limit);
    }
    return await db.select().from(darkWebMentions).orderBy(desc(darkWebMentions.discoveredAt)).limit(limit);
  }


  async updateDarkWebMention(id: string, mention: Partial<DarkWebMention>): Promise<DarkWebMention> {
    const [result] = await db.update(darkWebMentions).set({ ...mention, updatedAt: new Date() }).where(eq(darkWebMentions.id, id)).returning();
    return result;
  }

  // UEBA operations

  async createUebaUserProfile(profile: InsertUebaUserProfile): Promise<UebaUserProfile> {
    const [result] = await db.insert(uebaUserProfiles).values(profile).returning();
    return result;
  }


  async getUebaUserProfiles(tenantId?: string, riskLevel?: string, limit = 500, offset = 0, search?: string): Promise<UebaUserProfile[]> {
    return await db.select().from(uebaUserProfiles).where(uebaProfileWhere(tenantId, riskLevel, search)).orderBy(desc(uebaUserProfiles.riskScore)).limit(limit).offset(offset);
  }
  async countUebaUserProfiles(tenantId?: string, riskLevel?: string, search?: string): Promise<number> {
    const [r] = await db.select({ n: count() }).from(uebaUserProfiles).where(uebaProfileWhere(tenantId, riskLevel, search));
    return Number(r?.n ?? 0);
  }


  async getUebaUserProfile(id: string): Promise<UebaUserProfile | undefined> {
    const [result] = await db.select().from(uebaUserProfiles).where(eq(uebaUserProfiles.id, id));
    return result;
  }


  async updateUebaUserProfile(id: string, profile: Partial<UebaUserProfile>): Promise<UebaUserProfile> {
    const [result] = await db.update(uebaUserProfiles).set({ ...profile, updatedAt: new Date() }).where(eq(uebaUserProfiles.id, id)).returning();
    return result;
  }


  async createUebaAnomaly(anomaly: InsertUebaAnomaly): Promise<UebaAnomaly> {
    const [result] = await db.insert(uebaAnomalies).values(anomaly).returning();
    return result;
  }


  async getUebaAnomalies(userProfileId?: string, tenantId?: string, status?: string | string[], limit = 500): Promise<UebaAnomaly[]> {
    // Build the WHERE from every provided predicate. The old short-circuit on
    // userProfileId dropped tenantId and status entirely, so a caller passing a
    // (known/guessed) profile id owned by another tenant received that tenant's
    // anomalies — the route relies on this layer to enforce isolation. A missing
    // tenantId still means superadmin cross-tenant (no tenant filter).
    const conds: any[] = [];
    if (userProfileId) conds.push(eq(uebaAnomalies.userProfileId, userProfileId));
    if (tenantId) conds.push(eq(uebaAnomalies.tenantId, tenantId));
    if (status) {
      // Accept a single status or a set (e.g. the "unreviewed" set new+investigating).
      conds.push(Array.isArray(status)
        ? inArray(uebaAnomalies.status, status as any[])
        : eq(uebaAnomalies.status, status as any));
    }
    const q = db.select().from(uebaAnomalies);
    return await (conds.length ? q.where(and(...conds)) : q)
      .orderBy(desc(uebaAnomalies.detectedAt))
      .limit(limit);
  }


  async updateUebaAnomaly(id: string, anomaly: Partial<UebaAnomaly>): Promise<UebaAnomaly> {
    const [result] = await db.update(uebaAnomalies).set(anomaly).where(eq(uebaAnomalies.id, id)).returning();
    return result;
  }


  async createUebaRiskRule(rule: InsertUebaRiskRule): Promise<UebaRiskRule> {
    const [result] = await db.insert(uebaRiskRules).values(rule).returning();
    return result;
  }


  async getUebaRiskRules(tenantId?: string): Promise<UebaRiskRule[]> {
    if (tenantId) {
      return await db.select().from(uebaRiskRules).where(eq(uebaRiskRules.tenantId, tenantId)).orderBy(desc(uebaRiskRules.createdAt)).limit(500);
    }
    return await db.select().from(uebaRiskRules).orderBy(desc(uebaRiskRules.createdAt)).limit(500);
  }


  async updateUebaRiskRule(id: string, rule: Partial<UebaRiskRule>): Promise<UebaRiskRule> {
    const [result] = await db.update(uebaRiskRules).set({ ...rule, updatedAt: new Date() }).where(eq(uebaRiskRules.id, id)).returning();
    return result;
  }


  async deleteUebaRiskRule(id: string): Promise<void> {
    await db.delete(uebaRiskRules).where(eq(uebaRiskRules.id, id));
  }

  // ==========================================
  // Security Hardening Implementations
  // ==========================================



  async getOriConfiguration(tenantId: string): Promise<any> {
    // MemStorage implementation - would use database in production
    return null;
  }

  async upsertOriConfiguration(tenantId: string, config: any): Promise<void> {
    // MemStorage implementation - would use database in production
    dbLog.info(`Ori.co configuration for tenant ${tenantId}:`, config);
  }

  async createOriInstance(instance: any): Promise<string> {
    const id = randomUUID();
    dbLog.info(`Created Ori.co instance ${id}:`, instance);
    return id;
  }

  async getOriInstance(instanceId: string): Promise<any> {
    // MemStorage implementation - would use database in production
    return null;
  }

  async updateOriInstance(instanceId: string, updates: any): Promise<void> {
    // MemStorage implementation - would use database in production
    dbLog.info(`Updated Ori.co instance ${instanceId}:`, updates);
  }

  async getOriInstancesByTenant(tenantId: string): Promise<any[]> {
    // MemStorage implementation - would use database in production
    return [];
  }

  async getCachedAiQuery(queryHash: string, tenantId?: string): Promise<AiQueryCache | null> {
    const conditions = [eq(aiQueryCache.queryHash, queryHash)];
    if (tenantId) {
      conditions.push(eq(aiQueryCache.tenantId, tenantId));
    }
    
    const [result] = await db
      .select()
      .from(aiQueryCache)
      .where(and(...conditions));
    
    return result || null;
  }

  async createCachedAiQuery(cache: InsertAiQueryCache): Promise<AiQueryCache> {
    const [result] = await db.insert(aiQueryCache).values(cache).returning();
    return result;
  }

  async updateCacheHit(cacheId: string): Promise<void> {
    await db
      .update(aiQueryCache)
      .set({
        hitCount: sql`${aiQueryCache.hitCount} + 1`,
        lastAccessedAt: new Date(),
      })
      .where(eq(aiQueryCache.id, cacheId));
  }

  async deleteCachedAiQuery(cacheId: string): Promise<void> {
    await db.delete(aiQueryCache).where(eq(aiQueryCache.id, cacheId));
  }

  async clearExpiredAiCache(tenantId?: string): Promise<number> {
    const conditions = [sql`${aiQueryCache.expiresAt} < NOW()`];
    if (tenantId) {
      conditions.push(eq(aiQueryCache.tenantId, tenantId));
    }

    const result = await db
      .delete(aiQueryCache)
      .where(and(...conditions));
    
    return result.rowCount || 0;
  }

  async getCacheStats(tenantId: string, days: number): Promise<{
    totalQueries: number;
    cacheHits: number;
    cacheMisses: number;
    hitRate: number;
    estimatedSavings: number;
    topQueries: Array<{
      query: string;
      hitCount: number;
      contextType: string;
      lastAccessed: Date;
    }>;
  }> {
    const since = new Date();
    since.setDate(since.getDate() - days);

    // Get cache statistics
    const cacheData = await db
      .select({
        originalQuery: aiQueryCache.originalQuery,
        hitCount: aiQueryCache.hitCount,
        contextType: aiQueryCache.contextType,
        lastAccessedAt: aiQueryCache.lastAccessedAt,
        estimatedCost: aiQueryCache.estimatedCost,
      })
      .from(aiQueryCache)
      .where(
        and(
          eq(aiQueryCache.tenantId, tenantId),
          // Window on activity, not creation: hitCount accrues over an entry's life via
          // updateCacheHit (which stamps lastAccessedAt), so filtering on createdAt
          // dropped entries created before the window even when all their hits landed
          // inside it — a "last N days" cache-stats view then showed 0 for an entry
          // heavily reused in that window.
          sql`${aiQueryCache.lastAccessedAt} >= ${since}`
        )
      );

    // Single pass — was two reduce() calls over the same cacheData array
    // (totalQueries = sum hitCount, cacheHits = sum (hitCount - 1)).
    let totalQueries = 0;
    let cacheHits = 0;
    for (const item of cacheData as any[]) {
      const h = item.hitCount || 0;
      totalQueries += h;
      cacheHits += h - 1; // Subtract 1 for initial query (was a cache miss)
    }
    const cacheMisses = cacheData.length; // Each row represents an original query (cache miss)
    const hitRate = totalQueries > 0 ? (cacheHits / totalQueries) * 100 : 0;
    
    // Calculate estimated savings (cost of cache hits that were avoided)
    const estimatedSavings = cacheData.reduce((sum: any, item: any) => {
      const cost = parseFloat(item.estimatedCost || '0');
      const savedRequests = (item.hitCount || 1) - 1;
      return sum + (cost * savedRequests);
    }, 0);

    const topQueries = cacheData
      .sort((a: any, b: any) => (b.hitCount || 0) - (a.hitCount || 0))
      .slice(0, 10)
      .map((item: any) => ({
        query: item.originalQuery.substring(0, 100), // Limit length
        hitCount: item.hitCount || 0,
        contextType: item.contextType,
        lastAccessed: new Date(item.lastAccessedAt || new Date()),
      }));

    return {
      totalQueries,
      cacheHits,
      cacheMisses,
      hitRate,
      estimatedSavings,
      topQueries,
    };
  }

  async invalidateContextCache(contextType: string, contextId: string, tenantId: string): Promise<void> {
    await db
      .delete(aiQueryCache)
      .where(
        and(
          eq(aiQueryCache.contextType, contextType as any),
          eq(aiQueryCache.contextId, contextId),
          eq(aiQueryCache.tenantId, tenantId)
        )
      );
  }

  async getBrandingConfiguration(tenantId: string): Promise<BrandingConfiguration | undefined> {
    const [result] = await db
      .select()
      .from(brandingConfigurations)
      .where(eq(brandingConfigurations.tenantId, tenantId));
    return result;
  }

  async createBrandingConfiguration(config: InsertBrandingConfiguration): Promise<BrandingConfiguration> {
    const [result] = await db
      .insert(brandingConfigurations)
      .values({ ...config, updatedAt: new Date() })
      .returning();
    return result;
  }

  async updateBrandingConfiguration(tenantId: string, config: Partial<BrandingConfiguration>): Promise<BrandingConfiguration> {
    const [result] = await db
      .update(brandingConfigurations)
      .set({ ...config, updatedAt: new Date() })
      .where(eq(brandingConfigurations.tenantId, tenantId))
      .returning();
    return result;
  }

  async createCustomTheme(theme: InsertCustomTheme): Promise<CustomTheme> {
    const [result] = await db.insert(customThemes).values(theme).returning();
    return result;
  }

  async getCustomThemes(tenantId?: string): Promise<CustomTheme[]> {
    if (tenantId) {
      return await db
        .select()
        .from(customThemes)
        .where(eq(customThemes.tenantId, tenantId))
        .orderBy(desc(customThemes.createdAt))
        .limit(100);
    }
    return await db.select().from(customThemes).orderBy(desc(customThemes.createdAt)).limit(200);
  }

  async getCustomTheme(id: string): Promise<CustomTheme | undefined> {
    const [result] = await db.select().from(customThemes).where(eq(customThemes.id, id));
    return result;
  }

  async updateCustomTheme(id: string, theme: Partial<CustomTheme>): Promise<CustomTheme> {
    const [result] = await db
      .update(customThemes)
      .set({ ...theme, updatedAt: new Date() })
      .where(eq(customThemes.id, id))
      .returning();
    return result;
  }

  async deleteCustomTheme(id: string): Promise<void> {
    await db.delete(customThemes).where(eq(customThemes.id, id));
  }

  async createDetectionRule(rule: InsertDetectionRule): Promise<DetectionRule> {
    const [result] = await db.insert(detectionRules).values(rule).returning();
    return result;
  }

  async getDetectionRules(tenantId?: string): Promise<DetectionRule[]> {
    if (tenantId) {
      return await db
        .select()
        .from(detectionRules)
        .where(eq(detectionRules.tenantId, tenantId))
        .orderBy(desc(detectionRules.createdAt))
        .limit(1000);
    }
    return await db.select().from(detectionRules).orderBy(desc(detectionRules.createdAt)).limit(2000);
  }

  async getDetectionRule(id: string): Promise<DetectionRule | undefined> {
    const [result] = await db.select().from(detectionRules).where(eq(detectionRules.id, id));
    return result;
  }

  async updateDetectionRule(id: string, rule: Partial<DetectionRule>): Promise<DetectionRule> {
    const [result] = await db
      .update(detectionRules)
      .set({ ...rule, updatedAt: new Date() })
      .where(eq(detectionRules.id, id))
      .returning();
    return result;
  }

  async deleteDetectionRule(id: string): Promise<void> {
    await db.delete(detectionRules).where(eq(detectionRules.id, id));
  }

  async createReportTemplate(template: InsertReportTemplate): Promise<ReportTemplate> {
    const [result] = await db.insert(reportTemplates).values(template).returning();
    return result;
  }

  async getReportTemplates(tenantId?: string): Promise<ReportTemplate[]> {
    if (tenantId) {
      return await db
        .select()
        .from(reportTemplates)
        .where(eq(reportTemplates.tenantId, tenantId))
        .orderBy(desc(reportTemplates.createdAt))
        .limit(200);
    }
    return await db.select().from(reportTemplates).orderBy(desc(reportTemplates.createdAt)).limit(500);
  }

  async getReportTemplate(id: string): Promise<ReportTemplate | undefined> {
    const [result] = await db.select().from(reportTemplates).where(eq(reportTemplates.id, id));
    return result;
  }

  async updateReportTemplate(id: string, template: Partial<ReportTemplate>): Promise<ReportTemplate> {
    const [result] = await db
      .update(reportTemplates)
      .set({ ...template, updatedAt: new Date() })
      .where(eq(reportTemplates.id, id))
      .returning();
    return result;
  }

  async deleteReportTemplate(id: string): Promise<void> {
    await db.delete(reportTemplates).where(eq(reportTemplates.id, id));
  }

  // Automation Playbook operations
  async createAutomationPlaybook(playbook: InsertAutomationPlaybook): Promise<AutomationPlaybook> {
    const [result] = await db.insert(automationPlaybooks).values(playbook).returning();
    return result;
  }

  async getAutomationPlaybooks(tenantId?: string): Promise<AutomationPlaybook[]> {
    if (tenantId) {
      return await db
        .select()
        .from(automationPlaybooks)
        .where(eq(automationPlaybooks.tenantId, tenantId))
        .orderBy(desc(automationPlaybooks.createdAt))
        .limit(200);
    }
    return await db.select().from(automationPlaybooks).orderBy(desc(automationPlaybooks.createdAt)).limit(500);
  }

  async getAutomationPlaybook(id: string): Promise<AutomationPlaybook | undefined> {
    const [result] = await db.select().from(automationPlaybooks).where(eq(automationPlaybooks.id, id));
    return result;
  }

  async updateAutomationPlaybook(id: string, playbook: Partial<AutomationPlaybook>): Promise<AutomationPlaybook> {
    const [result] = await db
      .update(automationPlaybooks)
      .set({ ...playbook, updatedAt: new Date() })
      .where(eq(automationPlaybooks.id, id))
      .returning();
    return result;
  }

  async deleteAutomationPlaybook(id: string): Promise<void> {
    await db.delete(automationPlaybooks).where(eq(automationPlaybooks.id, id));
  }

  async executePlaybook(playbookId: string, triggeredBy?: string, triggerEvent?: any): Promise<PlaybookExecution> {
    const [result] = await db
      .insert(playbookExecutions)
      .values({
        playbookId,
        tenantId: (await this.getAutomationPlaybook(playbookId))?.tenantId || '',
        triggeredBy: triggeredBy || null,
        triggerEvent: triggerEvent || null,
        status: 'running',
        startTime: new Date(),
      })
      .returning();
    return result;
  }

  async getPlaybookExecutions(playbookId: string, limit = 500): Promise<PlaybookExecution[]> {
    // One row per automation run — the fastest-growing table behind any GET route.
    // Newest-first cap; a busy playbook accumulates unbounded history otherwise.
    return await db
      .select()
      .from(playbookExecutions)
      .where(eq(playbookExecutions.playbookId, playbookId))
      .orderBy(desc(playbookExecutions.createdAt))
      .limit(Math.min(Math.max(limit, 1), 2000));
  }

}

export class MemStorage implements IStorage {
  private users: Map<string, User>;
  private uploadedFiles: Map<string, UploadedFile>;
  private aiInsights: Map<string, AiInsight>;
  private reports: Map<string, Report>;
  private systemMetrics: SystemMetrics | undefined;
  private aiModelStatuses: Map<string, AiModelStatus>;
  agents: Map<string, any>;
  aiModels: Map<string, any>;
  agentActivities: Map<string, any>;
  threatRules: Map<string, any> = new Map();
  agentDetectionRules: Map<string, any> = new Map();

  constructor() {
    this.users = new Map();
    this.uploadedFiles = new Map();
    this.aiInsights = new Map();
    this.reports = new Map();
    this.aiModelStatuses = new Map();
    this.agents = new Map();
    this.aiModels = new Map();
    this.agentActivities = new Map();
    
    // Initialize with default data
    this.initializeDefaultData();
  }

  private initializeDefaultData() {
    // Initialize system metrics
    this.systemMetrics = {
      id: randomUUID(),
      tenantId: null,
      threatsDetected: 47,
      logsProcessed: 1247,
      securityInsights: 342,
      criticalAlerts: 12,
      averageThreatScore: "7.8",
      recordedAt: new Date(),
    };

    // Initialize AI model statuses
    const models = [
      {
        modelName: "llm1",
        processingRate: "94.20",
        accuracy: "97.80",
        status: "active" as const,
        lastActivity: "Detected 15 advanced persistent threats in network logs with MISP correlation",
      },
      {
        modelName: "llm2", 
        processingRate: "89.70",
        accuracy: "95.20",
        status: "active" as const,
        lastActivity: "Identified 8 critical IOCs matching known malware signatures in server logs",
      },
      {
        modelName: "llm3",
        processingRate: "76.30",
        accuracy: "93.40",
        status: "processing" as const,
        lastActivity: "Analyzing firewall logs for suspicious network traffic patterns and anomalies",
      },
    ];

    models.forEach((model: any) => {
      const aiModel: any = {
        id: randomUUID(),
        modelId: model.modelName || model.modelId || randomUUID(),
        // original model data:
        ...model,
        updatedAt: new Date(),
      };
      this.aiModelStatuses.set(model.modelName, aiModel);
    });

    // No sample data — insights and reports are created by real AI analysis
    // and report generation workflows. Start empty.
  }

  async getUser(id: string): Promise<User | undefined> {
    return this.users.get(id);
  }

  async getUsersByIds(ids: string[]): Promise<User[]> {
    const set = new Set(ids);
    return Array.from(this.users.values()).filter((u: any) => set.has(u.id));
  }

  async getUserByUsername(username: string): Promise<User | undefined> {
    return Array.from(this.users.values()).find(
      (user: any) => user.username === username,
    );
  }

  async getUserByEmail(email: string): Promise<UserWithRole | undefined> {
    return Array.from(this.users.values()).find(
      (user: any) => user.email === email,
    ) as any;
  }

  async createUser(insertUser: InsertUser): Promise<User> {
    const id = randomUUID();
    const user: User = { createdAt: null, updatedAt: null, ...insertUser, id } as any;
    this.users.set(id, user);
    return user;
  }

  async createUploadedFile(file: InsertUploadedFile): Promise<UploadedFile> {
    const id = randomUUID();
    const uploadedFile: UploadedFile = {
      ...file,
      id,
      uploadedAt: new Date(),
      status: file.status || "pending",
    } as any;
    this.uploadedFiles.set(id, uploadedFile);
    return uploadedFile;
  }

  async getUploadedFiles(): Promise<UploadedFile[]> {
    return Array.from(this.uploadedFiles.values())
      .sort((a: any, b: any) => b.uploadedAt!.getTime() - a.uploadedAt!.getTime());
  }

  async updateFileStatus(id: string, status: string): Promise<UploadedFile | undefined> {
    const file = this.uploadedFiles.get(id);
    if (file) {
      file.status = status;
      this.uploadedFiles.set(id, file);
      return file;
    }
    return undefined;
  }

  async createAiInsight(insight: InsertAiInsight): Promise<AiInsight> {
    const id = randomUUID();
    const aiInsight: AiInsight = {
      ...insight,
      id,
      createdAt: null,
      threatScore: insight.threatScore || null,
      iocCount: insight.iocCount || 0,
      mispTags: insight.mispTags || [],
    } as any;
    this.aiInsights.set(id, aiInsight);
    
    // Update metrics
    if (this.systemMetrics) {
      this.systemMetrics.securityInsights += 1;
      if (insight.severity === 'critical') {
        this.systemMetrics.criticalAlerts += 1;
      }
    }
    
    return aiInsight;
  }

  async getAiInsights(): Promise<AiInsight[]> {
    return Array.from(this.aiInsights.values())
      .sort((a: any, b: any) => b.createdAt!.getTime() - a.createdAt!.getTime());
  }

  async getRecentInsights(limit: number = 10): Promise<AiInsight[]> {
    const insights = await this.getAiInsights();
    return insights.slice(0, limit);
  }

  async createReport(report: InsertReport): Promise<Report> {
    const id = randomUUID();
    const reportRecord: Report = {
      ...report,
      id,
      generatedAt: null,
      userId: report.userId || null,
      downloadUrl: report.downloadUrl || null,
    } as any;
    this.reports.set(id, reportRecord);
    return reportRecord;
  }

  async getReports(): Promise<Report[]> {
    return Array.from(this.reports.values())
      .sort((a: any, b: any) => b.generatedAt!.getTime() - a.generatedAt!.getTime());
  }

  async getRecentReports(limit: number = 10): Promise<Report[]> {
    const reports = await this.getReports();
    return reports.slice(0, limit);
  }

  async getLatestSystemMetrics(): Promise<SystemMetrics | undefined> {
    return this.systemMetrics;
  }

  async updateSystemMetrics(metrics: InsertSystemMetrics): Promise<SystemMetrics> {
    const id = this.systemMetrics?.id || randomUUID();
    this.systemMetrics = {
      ...metrics,
      id,
      tenantId: (metrics as any).tenantId ?? null,
      recordedAt: null,
    } as any;
    return this.systemMetrics!;
  }

  async getAiModelStatuses(): Promise<AiModelStatus[]> {
    return Array.from(this.aiModelStatuses.values());
  }

  async updateAiModelStatus(modelName: string, status: InsertAiModelStatus): Promise<AiModelStatus> {
    const existing = this.aiModelStatuses.get(modelName);
    const id = existing?.id || randomUUID();
    const aiModelStatus: any = {
      ...status,
      id,
      modelId: modelName,
      updatedAt: new Date(),
    };
    this.aiModelStatuses.set(modelName, aiModelStatus);
    return aiModelStatus;
  }

  // Agent Management operations (InMemoryStorage fallback — DatabaseStorage uses real DB)
  async createAgent(agent: InsertAgent): Promise<Agent> {
    // Generate secure API key
    const apiKey = `exs_${randomBytes(32).toString('hex')}`;
    const apiKeyHash = createHash('sha256').update(apiKey).digest('hex');

    const agentData = {
      ...agent,
      id: randomUUID(),
      apiKey: null,      // never persist the plaintext secret (parity with DatabaseStorage)
      apiKeyHash,
      lastSeen: null,
      lastIpAddress: null,
      certificateFingerprint: null,
      createdAt: new Date(),
      updatedAt: new Date(),
      revokedAt: null,
      revokedBy: null,
    };

    this.agents = this.agents || new Map();
    this.agents.set(agentData.id, agentData);
    // Surface the plaintext key once to the caller without storing it.
    return { ...agentData, apiKey } as any;
  }

  async getAgents(tenantId?: string): Promise<Agent[]> {
    this.agents = this.agents || new Map();
    const allAgents = Array.from(this.agents.values());
    if (tenantId) {
      return allAgents.filter(agent => agent.tenantId === tenantId);
    }
    return allAgents;
  }

  async getAgentCount(_tenantId: string, _filters?: any): Promise<number> { return 0; }
  async getAgentFleetSummary(_tenantId: string, _cutoff?: Date): Promise<{ total: number; online: number; offline: number; byVersion: Record<string, number> }> { return { total: 0, online: 0, offline: 0, byVersion: {} }; }

  async listAllAgents(): Promise<Agent[]> {
    this.agents = this.agents || new Map();
    return Array.from(this.agents.values());
  }

  // ── Fleet health policy (Wave 8b) — one row per tenant ──────────────────────
  agentHealthPolicies: Map<string, any> = new Map();

  async getAgentHealthPolicy(tenantId: string): Promise<AgentHealthPolicy | undefined> {
    return this.agentHealthPolicies.get(tenantId);
  }

  async upsertAgentHealthPolicy(tenantId: string, updates: Partial<InsertAgentHealthPolicy>): Promise<AgentHealthPolicy> {
    const now = new Date();
    const existing = this.agentHealthPolicies.get(tenantId);
    const row = {
      id: existing?.id ?? randomUUID(),
      tenantId,
      staleAfterSecs: 300,
      degradedCpuPct: 90,
      degradedRamPct: 90,
      degradedDiskPct: 90,
      autoQuarantineOnTamper: false,
      enabled: true,
      ...(existing ?? {}),
      ...updates,
      createdAt: existing?.createdAt ?? now,
      updatedAt: now,
    } as any;
    this.agentHealthPolicies.set(tenantId, row);
    return row;
  }

  // ── Alerts (in-memory) — used by the fleet-health sweep + tests ─────────────
  alertsStore: Map<string, any> = new Map();
  private alertSeq = 0;

  async createAlert(alert: InsertAlert): Promise<Alert> {
    const now = new Date();
    const row = {
      id: randomUUID(),
      alertNumber: ++this.alertSeq,
      status: "new",
      duplicateCount: 1,
      ...alert,
      createdAt: now,
      updatedAt: now,
      firstSeenAt: now,
      lastSeenAt: now,
    } as any;
    this.alertsStore.set(row.id, row);
    return row;
  }

  async getAlerts(tenantId?: string, limit: number = 200): Promise<Alert[]> {
    let rows = Array.from(this.alertsStore.values());
    if (tenantId) rows = rows.filter((a) => a.tenantId === tenantId);
    rows.sort((a, b) => (b.createdAt?.getTime?.() ?? 0) - (a.createdAt?.getTime?.() ?? 0));
    return rows.slice(0, limit);
  }

  async getAgentById(id: string): Promise<Agent | undefined> {
    this.agents = this.agents || new Map();
    return this.agents.get(id);
  }

  async rotateAgentApiKey(id: string): Promise<string | null> {
    this.agents = this.agents || new Map();
    const agent = this.agents.get(id);
    if (!agent) return null;
    const apiKey = `exs_${randomBytes(32).toString('hex')}`;
    (agent as any).apiKey = null;
    (agent as any).apiKeyHash = createHash('sha256').update(apiKey).digest('hex');
    (agent as any).updatedAt = new Date();
    this.agents.set(id, agent);
    return apiKey;
  }

  async getAgentByApiKey(apiKey: string): Promise<Agent | undefined> {
    this.agents = this.agents || new Map();
    const apiKeyHash = createHash('sha256').update(apiKey).digest('hex');
    return Array.from(this.agents.values()).find(agent => (agent as any).apiKeyHash === apiKeyHash);
  }

  async updateAgent(id: string, agent: Partial<Agent>): Promise<Agent> {
    this.agents = this.agents || new Map();
    const existing = this.agents.get(id);
    if (!existing) {
      throw new Error(`Agent ${id} not found`);
    }
    
    const updated = {
      ...existing,
      ...agent,
      updatedAt: new Date(),
    };
    
    this.agents.set(id, updated);
    return updated;
  }

  async revokeAgent(id: string, revokedBy: string): Promise<Agent> {
    const updated = await this.updateAgent(id, {
      status: 'revoked',
      revokedAt: new Date(),
      revokedBy,
    });
    return updated;
  }

  async setAgentCertPin(id: string, fingerprint: string | null, authMethod: string): Promise<Agent> {
    return await this.updateAgent(id, {
      certificateFingerprint: fingerprint,
      authMethod,
    } as any);
  }

  async deleteAgent(id: string): Promise<void> {
    this.agents = this.agents || new Map();
    this.agents.delete(id);
  }

  // ── Agent enrollment tokens ─────────────────────────────────────────────────
  agentEnrollmentTokens: Map<string, any> = new Map();

  async createAgentEnrollmentToken(input: {
    tenantId: string;
    name: string;
    description?: string | null;
    defaultGroupId?: string | null;
    expiresInDays: number;
    maxUses?: number | null;
    createdBy?: string | null;
  }): Promise<{ token: AgentEnrollmentToken; plaintext: string }> {
    const plaintext = `exse_${randomBytes(32).toString('hex')}`;
    const tokenHash = createHash('sha256').update(plaintext).digest('hex');
    const now = new Date();
    const token: any = {
      id: randomUUID(),
      tenantId: input.tenantId,
      name: input.name,
      description: input.description ?? null,
      tokenHash,
      tokenPrefix: plaintext.slice(0, 8),
      defaultGroupId: input.defaultGroupId ?? null,
      maxUses: input.maxUses ?? null,
      useCount: 0,
      expiresAt: new Date(Date.now() + input.expiresInDays * 86400_000),
      lastUsedAt: null,
      revokedAt: null,
      revokedBy: null,
      createdBy: input.createdBy ?? null,
      createdAt: now,
      updatedAt: now,
    };
    this.agentEnrollmentTokens.set(token.id, token);
    return { token: token as AgentEnrollmentToken, plaintext };
  }

  async getAgentEnrollmentTokens(tenantId: string): Promise<AgentEnrollmentToken[]> {
    return Array.from(this.agentEnrollmentTokens.values())
      .filter((t) => t.tenantId === tenantId)
      .sort((a, b) => new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime());
  }

  async revokeAgentEnrollmentToken(id: string, revokedBy: string | null): Promise<AgentEnrollmentToken | undefined> {
    const token = this.agentEnrollmentTokens.get(id);
    if (!token) return undefined;
    token.revokedAt = new Date();
    token.revokedBy = revokedBy ?? null;
    token.updatedAt = new Date();
    return token as AgentEnrollmentToken;
  }

  async consumeAgentEnrollmentToken(plaintext: string): Promise<AgentEnrollmentToken | null> {
    if (!plaintext || plaintext.trim().length === 0) return null;
    const tokenHash = createHash('sha256').update(plaintext.trim()).digest('hex');
    const token = Array.from(this.agentEnrollmentTokens.values()).find((t) => t.tokenHash === tokenHash);
    if (!token) return null;
    // Same bounds as the SQL WHERE clause, in the same order, so the in-memory
    // store cannot accept an enrolment the database would have rejected.
    if (token.revokedAt) return null;
    if (new Date(token.expiresAt).getTime() <= Date.now()) return null;
    if (token.maxUses != null && token.useCount >= token.maxUses) return null;
    token.useCount += 1;
    token.lastUsedAt = new Date();
    token.updatedAt = new Date();
    return token as AgentEnrollmentToken;
  }

  // ── Agent groups ────────────────────────────────────────────────────────────
  agentGroups: Map<string, any> = new Map();

  async getAgentGroups(tenantId: string): Promise<AgentGroup[]> {
    return Array.from(this.agentGroups.values())
      .filter((g) => g.tenantId === tenantId)
      .sort((a: any, b: any) => (b.createdAt?.getTime?.() ?? 0) - (a.createdAt?.getTime?.() ?? 0));
  }

  async getAgentGroupById(id: string): Promise<AgentGroup | undefined> {
    return this.agentGroups.get(id);
  }

  async createAgentGroup(group: InsertAgentGroup): Promise<AgentGroup> {
    const now = new Date();
    const row = {
      id: randomUUID(),
      description: null,
      config: {},
      createdBy: null,
      ...group,
      configUpdatedAt: now,
      createdAt: now,
      updatedAt: now,
    } as any;
    this.agentGroups.set(row.id, row);
    return row;
  }

  async updateAgentGroup(id: string, updates: Partial<AgentGroup>): Promise<AgentGroup> {
    const existing = this.agentGroups.get(id);
    if (!existing) throw new Error(`Agent group ${id} not found`);
    const updated = { ...existing, ...updates, updatedAt: new Date() } as any;
    this.agentGroups.set(id, updated);
    return updated;
  }

  async deleteAgentGroup(id: string, tenantId?: string): Promise<void> {
    const existing = this.agentGroups.get(id);
    if (!existing || (tenantId && existing.tenantId !== tenantId)) return;
    // Unassign members (never delete agents).
    this.agents = this.agents || new Map();
    for (const [aid, agent] of this.agents) {
      if ((agent as any).groupId === id) {
        this.agents.set(aid, { ...agent, groupId: null, updatedAt: new Date() });
      }
    }
    this.agentGroups.delete(id);
  }

  async getAgentGroupMemberCounts(tenantId: string): Promise<Record<string, number>> {
    this.agents = this.agents || new Map();
    const counts: Record<string, number> = {};
    for (const agent of this.agents.values()) {
      if ((agent as any).tenantId === tenantId && (agent as any).groupId) {
        const gid = (agent as any).groupId;
        counts[gid] = (counts[gid] ?? 0) + 1;
      }
    }
    return counts;
  }

  async assignAgentToGroup(agentId: string, groupId: string | null): Promise<Agent> {
    this.agents = this.agents || new Map();
    const existing = this.agents.get(agentId);
    if (!existing) throw new Error(`Agent ${agentId} not found`);
    const updated = { ...existing, groupId, updatedAt: new Date() };
    this.agents.set(agentId, updated);
    return updated as any;
  }

  // Endpoint threat-scan rules
  async getThreatRules(tenantId?: string, enabledOnly = false): Promise<ThreatRule[]> {
    this.threatRules = this.threatRules || new Map();
    let rows = Array.from(this.threatRules.values());
    if (tenantId) rows = rows.filter((r) => r.tenantId === tenantId);
    if (enabledOnly) rows = rows.filter((r) => r.enabled !== false);
    return rows.sort((a: any, b: any) => (b.createdAt?.getTime?.() ?? 0) - (a.createdAt?.getTime?.() ?? 0));
  }

  async getThreatRuleById(id: string): Promise<ThreatRule | undefined> {
    this.threatRules = this.threatRules || new Map();
    return this.threatRules.get(id);
  }

  async createThreatRule(rule: InsertThreatRule): Promise<ThreatRule> {
    this.threatRules = this.threatRules || new Map();
    const now = new Date();
    const row = {
      id: randomUUID(),
      severity: "high",
      enabled: true,
      source: null,
      createdBy: null,
      ...rule,
      createdAt: now,
      updatedAt: now,
    } as any;
    this.threatRules.set(row.id, row);
    return row;
  }

  async updateThreatRule(id: string, updates: Partial<ThreatRule>): Promise<ThreatRule> {
    this.threatRules = this.threatRules || new Map();
    const existing = this.threatRules.get(id);
    if (!existing) throw new Error(`Threat rule ${id} not found`);
    const updated = { ...existing, ...updates, updatedAt: new Date() } as any;
    this.threatRules.set(id, updated);
    return updated;
  }

  async deleteThreatRule(id: string, tenantId?: string): Promise<void> {
    this.threatRules = this.threatRules || new Map();
    const existing = this.threatRules.get(id);
    if (existing && (!tenantId || existing.tenantId === tenantId)) this.threatRules.delete(id);
  }

  // ── Edge log-pipeline rules ─────────────────────────────────────────────────
  logPipelineRules: Map<string, any> = new Map();

  async getLogPipelineRules(tenantId?: string, enabledOnly = false): Promise<LogPipelineRule[]> {
    this.logPipelineRules = this.logPipelineRules || new Map();
    let rows = Array.from(this.logPipelineRules.values());
    if (tenantId) rows = rows.filter((r) => r.tenantId === tenantId);
    if (enabledOnly) rows = rows.filter((r) => r.enabled !== false);
    // Ascending priority = agent apply order; id breaks ties stably.
    return rows.sort((a: any, b: any) =>
      (a.priority ?? 100) - (b.priority ?? 100) || String(a.id).localeCompare(String(b.id)));
  }

  async getLogPipelineRuleById(id: string): Promise<LogPipelineRule | undefined> {
    this.logPipelineRules = this.logPipelineRules || new Map();
    return this.logPipelineRules.get(id);
  }

  async createLogPipelineRule(rule: InsertLogPipelineRule): Promise<LogPipelineRule> {
    this.logPipelineRules = this.logPipelineRules || new Map();
    const now = new Date();
    const row = {
      id: randomUUID(),
      enabled: true,
      priority: 100,
      source: null,
      createdBy: null,
      ...rule,
      createdAt: now,
      updatedAt: now,
    } as any;
    this.logPipelineRules.set(row.id, row);
    return row;
  }

  async updateLogPipelineRule(id: string, updates: Partial<LogPipelineRule>): Promise<LogPipelineRule> {
    this.logPipelineRules = this.logPipelineRules || new Map();
    const existing = this.logPipelineRules.get(id);
    if (!existing) throw new Error(`Log pipeline rule ${id} not found`);
    const updated = { ...existing, ...updates, updatedAt: new Date() } as any;
    this.logPipelineRules.set(id, updated);
    return updated;
  }

  async deleteLogPipelineRule(id: string, tenantId?: string): Promise<void> {
    this.logPipelineRules = this.logPipelineRules || new Map();
    const existing = this.logPipelineRules.get(id);
    if (existing && (!tenantId || existing.tenantId === tenantId)) this.logPipelineRules.delete(id);
  }

  async getAgentDetectionRules(tenantId?: string, enabledOnly = false): Promise<AgentDetectionRule[]> {
    this.agentDetectionRules = this.agentDetectionRules || new Map();
    let rows = Array.from(this.agentDetectionRules.values());
    if (tenantId) rows = rows.filter((r) => r.tenantId === tenantId);
    if (enabledOnly) rows = rows.filter((r) => r.enabled !== false);
    return rows.sort((a: any, b: any) => (b.createdAt?.getTime?.() ?? 0) - (a.createdAt?.getTime?.() ?? 0));
  }

  async getAgentDetectionRuleById(id: string): Promise<AgentDetectionRule | undefined> {
    this.agentDetectionRules = this.agentDetectionRules || new Map();
    return this.agentDetectionRules.get(id);
  }

  async createAgentDetectionRule(rule: InsertAgentDetectionRule): Promise<AgentDetectionRule> {
    this.agentDetectionRules = this.agentDetectionRules || new Map();
    const now = new Date();
    const row = {
      id: randomUUID(),
      severity: "high",
      enabled: true,
      mitre: null,
      source: null,
      createdBy: null,
      ...rule,
      createdAt: now,
      updatedAt: now,
    } as any;
    this.agentDetectionRules.set(row.id, row);
    return row;
  }

  async updateAgentDetectionRule(id: string, updates: Partial<AgentDetectionRule>): Promise<AgentDetectionRule> {
    this.agentDetectionRules = this.agentDetectionRules || new Map();
    const existing = this.agentDetectionRules.get(id);
    if (!existing) throw new Error(`Agent detection rule ${id} not found`);
    const updated = { ...existing, ...updates, updatedAt: new Date() } as any;
    this.agentDetectionRules.set(id, updated);
    return updated;
  }

  async deleteAgentDetectionRule(id: string, tenantId?: string): Promise<void> {
    this.agentDetectionRules = this.agentDetectionRules || new Map();
    const existing = this.agentDetectionRules.get(id);
    if (existing && (!tenantId || existing.tenantId === tenantId)) this.agentDetectionRules.delete(id);
  }

  // Agent Activity operations
  async recordAgentActivity(activity: InsertAgentActivity): Promise<AgentActivity> {
    this.agentActivities = this.agentActivities || new Map();
    const activityRecord: AgentActivity = {
      ...activity,
      id: randomUUID(),
      timestamp: null,
    } as any;
    this.agentActivities.set(activityRecord.id, activityRecord);
    return activityRecord;
  }

  async getAgentActivity(agentId: string, limit: number = 100): Promise<AgentActivity[]> {
    this.agentActivities = this.agentActivities || new Map();
    return Array.from(this.agentActivities.values())
      .filter(activity => activity.agentId === agentId)
      .sort((a: any, b: any) => b.timestamp.getTime() - a.timestamp.getTime())
      .slice(0, limit);
  }

  // ── Active Response (server-commanded agent actions) ────────────────────
  private agentActionsMap?: Map<string, AgentAction>;
  private actionExpired(a: AgentAction): boolean {
    const created = a.createdAt ? new Date(a.createdAt).getTime() : Date.now();
    return (Date.now() - created) / 1000 >= (a.ttlSecs ?? 900);
  }

  async createAgentAction(action: InsertAgentAction): Promise<AgentAction> {
    this.agentActionsMap = this.agentActionsMap || new Map();
    const record: AgentAction = {
      ...(action as any),
      id: randomUUID(),
      status: (action as any).status ?? "pending",
      result: (action as any).result ?? null,
      ttlSecs: (action as any).ttlSecs ?? 900,
      signature: (action as any).signature ?? null,
      createdAt: (action as any).createdAt ?? new Date(),
      sentAt: null,
      completedAt: null,
    } as any;
    this.agentActionsMap.set(record.id, record);
    return record;
  }

  agentArtifactRows: Map<string, any> = new Map();

  async createAgentArtifact(a: any): Promise<any> {
    const row = { id: `art-${this.agentArtifactRows.size + 1}`, createdAt: new Date(), status: "stored", ...a };
    this.agentArtifactRows.set(row.id, row);
    return row;
  }

  async getAgentArtifactById(id: string): Promise<any> { return this.agentArtifactRows.get(id); }

  async getAgentArtifacts(tenantId: string, filters: { agentId?: string; limit?: number } = {}): Promise<any[]> {
    return [...this.agentArtifactRows.values()]
      .filter((r) => r.tenantId === tenantId && (!filters.agentId || r.agentId === filters.agentId))
      .slice(0, filters.limit ?? 200);
  }

  async updateAgentArtifactStatus(id: string, status: string): Promise<any> {
    const row = this.agentArtifactRows.get(id);
    if (row) row.status = status;
    return row;
  }

  async getAgentActionById(id: string): Promise<AgentAction | undefined> {
    this.agentActionsMap = this.agentActionsMap || new Map();
    return this.agentActionsMap.get(id);
  }

  async countRecentAgentActions(tenantId: string, actionTypes: string[], windowMinutes: number): Promise<number> {
    this.agentActionsMap = this.agentActionsMap || new Map();
    if (!actionTypes.length) return 0;
    const since = Date.now() - windowMinutes * 60_000;
    const types = new Set(actionTypes);
    return Array.from(this.agentActionsMap.values())
      .filter(a => a.tenantId === tenantId
        && types.has(a.actionType as any)
        && new Date(a.createdAt as any).getTime() >= since).length;
  }

  async getPendingAgentActions(agentId: string): Promise<AgentAction[]> {
    this.agentActionsMap = this.agentActionsMap || new Map();
    return Array.from(this.agentActionsMap.values())
      .filter(a => a.agentId === agentId
        && (a.status === "pending" || a.status === "sent")
        && !this.actionExpired(a))
      .sort((a, b) => new Date(a.createdAt as any).getTime() - new Date(b.createdAt as any).getTime());
  }

  async getAgentActions(tenantId: string, filters: { agentId?: string; status?: string; limit?: number } = {}): Promise<AgentAction[]> {
    this.agentActionsMap = this.agentActionsMap || new Map();
    return Array.from(this.agentActionsMap.values())
      .filter(a => a.tenantId === tenantId
        && (!filters.agentId || a.agentId === filters.agentId)
        && (!filters.status || a.status === filters.status))
      .sort((a, b) => new Date(b.createdAt as any).getTime() - new Date(a.createdAt as any).getTime())
      .slice(0, Math.min(filters.limit ?? 200, 1000));
  }

  async markAgentActionsSent(ids: string[]): Promise<void> {
    this.agentActionsMap = this.agentActionsMap || new Map();
    const now = new Date();
    for (const id of ids) {
      const a = this.agentActionsMap.get(id);
      if (a && (a as any).status === "pending") { (a as any).status = "sent"; (a as any).sentAt = now; }
    }
  }

  async updateAgentActionStatus(id: string, status: string, result?: any): Promise<AgentAction> {
    this.agentActionsMap = this.agentActionsMap || new Map();
    const existing = this.agentActionsMap.get(id);
    if (!existing) throw new Error(`Agent action ${id} not found`);
    // Same state-machine guard as the DB path: a terminal transition can't
    // overwrite an already-terminal/expired action (replay / status-downgrade).
    const isTerminal = status === "completed" || status === "failed";
    if (isTerminal && !["pending", "sent", "acknowledged"].includes((existing as any).status)) {
      return existing;
    }
    const updated: AgentAction = {
      ...existing,
      status: status as any,
      ...(result !== undefined ? { result } : {}),
      ...(status === "sent" ? { sentAt: new Date() } : {}),
      ...(status === "completed" || status === "failed" ? { completedAt: new Date() } : {}),
    } as any;
    this.agentActionsMap.set(id, updated);
    return updated;
  }

  async expireStaleAgentActions(): Promise<ExpiredAgentAction[]> {
    this.agentActionsMap = this.agentActionsMap || new Map();
    const expired: ExpiredAgentAction[] = [];
    for (const a of this.agentActionsMap.values()) {
      if ((a.status === "pending" || a.status === "sent") && this.actionExpired(a)) {
        this.agentActionsMap.set(a.id, { ...a, status: "expired" } as any);
        expired.push({
          id: a.id,
          agentId: (a as any).agentId,
          tenantId: (a as any).tenantId,
          actionType: (a as any).actionType,
          status: "expired",
        });
      }
    }
    return expired;
  }

  // ── Staged rollout for fleet updates ───────────────────────────────────
  private agentRolloutsMap?: Map<string, AgentUpgradeRollout>;
  private agentRolloutMembersMap?: Map<string, AgentUpgradeRolloutMember>;

  async createAgentRollout(
    rollout: InsertAgentUpgradeRollout,
    members: Omit<InsertAgentUpgradeRolloutMember, "rolloutId">[],
  ): Promise<AgentUpgradeRollout> {
    this.agentRolloutsMap = this.agentRolloutsMap || new Map();
    this.agentRolloutMembersMap = this.agentRolloutMembersMap || new Map();
    const now = new Date();
    const row = {
      id: randomUUID(), createdAt: now, updatedAt: now, completedAt: null,
      ...(rollout as any),
    } as AgentUpgradeRollout;
    this.agentRolloutsMap.set(row.id, row);
    for (const m of members) {
      const mem = { id: randomUUID(), ...(m as any), rolloutId: row.id } as AgentUpgradeRolloutMember;
      this.agentRolloutMembersMap.set(mem.id, mem);
    }
    return row;
  }

  async getAgentRolloutById(id: string): Promise<AgentUpgradeRollout | undefined> {
    return this.agentRolloutsMap?.get(id);
  }

  async getAgentRollouts(tenantId: string, filters: { limit?: number } = {}): Promise<AgentUpgradeRollout[]> {
    const all = Array.from(this.agentRolloutsMap?.values() ?? []).filter((r) => (r as any).tenantId === tenantId);
    all.sort((a, b) => new Date(b.createdAt as any).getTime() - new Date(a.createdAt as any).getTime());
    return all.slice(0, Math.min(filters.limit ?? 50, 200));
  }

  async getAgentRolloutMembers(rolloutId: string): Promise<AgentUpgradeRolloutMember[]> {
    return Array.from(this.agentRolloutMembersMap?.values() ?? [])
      .filter((m) => m.rolloutId === rolloutId)
      .sort((a, b) => a.wave - b.wave);
  }

  async listActiveAgentRollouts(): Promise<AgentUpgradeRollout[]> {
    return Array.from(this.agentRolloutsMap?.values() ?? []).filter((r) => r.status === "in_progress");
  }

  async updateAgentRollout(id: string, patch: Record<string, unknown>): Promise<AgentUpgradeRollout | undefined> {
    const existing = this.agentRolloutsMap?.get(id);
    if (!existing) return undefined;
    const updated = { ...existing, ...(patch as any), updatedAt: new Date() } as AgentUpgradeRollout;
    this.agentRolloutsMap!.set(id, updated);
    return updated;
  }

  async updateAgentRolloutMember(id: string, patch: Record<string, unknown>): Promise<AgentUpgradeRolloutMember | undefined> {
    const existing = this.agentRolloutMembersMap?.get(id);
    if (!existing) return undefined;
    const updated = { ...existing, ...(patch as any) } as AgentUpgradeRolloutMember;
    this.agentRolloutMembersMap!.set(id, updated);
    return updated;
  }

  async cancelPendingAgentActions(actionIds: string[]): Promise<number> {
    this.agentActionsMap = this.agentActionsMap || new Map();
    let n = 0;
    for (const id of actionIds) {
      const a = this.agentActionsMap.get(id);
      if (!a || (a.status !== "pending" && a.status !== "sent")) continue;
      this.agentActionsMap.set(id, { ...a, status: "expired" } as any);
      n++;
    }
    return n;
  }

  // ── Live Query (on-demand READ-ONLY endpoint interrogation) ─────────────
  private agentQueriesMap?: Map<string, AgentQuery>;
  private queryExpired(q: AgentQuery): boolean {
    const created = q.createdAt ? new Date(q.createdAt).getTime() : Date.now();
    return (Date.now() - created) / 1000 >= (q.ttlSecs ?? 300);
  }

  async createAgentQuery(query: InsertAgentQuery): Promise<AgentQuery> {
    this.agentQueriesMap = this.agentQueriesMap || new Map();
    const record: AgentQuery = {
      ...(query as any),
      id: randomUUID(),
      status: (query as any).status ?? "pending",
      result: (query as any).result ?? null,
      rowCount: (query as any).rowCount ?? null,
      ttlSecs: (query as any).ttlSecs ?? 300,
      signature: (query as any).signature ?? null,
      createdAt: (query as any).createdAt ?? new Date(),
      sentAt: null,
      completedAt: null,
    } as any;
    this.agentQueriesMap.set(record.id, record);
    return record;
  }

  async createAgentQueries(queries: InsertAgentQuery[]): Promise<AgentQuery[]> {
    const out: AgentQuery[] = [];
    for (const q of queries) out.push(await this.createAgentQuery(q));
    return out;
  }

  async bumpAgentsConfig(tenantId: string, agentIds: string[]): Promise<void> {
    this.agents = this.agents || new Map();
    const now = new Date();
    for (const id of agentIds) {
      const a = this.agents.get(id);
      if (a && (a as any).tenantId === tenantId) { (a as any).configUpdatedAt = now; (a as any).updatedAt = now; }
    }
  }

  async getAgentQueryById(id: string): Promise<AgentQuery | undefined> {
    this.agentQueriesMap = this.agentQueriesMap || new Map();
    return this.agentQueriesMap.get(id);
  }

  async getPendingAgentQueries(agentId: string): Promise<AgentQuery[]> {
    this.agentQueriesMap = this.agentQueriesMap || new Map();
    return Array.from(this.agentQueriesMap.values())
      .filter(q => q.agentId === agentId
        && (q.status === "pending" || q.status === "sent")
        && !this.queryExpired(q))
      .sort((a, b) => new Date(a.createdAt as any).getTime() - new Date(b.createdAt as any).getTime());
  }

  async getAgentQueries(tenantId: string, filters: { agentId?: string; status?: string; queryBatchId?: string; limit?: number } = {}): Promise<AgentQuery[]> {
    this.agentQueriesMap = this.agentQueriesMap || new Map();
    return Array.from(this.agentQueriesMap.values())
      .filter(q => q.tenantId === tenantId
        && (!filters.agentId || q.agentId === filters.agentId)
        && (!filters.status || q.status === filters.status)
        && (!filters.queryBatchId || (q as any).queryBatchId === filters.queryBatchId))
      .sort((a, b) => new Date(b.createdAt as any).getTime() - new Date(a.createdAt as any).getTime())
      .slice(0, Math.min(filters.limit ?? 200, 2000));
  }

  async getAgentQueryStatusesByBatch(tenantId: string, batchIds: string[]): Promise<Array<{ queryBatchId: string | null; status: string; rowCount: number | null }>> {
    this.agentQueriesMap = this.agentQueriesMap || new Map();
    const ids = new Set(batchIds);
    return Array.from(this.agentQueriesMap.values())
      .filter((q: any) => q.tenantId === tenantId && ids.has(q.queryBatchId))
      .map((q: any) => ({ queryBatchId: q.queryBatchId ?? null, status: q.status, rowCount: q.rowCount ?? null }));
  }

  // ── Fleet-wide live query broadcast (batch of per-agent queries) ─────────
  private agentQueryBatchesMap?: Map<string, AgentQueryBatch>;

  async createAgentQueryBatch(batch: InsertAgentQueryBatch): Promise<AgentQueryBatch> {
    this.agentQueryBatchesMap = this.agentQueryBatchesMap || new Map();
    const record: AgentQueryBatch = {
      ...(batch as any),
      id: randomUUID(),
      params: (batch as any).params ?? {},
      targetSpec: (batch as any).targetSpec ?? {},
      totalTargets: (batch as any).totalTargets ?? 0,
      status: (batch as any).status ?? "pending",
      createdAt: (batch as any).createdAt ?? new Date(),
      completedAt: null,
    } as any;
    this.agentQueryBatchesMap.set(record.id, record);
    return record;
  }

  async getAgentQueryBatchById(id: string): Promise<AgentQueryBatch | undefined> {
    this.agentQueryBatchesMap = this.agentQueryBatchesMap || new Map();
    return this.agentQueryBatchesMap.get(id);
  }

  async getAgentQueryBatches(tenantId: string, filters: { limit?: number } = {}): Promise<AgentQueryBatch[]> {
    this.agentQueryBatchesMap = this.agentQueryBatchesMap || new Map();
    return Array.from(this.agentQueryBatchesMap.values())
      .filter(b => b.tenantId === tenantId)
      .sort((a, b) => new Date(b.createdAt as any).getTime() - new Date(a.createdAt as any).getTime())
      .slice(0, Math.min(filters.limit ?? 100, 500));
  }

  async markAgentQueriesSent(ids: string[]): Promise<void> {
    this.agentQueriesMap = this.agentQueriesMap || new Map();
    const now = new Date();
    for (const id of ids) {
      const q = this.agentQueriesMap.get(id);
      if (q && (q as any).status === "pending") { (q as any).status = "sent"; (q as any).sentAt = now; }
    }
  }

  async updateAgentQueryStatus(id: string, status: string, result?: any, rowCount?: number): Promise<AgentQuery> {
    this.agentQueriesMap = this.agentQueriesMap || new Map();
    const existing = this.agentQueriesMap.get(id);
    if (!existing) throw new Error(`Agent query ${id} not found`);
    const updated: AgentQuery = {
      ...existing,
      status: status as any,
      ...(result !== undefined ? { result } : {}),
      ...(rowCount !== undefined ? { rowCount } : {}),
      ...(status === "sent" ? { sentAt: new Date() } : {}),
      ...(status === "completed" || status === "failed" ? { completedAt: new Date() } : {}),
    } as any;
    this.agentQueriesMap.set(id, updated);
    return updated;
  }

  async expireStaleAgentQueries(): Promise<number> {
    this.agentQueriesMap = this.agentQueriesMap || new Map();
    let n = 0;
    for (const q of this.agentQueriesMap.values()) {
      if ((q.status === "pending" || q.status === "sent") && this.queryExpired(q)) {
        this.agentQueriesMap.set(q.id, { ...q, status: "expired" } as any);
        n++;
      }
    }
    return n;
  }

  async updateAgentLastSeen(agentId: string, ipAddress?: string): Promise<void> {
    const updateData: any = {
      lastSeen: new Date(),
    };
    
    if (ipAddress) {
      updateData.lastIpAddress = ipAddress;
    }

    await this.updateAgent(agentId, updateData);
  }

  // AI Model operations
  async createAiModel(model: InsertAiModel): Promise<AiModel> {
    this.aiModels = this.aiModels || new Map();
    const aiModel: AiModel = {
      ...model,
      id: randomUUID(),
      createdAt: new Date(),
      updatedAt: new Date(),
      tenantId: (model as any).tenantId ?? null,
      description: (model as any).description ?? null,
      artifactStoragePath: (model as any).artifactStoragePath ?? null,
    } as any;
    this.aiModels.set(aiModel.id, aiModel);
    return aiModel;
  }

  async getAiModels(tenantId?: string): Promise<AiModel[]> {
    this.aiModels = this.aiModels || new Map();
    const allModels = Array.from(this.aiModels.values());
    if (tenantId) {
      // Tenant-owned OR platform-wide (tenantId === null) — see the DB
      // implementation in DatabaseStorage.getAiModels for the rationale.
      return allModels
        .filter(model => model.tenantId === tenantId || model.tenantId == null)
        .sort(byAiModelPriority);
    }
    // Same ordering as the DB implementation — the two must agree, or a behaviour
    // that holds in tests silently differs in production.
    return [...allModels].sort(byAiModelPriority);
  }

  async getAiModel(id: string): Promise<AiModel | undefined> {
    this.aiModels = this.aiModels || new Map();
    return this.aiModels.get(id);
  }

  async updateAiModel(id: string, model: Partial<AiModel>): Promise<AiModel> {
    this.aiModels = this.aiModels || new Map();
    const existing = this.aiModels.get(id);
    if (!existing) {
      throw new Error(`AI Model ${id} not found`);
    }
    
    const updated = {
      ...existing,
      ...model,
      updatedAt: new Date(),
    };
    
    this.aiModels.set(id, updated);
    return updated;
  }

  async deleteAiModel(id: string): Promise<void> {
    this.aiModels = this.aiModels || new Map();
    this.aiModels.delete(id);
  }

  // AI Task Assignment operations (MemStorage implementation)
  private aiTaskAssignmentsMap: Map<string, AiTaskAssignment> = new Map();

  async createAiTaskAssignment(assignment: InsertAiTaskAssignment): Promise<AiTaskAssignment> {
    const id = randomUUID();
    const newAssignment: AiTaskAssignment = {
      ...assignment,
      id,
      priority: assignment.priority ?? 1,
      isEnabled: assignment.isEnabled ?? true,
      maxTokens: assignment.maxTokens ?? 2000,
      temperature: assignment.temperature ?? 0.1,
      minThreatScore: assignment.minThreatScore ?? null,
      maxThreatScore: assignment.maxThreatScore ?? null,
      createdAt: new Date(),
      updatedAt: new Date(),
    };
    this.aiTaskAssignmentsMap.set(id, newAssignment);
    return newAssignment;
  }

  async getAiTaskAssignments(tenantId: string, taskType?: string): Promise<AiTaskAssignment[]> {
    // Deliberately does NOT filter isEnabled — the admin list/by-id routes share
    // this method and must still see a disabled assignment so it can be re-enabled.
    // The inference path (aiModelProvider.getClientForTask) does the filtering.
    // This previously diverged from DatabaseStorage, which is exactly why the
    // "disabled assignment still routes" bug was invisible to the unit tests.
    const assignments = Array.from(this.aiTaskAssignmentsMap.values());
    return assignments.filter(a => {
      if (a.tenantId !== tenantId) return false;
      if (taskType && a.taskType !== taskType) return false;
      return true;
    });
  }

  async getAiTaskAssignment(id: string): Promise<AiTaskAssignment | undefined> {
    return this.aiTaskAssignmentsMap.get(id);
  }

  async updateAiTaskAssignment(id: string, assignment: Partial<AiTaskAssignment>): Promise<AiTaskAssignment> {
    const existing = this.aiTaskAssignmentsMap.get(id);
    if (!existing) {
      throw new Error(`AI Task Assignment ${id} not found`);
    }
    const updated: AiTaskAssignment = {
      ...existing,
      ...assignment,
      id,
      updatedAt: new Date(),
    };
    this.aiTaskAssignmentsMap.set(id, updated);
    return updated;
  }

  async deleteAiTaskAssignment(id: string): Promise<void> {
    this.aiTaskAssignmentsMap.delete(id);
  }

  // Ori.co GPU hosting operations (MemStorage implementation)
  async getOriConfiguration(tenantId: string): Promise<any> {
    // MemStorage implementation - would use database in production
    return null;
  }

  async upsertOriConfiguration(tenantId: string, config: any): Promise<void> {
    // MemStorage implementation - would use database in production
    dbLog.info(`Ori.co configuration for tenant ${tenantId}:`, config);
  }

  async createOriInstance(instance: any): Promise<string> {
    const id = randomUUID();
    dbLog.info(`Created Ori.co instance ${id}:`, instance);
    return id;
  }

  async getOriInstance(instanceId: string): Promise<any> {
    // MemStorage implementation - would use database in production
    return null;
  }

  async updateOriInstance(instanceId: string, updates: any): Promise<void> {
    // MemStorage implementation - would use database in production
    dbLog.info(`Updated Ori.co instance ${instanceId}:`, updates);
  }

  async getOriInstancesByTenant(tenantId: string): Promise<any[]> {
    // MemStorage implementation - would use database in production
    return [];
  }

  // AI Query Cache operations
  async getCachedAiQuery(queryHash: string, tenantId?: string): Promise<AiQueryCache | null> {
    const conditions = [eq(aiQueryCache.queryHash, queryHash)];
    if (tenantId) {
      conditions.push(eq(aiQueryCache.tenantId, tenantId));
    }
    
    const [result] = await db
      .select()
      .from(aiQueryCache)
      .where(and(...conditions));
    
    return result || null;
  }

  async createCachedAiQuery(cache: InsertAiQueryCache): Promise<AiQueryCache> {
    const [result] = await db.insert(aiQueryCache).values(cache).returning();
    return result;
  }

  async updateCacheHit(cacheId: string): Promise<void> {
    await db
      .update(aiQueryCache)
      .set({
        hitCount: sql`${aiQueryCache.hitCount} + 1`,
        lastAccessedAt: new Date(),
      })
      .where(eq(aiQueryCache.id, cacheId));
  }

  async deleteCachedAiQuery(cacheId: string): Promise<void> {
    await db.delete(aiQueryCache).where(eq(aiQueryCache.id, cacheId));
  }

  async clearExpiredAiCache(tenantId?: string): Promise<number> {
    const conditions = [sql`${aiQueryCache.expiresAt} < NOW()`];
    if (tenantId) {
      conditions.push(eq(aiQueryCache.tenantId, tenantId));
    }

    const result = await db
      .delete(aiQueryCache)
      .where(and(...conditions));
    
    return result.rowCount || 0;
  }

  async getCacheStats(tenantId: string, days: number): Promise<{
    totalQueries: number;
    cacheHits: number;
    cacheMisses: number;
    hitRate: number;
    estimatedSavings: number;
    topQueries: Array<{
      query: string;
      hitCount: number;
      contextType: string;
      lastAccessed: Date;
    }>;
  }> {
    const since = new Date();
    since.setDate(since.getDate() - days);

    // Get cache statistics
    const cacheData = await db
      .select({
        originalQuery: aiQueryCache.originalQuery,
        hitCount: aiQueryCache.hitCount,
        contextType: aiQueryCache.contextType,
        lastAccessedAt: aiQueryCache.lastAccessedAt,
        estimatedCost: aiQueryCache.estimatedCost,
      })
      .from(aiQueryCache)
      .where(
        and(
          eq(aiQueryCache.tenantId, tenantId),
          // Window on activity, not creation: hitCount accrues over an entry's life via
          // updateCacheHit (which stamps lastAccessedAt), so filtering on createdAt
          // dropped entries created before the window even when all their hits landed
          // inside it — a "last N days" cache-stats view then showed 0 for an entry
          // heavily reused in that window.
          sql`${aiQueryCache.lastAccessedAt} >= ${since}`
        )
      );

    // Single pass — was two reduce() calls over the same cacheData array
    // (totalQueries = sum hitCount, cacheHits = sum (hitCount - 1)).
    let totalQueries = 0;
    let cacheHits = 0;
    for (const item of cacheData as any[]) {
      const h = item.hitCount || 0;
      totalQueries += h;
      cacheHits += h - 1; // Subtract 1 for initial query (was a cache miss)
    }
    const cacheMisses = cacheData.length; // Each row represents an original query (cache miss)
    const hitRate = totalQueries > 0 ? (cacheHits / totalQueries) * 100 : 0;
    
    // Calculate estimated savings (cost of cache hits that were avoided)
    const estimatedSavings = cacheData.reduce((sum: any, item: any) => {
      const cost = parseFloat(item.estimatedCost || '0');
      const savedRequests = (item.hitCount || 1) - 1;
      return sum + (cost * savedRequests);
    }, 0);

    const topQueries = cacheData
      .sort((a: any, b: any) => (b.hitCount || 0) - (a.hitCount || 0))
      .slice(0, 10)
      .map((item: any) => ({
        query: item.originalQuery.substring(0, 100), // Limit length
        hitCount: item.hitCount || 0,
        contextType: item.contextType,
        lastAccessed: new Date(item.lastAccessedAt || new Date()),
      }));

    return {
      totalQueries,
      cacheHits,
      cacheMisses,
      hitRate,
      estimatedSavings,
      topQueries,
    };
  }

  async invalidateContextCache(contextType: string, contextId: string, tenantId: string): Promise<void> {
    await db
      .delete(aiQueryCache)
      .where(
        and(
          eq(aiQueryCache.contextType, contextType as any),
          eq(aiQueryCache.contextId, contextId),
          eq(aiQueryCache.tenantId, tenantId)
        )
      );
  }

  // Platform Branding operations
  async getBrandingConfiguration(tenantId: string): Promise<BrandingConfiguration | undefined> {
    const [result] = await db
      .select()
      .from(brandingConfigurations)
      .where(eq(brandingConfigurations.tenantId, tenantId));
    return result;
  }

  async createBrandingConfiguration(config: InsertBrandingConfiguration): Promise<BrandingConfiguration> {
    const [result] = await db
      .insert(brandingConfigurations)
      .values({ ...config, updatedAt: new Date() })
      .returning();
    return result;
  }

  async updateBrandingConfiguration(tenantId: string, config: Partial<BrandingConfiguration>): Promise<BrandingConfiguration> {
    const [result] = await db
      .update(brandingConfigurations)
      .set({ ...config, updatedAt: new Date() })
      .where(eq(brandingConfigurations.tenantId, tenantId))
      .returning();
    return result;
  }

  // Custom Theme operations
  async createCustomTheme(theme: InsertCustomTheme): Promise<CustomTheme> {
    const [result] = await db.insert(customThemes).values(theme).returning();
    return result;
  }

  async getCustomThemes(tenantId?: string): Promise<CustomTheme[]> {
    if (tenantId) {
      return await db
        .select()
        .from(customThemes)
        .where(eq(customThemes.tenantId, tenantId))
        .orderBy(desc(customThemes.createdAt))
        .limit(100);
    }
    return await db.select().from(customThemes).orderBy(desc(customThemes.createdAt)).limit(200);
  }

  async getCustomTheme(id: string): Promise<CustomTheme | undefined> {
    const [result] = await db.select().from(customThemes).where(eq(customThemes.id, id));
    return result;
  }

  async updateCustomTheme(id: string, theme: Partial<CustomTheme>): Promise<CustomTheme> {
    const [result] = await db
      .update(customThemes)
      .set({ ...theme, updatedAt: new Date() })
      .where(eq(customThemes.id, id))
      .returning();
    return result;
  }

  async deleteCustomTheme(id: string): Promise<void> {
    await db.delete(customThemes).where(eq(customThemes.id, id));
  }

  // Detection Rule operations
  async createDetectionRule(rule: InsertDetectionRule): Promise<DetectionRule> {
    const [result] = await db.insert(detectionRules).values(rule).returning();
    return result;
  }

  async getDetectionRules(tenantId?: string): Promise<DetectionRule[]> {
    if (tenantId) {
      return await db
        .select()
        .from(detectionRules)
        .where(eq(detectionRules.tenantId, tenantId))
        .orderBy(desc(detectionRules.createdAt))
        .limit(1000);
    }
    return await db.select().from(detectionRules).orderBy(desc(detectionRules.createdAt)).limit(2000);
  }

  async getDetectionRule(id: string): Promise<DetectionRule | undefined> {
    const [result] = await db.select().from(detectionRules).where(eq(detectionRules.id, id));
    return result;
  }

  async updateDetectionRule(id: string, rule: Partial<DetectionRule>): Promise<DetectionRule> {
    const [result] = await db
      .update(detectionRules)
      .set({ ...rule, updatedAt: new Date() })
      .where(eq(detectionRules.id, id))
      .returning();
    return result;
  }

  async deleteDetectionRule(id: string): Promise<void> {
    await db.delete(detectionRules).where(eq(detectionRules.id, id));
  }

  // Report Template operations
  async createReportTemplate(template: InsertReportTemplate): Promise<ReportTemplate> {
    const [result] = await db.insert(reportTemplates).values(template).returning();
    return result;
  }

  async getReportTemplates(tenantId?: string): Promise<ReportTemplate[]> {
    if (tenantId) {
      return await db
        .select()
        .from(reportTemplates)
        .where(eq(reportTemplates.tenantId, tenantId))
        .orderBy(desc(reportTemplates.createdAt))
        .limit(200);
    }
    return await db.select().from(reportTemplates).orderBy(desc(reportTemplates.createdAt)).limit(500);
  }

  async getReportTemplate(id: string): Promise<ReportTemplate | undefined> {
    const [result] = await db.select().from(reportTemplates).where(eq(reportTemplates.id, id));
    return result;
  }

  async updateReportTemplate(id: string, template: Partial<ReportTemplate>): Promise<ReportTemplate> {
    const [result] = await db
      .update(reportTemplates)
      .set({ ...template, updatedAt: new Date() })
      .where(eq(reportTemplates.id, id))
      .returning();
    return result;
  }

  async deleteReportTemplate(id: string): Promise<void> {
    await db.delete(reportTemplates).where(eq(reportTemplates.id, id));
  }

  // Automation Playbook operations
  async createAutomationPlaybook(playbook: InsertAutomationPlaybook): Promise<AutomationPlaybook> {
    const [result] = await db.insert(automationPlaybooks).values(playbook).returning();
    return result;
  }

  async getAutomationPlaybooks(tenantId?: string): Promise<AutomationPlaybook[]> {
    if (tenantId) {
      return await db
        .select()
        .from(automationPlaybooks)
        .where(eq(automationPlaybooks.tenantId, tenantId))
        .orderBy(desc(automationPlaybooks.createdAt))
        .limit(200);
    }
    return await db.select().from(automationPlaybooks).orderBy(desc(automationPlaybooks.createdAt)).limit(500);
  }

  async getAutomationPlaybook(id: string): Promise<AutomationPlaybook | undefined> {
    const [result] = await db.select().from(automationPlaybooks).where(eq(automationPlaybooks.id, id));
    return result;
  }

  async updateAutomationPlaybook(id: string, playbook: Partial<AutomationPlaybook>): Promise<AutomationPlaybook> {
    const [result] = await db
      .update(automationPlaybooks)
      .set({ ...playbook, updatedAt: new Date() })
      .where(eq(automationPlaybooks.id, id))
      .returning();
    return result;
  }

  async deleteAutomationPlaybook(id: string): Promise<void> {
    await db.delete(automationPlaybooks).where(eq(automationPlaybooks.id, id));
  }

  async executePlaybook(playbookId: string, triggeredBy?: string, triggerEvent?: any): Promise<PlaybookExecution> {
    const [result] = await db
      .insert(playbookExecutions)
      .values({
        playbookId,
        tenantId: (await this.getAutomationPlaybook(playbookId))?.tenantId || '',
        triggeredBy: triggeredBy || null,
        triggerEvent: triggerEvent || null,
        status: 'running',
        startTime: new Date(),
      })
      .returning();
    return result;
  }

  async getPlaybookExecutions(playbookId: string, limit = 500): Promise<PlaybookExecution[]> {
    // One row per automation run — the fastest-growing table behind any GET route.
    // Newest-first cap; a busy playbook accumulates unbounded history otherwise.
    return await db
      .select()
      .from(playbookExecutions)
      .where(eq(playbookExecutions.playbookId, playbookId))
      .orderBy(desc(playbookExecutions.createdAt))
      .limit(Math.min(Math.max(limit, 1), 2000));
  }

  // Integration Webhook operations
  async createIntegrationWebhook(webhook: InsertIntegrationWebhook): Promise<IntegrationWebhook> {
    const [result] = await db.insert(integrationWebhooks).values(webhook).returning();
    return result;
  }

  async getIntegrationWebhooks(tenantId?: string): Promise<IntegrationWebhook[]> {
    if (tenantId) {
      return await db
        .select()
        .from(integrationWebhooks)
        .where(eq(integrationWebhooks.tenantId, tenantId))
        .orderBy(desc(integrationWebhooks.createdAt))
        .limit(200);
    }
    return await db.select().from(integrationWebhooks).orderBy(desc(integrationWebhooks.createdAt)).limit(200);
  }

  async getIntegrationWebhook(id: string): Promise<IntegrationWebhook | undefined> {
    const [result] = await db.select().from(integrationWebhooks).where(eq(integrationWebhooks.id, id));
    return result;
  }

  async updateIntegrationWebhook(id: string, webhook: Partial<IntegrationWebhook>): Promise<IntegrationWebhook> {
    const [result] = await db
      .update(integrationWebhooks)
      .set({ ...webhook, updatedAt: new Date() })
      .where(eq(integrationWebhooks.id, id))
      .returning();
    return result;
  }

  async deleteIntegrationWebhook(id: string, tenantId?: string): Promise<void> {
    const whereClause = tenantId
      ? and(eq(integrationWebhooks.id, id), eq(integrationWebhooks.tenantId, tenantId))
      : eq(integrationWebhooks.id, id);
    await db.delete(integrationWebhooks).where(whereClause);
  }

  async logWebhookExecution(log: InsertWebhookLog): Promise<WebhookLog> {
    const [result] = await db.insert(webhookLogs).values(log).returning();
    return result;
  }

  async getWebhookLogs(webhookId: string): Promise<WebhookLog[]> {
    return await db
      .select()
      .from(webhookLogs)
      .where(eq(webhookLogs.webhookId, webhookId))
      .orderBy(desc(webhookLogs.createdAt))
      .limit(200);
  }

  // Log Storage Config operations
  async createLogStorageConfig(config: InsertLogStorageConfig): Promise<LogStorageConfig> {
    const [result] = await db.insert(logStorageConfigs).values(config).returning();
    return result;
  }

  async getLogStorageConfig(tenantId: string): Promise<LogStorageConfig | undefined> {
    const [result] = await db
      .select()
      .from(logStorageConfigs)
      .where(eq(logStorageConfigs.tenantId, tenantId));
    return result;
  }

  async updateLogStorageConfig(tenantId: string, config: Partial<LogStorageConfig>): Promise<LogStorageConfig> {
    const [result] = await db
      .update(logStorageConfigs)
      .set({ ...config, updatedAt: new Date() })
      .where(eq(logStorageConfigs.tenantId, tenantId))
      .returning();
    return result;
  }

  // Log Storage Bucket operations (multi-bucket per tenant)
  async createLogStorageBucket(bucket: InsertLogStorageBucket): Promise<LogStorageBucket> {
    const [result] = await db.insert(logStorageBuckets).values(bucket).returning();
    return result;
  }

  async getLogStorageBuckets(tenantId: string): Promise<LogStorageBucket[]> {
    return await db
      .select()
      .from(logStorageBuckets)
      .where(eq(logStorageBuckets.tenantId, tenantId))
      .orderBy(desc(logStorageBuckets.createdAt));
  }

  async getLogStorageBucket(id: string): Promise<LogStorageBucket | undefined> {
    const [result] = await db.select().from(logStorageBuckets).where(eq(logStorageBuckets.id, id));
    return result;
  }

  async getLogStorageBucketByRole(tenantId: string, role: string, isPrimary?: boolean): Promise<LogStorageBucket | undefined> {
    const conditions = [
      eq(logStorageBuckets.tenantId, tenantId),
      eq(logStorageBuckets.role, role as any)
    ];
    if (isPrimary !== undefined) {
      conditions.push(eq(logStorageBuckets.isPrimary, isPrimary as any));
    }
    const [result] = await db.select().from(logStorageBuckets).where(and(...conditions));
    return result;
  }

  async updateLogStorageBucket(id: string, bucket: Partial<LogStorageBucket>): Promise<LogStorageBucket> {
    const [result] = await db
      .update(logStorageBuckets)
      .set({ ...bucket, updatedAt: new Date() })
      .where(eq(logStorageBuckets.id, id))
      .returning();
    return result;
  }

  async deleteLogStorageBucket(id: string): Promise<void> {
    await (await import("./lib/storageBucketDeletion")).deleteBucketUnlessReferenced(id); // refuses while objects live in it
  }

  async setPrimaryBucketForRole(bucketId: string, tenantId: string, role: string): Promise<void> {
    // First, unset any existing primary bucket for this role
    await db
      .update(logStorageBuckets)
      .set({ isPrimary: false })
      .where(and(
        eq(logStorageBuckets.tenantId, tenantId),
        eq(logStorageBuckets.role, role as any)
      ));
    
    // Then set the new primary bucket
    await db
      .update(logStorageBuckets)
      .set({ isPrimary: true })
      .where(eq(logStorageBuckets.id, bucketId));
  }

  // Log Encryption Key operations
  async createLogEncryptionKey(key: InsertLogEncryptionKey): Promise<LogEncryptionKey> {
    const [result] = await db.insert(logEncryptionKeys).values(key).returning();
    return result;
  }

  async getLogEncryptionKeys(tenantId: string): Promise<LogEncryptionKey[]> {
    return await db
      .select()
      .from(logEncryptionKeys)
      .where(eq(logEncryptionKeys.tenantId, tenantId))
      .orderBy(desc(logEncryptionKeys.createdAt))
      .limit(200);
  }

  async getLogEncryptionKeyById(keyId: string): Promise<LogEncryptionKey | undefined> {
    const [result] = await db
      .select()
      .from(logEncryptionKeys)
      .where(eq(logEncryptionKeys.keyId, keyId));
    return result;
  }

  async updateLogEncryptionKeyStatus(keyId: string, status: string): Promise<void> {
    await db
      .update(logEncryptionKeys)
      .set({ status })
      .where(eq(logEncryptionKeys.keyId, keyId));
  }

  async updateLogEncryptionKeyRotation(keyId: string, previousKeyId: string): Promise<void> {
    await db
      .update(logEncryptionKeys)
      .set({ rotatedFromKeyId: previousKeyId, rotatedAt: new Date() })
      .where(eq(logEncryptionKeys.keyId, keyId));
  }

  // Log Agent Config operations
  async createLogAgentConfig(config: InsertLogAgentConfig): Promise<LogAgentConfig> {
    const [result] = await db.insert(logAgentConfigs).values(config).returning();
    invalidateIngestAuthCache();
    return result;
  }

  async getLogAgentConfigs(tenantId: string): Promise<LogAgentConfig[]> {
    return await db
      .select()
      .from(logAgentConfigs)
      .where(eq(logAgentConfigs.tenantId, tenantId))
      .orderBy(desc(logAgentConfigs.createdAt));
  }

  async getLogAgentConfig(id: string): Promise<LogAgentConfig | undefined> {
    const [result] = await db.select().from(logAgentConfigs).where(eq(logAgentConfigs.id, id));
    return result;
  }

  async getAgentByTokenHash(tokenHash: string): Promise<LogAgentConfig | undefined> {
    // Resolve the agent bearer token ONLY when it is still live. The token
    // lifecycle columns (isEnabled/isActive/tokenRevokedAt/tokenExpiresAt) are
    // enforced here so that revoke/disable/expire are real kill switches on the
    // Bearer machine-ingest path — matching authorizeIngestApiKey for the
    // X-API-Key path. Without this, a revoked/expired/disabled agent token kept
    // ingesting (revocation was a phantom control; hard-delete was the only kill).
    const [result] = await db
      .select()
      .from(logAgentConfigs)
      .where(and(
        eq(logAgentConfigs.authTokenHash, tokenHash),
        ne(logAgentConfigs.isEnabled, false),
        ne(logAgentConfigs.isActive, false),
        isNull(logAgentConfigs.tokenRevokedAt),
        or(isNull(logAgentConfigs.tokenExpiresAt), gt(logAgentConfigs.tokenExpiresAt, new Date())),
      ));
    return result;
  }

  async updateLogAgentConfig(id: string, config: Partial<LogAgentConfig>): Promise<LogAgentConfig> {
    const [result] = await db
      .update(logAgentConfigs)
      .set({ ...config, updatedAt: new Date() })
      .where(eq(logAgentConfigs.id, id))
      .returning();
    // Token rotation / disable must not keep serving from the ingest cache.
    invalidateIngestAuthCache();
    return result;
  }

  async deleteLogAgentConfig(id: string): Promise<void> {
    await db.delete(logAgentConfigs).where(eq(logAgentConfigs.id, id));
    invalidateIngestAuthCache();
  }

  // Log Object Reference operations
  async createLogObjectReference(ref: InsertLogObjectReference): Promise<LogObjectReference> {
    const [result] = await db.insert(logObjectReferences).values(ref).returning();
    return result;
  }

  async getLogObjectsByTier(tenantId: string, tier: string): Promise<LogObjectReference[]> {
    return await db
      .select()
      .from(logObjectReferences)
      .where(and(
        eq(logObjectReferences.tenantId, tenantId),
        eq(logObjectReferences.storageTier, tier as any)
      ))
      .orderBy(desc(logObjectReferences.createdAt));
  }

  async getLogObjectsByDateRange(tenantId: string, startDate: Date, endDate: Date): Promise<LogObjectReference[]> {
    return await db
      .select()
      .from(logObjectReferences)
      .where(and(
        eq(logObjectReferences.tenantId, tenantId),
        // Interval overlap, not containment (see DatabaseStorage copy above).
        sql`${logObjectReferences.minTimestamp} <= ${endDate}`,
        sql`${logObjectReferences.maxTimestamp} >= ${startDate}`
      ))
      .orderBy(desc(logObjectReferences.partitionDate));
  }

  async updateLogObjectTier(id: string, tier: string): Promise<void> {
    await db
      .update(logObjectReferences)
      .set({ storageTier: tier })
      .where(eq(logObjectReferences.id, id));
  }

  async updateLogObjectTiers(ids: string[], tier: string): Promise<void> {
    if (ids.length === 0) return;
    await db
      .update(logObjectReferences)
      .set({ storageTier: tier })
      .where(inArray(logObjectReferences.id, ids));
  }

  async deleteLogObjectReference(id: string): Promise<void> {
    await db.delete(logObjectReferences).where(eq(logObjectReferences.id, id));
  }

  async deleteLogObjectReferences(ids: string[]): Promise<void> {
    if (ids.length === 0) return;
    await db.delete(logObjectReferences).where(inArray(logObjectReferences.id, ids));
  }

  async getAllLogObjects(tenantId: string): Promise<LogObjectReference[]> {
    return await db
      .select()
      .from(logObjectReferences)
      .where(eq(logObjectReferences.tenantId, tenantId))
      .orderBy(desc(logObjectReferences.createdAt))
      .limit(5000);
  }

  // AI Log Triage Config operations
  async createAiLogTriageConfig(config: InsertAiLogTriageConfig): Promise<AiLogTriageConfig> {
    const [result] = await db.insert(aiLogTriageConfigs).values(config).returning();
    return result;
  }

  async getAiLogTriageConfig(tenantId: string): Promise<AiLogTriageConfig | undefined> {
    const [result] = await db
      .select()
      .from(aiLogTriageConfigs)
      .where(eq(aiLogTriageConfigs.tenantId, tenantId));
    return result;
  }

  async updateAiLogTriageConfig(tenantId: string, config: Partial<AiLogTriageConfig>): Promise<AiLogTriageConfig> {
    const [result] = await db
      .update(aiLogTriageConfigs)
      .set({ ...config, updatedAt: new Date() })
      .where(eq(aiLogTriageConfigs.tenantId, tenantId))
      .returning();
    return result;
  }

  // SOAR Playbook operations
  async createSoarPlaybook(playbook: InsertSoarPlaybook): Promise<SoarPlaybook> {
    const [result] = await db.insert(soarPlaybooks).values(playbook).returning();
    return result;
  }

  async getSoarPlaybooks(tenantId?: string, f?: SoarPlaybookFilter): Promise<SoarPlaybook[]> {
    return await db.select().from(soarPlaybooks).where(soarPlaybookWhere(tenantId, f)).orderBy(desc(soarPlaybooks.createdAt)).limit(f?.limit ?? (tenantId ? 200 : 500)).offset(f?.offset ?? 0);
  }
  async countSoarPlaybooks(tenantId?: string, f?: SoarPlaybookFilter): Promise<number> { const [r] = await db.select({ n: count() }).from(soarPlaybooks).where(soarPlaybookWhere(tenantId, f)); return Number(r?.n ?? 0); }

  async getSoarPlaybook(id: string): Promise<SoarPlaybook | undefined> {
    const [result] = await db.select().from(soarPlaybooks).where(eq(soarPlaybooks.id, id));
    return result;
  }

  async updateSoarPlaybook(id: string, playbook: Partial<SoarPlaybook>): Promise<SoarPlaybook> {
    const [result] = await db.update(soarPlaybooks).set({ ...playbook, updatedAt: new Date() }).where(eq(soarPlaybooks.id, id)).returning();
    return result;
  }

  async deleteSoarPlaybook(id: string, tenantId?: string): Promise<void> {
    const whereClause = tenantId
      ? and(eq(soarPlaybooks.id, id), eq(soarPlaybooks.tenantId, tenantId))
      : eq(soarPlaybooks.id, id);
    await db.delete(soarPlaybooks).where(whereClause);
  }

  async createSoarPlaybookStep(step: InsertSoarPlaybookStep): Promise<SoarPlaybookStep> {
    const [result] = await db.insert(soarPlaybookSteps).values(step).returning();
    return result;
  }

  async createSoarPlaybookSteps(steps: InsertSoarPlaybookStep[]): Promise<void> {
    if (steps.length === 0) return;
    await db.insert(soarPlaybookSteps).values(steps);
  }

  async getSoarPlaybookSteps(playbookId: string): Promise<SoarPlaybookStep[]> {
    return await db.select().from(soarPlaybookSteps).where(eq(soarPlaybookSteps.playbookId, playbookId)).orderBy(soarPlaybookSteps.stepOrder);
  }

  async updateSoarPlaybookStep(id: string, step: Partial<SoarPlaybookStep>): Promise<SoarPlaybookStep> {
    const [result] = await db.update(soarPlaybookSteps).set(step).where(eq(soarPlaybookSteps.id, id)).returning();
    return result;
  }

  async deleteSoarPlaybookStep(id: string): Promise<void> {
    await db.delete(soarPlaybookSteps).where(eq(soarPlaybookSteps.id, id));
  }

  async createSoarPlaybookExecution(execution: InsertSoarPlaybookExecution): Promise<SoarPlaybookExecution> {
    const [result] = await db.insert(soarPlaybookExecutions).values(execution).returning();
    return result;
  }

  async getSoarPlaybookExecutions(playbookId?: string, tenantId?: string, limit = 500): Promise<SoarPlaybookExecution[]> {
    if (playbookId) {
      // ALWAYS AND the tenant filter when supplied — a user-controlled playbookId
      // must not read another tenant's executions (inputData/outputData/executionLog
      // carry alert contents, IPs, hostnames). The old branch ignored tenantId here.
      const cond = tenantId
        ? and(eq(soarPlaybookExecutions.playbookId, playbookId), eq(soarPlaybookExecutions.tenantId, tenantId))
        : eq(soarPlaybookExecutions.playbookId, playbookId);
      return await db.select().from(soarPlaybookExecutions).where(cond).orderBy(desc(soarPlaybookExecutions.createdAt)).limit(limit);
    }
    if (tenantId) {
      return await db.select().from(soarPlaybookExecutions).where(eq(soarPlaybookExecutions.tenantId, tenantId)).orderBy(desc(soarPlaybookExecutions.createdAt)).limit(limit);
    }
    return await db.select().from(soarPlaybookExecutions).orderBy(desc(soarPlaybookExecutions.createdAt)).limit(limit);
  }

  async updateSoarPlaybookExecution(id: string, execution: Partial<SoarPlaybookExecution>): Promise<SoarPlaybookExecution> {
    const [result] = await db.update(soarPlaybookExecutions).set(execution).where(eq(soarPlaybookExecutions.id, id)).returning();
    return result;
  }

  async updateSoarPlaybookExecutionIfStatus(
    id: string,
    expectedStatus: string,
    execution: Partial<SoarPlaybookExecution>,
  ): Promise<SoarPlaybookExecution | undefined> {
    const [result] = await db
      .update(soarPlaybookExecutions)
      .set(execution)
      .where(and(eq(soarPlaybookExecutions.id, id), eq(soarPlaybookExecutions.status, expectedStatus)))
      .returning();
    return result;
  }

  // Attack Path operations
  async createAttackPath(path: InsertAttackPath): Promise<AttackPath> {
    const [result] = await db.insert(attackPaths).values(path).returning();
    return result;
  }

  async getAttackPaths(offenseId?: string, tenantId?: string): Promise<AttackPath[]> {
    if (offenseId) {
      // Tenant-scope the offenseId lookup too. Without the tenantId predicate a caller
      // authenticated to tenant A could pass tenant B's offense UUID and read B's
      // attack-path rows (name/description/affectedAssets/killChainPhases) — a
      // cross-tenant IDOR. The route runs enforceTenantIsolation and passes tenantId;
      // honor it here (the /:id sibling already guards with assertTenantAccess).
      return await db.select().from(attackPaths)
        .where(tenantId ? and(eq(attackPaths.offenseId, offenseId), eq(attackPaths.tenantId, tenantId)) : eq(attackPaths.offenseId, offenseId))
        .orderBy(desc(attackPaths.createdAt)).limit(200);
    }
    if (tenantId) {
      return await db.select().from(attackPaths).where(eq(attackPaths.tenantId, tenantId)).orderBy(desc(attackPaths.createdAt)).limit(500);
    }
    return await db.select().from(attackPaths).orderBy(desc(attackPaths.createdAt)).limit(500);
  }

  async getAttackPathStats(offenseId?: string, tenantId?: string): Promise<AttackPathStats> {
    return queryAttackPathStats(offenseId, tenantId);
  }

  async getAttackPath(id: string): Promise<AttackPath | undefined> {
    const [result] = await db.select().from(attackPaths).where(eq(attackPaths.id, id));
    return result;
  }

  async updateAttackPath(id: string, path: Partial<AttackPath>): Promise<AttackPath> {
    const [result] = await db.update(attackPaths).set({ ...path, updatedAt: new Date() }).where(eq(attackPaths.id, id)).returning();
    return result;
  }

  async deleteAttackPath(id: string, tenantId?: string): Promise<void> {
    const whereClause = tenantId
      ? and(eq(attackPaths.id, id), eq(attackPaths.tenantId, tenantId))
      : eq(attackPaths.id, id);
    await db.delete(attackPaths).where(whereClause);
  }

  async createAttackPathNode(node: InsertAttackPathNode): Promise<AttackPathNode> {
    const [result] = await db.insert(attackPathNodes).values(node).returning();
    return result;
  }

  async getAttackPathNodes(attackPathId: string): Promise<AttackPathNode[]> {
    // Bound the payload — the client graph (AttackPathGraph) caps what it renders,
    // so a huge path shouldn't ship megabytes of rows the UI will only truncate.
    return await db.select().from(attackPathNodes).where(eq(attackPathNodes.attackPathId, attackPathId)).limit(1000);
  }

  async updateAttackPathNode(id: string, node: Partial<AttackPathNode>): Promise<AttackPathNode> {
    const [result] = await db.update(attackPathNodes).set(node).where(eq(attackPathNodes.id, id)).returning();
    return result;
  }

  async deleteAttackPathNode(id: string): Promise<void> {
    await db.delete(attackPathNodes).where(eq(attackPathNodes.id, id));
  }

  async createAttackPathEdge(edge: InsertAttackPathEdge): Promise<AttackPathEdge> {
    const [result] = await db.insert(attackPathEdges).values(edge).returning();
    return result;
  }

  async getAttackPathEdges(attackPathId: string): Promise<AttackPathEdge[]> {
    // Bound the payload (see getAttackPathNodes) — the client graph caps rendering.
    return await db.select().from(attackPathEdges).where(eq(attackPathEdges.attackPathId, attackPathId)).limit(1000);
  }

  async deleteAttackPathEdge(id: string): Promise<void> {
    await db.delete(attackPathEdges).where(eq(attackPathEdges.id, id));
  }

  // Cost & ROI operations
  async createCostMetric(metric: InsertCostMetric): Promise<CostMetric> {
    const [result] = await db.insert(costMetrics).values(metric).returning();
    return result;
  }

  async getCostMetrics(tenantId?: string, periodType?: string): Promise<CostMetric[]> {
    if (tenantId && periodType) {
      return await db.select().from(costMetrics).where(and(eq(costMetrics.tenantId, tenantId), eq(costMetrics.periodType, periodType))).orderBy(desc(costMetrics.periodEnd)).limit(500);
    }
    if (tenantId) {
      return await db.select().from(costMetrics).where(eq(costMetrics.tenantId, tenantId)).orderBy(desc(costMetrics.periodEnd)).limit(500);
    }
    return await db.select().from(costMetrics).orderBy(desc(costMetrics.periodEnd)).limit(500);
  }

  async updateCostMetric(id: string, metric: Partial<CostMetric>): Promise<CostMetric> {
    const [result] = await db.update(costMetrics).set({ ...metric, updatedAt: new Date() }).where(eq(costMetrics.id, id)).returning();
    return result;
  }

  async getThreatValueEstimates(): Promise<ThreatValueEstimate[]> {
    return await db.select().from(threatValueEstimates);
  }

  async upsertThreatValueEstimate(estimate: InsertThreatValueEstimate): Promise<ThreatValueEstimate> {
    const [result] = await db.insert(threatValueEstimates).values(estimate).onConflictDoUpdate({
      target: threatValueEstimates.threatCategory,
      set: { ...estimate, lastUpdated: new Date() }
    }).returning();
    return result;
  }

  // Credential Monitoring operations
  async createCredentialMonitoringDomain(domain: InsertCredentialMonitoringDomain): Promise<CredentialMonitoringDomain> {
    const [result] = await db.insert(credentialMonitoringDomains).values(domain).returning();
    return result;
  }

  async getCredentialMonitoringDomains(tenantId?: string): Promise<CredentialMonitoringDomain[]> {
    if (tenantId) {
      return await db.select().from(credentialMonitoringDomains).where(eq(credentialMonitoringDomains.tenantId, tenantId)).orderBy(desc(credentialMonitoringDomains.createdAt));
    }
    return await db.select().from(credentialMonitoringDomains).orderBy(desc(credentialMonitoringDomains.createdAt));
  }

  async updateCredentialMonitoringDomain(id: string, domain: Partial<CredentialMonitoringDomain>): Promise<CredentialMonitoringDomain> {
    const [result] = await db.update(credentialMonitoringDomains).set({ ...domain, updatedAt: new Date() }).where(eq(credentialMonitoringDomains.id, id)).returning();
    return result;
  }

  async deleteCredentialMonitoringDomain(id: string, tenantId?: string): Promise<void> {
    const whereClause = tenantId
      ? and(eq(credentialMonitoringDomains.id, id), eq(credentialMonitoringDomains.tenantId, tenantId))
      : eq(credentialMonitoringDomains.id, id);
    await db.delete(credentialMonitoringDomains).where(whereClause);
  }

  async createCredentialBreach(breach: InsertCredentialBreach): Promise<CredentialBreach> {
    const [result] = await db.insert(credentialBreaches).values(breach).returning();
    return result;
  }

  async getCredentialBreaches(tenantId?: string, status?: string, limit = 1000): Promise<CredentialBreach[]> {
    if (tenantId && status) {
      return await db.select().from(credentialBreaches).where(and(eq(credentialBreaches.tenantId, tenantId), eq(credentialBreaches.status, status))).orderBy(desc(credentialBreaches.discoveredAt)).limit(limit);
    }
    if (tenantId) {
      return await db.select().from(credentialBreaches).where(eq(credentialBreaches.tenantId, tenantId)).orderBy(desc(credentialBreaches.discoveredAt)).limit(limit);
    }
    return await db.select().from(credentialBreaches).orderBy(desc(credentialBreaches.discoveredAt)).limit(limit);
  }

  async updateCredentialBreach(id: string, breach: Partial<CredentialBreach>): Promise<CredentialBreach> {
    const [result] = await db.update(credentialBreaches).set(breach).where(eq(credentialBreaches.id, id)).returning();
    return result;
  }

  async createDarkWebMention(mention: InsertDarkWebMention): Promise<DarkWebMention> {
    const [result] = await db.insert(darkWebMentions).values(mention).returning();
    return result;
  }

  async getDarkWebMentions(tenantId?: string, status?: string, limit = 1000): Promise<DarkWebMention[]> {
    if (tenantId && status) {
      return await db.select().from(darkWebMentions).where(and(eq(darkWebMentions.tenantId, tenantId), eq(darkWebMentions.status, status))).orderBy(desc(darkWebMentions.discoveredAt)).limit(limit);
    }
    if (tenantId) {
      return await db.select().from(darkWebMentions).where(eq(darkWebMentions.tenantId, tenantId)).orderBy(desc(darkWebMentions.discoveredAt)).limit(limit);
    }
    return await db.select().from(darkWebMentions).orderBy(desc(darkWebMentions.discoveredAt)).limit(limit);
  }

  async updateDarkWebMention(id: string, mention: Partial<DarkWebMention>): Promise<DarkWebMention> {
    const [result] = await db.update(darkWebMentions).set({ ...mention, updatedAt: new Date() }).where(eq(darkWebMentions.id, id)).returning();
    return result;
  }

  // UEBA operations
  async createUebaUserProfile(profile: InsertUebaUserProfile): Promise<UebaUserProfile> {
    const [result] = await db.insert(uebaUserProfiles).values(profile).returning();
    return result;
  }

  async getUebaUserProfiles(tenantId?: string, riskLevel?: string, limit = 500, offset = 0, search?: string): Promise<UebaUserProfile[]> {
    return await db.select().from(uebaUserProfiles).where(uebaProfileWhere(tenantId, riskLevel, search)).orderBy(desc(uebaUserProfiles.riskScore)).limit(limit).offset(offset);
  }
  async countUebaUserProfiles(tenantId?: string, riskLevel?: string, search?: string): Promise<number> {
    const [r] = await db.select({ n: count() }).from(uebaUserProfiles).where(uebaProfileWhere(tenantId, riskLevel, search));
    return Number(r?.n ?? 0);
  }

  async getUebaUserProfile(id: string): Promise<UebaUserProfile | undefined> {
    const [result] = await db.select().from(uebaUserProfiles).where(eq(uebaUserProfiles.id, id));
    return result;
  }

  async updateUebaUserProfile(id: string, profile: Partial<UebaUserProfile>): Promise<UebaUserProfile> {
    const [result] = await db.update(uebaUserProfiles).set({ ...profile, updatedAt: new Date() }).where(eq(uebaUserProfiles.id, id)).returning();
    return result;
  }

  async createUebaAnomaly(anomaly: InsertUebaAnomaly): Promise<UebaAnomaly> {
    const [result] = await db.insert(uebaAnomalies).values(anomaly).returning();
    return result;
  }

  async getUebaAnomalies(userProfileId?: string, tenantId?: string, status?: string | string[], limit = 500): Promise<UebaAnomaly[]> {
    if (userProfileId) {
      return await db.select().from(uebaAnomalies).where(eq(uebaAnomalies.userProfileId, userProfileId)).orderBy(desc(uebaAnomalies.detectedAt)).limit(limit);
    }
    if (tenantId && status) {
      // Accept a single status or a set (e.g. the "unreviewed" set new+investigating).
      const statusCond = Array.isArray(status)
        ? inArray(uebaAnomalies.status, status as any[])
        : eq(uebaAnomalies.status, status as any);
      return await db.select().from(uebaAnomalies).where(and(eq(uebaAnomalies.tenantId, tenantId), statusCond)).orderBy(desc(uebaAnomalies.detectedAt)).limit(limit);
    }
    if (tenantId) {
      return await db.select().from(uebaAnomalies).where(eq(uebaAnomalies.tenantId, tenantId)).orderBy(desc(uebaAnomalies.detectedAt)).limit(limit);
    }
    return await db.select().from(uebaAnomalies).orderBy(desc(uebaAnomalies.detectedAt)).limit(limit);
  }

  async updateUebaAnomaly(id: string, anomaly: Partial<UebaAnomaly>): Promise<UebaAnomaly> {
    const [result] = await db.update(uebaAnomalies).set(anomaly).where(eq(uebaAnomalies.id, id)).returning();
    return result;
  }

  async createUebaRiskRule(rule: InsertUebaRiskRule): Promise<UebaRiskRule> {
    const [result] = await db.insert(uebaRiskRules).values(rule).returning();
    return result;
  }

  async getUebaRiskRules(tenantId?: string): Promise<UebaRiskRule[]> {
    if (tenantId) {
      return await db.select().from(uebaRiskRules).where(eq(uebaRiskRules.tenantId, tenantId)).orderBy(desc(uebaRiskRules.createdAt)).limit(500);
    }
    return await db.select().from(uebaRiskRules).orderBy(desc(uebaRiskRules.createdAt)).limit(500);
  }

  async updateUebaRiskRule(id: string, rule: Partial<UebaRiskRule>): Promise<UebaRiskRule> {
    const [result] = await db.update(uebaRiskRules).set({ ...rule, updatedAt: new Date() }).where(eq(uebaRiskRules.id, id)).returning();
    return result;
  }

  async deleteUebaRiskRule(id: string): Promise<void> {
    await db.delete(uebaRiskRules).where(eq(uebaRiskRules.id, id));
  }

  // ==========================================
  // Security Hardening Implementations
  // ==========================================

  async createLoginEvent(event: InsertLoginEvent): Promise<LoginEvent> {
    const [result] = await db.insert(loginEvents).values(event).returning();
    return result;
  }

  async getLoginEvents(tenantId?: string, filters?: { userId?: string; success?: boolean; suspicious?: boolean; search?: string; limit?: number; offset?: number }): Promise<LoginEvent[]> {
    const conditions: any[] = [];
    if (tenantId) conditions.push(eq(loginEvents.tenantId, tenantId));
    if (filters?.userId) conditions.push(eq(loginEvents.userId, filters.userId));
    if (filters?.success !== undefined) conditions.push(eq(loginEvents.success, filters.success));
    if (filters?.suspicious !== undefined) conditions.push(eq(loginEvents.suspicious, filters.suspicious));
    const _loginSearch = buildLoginEventSearch(filters?.search);
    if (_loginSearch) conditions.push(_loginSearch);

    const query = db.select().from(loginEvents);
    const filtered = conditions.length > 0 ? query.where(and(...conditions)) : query;
    return await filtered.orderBy(desc(loginEvents.createdAt), desc(loginEvents.id)).limit(filters?.limit || 100).offset(filters?.offset || 0);
  }

  async getLoginEventCount(tenantId?: string, filters?: { userId?: string; success?: boolean; suspicious?: boolean; since?: Date }): Promise<number> {
    const conditions: any[] = [];
    if (tenantId) conditions.push(eq(loginEvents.tenantId, tenantId));
    if (filters?.success !== undefined) conditions.push(eq(loginEvents.success, filters.success));
    if (filters?.since) conditions.push(gte(loginEvents.createdAt, filters.since));

    const query = db.select({ count: count() }).from(loginEvents);
    const filtered = conditions.length > 0 ? query.where(and(...conditions)) : query;
    const [result] = await filtered;
    return result?.count || 0;
  }

  async getRecentLoginsByUser(userId: string, limit: number = 10): Promise<LoginEvent[]> {
    return await db.select().from(loginEvents).where(eq(loginEvents.userId, userId)).orderBy(desc(loginEvents.createdAt)).limit(limit);
  }

  async getAccountLockout(userId: string): Promise<AccountLockout | undefined> {
    const [result] = await db.select().from(accountLockouts).where(eq(accountLockouts.userId, userId)).orderBy(desc(accountLockouts.createdAt)).limit(1);
    return result;
  }

  async incrementFailedLogin(userId: string, tenantId?: string): Promise<AccountLockout> {
    const existing = await this.getAccountLockout(userId);
    if (existing) {
      const newAttempts = (existing.failedAttempts || 0) + 1;
      const MAX_ATTEMPTS = 5;
      const LOCKOUT_MINUTES = 30;
      const updates: Partial<AccountLockout> = {
        failedAttempts: newAttempts,
        lastFailedAt: new Date(),
      };
      if (newAttempts >= MAX_ATTEMPTS) {
        updates.lockedUntil = new Date(Date.now() + LOCKOUT_MINUTES * 60 * 1000);
        updates.lockReason = `Account locked after ${newAttempts} failed login attempts`;
      }
      const [result] = await db.update(accountLockouts).set(updates).where(eq(accountLockouts.id, existing.id)).returning();
      return result;
    }
    const [result] = await db.insert(accountLockouts).values({
      userId,
      tenantId,
      failedAttempts: 1,
      lastFailedAt: new Date(),
    }).returning();
    return result;
  }

  async lockAccount(userId: string, reason: string, durationMinutes: number = 30, tenantId?: string): Promise<AccountLockout> {
    const existing = await this.getAccountLockout(userId);
    if (existing) {
      const [result] = await db.update(accountLockouts).set({
        lockedUntil: new Date(Date.now() + durationMinutes * 60 * 1000),
        lockReason: reason,
      }).where(eq(accountLockouts.id, existing.id)).returning();
      return result;
    }
    const [result] = await db.insert(accountLockouts).values({
      userId,
      tenantId,
      lockedUntil: new Date(Date.now() + durationMinutes * 60 * 1000),
      lockReason: reason,
      failedAttempts: 0,
    }).returning();
    return result;
  }

  async unlockAccount(userId: string, unlockedBy: string): Promise<AccountLockout | undefined> {
    const existing = await this.getAccountLockout(userId);
    if (!existing) return undefined;
    const [result] = await db.update(accountLockouts).set({
      lockedUntil: null,
      unlockedBy,
      unlockedAt: new Date(),
      failedAttempts: 0,
    }).where(eq(accountLockouts.id, existing.id)).returning();
    return result;
  }

  async resetFailedAttempts(userId: string): Promise<void> {
    const existing = await this.getAccountLockout(userId);
    if (existing) {
      await db.update(accountLockouts).set({ failedAttempts: 0 }).where(eq(accountLockouts.id, existing.id));
    }
  }

  async isAccountLocked(userId: string): Promise<boolean> {
    const lockout = await this.getAccountLockout(userId);
    if (!lockout || !lockout.lockedUntil) return false;
    return new Date(lockout.lockedUntil) > new Date();
  }

  async createSecurityAuditEvent(event: InsertSecurityAuditEvent): Promise<SecurityAuditEvent> {
    const [result] = await db.insert(securityAuditEvents).values(event).returning();
    return result;
  }

  async getSecurityAuditEvents(tenantId?: string, filters?: { eventType?: string; severity?: string; userId?: string; outcome?: string; search?: string; limit?: number; offset?: number; startDate?: Date; endDate?: Date }): Promise<SecurityAuditEvent[]> {
    const conditions: any[] = [];
    if (tenantId) conditions.push(eq(securityAuditEvents.tenantId, tenantId));
    if (filters?.eventType) conditions.push(eq(securityAuditEvents.eventType, filters.eventType));
    if (filters?.severity) conditions.push(eq(securityAuditEvents.severity, filters.severity));
    if (filters?.userId) conditions.push(eq(securityAuditEvents.userId, filters.userId));
    // Ignore Invalid Date (e.g. ?startDate=not-a-date) — truthy but binds as
    // NaN and 500s the query; skip the filter instead of crashing.
    if (filters?.startDate && !isNaN(filters.startDate.getTime())) conditions.push(gte(securityAuditEvents.createdAt, filters.startDate));
    if (filters?.endDate && !isNaN(filters.endDate.getTime())) conditions.push(lte(securityAuditEvents.createdAt, filters.endDate));

    const query = db.select().from(securityAuditEvents);
    const filtered = conditions.length > 0 ? query.where(and(...conditions)) : query;
    // Clamp paging so a negative limit/offset can't reach Postgres.
    const auditLimit = Math.max(1, Math.min(filters?.limit || 100, 1000));
    const auditOffset = Math.max(0, filters?.offset || 0);
    return await filtered.orderBy(desc(securityAuditEvents.createdAt)).limit(auditLimit).offset(auditOffset);
  }

  async getSecurityAuditEventCount(tenantId?: string, filters?: { eventType?: string; severity?: string; userId?: string; outcome?: string; search?: string; startDate?: Date; endDate?: Date; since?: Date }): Promise<number> {
    const conditions: any[] = [];
    if (tenantId) conditions.push(eq(securityAuditEvents.tenantId, tenantId));
    if (filters?.eventType) conditions.push(eq(securityAuditEvents.eventType, filters.eventType));
    if (filters?.severity) conditions.push(eq(securityAuditEvents.severity, filters.severity));
    if (filters?.since) conditions.push(gte(securityAuditEvents.createdAt, filters.since));

    const query = db.select({ count: count() }).from(securityAuditEvents);
    const filtered = conditions.length > 0 ? query.where(and(...conditions)) : query;
    const [result] = await filtered;
    return result?.count || 0;
  }

  async getSecurityAuditEventFacets(_tenantId?: string): Promise<{ eventTypes: string[]; outcomes: string[] }> { return { eventTypes: [], outcomes: [] }; }

  async getSecurityEventSummary(tenantId?: string, since?: Date): Promise<{ eventType: string; count: number; severity: string }[]> {
    const conditions: any[] = [];
    if (tenantId) conditions.push(eq(securityAuditEvents.tenantId, tenantId));
    // Defensive NaN-guard so this method is safe on its own even if a future
    // caller forgets to validate — an Invalid Date binds as NaN and 500s the
    // query. Matches buildAuditEventConditions / getLoginEventCount on this table.
    if (since && !isNaN(since.getTime())) conditions.push(gte(securityAuditEvents.createdAt, since));

    const query = db.select({
      eventType: securityAuditEvents.eventType,
      severity: securityAuditEvents.severity,
      count: count(),
    }).from(securityAuditEvents);

    const filtered = conditions.length > 0 ? query.where(and(...conditions)) : query;
    return await filtered.groupBy(securityAuditEvents.eventType, securityAuditEvents.severity);
  }

  async createSessionAudit(session: InsertSessionAudit): Promise<SessionAuditRecord> {
    const [result] = await db.insert(sessionAudit).values(session).returning();
    return result;
  }

  async getActiveSessions(userId: string): Promise<SessionAuditRecord[]> {
    return await db.select().from(sessionAudit).where(and(eq(sessionAudit.userId, userId), isNull(sessionAudit.revokedAt))).orderBy(desc(sessionAudit.lastSeenAt)).limit(500);
  }

  async getSessionAuditByTenant(tenantId: string): Promise<SessionAuditRecord[]> {
    return await db.select().from(sessionAudit).where(and(eq(sessionAudit.tenantId, tenantId), isNull(sessionAudit.revokedAt))).orderBy(desc(sessionAudit.lastSeenAt)).limit(1000);
  }

  /** Live session count. The list above caps at 1000, so its length is a page
   *  size — the roles console's "Active Sessions" tile folded over it and
   *  stopped counting there. Same predicate, counted in the database. */
  async countActiveSessionsByTenant(tenantId: string): Promise<number> {
    const [row] = await db.select({ n: sql<number>`COUNT(*)::int` }).from(sessionAudit)
      .where(and(eq(sessionAudit.tenantId, tenantId), isNull(sessionAudit.revokedAt)));
    return Number(row?.n) || 0;
  }

  async updateSessionLastSeen(sessionId: string): Promise<void> {
    await db.update(sessionAudit).set({ lastSeenAt: new Date() }).where(eq(sessionAudit.sessionId, sessionId));
  }

  async revokeSession(sessionId: string, revokedBy: string, reason?: string): Promise<void> {
    await db.update(sessionAudit).set({
      revokedAt: new Date(),
      revokedBy,
      revokeReason: reason || 'Manual revocation',
    }).where(eq(sessionAudit.sessionId, sessionId));
  }

  async revokeAllUserSessions(userId: string, revokedBy: string, excludeSessionId?: string): Promise<number> {
    const conditions: any[] = [eq(sessionAudit.userId, userId), isNull(sessionAudit.revokedAt)];
    if (excludeSessionId) conditions.push(ne(sessionAudit.sessionId, excludeSessionId));
    const countRows = await db.select({ id: sessionAudit.id }).from(sessionAudit).where(and(...conditions));
    if (countRows.length === 0) return 0;
    await db.update(sessionAudit).set({
      revokedAt: new Date(),
      revokedBy,
      revokeReason: 'Bulk session revocation',
    }).where(and(...conditions));
    // Marking sessionAudit.revokedAt alone does NOT log the other devices out —
    // isAuthenticated validates the connect-pg-simple session row, not the audit
    // marker. Actually delete the user's session-store rows (except the current
    // one) so "log out all other devices" takes effect immediately. Mirrors the
    // proven password-change revocation in localAuth (native + passport shapes).
    try {
      if (excludeSessionId) {
        await db.execute(sql`
          DELETE FROM sessions
          WHERE sid <> ${excludeSessionId}
            AND (sess->>'nativeUserId' = ${userId} OR sess->'passport'->>'user' = ${userId} OR sess->'passport'->'user'->'claims'->>'sub' = ${userId})
        `);
      } else {
        await db.execute(sql`
          DELETE FROM sessions
          WHERE sess->>'nativeUserId' = ${userId} OR sess->'passport'->>'user' = ${userId} OR sess->'passport'->'user'->'claims'->>'sub' = ${userId}
        `);
      }
    } catch (err: any) {
      // Best-effort: the audit rows are already marked; a store-cleanup failure
      // must not fail the whole revoke-all.
      dbLog.warn(`revokeAllUserSessions: session-store cleanup failed: ${err?.message ?? String(err)}`);
    }
    return countRows.length;
  }

  // API Key Management stubs
  async createApiKey(_key: InsertApiKey): Promise<ApiKey> { throw new Error("Not implemented"); }
  async getApiKeys(_tenantId: string): Promise<ApiKey[]> { return []; }
  async getApiKeyByHash(_keyHash: string): Promise<ApiKey | undefined> { return undefined; }
  async revokeApiKey(_id: string, _revokedBy: string): Promise<void> { throw new Error("Not implemented"); }
  async updateApiKeyLastUsed(_id: string): Promise<void> { throw new Error("Not implemented"); }

  // IP Access Rules stubs
  async createIpAccessRule(_rule: InsertIpAccessRule): Promise<IpAccessRule> { throw new Error("Not implemented"); }
  async getIpAccessRules(_tenantId: string): Promise<IpAccessRule[]> { return []; }
  async getActiveIpAccessRules(_tenantId: string): Promise<IpAccessRule[]> { return []; }
  async updateIpAccessRule(_id: string, _rule: Partial<IpAccessRule>): Promise<IpAccessRule | undefined> { return undefined; }
  async deleteIpAccessRule(_id: string): Promise<void> { throw new Error("Not implemented"); }
  async checkIpAccess(_tenantId: string, _ipAddress: string): Promise<{ allowed: boolean; rule?: IpAccessRule }> { return { allowed: true }; }

  // Compliance Frameworks stubs
  async getComplianceFrameworks(_tenantId?: string): Promise<ComplianceFramework[]> { return []; }
  async createComplianceFramework(_framework: InsertComplianceFramework): Promise<ComplianceFramework> { throw new Error("Not implemented"); }
  async getComplianceReports(_tenantId?: string): Promise<ComplianceReport[]> { return []; }
  async createComplianceReport(_report: InsertComplianceReport): Promise<ComplianceReport> { throw new Error("Not implemented"); }
  async updateComplianceReport(_id: string, _data: Partial<ComplianceReport>): Promise<ComplianceReport | undefined> { return undefined; }

  // Entity Profiling stubs
  async getEntityProfiles(_tenantId: string, _filters?: any): Promise<EntityProfile[]> { return []; }
  async getEntityProfileCount(_tenantId: string, _filters?: any): Promise<number> { return 0; }
  async getEntityProfile(_id: string): Promise<EntityProfile | undefined> { return undefined; }
  async getEntityProfileByValue(_tenantId: string, _entityType: string, _normalizedValue: string): Promise<EntityProfile | undefined> { return undefined; }
  async getEntityProfilesByValues(_tenantId: string, _entityType: string, _normalizedValues: string[]): Promise<EntityProfile[]> { return []; }
  async createEntityProfile(_profile: InsertEntityProfile): Promise<EntityProfile> { throw new Error("Not implemented"); }
  async updateEntityProfile(_id: string, _data: Partial<EntityProfile>): Promise<EntityProfile> { throw new Error("Not implemented"); }
  async deleteEntityProfile(_id: string): Promise<void> {}
  async getEntitySightings(_entityProfileId: string): Promise<EntitySighting[]> { return []; }
  async createEntitySighting(_sighting: InsertEntitySighting): Promise<EntitySighting> { throw new Error("Not implemented"); }
  async createEntitySightings(_sightings: InsertEntitySighting[]): Promise<EntitySighting[]> { return []; }
  async getEntityProfilingConfigs(_tenantId: string): Promise<EntityProfilingConfig[]> { return []; }
  async getEntityProfilingConfig(_id: string): Promise<EntityProfilingConfig | undefined> { return undefined; }
  async createEntityProfilingConfig(_config: InsertEntityProfilingConfig): Promise<EntityProfilingConfig> { throw new Error("Not implemented"); }
  async updateEntityProfilingConfig(_id: string, _data: Partial<EntityProfilingConfig>): Promise<EntityProfilingConfig> { throw new Error("Not implemented"); }
  async deleteEntityProfilingConfig(_id: string): Promise<void> {}

  // Core SIEM stubs (production uses DatabaseStorage)
  async createTenant(_t: any): Promise<any> { throw new Error("Not implemented"); }
  async getTenants(_filter?: any): Promise<any[]> { return []; }
  async getTenantById(_id: string): Promise<any> { return undefined; }
  async updateTenant(_id: string, _data: any): Promise<any> { throw new Error("Not implemented"); }
  async ensureTenantForUser(_userId: string, _email: string): Promise<any> { throw new Error("Not implemented"); }
  async getTenantByBindplaneAgentId(_id: string): Promise<any> { return undefined; }
  async getTenantByFluentbitAgentId(_id: string): Promise<any> { return undefined; }
  async getAllUsers(_tenantId?: string): Promise<any[]> { return []; }
  async updateUser(_id: string, _data: any): Promise<any> { throw new Error("Not implemented"); }
  async registerAuthFailure(_id: string, _threshold?: number, _lockMs?: number): Promise<{ loginAttempts: number; lockedUntil: Date | null }> { throw new Error("Not implemented"); }
  async deleteUser(_id: string): Promise<void> {}
  async upsertUser(_data: any): Promise<any> { throw new Error("Not implemented"); }
  async createOffense(_o: any): Promise<any> { throw new Error("Not implemented"); }
  async createOffenses(_o: any[]): Promise<any[]> { return []; }
  async getOffenses(_filter?: any): Promise<any[]> { return []; }
  async getOffense(_id: string): Promise<any> { return undefined; }
  async updateOffense(_id: string, _data: any): Promise<any> { throw new Error("Not implemented"); }
  async deleteOffense(_id: string, _tenantId?: string, _deletedBy?: string): Promise<void> {}
  async listDeletedOffenses(_tenantId?: string, _limit?: number): Promise<any[]> { return []; }
  async restoreOffense(_offenseId: string, _tenantId?: string): Promise<boolean> { return false; }
  async getOffensesByThreatId(_id: string): Promise<any[]> { return []; }
  async createOffenseNote(_n: any): Promise<any> { throw new Error("Not implemented"); }
  async getOffenseNotes(_offenseId: string): Promise<any[]> { return []; }
  async getOffenseNote(_id: string): Promise<any> { return undefined; }
  async updateOffenseNote(_id: string, _data: any): Promise<any> { throw new Error("Not implemented"); }
  async deleteOffenseNote(_id: string, _tenantId?: string): Promise<void> {}
  async createNoteAttachment(_a: any): Promise<any> { throw new Error("Not implemented"); }
  async getNoteAttachments(_noteId: string): Promise<any[]> { return []; }
  async getNoteAttachment(_id: string): Promise<any> { return undefined; }
  async deleteNoteAttachment(_id: string): Promise<void> {}
  async getAttachmentsByOffense(_offenseId: string): Promise<any[]> { return []; }
  async getAiAccessibleNotes(_tenantId: string): Promise<any[]> { return []; }
  async createOffenseArtifact(_a: any): Promise<any> { throw new Error("Not implemented"); }
  async getOffenseArtifacts(_offenseId: string): Promise<any[]> { return []; }
  async getOffenseArtifact(_id: string): Promise<any> { return undefined; }
  async updateOffenseArtifact(_id: string, _data: any): Promise<any> { throw new Error("Not implemented"); }
  async getAllArtifacts(_tenantId: string): Promise<any[]> { return []; }
  async getArtifactStats(_tenantId?: string): Promise<{ total: number; malicious: number; threatIntelMatches: number; expiringSoon: number }> { return { total: 0, malicious: 0, threatIntelMatches: 0, expiringSoon: 0 }; }
  async linkLogToOffense(_logId: string, _offenseId: string): Promise<void> {}
  async getLogsByOffense(_offenseId: string): Promise<any[]> { return []; }
  async getLogsByOffenseCount(_offenseId: string): Promise<number> { return 0; }
  async createAlertRule(_r: any): Promise<any> { throw new Error("Not implemented"); }
  async getAlertRules(_tenantId?: string): Promise<any[]> { return []; }
  async getAlertRule(_id: string): Promise<any> { return undefined; }
  async updateAlertRule(_id: string, _data: any): Promise<any> { throw new Error("Not implemented"); }
  async deleteAlertRule(_id: string, _tenantId?: string): Promise<void> {}
  async createSecurityLog(_l: any): Promise<any> { throw new Error("Not implemented"); }
  async createSecurityLogBatch(_logs: any[]): Promise<any[]> { return []; }
  async getSecurityLogs(_filter?: any): Promise<any[]> { return []; }
  async getSecurityLog(_id: string): Promise<any> { return undefined; }
  async getSecurityLogsPaginated(_opts: any): Promise<any> { return { logs: [], total: 0, page: 1, totalPages: 1 }; }
  async updateSecurityLog(_id: string, _data: any): Promise<any> { throw new Error("Not implemented"); }
  async deleteSecurityLog(_id: string, _tenantId?: string): Promise<void> {}
  async createSystemSecurity(_s: any): Promise<any> { throw new Error("Not implemented"); }
  async getSystemSecurity(_tenantId?: string): Promise<any> { return undefined; }
  async updateSystemSecurity(_tenantId: string, _data: any): Promise<any> { throw new Error("Not implemented"); }
  async enableSystemLockdown(_tenantId: string, _userId: string, _allowSelfDeletion?: boolean): Promise<any> { throw new Error("Not implemented"); }
  async disableSystemLockdown(_tenantId: string, _opts?: { emergencyCode?: string; bypass?: boolean }): Promise<any> { throw new Error("Not implemented"); }
  async createRole(_r: any): Promise<any> { throw new Error("Not implemented"); }
  async getRoles(_tenantId?: string): Promise<any[]> { return []; }
  async getRole(_id: string): Promise<any> { return undefined; }
  async updateRole(_id: string, _data: any): Promise<any> { throw new Error("Not implemented"); }
  async deleteRole(_id: string): Promise<void> {}
  async createRetentionPolicy(_p: any): Promise<any> { throw new Error("Not implemented"); }
  async getRetentionPolicies(_tenantId: string): Promise<any[]> { return []; }
  async getRetentionPolicy(_id: string): Promise<any> { return undefined; }
  async getDefaultRetentionPolicy(): Promise<any> { return undefined; }
  async getRetentionPolicyForTenant(_tenantId: string): Promise<any> { return undefined; }
  async getEffectiveRetentionPolicies(_tenantIds: string[]): Promise<Map<string, any>> { return new Map(); }
  async updateRetentionPolicy(_id: string, _data: any): Promise<any> { throw new Error("Not implemented"); }
  async updateRetentionPolicyWithTenantCheck(_id: string, _tenantId: string, _data: any): Promise<any> { throw new Error("Not implemented"); }
  async deleteRetentionPolicy(_id: string, _tenantId?: string): Promise<void> {}
  async deleteRetentionPolicyWithTenantCheck(_id: string, _tenantId: string): Promise<any> { return undefined; }
  async createNotificationChannel(_c: any): Promise<any> { throw new Error("Not implemented"); }
  async getNotificationChannels(_tenantId: string): Promise<any[]> { return []; }
  async getNotificationChannel(_id: string): Promise<any> { return undefined; }
  async updateNotificationChannel(_id: string, _data: any): Promise<any> { throw new Error("Not implemented"); }
  async deleteNotificationChannel(_id: string, _tenantId?: string): Promise<void> {}
  async createCustomDashboard(_d: any): Promise<any> { throw new Error("Not implemented"); }
  async getCustomDashboards(_tenantId: string, _userId?: string): Promise<any[]> { return []; }
  async getCustomDashboard(_id: string): Promise<any> { return undefined; }
  async updateCustomDashboard(_id: string, _data: any): Promise<any> { throw new Error("Not implemented"); }
  async deleteCustomDashboard(_id: string, _tenantId?: string): Promise<void> {}
  async shareDashboard(_access: any): Promise<any> { throw new Error("Not implemented"); }
  async getUserDashboardAccess(_userId: string, _tenantId: string): Promise<any[]> { return []; }
  async getDashboardShares(_dashboardId: string): Promise<any[]> { return []; }
  async updateDashboardShare(_id: string, _data: any): Promise<any> { throw new Error("Not implemented"); }
  async revokeDashboardShare(_id: string): Promise<void> {}
  async createDashboardWidget(_w: any): Promise<any> { throw new Error("Not implemented"); }
  async getDashboardWidgets(_dashboardId: string): Promise<any[]> { return []; }
  async getDashboardWidget(_id: string): Promise<any> { return undefined; }
  async updateDashboardWidget(_id: string, _data: any): Promise<any> { throw new Error("Not implemented"); }
  async deleteDashboardWidget(_id: string): Promise<void> {}
  async deleteDashboardWidgets(_dashboardId: string): Promise<void> {}
  async createNetworkAsset(_a: any): Promise<any> { throw new Error("Not implemented"); }
  async getNetworkAssets(_tenantId: string, _filter?: any): Promise<any[]> { return []; }
  async countNetworkAssets(_tenantId?: string, _filter?: any): Promise<number> { return 0; }
  async getNetworkAsset(_id: string): Promise<any> { return undefined; }
  async getNetworkAssetByHostname(_tenantId: string, _hostname: string): Promise<any> { return undefined; }
  async updateNetworkAsset(_id: string, _data: any): Promise<any> { throw new Error("Not implemented"); }
  async deleteNetworkAsset(_id: string, _tenantId?: string): Promise<void> {}
  async getVulnerabilityFindings(_tenantId: string, _filters?: any): Promise<any[]> { return []; }
  async getVulnerabilityFindingSummary(_tenantId: string, _filters?: any): Promise<any> { return { total: 0, critical: 0, high: 0, medium: 0, low: 0, hostsAffected: 0 }; }
  async getVulnerabilityFindingsByHost(_tenantId: string): Promise<any[]> { return []; }
  async getVulnerabilityOverview(_tenantId: string): Promise<VulnerabilityOverview> {
    return { topCves: [], topPackages: [], topHosts: [], bySource: [], trend: [], fixability: { withFix: 0, withoutFix: 0, criticalWithFix: 0, highWithFix: 0 }, oldest: [] };
  }
  async getNetworkAssetInventoryByHostnames(_tenantId: string, _hostnames: string[]): Promise<any[]> { return []; }
  async createVulnerabilityFinding(_f: any): Promise<any> { throw new Error("Not implemented"); }
  async updateVulnerabilityFinding(_id: string, _data: any): Promise<any> { throw new Error("Not implemented"); }
  async createNetworkSegment(_s: any): Promise<any> { throw new Error("Not implemented"); }
  async getNetworkSegments(_tenantId: string): Promise<any[]> { return []; }
  async getNetworkSegment(_id: string): Promise<any> { return undefined; }
  async updateNetworkSegment(_id: string, _data: any): Promise<any> { throw new Error("Not implemented"); }
  async setNetworkSegmentsParent(_ids: string[], _parentId: string): Promise<void> {}
  async deleteNetworkSegment(_id: string, _tenantId?: string): Promise<void> {}
  async getAssetsBySegment(_segmentId: string): Promise<any[]> { return []; }
  async getMobileDevices(_userId: string): Promise<any[]> { return []; }
  async registerMobileDevice(_data: any): Promise<any> { throw new Error("Not implemented"); }
  async deleteMobileDevice(_id: string): Promise<void> {}
  async createOnboardingProgress(_p: any): Promise<any> { throw new Error("Not implemented"); }
  async getOnboardingProgress(_userId: string): Promise<any> { return undefined; }
  async updateOnboardingProgress(_id: string, _data: any): Promise<any> { throw new Error("Not implemented"); }
  async completeOnboardingStep(_userId: string, _stepNumber: number, _stepData?: any): Promise<any> { throw new Error("Not implemented"); }
  async resetOnboardingProgress(_userId: string): Promise<any> { throw new Error("Not implemented"); }
  async getHighSeverityInsights(_tenantId: string, _threshold: string): Promise<any[]> { return []; }

  async deleteOffenseArtifact(_id: string, _tenantId?: string): Promise<void> {}
  async updateMobileDevice(_id: string, _data: any): Promise<any> { throw new Error("Not implemented"); }


}

export const storage = new DatabaseStorage();
