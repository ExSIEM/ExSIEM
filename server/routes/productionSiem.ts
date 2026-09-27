import { Router, Request, Response } from "express";
import { db, pool } from "../db";
import { recordRuleVersion, listRuleVersions, getRuleVersion, actorFromRequest, VERSIONED_RULE_FIELDS } from "../ruleVersioning";
import { correlationRuleToSigma, correlationRulesToSigma, sigmaExportFilename } from "../sigmaExporter";
import { workerId, getClusterStats } from "../cluster";

/**
 * Node-wide events/sec.
 *
 * batchLogWriter's counters are PROCESS-LOCAL, and ingest runs in the
 * `[ingest]` workers that own the syslog/NetFlow/Beats sockets — never in the
 * `[api]` worker serving an HTTP request. Reading the local writer here
 * therefore returned 0 whenever the poll landed on a non-ingesting worker,
 * which on a 4-worker node is most of the time.
 *
 * Falls back to the local writer when the cluster reports nothing, which is the
 * correct answer for a single-process run: there, this process IS the ingester.
 */
function liveEventsPerSecond(): number {
  return getClusterStats().totalEps || batchLogWriter.getStats().eventsPerSecond || 0;
}
import { reattributeUnknownSources, countUnknownSources } from "../unknownSourceReattribution";
import { isIpOrCidr, blankToUndefined, IP_OR_CIDR_MESSAGE } from "@shared/netAddress";
import { isAuthenticated } from "../auth";
import { requireContentDev, requireAdmin, requireAnalyst, effectiveRoleFor } from "../rbac";
import { canViewPlatformTelemetry, telemetryScopeFor } from "../platformTelemetryScope";
import { createChildLogger } from "../logger";
import { encryptWebhookEndpoint, decryptWebhookEndpoint, requestTenantId } from "../security";
import { encryptConfigSecrets } from "../integrationRoutes";
import { isSafeRegex } from "../customParserEngine";
import { backtestCorrelationRule, backtestDays } from "../ruleBacktest";
import { recordAlertFeedback, correlationRuleStats } from "../alertFeedback";
import { isValidIp } from "../activeResponse";
import { ALL_AI_SECURITY_RULES, aiRuleCoverage } from "../aiSecurityRules";
import { batchLogWriter } from "../batchLogWriter";
import { normalizeLog } from "../logNormalizer";
import { CacheService } from "../cacheService";
import { pollSourceById, validateCloudApiEndpoint, isAllowedCloudApiUrl, encryptPollCredentials, decryptPollCredentials, mergePollCredentialSecrets } from "../cloudApiPoller";
import { guardedFetch } from "../lib/ssrfGuard";
import { maskModel } from "../lib/aiModelMask";
import { storage, escapeLike } from "../storage";

/** Upper bound on the count(*) behind paginated log lists — see /logs. */
const LOG_COUNT_CAP = 100_000;

const siemLog = createChildLogger("siem-routes");
import { enforceTenantIsolation, configTenantId, auditLog, SecurityEvents, apiLimiter, aiSearchLimiter } from "../security";
import { requireScope } from "../apiKeyService";
import { claudeService } from "../claudeService";
import { aiModelProvider, AI_TASK_TYPES, type AITaskType } from "../aiModelProvider";
import { parseNlSearchIntent, NL_SEARCH_SYSTEM_PROMPT } from "../lib/nlSearchIntent";
import { executeNlIntentSearch, type NlSearchOutcome } from "../nlSearchExecutor";
import { getBudgetStatus, setMonthlyBudget } from "../aiTokenBudget";
import {
  logIngestionSources,
  alerts,
  alertNotes,
  correlationRules,
  complianceReports,
  complianceReportRuns,
  integrationConnectors,
  slaConfigurations,
  mitreAttackTechniques,
  securityLogs,
  aiTaskAssignments,
  aiModels,
  dataFields,
  tenants,
  logOffenseMapping,
  offenses,
  networkAssets,
  type AiTaskAssignment,
  insertAiTaskAssignmentSchema,
  insertDataFieldSchema,
  DATA_FIELD_CATEGORIES,
  DATA_FIELD_DATA_TYPES
} from "@shared/schema";
import { BUILT_IN_DATA_FIELDS, BUILT_IN_DATA_FIELD_COUNT } from "../dataFieldCatalog";
import { discoverFieldsForTenant } from "../fieldDiscovery";
import { eq, and, or, desc, asc, sql, ilike, inArray, gte, lte, count, isNull } from "drizzle-orm";
import { invalidateCaseSlaPolicyCache } from "../caseRoutes";

/**
 * The tenant predicate for a by-id route: the caller's WORKSPACE, not their role.
 *
 * WHY IT TAKES THE REQUEST. The helper this replaces took (column,
 * isSuperAdmin, tenantId) and returned undefined for ANY superadmin — the
 * aggregate-view behaviour, correct only when the operator actually asked for
 * the aggregate view, and it could not tell: `isSuperAdmin` is a role and the
 * aggregate view is a selection. XTEN-001 was that gap on the source LIST, and
 * the same gap sat on nine by-id routes behind it: with "Audit
 * Tenant Alpha" selected, a superadmin could still read, edit, DELETE or rotate
 * the ingest token of a Default Organization source by pasting its id, because
 * the only tenant condition in the query had evaluated to undefined.
 *
 * This is not a new rule. assertTenantAccess() in server/security.ts has
 * enforced exactly it since B50-UI-003 — "a superadmin's by-id reach follows
 * their WORKSPACE, not their role alone… an object outside it is 404, exactly
 * as it is for a normal user. Cross-tenant access remains available
 * deliberately through the 'All tenants' aggregate view." These routes filter in
 * SQL rather than calling that helper, so they never inherited it. Same rule,
 * expressed where these queries can use it.
 *
 * The aggregate view is `req.viewAllTenants` (or a null `req.tenantId`), NOT
 * whatever requestTenantId() returns — that helper deliberately falls back to
 * the caller's own tenant, so it can never report the aggregate view.
 */
export function workspacePredicate(column: any, req: any) {
  const isSuperAdmin = (req as any).isSuperAdmin === true;
  const selected = (req as any).tenantId ?? null;
  // The explicit "All tenants" entry — the one place cross-tenant by-id reach
  // is intended.
  if (isSuperAdmin && ((req as any).viewAllTenants === true || selected === null)) return undefined;
  const tenantId = selected ?? (req as any).user?.tenantId ?? null;
  if (!tenantId) throw new Error("tenant context required but absent at query time");
  return eq(column, tenantId);
}
import { randomBytes, createHash, timingSafeEqual } from "crypto";
import { z } from "zod";

// Log-source ingest/webhook tokens are stored HASHED at rest (like api_keys),
// not plaintext — a DB-read compromise (SQLi row dump, backup leak) must not
// yield live, replayable ingest tokens for every tenant. Stored form is
// `sha256:<hex>`; the sentinel prefix distinguishes a hashed value from a legacy
// plaintext token (both are 64 hex chars) so the ingest path can dual-read during
// migration and the backfill stays idempotent.
function hashSourceToken(token: string): string {
  return "sha256:" + createHash("sha256").update(token).digest("hex");
}
// Constant-time verification of a presented raw token against the stored value.
// Accepts a hashed value (compare to the presented token's hash) or, for a
// not-yet-backfilled row, a legacy plaintext value.
function verifySourceToken(presented: string, stored: string | null | undefined): boolean {
  if (!stored || !presented) return false;
  const expected = stored.startsWith("sha256:") ? hashSourceToken(presented) : presented;
  if (expected.length !== stored.length) return false;
  try { return timingSafeEqual(Buffer.from(expected), Buffer.from(stored)); } catch { return false; }
}
import os from "os";
import { promises as fsp } from "fs";
import { unsupportedRuleFieldUses } from "../dataFieldCatalog";
import { rejectedRegexConditions } from "../realtimePipeline";
import {
  parseMultipleSigmaYaml,
  convertSigmaToCorrelationRule,
  importSigmaRules,
  listSigmaImportedRules,
} from "../sigmaImporter";

const router = Router();

// Apply rate limiting to all SIEM API routes (webhook/ingest paths have their own higher limits below)
router.use(apiLimiter);

// ===== VALIDATION SCHEMAS (aligned with database enums) =====

// Log source ingestion types map to DB enum: syslog_udp, syslog_tcp, syslog_tls,
// webhook, agent, cloud_api, file_watch, kafka, beats
const LOG_SOURCE_TYPES = ['syslog_udp', 'syslog_tcp', 'syslog_tls', 'webhook', 'agent', 'cloud_api', 'file_watch', 'kafka', 'beats'] as const;
const PARSER_TYPES = ['auto', 'syslog_rfc3164', 'syslog_rfc5424', 'json', 'cef', 'leef', 'csv', 'regex', 'grok'] as const;

export const logSourceCreateSchema = z.object({
  name: z.string().min(1).max(255),
  description: z.string().max(500).optional(),
  sourceType: z.enum(LOG_SOURCE_TYPES),
  listenPort: z.number().int().min(1).max(65535).optional(),
  parserType: z.enum(PARSER_TYPES).optional().default('auto'),
  isEnabled: z.boolean().optional().default(true),
  // The client always sends apiEndpoint, blanking it to "" for non-cloud_api
  // source types. A bare .url() rejected "", so creating/editing any syslog/
  // webhook/agent source 400'd. Treat "" as unset (→ undefined) before .url().
  apiEndpoint: z.preprocess((v) => (v === "" ? undefined : v), z.string().url().max(2048).optional().nullable()),
  // Device IP / CIDR — a real logIngestionSources column (source_ip). Without it
  // here zod stripped the client's value, so the IP silently vanished on write.
  //
  // The form and the CSV import instructions both label this "Device IP address or
  // CIDR", but it was validated as `z.string().max(255)` — any text at all. So
  // `POST /api/siem/log-sources {"sourceIp":"not-an-ip"}` returned 201 and the
  // source read back the garbage, and PATCH would happily overwrite a correct
  // value with more of it. The UI's label was the contract; now the schema is.
  // Blank preprocesses to undefined so the field stays genuinely optional — the
  // client binds "" for an untouched input, and "" must mean "not provided"
  // rather than "provided, and invalid".
  sourceIp: z.preprocess(
    blankToUndefined,
    z.string().max(255).refine(isIpOrCidr, { message: `sourceIp ${IP_OR_CIDR_MESSAGE}` }).optional().nullable(),
  ),
  pollIntervalMinutes: z.number().int().min(1).max(1440).optional().default(5),
  pollCredentials: z.object({
    authType: z.enum(["none", "bearer", "api_key", "basic", "custom"]).default("none"),
    token: z.string().max(2048).optional(),
    apiKeyHeader: z.string().max(256).optional(),
    apiKeyValue: z.string().max(2048).optional(),
    username: z.string().max(256).optional(),
    password: z.string().max(2048).optional(),
    customHeaders: z.record(z.string().max(2048)).optional(),
    eventsPath: z.string().max(256).optional(),
    timestampField: z.string().max(128).optional(),
    messageField: z.string().max(128).optional(),
    cursorField: z.string().max(128).optional(),
    cursorParam: z.string().max(128).optional(),
  }).optional().nullable(),
});

export const logSourceUpdateSchema = logSourceCreateSchema.partial().extend({
  status: z.enum(['active', 'paused', 'error', 'configuring']).optional(),
});

// Alert severity: critical, high, medium, low, informational
// Alert status: new, acknowledged, investigating, escalated, resolved, closed, false_positive
const alertCreateSchema = z.object({
  title: z.string().min(1).max(500),
  description: z.string().max(5000).optional(),
  severity: z.enum(['critical', 'high', 'medium', 'low', 'informational']),
  category: z.enum(['malware', 'intrusion', 'phishing', 'dos', 'data_exfil', 'policy_violation', 'reconnaissance', 'other']),
  sourceRuleId: z.string().uuid().optional(),
  mitreTechniqueIds: z.array(z.string()).optional(),
  threatScore: z.number().min(0).max(100).optional(),
  confidenceScore: z.number().min(0).max(100).optional(),
});

const alertUpdateSchema = z.object({
  title: z.string().min(1).max(500).optional(),
  description: z.string().max(5000).optional(),
  severity: z.enum(['critical', 'high', 'medium', 'low', 'informational']).optional(),
  status: z.enum(['new', 'acknowledged', 'investigating', 'escalated', 'resolved', 'closed', 'false_positive']).optional(),
  assignedTo: z.string().uuid().optional(),
  category: z.enum(['malware', 'intrusion', 'phishing', 'dos', 'data_exfil', 'policy_violation', 'reconnaissance', 'other']).optional()
});

const alertNoteSchema = z.object({
  content: z.string().min(1).max(10000)
});

const alertEscalateSchema = z.object({
  escalatedTo: z.string().max(255).optional(),
  reason: z.string().max(1000).optional()
});

// Reject unsafe/catastrophic-backtracking regexes in any condition array. Applied
// to BOTH `conditions` and `ruleLogic.conditions`: the persisted rule takes
// whichever is non-empty (`conditions?.length ? conditions : ruleLogic.conditions`),
// so guarding only the top-level array let a caller smuggle a ReDoS pattern through
// `ruleLogic.conditions` (empty top-level → strict gate a no-op) that then compiles
// onto the shared ingest hot path — a cross-tenant DoS. Both paths are now gated.
const refineRegexConditions = (conds: Array<Record<string, unknown>>, ctx: z.RefinementCtx) => {
  conds.forEach((cond, i) => {
    const op = cond.operator as string | undefined;
    const val = cond.value as string | undefined;
    if ((op === "regex" || op === "not_regex") && val && !isSafeRegex(val)) {
      ctx.addIssue({ code: z.ZodIssueCode.custom, message: `Condition ${i}: unsafe or invalid regex pattern`, path: [i, "value"] });
    }
  });
};

const correlationRuleSchema = z.object({
  name: z.string().min(1).max(255),
  description: z.string().max(2000).optional(),
  ruleType: z.enum(['threshold', 'sequence', 'aggregation', 'pattern_match', 'baseline_deviation']).optional().default('threshold'),
  isEnabled: z.boolean().optional().default(true),
  severity: z.enum(['critical', 'high', 'medium', 'low']).optional().default('medium'),
  category: z.string().max(100).optional().default('threat_detection'),
  conditions: z.array(z.record(z.unknown())).optional().default([]).superRefine(refineRegexConditions),
  timeWindow: z.number().int().min(1).max(86400).optional().default(300),
  threshold: z.number().int().min(1).optional().default(1),
  mitreTechniqueIds: z.array(z.string()).optional(),
  mitreAttackIds: z.array(z.string()).optional(),
  // Grouping. The engine has always supported both — realtimePipeline reads
  // `ruleLogic.groupBy` and `ruleLogic.uniqueField` — but neither was declared
  // here, at the top level or inside ruleLogic, and zod strips what it does not
  // declare. So every authoring shape was accepted with a 201 and silently
  // stripped, and a rule meaning "5 failed logins PER USER" stored as "5 failed
  // logins" and fired on five different users' single failures.
  //
  // Two knock-on effects this closes. The handlers below pass `d.groupBy` and
  // `d.uniqueField` to unsupportedRuleFieldUses() — the V87-001 guard against a
  // field the engine cannot group by — and both arguments were structurally
  // always undefined, so that half of the guard could never fire. And the
  // authoring UI had no way to express grouping at all through this API.
  //
  // Declared in BOTH positions because both are in use: the handlers validate
  // the top-level form, the engine reads the ruleLogic form, and an explicit
  // top-level value wins when a payload carries both.
  // `null` is an explicit CLEAR on PATCH ("stop grouping"); absent means
  // "leave it alone". Without nullable() the only way to remove a grouping was
  // to resend the whole ruleLogic, and a PATCH { uniqueField: null } was a 400.
  groupBy: z.string().max(100).nullable().optional(),
  uniqueField: z.string().max(100).nullable().optional(),
  // Support for custom expression logic
  ruleLogic: z.object({
    conditions: z.array(z.record(z.unknown())).optional().default([]).superRefine(refineRegexConditions),
    timeWindow: z.number().optional().default(300),
    threshold: z.number().optional().default(1),
    groupBy: z.string().max(100).nullable().optional(),
    uniqueField: z.string().max(100).nullable().optional(),
    customExpression: z.string().max(10000).optional().default("")
  }).optional()
});

const complianceReportSchema = z.object({
  name: z.string().min(1).max(255),
  description: z.string().max(2000).optional(),
  framework: z.enum(['soc2', 'hipaa', 'pci_dss', 'nist_csf', 'iso27001', 'gdpr', 'cis_controls', 'custom']).default('custom'),
  frameworkVersion: z.string().max(50).optional(),
  isScheduled: z.boolean().optional().default(false),
  scheduleFrequency: z.enum(['daily', 'weekly', 'monthly', 'quarterly', 'annually']).optional(),
  // The scheduler emails `email_recipients`, but no request could ever set the
  // column (zod stripped it; there was no PATCH route) — every scheduled
  // compliance report was generated and "dispatched" to nobody. Admin-only at
  // the route (a recipient list is a mail-out of the tenant's attestation).
  emailRecipients: z.array(z.string().email().max(254)).max(50).optional(),
});

const complianceGenerateSchema = z.object({
  periodStart: z.string().optional(),
  periodEnd: z.string().optional()
});

// Integration connector status: active, error, disabled, configuring
const integrationConnectorSchema = z.object({
  name: z.string().min(1).max(255),
  description: z.string().max(2000).optional(),
  provider: z.enum(['slack', 'discord', 'teams', 'telegram', 'mattermost', 'email_smtp', 'custom_webhook', 'jira', 'servicenow', 'pagerduty', 'opsgenie', 'ntfy', 'twilio']),
  connectorType: z.enum(['ticketing', 'notification', 'threat_intel', 'siem_export', 'soar', 'email', 'sms', 'chat']).optional().default('notification'),
  config: z.record(z.unknown()).optional().default({}),
  isEnabled: z.boolean().optional().default(true),
  apiEndpoint: z.string().url().optional(),
  apiVersion: z.string().max(50).optional(),
  rateLimit: z.number().int().min(1).optional(),
});

// SLA configuration aligned with slaConfigurations DB table columns
const slaConfigSchema = z.object({
  name: z.string().min(1).max(255),
  description: z.string().max(2000).optional(),
  criticalResponseMinutes: z.number().int().min(1).optional().default(15),
  highResponseMinutes: z.number().int().min(1).optional().default(60),
  mediumResponseMinutes: z.number().int().min(1).optional().default(240),
  lowResponseMinutes: z.number().int().min(1).optional().default(480),
  criticalResolutionMinutes: z.number().int().min(1).optional().default(240),
  highResolutionMinutes: z.number().int().min(1).optional().default(480),
  mediumResolutionMinutes: z.number().int().min(1).optional().default(1440),
  lowResolutionMinutes: z.number().int().min(1).optional().default(2880),
  businessHoursOnly: z.boolean().optional().default(true),
  isDefault: z.boolean().optional().default(false),
});

const webhookLogSchema = z.object({
  timestamp: z.string().optional(),
  message: z.string().max(10000).optional(),
  // Accept any level string; the handler normalizes it to the security_logs enum.
  // The old strict enum both rejected common aliases outright ("warning"/"notice"/
  // "fatal" → whole event dropped) and accepted "critical", which was then stored
  // verbatim (out of the level enum) and routed to the LOW-priority lane.
  level: z.string().max(20).optional(),
  source: z.string().max(255).optional(),
  metadata: z.record(z.unknown()).optional()
}).passthrough();

const aiLogSearchSchema = z.object({
  query: z.string().min(1).max(1000),
  storageBackend: z.enum(['local', 's3', 'gcs', 'azure', 'minio']).optional().default('local'),
  dateRange: z.object({
    start: z.string().optional(),
    end: z.string().optional()
  }).optional(),
  maxResults: z.number().int().min(1).max(1000).optional().default(100)
});

// ===== HELPER FUNCTIONS =====


async function verifyAlertTenantOwnership(alertId: string, tenantId: string): Promise<boolean> {
  const [alert] = await db.select({ id: alerts.id })
    .from(alerts)
    .where(and(eq(alerts.id, alertId), eq(alerts.tenantId, tenantId)));
  return !!alert;
}

// ===== LOG INGESTION SOURCES =====

// Estate-wide log-source figures. /log-sources caps at 500 (createdAt DESC) and
// the console folded its three tiles over that array — so "Total Sources" topped
// out at 500 and "Total Events", an ingest-volume headline, summed eventsReceived
// over only the 500 newest sources, silently dropping every older one.
//
// Scoping mirrors the list handler exactly (including the superadmin
// viewAllTenants rule), so the tiles describe the same set the table lists.
router.get("/log-sources/stats", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const isSuperAdmin = (req as any).isSuperAdmin;
    const tenantId = requestTenantId(req);
    if (!isSuperAdmin && !tenantId) {
      return res.status(400).json({ error: "Tenant context required" });
    }
    const viewAllTenants = (req as any).viewAllTenants === true || (req as any).tenantId == null;
    const conditions: any[] = [];
    if (!(isSuperAdmin && viewAllTenants)) {
      conditions.push(eq(logIngestionSources.tenantId, tenantId!));
    }
    const base = db
      .select({
        total: sql<number>`COUNT(*)::int`,
        active: sql<number>`COUNT(*) FILTER (WHERE ${logIngestionSources.status} = 'active')::int`,
        totalEvents: sql<number>`COALESCE(SUM(${logIngestionSources.eventsReceived}), 0)::bigint`,
      })
      .from(logIngestionSources);
    const [row] = await (conditions.length > 0 ? base.where(and(...conditions)) : base);
    res.set("Cache-Control", "no-store");
    res.json({
      total: Number(row?.total) || 0,
      active: Number(row?.active) || 0,
      // bigint comes back as a string from pg; Number() is safe well past any
      // realistic lifetime event count.
      totalEvents: Number(row?.totalEvents) || 0,
    });
  } catch (error: any) {
    res.status(500).json({ error: "Failed to fetch log source stats" });
  }
});

router.get("/log-sources", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const isSuperAdmin = (req as any).isSuperAdmin;
    const tenantId = requestTenantId(req);
    if (!isSuperAdmin && !tenantId) {
      return res.status(400).json({ error: "Tenant context required" });
    }
    const search = (req.query.search as string || "").trim();
    const sourceType = req.query.sourceType as string | undefined;
    const status = req.query.status as string | undefined;

    // XTEN-001. A selected tenant binds every role, superadmin included:
    // `tenantPredicate` returns undefined for ANY superadmin, so with "Audit
    // Tenant Alpha" showing in the top bar this list returned seven Default
    // Organization sources and their 11,110,554 events. Same rule the by-id
    // guard has enforced since B50-UI-003 — "a superadmin's reach follows their
    // WORKSPACE, not their role alone".
    //
    // The aggregate view is `viewAllTenants`, NOT a null tenantId.
    // enforceTenantIsolation sets req.tenantId = null for X-Selected-Tenant:
    // all, but requestTenantId() is documented to fall back to the caller's own
    // tenant precisely so single-tenant handlers never see that null — so
    // testing `if (tenantId)` here would filter the aggregate view down to the
    // superadmin's own tenant and quietly stop "All tenants" showing all
    // tenants. The middleware's own flag is the only unambiguous signal.
    const viewAllTenants = (req as any).viewAllTenants === true || (req as any).tenantId == null;
    const conditions: any[] = [];
    if (!(isSuperAdmin && viewAllTenants)) {
      conditions.push(eq(logIngestionSources.tenantId, tenantId!));
    }
    if (search) conditions.push(or(ilike(logIngestionSources.name, `%${escapeLike(String(search))}%`), ilike(logIngestionSources.description, `%${escapeLike(String(search))}%`))!); // name OR description, as the page's search box promises
    if (sourceType) conditions.push(eq(logIngestionSources.sourceType as any, sourceType));
    if (status) conditions.push(eq(logIngestionSources.status as any, status));

    const query = db.select().from(logIngestionSources);
    const sources = await (conditions.length > 0 ? query.where(and(...conditions)) : query)
      .orderBy(desc(logIngestionSources.createdAt))
      .limit(500);

    // Source status and counters are operational state. Caching this list made
    // an explicit React Query invalidation after a test or pause/resume action
    // receive the browser's old 30-second snapshot, misleading operators about
    // whether ingestion succeeded. Keep this control-plane inventory fresh.
    res.set("Cache-Control", "no-store");
    const now = Date.now();
    res.json(sources.map((s: any) => {
      // Compute EPS from the rolling hourly window: events_last_hour / window_seconds.
      // Three cases:
      //   - No data ever         → eps = null (no window yet)
      //   - Stale window (>2h)   → eps = 0 (source went silent — show that
      //     explicitly rather than displaying the same stale rate forever
      //     OR a null-vs-zero ambiguity in the UI)
      //   - Fresh window         → events_last_hour / window_seconds
      let eps: number | null = null;
      if (s.hourlyWindowStart) {
        const windowAge = now - new Date(s.hourlyWindowStart).getTime();
        if (windowAge < 7_200_000) {
          const windowSec = Math.max(windowAge / 1000, 60);
          eps = Math.round(((s.eventsLastHour ?? 0) / windowSec) * 10) / 10;
        } else {
          eps = 0;
        }
      }
      const { pollCredentials: _pc, webhookToken: _wt, ...safeSource } = s;
      return {
        ...safeSource,
        errorCount: s.eventsDropped ?? 0,
        lastError: s.errorMessage ?? null,
        eventsPerSecond: eps,
      };
    }));
  } catch (error: any) {
    siemLog.error(`Error fetching log sources: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to fetch log sources" });
  }
});

// Registered BEFORE /log-sources/:id — Express matches in order, and the
// param route would otherwise swallow these literals as id="unknown-count".
//
// The re-attribution pair: stored rows whose source is the literal 'unknown'
// can be re-run through the current identity chain (header hostname →
// format-parser hostname → sender address) instead of staying wrong forever —
// the raw payload is kept through the warm tier precisely so a stored row can
// be re-examined. See unknownSourceReattribution.ts for what the sweep will
// and deliberately will not touch.
router.get("/log-sources/unknown-count", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    // requestTenantId, not the raw selector: a superadmin in the All-tenants
    // view has req.tenantId deliberately unset, and the raw-read-then-400
    // shape is the exact outage class alert-actions-all-tenants-view pins.
    const tenantId = requestTenantId(req);
    if (!tenantId) return res.status(400).json({ error: "Tenant context required" });
    res.json(await countUnknownSources(tenantId));
  } catch (error: any) {
    siemLog.error(`unknown-count failed: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to count unknown-source logs" });
  }
});

router.post("/log-sources/reattribute-unknown", isAuthenticated, requireAdmin, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = requestTenantId(req);
    if (!tenantId) return res.status(400).json({ error: "Tenant context required" });
    const maxRows = Number(req.body?.maxRows);
    const result = await reattributeUnknownSources(
      tenantId,
      Number.isFinite(maxRows) && maxRows > 0 ? { maxRows } : undefined,
    );
    res.json(result);
  } catch (error: any) {
    siemLog.error(`reattribute-unknown failed: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to re-attribute unknown-source logs" });
  }
});

// GET /api/siem/log-sources/:id — fetch a single source for the detail
// drawer. Previously missing — the UI's "Edit source" panel had to filter
// the full list client-side, which broke past a few thousand sources.
router.get("/log-sources/:id", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const { id } = req.params;
    const tenantId = (req as any).tenantId;
    const isSuperAdmin = (req as any).isSuperAdmin;
    if (!isSuperAdmin && !tenantId) {
      return res.status(400).json({ error: "No tenant context" });
    }
    // A superadmin can read any source by id (matching the list/PATCH/DELETE/
    // rotate/test handlers, which all bypass the tenant filter for superadmins).
    // Previously this single-source read always applied the tenant filter, so a
    // superadmin operating without a tenant context got a 404 for sources they
    // could otherwise list and edit.
    const whereClause = and(
      eq(logIngestionSources.id, id),
      workspacePredicate(logIngestionSources.tenantId, req),
    );
    const [source] = await db.select().from(logIngestionSources).where(whereClause);
    if (!source) return res.status(404).json({ error: "Log source not found" });
    // Match the list endpoint's masking — webhookToken authenticates inbound
    // pushes and pollCredentials holds cloud-API tokens; either lets an
    // authenticated user impersonate the source or pivot to the cloud
    // tenant. The list endpoint already strips both; without doing the same
    // here, anyone with the source id can read them via the detail URL.
    const { pollCredentials: _pc, webhookToken: _wt, ...safeSource } = source as any;
    res.json(safeSource);
  } catch (error: any) {
    siemLog.error(`GET /log-sources/:id failed: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to fetch log source" });
  }
});

router.post("/log-sources", isAuthenticated, requireAdmin, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    // A superadmin may target a specific tenant via body.tenantId; a regular
    // (tenant-level) admin is ALWAYS pinned to their own session tenant. Honoring
    // body.tenantId for everyone let a tenant-A admin create an ingest source
    // OWNED BY tenant B: enforceTenantIsolation evaluates ?tenantId OR body.tenantId
    // with the query winning, so `?tenantId=<own>` satisfied the isolation guard
    // while the body targeted the victim — the create returned a valid webhook
    // ingest token for a source owned by the victim tenant → cross-tenant log
    // injection / data poisoning. Mirror the compliance-report and EDR-create
    // routes: only a superadmin's body.tenantId is trusted.
    const tenantId = (req as any).isSuperAdmin
      ? ((req.body?.tenantId as string) || requestTenantId(req))
      : (req as any).tenantId;
    const userId = (req.user as any)?.id;
    if (!tenantId) {
      return res.status(400).json({ error: "Tenant context required" });
    }
    
    const validation = logSourceCreateSchema.safeParse(req.body);
    if (!validation.success) {
      return res.status(400).json({ error: "Validation failed", details: validation.error.errors });
    }

    // Note: listenPort is informational metadata indicating which shared syslog
    // listener a device sends to. The syslog server binds to one fixed port
    // (SYSLOG_PORT env, default 5514) for ALL sources — multiple source records
    // may reference the same port without conflict.

    // Generate a token for any push-type source (webhook, cloud_api, agent, beats, kafka)
    const PUSH_TYPES = ['webhook', 'cloud_api', 'agent', 'beats', 'kafka'];
    const webhookToken = PUSH_TYPES.includes(validation.data.sourceType)
      ? randomBytes(32).toString('hex')
      : undefined;

    // Push-type sources are immediately active once enabled; syslog/file need config
    const ACTIVE_ON_CREATE = ['webhook', 'cloud_api', 'agent', 'beats', 'kafka'];
    const initialStatus = (validation.data.isEnabled && ACTIVE_ON_CREATE.includes(validation.data.sourceType))
      ? 'active'
      : 'configuring';

    const [source] = await db.insert(logIngestionSources).values({
      ...validation.data,
      // Encrypt the external-service secrets in pollCredentials at rest (bearer
      // token / api-key value / basic password) — mirrors EDR-collector secret
      // encryption. They were previously stored plaintext in JSONB.
      pollCredentials: validation.data.pollCredentials
        ? encryptPollCredentials(validation.data.pollCredentials)
        : validation.data.pollCredentials,
      tenantId,
      // Persist only the HASH; the raw webhookToken is returned to the user once
      // below (they must copy it now) and never stored in reversible form.
      webhookToken: webhookToken ? hashSourceToken(webhookToken) : undefined,
      status: initialStatus,
    }).returning();
    
    auditLog(SecurityEvents.CONFIG_CHANGE, { userId,
      action: 'log_source_created',
      sourceId: source.id,
      sourceType: source.sourceType,
      tenantId
    });
    
    // Return the RAW webhookToken for push-type sources (user must copy it now — only
    // the hash is persisted, so it's unrecoverable after this response). The DB row
    // carries the hash, so override it with the raw value here (mirrors the rotate
    // endpoint); strip pollCredentials.
    const { pollCredentials: _pc, ...safeCreatedSource } = source as any;
    res.status(201).json({ ...safeCreatedSource, webhookToken });
  } catch (error: any) {
    siemLog.error(`Error creating log source: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to create log source" });
  }
});

router.patch("/log-sources/:id", isAuthenticated, requireAdmin, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const isSuperAdmin = (req as any).isSuperAdmin;
    const tenantId = requestTenantId(req);
    const userId = (req.user as any)?.id;
    if (!isSuperAdmin && !tenantId) {
      return res.status(400).json({ error: "Tenant context required" });
    }

    const validation = logSourceUpdateSchema.safeParse(req.body);
    if (!validation.success) {
      return res.status(400).json({ error: "Validation failed", details: validation.error.errors });
    }

    // Superadmins can update any source; regular users only their own tenant's sources
    const whereClause = and(
      eq(logIngestionSources.id, req.params.id),
      workspacePredicate(logIngestionSources.tenantId, req),
    );

    // Sync isEnabled with status: pausing a source must also disable ingest
    const updateData: Record<string, any> = { ...validation.data, updatedAt: new Date() };
    // Encrypt pollCredentials secrets at rest on update too (idempotent). First
    // restore any secret sub-field the client left blank/absent from the STORED
    // creds — reads strip secrets, so a config edit that resubmits pollCredentials
    // without re-typing token/apiKeyValue/password must NOT wipe the stored secret.
    if (validation.data.pollCredentials) {
      const [existingSrc] = await db.select({ pc: logIngestionSources.pollCredentials })
        .from(logIngestionSources).where(whereClause).limit(1);
      const existingDecrypted = existingSrc?.pc ? decryptPollCredentials(existingSrc.pc as any) : null;
      const merged = mergePollCredentialSecrets(validation.data.pollCredentials, existingDecrypted);
      updateData.pollCredentials = encryptPollCredentials(merged);
    }
    if (validation.data.status === 'paused') updateData.isEnabled = false;
    else if (validation.data.status === 'active') updateData.isEnabled = true;

    const [source] = await db.update(logIngestionSources)
      .set(updateData)
      .where(whereClause)
      .returning();

    if (!source) {
      return res.status(404).json({ error: "Log source not found" });
    }

    auditLog(SecurityEvents.CONFIG_CHANGE, { userId,
      action: 'log_source_updated',
      sourceId: source.id,
      tenantId
    });

    const { pollCredentials: _pc2, webhookToken: _wt2, ...safeUpdatedSource } = source as any;
    res.json(safeUpdatedSource);
  } catch (error: any) {
    siemLog.error(`Error updating log source: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to update log source" });
  }
});

router.delete("/log-sources/:id", isAuthenticated, requireAdmin, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const isSuperAdmin = (req as any).isSuperAdmin;
    const tenantId = requestTenantId(req);
    const userId = (req.user as any)?.id;
    if (!isSuperAdmin && !tenantId) {
      return res.status(400).json({ error: "Tenant context required" });
    }

    const whereClause = and(
      eq(logIngestionSources.id, req.params.id),
      workspacePredicate(logIngestionSources.tenantId, req),
    );

    const [deleted] = await db.delete(logIngestionSources)
      .where(whereClause)
      .returning();
    
    if (!deleted) {
      return res.status(404).json({ error: "Log source not found" });
    }
    
    auditLog(SecurityEvents.CONFIG_CHANGE, { userId,
      action: 'log_source_deleted',
      sourceId: req.params.id,
      tenantId
    });
    
    res.status(204).send();
  } catch (error: any) {
    siemLog.error(`Error deleting log source: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to delete log source" });
  }
});

// POST /api/siem/log-sources/:id/rotate-token — generate a new API/webhook token
router.post("/log-sources/:id/rotate-token", isAuthenticated, requireAdmin, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const sourceId = req.params.id;
    const tenantId = (req as any).tenantId;
    const isSuperAdmin = (req as any).isSuperAdmin;
    const userId = (req.user as any)?.id;

    const whereClause = and(
      eq(logIngestionSources.id, sourceId),
      workspacePredicate(logIngestionSources.tenantId, req),
    );

    const [source] = await db.select({ id: logIngestionSources.id }).from(logIngestionSources).where(whereClause).limit(1);
    if (!source) return res.status(404).json({ error: "Log source not found" });

    const newToken = randomBytes(32).toString('hex');
    await db.update(logIngestionSources)
      .set({ webhookToken: hashSourceToken(newToken), updatedAt: new Date() })
      .where(whereClause);

    auditLog(SecurityEvents.CONFIG_CHANGE, { userId,
      action: 'log_source_token_rotated',
      sourceId,
      tenantId: tenantId ?? (source as any).tenantId,
    });

    res.json({ token: newToken });
  } catch (error: any) {
    siemLog.error(`Error rotating log source token: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to rotate token" });
  }
});

// POST /api/siem/log-sources/validate-endpoint — test cloud API credentials before creating a source
router.post("/log-sources/validate-endpoint", isAuthenticated, requireAdmin, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const { apiEndpoint, pollCredentials, eventsPath, timestampField, messageField } = req.body;
    if (!apiEndpoint || typeof apiEndpoint !== "string") {
      return res.status(400).json({ ok: false, error: "apiEndpoint is required" });
    }
    const result = await validateCloudApiEndpoint({ apiEndpoint, pollCredentials, eventsPath, timestampField, messageField });
    return res.json(result);
  } catch (error: any) {
    siemLog.error(`Error validating endpoint: ${error?.message ?? String(error)}`, { stack: error?.stack });
    return res.status(500).json({ ok: false, error: "Validation failed" });
  }
});

// POST /api/siem/log-sources/:id/test — verify the source is reachable
//   - syslog_udp / syslog_tcp / agent / generic: enqueue a synthetic event
//     that flows through the same pipeline as live ingest; the user can then
//     verify it appears in /api/security-logs to confirm the writer + storage
//     stack is healthy for this source.
//   - cloud_api: actually call the configured endpoint (using the saved
//     credentials) and report the HTTP status, latency, and a sample of the
//     parsed events. This catches real connection / auth / shape issues
//     without committing log data, which the synthetic-event path can't do.
router.post("/log-sources/:id/test", isAuthenticated, requireAdmin, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const sourceId = req.params.id;
    const tenantId = (req as any).tenantId;
    const isSuperAdmin = (req as any).isSuperAdmin;

    const whereClause = and(
      eq(logIngestionSources.id, sourceId),
      workspacePredicate(logIngestionSources.tenantId, req),
    );

    const [source] = await db.select().from(logIngestionSources).where(whereClause).limit(1);
    if (!source) return res.status(404).json({ error: "Log source not found" });

    // A disabled source must not accept test traffic either: the live webhook
    // and ingest handlers reject disabled sources with 503, but this endpoint
    // used to queue a synthetic event regardless — producing a real
    // security_logs row (and downstream alert) for a source the operator had
    // explicitly turned off, which corrupts the audit trail.
    if (!source.isEnabled) {
      return res.status(503).json({ success: false, message: "Log source is disabled" });
    }

    // For cloud_api sources, do a real probe against the saved endpoint.
    if (source.sourceType === "cloud_api") {
      if (!source.apiEndpoint) {
        return res.json({
          success: false,
          mode: "cloud_api",
          message: "Source has no apiEndpoint configured. Edit the source and set the URL.",
        });
      }
      const t0 = Date.now();
      // eventsPath/timestampField/messageField live inside pollCredentials (JSONB),
      // not as top-level columns — reading source.eventsPath (undefined) made the
      // probe default eventsPath="" → getNestedValue returned the whole object,
      // not the events array → Test always reported 0 events for a healthy source.
      // The real poll path reads them from creds; mirror it here.
      const _creds = source.pollCredentials as any;
      const result = await validateCloudApiEndpoint({
        apiEndpoint: source.apiEndpoint,
        pollCredentials: _creds,
        eventsPath: _creds?.eventsPath,
        timestampField: _creds?.timestampField,
        messageField: _creds?.messageField,
      });
      const latencyMs = Date.now() - t0;
      return res.json({
        success: result.ok,
        mode: "cloud_api",
        latencyMs,
        ...result,
        message: result.ok
          ? `Reachable. Probe returned ${result.eventCount} event(s) in ${latencyMs}ms. ${result.sample.length} shown.`
          : `Connection / response check failed: ${result.error ?? "unknown error"}`,
      });
    }

    // Default path: enqueue a synthetic event for push-based sources.
    const testEntry = {
      tenantId: source.tenantId,
      timestamp: new Date(),
      level: "info" as const,
      category: "Test",
      source: source.name ?? "test_source",
      message: `[TEST EVENT] Connection verified for source: ${source.name}`,
      // IOC-002. Prefer the configured device address so a contained validation
      // exercises the same IOC and correlation dimensions as that source's live
      // traffic; the hard-coded loopback made source-specific IOC testing
      // impossible and risked false 127.0.0.1 matches.
      //
      // Only when it is genuinely ONE address, though. The column is documented
      // as "device IP/CIDR" and its create schema is `z.string().max(255)` with
      // no format check at all, so it legitimately holds `10.0.0.0/8` and can
      // hold arbitrary text. Either would be written verbatim into an indexed
      // security_logs.source_ip that IOC matching and correlation read as an
      // address — a value no indicator can match, in the one event whose whole
      // purpose is to prove matching works.
      sourceIp: isValidIp(String((source as any).sourceIp ?? "")) ? (source as any).sourceIp : "127.0.0.1",
      rawData: JSON.stringify({ event_type: "test", source_id: sourceId }),
    };

    const { accepted, dropped } = batchLogWriter.enqueueMany([testEntry]);

    // Synthetic test events do not carry a source identifier through the
    // generic writer's source-type aggregation path. Update the exact tested
    // source here so its inventory card accurately reflects the successful
    // verification rather than remaining "configuring" with zero events.
    // Preserve an explicit manual pause: an operator may test the writer
    // while deliberately keeping the listener paused.
    if (accepted > 0) {
      await db.update(logIngestionSources)
        .set({
          lastEventAt: new Date(),
          eventsReceived: sql`COALESCE(${logIngestionSources.eventsReceived}, 0) + ${accepted}`,
          status: source.status === "paused" ? "paused" : "active",
          errorMessage: null,
          updatedAt: new Date(),
        })
        .where(whereClause);
    }

    res.json({
      success: accepted > 0,
      mode: "synthetic",
      accepted,
      dropped,
      message: accepted > 0
        ? `Test event queued successfully for ${source.name}`
        : `Test event dropped — writer queue full or source disabled`,
    });
  } catch (error: any) {
    siemLog.error(`Error testing log source: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Log source test failed" });
  }
});

// POST /api/siem/log-sources/:id/poll-now — immediately poll a cloud_api source
router.post("/log-sources/:id/poll-now", isAuthenticated, enforceTenantIsolation, requireAdmin, async (req: Request, res: Response) => {
  try {
    const sourceId = req.params.id;
    const tenantId = (req as any).tenantId;
    const isSuperAdmin = (req as any).isSuperAdmin;

    const whereClause = and(
      eq(logIngestionSources.id, sourceId),
      workspacePredicate(logIngestionSources.tenantId, req),
    );

    const [source] = await db.select({ id: logIngestionSources.id, sourceType: logIngestionSources.sourceType })
      .from(logIngestionSources).where(whereClause).limit(1);
    if (!source) return res.status(404).json({ error: "Log source not found" });
    if (source.sourceType !== "cloud_api") {
      return res.status(400).json({ error: "Poll Now is only available for cloud_api sources" });
    }

    const result = await pollSourceById(sourceId, isSuperAdmin ? undefined : tenantId);
    if (result.error) {
      return res.status(502).json({ error: result.error, ingested: 0 });
    }
    res.json({ success: true, ingested: result.ingested, message: result.ingested > 0 ? `Ingested ${result.ingested} new events` : "No new events found" });
  } catch (error: any) {
    siemLog.error(`Error triggering poll-now: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Poll failed" });
  }
});

// Secured webhook endpoint for receiving logs
router.post("/log-sources/:id/webhook", apiLimiter, async (req: Request, res: Response) => {
  try {
    if (!req.is('application/json') && !req.is('text/plain') && !req.is('application/x-ndjson')) {
      return res.status(415).json({ error: "Unsupported Media Type — expected application/json or text/plain" });
    }
    const sourceId = req.params.id;
    const token = req.headers['x-webhook-token'] || req.query.token;

    if (!token) {
      return res.status(401).json({ error: "Authentication required" });
    }
    
    // Fetch by id, then constant-time verify the presented token against the
    // hashed value at rest (webhookToken is no longer stored in plaintext).
    const [source] = await db.select().from(logIngestionSources)
      .where(eq(logIngestionSources.id, sourceId));

    if (!source || !verifySourceToken(token as string, source.webhookToken)) {
      return res.status(401).json({ error: "Authentication failed" });
    }

    if (!source.isEnabled) {
      return res.status(503).json({ error: "Log source is disabled" });
    }

    // Validate payload — accept array or single object
    const rawLogs = Array.isArray(req.body) ? req.body : [req.body];
    // Cap the array size like the sibling /ingest endpoint — a single huge array
    // (bounded only by the 10mb body limit ≈ 100k tiny objects) would otherwise
    // run a synchronous validate+normalize loop that stalls the event loop.
    const MAX_BATCH = 5000;
    if (rawLogs.length > MAX_BATCH) {
      return res.status(413).json({ error: `Batch too large: ${rawLogs.length} items exceeds max ${MAX_BATCH}. Split into smaller batches.`, maxAllowed: MAX_BATCH });
    }
    const validatedLogs: any[] = [];

    for (const log of rawLogs) {
      const validation = webhookLogSchema.safeParse(log);
      if (validation.success) {
        validatedLogs.push(validation.data);
      }
    }

    if (validatedLogs.length === 0) {
      return res.status(400).json({ error: "No valid log entries provided" });
    }

    const batchId = `batch-${Date.now()}-${randomBytes(4).toString('hex')}`;
    const now = new Date();

    // Enqueue all logs into the batch writer (non-blocking, high-throughput)
    const entries = validatedLogs.map((log: any) => {
      const norm = normalizeLog(typeof log === 'object' && log !== null ? log : { message: String(log) });
      const rawTs = log.timestamp ?? log['@timestamp'];
      const parsedTs = rawTs ? new Date(rawTs) : null;
      const safeTs = parsedTs && !isNaN(parsedTs.getTime()) ? parsedTs : now;
      return {
        tenantId:          source.tenantId,
        message:           log.message ?? log.msg ?? JSON.stringify(log),
        // Normalize to the security_logs enum (error/warn/info/debug) — matches the
        // /ingest endpoint. Storing "critical" verbatim put the most severe events
        // outside every `level = 'error'` view and into the LOW-priority lane.
        level:             (() => {
          const s = String(log.level ?? log.severity ?? 'info').toLowerCase();
          if (['emergency','alert','critical','crit','error','err','fatal','severe'].includes(s)) return 'error';
          if (['warn','warning','notice'].includes(s)) return 'warn';
          if (['debug','trace','verbose'].includes(s)) return 'debug';
          return 'info';
        })() as any,
        source:            log.source ?? source.name,
        category:          log.category ?? 'ingested',
        timestamp:         safeTs,
        sourceIp:          norm.sourceIp ?? log.sourceIp ?? log.source_ip ?? undefined,
        destinationIp:     norm.destinationIp ?? (typeof log.destinationIp === 'string' ? log.destinationIp : undefined) ?? log.destination_ip ?? log.destIp ?? log.dest_ip,
        port:              norm.port,
        protocol:          norm.protocol,
        action:            norm.action,
        user:              norm.user,
        threatScore:       norm.threatScore,
        iocs:              norm.iocs && norm.iocs.length > 0 ? norm.iocs : undefined,
        rawPayload:        norm.rawPayload,
        normalizedPayload: norm.normalizedPayload as any,
        sourceAgentType:   source.sourceType as any,
        sourceAgentId:     sourceId,
        ingestBatchId:     batchId,
      };
    });

    const { accepted, dropped } = batchLogWriter.enqueueMany(entries);

    // Immediately update health counters (batchLogWriter also updates on flush
    // via sourceType match, but we update here too for instant UI feedback).
    // Mirror the /ingest handler: also record drops and flip to 'error' on full
    // saturation. Guarding on `accepted > 0` alone left `eventsDropped` at 0 for
    // a webhook source no matter how many events the writer shed, so a saturated
    // source read as healthy with zero drops in GET /log-sources[/health] — a
    // divergence from every other ingest surface, which the response already
    // reports via `dropped`.
    if (accepted > 0 || dropped > 0) {
      const windowStart = source.hourlyWindowStart;
      const windowAge = windowStart ? now.getTime() - new Date(windowStart).getTime() : Infinity;
      const resetHourly = windowAge > 3600_000; // reset rolling window every hour
      await db.update(logIngestionSources)
        .set({
          lastEventAt: accepted > 0 ? now : undefined,
          eventsReceived: accepted > 0
            ? sql`COALESCE(${logIngestionSources.eventsReceived}, 0) + ${accepted}`
            : undefined,
          eventsLastHour: accepted > 0
            ? (resetHourly ? accepted : sql`COALESCE(${logIngestionSources.eventsLastHour}, 0) + ${accepted}`)
            : undefined,
          hourlyWindowStart: accepted > 0 ? (resetHourly ? now : (source.hourlyWindowStart ?? now)) : undefined,
          eventsDropped: dropped > 0
            ? sql`COALESCE(${logIngestionSources.eventsDropped}, 0) + ${dropped}`
            : undefined,
          status: dropped > 0 && accepted === 0 ? 'error' : 'active',
          updatedAt: now,
        })
        .where(and(eq(logIngestionSources.id, sourceId), eq(logIngestionSources.tenantId, source.tenantId)));
    }

    auditLog(SecurityEvents.DATA_EXPORT, { actor: 'webhook',
      action: 'log_ingestion',
      sourceId,
      tenantId: source.tenantId,
      accepted,
      dropped,
    });

    res.json({ processed: accepted, dropped, total: rawLogs.length, batchId });
  } catch (error: any) {
    siemLog.error(`Webhook ingestion error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Ingestion failed" });
  }
});

// General API ingest endpoint — works for webhook, cloud_api, agent, beats, kafka sources.
// Authenticates with the same token stored in log_ingestion_sources.webhook_token.
// Accepts: JSON array, NDJSON (one object per line), or plain syslog text.
//
// POST /api/siem/log-sources/:id/ingest
// Headers:
//   x-api-key: <token>          — preferred
//   Authorization: Bearer <token>  — also accepted
//   Content-Type: application/json | application/x-ndjson | text/plain
router.post("/log-sources/:id/ingest", apiLimiter, async (req: Request, res: Response) => {
  try {
    const sourceId = req.params.id;
    const token =
      req.headers['x-api-key'] ||
      req.headers['x-webhook-token'] ||
      (req.headers.authorization?.startsWith('Bearer ')
        ? req.headers.authorization.substring(7)
        : undefined);

    if (!token) {
      return res.status(401).json({ error: "Authentication required: provide x-api-key or Authorization: Bearer <token>" });
    }

    const [source] = await db.select({
      tenantId: logIngestionSources.tenantId,
      id: logIngestionSources.id,
      name: logIngestionSources.name,
      sourceType: logIngestionSources.sourceType,
      isEnabled: logIngestionSources.isEnabled,
      webhookToken: logIngestionSources.webhookToken,
      // Needed by the rolling-hour EPS accounting below: without it in the
      // projection, `source.hourlyWindowStart` is undefined at runtime (esbuild
      // strips types, so it compiles), making windowAge Infinity → resetHourly
      // always true → eventsLastHour pinned to the last batch and the window reset
      // every request. The dashboard EPS (eventsLastHour / windowSec) then reads
      // ~lastBatch/60 instead of the true rate. The sibling webhook/cloud handlers
      // full-select the row, so only this projected path undercounted.
      hourlyWindowStart: logIngestionSources.hourlyWindowStart,
    }).from(logIngestionSources)
      .where(eq(logIngestionSources.id, sourceId));

    if (!source || !verifySourceToken(token as string, source.webhookToken)) {
      return res.status(401).json({ error: "Invalid source ID or token" });
    }
    if (!source.isEnabled) {
      return res.status(503).json({ error: "Log source is disabled" });
    }

    const batchId = `batch-${Date.now()}-${randomBytes(4).toString('hex')}`;
    const now = new Date();
    const ct = req.headers['content-type'] ?? '';
    let rawItems: any[] = [];

    if (ct.includes('application/json') || ct.includes('application/x-ndjson') || ct.includes('application/nd-json')) {
      const body = req.body;
      if (ct.includes('ndjson') || ct.includes('nd-json')) {
        // NDJSON: one JSON object per line. Express may have already parsed the
        // first line as JSON — reconstruct the raw text by re-serialising it
        // and then split on newlines to capture all lines.
        let rawText: string;
        if (typeof body === 'string') {
          rawText = body;
        } else if ((req as any).rawBody) {
          rawText = (req as any).rawBody.toString();
        } else {
          // Fall back: treat the parsed object as one entry
          rawText = JSON.stringify(body);
        }
        rawItems = rawText.split(/\r?\n/).filter((l: string) => l.trim()).map((l: string) => {
          try { return JSON.parse(l); } catch { return { message: l }; }
        });
      } else {
        rawItems = Array.isArray(body) ? body : [body];
      }
    } else {
      // Plain text / syslog lines
      const text = typeof req.body === 'string' ? req.body : (req.body?.toString?.() ?? '');
      rawItems = text.split(/\r?\n/)
        .filter((l: string) => l.trim())
        .map((l: string) => ({ message: l }));
    }

    if (rawItems.length === 0) {
      return res.status(400).json({ error: "No log entries found in payload" });
    }

    // Hard cap: reject oversized batches to protect the event loop
    const MAX_BATCH = 5000;
    if (rawItems.length > MAX_BATCH) {
      return res.status(400).json({
        error: `Batch too large: ${rawItems.length} items exceeds max ${MAX_BATCH}. Split into smaller batches.`,
        received: rawItems.length,
        maxAllowed: MAX_BATCH,
      });
    }

    const normalizeLevel = (v: unknown): "error" | "warn" | "info" | "debug" => {
      const s = (typeof v === 'string' ? v : typeof v === 'number' ? String(v) : '').toLowerCase();
      if (['emergency','alert','critical','error','fatal','severe'].includes(s)) return 'error';
      if (['warn','warning','notice'].includes(s)) return 'warn';
      if (['debug','trace','verbose'].includes(s)) return 'debug';
      return 'info';
    };

    // Filter out non-object items (null, numbers, booleans) gracefully
    const validItems = rawItems.filter((item: any) => item !== null && item !== undefined);

    const MAX_MSG_LEN = 65536; // 64 KB per message
    const entries = validItems.map((item: any) => {
      const obj: Record<string, any> = (item !== null && typeof item === 'object' && !Array.isArray(item))
        ? item
        : { message: JSON.stringify(item) };
      const norm = normalizeLog(obj);
      let msg: string = obj.message ?? obj.msg ?? obj.log?.message ?? JSON.stringify(obj);
      if (typeof msg !== 'string') msg = String(msg);
      if (msg.length > MAX_MSG_LEN) msg = msg.slice(0, MAX_MSG_LEN) + ` …[truncated ${msg.length - MAX_MSG_LEN} chars]`;
      const rawTs = obj.timestamp ?? obj['@timestamp'];
      // A numeric timestamp may be epoch SECONDS (very common for log shippers).
      // new Date(1704067200) treats it as milliseconds → 1970-01-20, which is a
      // *valid* Date so the isNaN guard passes and the event lands in 1970 —
      // instantly past every hot/warm/cold cutoff and stripped on the next
      // tiering pass. Disambiguate seconds vs ms before constructing the Date,
      // mirroring logParsers.extractTimestamp.
      let tsInput: any = rawTs;
      if (rawTs != null) {
        const n = typeof rawTs === 'number' ? rawTs : Number(rawTs);
        if (Number.isFinite(n) && n > 1e9 && n < 1e12) tsInput = n * 1000; // epoch seconds → ms
      }
      const parsedTs = rawTs != null ? new Date(tsInput) : null;
      const safeTs = (parsedTs && !isNaN(parsedTs.getTime())) ? parsedTs : now;
      return {
        tenantId:          source.tenantId,
        message:           msg,
        level:             normalizeLevel(obj.level ?? obj.severity ?? obj.log?.level ?? 'info') as any,
        source:            (typeof obj.source === 'string' ? obj.source : null) ?? obj.host?.name ?? obj.hostname ?? source.name,
        category:          (typeof obj.category === 'string' ? obj.category : null) ?? obj.type ?? obj.log?.logger ?? 'ingested',
        timestamp:         safeTs,
        sourceIp:          norm.sourceIp ?? (typeof obj.sourceIp === 'string' ? obj.sourceIp : undefined) ?? obj.source_ip ?? obj.host?.ip,
        destinationIp:     norm.destinationIp ?? (typeof obj.destinationIp === 'string' ? obj.destinationIp : undefined) ?? obj.destination_ip ?? obj.destIp ?? obj.dest_ip,
        port:              norm.port,
        protocol:          norm.protocol,
        action:            norm.action,
        user:              norm.user,
        threatScore:       norm.threatScore,
        iocs:              norm.iocs && norm.iocs.length > 0 ? norm.iocs : undefined,
        rawPayload:        norm.rawPayload,
        normalizedPayload: norm.normalizedPayload as any,
        sourceAgentType:   source.sourceType as any,
        sourceAgentId:     sourceId,
        ingestBatchId:     batchId,
      };
    });

    const { accepted, dropped } = batchLogWriter.enqueueMany(entries);

    // Fire-and-forget: don't block the ingest response on a stats counter UPDATE.
    // Concurrent requests updating the same source row can cause lock contention.
    const newStatus = dropped > 0 && accepted === 0 ? 'error' : 'active';
    if (accepted > 0 || dropped > 0) {
      const windowStart = source.hourlyWindowStart;
      const windowAge = windowStart ? now.getTime() - new Date(windowStart).getTime() : Infinity;
      const resetHourly = windowAge > 3600_000;
      db.update(logIngestionSources)
        .set({
          lastEventAt: accepted > 0 ? now : undefined,
          eventsReceived: accepted > 0 ? sql`COALESCE(${logIngestionSources.eventsReceived}, 0) + ${accepted}` : undefined,
          eventsLastHour: accepted > 0 ? (resetHourly ? accepted : sql`COALESCE(${logIngestionSources.eventsLastHour}, 0) + ${accepted}`) : undefined,
          hourlyWindowStart: accepted > 0 ? (resetHourly ? now : (source.hourlyWindowStart ?? now)) : undefined,
          eventsDropped: dropped > 0 ? sql`COALESCE(${logIngestionSources.eventsDropped}, 0) + ${dropped}` : undefined,
          status: newStatus,
          updatedAt: now,
        })
        .where(and(eq(logIngestionSources.id, sourceId), eq(logIngestionSources.tenantId, source.tenantId)))
        .catch((err: any) => siemLog.warn(`Source stat update failed: ${err?.message ?? String(err)}`, { stack: err?.stack }));
    }

    res.json({
      processed: accepted,
      dropped,
      filtered: rawItems.length - validItems.length,
      total: rawItems.length,
      batchId,
    });
  } catch (error: any) {
    siemLog.error(`API ingest error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Ingestion failed" });
  }
});

// ===== CORRELATION RULE TESTER =====
// POST /api/siem/correlation-rules/:id/test
// Tests a rule against a provided sample log event in-process (no DB write).
router.post("/correlation-rules/:id/test", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId;
    const ruleId = req.params.id;

    const [rule] = await db.select().from(correlationRules)
      .where(and(eq(correlationRules.id, ruleId), eq(correlationRules.tenantId, tenantId)));

    if (!rule) return res.status(404).json({ error: "Rule not found" });

    // Accept: { log: {...} }, { logSample: "raw string" }, or the body itself as a log object
    let sampleLog: Record<string, string>;
    if (req.body?.log && typeof req.body.log === "object") {
      sampleLog = req.body.log;
    } else if (typeof req.body?.logSample === "string") {
      // Parse raw log string: extract key=value pairs; full line always stays as "message"
      const raw = req.body.logSample.split("\n")[0]; // use first line for server-side test
      sampleLog = { message: raw };
      const kv = /(\w+)=["']?([^"'\s,;]+)["']?/g;
      let m: RegExpExecArray | null;
      while ((m = kv.exec(raw)) !== null) {
        const k = m[1].toLowerCase();
        if (k !== "message") sampleLog[k] = m[2]; // never override full message
      }
    } else if (req.body && typeof req.body === "object" && Object.keys(req.body).length > 0) {
      sampleLog = req.body as Record<string, string>;
    } else {
      return res.status(400).json({ error: "Provide { log: {...} } or { logSample: 'raw log line' }" });
    }

    // Compile the rule's conditions the same way realtimePipeline does
    const conditions: any[] = (rule.conditions as any[]) || [];
    const ruleLogic: any = (rule.ruleLogic as any) || {};

    function safeRegex(pattern: string): RegExp | undefined {
      if (!pattern) return undefined;
      const cleaned = pattern.replace(/^\(\?[imsx]+\)/i, "");
      // Use the canonical ReDoS guard (nested-quantifier walk + 500-char cap),
      // matching realtimePipeline — a naked new RegExp on an unsafe rule pattern
      // backtracks catastrophically when tested against a crafted log line.
      if (!isSafeRegex(cleaned)) return undefined;
      try { return new RegExp(cleaned, "i"); } catch { return undefined; }
    }

    const compiled = conditions.map((c: any) => ({
      field: c.field || "message",
      operator: c.operator || "contains",
      value: c.value || "",
      regex: c.operator === "regex" || c.operator === "not_regex" ? safeRegex(c.value) : undefined,
    }));

    // Evaluate each condition
    const results = compiled.map((cond: any) => {
      const raw = (sampleLog as any)[cond.field];
      const fieldValue = String(raw ?? sampleLog.message ?? "");
      const lower = fieldValue.toLowerCase();
      const condLower = cond.value.toLowerCase();
      let matched = false;
      switch (cond.operator) {
        case "contains":     matched = lower.includes(condLower); break;
        case "not_contains": matched = !lower.includes(condLower); break;
        case "equals":       matched = fieldValue === cond.value; break;
        case "not_equals":   matched = fieldValue !== cond.value; break;
        case "starts_with":  matched = lower.startsWith(condLower); break;
        case "ends_with":    matched = lower.endsWith(condLower); break;
        // Cap the regex input at 4 KB, mirroring the ingest hot path
        // (realtimePipeline.ts). safeRegex/isSafeRegex intentionally PERMITS degree-2
        // greedy patterns (e.g. `.*a.*b`) because the call-site is expected to bound
        // input length — that O(n^2) is super-quadratic on a ~10 MB attacker-supplied
        // sampleLog.message, freezing the shared event loop for every tenant. This
        // test endpoint never capped, breaking the invariant; a detection marker
        // appears well within 4 KB.
        case "regex":        matched = cond.regex?.test(fieldValue.length > 4096 ? fieldValue.slice(0, 4096) : fieldValue) ?? false; break;
        case "not_regex":    matched = !(cond.regex?.test(fieldValue.length > 4096 ? fieldValue.slice(0, 4096) : fieldValue) ?? false); break;
        case "gt":           matched = Number(fieldValue) > Number(cond.value); break;
        case "lt":           matched = Number(fieldValue) < Number(cond.value); break;
        case "gte":          matched = Number(fieldValue) >= Number(cond.value); break;
        case "lte":          matched = Number(fieldValue) <= Number(cond.value); break;
        case "in":           matched = cond.value.split(",").map((v: string) => v.trim().toLowerCase()).includes(lower); break;
        case "not_in":       matched = !cond.value.split(",").map((v: string) => v.trim().toLowerCase()).includes(lower); break;
        case "exists":       matched = raw !== undefined && raw !== null && raw !== ""; break;
        case "not_exists":   matched = raw === undefined || raw === null || raw === ""; break;
        default:             matched = lower.includes(condLower);
      }
      return { field: cond.field, operator: cond.operator, value: cond.value, fieldValue, matched };
    });

    const allMatch = results.every((r: any) => r.matched);
    const threshold = ruleLogic.threshold || 1;

    res.json({
      ruleId: rule.id,
      ruleName: rule.name,
      severity: rule.outputSeverity,
      isEnabled: rule.isEnabled,
      match: allMatch,
      wouldFire: allMatch && threshold <= 1,
      threshold,
      timeWindowMinutes: rule.timeWindowMinutes,
      groupBy: ruleLogic.groupBy || null,
      conditions: results,
      note: threshold > 1
        ? `Rule requires ${threshold} matches within ${rule.timeWindowMinutes} min window — single-event test shows condition match only`
        : undefined,
    });
  } catch (error: any) {
    siemLog.error(`Rule tester error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Rule test failed" });
  }
});

// ===== LOG SEARCH & RETRIEVAL =====

router.get("/logs", isAuthenticated, requireScope("read:logs"), enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const isSuperAdmin = (req as any).isSuperAdmin;
    const tenantId = requestTenantId(req);
    if (!isSuperAdmin && !tenantId) {
      return res.status(400).json({ error: "Tenant context required" });
    }
    // Tenant scope: regular users are always locked to their own tenant.
    // Superadmins search across ALL tenants by default — consistent with the
    // all-tenant log-source listing — and may narrow to one tenant via
    // ?tenantId. (Previously superadmin search silently scoped to the default
    // tenant, returning none of another tenant's logs.)
    const scopeTenant = isSuperAdmin
      ? ((req.query.tenantId as string | undefined)?.trim() || undefined)
      : tenantId;

    const page = Math.max(1, parseInt(req.query.page as string) || 1);
    const limit = Math.min(500, Math.max(1, parseInt(req.query.limit as string) || 50));
    const offset = (page - 1) * limit;
    const search = (req.query.search as string || "").trim();
    const level = req.query.level as string;
    const source = req.query.source as string;
    const category = req.query.category as string;
    const _sd = req.query.startDate ? new Date(req.query.startDate as string) : undefined;
    const _ed = req.query.endDate ? new Date(req.query.endDate as string) : undefined;
    const startDate = _sd && !isNaN(_sd.getTime()) ? _sd : undefined;
    const endDate   = _ed && !isNaN(_ed.getTime()) ? _ed : undefined;
    const sourceIp = req.query.sourceIp as string;

    const conditions: any[] = scopeTenant ? [eq(securityLogs.tenantId, scopeTenant)] : [];

    if (level && level !== "all") conditions.push(eq(securityLogs.level, level as any));
    // escapeLike: the values are bound parameters (no injection) but LIKE's own
    // metacharacters were live — `search=%` matched every row and forced a
    // whole-tenant count, and `search=\` matched a literal "%" instead of the
    // backslash the analyst typed. threatHuntingRoutes fixed this; this route
    // and /ai-log-search had not.
    if (source) conditions.push(ilike(securityLogs.source, `%${escapeLike(String(source))}%`));
    if (category) conditions.push(ilike(securityLogs.category, `%${escapeLike(String(category))}%`));
    if (sourceIp) conditions.push(eq(securityLogs.sourceIp, sourceIp));
    if (startDate) conditions.push(sql`${securityLogs.timestamp} >= ${startDate}`);
    if (endDate) conditions.push(sql`${securityLogs.timestamp} <= ${endDate}`);
    if (search) {
      const term = `%${escapeLike(String(search))}%`;
      conditions.push(or(ilike(securityLogs.message, term), ilike(securityLogs.source, term), ilike(securityLogs.category, term)));
    }

    const where = conditions.length > 1 ? and(...conditions) : conditions[0];

    // Bounded count: an exact count(*) over an unfiltered tenant is a seq scan of
    // its whole history on EVERY page. Count up to the cap and report the cap;
    // the pager only needs "more than this page" past a few thousand rows.
    const [countResult] = await db.select({ count: sql<number>`count(*)::int` })
      .from(db.select({ one: sql`1` }).from(securityLogs).where(where).limit(LOG_COUNT_CAP).as("bounded_count"));

    const logs = await db.select().from(securityLogs)
      .where(where)
      // Add the id tiebreaker (matches storage.getSecurityLogsPaginated): batch
      // ingestion stamps thousands of rows with an identical timestamp, so
      // ordering by timestamp alone gave LIMIT/OFFSET pages no stable order at the
      // boundary — a paginating client saw duplicate rows and silently missed logs.
      .orderBy(desc(securityLogs.timestamp), desc(securityLogs.id))
      .limit(limit)
      .offset(offset);

    const total = countResult?.count || 0;

    // Enrich logs with offense data (frontend expects offenseId/offenseTitle)
    let enrichedLogs = logs;
    if (logs.length > 0) {
      try {
        const logIds = logs.map((l: any) => l.id);
        const mappings = await db.select({
          logId: logOffenseMapping.logId,
          offenseId: logOffenseMapping.offenseId,
          offenseTitle: offenses.title,
        })
          .from(logOffenseMapping)
          .innerJoin(offenses, eq(logOffenseMapping.offenseId, offenses.id))
          .where(inArray(logOffenseMapping.logId, logIds));

        const mappingByLogId = new Map<string, any>(mappings.map((m: any) => [m.logId, m]));

        enrichedLogs = logs.map((log: any) => ({
          ...log,
          offenseId: mappingByLogId.get(log.id)?.offenseId || null,
          offenseTitle: mappingByLogId.get(log.id)?.offenseTitle || null,
        }));
      } catch {
        // Graceful degradation if mapping table doesn't exist yet
        enrichedLogs = logs.map((log: any) => ({ ...log, offenseId: null, offenseTitle: null }));
      }
    }

    res.json({
      logs: enrichedLogs,
      total,
      page,
      totalPages: Math.ceil(total / limit),
      limit,
    });
  } catch (error: any) {
    siemLog.error(`Error fetching logs: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to fetch logs" });
  }
});

// ===== ALERTS WITH LIFECYCLE MANAGEMENT =====

router.get("/alerts", isAuthenticated, requireScope("read:alerts"), enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = requestTenantId(req);
    if (!tenantId) {
      return res.status(400).json({ error: "Tenant context required" });
    }

    const limit = Math.min(Math.max(parseInt(req.query.limit as string) || 50, 1), 200);
    const offset = Math.max(parseInt(req.query.offset as string) || 0, 0);
    const severity = req.query.severity as string | undefined;
    const status = req.query.status as string | undefined;
    const search = req.query.search as string | undefined;

    const conditions: any[] = [eq(alerts.tenantId, tenantId)];
    if (severity && severity !== 'all') conditions.push(eq(alerts.severity, severity as any));
    if (status && status !== 'all') conditions.push(eq(alerts.status, status as any));
    if (search) conditions.push( // title, description, category: what the page's old client-side search matched
      or(
        ilike(alerts.title, `%${escapeLike(String(search))}%`),
        ilike(alerts.description, `%${escapeLike(String(search))}%`),
        ilike(alerts.category, `%${escapeLike(String(search))}%`)
      )
    );

    // Page and count in parallel, against the SAME predicate, so the UI can
    // show "N of M" and page without a follow-up round-trip (it used to guess
    // via "rows.length === limit", which breaks on the last page).
    const [pageResult, countResult] = await Promise.all([
      db.select().from(alerts)
        .where(and(...conditions))
        .orderBy(desc(alerts.createdAt))
        .limit(limit)
        .offset(offset),
      db.select({ n: sql<number>`count(*)::int` }).from(alerts).where(and(...conditions)),
    ]);
    const total = Number((countResult as any)[0]?.n ?? 0);

    // Transform to include fields the frontend expects
    const enriched = pageResult.map((alert: any) => {
      // Extract IPs from description
      const ips = (alert.description || "").match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g) || [];
      const techniques = alert.mitreTechniqueIds || [];

      return {
        ...alert,
        sourceIp: ips[0] || null,
        destinationIp: ips[1] || null,
        source: alert.category || "alert",
        ruleName: alert.correlationRuleId ? `Rule ${alert.correlationRuleId}` : null,
        ruleId: alert.correlationRuleId || alert.sourceRuleId,
        mitreAttackId: techniques[0] || null,
        mitreAttackIds: techniques,
      };
    });

    res.setHeader("X-Total-Count", String(total));
    res.json(enriched);
  } catch (error: any) {
    siemLog.error(`Error fetching alerts: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to fetch alerts" });
  }
});

// GET /api/siem/alerts/clustered — ML-based alert deduplication / clustering view
// Query params: severity?, limit=50, hours=1
// Returns AlertCluster[] sorted by count desc, then lastSeen desc.
// Clusters alerts by normalised message pattern + category; cached 30 s.
router.get("/alerts/clustered", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = requestTenantId(req);
    if (!tenantId) {
      return res.status(400).json({ error: "Tenant context required" });
    }

    const limitParam = Math.min(Math.max(parseInt(req.query.limit as string) || 50, 1), 200);
    const hoursParam = Math.min(Math.max(parseFloat(req.query.hours as string) || 1, 0.1), 24);
    const severityFilter = req.query.severity as string | undefined;

    const cacheKey = `clustered:${tenantId}:${severityFilter ?? "all"}:${hoursParam}`;
    const cached = CacheService.getInstance().get<import("../alertClusterService").AlertCluster[]>("query", cacheKey);
    if (cached) {
      return res.json(cached.slice(0, limitParam));
    }

    // Fetch raw alerts within the time window
    const since = new Date(Date.now() - hoursParam * 60 * 60 * 1000);

    const conditions: any[] = [
      eq(alerts.tenantId, tenantId),
      gte(alerts.createdAt, since),
    ];
    if (severityFilter && severityFilter !== "all") {
      conditions.push(eq(alerts.severity, severityFilter as any));
    }

    const rows = await db
      .select({
        id: alerts.id,
        tenantId: alerts.tenantId,
        title: alerts.title,
        description: alerts.description,
        severity: alerts.severity,
        category: alerts.category,
        sourceIp: sql<string | null>`null`,  // alerts table has no sourceIp; extracted elsewhere
        createdAt: alerts.createdAt,
      })
      .from(alerts)
      .where(and(...conditions))
      .orderBy(desc(alerts.createdAt))
      .limit(2000);

    // For sourceIp: attempt to extract from description (same heuristic as raw alerts endpoint)
    const rawRows = rows.map((r: any) => {
      const ips = (r.description || "").match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g) ?? [];
      return { ...r, sourceIp: ips[0] ?? null };
    });

    const { clusterAlerts } = await import("../alertClusterService");
    const clusters = clusterAlerts(rawRows);

    // Cache for 30 seconds
    CacheService.getInstance().set("query", cacheKey, clusters, 30_000);

    return res.json(clusters.slice(0, limitParam));
  } catch (error: any) {
    siemLog.error(`GET /siem/alerts/clustered failed: ${error?.message ?? String(error)}`, { stack: error?.stack });
    return res.status(500).json({ error: "Failed to fetch clustered alerts" });
  }
});

router.get("/alerts/stats/summary", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = requestTenantId(req);
    if (!tenantId) {
      return res.status(400).json({ error: "Tenant context required" });
    }
    
    const [statusRows, severityRows, totalRow] = await Promise.all([
      db.select({ status: alerts.status, count: sql<number>`count(*)::int` })
        .from(alerts).where(eq(alerts.tenantId, tenantId)).groupBy(alerts.status),
      db.select({ severity: alerts.severity, count: sql<number>`count(*)::int` })
        .from(alerts).where(eq(alerts.tenantId, tenantId)).groupBy(alerts.severity),
      db.select({ count: sql<number>`count(*)::int` }).from(alerts).where(eq(alerts.tenantId, tenantId)),
    ]);

    const byStatus = { new: 0, acknowledged: 0, investigating: 0, escalated: 0, resolved: 0, closed: 0, false_positive: 0 } as Record<string, number>;
    for (const r of statusRows) byStatus[r.status] = r.count;
    const bySeverity = { critical: 0, high: 0, medium: 0, low: 0, informational: 0 } as Record<string, number>;
    for (const r of severityRows) bySeverity[r.severity] = r.count;

    const stats = {
      total: totalRow[0]?.count || 0,
      byStatus,
      bySeverity,
    };
    
    res.json(stats);
  } catch (error: any) {
    siemLog.error(`Error fetching alert statistics: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to fetch statistics" });
  }
});

router.get("/alerts/:id", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = requestTenantId(req);
    if (!tenantId) {
      return res.status(400).json({ error: "Tenant context required" });
    }
    
    const [alert] = await db.select().from(alerts)
      .where(and(eq(alerts.id, req.params.id), eq(alerts.tenantId, tenantId)));
    
    if (!alert) {
      return res.status(404).json({ error: "Alert not found" });
    }
    
    // Enrich with fields frontend expects
    const ips = (alert.description || "").match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g) || [];
    const techniques = alert.mitreTechniqueIds || [];
    res.json({
      ...alert,
      sourceIp: ips[0] || null,
      destinationIp: ips[1] || null,
      source: alert.category || "alert",
      ruleName: alert.correlationRuleId ? `Rule ${alert.correlationRuleId}` : null,
      ruleId: alert.correlationRuleId || alert.sourceRuleId,
      mitreAttackId: techniques[0] || null,
      mitreAttackIds: techniques,
    });
  } catch (error: any) {
    siemLog.error(`Error fetching alert: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to fetch alert" });
  }
});

router.post("/alerts", isAuthenticated, requireAnalyst, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = requestTenantId(req);
    const userId = (req.user as any)?.id;
    if (!tenantId) {
      return res.status(400).json({ error: "Tenant context required" });
    }
    
    const validation = alertCreateSchema.safeParse(req.body);
    if (!validation.success) {
      return res.status(400).json({ error: "Validation failed", details: validation.error.errors });
    }
    
    // Deduplication: Check for similar recent alerts (same title, severity, category within 1 hour).
    //
    // Concurrency: the check-then-act (SELECT-then-INSERT) below is a lost-dedup /
    // lost-update race under parallel identical POSTs. Two requests with the same
    // (tenant, title, severity, category) both run the SELECT before either commits,
    // both see no existing alert, and both INSERT → two alert rows for one incident
    // (dedup silently defeated, double SLA/notification fan-out). And when they DO both
    // see the existing row, the old JS-side `(duplicateCount || 1) + 1` read-modify-write
    // loses increments (both write 2, never 3). Unlike the realtime pipeline's manual
    // alerts carry no fingerprint, so the partial-unique index on alerts.fingerprint
    // does NOT guard them — nothing else stops the duplicate.
    //
    // Fix: serialize identical-identity creators on a transaction-scoped advisory lock
    // (the same pattern realtimePipeline.createOffenseFromAlert and first-install
    // registration use), and do the SELECT + INSERT/UPDATE inside it. A second creator
    // blocks until the first commits, then sees its row and dedups. The increment is an
    // atomic SQL expression too, so it can never lose an update even if the lock is ever
    // relaxed. The exact status-aware 1-hour rolling-window dedup semantics are preserved.
    const oneHourAgo = new Date(Date.now() - 60 * 60 * 1000);
    const dedupLockKey = parseInt(
      createHash("sha256")
        .update(`manual-alert:${tenantId}:${validation.data.title}:${validation.data.severity}:${validation.data.category}`)
        .digest("hex").slice(0, 15),
      16,
    ) % 9007199254740991;

    const { alert, deduped } = await db.transaction(async (tx: typeof db) => {
      await tx.execute(sql`SELECT pg_advisory_xact_lock(${dedupLockKey})`);

      const existingAlerts = await tx.select().from(alerts)
        .where(and(
          eq(alerts.tenantId, tenantId),
          eq(alerts.title, validation.data.title),
          eq(alerts.severity, validation.data.severity),
          eq(alerts.category, validation.data.category),
          sql`${alerts.createdAt} >= ${oneHourAgo}`,
          sql`${alerts.status} NOT IN ('resolved', 'closed', 'false_positive')`
        ))
        .limit(1);

      if (existingAlerts.length > 0) {
        // Atomic increment (never a JS read-modify-write) on the existing alert.
        const [updated] = await tx.update(alerts)
          .set({
            duplicateCount: sql`COALESCE(${alerts.duplicateCount}, 1) + 1`,
            updatedAt: new Date(),
          })
          .where(eq(alerts.id, existingAlerts[0].id))
          .returning();
        return { alert: updated, deduped: true };
      }

      // alertNumber is a serial column — PostgreSQL assigns it atomically
      const [created] = await tx.insert(alerts).values({
        ...validation.data,
        tenantId,
        status: 'new',
        duplicateCount: 1,
      }).returning();
      return { alert: created, deduped: false };
    });

    if (deduped) {
      auditLog(SecurityEvents.ALERT_UPDATED, { userId,
        alertId: alert.id,
        action: 'duplicate_merged',
        duplicateCount: alert.duplicateCount,
        tenantId
      });
      return res.status(200).json({
        ...alert,
        deduplicated: true,
        message: 'Alert merged with existing similar alert'
      });
    }

    auditLog(SecurityEvents.ALERT_CREATED, { userId,
      alertId: alert.id,
      severity: alert.severity,
      tenantId
    });

    res.status(201).json(alert);
  } catch (error: any) {
    siemLog.error(`Error creating alert: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to create alert" });
  }
});

/**
 * Resolve the tenant to scope a write that addresses ONE alert by id.
 *
 * enforceTenantIsolation deliberately sets req.tenantId = null for a superadmin
 * in the aggregate "All tenants" view: reads there must match every tenant. A
 * write needs one concrete tenant, and every alert action here answered that
 * null with 400 "Tenant context required" — so a superadmin who picked "All
 * tenants" (the only way to see every alert at once, and a view the operator
 * lands on as soon as they use the switcher) could not acknowledge, resolve,
 * escalate, annotate or edit ANY alert. Out of the box that reads as the
 * product being broken.
 *
 * In that view the scope belongs to the alert, not the viewer: look the row up
 * by id and use its own tenant. This grants nothing new — enforceTenantIsolation
 * only nulls the tenant for a superadmin, whose isSuperAdmin flag already
 * authorizes any tenant. Every other caller keeps a concrete req.tenantId and
 * takes the unchanged path, so a non-superadmin can still only ever touch their
 * own tenant's rows.
 *
 * Returns notFound when no alert has that id, so callers answer 404 rather than
 * a misleading "tenant" error.
 */
async function resolveAlertTenant(
  req: Request,
  alertId: string,
): Promise<{ tenantId: string | null; notFound: boolean }> {
  const reqTenant = (req as any).tenantId as string | null | undefined;
  if (reqTenant) return { tenantId: reqTenant, notFound: false };
  if (!(req as any).isSuperAdmin) return { tenantId: null, notFound: false };
  const [row] = await db
    .select({ tenantId: alerts.tenantId })
    .from(alerts)
    .where(eq(alerts.id, alertId));
  if (!row) return { tenantId: null, notFound: true };
  return { tenantId: row.tenantId, notFound: false };
}

router.patch("/alerts/:id", isAuthenticated, requireAnalyst, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const userId = (req.user as any)?.id;
    const { tenantId, notFound } = await resolveAlertTenant(req, req.params.id);
    if (notFound) {
      return res.status(404).json({ error: "Alert not found" });
    }
    if (!tenantId) {
      return res.status(400).json({ error: "Tenant context required" });
    }

    const validation = alertUpdateSchema.safeParse(req.body);
    if (!validation.success) {
      return res.status(400).json({ error: "Validation failed", details: validation.error.errors });
    }
    
    const [existingAlert] = await db.select().from(alerts)
      .where(and(eq(alerts.id, req.params.id), eq(alerts.tenantId, tenantId)));
    
    if (!existingAlert) {
      return res.status(404).json({ error: "Alert not found" });
    }
    
    const updateData: any = { ...validation.data, updatedAt: new Date() };
    
    if (validation.data.status === 'acknowledged' && existingAlert.status === 'new') {
      updateData.acknowledgedAt = new Date();
    }
    // Stamp resolvedAt on resolve OR close, preserving any earlier first-resolution
    // time. The alert SLA/MTTR aggregation computes avgResMin and per-severity
    // resolve-compliance from `resolvedAt − createdAt` (productionSiem.ts), so a
    // direct new/acknowledged/investigating → closed transition that left resolvedAt
    // NULL dropped the alert from MTTR and — past its resolve window — counted it as
    // an SLA breach, even though it was closed on time. The bulk path
    // (bulkUpdateAlerts) already COALESCE-stamps on close; mirror it here (the `??`
    // preserves an existing resolution, matching COALESCE(resolvedAt, now())).
    if (validation.data.status === 'resolved' || validation.data.status === 'closed') {
      updateData.resolvedAt = existingAlert.resolvedAt ?? new Date();
    }
    // Reopening (resolved/closed → investigating/new/…) must CLEAR resolvedAt —
    // otherwise the stale resolve time keeps counting the now-open alert as
    // "resolved within SLA" and corrupts MTTR. Mirrors the offense reopen fix.
    else if (validation.data.status) {
      updateData.resolvedAt = null;
    }
    if (validation.data.status === 'closed') {
      updateData.closedAt = new Date();
    }
    
    const [alert] = await db.update(alerts)
      .set(updateData)
      .where(and(eq(alerts.id, req.params.id), eq(alerts.tenantId, tenantId)))
      .returning();
    
    // Create status change note
    if (validation.data.status && validation.data.status !== existingAlert.status) {
      await db.insert(alertNotes).values({
        alertId: req.params.id,
        userId,
        noteType: 'status_change',
        content: `Status changed from ${existingAlert.status} to ${validation.data.status}`,
        previousValue: existingAlert.status,
        newValue: validation.data.status
      });
    }
    
    auditLog(SecurityEvents.ALERT_UPDATED, { userId,
      alertId: alert.id,
      changes: Object.keys(validation.data),
      tenantId
    });
    
    res.json(alert);
  } catch (error: any) {
    siemLog.error(`Error updating alert: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to update alert" });
  }
});

router.post("/alerts/:id/notes", isAuthenticated, requireAnalyst, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const userId = (req.user as any)?.id;
    const { tenantId, notFound } = await resolveAlertTenant(req, req.params.id);
    if (notFound) {
      return res.status(404).json({ error: "Alert not found" });
    }
    if (!tenantId) {
      return res.status(400).json({ error: "Tenant context required" });
    }
    
    // Verify alert belongs to tenant before allowing note
    const ownsAlert = await verifyAlertTenantOwnership(req.params.id, tenantId);
    if (!ownsAlert) {
      return res.status(404).json({ error: "Alert not found" });
    }
    
    const validation = alertNoteSchema.safeParse(req.body);
    if (!validation.success) {
      return res.status(400).json({ error: "Validation failed", details: validation.error.errors });
    }
    
    const [note] = await db.insert(alertNotes).values({
      alertId: req.params.id,
      userId,
      noteType: 'comment',
      content: validation.data.content
    }).returning();
    
    auditLog(SecurityEvents.DATA_MODIFIED, { userId,
      action: 'alert_note_created',
      alertId: req.params.id,
      tenantId
    });
    
    res.status(201).json(note);
  } catch (error: any) {
    siemLog.error(`Error creating alert note: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to create note" });
  }
});

router.get("/alerts/:id/notes", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = requestTenantId(req);
    if (!tenantId) {
      return res.status(400).json({ error: "Tenant context required" });
    }
    
    // Verify alert belongs to tenant
    const ownsAlert = await verifyAlertTenantOwnership(req.params.id, tenantId);
    if (!ownsAlert) {
      return res.status(404).json({ error: "Alert not found" });
    }
    
    const notes = await db.select().from(alertNotes)
      .where(eq(alertNotes.alertId, req.params.id))
      .orderBy(desc(alertNotes.createdAt))
      .limit(500);
    
    res.json(notes);
  } catch (error: any) {
    siemLog.error(`Error fetching alert notes: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to fetch notes" });
  }
});

router.post("/alerts/:id/escalate", isAuthenticated, requireAnalyst, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const userId = (req.user as any)?.id;
    const { tenantId, notFound } = await resolveAlertTenant(req, req.params.id);
    if (notFound) {
      return res.status(404).json({ error: "Alert not found" });
    }
    if (!tenantId) {
      return res.status(400).json({ error: "Tenant context required" });
    }
    
    const validation = alertEscalateSchema.safeParse(req.body);
    if (!validation.success) {
      return res.status(400).json({ error: "Validation failed", details: validation.error.errors });
    }
    
    const [alert] = await db.select().from(alerts)
      .where(and(eq(alerts.id, req.params.id), eq(alerts.tenantId, tenantId)));
    
    if (!alert) {
      return res.status(404).json({ error: "Alert not found" });
    }
    
    const [updatedAlert] = await db.update(alerts)
      .set({
        status: 'escalated',
        escalatedTo: validation.data.escalatedTo,
        escalationLevel: (alert.escalationLevel || 0) + 1,
        updatedAt: new Date()
      })
      .where(and(eq(alerts.id, req.params.id), eq(alerts.tenantId, tenantId)))
      .returning();
    
    await db.insert(alertNotes).values({
      alertId: req.params.id,
      userId,
      noteType: 'escalation',
      content: `Alert escalated to ${validation.data.escalatedTo || 'next level'}. Reason: ${validation.data.reason || 'Not specified'}`
    });
    
    auditLog(SecurityEvents.ALERT_UPDATED, { userId,
      action: 'alert_escalated',
      alertId: req.params.id,
      escalationLevel: updatedAlert.escalationLevel,
      tenantId
    });
    
    res.json(updatedAlert);
  } catch (error: any) {
    siemLog.error(`Error escalating alert: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to escalate alert" });
  }
});

// Quick acknowledge endpoint
router.post("/alerts/:id/acknowledge", isAuthenticated, requireAnalyst, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const userId = (req.user as any)?.id;
    const { tenantId, notFound } = await resolveAlertTenant(req, req.params.id);
    if (notFound) {
      return res.status(404).json({ error: "Alert not found" });
    }
    if (!tenantId) {
      return res.status(400).json({ error: "Tenant context required" });
    }
    
    const [alert] = await db.select().from(alerts)
      .where(and(eq(alerts.id, req.params.id), eq(alerts.tenantId, tenantId)));
    
    if (!alert) {
      return res.status(404).json({ error: "Alert not found" });
    }
    
    if (alert.status !== 'new') {
      return res.status(400).json({ error: "Alert already acknowledged" });
    }
    
    const [updatedAlert] = await db.update(alerts)
      .set({
        status: 'acknowledged',
        acknowledgedAt: new Date(),
        assignedTo: userId,
        updatedAt: new Date()
      })
      .where(and(eq(alerts.id, req.params.id), eq(alerts.tenantId, tenantId)))
      .returning();
    
    await db.insert(alertNotes).values({
      alertId: req.params.id,
      userId,
      noteType: 'status_change',
      content: 'Alert acknowledged'
    });
    
    auditLog(SecurityEvents.ALERT_UPDATED, { userId,
      action: 'alert_acknowledged',
      alertId: req.params.id,
      tenantId
    });
    
    res.json(updatedAlert);
  } catch (error: any) {
    siemLog.error(`Error acknowledging alert: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to acknowledge alert" });
  }
});

// Quick resolve endpoint with resolution notes
const alertResolveSchema = z.object({
  resolution: z.string().min(1).max(5000),
  rootCause: z.string().max(2000).optional(),
  isFalsePositive: z.boolean().optional().default(false)
});

router.post("/alerts/:id/resolve", isAuthenticated, requireAnalyst, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const userId = (req.user as any)?.id;
    const { tenantId, notFound } = await resolveAlertTenant(req, req.params.id);
    if (notFound) {
      return res.status(404).json({ error: "Alert not found" });
    }
    if (!tenantId) {
      return res.status(400).json({ error: "Tenant context required" });
    }
    
    const validation = alertResolveSchema.safeParse(req.body);
    if (!validation.success) {
      return res.status(400).json({ error: "Validation failed", details: validation.error.errors });
    }
    
    const [alert] = await db.select().from(alerts)
      .where(and(eq(alerts.id, req.params.id), eq(alerts.tenantId, tenantId)));
    
    if (!alert) {
      return res.status(404).json({ error: "Alert not found" });
    }
    
    if (alert.status === 'resolved' || alert.status === 'closed') {
      return res.status(400).json({ error: "Alert already resolved or closed" });
    }
    
    const newStatus = validation.data.isFalsePositive ? 'false_positive' : 'resolved';
    
    const [updatedAlert] = await db.update(alerts)
      .set({
        status: newStatus,
        resolvedAt: new Date(),
        updatedAt: new Date()
      })
      .where(and(eq(alerts.id, req.params.id), eq(alerts.tenantId, tenantId)))
      .returning();
    
    await db.insert(alertNotes).values({
      alertId: req.params.id,
      userId,
      noteType: 'action',
      content: `Resolution: ${validation.data.resolution}${validation.data.rootCause ? `\nRoot Cause: ${validation.data.rootCause}` : ''}`
    });
    
    auditLog(SecurityEvents.ALERT_UPDATED, { userId,
      action: 'alert_resolved',
      alertId: req.params.id,
      status: newStatus,
      tenantId
    });
    
    res.json(updatedAlert);
  } catch (error: any) {
    siemLog.error(`Error resolving alert: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to resolve alert" });
  }
});

// Compute SLA acknowledge/resolve breaches + warnings for a set of open alerts
// against a SINGLE tenant SLA policy row. `slaConfig` is one `sla_configurations`
// row (per-severity targets live in COLUMNS on that one row — there is NO
// `severity` column, so callers must pick the default/any policy row, NOT
// `.find(s => s.severity === ...)`, which matches nothing and skips every alert).
// Pure + exported so the SLA breach math is regression-testable without a DB.
export function computeSlaBreaches(
  openAlerts: Array<any>,
  slaConfig: any,
  now: Date = new Date(),
): { breaches: any[]; warnings: any[] } {
  const cfg = slaConfig ?? {};
  const breaches: any[] = [];
  const warnings: any[] = [];

  for (const alert of openAlerts) {
    const alertAge = (now.getTime() - new Date(alert.createdAt!).getTime()) / 1000 / 60; // in minutes

    // Resolve severity-specific SLA thresholds from the DB schema column names
    const sev = (alert.severity ?? 'medium') as string;
    const ackThreshold: number =
      sev === 'critical' ? (cfg.criticalResponseMinutes ?? 15) :
      sev === 'high'     ? (cfg.highResponseMinutes     ?? 60) :
      sev === 'medium'   ? (cfg.mediumResponseMinutes   ?? 240) :
                           (cfg.lowResponseMinutes      ?? 1440);
    const resolveThreshold: number =
      sev === 'critical' ? (cfg.criticalResolutionMinutes ?? 60) :
      sev === 'high'     ? (cfg.highResolutionMinutes     ?? 240) :
      sev === 'medium'   ? (cfg.mediumResolutionMinutes   ?? 1440) :
                           (cfg.lowResolutionMinutes      ?? 4320);

    // Check acknowledge SLA
    if (alert.status === 'new' && !alert.acknowledgedAt) {
      if (alertAge > ackThreshold) {
        breaches.push({
          alertId: alert.id,
          alertNumber: alert.alertNumber,
          title: alert.title,
          severity: alert.severity,
          slaType: 'acknowledge',
          thresholdMinutes: ackThreshold,
          actualMinutes: Math.round(alertAge),
          breachMinutes: Math.round(alertAge - ackThreshold)
        });
      } else if (alertAge > ackThreshold * 0.8) {
        warnings.push({
          alertId: alert.id,
          alertNumber: alert.alertNumber,
          title: alert.title,
          severity: alert.severity,
          slaType: 'acknowledge',
          thresholdMinutes: ackThreshold,
          actualMinutes: Math.round(alertAge),
          remainingMinutes: Math.round(ackThreshold - alertAge)
        });
      }
    }

    // Check resolve SLA
    if (alertAge > resolveThreshold && !alert.resolvedAt) {
      breaches.push({
        alertId: alert.id,
        alertNumber: alert.alertNumber,
        title: alert.title,
        severity: alert.severity,
        slaType: 'resolve',
        thresholdMinutes: resolveThreshold,
        actualMinutes: Math.round(alertAge),
        breachMinutes: Math.round(alertAge - resolveThreshold)
      });
    } else if (alertAge > resolveThreshold * 0.8 && !alert.resolvedAt) {
      warnings.push({
        alertId: alert.id,
        alertNumber: alert.alertNumber,
        title: alert.title,
        severity: alert.severity,
        slaType: 'resolve',
        thresholdMinutes: resolveThreshold,
        actualMinutes: Math.round(alertAge),
        remainingMinutes: Math.round(resolveThreshold - alertAge)
      });
    }
  }

  return { breaches, warnings };
}

// SLA breach checking endpoint
router.get("/alerts/sla/breaches", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = requestTenantId(req);
    if (!tenantId) {
      return res.status(400).json({ error: "Tenant context required" });
    }

    // Get active SLA configurations
    const slaConfigs = await db.select().from(slaConfigurations)
      .where(eq(slaConfigurations.tenantId, tenantId))
      .limit(200);

    // Get open alerts (not resolved/closed). Only the columns the SLA math
    // reads — the full row carries jsonb (iocs, metadata, sourceLogIds) that made
    // this a multi-megabyte scan at the cap. Oldest-first so when the cap DOES
    // bind, the rows kept are the most overdue ones: the cap can then only
    // under-report warnings, never hide the worst breaches.
    const openAlerts = await db.select({
        id: alerts.id,
        alertNumber: alerts.alertNumber,
        title: alerts.title,
        severity: alerts.severity,
        status: alerts.status,
        createdAt: alerts.createdAt,
        acknowledgedAt: alerts.acknowledgedAt,
        resolvedAt: alerts.resolvedAt,
      }).from(alerts)
      .where(and(
        eq(alerts.tenantId, tenantId),
        sql`${alerts.status} NOT IN ('resolved', 'closed', 'false_positive')`
      ))
      .orderBy(alerts.createdAt)
      .limit(10000);

    const now = new Date();
    // sla_configurations has NO `severity` column — per-severity targets are COLUMNS
    // on a single policy row keyed by isDefault. The prior `.find(s => s.severity ===
    // alert.severity)` therefore matched nothing, `continue`d past every alert, and this
    // endpoint ALWAYS reported zero breaches even for grossly overdue alerts. Read the
    // default (or any) policy row, mirroring the sibling /alerts/sla/metrics handler.
    const slaConfig: any = slaConfigs.find((s: any) => s.isDefault) ?? slaConfigs[0] ?? {};
    const { breaches, warnings } = computeSlaBreaches(openAlerts, slaConfig, now);

    res.json({
      breaches,
      warnings,
      summary: {
        totalBreaches: breaches.length,
        totalWarnings: warnings.length,
        byType: {
          acknowledge: breaches.filter((b: any) => b.slaType === 'acknowledge').length,
          resolve: breaches.filter((b: any) => b.slaType === 'resolve').length
        }
      }
    });
  } catch (error: any) {
    siemLog.error(`Error checking SLA breaches: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to check SLA breaches" });
  }
});

// SLA metrics and compliance reporting
router.get("/alerts/sla/metrics", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = requestTenantId(req);
    if (!tenantId) {
      return res.status(400).json({ error: "Tenant context required" });
    }
    
    const days = Math.min(Math.max(parseInt(req.query.days as string) || 30, 1), 365);
    const startDate = new Date(Date.now() - days * 24 * 60 * 60 * 1000);

    // Get SLA configs first so we can embed thresholds into the aggregation query
    const slaConfigs = await db.select().from(slaConfigurations)
      .where(eq(slaConfigurations.tenantId, tenantId))
      .limit(200);

    // sla_configurations has NO `severity` column — per-severity targets are COLUMNS
    // (critical/high/…ResponseMinutes) on a single row keyed by isDefault, not one row
    // per severity. The old `cfgBySev` map keyed on the non-existent `c.severity` was
    // therefore ALWAYS empty, so every threshold silently collapsed to the hardcoded
    // fallbacks and the tenant's configured SLA targets were never read (wrong ack/
    // resolve compliance %). Read the default (or any) policy row, mirroring the sibling
    // /sla-metrics handler.
    const slaConfig: any = slaConfigs.find((s: any) => s.isDefault) ?? slaConfigs[0] ?? {};

    function getSlaThresholds(sev: string) {
      const c = slaConfig;
      const ackT: number = sev === 'critical' ? (c.criticalResponseMinutes ?? 15) :
                           sev === 'high'     ? (c.highResponseMinutes ?? 60) :
                           sev === 'medium'   ? (c.mediumResponseMinutes ?? 240) :
                                               (c.lowResponseMinutes ?? 1440);
      const resT: number = sev === 'critical' ? (c.criticalResolutionMinutes ?? 60) :
                           sev === 'high'     ? (c.highResolutionMinutes ?? 240) :
                           sev === 'medium'   ? (c.mediumResolutionMinutes ?? 1440) :
                                               (c.lowResolutionMinutes ?? 4320);
      return { ackT, resT };
    }

    const { ackT: ackCrit, resT: resCrit } = getSlaThresholds('critical');
    const { ackT: ackHigh, resT: resHigh } = getSlaThresholds('high');
    const { ackT: ackMed,  resT: resMed  } = getSlaThresholds('medium');
    const { ackT: ackLow,  resT: resLow  } = getSlaThresholds('low');
    const { ackT: ackInfo, resT: resInfo  } = getSlaThresholds('informational');

    // Single aggregation query — replaces fetching 10k rows + JS iteration loops
    const aggRows = await db.select({
      severity: alerts.severity,
      total: sql<number>`COUNT(*)::int`,
      avgAckMin: sql<number>`COALESCE(AVG(CASE WHEN ${alerts.acknowledgedAt} IS NOT NULL
        THEN EXTRACT(EPOCH FROM (${alerts.acknowledgedAt} - ${alerts.createdAt})) / 60.0 END), 0)`,
      avgResMin: sql<number>`COALESCE(AVG(CASE WHEN ${alerts.resolvedAt} IS NOT NULL
        THEN EXTRACT(EPOCH FROM (${alerts.resolvedAt} - ${alerts.createdAt})) / 60.0 END), 0)`,
      // The threshold values are bound parameters; node-postgres sends them
      // untyped, so Postgres infers them as `text` inside the CASE and the
      // `numeric BETWEEN 0 AND <case>` comparison fails with
      // "operator does not exist: numeric <= text". Cast each to int so the
      // comparison stays numeric.
      ackCompliant: sql<number>`COUNT(CASE WHEN ${alerts.acknowledgedAt} IS NOT NULL
        AND EXTRACT(EPOCH FROM (${alerts.acknowledgedAt} - ${alerts.createdAt})) / 60.0 BETWEEN 0 AND
        CASE ${alerts.severity}
          WHEN 'critical' THEN ${ackCrit}::int WHEN 'high' THEN ${ackHigh}::int
          WHEN 'medium'   THEN ${ackMed}::int  WHEN 'low'  THEN ${ackLow}::int
          ELSE ${ackInfo}::int
        END THEN 1 END)::int`,
      resCompliant: sql<number>`COUNT(CASE WHEN ${alerts.resolvedAt} IS NOT NULL
        AND EXTRACT(EPOCH FROM (${alerts.resolvedAt} - ${alerts.createdAt})) / 60.0 BETWEEN 0 AND
        CASE ${alerts.severity}
          WHEN 'critical' THEN ${resCrit}::int WHEN 'high' THEN ${resHigh}::int
          WHEN 'medium'   THEN ${resMed}::int  WHEN 'low'  THEN ${resLow}::int
          ELSE ${resInfo}::int
        END THEN 1 END)::int`,
    }).from(alerts)
      .where(and(
        eq(alerts.tenantId, tenantId),
        // Scope the window on when the alert EXISTED (created_at), not resolved_at.
        // `resolved_at >= startDate` is false for NULL, so the old predicate admitted
        // only already-resolved alerts — an alert blown past its resolve deadline but
        // still open was invisible, overstating resolve compliance (and ack compliance
        // was measured over the resolved subset only). The compliant-count CASEs below
        // already require the respective timestamp IS NOT NULL, so an unresolved/overdue
        // alert now correctly counts against compliance instead of being excluded.
        sql`${alerts.createdAt} >= ${startDate}`
      ))
      .groupBy(alerts.severity);

    const metrics: any = {
      period: { days, startDate: startDate.toISOString() },
      overall: { totalResolved: 0, slaCompliance: { acknowledge: 0, resolve: 0 } },
      bySeverity: {} as Record<string, any>
    };

    let totalCount = 0, totalAckCompliant = 0, totalResCompliant = 0;

    for (const row of aggRows) {
      const sev = row.severity ?? 'unknown';
      const count = Number(row.total);
      const ackC = Number(row.ackCompliant);
      const resC = Number(row.resCompliant);
      metrics.bySeverity[sev] = {
        count,
        avgAckTime: Math.round(Number(row.avgAckMin)),
        avgResolveTime: Math.round(Number(row.avgResMin)),
        ackCompliance: count > 0 ? Math.round((ackC / count) * 100) : 0,
        resolveCompliance: count > 0 ? Math.round((resC / count) * 100) : 0,
      };
      totalCount += count;
      totalAckCompliant += ackC;
      totalResCompliant += resC;
    }

    metrics.overall.totalResolved = totalCount;
    if (totalCount > 0) {
      metrics.overall.slaCompliance.acknowledge = Math.round((totalAckCompliant / totalCount) * 100);
      metrics.overall.slaCompliance.resolve = Math.round((totalResCompliant / totalCount) * 100);
    }

    res.json(metrics);
  } catch (error: any) {
    siemLog.error(`Error fetching SLA metrics: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to fetch SLA metrics" });
  }
});

// ===== CORRELATION RULES =====

router.get("/correlation-rules", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = requestTenantId(req);
    if (!tenantId) {
      return res.status(400).json({ error: "Tenant context required" });
    }
    const limit = Math.min(Math.max(parseInt(req.query.limit as string) || 50, 1), 500);
    const offset = Math.max(parseInt(req.query.offset as string) || 0, 0);
    const search = ((req.query.search as string) || "").trim();

    // Optional case-insensitive search over name/description so the UI can find
    // rules across the WHOLE set (server-side), not just the current page.
    const whereClause = search
      ? and(
          eq(correlationRules.tenantId, tenantId),
          or(
            ilike(correlationRules.name, `%${escapeLike(String(search))}%`),
            ilike(correlationRules.description, `%${escapeLike(String(search))}%`),
          ),
        )
      : eq(correlationRules.tenantId, tenantId);

    const cache = CacheService.getInstance();
    const cacheKey = `corrules:${tenantId}:${limit}:${offset}:${search}`;
    const cached = cache.get<any>('query', cacheKey);
    if (cached) {
      // no-store, not max-age. Create, edit, delete and enable/disable all
      // invalidate ['/api/siem/correlation-rules'], and a browser-cacheable
      // response makes that invalidation a no-op for as long as the max-age
      // says: the refetch is answered from the browser's own cache, so a
      // deleted rule stays on the page under the toast announcing its deletion
      // (B56-CONFIG-001, the same shape). The SERVER-side CacheService entry
      // below is untouched, so dropping the browser directive costs no query.
      res.set("Cache-Control", "no-store");
      return res.json(cached);
    }

    // total reflects the (optionally search-filtered) set so the client can paginate
    const [{ total }] = await db.select({ total: sql<number>`count(*)::int` })
      .from(correlationRules)
      .where(whereClause);

    const rules = await db.select().from(correlationRules)
      .where(whereClause)
      .orderBy(desc(correlationRules.createdAt))
      .limit(limit)
      .offset(offset);

    // Map DB column names to what the frontend expects
    const enriched = rules.map((rule: any) => presentCorrelationRule(rule));

    const payload = { rules: enriched, total, limit, offset };
    cache.set('query', cacheKey, payload);
    res.set("Cache-Control", "no-store");
    res.json(payload);
  } catch (error: any) {
    siemLog.error(`Error fetching correlation rules: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to fetch rules" });
  }
});

// Correlation rules stats (total + active counts)
router.get("/correlation-rules/stats", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = requestTenantId(req);
    const isSuperAdmin = (req as any).isSuperAdmin;
    if (!isSuperAdmin && !tenantId) return res.status(400).json({ error: "Tenant context required" });
    // The caller's WORKSPACE, not their role. This used to be
    // `isSuperAdmin ? [] : [eq(tenantId)]`, so a superadmin who had selected a
    // customer workspace (X-Selected-Tenant) still got platform-wide counts on
    // the rules page while the list beside them showed only that tenant's rules.
    // workspacePredicate() is undefined only for the explicit "All tenants" view.
    const scope = workspacePredicate(correlationRules.tenantId, req);

    const [totalRes] = await db.select({ count: count() }).from(correlationRules)
      .where(scope);
    const [activeRes] = await db.select({ count: count() }).from(correlationRules)
      .where(and(scope, eq(correlationRules.isEnabled, true)));

    // Distinct MITRE techniques mapped BY THE RULES themselves. The UI counter
    // previously read /api/siem/mitre-techniques (the global ATT&CK reference
    // library, which is empty unless separately seeded → showed 0), so it never
    // reflected the rules' own coverage. Count distinct entries of the rules'
    // mitre_technique_ids array instead.
    const mitreRes: any = await db.execute(sql`
      SELECT COUNT(DISTINCT t) AS n
      FROM (
        SELECT UNNEST(mitre_technique_ids) AS t
        FROM correlation_rules
        ${scope ? sql`WHERE ${scope}` : sql``}
      ) s
    `);
    const mitreTechniques = Number((mitreRes.rows ?? mitreRes)[0]?.n ?? 0);

    res.json({ total: Number(totalRes.count), active: Number(activeRes.count), mitreTechniques });
  } catch (error: any) {
    siemLog.error(`Error fetching correlation rules stats: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to fetch rules stats" });
  }
});

// AI-powered correlation rule generation
router.post("/correlation-rules/ai-generate", aiSearchLimiter, isAuthenticated, requireContentDev, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = requestTenantId(req);
    if (!tenantId) {
      return res.status(400).json({ error: "Tenant context required" });
    }
    
    const { description } = req.body;
    if (!description || typeof description !== 'string' || description.length < 10) {
      return res.status(400).json({ error: "Please provide a detailed description of the rule you want to create (at least 10 characters)" });
    }
    
    // Get existing rule names to avoid duplicates
    const existingRules = await db.select({ name: correlationRules.name })
      .from(correlationRules)
      .where(eq(correlationRules.tenantId, tenantId));
    const existingRuleNames = existingRules.map((r: any) => r.name);
    
    const result = await claudeService.generateCorrelationRule(description, {
      tenantId,
      existingRuleNames
    });
    
    if (!result.success) {
      return res.status(500).json({ error: result.error || "Failed to generate rule", explanation: result.explanation });
    }
    
    res.json({
      success: true,
      rule: result.rule,
      explanation: result.explanation
    });
  } catch (error: any) {
    siemLog.error(`Error generating AI correlation rule: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to generate rule" });
  }
});

/**
 * Fold a rule's authoring `groupBy` / `uniqueField` into the ruleLogic the engine reads.
 *
 * Both are validated at the TOP LEVEL of a correlation-rule payload — the create
 * and update handlers pass them to unsupportedRuleFieldUses() to refuse a use the
 * engine cannot evaluate — but `correlation_rules` has no column for either. They
 * rode through `...rest` into db.insert()/update(), where Drizzle silently ignores
 * a key with no column, so they were validated and then discarded.
 *
 * The engine reads them from ruleLogic (realtimePipeline: `ruleLogic.groupBy`,
 * `ruleLogic.uniqueField`), so that is where they must land. Without this a rule
 * authored "5 failed logins PER USER in 10 minutes" stores, lists as enabled and
 * counts globally — firing on five different users' single failures. A rule that
 * does not do what it says, with a 201 to report success, is V87-001's harm.
 *
 * An explicit top-level value wins over one already inside ruleLogic; absent
 * fields are not invented, so a payload carrying neither is unchanged.
 */
function mergeGroupingIntoRuleLogic(
  ruleLogic: any,
  groupBy: unknown,
  uniqueField: unknown,
): any {
  if (groupBy === undefined && uniqueField === undefined) return ruleLogic;
  const out: any = { ...(ruleLogic && typeof ruleLogic === "object" ? ruleLogic : {}) };
  // A string sets, `null` clears, `undefined` leaves the stored value alone.
  if (groupBy !== undefined) { if (groupBy === null) delete out.groupBy; else out.groupBy = groupBy; }
  if (uniqueField !== undefined) { if (uniqueField === null) delete out.uniqueField; else out.uniqueField = uniqueField; }
  return out;
}

/**
 * A payload that says two different things about the same grouping — a
 * top-level `groupBy` AND a `ruleLogic.groupBy` that disagree — is refused, not
 * silently resolved. Whichever one the server picked, the author meant the
 * other half the time, and a rule that groups by the wrong entity is exactly
 * the V90-001 harm (fires on five users' single failures, or never fires) with
 * a 201 to say it worked. Returns the name of the conflicting property, or null.
 */
function conflictingGrouping(d: any): string | null {
  for (const k of ["groupBy", "uniqueField"] as const) {
    const top = d?.[k];
    const nested = d?.ruleLogic?.[k];
    if (top !== undefined && nested !== undefined && top !== nested) return k;
  }
  return null;
}

/**
 * The engine reads grouping and threshold from ruleLogic; the editor and the
 * API's own create contract speak of them at the top level. Every read surface
 * (create, patch, list, get) mirrors them up so a client never has to know
 * which JSON column the engine happens to compile from.
 */
function presentCorrelationRule(rule: any): any {
  const rl = (rule?.ruleLogic && typeof rule.ruleLogic === "object") ? rule.ruleLogic : {};
  return {
    ...rule,
    severity: rule.outputSeverity || 'medium',
    category: rule.outputCategory || 'threat_detection',
    matchCount: rule.triggerCount || 0,
    mitreAttackIds: rule.mitreTechniqueIds || [],
    groupBy: rl.groupBy ?? null,
    uniqueField: rl.uniqueField ?? null,
    threshold: Number.isFinite(Number(rl.threshold)) && Number(rl.threshold) >= 1 ? Number(rl.threshold) : 1,
  };
}

router.post("/correlation-rules", isAuthenticated, requireContentDev, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = requestTenantId(req);
    const userId = (req.user as any)?.id;
    if (!tenantId) {
      return res.status(400).json({ error: "Tenant context required" });
    }
    
    const validation = correlationRuleSchema.safeParse(req.body);
    if (!validation.success) {
      return res.status(400).json({ error: "Validation failed", details: validation.error.errors });
    }
    
    // A catalogued field used in a way the engine cannot evaluate is inert in
    // exactly the same way an unknown operator is: the rule stores, lists as
    // enabled, and never fires (V87-001). Refuse it, and say which use is the
    // problem — this is the canonical correlation-rule table, so it is the path
    // the rule editor actually writes through.
    {
      const d = validation.data as any;
      const bad = unsupportedRuleFieldUses(
        d.conditions?.length ? d.conditions : d.ruleLogic?.conditions, d.groupBy, d.uniqueField);
      const badRe = rejectedRegexConditions(d.conditions?.length ? d.conditions : d.ruleLogic?.conditions);
      if (badRe.length) {
        return res.status(400).json({
          error: "Rejected by the regex safety gate",
          message: `${badRe.map((r: { index: number; field: string; operator: string }) => `condition ${r.index} (${r.field} ${r.operator})`).join(", ")} — a rule with an unusable regex would never match.`,
          rejectedRegex: badRe,
        });
      }
      if (bad.length) {
        return res.status(400).json({
          error: "Unsupported field/operator combination",
          message: `${bad.map((f) => `${f.field} ${f.use}`).join(", ")} — a rule using one would never match.`,
          unsupported: bad,
        });
      }
    }

    const { severity, category, mitreAttackIds, timeWindow, threshold, ruleLogic, conditions, mitreTechniqueIds, groupBy, uniqueField, ...rest } = validation.data as any;
    {
      const conflict = conflictingGrouping(validation.data);
      if (conflict) {
        return res.status(400).json({
          error: "Conflicting grouping",
          message: `${conflict} is given at the top level and inside ruleLogic with different values — send one, or the same value in both.`,
          conflict,
        });
      }
    }
    // groupBy/uniqueField are destructured OUT of `rest` deliberately: there is no
    // column for them, so leaving them in the spread is what silently dropped them.
    //
    // The same was true of `threshold`: destructured, validated, and then never
    // written anywhere. The engine reads `ruleLogic.threshold || 1`, so a rule
    // authored through the documented API contract ({ threshold: 5, groupBy })
    // with no nested ruleLogic block stored as threshold 1 and fired on the FIRST
    // event. When the author gave no ruleLogic, one is synthesized from the
    // top-level fields; an explicitly sent top-level threshold also wins over a
    // nested one (zod's default(1) is not "explicit", so the raw body decides).
    // Precedence when both are sent explicitly: the nested value wins — ruleLogic
    // is the engine's own location, and a client that spreads a GET (which
    // mirrors threshold to the top level) into a PATCH after editing the nested
    // one must not have its edit overridden by the stale mirror.
    const nestedThresholdSent = req.body?.ruleLogic?.threshold !== undefined;
    const explicitThreshold = (req.body?.threshold !== undefined && !nestedThresholdSent) ? threshold : undefined;
    const baseLogic: any = ruleLogic
      ? { ...ruleLogic }
      : { conditions: conditions ?? [], timeWindow: timeWindow ?? 5, customExpression: "" };
    if (explicitThreshold !== undefined || baseLogic.threshold === undefined) {
      baseLogic.threshold = explicitThreshold ?? threshold ?? 1;
    }
    const persistedRuleLogic = mergeGroupingIntoRuleLogic(baseLogic, groupBy, uniqueField);

    const [rule] = await db.insert(correlationRules).values({
      ...rest,
      tenantId,
      createdBy: userId,
      outputSeverity: severity || 'medium',
      outputCategory: category || 'threat_detection',
      mitreTechniqueIds: mitreTechniqueIds || mitreAttackIds || [],
      timeWindowMinutes: timeWindow || ruleLogic?.timeWindow || 5,
      conditions: (conditions?.length ? conditions : null) ?? ruleLogic?.conditions ?? [],
      ruleLogic: persistedRuleLogic || null,
    }).returning();

    auditLog(SecurityEvents.CONFIG_CHANGE, { userId,
      action: 'correlation_rule_created',
      ruleId: rule.id,
      tenantId
    });
    await recordRuleVersion({ tenantId, ruleId: rule.id, rule, action: "created", actor: actorFromRequest(req) });

    CacheService.getInstance().deletePattern('query', `^corrules:${tenantId}:`);
    res.status(201).json(presentCorrelationRule(rule));
  } catch (error: any) {
    siemLog.error(`Error creating correlation rule: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to create rule" });
  }
});

router.patch("/correlation-rules/:id", isAuthenticated, requireContentDev, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = requestTenantId(req);
    const userId = (req.user as any)?.id;
    if (!tenantId) {
      return res.status(400).json({ error: "Tenant context required" });
    }
    
    const validation = correlationRuleSchema.partial().safeParse(req.body);
    if (!validation.success) {
      return res.status(400).json({ error: "Validation failed", details: validation.error.errors });
    }

    // A catalogued field used in a way the engine cannot evaluate is inert in
    // exactly the same way an unknown operator is: the rule stores, lists as
    // enabled, and never fires (V87-001). Refuse it, and say which use is the
    // problem — this is the canonical correlation-rule table, so it is the path
    // the rule editor actually writes through.
    {
      const d = validation.data as any;
      const bad = unsupportedRuleFieldUses(
        d.conditions?.length ? d.conditions : d.ruleLogic?.conditions, d.groupBy, d.uniqueField);
      const badRe = rejectedRegexConditions(d.conditions?.length ? d.conditions : d.ruleLogic?.conditions);
      if (badRe.length) {
        return res.status(400).json({
          error: "Rejected by the regex safety gate",
          message: `${badRe.map((r: { index: number; field: string; operator: string }) => `condition ${r.index} (${r.field} ${r.operator})`).join(", ")} — a rule with an unusable regex would never match.`,
          rejectedRegex: badRe,
        });
      }
      if (bad.length) {
        return res.status(400).json({
          error: "Unsupported field/operator combination",
          message: `${bad.map((f) => `${f.field} ${f.use}`).join(", ")} — a rule using one would never match.`,
          unsupported: bad,
        });
      }
    }


    const { severity, category, mitreAttackIds, timeWindow, threshold, ruleLogic, conditions, mitreTechniqueIds, groupBy, uniqueField, ...rest } = validation.data as any;
    {
      const conflict = conflictingGrouping(validation.data);
      if (conflict) {
        return res.status(400).json({
          error: "Conflicting grouping",
          message: `${conflict} is given at the top level and inside ruleLogic with different values — send one, or the same value in both.`,
          conflict,
        });
      }
    }
    const updateFields: any = { ...rest, updatedAt: new Date() };
    if (severity !== undefined) updateFields.outputSeverity = severity;
    if (category !== undefined) updateFields.outputCategory = category;
    if (mitreTechniqueIds !== undefined || mitreAttackIds !== undefined) {
      updateFields.mitreTechniqueIds = mitreTechniqueIds ?? mitreAttackIds;
    }
    if (timeWindow !== undefined) updateFields.timeWindowMinutes = timeWindow;
    else if (ruleLogic?.timeWindow !== undefined) updateFields.timeWindowMinutes = ruleLogic.timeWindow;
    if (conditions !== undefined || ruleLogic?.conditions !== undefined) {
      updateFields.conditions = (conditions?.length ? conditions : null) ?? ruleLogic?.conditions ?? [];
    }
    // Same as create: an edit that changes only the grouping must reach ruleLogic.
    // When the payload sends groupBy/uniqueField WITHOUT a ruleLogic, the stored
    // ruleLogic is the base — merging onto `undefined` would drop whatever else
    // it holds (conditions, timeWindow) and turn a grouping edit into a partial
    // wipe. Read it only in that case, so the common path keeps one round-trip.
    // The row as it is BEFORE this change: the version history diffs against
    // it, and a rule that predates the history (seeded, or older than this
    // feature) gets its baseline captured from it on first edit.
    const [previousRow] = await db.select().from(correlationRules)
      .where(and(eq(correlationRules.id, req.params.id), eq(correlationRules.tenantId, tenantId)))
      .limit(1);
    if (!previousRow) {
      return res.status(404).json({ error: "Rule not found" });
    }
    if (ruleLogic !== undefined || groupBy !== undefined || uniqueField !== undefined || threshold !== undefined) {
      let base = ruleLogic;
      if (ruleLogic === undefined) {
        // A partial PATCH merges INTO the stored ruleLogic: patching uniqueField
        // must not erase groupBy or the threshold sitting beside it.
        base = previousRow.ruleLogic;
      }
      // Under .partial() a top-level threshold is only defined when it was sent;
      // an explicitly sent nested one wins over it (see the create handler).
      if (threshold !== undefined && req.body?.ruleLogic?.threshold === undefined) {
        base = { ...(base && typeof base === "object" ? base : {}), threshold };
      }
      updateFields.ruleLogic = mergeGroupingIntoRuleLogic(base, groupBy, uniqueField);
    }

    const [rule] = await db.update(correlationRules)
      .set(updateFields)
      .where(and(eq(correlationRules.id, req.params.id), eq(correlationRules.tenantId, tenantId)))
      .returning();

    if (!rule) {
      return res.status(404).json({ error: "Rule not found" });
    }

    auditLog(SecurityEvents.CONFIG_CHANGE, { userId,
      action: 'correlation_rule_updated',
      ruleId: rule.id,
      tenantId
    });
    await recordRuleVersion({ tenantId, ruleId: rule.id, rule, previousRule: previousRow, action: "updated", actor: actorFromRequest(req) });

    CacheService.getInstance().deletePattern('query', `^corrules:${tenantId}:`);
    res.json(presentCorrelationRule(rule));
  } catch (error: any) {
    siemLog.error(`Error updating correlation rule: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to update rule" });
  }
});

router.delete("/correlation-rules/:id", isAuthenticated, requireContentDev, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = requestTenantId(req);
    const userId = (req.user as any)?.id;
    if (!tenantId) {
      return res.status(400).json({ error: "Tenant context required" });
    }

    // Detach alerts that reference this rule first. alerts.correlation_rule_id
    // has no ON DELETE action, so once the rule has fired ≥1 alert (the normal
    // case — alerts are only purged when resolved/closed) the bare delete threw a
    // 23503 FK violation → 500, making most rules undeletable. Null the reference
    // (tenant-scoped) before deleting, matching deleteOffense/deleteSoarPlaybook.
    await db.execute(sql`UPDATE alerts SET correlation_rule_id = NULL WHERE correlation_rule_id = ${req.params.id} AND tenant_id = ${tenantId}`);

    const [deleted] = await db.delete(correlationRules)
      .where(and(eq(correlationRules.id, req.params.id), eq(correlationRules.tenantId, tenantId)))
      .returning();

    if (!deleted) {
      return res.status(404).json({ error: "Rule not found" });
    }

    auditLog(SecurityEvents.CONFIG_CHANGE, { userId,
      action: 'correlation_rule_deleted',
      ruleId: req.params.id,
      tenantId
    });
    // The final snapshot is what a restore recreates the rule from.
    await recordRuleVersion({ tenantId, ruleId: deleted.id, rule: deleted, previousRule: deleted, action: "deleted", actor: actorFromRequest(req) });
    CacheService.getInstance().deletePattern('query', `^corrules:${tenantId}:`);
    res.status(204).send();
  } catch (error: any) {
    siemLog.error(`Error deleting correlation rule: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to delete rule" });
  }
});

// POST /api/siem/correlation-rules/:id/backtest — run rule against historical logs
// ── Sigma export ────────────────────────────────────────────────────────────
// The inverse of the importer: a rule as portable Sigma YAML, with ExSIEM's
// lossless native form under x-exsiem so export → import is exact. Reads are
// analyst+ like the rule list. `sigma-export` is registered BEFORE `/:id`
// routes so Express does not read it as an id.

router.post("/correlation-rules/sigma-export", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = requestTenantId(req);
    if (!tenantId) return res.status(400).json({ error: "Tenant context required" });
    const body = (req.body ?? {}) as { ids?: unknown; enabledOnly?: unknown; imported?: unknown };
    const ids = Array.isArray(body.ids) ? body.ids.filter((x): x is string => typeof x === "string").slice(0, 5000) : null;
    const enabledOnly = body.enabledOnly === true;
    const imported = body.imported === "only" || body.imported === "exclude" ? body.imported : "include";
    const where = [eq(correlationRules.tenantId, tenantId)];
    if (ids && ids.length) where.push(inArray(correlationRules.id, ids));
    if (enabledOnly) where.push(eq(correlationRules.isEnabled, true));
    if (imported === "only") where.push(sql`${correlationRules.ruleLogic}->>'sigmaId' IS NOT NULL`);
    if (imported === "exclude") where.push(sql`${correlationRules.ruleLogic}->>'sigmaId' IS NULL`);
    const rules = await db.select().from(correlationRules).where(and(...where)).orderBy(asc(correlationRules.name)).limit(5000);
    const out = correlationRulesToSigma(rules as any[]);
    const stamp = new Date().toISOString().slice(0, 10);
    res.set("Content-Type", "application/x-yaml; charset=utf-8");
    res.set("Content-Disposition", `attachment; filename="exsiem-rules-${stamp}.yml"`);
    res.set("X-ExSIEM-Rule-Count", String(out.count));
    res.set("Cache-Control", "no-store");
    res.send(out.yaml);
  } catch (error: any) {
    siemLog.error(`POST /correlation-rules/sigma-export failed: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to export rules as Sigma" });
  }
});

router.get("/correlation-rules/:id/sigma", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = requestTenantId(req);
    if (!tenantId) return res.status(400).json({ error: "Tenant context required" });
    const [rule] = await db.select().from(correlationRules)
      .where(and(eq(correlationRules.id, req.params.id), eq(correlationRules.tenantId, tenantId))).limit(1);
    if (!rule) return res.status(404).json({ error: "Rule not found" });
    const out = correlationRuleToSigma(rule as any);
    if (req.query.format === "json") {
      res.set("Cache-Control", "no-store");
      return res.json({ yaml: out.yaml, notes: out.notes, correlation: !!out.correlation });
    }
    res.set("Content-Type", "application/x-yaml; charset=utf-8");
    if (req.query.download === "1") res.set("Content-Disposition", `attachment; filename="${sigmaExportFilename(rule.name)}"`);
    if (out.notes.length) res.set("X-ExSIEM-Export-Notes", String(out.notes.length));
    res.set("Cache-Control", "no-store");
    res.send(out.yaml);
  } catch (error: any) {
    siemLog.error(`GET /correlation-rules/:id/sigma failed: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to export rule as Sigma" });
  }
});

// ── Version history ─────────────────────────────────────────────────────────
// Every change to a rule's detection shape is an immutable version with a
// snapshot and a diff (server/ruleVersioning.ts). Reads are analyst+ like the
// rule itself; restore is content_developer+ like an edit, and goes through the
// same safety gates an edit does — a snapshot that was valid when it was taken
// may carry a regex the gate has since learned to refuse.

router.get("/correlation-rules/:id/versions", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = requestTenantId(req);
    if (!tenantId) return res.status(400).json({ error: "Tenant context required" });
    const limit = Math.min(Math.max(parseInt(String(req.query.limit ?? "50"), 10) || 50, 1), 200);
    const offset = Math.max(parseInt(String(req.query.offset ?? "0"), 10) || 0, 0);
    // A rule that exists must belong to this tenant; a rule that no longer
    // exists is readable only through versions that do — the query below is
    // tenant-scoped, so a foreign rule id simply has no history here.
    const { versions, total } = await listRuleVersions(tenantId, req.params.id, { limit, offset });
    if (total === 0) {
      const [rule] = await db.select({ id: correlationRules.id }).from(correlationRules)
        .where(and(eq(correlationRules.id, req.params.id), eq(correlationRules.tenantId, tenantId))).limit(1);
      if (!rule) return res.status(404).json({ error: "Rule not found" });
    }
    res.set("Cache-Control", "no-store");
    res.json({ ruleId: req.params.id, versions, total, limit, offset });
  } catch (error: any) {
    siemLog.error(`GET /correlation-rules/:id/versions failed: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to list rule versions" });
  }
});

router.get("/correlation-rules/:id/versions/:version", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = requestTenantId(req);
    if (!tenantId) return res.status(400).json({ error: "Tenant context required" });
    const version = parseInt(String(req.params.version), 10);
    if (!Number.isInteger(version) || version < 1) return res.status(400).json({ error: "version must be a positive integer" });
    const row = await getRuleVersion(tenantId, req.params.id, version);
    if (!row) return res.status(404).json({ error: "Version not found" });
    res.set("Cache-Control", "no-store");
    res.json(row);
  } catch (error: any) {
    siemLog.error(`GET /correlation-rules/:id/versions/:version failed: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to read rule version" });
  }
});

router.post("/correlation-rules/:id/versions/:version/restore", isAuthenticated, requireContentDev, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = requestTenantId(req);
    const userId = (req.user as any)?.id;
    if (!tenantId) return res.status(400).json({ error: "Tenant context required" });
    const version = parseInt(String(req.params.version), 10);
    if (!Number.isInteger(version) || version < 1) return res.status(400).json({ error: "version must be a positive integer" });
    const target = await getRuleVersion(tenantId, req.params.id, version);
    if (!target?.snapshot) return res.status(404).json({ error: "Version not found" });
    const snap: any = target.snapshot;

    // The same gates an edit passes. A snapshot was valid when taken; the regex
    // safety gate and the field catalogue may have tightened since, and a
    // restore must not be the way an unusable rule gets back in.
    const conditions = Array.isArray(snap.conditions) && snap.conditions.length ? snap.conditions : (snap.ruleLogic?.conditions ?? []);
    const badRe = rejectedRegexConditions(conditions);
    if (badRe.length) {
      return res.status(400).json({
        error: "Rejected by the regex safety gate",
        message: `version ${version} cannot be restored: ${badRe.map((r: { index: number; field: string; operator: string }) => `condition ${r.index} (${r.field} ${r.operator})`).join(", ")} — a rule with an unusable regex would never match.`,
        rejectedRegex: badRe,
      });
    }
    const bad = unsupportedRuleFieldUses(conditions, snap.ruleLogic?.groupBy, snap.ruleLogic?.uniqueField);
    if (bad.length) {
      return res.status(400).json({
        error: "Unsupported field/operator combination",
        message: `version ${version} cannot be restored: ${bad.map((f) => `${f.field} ${f.use}`).join(", ")} — a rule using one would never match.`,
        unsupported: bad,
      });
    }

    const fields: any = {};
    for (const f of VERSIONED_RULE_FIELDS) if (snap[f] !== undefined) fields[f] = snap[f];
    if (!fields.name || !fields.ruleType) return res.status(400).json({ error: "Version snapshot is incomplete and cannot be restored" });
    fields.conditions = fields.conditions ?? [];

    const [existing] = await db.select().from(correlationRules)
      .where(and(eq(correlationRules.id, req.params.id), eq(correlationRules.tenantId, tenantId))).limit(1);
    let rule: any;
    if (existing) {
      [rule] = await db.update(correlationRules)
        .set({ ...fields, updatedAt: new Date() })
        .where(and(eq(correlationRules.id, req.params.id), eq(correlationRules.tenantId, tenantId)))
        .returning();
    } else {
      // Deleted rules come back under their original id, so alerts, offenses
      // and the rest of the history still point at the same rule.
      [rule] = await db.insert(correlationRules).values({
        ...fields,
        id: req.params.id,
        tenantId,
        createdBy: userId ?? null,
      }).returning();
    }
    auditLog(SecurityEvents.CONFIG_CHANGE, { userId,
      action: existing ? 'correlation_rule_restored' : 'correlation_rule_restored_from_deleted',
      ruleId: rule.id,
      tenantId,
      restoredVersion: version,
    });
    const recorded = await recordRuleVersion({
      tenantId, ruleId: rule.id, rule, previousRule: existing ?? null, action: "restored",
      actor: actorFromRequest(req), note: `restored from v${version}${existing ? "" : " (rule had been deleted)"}`,
    });
    CacheService.getInstance().deletePattern('query', `^corrules:${tenantId}:`);
    res.json({ ...presentCorrelationRule(rule), restoredFromVersion: version, version: recorded?.version ?? null, recreated: !existing });
  } catch (error: any) {
    siemLog.error(`POST /correlation-rules/:id/versions/:version/restore failed: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to restore rule version" });
  }
});

router.post("/correlation-rules/:id/backtest", isAuthenticated, requireAnalyst, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = requestTenantId(req);
    if (!tenantId) return res.status(400).json({ error: "Tenant context required" });
    // Shared with /api/correlation-rules/:id/backtest (server/ruleBacktest.ts).
    const result = await backtestCorrelationRule(tenantId, req.params.id, backtestDays(req.body?.days));
    if (!result) return res.status(404).json({ error: "Correlation rule not found" });
    res.json(result);
  } catch (error: any) {
    siemLog.error(`Error running correlation rule backtest: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Correlation rule backtest failed" });
  }
});

// ===== MITRE ATT&CK REFERENCE =====

// Get all MITRE ATT&CK techniques
router.get("/mitre/techniques", isAuthenticated, async (req: Request, res: Response) => {
  try {
    const tactic = req.query.tactic as string;
    const search = req.query.search as string;
    
    let query = db.select().from(mitreAttackTechniques);
    
    if (tactic) {
      query = query.where(sql`${tactic} = ANY(${mitreAttackTechniques.tacticIds})`);
    }
    
    const techniques = await query.orderBy(mitreAttackTechniques.id).limit(2000);
    
    // Apply search filter if provided
    let filteredTechniques = techniques;
    if (search) {
      const searchLower = search.toLowerCase();
      filteredTechniques = techniques.filter((t: any) => 
        t.id.toLowerCase().includes(searchLower) ||
        t.name.toLowerCase().includes(searchLower) ||
        (t.description && t.description.toLowerCase().includes(searchLower))
      );
    }
    
    res.json(filteredTechniques);
  } catch (error: any) {
    siemLog.error(`Error fetching MITRE techniques: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to fetch techniques" });
  }
});

// Get a specific MITRE ATT&CK technique by ID
router.get("/mitre/techniques/:techniqueId", isAuthenticated, async (req: Request, res: Response) => {
  try {
    const [technique] = await db.select().from(mitreAttackTechniques)
      .where(eq(mitreAttackTechniques.id, req.params.techniqueId));
    
    if (!technique) {
      return res.status(404).json({ error: "Technique not found" });
    }
    
    res.json(technique);
  } catch (error: any) {
    siemLog.error(`Error fetching MITRE technique: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to fetch technique" });
  }
});

// Get all MITRE ATT&CK tactics (derived from techniques)
router.get("/mitre/tactics", isAuthenticated, async (req: Request, res: Response) => {
  try {
    const techniques = await db.select({ tacticIds: mitreAttackTechniques.tacticIds }).from(mitreAttackTechniques).limit(5000);

    // Extract unique tactics
    const tacticsSet = new Set<string>();
    for (const technique of techniques) {
      if (technique.tacticIds) {
        for (const tactic of technique.tacticIds) {
          tacticsSet.add(tactic);
        }
      }
    }
    
    // Define standard MITRE ATT&CK tactics with metadata
    const tacticsMetadata: Record<string, { name: string; description: string; order: number }> = {
      'reconnaissance': { name: 'Reconnaissance', description: 'Gathering information to plan future adversary operations', order: 1 },
      'resource-development': { name: 'Resource Development', description: 'Establishing resources to support operations', order: 2 },
      'initial-access': { name: 'Initial Access', description: 'Techniques for gaining entry into a network', order: 3 },
      'execution': { name: 'Execution', description: 'Running malicious code on a local or remote system', order: 4 },
      'persistence': { name: 'Persistence', description: 'Maintaining access across restarts or credential changes', order: 5 },
      'privilege-escalation': { name: 'Privilege Escalation', description: 'Gaining higher-level permissions', order: 6 },
      'defense-evasion': { name: 'Defense Evasion', description: 'Avoiding detection and security measures', order: 7 },
      'credential-access': { name: 'Credential Access', description: 'Stealing account credentials', order: 8 },
      'discovery': { name: 'Discovery', description: 'Gaining knowledge about the system and network', order: 9 },
      'lateral-movement': { name: 'Lateral Movement', description: 'Moving through the environment', order: 10 },
      'collection': { name: 'Collection', description: 'Gathering data of interest', order: 11 },
      'command-and-control': { name: 'Command and Control', description: 'Communicating with compromised systems', order: 12 },
      'exfiltration': { name: 'Exfiltration', description: 'Stealing data from the network', order: 13 },
      'impact': { name: 'Impact', description: 'Disrupting, destroying, or manipulating systems and data', order: 14 }
    };
    
    const tactics = Array.from(tacticsSet).map((tactic: any) => ({
      id: tactic,
      ...tacticsMetadata[tactic] || { name: tactic, description: '', order: 99 },
      techniqueCount: techniques.filter((t: any) => t.tacticIds?.includes(tactic)).length
    })).sort((a, b) => a.order - b.order);
    
    res.json(tactics);
  } catch (error: any) {
    siemLog.error(`Error fetching MITRE tactics: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to fetch tactics" });
  }
});

// Get correlation rules by MITRE technique
router.get("/mitre/techniques/:techniqueId/rules", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = requestTenantId(req);
    if (!tenantId) {
      return res.status(400).json({ error: "Tenant context required" });
    }
    
    const rules = await db.select().from(correlationRules)
      .where(and(
        eq(correlationRules.tenantId, tenantId),
        sql`${req.params.techniqueId} = ANY(${correlationRules.mitreTechniqueIds})`
      ))
      .limit(500);

    res.json(rules);
  } catch (error: any) {
    siemLog.error(`Error fetching rules by MITRE technique: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to fetch rules" });
  }
});

// Get alerts by MITRE technique
router.get("/mitre/techniques/:techniqueId/alerts", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = requestTenantId(req);
    if (!tenantId) {
      return res.status(400).json({ error: "Tenant context required" });
    }
    
    const limit = Math.min(Math.max(parseInt(req.query.limit as string) || 50, 1), 200);
    
    const alertList = await db.select().from(alerts)
      .where(and(
        eq(alerts.tenantId, tenantId),
        sql`${req.params.techniqueId} = ANY(${alerts.mitreTechniqueIds})`
      ))
      .orderBy(desc(alerts.createdAt))
      .limit(limit);
    
    res.json(alertList);
  } catch (error: any) {
    siemLog.error(`Error fetching alerts by MITRE technique: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to fetch alerts" });
  }
});

// MITRE ATT&CK coverage analysis

/**
 * AI security coverage — MITRE ATLAS / OWASP LLM Top 10, reported against
 * REALITY rather than the source file.
 *
 * The distinction matters. `aiRuleCoverage()` describes what the pack SHIPS;
 * this endpoint answers what this tenant actually HAS, which differs the moment
 * an operator disables a rule or a seed has not run. Three numbers a reader
 * needs and would otherwise have to assume:
 *
 *   · shipped vs seeded vs enabled — a rule present in code but absent from the
 *     tenant is not coverage;
 *   · the rules deliberately shipped DISABLED, each with its reason, because
 *     "we detect prompt injection" is false on metadata-only ingest and the
 *     operator has to know that before an auditor asks;
 *   · whether any AI telemetry has EVER been ingested. A perfect rule set over
 *     an empty feed detects nothing, and that is the most likely state of a
 *     fresh install — reporting coverage without it would be the same lie as a
 *     rule that cannot fire.
 */
router.get("/ai-security/coverage", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = requestTenantId(req);
    if (!tenantId) return res.status(400).json({ error: "Tenant context required" });

    const shipped = aiRuleCoverage();
    const sigmaIds = ALL_AI_SECURITY_RULES.map((r) => r.ruleLogic.sigmaId);
    const sigmaLit = "{" + sigmaIds.map((x) => `"${x.replace(/"/g, '\\"')}"`).join(",") + "}";

    const seededRows: any[] = await db.execute(sql`
      SELECT rule_logic->>'sigmaId' AS sigma_id, name, is_enabled
      FROM correlation_rules
      WHERE tenant_id = ${tenantId}
        AND rule_logic->>'sigmaId' = ANY(${sigmaLit}::text[])
    `).then((r: any) => r.rows ?? []).catch(() => []);

    const enabledNames = seededRows.filter((r) => r.is_enabled).map((r) => r.name);
    const disabledNames = seededRows.filter((r) => !r.is_enabled).map((r) => r.name);

    // Has this tenant ever ingested AI telemetry? Bounded existence probe, not
    // a count — a scan of the whole log table to render a badge is not worth it.
    const seenRow: any[] = await db.execute(sql`
      SELECT 1 FROM security_logs
      WHERE tenant_id = ${tenantId} AND category = 'ai-platform'
      LIMIT 1
    `).then((r: any) => r.rows ?? []).catch(() => []);
    const aiTelemetrySeen = seenRow.length > 0;

    res.json({
      shipped: {
        total: shipped.total,
        active: shipped.enabled,
        shippedDisabled: shipped.disabled,
        disabledReasons: shipped.disabledReasons,
      },
      tenant: {
        seeded: seededRows.length,
        enabled: enabledNames.length,
        disabled: disabledNames.length,
        disabledRuleNames: disabledNames,
      },
      frameworks: {
        atlasTechniques: shipped.atlasTechniques,
        owaspLlmIds: shipped.owaspLlmIds,
      },
      // The qualifier that decides how to read everything above.
      aiTelemetrySeen,
      caveat: aiTelemetrySeen
        ? null
        : "No AI-platform telemetry has been ingested for this tenant. These rules are seeded but have nothing to evaluate — coverage is potential, not actual.",
    });
  } catch (error: any) {
    siemLog.error(`GET /ai-security/coverage failed: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to compute AI security coverage" });
  }
});

router.get("/mitre/coverage", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = requestTenantId(req);
    if (!tenantId) {
      return res.status(400).json({ error: "Tenant context required" });
    }
    
    // Get all techniques (only columns needed for coverage calculation).
    // name/tacticNames are also selected so the uncoveredTechniques list below can
    // label each entry — previously they were mapped from unselected/nonexistent
    // fields (t.name never selected, t.tactics not a column), so every uncovered
    // technique serialized as { name: undefined, tactics: undefined }.
    const techniques = await db.select({
      id: mitreAttackTechniques.id,
      name: mitreAttackTechniques.name,
      tacticIds: mitreAttackTechniques.tacticIds,
      tacticNames: mitreAttackTechniques.tacticNames,
    }).from(mitreAttackTechniques).limit(5000);

    // Get all correlation rules for tenant (only columns needed)
    const rules = await db.select({ mitreTechniqueIds: correlationRules.mitreTechniqueIds })
      .from(correlationRules)
      .where(and(
        eq(correlationRules.tenantId, tenantId),
        eq(correlationRules.isEnabled, true)
      ))
      .limit(5000);
    
    // Calculate coverage by technique. v10 QA: rules can reference technique
    // IDs that don't exist in the mitre_attack_techniques table (operator
    // typo, old MITRE version, custom IDs). If we count those toward
    // coverage, coveredTechniques.size can exceed techniques.length and the
    // % overflow to >100% (live: was 1223%). Only count techniques that
    // actually exist in the catalog.
    const knownTechniqueIds = new Set(techniques.map((t: any) => t.id));
    const coveredTechniques = new Set<string>();
    for (const rule of rules) {
      if (rule.mitreTechniqueIds) {
        for (const techId of rule.mitreTechniqueIds) {
          if (knownTechniqueIds.has(techId)) {
            coveredTechniques.add(techId);
          }
        }
      }
    }
    
    // Calculate coverage by tactic
    const tacticCoverage: Record<string, { total: number; covered: number; percentage: number }> = {};
    
    for (const technique of techniques) {
      if (technique.tacticIds) {
        for (const tactic of technique.tacticIds) {
          if (!tacticCoverage[tactic]) {
            tacticCoverage[tactic] = { total: 0, covered: 0, percentage: 0 };
          }
          tacticCoverage[tactic].total++;
          if (coveredTechniques.has(technique.id)) {
            tacticCoverage[tactic].covered++;
          }
        }
      }
    }
    
    // Calculate percentages
    for (const tactic in tacticCoverage) {
      const t = tacticCoverage[tactic];
      t.percentage = t.total > 0 ? Math.round((t.covered / t.total) * 100) : 0;
    }
    
    res.json({
      overall: {
        totalTechniques: techniques.length,
        coveredTechniques: coveredTechniques.size,
        coveragePercentage: techniques.length > 0 ? Math.round((coveredTechniques.size / techniques.length) * 100) : 0,
        enabledRules: rules.length
      },
      byTactic: tacticCoverage,
      coveredTechniqueIds: Array.from(coveredTechniques),
      uncoveredTechniques: techniques
        .filter((t: any) => !coveredTechniques.has(t.id))
        .map((t: any) => ({ techniqueId: t.id, name: t.name, tactics: t.tacticNames }))
        .slice(0, 50) // Limit to first 50 uncovered
    });
  } catch (error: any) {
    siemLog.error(`Error calculating MITRE coverage: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to calculate coverage" });
  }
});

// ===== COMPLIANCE REPORTS =====

// Get available compliance framework templates
router.get("/compliance-frameworks", isAuthenticated, async (req: Request, res: Response) => {
  try {
    const frameworks = [
      {
        id: 'soc2',
        name: 'SOC 2 Type II',
        description: 'Service Organization Control 2 - Trust Services Criteria',
        version: '2017',
        controlCategories: [
          { id: 'cc1', name: 'Control Environment', controlCount: 8 },
          { id: 'cc2', name: 'Communication and Information', controlCount: 5 },
          { id: 'cc3', name: 'Risk Assessment', controlCount: 4 },
          { id: 'cc4', name: 'Monitoring Activities', controlCount: 3 },
          { id: 'cc5', name: 'Control Activities', controlCount: 3 },
          { id: 'cc6', name: 'Logical and Physical Access', controlCount: 8 },
          { id: 'cc7', name: 'System Operations', controlCount: 5 },
          { id: 'cc8', name: 'Change Management', controlCount: 1 },
          { id: 'cc9', name: 'Risk Mitigation', controlCount: 2 }
        ],
        totalControls: 39
      },
      {
        id: 'hipaa',
        name: 'HIPAA Security Rule',
        description: 'Health Insurance Portability and Accountability Act',
        version: '2013',
        controlCategories: [
          { id: 'admin', name: 'Administrative Safeguards', controlCount: 23 },
          { id: 'physical', name: 'Physical Safeguards', controlCount: 10 },
          { id: 'technical', name: 'Technical Safeguards', controlCount: 14 },
          { id: 'organizational', name: 'Organizational Requirements', controlCount: 7 },
          { id: 'policies', name: 'Policies and Procedures', controlCount: 4 }
        ],
        totalControls: 58
      },
      {
        id: 'pci_dss',
        name: 'PCI DSS',
        description: 'Payment Card Industry Data Security Standard',
        version: '4.0',
        controlCategories: [
          { id: 'req1', name: 'Network Security Controls', controlCount: 15 },
          { id: 'req2', name: 'Apply Secure Configurations', controlCount: 8 },
          { id: 'req3', name: 'Protect Account Data', controlCount: 12 },
          { id: 'req4', name: 'Encrypt Transmission', controlCount: 5 },
          { id: 'req5', name: 'Protect Against Malware', controlCount: 7 },
          { id: 'req6', name: 'Develop Secure Systems', controlCount: 10 },
          { id: 'req7', name: 'Restrict Access', controlCount: 6 },
          { id: 'req8', name: 'Identify Users', controlCount: 12 },
          { id: 'req9', name: 'Restrict Physical Access', controlCount: 8 },
          { id: 'req10', name: 'Log and Monitor', controlCount: 10 },
          { id: 'req11', name: 'Test Security Systems', controlCount: 8 },
          { id: 'req12', name: 'Support Security Policies', controlCount: 12 }
        ],
        totalControls: 113
      },
      {
        id: 'nist_csf',
        name: 'NIST Cybersecurity Framework',
        description: 'National Institute of Standards and Technology CSF',
        version: '2.0',
        controlCategories: [
          { id: 'identify', name: 'Identify (ID)', controlCount: 29 },
          { id: 'protect', name: 'Protect (PR)', controlCount: 39 },
          { id: 'detect', name: 'Detect (DE)', controlCount: 18 },
          { id: 'respond', name: 'Respond (RS)', controlCount: 16 },
          { id: 'recover', name: 'Recover (RC)', controlCount: 6 }
        ],
        totalControls: 108
      },
      {
        id: 'iso27001',
        name: 'ISO 27001:2022',
        description: 'Information Security Management System',
        version: '2022',
        controlCategories: [
          { id: 'org', name: 'Organizational Controls', controlCount: 37 },
          { id: 'people', name: 'People Controls', controlCount: 8 },
          { id: 'physical', name: 'Physical Controls', controlCount: 14 },
          { id: 'tech', name: 'Technological Controls', controlCount: 34 }
        ],
        totalControls: 93
      },
      {
        id: 'gdpr',
        name: 'GDPR',
        description: 'General Data Protection Regulation (EU) 2016/679',
        version: '2018',
        controlCategories: [
          { id: 'lawfulness', name: 'Lawfulness & Transparency', controlCount: 12 },
          { id: 'data_subject', name: 'Data Subject Rights', controlCount: 10 },
          { id: 'security', name: 'Security of Processing', controlCount: 8 },
          { id: 'accountability', name: 'Accountability & Governance', controlCount: 9 }
        ],
        totalControls: 39
      },
      {
        id: 'cis_controls',
        name: 'CIS Controls v8',
        description: 'Center for Internet Security Critical Security Controls',
        version: '8.0',
        controlCategories: [
          { id: 'basic', name: 'Basic Controls (IG1)', controlCount: 6 },
          { id: 'foundational', name: 'Foundational Controls (IG2)', controlCount: 10 },
          { id: 'organizational', name: 'Organizational Controls (IG3)', controlCount: 2 }
        ],
        totalControls: 18
      }
    ];

    res.json(frameworks);
  } catch (error: any) {
    siemLog.error(`Error fetching compliance frameworks: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to fetch frameworks" });
  }
});

// Get detailed controls for a specific framework
router.get("/compliance-frameworks/:framework/controls", isAuthenticated, async (req: Request, res: Response) => {
  try {
    const framework = req.params.framework;
    
    // Sample controls for each framework (in production, these would come from a database)
    const frameworkControls: Record<string, any[]> = {
      'soc2': [
        { id: 'CC1.1', name: 'Commitment to Integrity and Ethics', category: 'cc1', description: 'Demonstrates commitment to integrity and ethical values', required: true },
        { id: 'CC1.2', name: 'Board Independence', category: 'cc1', description: 'Board exercises oversight responsibility', required: true },
        { id: 'CC6.1', name: 'Logical Access Security', category: 'cc6', description: 'Security software, infrastructure, and architectures are implemented', required: true },
        { id: 'CC6.2', name: 'User Access Management', category: 'cc6', description: 'Users are authenticated before access', required: true },
        { id: 'CC6.3', name: 'User Authorization', category: 'cc6', description: 'Authorization controls restrict access', required: true },
        { id: 'CC7.1', name: 'System Monitoring', category: 'cc7', description: 'Detect and monitor for security events', required: true },
        { id: 'CC7.2', name: 'Anomaly Detection', category: 'cc7', description: 'Monitor for anomalies that indicate risks', required: true }
      ],
      'hipaa': [
        { id: '164.308(a)(1)', name: 'Security Management Process', category: 'admin', description: 'Risk analysis and risk management', required: true },
        { id: '164.308(a)(3)', name: 'Workforce Security', category: 'admin', description: 'Authorization and supervision', required: true },
        { id: '164.308(a)(4)', name: 'Information Access Management', category: 'admin', description: 'Access authorization policies', required: true },
        { id: '164.310(a)(1)', name: 'Facility Access Controls', category: 'physical', description: 'Contingency operations and access control', required: true },
        { id: '164.312(a)(1)', name: 'Access Control', category: 'technical', description: 'Unique user identification and emergency access', required: true },
        { id: '164.312(b)', name: 'Audit Controls', category: 'technical', description: 'Record and examine access and activity', required: true }
      ],
      'pci_dss': [
        { id: '1.1.1', name: 'Network Security Policy', category: 'req1', description: 'Establish and implement firewall/NSC configuration standards', required: true },
        { id: '1.2.1', name: 'Inbound Traffic Control', category: 'req1', description: 'Restrict inbound traffic to trusted sources', required: true },
        { id: '3.1.1', name: 'Data Retention Policy', category: 'req3', description: 'Limit storage amount and retention time', required: true },
        { id: '8.2.1', name: 'User Authentication', category: 'req8', description: 'Unique ID assigned to each user', required: true },
        { id: '10.1.1', name: 'Audit Logs', category: 'req10', description: 'Log all user access to cardholder data', required: true },
        { id: '11.3.1', name: 'Vulnerability Scanning', category: 'req11', description: 'Perform internal and external scans quarterly', required: true }
      ],
      'nist_csf': [
        { id: 'ID.AM-1', name: 'Physical Device Inventory', category: 'identify', description: 'Inventory of physical devices and systems', required: true },
        { id: 'ID.RA-1', name: 'Asset Vulnerabilities', category: 'identify', description: 'Asset vulnerabilities identified and documented', required: true },
        { id: 'PR.AC-1', name: 'Identity Management', category: 'protect', description: 'Identities and credentials managed', required: true },
        { id: 'PR.DS-1', name: 'Data at Rest Protection', category: 'protect', description: 'Data at rest is protected', required: true },
        { id: 'DE.AE-1', name: 'Network Operations Baseline', category: 'detect', description: 'Baseline of network operations established', required: true },
        { id: 'DE.CM-1', name: 'Network Monitoring', category: 'detect', description: 'Network is monitored for events', required: true },
        { id: 'RS.AN-1', name: 'Incident Investigation', category: 'respond', description: 'Notifications from detection systems investigated', required: true }
      ],
      'gdpr': [
        { id: 'Art.5', name: 'Principles of Processing', category: 'lawfulness', description: 'Personal data processed lawfully, fairly, and transparently', required: true },
        { id: 'Art.6', name: 'Lawfulness of Processing', category: 'lawfulness', description: 'Legal basis for processing established', required: true },
        { id: 'Art.13', name: 'Transparency at Collection', category: 'lawfulness', description: 'Information provided at time of data collection', required: true },
        { id: 'Art.17', name: 'Right to Erasure', category: 'data_subject', description: 'Data subjects can request deletion of personal data', required: true },
        { id: 'Art.20', name: 'Data Portability', category: 'data_subject', description: 'Data subjects can receive and transfer their data', required: true },
        { id: 'Art.25', name: 'Data Protection by Design', category: 'security', description: 'Privacy built into system design', required: true },
        { id: 'Art.32', name: 'Security of Processing', category: 'security', description: 'Appropriate technical and organizational measures implemented', required: true },
        { id: 'Art.33', name: 'Breach Notification', category: 'security', description: 'Personal data breaches reported within 72 hours', required: true },
        { id: 'Art.37', name: 'DPO Designation', category: 'accountability', description: 'Data Protection Officer designated where required', required: false },
        { id: 'Art.30', name: 'Records of Processing', category: 'accountability', description: 'Records of processing activities maintained', required: true }
      ],
      'cis_controls': [
        { id: 'CIS-1', name: 'Inventory of Enterprise Assets', category: 'basic', description: 'Actively manage all enterprise assets', required: true },
        { id: 'CIS-2', name: 'Inventory of Software Assets', category: 'basic', description: 'Actively manage all software assets', required: true },
        { id: 'CIS-3', name: 'Data Protection', category: 'basic', description: 'Develop processes and controls to protect data', required: true },
        { id: 'CIS-4', name: 'Secure Configuration', category: 'basic', description: 'Establish and maintain secure configurations', required: true },
        { id: 'CIS-5', name: 'Account Management', category: 'basic', description: 'Use processes and tools to assign and manage credentials', required: true },
        { id: 'CIS-6', name: 'Access Control Management', category: 'basic', description: 'Use processes and tools to create, assign, and revoke access', required: true },
        { id: 'CIS-8', name: 'Audit Log Management', category: 'foundational', description: 'Collect, alert, review, and retain audit logs', required: true },
        { id: 'CIS-13', name: 'Network Monitoring and Defense', category: 'foundational', description: 'Operate processes and tooling to establish and monitor network infrastructure', required: true }
      ],
      'iso27001': [
        { id: 'A.5.1', name: 'Policies for Information Security', category: 'org', description: 'Information security policy defined and approved', required: true },
        { id: 'A.5.15', name: 'Access Control', category: 'org', description: 'Rules for access control established', required: true },
        { id: 'A.6.1', name: 'Screening', category: 'people', description: 'Background verification checks conducted', required: true },
        { id: 'A.7.1', name: 'Physical Security Perimeters', category: 'physical', description: 'Security perimeters defined and used', required: true },
        { id: 'A.8.1', name: 'User Endpoint Devices', category: 'tech', description: 'Security requirements for user devices', required: true },
        { id: 'A.8.15', name: 'Logging', category: 'tech', description: 'Activities and security events logged', required: true },
        { id: 'A.8.16', name: 'Monitoring Activities', category: 'tech', description: 'Networks and systems monitored', required: true }
      ]
    };
    
    const controls = frameworkControls[framework];
    if (!controls) {
      return res.status(404).json({ error: "Framework not found" });
    }
    
    res.json(controls);
  } catch (error: any) {
    siemLog.error(`Error fetching framework controls: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to fetch controls" });
  }
});

// Create a compliance report from a framework template
router.post("/compliance-reports/from-template", isAuthenticated, requireContentDev, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = requestTenantId(req);
    const userId = (req.user as any)?.id;
    if (!tenantId) {
      return res.status(400).json({ error: "Tenant context required" });
    }
    
    const templateSchema = z.object({
      framework: z.enum(['soc2', 'hipaa', 'pci_dss', 'nist_csf', 'iso27001', 'gdpr', 'cis_controls', 'custom']),
      name: z.string().min(1).max(255).optional(),
      schedule: z.string().max(100).optional(),
      scheduleFrequency: z.enum(['daily', 'weekly', 'monthly', 'quarterly', 'annually']).optional(),
    });

    const validation = templateSchema.safeParse(req.body);
    if (!validation.success) {
      return res.status(400).json({ error: "Validation failed", details: validation.error.errors });
    }

    const frameworkNames: Record<string, string> = {
      'soc2': 'SOC 2 Type II Compliance Report',
      'hipaa': 'HIPAA Security Rule Compliance Report',
      'pci_dss': 'PCI DSS Compliance Report',
      'nist_csf': 'NIST CSF Compliance Report',
      'iso27001': 'ISO 27001 Compliance Report',
      'gdpr': 'GDPR Compliance Report',
      'cis_controls': 'CIS Controls v8 Compliance Report',
      'custom': 'Custom Compliance Report'
    };
    
    const [report] = await db.insert(complianceReports).values({
      sections: [],
      name: validation.data.name || frameworkNames[validation.data.framework],
      description: `Automated compliance report for ${frameworkNames[validation.data.framework]}`,
      framework: validation.data.framework,
      frameworkVersion: '1.0',
      isScheduled: !!(validation.data.scheduleFrequency || validation.data.schedule),
      // Only the validated enum field may populate the schedule_frequency enum
      // column. Falling back to the free-text `schedule` string persisted values
      // like "every Monday" outside the enum (no DB CHECK), so the dispatcher —
      // which keys on daily/weekly/monthly/quarterly/annually — never ran the
      // report, yet the UI showed it as scheduled.
      scheduleFrequency: (validation.data.scheduleFrequency || 'monthly') as any,
      tenantId,
      createdBy: userId
    }).returning();
    
    auditLog(SecurityEvents.DATA_MODIFIED, { userId,
      action: 'compliance_report_created_from_template',
      reportId: report.id,
      framework: validation.data.framework,
      tenantId
    });
    
    res.status(201).json(report);
  } catch (error: any) {
    siemLog.error(`Error creating compliance report from template: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to create report" });
  }
});

router.get("/compliance-reports", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = requestTenantId(req);
    if (!tenantId) {
      return res.status(400).json({ error: "Tenant context required" });
    }
    const reports = await db.select().from(complianceReports)
      .where(eq(complianceReports.tenantId, tenantId))
      .orderBy(desc(complianceReports.createdAt))
      .limit(500);
    res.json(reports);
  } catch (error: any) {
    siemLog.error(`Error fetching compliance reports: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to fetch reports" });
  }
});

router.post("/compliance-reports", isAuthenticated, requireContentDev, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = requestTenantId(req);
    const userId = (req.user as any)?.id;
    if (!tenantId) {
      return res.status(400).json({ error: "Tenant context required" });
    }
    
    const validation = complianceReportSchema.safeParse(req.body);
    if (!validation.success) {
      return res.status(400).json({ error: "Validation failed", details: validation.error.errors });
    }
    if (validation.data.emailRecipients?.length && effectiveRoleFor(req) !== "superadmin" && effectiveRoleFor(req) !== "admin") {
      return res.status(403).json({ error: "Only an admin may set email recipients for a compliance report" });
    }
    
    const [report] = await db.insert(complianceReports).values({
      sections: [],
      ...validation.data,
      tenantId,
      createdBy: userId
    }).returning();

    auditLog(SecurityEvents.DATA_MODIFIED, { userId,
      action: 'compliance_report_created',
      reportId: report.id,
      tenantId
    });
    
    res.status(201).json(report);
  } catch (error: any) {
    siemLog.error(`Error creating compliance report: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to create report" });
  }
});

// PATCH /api/siem/compliance-reports/:id — name/description/schedule/recipients.
// Recipients are admin-only: the scheduler mails the tenant's attestation to them.
const compliancePatchSchema = complianceReportSchema.partial();
router.patch("/compliance-reports/:id", isAuthenticated, requireContentDev, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = requestTenantId(req);
    const userId = (req.user as any)?.id;
    if (!tenantId) return res.status(400).json({ error: "Tenant context required" });
    const validation = compliancePatchSchema.safeParse(req.body);
    if (!validation.success) {
      return res.status(400).json({ error: "Validation failed", details: validation.error.errors });
    }
    const role = effectiveRoleFor(req);
    if (validation.data.emailRecipients !== undefined && role !== "superadmin" && role !== "admin") {
      return res.status(403).json({ error: "Only an admin may change the email recipients of a compliance report" });
    }
    const [updated] = await db.update(complianceReports)
      .set({ ...validation.data, updatedAt: new Date() } as any)
      .where(and(eq(complianceReports.id, req.params.id), eq(complianceReports.tenantId, tenantId)))
      .returning();
    if (!updated) return res.status(404).json({ error: "Report not found" });
    auditLog(SecurityEvents.DATA_MODIFIED, { userId, action: 'compliance_report_updated', reportId: updated.id, changed: Object.keys(validation.data), tenantId });
    res.json(updated);
  } catch (error: any) {
    siemLog.error(`Error updating compliance report: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to update report" });
  }
});

// Create a 'generating' compliance-report run row. Shared by the HTTP generate route
// and the scheduled-report dispatcher so both create runs identically.
export async function createComplianceRun(
  reportId: string, tenantId: string, generatedBy: string | null, periodStart: Date, periodEnd: Date,
): Promise<{ id: string }> {
  const [run] = await db.insert(complianceReportRuns).values({
    reportId, tenantId, periodStart, periodEnd, generatedBy: generatedBy ?? null, status: 'generating',
  }).returning();
  return run as { id: string };
}

// Evaluate the REAL, evidence-based security-posture controls for a tenant over the
// report period and finalize the run (completed with a score, or failed honestly —
// never a fabricated passing result). Awaitable so the scheduler can email on completion.
// Extracted from the /generate route so the HTTP path and the scheduled dispatcher share
// one attestation implementation (no drift on a compliance score).
export async function evaluateComplianceRun(
  runId: string, tenantId: string, periodStart: Date, periodEnd: Date,
): Promise<{ overallScore: number; passed: number; failed: number; partial: number } | null> {
  try {
    const cnt = async (from: any, where: any): Promise<number> => {
      const r: any = await db.select({ n: count() }).from(from).where(where);
      return Number(r?.[0]?.n ?? 0);
    };
    const checks: Array<{ pass: boolean; partial?: boolean }> = [];
    // 1. Log visibility — at least one active ingestion source.
    checks.push({ pass: await cnt(logIngestionSources, and(eq(logIngestionSources.tenantId, tenantId), eq(logIngestionSources.status, "active"))) > 0 });
    // 2. Detection coverage — at least one enabled correlation rule.
    checks.push({ pass: await cnt(correlationRules, and(eq(correlationRules.tenantId, tenantId), eq(correlationRules.isEnabled, true))) > 0 });
    // 3. Continuous monitoring — logs actually ingested in the period (both ends bounded).
    checks.push({ pass: await cnt(securityLogs, and(eq(securityLogs.tenantId, tenantId), gte(securityLogs.timestamp, periodStart), lte(securityLogs.timestamp, periodEnd))) > 0 });
    // 4. Incident response — offenses in the period are being triaged.
    const totalOff = await cnt(offenses, and(eq(offenses.tenantId, tenantId), gte(offenses.createdAt, periodStart), lte(offenses.createdAt, periodEnd)));
    if (totalOff === 0) {
      checks.push({ pass: true });
    } else {
      const resolvedOff = await cnt(offenses, and(eq(offenses.tenantId, tenantId), gte(offenses.createdAt, periodStart), lte(offenses.createdAt, periodEnd), inArray(offenses.status, ["resolved", "closed", "false_positive"] as any)));
      const ratio = resolvedOff / totalOff;
      checks.push({ pass: ratio >= 0.7, partial: ratio > 0 && ratio < 0.7 });
    }
    // 5. Alerting / response integration — at least one enabled connector.
    checks.push({ pass: await cnt(integrationConnectors, and(eq(integrationConnectors.tenantId, tenantId), eq(integrationConnectors.isEnabled, true))) > 0 });

    const passed = checks.filter(c => c.pass).length;
    const partial = checks.filter(c => !c.pass && c.partial).length;
    const failed = checks.length - passed - partial;
    const overallScore = Math.round((100 * (passed + 0.5 * partial)) / checks.length);

    await db.update(complianceReportRuns)
      .set({ status: 'completed', completedAt: new Date(), overallScore, passedControls: passed, failedControls: failed, partialControls: partial, notApplicableControls: 0 })
      .where(and(eq(complianceReportRuns.id, runId), eq(complianceReportRuns.tenantId, tenantId)));
    return { overallScore, passed, failed, partial };
  } catch (e) {
    siemLog.error(`Error evaluating compliance report run: ${(e as any)?.message ?? String((e as any))}`, { stack: (e as any)?.stack });
    await db.update(complianceReportRuns)
      .set({ status: 'failed', completedAt: new Date() })
      .where(and(eq(complianceReportRuns.id, runId), eq(complianceReportRuns.tenantId, tenantId)))
      .catch(() => {});
    return null;
  }
}

router.post("/compliance-reports/:id/generate", isAuthenticated, requireAnalyst, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = requestTenantId(req);
    const userId = (req.user as any)?.id;
    if (!tenantId) {
      return res.status(400).json({ error: "Tenant context required" });
    }

    const validation = complianceGenerateSchema.safeParse(req.body);
    if (!validation.success) {
      return res.status(400).json({ error: "Validation failed", details: validation.error.errors });
    }

    const [report] = await db.select().from(complianceReports)
      .where(and(eq(complianceReports.id, req.params.id), eq(complianceReports.tenantId, tenantId)));

    if (!report) {
      return res.status(404).json({ error: "Report not found" });
    }

    const periodStart = validation.data.periodStart
      ? new Date(validation.data.periodStart)
      : new Date(Date.now() - 30 * 24 * 60 * 60 * 1000);
    const periodEnd = validation.data.periodEnd
      ? new Date(validation.data.periodEnd)
      : new Date();
    // The schema only says "string": an unparseable period reached the run as
    // Invalid Date and failed inside the generator instead of at the request.
    if (isNaN(periodStart.getTime()) || isNaN(periodEnd.getTime()) || periodEnd <= periodStart) {
      return res.status(400).json({ error: "periodStart/periodEnd must be valid dates with periodEnd after periodStart" });
    }

    const run = await createComplianceRun(req.params.id, tenantId, userId, periodStart, periodEnd);

    auditLog(SecurityEvents.DATA_EXPORT, { userId,
      action: 'compliance_report_generation_started',
      reportId: req.params.id,
      runId: run.id,
      tenantId
    });

    // Evaluate in the background so the request returns 202 immediately.
    setImmediate(() => { evaluateComplianceRun(run.id, tenantId, periodStart, periodEnd).catch(() => {}); });

    res.status(202).json({ message: "Report generation started", runId: run.id });
  } catch (error: any) {
    siemLog.error(`Error generating compliance report: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to generate report" });
  }
});

router.get("/compliance-reports/:id/runs", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = requestTenantId(req);
    if (!tenantId) {
      return res.status(400).json({ error: "Tenant context required" });
    }
    
    const runs = await db.select().from(complianceReportRuns)
      .where(and(
        eq(complianceReportRuns.reportId, req.params.id),
        eq(complianceReportRuns.tenantId, tenantId)
      ))
      .orderBy(desc(complianceReportRuns.createdAt))
      .limit(200);
    res.json(runs);
  } catch (error: any) {
    siemLog.error(`Error fetching report runs: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to fetch runs" });
  }
});

// ===== INTEGRATION CONNECTORS =====

// Get available integration providers
router.get("/integration-providers", isAuthenticated, async (req: Request, res: Response) => {
  try {
    const providers = [
      // Ticketing Systems
      {
        id: 'jira',
        name: 'Atlassian Jira',
        category: 'ticketing',
        description: 'Create and manage tickets in Jira from SIEM alerts',
        requiredFields: ['baseUrl', 'email', 'apiToken', 'projectKey'],
        // webhookToken / pollTickets / statusMap: two-way status sync
        // (docs/CONFIGURATION.md → Two-way ticketing).
        optionalFields: ['issueType', 'assignee', 'priority', 'webhookToken', 'pollTickets', 'statusMap'],
        capabilities: ['create_ticket', 'update_ticket', 'sync_status', 'add_comments'],
        webhookSupport: true
      },
      {
        id: 'servicenow',
        name: 'ServiceNow',
        category: 'ticketing',
        description: 'Integrate with ServiceNow ITSM for incident management',
        requiredFields: ['instanceUrl', 'username', 'password'],
        // webhookToken / pollTickets / statusMap / closeCode: two-way status
        // sync (docs/CONFIGURATION.md → Two-way ticketing).
        optionalFields: ['assignmentGroup', 'category', 'severity', 'webhookToken', 'pollTickets', 'statusMap', 'closeCode'],
        capabilities: ['create_incident', 'update_incident', 'sync_status', 'query_incidents'],
        webhookSupport: true
      },
      {
        id: 'zendesk',
        name: 'Zendesk',
        category: 'ticketing',
        description: 'Create support tickets from security incidents',
        requiredFields: ['subdomain', 'email', 'apiToken'],
        optionalFields: ['groupId', 'ticketFormId'],
        capabilities: ['create_ticket', 'update_ticket', 'add_comments'],
        webhookSupport: true
      },
      // Notifications
      {
        id: 'slack',
        name: 'Slack',
        category: 'notification',
        description: 'Send real-time security alerts to Slack channels',
        requiredFields: ['webhookUrl'],
        optionalFields: ['channel', 'username', 'iconEmoji'],
        capabilities: ['send_alert', 'send_report', 'interactive_actions'],
        webhookSupport: true
      },
      {
        id: 'teams',
        name: 'Microsoft Teams',
        category: 'notification',
        description: 'Send security notifications to Microsoft Teams channels',
        requiredFields: ['webhookUrl'],
        optionalFields: ['themeColor'],
        capabilities: ['send_alert', 'send_report', 'adaptive_cards'],
        webhookSupport: true
      },
      {
        id: 'pagerduty',
        name: 'PagerDuty',
        category: 'notification',
        description: 'Trigger on-call incidents for critical security events',
        requiredFields: ['routingKey'],
        optionalFields: ['dedupKey', 'severity'],
        capabilities: ['trigger_incident', 'resolve_incident', 'acknowledge_incident'],
        webhookSupport: true
      },
      {
        id: 'opsgenie',
        name: 'Opsgenie',
        category: 'notification',
        description: 'Alert management and on-call scheduling',
        requiredFields: ['apiKey'],
        optionalFields: ['team', 'priority'],
        capabilities: ['create_alert', 'close_alert', 'acknowledge_alert'],
        webhookSupport: true
      },
      {
        id: 'email',
        name: 'Email (SMTP)',
        category: 'notification',
        description: 'Send security alerts via email',
        requiredFields: ['smtpHost', 'smtpPort', 'fromEmail'],
        optionalFields: ['username', 'password', 'useTls', 'toEmails'],
        capabilities: ['send_alert', 'send_report', 'send_digest'],
        webhookSupport: false
      },
      // Threat Intelligence
      {
        id: 'misp',
        name: 'MISP',
        category: 'threat_intel',
        description: 'Share and receive threat intelligence via MISP platform',
        requiredFields: ['baseUrl', 'apiKey'],
        optionalFields: ['verifyTls', 'publishEvents'],
        capabilities: ['receive_iocs', 'share_iocs', 'query_events', 'sync_attributes'],
        webhookSupport: true
      },
      {
        id: 'otx',
        name: 'AlienVault OTX',
        category: 'threat_intel',
        description: 'Query Open Threat Exchange for IOC enrichment',
        requiredFields: ['apiKey'],
        optionalFields: [],
        capabilities: ['query_iocs', 'receive_pulses', 'enrich_indicators'],
        webhookSupport: false
      },
      {
        id: 'virustotal',
        name: 'VirusTotal',
        category: 'threat_intel',
        description: 'Scan files and URLs for malware detection',
        requiredFields: ['apiKey'],
        optionalFields: ['rateLimit'],
        capabilities: ['scan_file', 'scan_url', 'query_hash', 'query_domain'],
        webhookSupport: false
      },
      // SIEM/SOAR
      {
        id: 'splunk',
        name: 'Splunk',
        category: 'siem',
        description: 'Forward events to Splunk for additional analysis',
        requiredFields: ['hecUrl', 'hecToken'],
        optionalFields: ['index', 'sourcetype'],
        capabilities: ['send_events', 'query_data'],
        webhookSupport: true
      },
      {
        id: 'elastic',
        name: 'Elastic SIEM',
        category: 'siem',
        description: 'Integrate with Elastic Security for correlation',
        requiredFields: ['elasticsearchUrl', 'apiKey'],
        optionalFields: ['index', 'pipeline'],
        capabilities: ['send_events', 'query_data', 'sync_rules'],
        webhookSupport: true
      },
      // Cloud Services
      {
        id: 'aws_security_hub',
        name: 'AWS Security Hub',
        category: 'cloud',
        description: 'Send findings to AWS Security Hub',
        requiredFields: ['region', 'accessKeyId', 'secretAccessKey'],
        optionalFields: ['accountId'],
        capabilities: ['send_findings', 'receive_findings'],
        webhookSupport: false
      },
      {
        id: 'azure_sentinel',
        name: 'Microsoft Sentinel',
        category: 'cloud',
        description: 'Integrate with Azure Sentinel for cloud SIEM',
        requiredFields: ['workspaceId', 'sharedKey'],
        optionalFields: ['logType'],
        capabilities: ['send_events', 'query_logs', 'sync_incidents'],
        webhookSupport: true
      }
    ];
    
    const category = req.query.category as string;
    if (category) {
      res.json(providers.filter((p: any) => p.category === category));
    } else {
      res.json(providers);
    }
  } catch (error: any) {
    siemLog.error(`Error fetching integration providers: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to fetch providers" });
  }
});

// Create integration from provider template
router.post("/integrations/from-provider", isAuthenticated, requireAdmin, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = configTenantId(req);
    const userId = (req.user as any)?.id;
    if (!tenantId) {
      return res.status(400).json({ error: "Tenant context required" });
    }
    
    const providerSchema = z.object({
      provider: z.string().min(1).max(100),
      name: z.string().min(1).max(255),
      config: z.record(z.unknown()),
      isEnabled: z.boolean().optional().default(true)
    });

    const validation = providerSchema.safeParse(req.body);
    if (!validation.success) {
      return res.status(400).json({ error: "Validation failed", details: validation.error.errors });
    }

    // Map provider IDs to DB enum values
    const providerToDbProvider: Record<string, string> = {
      microsoft_teams: 'teams', teams: 'teams',
      email: 'email_smtp', email_smtp: 'email_smtp',
    };
    const dbProvider = (providerToDbProvider[validation.data.provider] || validation.data.provider) as any;

    // Derive connectorType from provider
    const notificationProviders = ['slack', 'discord', 'teams', 'telegram', 'mattermost', 'pagerduty', 'opsgenie', 'ntfy', 'custom_webhook'];
    const ticketingProviders = ['jira', 'servicenow'];
    const emailProviders = ['email_smtp'];
    const smsProviders = ['twilio'];
    const siemExportProviders = ['aws_security_hub', 'azure_sentinel'];
    let connectorType: string = 'notification';
    if (ticketingProviders.includes(dbProvider)) connectorType = 'ticketing';
    else if (emailProviders.includes(dbProvider)) connectorType = 'email';
    else if (smsProviders.includes(dbProvider)) connectorType = 'sms';
    else if (siemExportProviders.includes(dbProvider)) connectorType = 'siem_export';

    // Honor an explicit, valid client connectorType — the create dialog offers a
    // "Connector Type" dropdown, but its choice was always discarded here (only the
    // provider-derived value was stored), so the control was misleading. Fall back
    // to the derived value when the client didn't send one. The edit path
    // (PATCH /integrations/:id) already honors connectorType.
    const CONNECTOR_TYPES = ['ticketing', 'notification', 'threat_intel', 'siem_export', 'soar', 'email', 'sms', 'chat'];
    if (typeof (req.body as any)?.connectorType === 'string' && CONNECTOR_TYPES.includes((req.body as any).connectorType)) {
      connectorType = (req.body as any).connectorType;
    }

    // Fall back to custom_webhook for unknown providers not in the DB enum
    const validProviders = ['slack', 'discord', 'teams', 'telegram', 'mattermost', 'email_smtp', 'custom_webhook', 'jira', 'servicenow', 'pagerduty', 'opsgenie', 'ntfy', 'twilio'];
    const finalProvider = validProviders.includes(dbProvider) ? dbProvider : 'custom_webhook';

    const [connector] = await db.insert(integrationConnectors).values({
      name: validation.data.name,
      provider: finalProvider,
      connectorType: connectorType as any,
      // Credential sub-keys (apiToken, password, webhookToken, …) encrypted at
      // rest, as the sibling /api/integrations create already does; the
      // dispatch boundary decrypts (dual-read, so older plaintext rows still work).
      config: encryptConfigSecrets(validation.data.config as Record<string, any>) as any,
      isEnabled: validation.data.isEnabled,
      status: 'configuring',
      tenantId,
      createdBy: userId
    }).returning();
    
    auditLog(SecurityEvents.CONFIG_CHANGE, { userId,
      action: 'integration_created_from_provider',
      connectorId: connector.id,
      provider: validation.data.provider,
      tenantId
    });
    
    res.status(201).json(maskConnectorSecrets(connector));
  } catch (error: any) {
    siemLog.error(`Error creating integration from provider: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to create integration" });
  }
});

// Mask credential fields in an integration connector's config before it is
// returned to a client. integrationConnectors.config is stored unencrypted and
// these routes are reachable by any tenant user (incl. viewer), so secrets must
// never be echoed in clear.
// Chat/webhook providers whose top-level apiEndpoint column is itself a bearer
// secret (a Slack/Discord/Teams/Mattermost/custom incoming-webhook URL embeds an
// unguessable token) — kept in lockstep with integrationRoutes.WEBHOOK_SECRET_PROVIDERS.
const WEBHOOK_SECRET_PROVIDERS = new Set(["slack", "discord", "teams", "mattermost", "custom_webhook"]);

function maskConnectorSecrets<T extends { config?: any; provider?: string; apiEndpoint?: any }>(connector: T): T {
  if (!connector) return connector;
  // `authToken` is Twilio's full-account secret; it was missing here (though masked by
  // the sibling integrationRoutes.sanitizeConfig), so GET /api/siem/integrations echoed
  // it in cleartext to ANY authenticated tenant user (incl. read-only viewers).
  const SENSITIVE = ["password", "botToken", "authHeader", "apiKey", "apiToken", "routingKey", "secret", "apiSecret", "credentials", "webhookUrl", "token", "webhookToken", "authToken"];
  let out: any = connector;
  if (connector.config && typeof connector.config === "object") {
    const masked = { ...connector.config };
    for (const f of SENSITIVE) if (masked[f]) masked[f] = "••••••••";
    out = { ...connector, config: masked };
  }
  // The apiEndpoint column is an alternative webhook delivery target for chat providers
  // (dispatch uses `connector.apiEndpoint || config.webhookUrl`), so it is a credential
  // and must be masked on read exactly like config.webhookUrl.
  if (out.apiEndpoint && WEBHOOK_SECRET_PROVIDERS.has(out.provider)) {
    out = { ...out, apiEndpoint: "••••••••" };
  }
  return out;
}

// The integrations list caps at 1000 and the console folded "Total Integrations"
// / "Active" over it. Counted here so the tiles describe the estate.
router.get("/integrations/stats", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = configTenantId(req);
    if (!tenantId) return res.status(400).json({ error: "Tenant context required" });
    const [row] = await db
      .select({
        total: sql<number>`COUNT(*)::int`,
        // The console's "Active" tile filtered on status === 'active', so match
        // that exactly rather than isEnabled — they are not the same thing (an
        // enabled connector in an error state is not active).
        active: sql<number>`COUNT(*) FILTER (WHERE ${integrationConnectors.status} = 'active')::int`,
      })
      .from(integrationConnectors)
      .where(eq(integrationConnectors.tenantId, tenantId));
    res.json({ total: Number(row?.total) || 0, active: Number(row?.active) || 0 });
  } catch (error: any) {
    res.status(500).json({ error: "Failed to fetch integration stats" });
  }
});

router.get("/integrations", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = configTenantId(req);
    if (!tenantId) {
      return res.status(400).json({ error: "Tenant context required" });
    }
    const connectors = await db.select().from(integrationConnectors)
      .where(eq(integrationConnectors.tenantId, tenantId))
      .orderBy(desc(integrationConnectors.createdAt))
      .limit(1000);
    res.json(connectors.map(maskConnectorSecrets));
  } catch (error: any) {
    siemLog.error(`Error fetching integrations: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to fetch integrations" });
  }
});

// Admin-only: integrations are external connections that carry credentials and
// can exfiltrate data or be used to pivot. Create/modify/delete/test must be
// privileged, matching the admin-only Integrations UI. (Reads mask secrets.)
router.post("/integrations", isAuthenticated, requireAdmin, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = configTenantId(req);
    const userId = (req.user as any)?.id;
    if (!tenantId) {
      return res.status(400).json({ error: "Tenant context required" });
    }
    // Accept `type` as a common alias for `provider` (the UI's "Slack",
    // "Discord", etc. dropdown sends `type`, but the schema column is
    // `provider`). Infer a sensible `connectorType` from the provider so
    // the caller only has to choose one — Slack/Discord/etc. become
    // 'chat', email_smtp becomes 'email', jira/servicenow become
    // 'ticketing', etc.
    const PROVIDER_CONNECTOR_KIND: Record<string, string> = {
      slack: "chat", discord: "chat", teams: "chat", telegram: "chat", mattermost: "chat",
      email_smtp: "email",
      jira: "ticketing", servicenow: "ticketing",
      pagerduty: "notification", opsgenie: "notification", ntfy: "notification", custom_webhook: "notification",
      twilio: "sms",
    };
    const inferredProvider = req.body.provider ?? req.body.type;
    const normalisedBody = {
      ...req.body,
      provider:      inferredProvider,
      connectorType: req.body.connectorType ?? (inferredProvider ? PROVIDER_CONNECTOR_KIND[String(inferredProvider).toLowerCase()] : undefined),
    };

    const validation = integrationConnectorSchema.safeParse(normalisedBody);
    if (!validation.success) {
      return res.status(400).json({ error: "Validation failed", details: validation.error.errors });
    }
    
    // Encrypt the webhook bearer secrets (apiEndpoint column + config.webhookUrl) at rest
    // for webhook providers; other fields pass through. Mirrors integrationRoutes.
    const cfgIn = (validation.data as any).config;
    const encConfig = (cfgIn && typeof cfgIn === 'object')
      ? { ...cfgIn, ...(typeof cfgIn.webhookUrl === 'string' ? { webhookUrl: encryptWebhookEndpoint((validation.data as any).provider, cfgIn.webhookUrl) } : {}) }
      : cfgIn;
    const [connector] = await db.insert(integrationConnectors).values({
      ...validation.data,
      apiEndpoint: encryptWebhookEndpoint((validation.data as any).provider, (validation.data as any).apiEndpoint),
      // Then the credential sub-keys (idempotent on the already-encrypted webhookUrl).
      config: encryptConfigSecrets(encConfig as Record<string, any>) as any,
      tenantId,
      createdBy: userId
    }).returning();
    
    auditLog(SecurityEvents.CONFIG_CHANGE, { userId,
      action: 'integration_created',
      connectorId: connector.id,
      provider: connector.provider,
      tenantId
    });
    
    res.status(201).json(maskConnectorSecrets(connector));
  } catch (error: any) {
    siemLog.error(`Error creating integration: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to create integration" });
  }
});

router.post("/integrations/:id/test", isAuthenticated, requireAdmin, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const isSuperAdmin = (req as any).isSuperAdmin;
    const tenantId = configTenantId(req);
    const userId = (req.user as any)?.id;
    if (!isSuperAdmin && !tenantId) {
      return res.status(400).json({ error: "Tenant context required" });
    }

    const whereClause = and(
      eq(integrationConnectors.id, req.params.id),
      workspacePredicate(integrationConnectors.tenantId, req),
    );

    const [connector] = await db.select().from(integrationConnectors).where(whereClause);

    if (!connector) {
      return res.status(404).json({ error: "Integration not found" });
    }

    // Try to actually reach the configured URL. Include the per-provider URL keys the
    // catalog actually stores (slack/teams→webhookUrl, servicenow→instanceUrl,
    // splunk→hecUrl, elastic→elasticsearchUrl) plus the row's apiEndpoint — the old
    // lookup only checked baseUrl/url/endpoint/host, so every webhook-based provider
    // resolved undefined, failed the test, was flagged 'error', and — since Test is the
    // ONLY configuring→active promotion and the dispatcher sends only to 'active'
    // connectors — could never receive a single alert.
    const config = (connector.config as Record<string, string>) ?? {};
    // webhookUrl / apiEndpoint are bearer secrets encrypted at rest — decrypt (dual-read:
    // legacy plaintext passes through) before probing reachability.
    const testUrl = decryptWebhookEndpoint(config.webhookUrl) || config.instanceUrl || config.hecUrl || config.elasticsearchUrl
      || decryptWebhookEndpoint(connector.apiEndpoint) || config.baseUrl || config.url || config.endpoint || config.host;
    let reachable = false;
    // TRUE only when the vendor was actually contacted and answered.
    let verified = true;
    let reachError = "";

    if (testUrl) {
      if (!(await isAllowedCloudApiUrl(testUrl))) {
        return res.status(400).json({ error: "Endpoint URL is not allowed (private/loopback/metadata addresses are blocked)" });
      }
      try {
        const ctrl = new AbortController();
        const timer = setTimeout(() => ctrl.abort(), 5000);
        // Use guardedFetch, NOT raw global fetch: the pre-flight isAllowedCloudApiUrl
        // does a one-shot dns.lookup and returns, but Node's global fetch re-resolves
        // the host at connect time — so a low-TTL name can answer the pre-check with a
        // public IP and then rebind to an internal/metadata address (169.254.169.254,
        // 10.x) for the actual request: a DNS-rebinding TOCTOU SSRF. guardedFetch
        // installs the guard's resolver as the socket's OWN lookup, so the connected IP
        // IS the checked IP (private/loopback/metadata refused), and it never follows a
        // 3xx to an internal host. Mirrors the sibling senders in cloudApiPoller /
        // integrationService, which all deliver through the pinned guard.
        const resp = await guardedFetch(testUrl, { method: "HEAD", signal: ctrl.signal }).catch(() =>
          guardedFetch(testUrl, { method: "GET", signal: ctrl.signal })
        );
        clearTimeout(timer);
        // A revoked/invalid webhook token (401/403) or wrong URL (404) must NOT
        // promote the connector to 'active' — only 'active' connectors receive
        // alerts, so an auth-broken endpoint flagged healthy would silently drop
        // every dispatch. 400/405/429 still mean "endpoint reachable" (webhooks
        // often reject a bare HEAD/GET with those), so keep those as reachable.
        reachable = resp.status < 500 && resp.status !== 401 && resp.status !== 403 && resp.status !== 404;
        if (!reachable) reachError = `Endpoint returned HTTP ${resp.status}`;
      } catch (e: any) {
        reachError = e.message ?? "Connection failed";
        reachable = false;
      }
    } else {
      // No HTTP endpoint to reachability-test — some transports are URL-less
      // (PagerDuty routingKey, Telegram botToken, Opsgenie apiKey). Their required
      // fields were already validated at creation (from-provider), so a configured
      // connector must NOT be flagged 'error' and blocked from activation just because
      // there's nothing to HEAD. Treat a connector that carries some config as a
      // non-fatal pass; only a genuinely empty config fails.
      const hasConfig = Object.values(config).some((v) => typeof v === "string" && v.trim() !== "");
      reachable = hasConfig;
      verified = false; // nothing was contacted — see the response message below
      if (!hasConfig) reachError = "No endpoint URL or credentials configured for this integration";
    }

    if (!reachable) {
      await db.update(integrationConnectors)
        .set({ status: 'error', lastError: reachError || "Could not reach endpoint", updatedAt: new Date() })
        .where(whereClause);
      return res.status(422).json({ success: false, message: reachError || "Could not reach endpoint" });
    }

    await db.update(integrationConnectors)
      .set({
        status: 'active',
        // lastSyncAt only when something was actually contacted. Stamping it for
        // an unverified transport made the connector look like it had just
        // synced when nothing had spoken to the vendor.
        ...(verified ? { lastSyncAt: new Date() } : {}),
        updatedAt: new Date(), errorCount: 0, lastError: null,
      })
      .where(whereClause);

    auditLog(SecurityEvents.CONFIG_CHANGE, { userId,
      action: 'integration_tested',
      connectorId: connector.id,
      tenantId: connector.tenantId
    });

    // Distinguish "we contacted the vendor and it answered" from "the required
    // fields are present but this transport has no endpoint to probe". Both
    // allow activation — the connector genuinely may be fine — but only the first
    // is a successful TEST, and reporting the second as one told an operator
    // their PagerDuty/Telegram/Opsgenie route was proven working when nothing had
    // been sent.
    res.json(verified
      ? { success: true, verified: true, message: "Connection test successful" }
      : {
          success: true,
          verified: false,
          message:
            "Configuration accepted, but NOT verified: this transport has no reachable endpoint to probe, " +
            "so nothing was contacted. Send a test notification to confirm delivery.",
        });
  } catch (error: any) {
    siemLog.error(`Error testing integration: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to test integration" });
  }
});

router.patch("/integrations/:id", isAuthenticated, requireAdmin, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = configTenantId(req);
    const userId = (req.user as any)?.id;
    if (!tenantId) {
      return res.status(400).json({ error: "Tenant context required" });
    }
    
    const validation = integrationConnectorSchema.partial().safeParse(req.body);
    if (!validation.success) {
      return res.status(400).json({ error: "Validation failed", details: validation.error.errors });
    }

    // MERGE the config jsonb, never full-replace it. The edit form sends
    // config: {} when only name/enabled changed (and otherwise only the fields the
    // admin actually typed, empty values filtered out), so a blind `.set({ config })`
    // overwrote the whole column and silently wiped stored webhookUrl/apiKey/
    // routingKey/botToken/password — the connector then failed all delivery. Fetch the
    // existing row and layer the incoming keys on top of its config.
    const [existing] = await db.select().from(integrationConnectors)
      .where(and(eq(integrationConnectors.id, req.params.id), eq(integrationConnectors.tenantId, tenantId)));
    if (!existing) {
      return res.status(404).json({ error: "Integration not found" });
    }
    const patchData: any = { ...validation.data };
    const provForEnc = patchData.provider ?? (existing as any).provider;
    // A resubmitted masked apiEndpoint / config.webhookUrl ("••••••••") means "unchanged":
    // restore the stored value so the sentinel doesn't clobber the real secret, then
    // encrypt a genuinely-changed value (idempotent on an already-encrypted/restored one).
    if (patchData.apiEndpoint === '••••••••') patchData.apiEndpoint = (existing as any).apiEndpoint;
    if (validation.data.config !== undefined) {
      patchData.config = { ...(existing.config as Record<string, unknown> ?? {}), ...(validation.data.config as Record<string, unknown>) };
      const exCfg = (existing.config as Record<string, any>) ?? {};
      if ((patchData.config as any).webhookUrl === '••••••••') (patchData.config as any).webhookUrl = exCfg.webhookUrl;
      if (typeof (patchData.config as any).webhookUrl === 'string') {
        (patchData.config as any).webhookUrl = encryptWebhookEndpoint(provForEnc, (patchData.config as any).webhookUrl);
      }
      // Credential sub-keys: a resubmitted mask ("••••••••") restores the stored
      // value, a changed one is encrypted, an already-encrypted one passes through.
      patchData.config = encryptConfigSecrets(patchData.config as Record<string, any>, exCfg);
    }
    if (patchData.apiEndpoint !== undefined) {
      patchData.apiEndpoint = encryptWebhookEndpoint(provForEnc, patchData.apiEndpoint);
    }

    const [connector] = await db.update(integrationConnectors)
      .set({ ...patchData, updatedAt: new Date() })
      .where(and(eq(integrationConnectors.id, req.params.id), eq(integrationConnectors.tenantId, tenantId)))
      .returning();
    
    if (!connector) {
      return res.status(404).json({ error: "Integration not found" });
    }
    
    auditLog(SecurityEvents.CONFIG_CHANGE, { userId,
      action: 'integration_updated',
      connectorId: connector.id,
      tenantId
    });
    
    res.json(maskConnectorSecrets(connector));
  } catch (error: any) {
    siemLog.error(`Error updating integration: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to update integration" });
  }
});

router.delete("/integrations/:id", isAuthenticated, requireAdmin, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = configTenantId(req);
    const userId = (req.user as any)?.id;
    if (!tenantId) {
      return res.status(400).json({ error: "Tenant context required" });
    }
    
    const [deleted] = await db.delete(integrationConnectors)
      .where(and(eq(integrationConnectors.id, req.params.id), eq(integrationConnectors.tenantId, tenantId)))
      .returning();
    
    if (!deleted) {
      return res.status(404).json({ error: "Integration not found" });
    }
    
    auditLog(SecurityEvents.CONFIG_CHANGE, { userId,
      action: 'integration_deleted',
      connectorId: req.params.id,
      tenantId
    });
    
    res.status(204).send();
  } catch (error: any) {
    siemLog.error(`Error deleting integration: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to delete integration" });
  }
});

// ===== SLA CONFIGURATIONS =====

router.get("/sla-configs", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = configTenantId(req);
    if (!tenantId) {
      return res.status(400).json({ error: "Tenant context required" });
    }
    const configs = await db.select().from(slaConfigurations)
      .where(eq(slaConfigurations.tenantId, tenantId))
      .limit(100);
    res.json(configs);
  } catch (error: any) {
    siemLog.error(`Error fetching SLA configs: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to fetch SLA configs" });
  }
});

router.post("/sla-configs", isAuthenticated, requireAdmin, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = requestTenantId(req);
    const userId = (req.user as any)?.id;
    if (!tenantId) {
      return res.status(400).json({ error: "Tenant context required" });
    }
    
    const validation = slaConfigSchema.safeParse(req.body);
    if (!validation.success) {
      return res.status(400).json({ error: "Validation failed", details: validation.error.errors });
    }
    
    const [config] = await db.insert(slaConfigurations).values({
      ...validation.data,
      tenantId
    }).returning();
    
    invalidateCaseSlaPolicyCache(tenantId);
    auditLog(SecurityEvents.CONFIG_CHANGE, { userId,
      action: 'sla_config_created',
      configId: config.id,
      tenantId
    });
    
    res.status(201).json(config);
  } catch (error: any) {
    siemLog.error(`Error creating SLA config: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to create SLA config" });
  }
});

router.patch("/sla-configs/:id", isAuthenticated, requireAdmin, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = requestTenantId(req);
    const userId = (req.user as any)?.id;
    const { id } = req.params;
    if (!tenantId) return res.status(400).json({ error: "Tenant context required" });

    // Partial update — the SLA-config page's Edit dialog reuses the create form,
    // so accept any subset of the create schema. Without this route, "Update
    // Policy" fell through to POST and created a duplicate policy.
    const validation = slaConfigSchema.partial().safeParse(req.body);
    if (!validation.success) {
      return res.status(400).json({ error: "Validation failed", details: validation.error.errors });
    }

    const [updated] = await db.update(slaConfigurations)
      .set({ ...validation.data, updatedAt: new Date() })
      .where(and(eq(slaConfigurations.id, id), eq(slaConfigurations.tenantId, tenantId)))
      .returning();
    if (!updated) return res.status(404).json({ error: "SLA config not found" });

    auditLog(SecurityEvents.CONFIG_CHANGE, { userId, action: 'sla_config_updated', configId: id, tenantId });
    // New deadlines apply to the next case created — drop the cached policy.
    invalidateCaseSlaPolicyCache(tenantId);
    res.json(updated);
  } catch (error: any) {
    siemLog.error(`Error updating SLA config: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to update SLA config" });
  }
});

router.delete("/sla-configs/:id", isAuthenticated, requireAdmin, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = requestTenantId(req);
    const { id } = req.params;
    if (!tenantId) return res.status(400).json({ error: "Tenant context required" });
    const [deleted] = await db.delete(slaConfigurations)
      .where(and(eq(slaConfigurations.id, id), eq(slaConfigurations.tenantId, tenantId)))
      .returning();
    if (!deleted) return res.status(404).json({ error: "SLA config not found" });
    res.json({ success: true });
  } catch (error: any) {
    siemLog.error(`Error deleting SLA config: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to delete SLA config" });
  }
});

// SLA metrics alias — frontend calls /sla-metrics, actual handler is at /alerts/sla/metrics
router.get("/sla-metrics", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  // Forward to the real handler by calling the same logic
  try {
    const tenantId = requestTenantId(req);
    if (!tenantId) return res.status(400).json({ error: "Tenant context required" });
    
    const days = Math.min(Math.max(parseInt(req.query.days as string) || 30, 1), 365);
    const startDate = new Date(Date.now() - days * 24 * 60 * 60 * 1000);
    
    // Scope the window on when the alert EXISTED (created_at), NOT resolved_at.
    // `resolved_at >= startDate` is false for NULL, so the old predicate admitted
    // only already-resolved alerts — every still-open alert blown past its
    // resolution deadline was excluded, so resolveCompliance computed over the
    // resolved subset was ~100% and `breached = totalWithSla - totalResolveMet`
    // was ~0: a false-green SLA dashboard (this alias feeds sla-config.tsx). The
    // precomputed slaResolutionMet/slaResponseMet are false for an unresolved
    // alert, so an overdue-open alert now correctly counts against compliance and
    // as a breach. Mirrors the fixed /alerts/sla/metrics handler above.
    const slaConfigs = await db.select().from(slaConfigurations)
      .where(eq(slaConfigurations.tenantId, tenantId));

    const metrics: any = {
      period: { days, startDate: startDate.toISOString() },
      overall: { totalResolved: 0, slaCompliance: { acknowledge: 0, resolve: 0 } },
      // Count of SLA-tracked alerts that MISSED their resolution SLA — surfaced so
      // the "SLA Breaches" dashboard tile has a backing field (was always 0).
      breached: 0,
      bySeverity: {} as Record<string, any>,
    };

    // Existence gate for an SLA policy. sla_configurations has NO `severity`
    // column — targets are per-severity COLUMNS (critical/high/…ResponseMinutes)
    // on one row keyed by isDefault, not one row per severity. Gate on the default
    // (or any) policy's presence; with no policy the dashboard stays zeroed.
    const slaConfig: any = slaConfigs.find((s: any) => s.isDefault) ?? slaConfigs[0];
    if (slaConfig) {
      // Per-severity ack/resolve thresholds (minutes) from the default config row's
      // columns, with the same defaults as the sibling /alerts/sla/metrics handler.
      const ackMinFor = (sev: string): number => sev === 'critical' ? (slaConfig.criticalResponseMinutes ?? 15)
        : sev === 'high' ? (slaConfig.highResponseMinutes ?? 60)
        : sev === 'medium' ? (slaConfig.mediumResponseMinutes ?? 240)
        : (slaConfig.lowResponseMinutes ?? 1440);
      const resMinFor = (sev: string): number => sev === 'critical' ? (slaConfig.criticalResolutionMinutes ?? 60)
        : sev === 'high' ? (slaConfig.highResolutionMinutes ?? 240)
        : sev === 'medium' ? (slaConfig.mediumResolutionMinutes ?? 1440)
        : (slaConfig.lowResolutionMinutes ?? 4320);
      const ackCrit = ackMinFor('critical'), ackHigh = ackMinFor('high'), ackMed = ackMinFor('medium'), ackLow = ackMinFor('low'), ackInfo = ackMinFor('informational');
      const resCrit = resMinFor('critical'), resHigh = resMinFor('high'), resMed = resMinFor('medium'), resLow = resMinFor('low'), resInfo = resMinFor('informational');

      // SQL aggregation over the FULL window — replaces fetching rows with a hard
      // .limit(10000) and counting in JS, which (with no ORDER BY) returned an arbitrary
      // 10k subset for any tenant exceeding it, so breaches/compliance were silently
      // low-balled (a false-green dashboard). Per-severity thresholds are embedded as
      // int-cast CASE arms (untyped bind params infer as text and break the numeric
      // BETWEEN, mirroring the sibling /alerts/sla/metrics handler). Compliance uses the
      // ack/resolve TIMESTAMPS (the precomputed slaResponseMet/slaResolutionMet columns
      // are never written by any path); a breach is a resolution completed late OR an
      // alert still open past its deadline (an open alert inside its window is neither).
      const resThreshCase = sql`CASE ${alerts.severity}
        WHEN 'critical' THEN ${resCrit}::int WHEN 'high' THEN ${resHigh}::int
        WHEN 'medium' THEN ${resMed}::int WHEN 'low' THEN ${resLow}::int
        ELSE ${resInfo}::int END`;
      const aggRows = await db.select({
        severity: alerts.severity,
        total: sql<number>`COUNT(*)::int`,
        ackMet: sql<number>`COUNT(CASE WHEN ${alerts.acknowledgedAt} IS NOT NULL
          AND EXTRACT(EPOCH FROM (${alerts.acknowledgedAt} - ${alerts.createdAt})) / 60.0 BETWEEN 0 AND
          CASE ${alerts.severity}
            WHEN 'critical' THEN ${ackCrit}::int WHEN 'high' THEN ${ackHigh}::int
            WHEN 'medium' THEN ${ackMed}::int WHEN 'low' THEN ${ackLow}::int
            ELSE ${ackInfo}::int END THEN 1 END)::int`,
        resolveMet: sql<number>`COUNT(CASE WHEN ${alerts.resolvedAt} IS NOT NULL
          AND EXTRACT(EPOCH FROM (${alerts.resolvedAt} - ${alerts.createdAt})) / 60.0 BETWEEN 0 AND ${resThreshCase} THEN 1 END)::int`,
        breached: sql<number>`COUNT(CASE WHEN
          (${alerts.resolvedAt} IS NOT NULL AND EXTRACT(EPOCH FROM (${alerts.resolvedAt} - ${alerts.createdAt})) / 60.0 > ${resThreshCase})
          OR (${alerts.resolvedAt} IS NULL AND EXTRACT(EPOCH FROM (NOW() - ${alerts.createdAt})) / 60.0 > ${resThreshCase})
          THEN 1 END)::int`,
      }).from(alerts)
        .where(and(eq(alerts.tenantId, tenantId), sql`${alerts.createdAt} >= ${startDate}`))
        .groupBy(alerts.severity);

      let totalAckMet = 0, totalResolveMet = 0, totalWithSla = 0, totalBreached = 0;
      for (const row of aggRows) {
        const sev = row.severity ?? 'unknown';
        const total = Number(row.total);
        if (total === 0) continue;
        const ackMet = Number(row.ackMet), resolveMet = Number(row.resolveMet), breached = Number(row.breached);
        totalAckMet += ackMet; totalResolveMet += resolveMet; totalWithSla += total; totalBreached += breached;
        metrics.bySeverity[sev] = {
          total,
          ackCompliance: Math.round((ackMet / total) * 100),
          resolveCompliance: Math.round((resolveMet / total) * 100),
        };
      }

      metrics.overall.totalResolved = totalWithSla;
      if (totalWithSla > 0) {
        metrics.overall.slaCompliance.acknowledge = Math.round((totalAckMet / totalWithSla) * 100);
        metrics.overall.slaCompliance.resolve = Math.round((totalResolveMet / totalWithSla) * 100);
      }
      metrics.breached = totalBreached;
    }

    res.json(metrics);
  } catch (error: any) {
    siemLog.error(`GET /siem/sla-metrics failed: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to fetch SLA metrics" });
  }
});

// ===== SYSTEM HEALTH (Public endpoint for monitoring) =====

router.get("/system-health", isAuthenticated, requireAdmin, async (req: Request, res: Response) => {
  try {
    // Gather real metrics
    const mem = process.memoryUsage();
    const cpus = os.cpus();
    const cpuUsage = cpus.length > 0 ? cpus.reduce((sum, cpu) => {
      const total = Object.values(cpu.times).reduce((a, b) => a + b, 0);
      return sum + (1 - cpu.times.idle / total);
    }, 0) / cpus.length : 0;
    
    let dbHealthy = true;
    let poolStats: any = null;
    try {
      await db.execute(sql`SELECT 1`);
      poolStats = pool;
    } catch { dbHealthy = false; }

    const batchStats = batchLogWriter.getStats();
    
    const [ruleRows, aiModelRows] = await Promise.all([
      db.select({ count: sql<number>`count(*)::int` }).from(correlationRules).where(eq(correlationRules.isEnabled, true)),
      db.select({ count: sql<number>`count(*)::int` }).from(aiModels).where(eq(aiModels.isEnabled, true)),
    ]);
    const correlationRuleCount = ruleRows[0]?.count || 0;
    const aiModelsActive = aiModelRows[0]?.count || 0;

    // Real disk usage for the data directory. This used to be a hardcoded
    // `usagePercent: 0` with `status: 'healthy'` and a `diskUsage: 0` metric
    // carrying the comment "Would need os-level disk check" — so a host with a
    // full disk still reported storage healthy at 0% on the operations
    // dashboard, which is exactly when an operator needs to be told.
    let diskUsagePercent: number | null = null;
    try {
      const st = await fsp.statfs(process.cwd());
      const total = Number(st.blocks) * Number(st.bsize);
      const free = Number(st.bavail) * Number(st.bsize);
      if (total > 0) diskUsagePercent = Math.round(((total - free) / total) * 100);
    } catch { /* statfs unavailable — reported as unknown below, never as 0% */ }

    const memoryUsagePercent = Math.round((mem.heapUsed / mem.heapTotal) * 100);

    // Ingest counters must be read FLEET-WIDE here, not from this process.
    // batchLogWriter's counters are process-local and ingest runs in the
    // `[ingest]` workers that own the sockets — never in the `[api]` worker
    // serving this request. Read locally, the operations dashboard's
    // "Events/sec" and "Dropped Events" tiles sat at 0 on any clustered
    // install, and — worse — the log_ingestion component's degraded/healthy
    // verdict below was judged from those same untouched zeros, so a node
    // actively shedding events still reported "healthy". The local writer
    // remains the fallback for a single-process run, where this process IS
    // the one ingesting.
    const fleet = getClusterStats();
    const ingestEps = fleet.totalEps || batchStats?.eventsPerSecond || 0;
    const dropped = fleet.totalDropped || batchStats?.totalDropped || 0;

    // Live back-pressure: events currently spilled to the durable spool mean
    // the writer could not keep up with ingest; disk-full spool evictions are
    // the one sanctioned loss and always an operator-visible condition.
    const spoolBacklogBytes = fleet.spoolBytes || batchStats?.spoolBytes || 0;
    const spoolEvicted = fleet.spoolDroppedDiskFull || batchStats?.spoolDroppedDiskFull || 0;

    const components = {
      api_server: { status: 'healthy', uptimeSeconds: Math.round(process.uptime()) },
      database: { status: dbHealthy ? 'healthy' : 'degraded', connections: poolStats?.totalCount || 0 },
      // B48 EXSIEM-B48-UI-006: memory was measured, displayed at 96% on the same
      // page — and excluded from the aggregate, so the banner stayed "All
      // Systems Operational" through memory pressure. Same 90% threshold the
      // production health monitor uses for its degraded condition.
      memory: {
        status: memoryUsagePercent >= 90 ? 'degraded' : 'healthy',
        usagePercent: memoryUsagePercent,
      },
      // The writer shedding events is the one ingestion condition an operator
      // must see; this branch was previously a constant 'healthy'. Queue
      // back-pressure (spool backlog / disk-full evictions) also degrades it —
      // reported but un-aggregated back-pressure was the other half of the B48
      // health-misrepresentation finding.
      log_ingestion: {
        status: (dropped > 0 || spoolEvicted > 0 || spoolBacklogBytes > 0) ? 'degraded' : 'healthy',
        eventsPerSecond: ingestEps,
        droppedEvents: dropped,
        spoolBacklogBytes,
        spoolEvictedEvents: spoolEvicted,
      },
      correlation_engine: {
        status: correlationRuleCount > 0 ? 'healthy' : 'inactive',
        rulesActive: correlationRuleCount,
      },
      ai_pipeline: { status: aiModelsActive > 0 ? 'healthy' : 'inactive', queueDepth: batchStats?.queueDepths?.critical || 0 },
      storage: {
        status: diskUsagePercent === null ? 'unknown'
          : diskUsagePercent >= 90 ? 'degraded'
          : 'healthy',
        usagePercent: diskUsagePercent,
      },
    };

    // The aggregate must follow the components. It used to be the literal
    // 'healthy', so the dashboard's headline indicator read "All Systems
    // Operational" with a green pulse even when the database probe had failed.
    const componentStatuses = Object.values(components).map((c) => c.status);
    const aggregateStatus = componentStatuses.includes('degraded')
      ? 'degraded'
      : componentStatuses.includes('unknown')
        ? 'unknown'
        : 'healthy';

    const health = {
      status: aggregateStatus,
      timestamp: new Date().toISOString(),
      components,
      metrics: {
        cpuUsage: Math.round(cpuUsage * 100),
        memoryUsage: memoryUsagePercent,
        // null rather than 0 when it could not be measured — a 0 here read as
        // "plenty of headroom".
        diskUsage: diskUsagePercent,
        activeConnections: poolStats?.totalCount || 0,
      },
      uptime: process.uptime()
    };
    
    res.json(health);
  } catch (error: any) {
    siemLog.error(`Error fetching system health: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to fetch health" });
  }
});

// Real-time operational metrics
/**
 * Build the caller's view of the realtime payload. Never mutates the argument —
 * it is the cached object, shared by every request for this tenant.
 *
 * Takes the decision as a boolean rather than the request so the authorization
 * call stays visible in the route handler itself, where the telemetry-scope gate
 * enumerates it.
 */
function realtimeForViewer(platformViewer: boolean, payload: any) {
  if (platformViewer) {
    return { ...payload, telemetryScope: "platform" as const };
  }
  const { eventsPerSecond, ...tenantSafeIngestion } = payload.logIngestion ?? {};
  return {
    ...payload,
    logIngestion: tenantSafeIngestion,
    telemetryScope: "tenant" as const,
  };
}

router.get("/metrics/realtime", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = requestTenantId(req);
    if (!tenantId) {
      return res.status(400).json({ error: "Tenant context required" });
    }
    
    // This endpoint is polled every 30s by two pages, so a short per-tenant
    // cache absorbs the duplicate polls. eventsPerSecond is an in-memory read
    // (no DB), so it is taken fresh on every response even on a cache hit —
    // but fleet-wide, not from this process. Ingest runs in the workers that
    // own the sockets; this request is served by an API worker whose own
    // writer has never seen an event, so the local read was 0 whenever the
    // poll happened to miss the ingesting worker, and the Operations
    // Dashboard's "Events/Sec" tile flickered between the real rate and 0.
    const cache = CacheService.getInstance();
    const cacheKey = `siem-metrics-realtime:${tenantId}`;
    const cached = cache.get<any>('query', cacheKey);
    if (cached) {
      // The cache-hit path must apply the SAME scope policy as the miss path
      // below. It refreshes eventsPerSecond from the live writer, so without this
      // an analyst kept receiving platform EPS on every cached poll — which is
      // most of them, the entry living 15s against a page that polls faster.
      return res.json(realtimeForViewer(canViewPlatformTelemetry(req), {
        ...cached,
        logIngestion: {
          ...cached.logIngestion,
          eventsPerSecond: liveEventsPerSecond(),
        },
      }));
    }

    // All counts done in SQL — never pull all rows into JS. Two grouped scans
    // over alerts (GROUP BY status with FILTERed time windows, GROUP BY
    // severity — the pattern of /api/offenses/counts) plus one combined query
    // for the three small "active" counts, instead of ~16 count(*) round trips.
    const now = new Date();
    const oneHourAgo  = new Date(now.getTime() -      60 * 60 * 1000);
    const oneDayAgo   = new Date(now.getTime() -  24 * 60 * 60 * 1000);

    const [statusRows, severityRows, [activeAgg]] = await Promise.all([
      db.execute(sql`
        SELECT status,
               COUNT(*)::int                                              AS n,
               COUNT(*) FILTER (WHERE created_at >= ${oneHourAgo})::int   AS last_hour,
               COUNT(*) FILTER (WHERE created_at >= ${oneDayAgo})::int    AS last_24h
        FROM alerts WHERE tenant_id = ${tenantId}
        GROUP BY status
      `).then((r: any) => r.rows ?? []),
      db.execute(sql`
        SELECT severity, COUNT(*)::int AS n
        FROM alerts WHERE tenant_id = ${tenantId}
        GROUP BY severity
      `).then((r: any) => r.rows ?? []),
      db.execute(sql`
        SELECT
          (SELECT COUNT(*) FROM correlation_rules
            WHERE tenant_id = ${tenantId} AND is_enabled = true)::int  AS rules,
          (SELECT COUNT(*) FROM log_ingestion_sources
            WHERE tenant_id = ${tenantId} AND status = 'active')::int  AS sources,
          (SELECT COUNT(*) FROM integration_connectors
            WHERE tenant_id = ${tenantId} AND status = 'active')::int  AS integrations
      `).then((r: any) => r.rows ?? [{}]),
    ]);

    let totalAlerts = 0, lastHour = 0, last24h = 0;
    const byStatus = { new: 0, investigating: 0, escalated: 0, resolved: 0, acknowledged: 0 };
    for (const r of statusRows) {
      const n = Number(r.n) || 0;
      totalAlerts += n;
      lastHour    += Number(r.last_hour) || 0;
      last24h     += Number(r.last_24h)  || 0;
      const st = String(r.status);
      if (st in byStatus) (byStatus as any)[st] += n;
    }
    const bySeverity = { critical: 0, high: 0, medium: 0, low: 0, informational: 0 };
    for (const r of severityRows) {
      const sev = String(r.severity);
      if (sev in bySeverity) (bySeverity as any)[sev] += Number(r.n) || 0;
    }

    const payload = {
      timestamp: now.toISOString(),
      alerts: {
        total:       totalAlerts,
        lastHour:    lastHour,
        last24Hours: last24h,
        byStatus,
        bySeverity,
      },
      correlationRules: { active: Number((activeAgg as any)?.rules) || 0 },
      logIngestion: {
        activeSources:    Number((activeAgg as any)?.sources) || 0,
        eventsPerSecond:  liveEventsPerSecond(),
      },
      integrations: { active: Number((activeAgg as any)?.integrations) || 0 },
    };
    cache.set('query', cacheKey, payload, 15_000);
    // Redact on SEND, never before caching: the cache is keyed by tenant, not by
    // role, so a redacted entry stored by an analyst would then be served to an
    // admin (and an admin's full entry to an analyst). `activeSources` is
    // tenant-derived and stays; `eventsPerSecond` is the node's writer, so it is
    // dropped for non-admins rather than zeroed (DEF-81-001).
    res.json(realtimeForViewer(canViewPlatformTelemetry(req), payload));
  } catch (error: any) {
    siemLog.error(`Error fetching realtime metrics: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to fetch metrics" });
  }
});

// Alert trend analysis over time
router.get("/metrics/alert-trends", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = requestTenantId(req);
    if (!tenantId) {
      return res.status(400).json({ error: "Tenant context required" });
    }
    
    const days = Math.min(Math.max(parseInt(req.query.days as string) || 7, 1), 365);
    const now = new Date();

    // Align the window to whole UTC days: the series below keys `days` calendar
    // dates ending today (UTC), so the query must cover exactly those dates. The
    // old `now - days*24h` window straddled a PARTIAL extra calendar day at the
    // start — its rows were counted by the summary (built from trendRows) but
    // silently dropped from the per-day series (its DATE key wasn't initialised),
    // so trends and summary.totalAlerts disagreed on every request.
    const startDate = new Date(Date.parse(now.toISOString().split('T')[0]) - (days - 1) * 24 * 60 * 60 * 1000);

    // Single SQL aggregation — avoids loading every alert row into memory
    const trendRows = await db.select({
      date: sql<string>`DATE(${alerts.createdAt})`,
      total: sql<number>`COUNT(*)::int`,
      critical: sql<number>`COUNT(CASE WHEN ${alerts.severity} = 'critical' THEN 1 END)::int`,
      high: sql<number>`COUNT(CASE WHEN ${alerts.severity} = 'high' THEN 1 END)::int`,
      medium: sql<number>`COUNT(CASE WHEN ${alerts.severity} = 'medium' THEN 1 END)::int`,
      low: sql<number>`COUNT(CASE WHEN ${alerts.severity} = 'low' THEN 1 END)::int`,
    })
      .from(alerts)
      .where(and(eq(alerts.tenantId, tenantId), gte(alerts.createdAt, startDate)))
      .groupBy(sql`DATE(${alerts.createdAt})`)
      .orderBy(sql`DATE(${alerts.createdAt})`);

    // Initialise every day in range so the UI gets a continuous series
    const dailyTrends: Record<string, { date: string; total: number; critical: number; high: number; medium: number; low: number }> = {};
    for (let i = 0; i < days; i++) {
      const dateKey = new Date(now.getTime() - i * 24 * 60 * 60 * 1000).toISOString().split('T')[0];
      dailyTrends[dateKey] = { date: dateKey, total: 0, critical: 0, high: 0, medium: 0, low: 0 };
    }
    for (const row of trendRows) {
      if (row.date && dailyTrends[row.date]) {
        dailyTrends[row.date] = { date: row.date, total: row.total, critical: row.critical, high: row.high, medium: row.medium, low: row.low };
      }
    }

    // Build the summary FROM the filled series (not from trendRows) so the two
    // views are consistent by construction — a row whose DATE key ever fell
    // outside the series (the old partial-day bug, or any future keying skew)
    // can no longer be counted by one and dropped by the other.
    const seriesDays = Object.values(dailyTrends);
    let totalAlerts = 0;
    const severityCounts = { critical: 0, high: 0, medium: 0, low: 0 };
    for (const d of seriesDays) {
      totalAlerts += d.total;
      severityCounts.critical += d.critical;
      severityCounts.high += d.high;
      severityCounts.medium += d.medium;
      severityCounts.low += d.low;
    }
    const mostCommonSeverity = (Object.entries(severityCounts).sort((a, b) => b[1] - a[1])[0]?.[0]) || 'none';

    res.json({
      period: { days, startDate: startDate.toISOString() },
      trends: Object.values(dailyTrends).sort((a, b) => a.date.localeCompare(b.date)),
      summary: {
        totalAlerts,
        avgPerDay: Math.round(totalAlerts / days),
        mostCommonSeverity,
      }
    });
  } catch (error: any) {
    siemLog.error(`Error fetching alert trends: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to fetch trends" });
  }
});

// System performance metrics — NODE scope, not tenant scope. Besides heap and
// uptime this returns the process PID, the Node version and the host platform,
// which is fingerprinting material for anyone deciding what to try next; none
// of it has a tenant projection (DEF-81-001).
router.get("/metrics/performance", isAuthenticated, requireAdmin, async (req: Request, res: Response) => {
  try {
    const memUsage = process.memoryUsage();
    
    res.json({
      timestamp: new Date().toISOString(),
      uptime: process.uptime(),
      memory: {
        heapUsed: Math.round(memUsage.heapUsed / 1024 / 1024),
        heapTotal: Math.round(memUsage.heapTotal / 1024 / 1024),
        rss: Math.round(memUsage.rss / 1024 / 1024),
        external: Math.round(memUsage.external / 1024 / 1024)
      },
      process: {
        pid: process.pid,
        nodeVersion: process.version,
        platform: process.platform
      },
      // `activeConnections`, `requestsPerMinute` and `averageLatency` were
      // literal zeros here too. Nothing counts them, so they are omitted rather
      // than reported as measured zeros by an API consumer.
      estimatedMetrics: {
        cpuUserSeconds: Math.round(process.cpuUsage().user / 1_000_000),
        poolConnections: (pool as any)?.totalCount ?? null
      }
    });
  } catch (error: any) {
    siemLog.error(`Error fetching performance metrics: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to fetch performance" });
  }
});

// ===== MITRE ATT&CK REFERENCE =====

router.get("/mitre-techniques", isAuthenticated, async (req: Request, res: Response) => {
  try {
    const techniques = await db.select().from(mitreAttackTechniques).limit(100);
    res.json(techniques);
  } catch (error: any) {
    siemLog.error(`Error fetching MITRE techniques: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to fetch techniques" });
  }
});

router.get("/mitre-techniques/:id", isAuthenticated, async (req: Request, res: Response) => {
  try {
    const [technique] = await db.select().from(mitreAttackTechniques)
      .where(eq(mitreAttackTechniques.id, req.params.id));
    if (!technique) {
      return res.status(404).json({ error: "Technique not found" });
    }
    res.json(technique);
  } catch (error: any) {
    siemLog.error(`Error fetching MITRE technique: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to fetch technique" });
  }
});

// ===== AI-POWERED LOG SEARCH (Works for both Local DB and Cloud Buckets) =====

router.post("/ai-log-search", aiSearchLimiter, isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = requestTenantId(req);
    if (!tenantId) {
      return res.status(400).json({ error: "Tenant context required" });
    }
    
    const validation = aiLogSearchSchema.safeParse(req.body);
    if (!validation.success) {
      return res.status(400).json({ error: "Validation failed", details: validation.error.errors });
    }
    
    const { query, storageBackend, maxResults } = validation.data;
    const t0 = Date.now();

    // Build search conditions from query text
    const conditions: any[] = [eq(securityLogs.tenantId, tenantId)];

    // Parse structured query tokens: severity:high, source:firewall, ip:10.0.0.1
    const tokens = query.match(/(\w+):(\S+)/g) || [];
    let freeText = query;

    // ── V71-AI-003: genuinely AI-assisted for natural language ──────────────
    // This route advertised AI search but ran only the token grammar above
    // plus one literal ILIKE: "Show failed authentication events from <ip>"
    // returned total 0 while "ip:<ip> source:sshd" found all eight — a silent
    // investigation blind spot, with the configured log_search model never
    // invoked. Now: token syntax stays the exact advanced mode; a token-less
    // multi-word query is translated by the tenant's log_search assignment
    // into a STRICT, Zod-validated intent (lib/nlSearchIntent.ts — the model
    // never writes SQL or field names; the server builds parameterized
    // conditions from allowlisted predicates). On model failure or no
    // assignment, the literal search still runs — labeled mode:
    // "literal_fallback", never silently presented as AI.
    let searchMode: "structured" | "ai" | "literal" | "literal_fallback" =
      tokens.length > 0 ? "structured" : "literal";
    let normalizedFilters: Record<string, unknown> | null = null;
    let aiInterpretation: string | null = null;
    let modelInvoked = false;
    // Set when the AI intent path executed (V73-AI-001) — carries the direct
    // result plus any zero-result relaxation fallback and its warnings.
    let aiOutcome: NlSearchOutcome | null = null;
    const looksNatural = tokens.length === 0 && query.trim().split(/\s+/).length >= 3;
    if (looksNatural) {
      try {
        const userId = (req as any).user?.claims?.sub || (req as any).user?.id;
        const resp = await aiModelProvider.chat(
          [
            { role: "system", content: NL_SEARCH_SYSTEM_PROMPT },
            { role: "user", content: `<UNTRUSTED_QUERY>\n${query}\n</UNTRUSTED_QUERY>` },
          ],
          { tenantId, userId, taskType: "log_search", maxTokens: 400, temperature: 0, reasoningEffort: "low" },
        );
        modelInvoked = true;
        const parsed = parseNlSearchIntent(resp?.content ?? "");
        if (parsed.intent) {
          const it = parsed.intent;
          // V73-AI-001: intent execution moved to nlSearchExecutor, which
          // carries facet provenance — the model's inferred source/category
          // guesses are applied to the direct query but, on a zero result,
          // relaxed one at a time and any rows they were hiding returned as a
          // MARKED fallback. Building all facets into one flat `conditions`
          // array here is what let category="authentication" silently erase
          // known evidence stored under transport category "ingested".
          aiOutcome = await executeNlIntentSearch(tenantId, it, maxResults || 100);
          searchMode = "ai";
          freeText = ""; // conditions came from the validated intent, not the raw sentence
          const { interpretation, ...filters } = it;
          normalizedFilters = filters;
          aiInterpretation = interpretation ?? null;
        } else {
          searchMode = "literal_fallback";
          siemLog.warn(`ai-log-search intent parse failed (${parsed.error}) — literal fallback`);
        }
      } catch (aiErr: any) {
        // No assignment / model down / budget cap — literal, and say so.
        searchMode = "literal_fallback";
        siemLog.warn(`ai-log-search model translation unavailable (${aiErr?.message ?? String(aiErr)}) — literal fallback`);
      }
    }
    
    for (const token of tokens) {
      // Split on the FIRST colon only: `ip:2001:db8::1` destructured to
      // ["ip","2001"] and silently searched for source_ip = "2001".
      const colon = token.indexOf(":");
      const field = token.slice(0, colon);
      const value = token.slice(colon + 1);
      freeText = freeText.replace(token, "").trim();
      
      switch (field.toLowerCase()) {
        case "severity":
        case "level":
          conditions.push(eq(securityLogs.level, (value.toLowerCase() === "critical" ? "error" : value.toLowerCase()) as any));
          break;
        case "source":
          conditions.push(ilike(securityLogs.source, `%${escapeLike(value)}%`));
          break;
        case "ip":
        case "src":
          conditions.push(eq(securityLogs.sourceIp, value));
          break;
        case "category":
        case "cat":
          conditions.push(ilike(securityLogs.category, `%${escapeLike(value)}%`));
          break;
        case "after": {
          // Guard the parse: `new Date("notadate").toISOString()` throws
          // RangeError, which the handler's catch turned into a 500 — one bad
          // token killed the entire search. Ignore an unparseable date token and
          // let the rest of the query run.
          const d = new Date(value);
          if (!isNaN(d.getTime())) conditions.push(sql`${securityLogs.timestamp} >= ${d.toISOString()}`);
          break;
        }
        case "before": {
          const d = new Date(value);
          if (!isNaN(d.getTime())) conditions.push(sql`${securityLogs.timestamp} <= ${d.toISOString()}`);
          break;
        }
      }
    }
    
    // Free text search across message, source, category
    if (freeText.trim()) {
      const searchTerm = "%" + escapeLike(freeText.trim()) + "%";
      conditions.push(
        sql`(${securityLogs.message} ILIKE ${searchTerm} OR ${securityLogs.source} ILIKE ${searchTerm} OR ${securityLogs.category} ILIKE ${searchTerm})`
      );
    }
    
    // AI mode already executed (with provenance-aware relaxation) in
    // executeNlIntentSearch; every other mode runs the flat condition set.
    let logs: any[];
    let totalCount: number;
    if (aiOutcome) {
      logs = aiOutcome.rows;
      totalCount = aiOutcome.total;
    } else {
      const whereClause = conditions.length > 1 ? and(...conditions) : conditions[0];
      logs = await db.select().from(securityLogs)
        .where(whereClause)
        .orderBy(desc(securityLogs.timestamp))
        .limit(maxResults || 100);
      const [countResult] = await db.select({ count: sql<number>`count(*)::int` })
        .from(db.select({ one: sql`1` }).from(securityLogs).where(whereClause).limit(LOG_COUNT_CAP).as("bounded_count"));
      totalCount = countResult?.count || logs.length;
    }

    const searchTimeMs = Date.now() - t0;
    
    // Derive suggested filters from result set
    const severityCounts: Record<string, number> = {};
    const sourceCounts: Record<string, number> = {};
    for (const log of logs.slice(0, 200)) {
      severityCounts[log.level] = (severityCounts[log.level] || 0) + 1;
      sourceCounts[log.source] = (sourceCounts[log.source] || 0) + 1;
    }
    
    const topSeverity = Object.entries(severityCounts).sort((a, b) => b[1] - a[1])[0];
    const topSource = Object.entries(sourceCounts).sort((a, b) => b[1] - a[1])[0];
    
    res.json({
      backend: storageBackend || "local",
      query,
      // How this search actually ran (V71-AI-003): "structured" = the exact
      // token grammar; "ai" = model-translated intent (see normalizedFilters);
      // "literal" = single-term substring; "literal_fallback" = natural
      // language attempted but the model was unavailable/unparseable, so a
      // literal substring ran instead — the caller must not read an empty
      // result in this mode as "AI found nothing".
      mode: searchMode,
      modelInvoked,
      ...(normalizedFilters ? { normalizedFilters } : {}),
      ...(aiInterpretation ? { interpretation: aiInterpretation } : {}),
      results: logs,
      total: totalCount,
      // V73-AI-001 outcome contract: `results`/`total` are ALWAYS the direct
      // interpreted query. When that query found nothing because of a
      // model-inferred facet, queryRewrite names the relaxed field(s) and
      // fallbackRows carries the evidence the facet was hiding — explicitly
      // marked, never merged into the direct result. `warnings` also
      // distinguishes a reviewed empty result from a raw model-shaped zero.
      ...(aiOutcome ? {
        directResultCount: aiOutcome.total,
        ...(aiOutcome.queryRewrite ? {
          queryRewrite: aiOutcome.queryRewrite,
          fallbackRows: aiOutcome.fallbackRows,
          fallbackCount: aiOutcome.queryRewrite.fallbackCount,
        } : {}),
        ...(aiOutcome.warnings.length ? { warnings: aiOutcome.warnings } : {}),
      } : {}),
      // This handler runs a plain SQL ILIKE/equality search — there is no model
      // call anywhere in it. It used to return the aggregates below under an
      // `aiAnalysis` key alongside a `relevanceScore` of literally
      // "0.9 if any rows came back, else 0.1", which is not a relevance score and
      // not AI: it is a restatement of whether the query matched. The aggregates
      // themselves are real (they are computed from the returned rows), so they
      // are kept — under a name that describes what they are.
      //
      // `aiAnalysis` is still emitted as a deprecated alias so existing callers
      // do not break, but without the invented score.
      resultSummary: {
        suggestedFilters: [
          ...(topSeverity ? [`level:${topSeverity[0]}`] : []),
          ...(topSource ? [`source:${topSource[0]}`] : []),
        ],
        threatIndicators: logs.filter((l: any) => l.level === "error").length > 0
          ? [`${logs.filter((l: any) => l.level === "error").length} error-level events found`]
          : [],
        searchTime: searchTimeMs,
        derivedFrom: "aggregates over the returned rows — no model was invoked",
      },
      aiAnalysis: {
        deprecated: "renamed to resultSummary; this endpoint performs no model inference",
        suggestedFilters: [
          ...(topSeverity ? [`level:${topSeverity[0]}`] : []),
          ...(topSource ? [`source:${topSource[0]}`] : []),
        ],
        searchTime: searchTimeMs,
      },
    });
  } catch (error: any) {
    siemLog.error(`Error in log search: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Search failed" });
  }
});

// ===== STORAGE BACKEND CONFIGURATION =====

router.get("/storage-backends", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const backends = [
      {
        id: 'local',
        name: 'Local PostgreSQL',
        type: 'database',
        status: 'active',
        aiSearchEnabled: true,
        description: 'Store logs in PostgreSQL with AI-powered full-text search'
      },
      {
        id: 's3',
        name: 'Amazon S3',
        type: 'cloud_bucket',
        status: 'available',
        aiSearchEnabled: true,
        description: 'Store logs in S3 buckets with AI-powered search using Athena/OpenSearch'
      },
      {
        id: 'gcs',
        name: 'Google Cloud Storage',
        type: 'cloud_bucket',
        status: 'available',
        aiSearchEnabled: true,
        description: 'Store logs in GCS buckets with AI-powered search using BigQuery'
      },
      {
        id: 'azure',
        name: 'Azure Blob Storage',
        type: 'cloud_bucket',
        status: 'available',
        aiSearchEnabled: true,
        description: 'Store logs in Azure Blob with AI-powered search using Azure Cognitive Search'
      },
      {
        id: 'minio',
        name: 'MinIO (Self-hosted S3)',
        type: 'cloud_bucket',
        status: 'available',
        aiSearchEnabled: true,
        description: 'Self-hosted S3-compatible storage with AI-powered search'
      }
    ];
    
    res.json(backends);
  } catch (error: any) {
    siemLog.error(`Error fetching storage backends: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to fetch backends" });
  }
});

// ===== AI TASK ASSIGNMENT ROUTES =====

// Get all available task types and their descriptions
router.get("/ai-task-types", isAuthenticated, async (req: Request, res: Response) => {
  try {
    const taskTypes = AI_TASK_TYPES.map((taskType: any) => ({
      id: taskType,
      name: formatTaskTypeName(taskType),
      description: getTaskTypeDescription(taskType),
      category: getTaskTypeCategory(taskType)
    }));
    
    res.json(taskTypes);
  } catch (error: any) {
    siemLog.error(`Error fetching AI task types: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to fetch task types" });
  }
});

// Get all AI task assignments for the tenant
router.get("/ai-task-assignments", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = configTenantId(req);
    const assignments = await aiModelProvider.getTaskAssignments(tenantId);
    res.json(assignments);
  } catch (error: any) {
    siemLog.error(`Error fetching AI task assignments: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to fetch task assignments" });
  }
});

// Create a new AI task assignment
router.post("/ai-task-assignments", isAuthenticated, requireAdmin, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = configTenantId(req);
    const userId = (req as any).user?.claims?.sub || (req as any).user?.id;

    const validatedData = insertAiTaskAssignmentSchema.parse({
      isEnabled: true,
      ...req.body,
      tenantId
    });

    // Tenant lock: refuse to bind a task to a model this tenant cannot see
    // (only its own models or platform-wide ones) — no cross-tenant binding.
    const visibleModels = await aiModelProvider.getAvailableModels(validatedData.tenantId as string);
    if (!visibleModels.some((m: any) => m.id === validatedData.modelId)) {
      return res.status(403).json({ error: "Model not available to this tenant" });
    }

    const assignment = await aiModelProvider.createTaskAssignment(validatedData as any);

    await auditLog(SecurityEvents.AI_CONFIG_CHANGE, {
      userId, tenantId,
      action: 'create_task_assignment',
      taskType: validatedData.taskType,
      modelId: validatedData.modelId
    });
    
    res.status(201).json(assignment);
  } catch (error: any) {
    siemLog.error(`Error creating AI task assignment: ${error?.message ?? String(error)}`, { stack: error?.stack });
    if (error.name === 'ZodError') {
      res.status(400).json({ error: "Invalid assignment data", details: error.errors });
    } else {
      res.status(500).json({ error: "Failed to create task assignment" });
    }
  }
});

// Update an AI task assignment
router.patch("/ai-task-assignments/:id", isAuthenticated, requireAdmin, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const { id } = req.params;
    const tenantId = configTenantId(req);
    const userId = (req as any).user?.claims?.sub || (req as any).user?.id;

    const updates = insertAiTaskAssignmentSchema.partial().omit({ tenantId: true } as any).parse(req.body);
    const assignment = await aiModelProvider.updateTaskAssignment(id, updates, tenantId);
    if (!assignment) {
      return res.status(404).json({ error: "Task assignment not found" });
    }

    await auditLog(SecurityEvents.AI_CONFIG_CHANGE, {
      userId, tenantId,
      action: 'update_task_assignment',
      assignmentId: id,
      updates: Object.keys(req.body)
    });
    
    res.json(assignment);
  } catch (error: any) {
    siemLog.error(`Error updating AI task assignment: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to update task assignment" });
  }
});

// Delete an AI task assignment
router.delete("/ai-task-assignments/:id", isAuthenticated, requireAdmin, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const { id } = req.params;
    const tenantId = configTenantId(req);
    const userId = (req as any).user?.claims?.sub || (req as any).user?.id;

    await aiModelProvider.deleteTaskAssignment(id, tenantId);

    await auditLog(SecurityEvents.AI_CONFIG_CHANGE, {
      userId, tenantId,
      action: 'delete_task_assignment',
      assignmentId: id
    });
    
    res.status(204).send();
  } catch (error: any) {
    siemLog.error(`Error deleting AI task assignment: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to delete task assignment" });
  }
});

// Test the model assigned to a specific AI task. Runs the real task→model
// routing (the tenant's assignment, or the fallback model) with a tiny prompt,
// so an admin can verify from the UI that the model/endpoint actually answers
// for that task — whether it's a cloud API, a local runtime, or a remote GPU VM.
router.post("/ai-task-assignments/:taskType/test", isAuthenticated, requireAdmin, enforceTenantIsolation, async (req: Request, res: Response) => {
  const startedAt = Date.now();
  try {
    const { taskType } = req.params;
    const tenantId = configTenantId(req);
    const userId = (req as any).user?.claims?.sub || (req as any).user?.id;

    if (!(AI_TASK_TYPES as readonly string[]).includes(taskType)) {
      return res.status(400).json({ success: false, message: `Unknown task type: ${taskType}` });
    }

    const result = await aiModelProvider.chat(
      [{ role: "user", content: "Connectivity test. Reply with the single word: OK." }],
      { tenantId: tenantId ?? undefined, taskType: taskType as any, userId, maxTokens: 16, temperature: 0 },
    );
    const latencyMs = Date.now() - startedAt;

    if (!result?.content) {
      return res.json({
        success: false,
        latencyMs,
        message: "No model answered for this task. Assign an enabled model, or check the endpoint / API key.",
      });
    }
    return res.json({
      success: true,
      latencyMs,
      modelUsed: result.modelUsed,
      message: `Responded in ${latencyMs} ms via ${result.modelUsed}`,
      sample: result.content.slice(0, 120),
    });
  } catch (error: any) {
    siemLog.error(`Error testing AI task assignment: ${error?.message ?? String(error)}`, { stack: error?.stack });
    return res.json({
      success: false,
      latencyMs: Date.now() - startedAt,
      message: `Test failed: ${error?.message ?? String(error)}`,
    });
  }
});

// Monthly AI token budget — current limit + usage for the tenant.
router.get("/ai-token-budget", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = configTenantId(req);
    res.json(await getBudgetStatus(tenantId));
  } catch (error: any) {
    siemLog.error(`Error fetching AI token budget: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to fetch token budget" });
  }
});

// Set the tenant's monthly AI token limit (0 = unlimited).
router.put("/ai-token-budget", isAuthenticated, requireAdmin, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = configTenantId(req);
    if (!tenantId) {
      return res.status(400).json({ error: "A token budget can only be set for a specific tenant." });
    }
    const limit = Math.max(0, Math.floor(Number(req.body?.monthlyTokenLimit)));
    if (!Number.isFinite(limit)) {
      return res.status(400).json({ error: "monthlyTokenLimit must be a non-negative number (0 = unlimited)." });
    }
    await setMonthlyBudget(tenantId, limit);
    const userId = (req as any).user?.claims?.sub || (req as any).user?.id;
    await auditLog(SecurityEvents.AI_CONFIG_CHANGE, {
      userId, tenantId, action: "set_token_budget", monthlyTokenLimit: limit,
    });
    res.json(await getBudgetStatus(tenantId));
  } catch (error: any) {
    siemLog.error(`Error setting AI token budget: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to set token budget" });
  }
});

// Get available AI models for assignment
router.get("/ai-models", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId;
    const models = await aiModelProvider.getAvailableModels(tenantId);
    // Mask stored API keys AND custom header values — never expose either to the
    // browser. This route masked apiKey only while /api/ai-models (routes.ts)
    // masked headers too; `headers` is where gateway/proxy tokens live, and this
    // GET is not admin-gated and includes platform-wide (tenantId IS NULL) rows.
    res.json((models as any[]).map(maskModel));
  } catch (error: any) {
    siemLog.error(`Error fetching AI models: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to fetch AI models" });
  }
});

// Test AI model connection
router.post("/ai-models/:id/test", isAuthenticated, requireAdmin, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const { id } = req.params;
    const tenantId = (req as any).tenantId;

    // Test THE MODEL IN THE URL. This used to call aiModelProvider.chat() with the
    // tenant's log_search assignment, so "test model X" reported whichever model
    // that assignment resolved to — a broken X tested green off a different row.
    const model = await storage.getAiModel(id);
    // A platform-global model (tenantId null) is readable by every tenant, but
    // TESTING it spends the platform's shared credentials/quota — superadmin
    // only, the same rule PATCH/DELETE on these rows already apply.
    const isSuperAdmin = (req as any).isSuperAdmin === true;
    if (!model || (model.tenantId == null ? !isSuperAdmin : model.tenantId !== tenantId)) {
      return res.status(404).json({ error: "Model not found" });
    }
    const testResult = await aiModelProvider.testModel(model);
    res.json({
      success: testResult.success,
      modelUsed: model.name,
      latency: testResult.latency,
      message: testResult.success ? 'Model responding correctly' : (testResult.error ?? 'No response from model'),
    });
  } catch (error: any) {
    siemLog.error(`Error testing AI model: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ 
      success: false, 
      error: "Failed to test AI model"
    });
  }
});

// Helper functions for task type metadata
function formatTaskTypeName(taskType: string): string {
  const names: Record<string, string> = {
    log_ingestion: 'Log Ingestion',
    log_search: 'Log Search & Query',
    threat_analysis_low: 'Threat Analysis (Low Priority)',
    threat_analysis_medium: 'Threat Analysis (Medium Priority)',
    threat_analysis_high: 'Threat Analysis (High Priority)',
    threat_analysis_critical: 'Threat Analysis (Critical Priority)',
    correlation_rule_generation: 'Correlation Rule Generation',
    rule_generation: 'Rule Generation',
    ioc_extraction: 'IOC Extraction',
    anomaly_detection: 'Anomaly Detection',
    compliance_checking: 'Compliance Checking',
    incident_response: 'Incident Response',
    vulnerability_assessment: 'Vulnerability Assessment',
    forensic_analysis: 'Forensic Analysis',
    parser_generation: 'Custom Parser Generation',
    dashboard_generation: 'Dashboard Generation'
  };
  return names[taskType] || taskType.replace(/_/g, ' ').replace(/\b\w/g, l => l.toUpperCase());
}

function getTaskTypeDescription(taskType: string): string {
  const descriptions: Record<string, string> = {
    log_ingestion: 'Parse and normalize incoming security logs from various sources',
    log_search: 'Natural language queries for searching security logs',
    threat_analysis_low: 'Analyze low-severity security events and threats',
    threat_analysis_medium: 'Analyze medium-severity security events requiring attention',
    threat_analysis_high: 'Analyze high-severity threats requiring urgent response',
    threat_analysis_critical: 'Analyze critical security incidents requiring immediate action',
    correlation_rule_generation: 'Generate correlation rules from natural language descriptions',
    rule_generation: 'Generate detection rules and patterns',
    ioc_extraction: 'Extract Indicators of Compromise from security data',
    anomaly_detection: 'Detect unusual patterns and anomalies in security logs',
    compliance_checking: 'Verify compliance with security frameworks and policies',
    incident_response: 'Assist with incident investigation and response actions',
    vulnerability_assessment: 'Analyze and assess security vulnerabilities',
    forensic_analysis: 'Detailed forensic analysis of security incidents',
    parser_generation: 'Generate custom log parsers with field extraction from sample log lines',
    dashboard_generation: 'Design a custom dashboard from a plain-English brief'
  };
  return descriptions[taskType] || 'AI-powered security analysis task';
}

function getTaskTypeCategory(taskType: string): string {
  if (taskType.startsWith('threat_analysis')) return 'Threat Detection';
  if (taskType.includes('rule') || taskType.includes('correlation')) return 'Rules & Automation';
  if (taskType.includes('log') || taskType.includes('ingestion')) return 'Log Processing';
  if (taskType.includes('compliance') || taskType.includes('vulnerability')) return 'Compliance & Assessment';
  if (taskType.includes('incident') || taskType.includes('forensic')) return 'Incident Response';
  return 'Analysis';
}

// ===== DATA FIELDS MANAGEMENT =====

const dataFieldSchema = z.object({
  fieldName: z.string().min(1).max(255),
  displayName: z.string().min(1).max(255),
  description: z.string().max(2000).optional(),
  category: z.enum(DATA_FIELD_CATEGORIES),
  dataType: z.enum(DATA_FIELD_DATA_TYPES),
  format: z.string().max(100).optional(),
  schemaStandard: z.enum(['ecs', 'cim', 'cef', 'leef', 'custom']).optional().default('custom'),
  ecsFieldPath: z.string().max(255).optional(),
  cimFieldName: z.string().max(255).optional(),
  isBuiltIn: z.boolean().optional().default(false),
  isEnabled: z.boolean().optional().default(true),
  detectedBy: z.enum(['manual', 'ai', 'import', 'system', 'discovered']).optional().default('manual'),
  detectedFromSource: z.string().max(255).optional(),
  sampleValues: z.array(z.unknown()).optional(),
  validationPattern: z.string().max(500).optional()
});

// Get all data fields
router.get("/data-fields", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId;
    const { category, dataType, schemaStandard, search } = req.query;
    
    // Build conditions — include both tenant-specific and global (null tenantId) fields
    let conditions: any[] = [or(eq(dataFields.tenantId, tenantId), isNull(dataFields.tenantId))];

    if (category) {
      conditions.push(eq(dataFields.category, category as any));
    }
    if (dataType) {
      conditions.push(eq(dataFields.dataType, dataType as any));
    }
    if (schemaStandard) {
      conditions.push(eq(dataFields.schemaStandard, schemaStandard as any));
    }

    const results = await db.select()
      .from(dataFields)
      .where(and(...conditions))
      .orderBy(dataFields.category, dataFields.fieldName)
      .limit(2000);

    res.json(results);
  } catch (error: any) {
    siemLog.error(`Error fetching data fields: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to fetch data fields" });
  }
});

// Registered BEFORE /data-fields/:id so "stats" is not read as a field id.
// The list caps at 2000 and the catalogue page folded its three tiles over it.
router.get("/data-fields/stats", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId;
    // Same scope as the list: tenant-specific fields plus the global catalogue.
    const [row] = await db
      .select({
        total: sql<number>`COUNT(*)::int`,
        builtIn: sql<number>`COUNT(*) FILTER (WHERE ${dataFields.isBuiltIn})::int`,
        aiDetected: sql<number>`COUNT(*) FILTER (WHERE ${dataFields.detectedBy} IN ('ai','discovered'))::int`,
      })
      .from(dataFields)
      .where(or(eq(dataFields.tenantId, tenantId), isNull(dataFields.tenantId)));
    // catalogTotal is what THIS BUILD ships, so the page can say "820 of 1,065
    // installed" instead of a bare count that looks complete at any number.
    // Without it the Data Fields page showed 82 for months and had no way to
    // know that was a quarter of the vocabulary.
    res.json({
      total: Number(row?.total) || 0,
      builtIn: Number(row?.builtIn) || 0,
      aiDetected: Number(row?.aiDetected) || 0,
      catalogTotal: BUILT_IN_DATA_FIELD_COUNT,
    });
  } catch (error: any) {
    siemLog.error(`Error fetching data field stats: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to fetch data field stats" });
  }
});

// Get data field by ID
router.get("/data-fields/:id", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const { id } = req.params;
    const tenantId = (req as any).tenantId;

    // Allow access to both tenant-specific and global (null tenantId) fields
    const [field] = await db.select()
      .from(dataFields)
      .where(and(
        eq(dataFields.id, id),
        or(eq(dataFields.tenantId, tenantId), isNull(dataFields.tenantId))
      ));

    if (!field) {
      return res.status(404).json({ error: "Data field not found" });
    }

    res.json(field);
  } catch (error: any) {
    siemLog.error(`Error fetching data field: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to fetch data field" });
  }
});

// Create new data field
router.post("/data-fields", isAuthenticated, requireContentDev, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantIdFromMiddleware = (req as any).tenantId;
    // safeParse — validation failures should return 400, not throw into the
    // catch (which logs at error level even though it's a client mistake).
    const parsed = dataFieldSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: "Validation error", details: parsed.error.errors });
    }
    const validatedData = parsed.data;
    
    // The caller's tenant must exist as a row. The old fallback for a missing
    // row was to insert the field with tenantId NULL — GLOBAL scope, visible to
    // every tenant — which is the wrong direction for a content_developer's
    // write. Refuse instead; only a superadmin in the platform view writes global.
    let tenantId: string | null = null;
    if (tenantIdFromMiddleware) {
      const [existingTenant] = await db.select().from(tenants).where(eq(tenants.id, tenantIdFromMiddleware)).limit(1);
      if (!existingTenant) {
        return res.status(400).json({ error: "Tenant context does not resolve to a tenant" });
      }
      tenantId = tenantIdFromMiddleware;
    } else if (!(req as any).isSuperAdmin) {
      return res.status(400).json({ error: "No tenant context" });
    }
    
    const [newField] = await db.insert(dataFields)
      .values({
        ...validatedData,
        tenantId,
        // Pass the array straight through: `sampleValues` is a jsonb column and
        // Drizzle serializes it. Pre-stringifying double-encoded it into a JSON
        // *string* ("[\"a\"]"), so the client's `Array.isArray` check failed on
        // edit and silently blanked the field. Matches the seed path.
        sampleValues: validatedData.sampleValues ?? null
      } as any)
      .returning();
    
    res.status(201).json(newField);
  } catch (error: any) {
    siemLog.error(`Error creating data field: ${error?.message ?? String(error)}`, { stack: error?.stack });
    if (error.name === 'ZodError') {
      return res.status(400).json({ error: "Validation error", details: error.errors });
    }
    res.status(500).json({ error: "Failed to create data field" });
  }
});

// Update data field
router.patch("/data-fields/:id", isAuthenticated, requireContentDev, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const { id } = req.params;
    const tenantId = (req as any).tenantId;
    const validatedData = dataFieldSchema.partial().parse(req.body);

    const [updated] = await db.update(dataFields)
      .set({
        ...validatedData,
        // jsonb column — hand Drizzle the raw array (see create handler above);
        // pre-stringifying double-encoded it and broke edit re-population.
        sampleValues: validatedData.sampleValues ?? undefined,
        updatedAt: new Date()
      } as any)
      .where(and(eq(dataFields.id, id), eq(dataFields.tenantId, tenantId)))
      .returning();

    if (!updated) {
      return res.status(404).json({ error: "Data field not found" });
    }

    res.json(updated);
  } catch (error: any) {
    siemLog.error(`Error updating data field: ${error?.message ?? String(error)}`, { stack: error?.stack });
    if (error.name === 'ZodError') {
      return res.status(400).json({ error: "Validation error", details: error.errors });
    }
    res.status(500).json({ error: "Failed to update data field" });
  }
});

// Delete data field
router.delete("/data-fields/:id", isAuthenticated, requireContentDev, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const { id } = req.params;
    const tenantId = (req as any).tenantId;

    // Scope lookup to caller's tenant — built-in fields (tenantId IS NULL) return 404 here,
    // preventing deletion of system-wide schema definitions.
    const [field] = await db.select().from(dataFields)
      .where(and(eq(dataFields.id, id), eq(dataFields.tenantId, tenantId)));

    if (!field) {
      return res.status(404).json({ error: "Data field not found" });
    }

    if (field.isBuiltIn) {
      return res.status(403).json({ error: "Cannot delete built-in data field" });
    }

    await db.delete(dataFields).where(and(eq(dataFields.id, id), eq(dataFields.tenantId, tenantId)));
    
    res.json({ success: true, message: "Data field deleted" });
  } catch (error: any) {
    siemLog.error(`Error deleting data field: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to delete data field" });
  }
});

// Get field categories summary
router.get("/data-fields/categories/summary", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId as string | null;
    const categories = await db.select({
      category: dataFields.category,
      count: sql<number>`count(*)::int`
    })
    .from(dataFields)
    // Own + global fields, like every other data-fields read; this one had no
    // tenant predicate and summed every tenant's custom fields.
    .where(tenantId ? or(eq(dataFields.tenantId, tenantId), isNull(dataFields.tenantId)) : ((req as any).isSuperAdmin ? sql`1=1` : isNull(dataFields.tenantId)))
    .groupBy(dataFields.category)
    .orderBy(dataFields.category);
    
    res.json(categories);
  } catch (error: any) {
    siemLog.error(`Error fetching field categories: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to fetch field categories" });
  }
});

// Seed the built-in data-field catalog (server/dataFieldCatalog.ts).
// Idempotent and additive: inserts only catalog fields not already present as
// built-ins, so an install seeded when the catalog was 82 fields picks up the
// rest on the next click instead of being frozen forever by an
// "already seeded" fast-path (which is exactly what the old check did).
router.post("/data-fields/seed", isAuthenticated, requireContentDev, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    // `req.session.user` is set nowhere — auth populates req.user, and
    // enforceTenantIsolation sets req.tenantId — so this was always null and every
    // seeded row landed in GLOBAL scope (tenantId NULL, visible to every tenant),
    // installable by a content_developer of any tenant. Seed into the caller's
    // tenant; only a superadmin in the platform-wide view seeds the global catalog.
    const tenantId: string | null = (req as any).tenantId ?? null;
    if (!tenantId && !(req as any).isSuperAdmin) {
      return res.status(400).json({ error: "No tenant context" });
    }

    // Existing built-in names visible to this tenant (its own + global scope).
    const existing = await db.select({ fieldName: dataFields.fieldName })
      .from(dataFields)
      .where(and(
        eq(dataFields.isBuiltIn, true),
        tenantId ? or(eq(dataFields.tenantId, tenantId), isNull(dataFields.tenantId)) : isNull(dataFields.tenantId)
      ));
    const existingNames = new Set(existing.map((f: { fieldName: string }) => f.fieldName));

    const missing = BUILT_IN_DATA_FIELDS.filter((f) => !existingNames.has(f.fieldName));
    if (missing.length === 0) {
      return res.json({
        success: true,
        message: `Data fields already up to date (${BUILT_IN_DATA_FIELDS.length} built-in fields)`,
        count: 0,
        total: BUILT_IN_DATA_FIELDS.length,
      });
    }

    // Insert in chunks — the full catalog is hundreds of rows and a single VALUES list
    // that size exceeds comfortable parameter counts on some pg setups.
    const CHUNK = 100;
    for (let i = 0; i < missing.length; i += CHUNK) {
      await db.insert(dataFields).values(
        missing.slice(i, i + CHUNK).map((field) => ({
          ...field,
          tenantId,
          isBuiltIn: true,
          detectedBy: "system",
          sampleValues: field.sampleValues ?? null,
        } as any))
      ).onConflictDoNothing();
    }

    res.json({
      success: true,
      message: `Seeded ${missing.length} data fields (${BUILT_IN_DATA_FIELDS.length} built-in fields total)`,
      count: missing.length,
      total: BUILT_IN_DATA_FIELDS.length,
    });
  } catch (error: any) {
    siemLog.error(`Error seeding data fields: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to seed data fields" });
  }
});

// Source-aware field discovery (v85 assessment, workstream 2): sample the
// tenant's recent normalized payloads and register non-catalog paths as
// tenant-local `discovered` fields — typed, sampled, provenance-tagged, and
// capped per tenant. Runs on demand; never on the ingest hot path.
router.post("/data-fields/discover", isAuthenticated, requireContentDev, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId ?? null;
    const sampleSize = Number((req.body as any)?.sampleSize) || undefined;
    const result = await discoverFieldsForTenant(tenantId, { sampleSize });
    res.json({
      success: true,
      message: result.discovered > 0
        ? `Discovered ${result.discovered} new fields from ${result.scanned} sampled logs`
        : `No new fields found in ${result.scanned} sampled logs (${result.skippedExisting} already catalogued)`,
      ...result,
    });
  } catch (error: any) {
    siemLog.error(`Error discovering data fields: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to discover data fields" });
  }
});

// ═══════════════════════════════════════════════════════════════════════════
// OPERATIONS DASHBOARD — Summary, System Health, Alert Trends, Realtime
// These endpoints power the /operations-dashboard page.
// ═══════════════════════════════════════════════════════════════════════════

router.get("/dashboard/summary", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId;
    const platformViewer = canViewPlatformTelemetry(req);
    const now = new Date();
    const today = new Date(now.getFullYear(), now.getMonth(), now.getDate());
    const weekAgo = new Date(now.getTime() - 7 * 24 * 60 * 60 * 1000);

    // Single conditional-aggregation for all alert counts (5 queries → 1)
    // `complianceReports` was a hardcoded 0 and `health.status` a hardcoded
    // "healthy". Both are now measured: a real row count, and a live DB probe.
    let dbHealthy = true;
    const [[alertAgg], [ruleCount], [srcCount], [connCount], [slaCount], [reportCount]] = await Promise.all([
      db.execute(sql`
        SELECT
          COUNT(*)::int                                                                   AS total,
          COUNT(*) FILTER (WHERE created_at >= ${today})::int                            AS today,
          COUNT(*) FILTER (WHERE created_at >= ${weekAgo})::int                          AS this_week,
          COUNT(*) FILTER (WHERE severity = 'critical' AND status = 'new')::int          AS critical,
          COUNT(*) FILTER (WHERE status IN ('new','acknowledged','investigating'))::int   AS open
        FROM alerts WHERE tenant_id = ${tenantId}
      `).then((r: any) => r.rows ?? [{}]),
      db.select({ n: count() }).from(correlationRules).where(eq(correlationRules.tenantId, tenantId)),
      db.select({ n: count() }).from(logIngestionSources).where(eq(logIngestionSources.tenantId, tenantId)),
      db.select({ n: count() }).from(integrationConnectors).where(eq(integrationConnectors.tenantId, tenantId)),
      db.select({ n: count() }).from(slaConfigurations).where(eq(slaConfigurations.tenantId, tenantId)),
      db.select({ n: count() }).from(complianceReports).where(eq(complianceReports.tenantId, tenantId))
        .catch(() => [{ n: 0 }] as any),
    ]);
    // Probe the database rather than assert health. If this throws the panel
    // says "degraded" instead of painting a healthy badge over an outage.
    try { await db.execute(sql`SELECT 1`); } catch { dbHealthy = false; }
    const alertTotal    = Number((alertAgg as any)?.total    || 0);
    const alertToday    = Number((alertAgg as any)?.today    || 0);
    const alertWeek     = Number((alertAgg as any)?.this_week || 0);
    const alertCritical = Number((alertAgg as any)?.critical  || 0);
    const alertOpen     = Number((alertAgg as any)?.open      || 0);

    const uptimeSec = Math.round(process.uptime());

    res.json({
      timestamp: now.toISOString(),
      // No trend field: a period-over-period delta was never computed (every card
      // hard-coded "+0%"), and the client only rendered up/down — so the indicator
      // was permanently dead. Dropped on both sides rather than shipping a fake 0%.
      cards: [
        { id: "total-alerts",    title: "Total Alerts",     value: alertTotal,                icon: "alert-triangle", color: "red"    },
        { id: "open-alerts",     title: "Open Alerts",      value: alertOpen,                 icon: "bell",           color: "orange" },
        { id: "alerts-today",    title: "Alerts Today",     value: alertToday,                icon: "activity",       color: "blue"   },
        { id: "log-sources",     title: "Log Sources",      value: Number(srcCount?.n  || 0), icon: "plug",           color: "purple" },
        { id: "rules-active",    title: "Active Rules",     value: Number(ruleCount?.n || 0), icon: "git-branch",     color: "indigo" },
        // Fleet-wide, not this process: read locally this card sat at 0 on any
        // clustered node (API workers never ingest) while the Events/sec panel
        // lower on the same page showed the true rate — the visible
        // contradiction that reads as "the dashboard is broken".
        // Fleet-wide EPS is platform scope: it is every tenant's ingest, not
        // this one's. The card is omitted for non-admins rather than zeroed —
        // an "Events/Sec 0" tile is a health claim nobody made (DEF-81-001).
        ...(platformViewer
          ? [{ id: "eps",             title: "Events/Sec",       value: liveEventsPerSecond(),     icon: "server",         color: "green"  }]
          : []),
      ],
      alerts: {
        total:    alertTotal,
        today:    alertToday,
        thisWeek: alertWeek,
        critical: alertCritical,
        open:     alertOpen,
      },
      infrastructure: {
        correlationRules:  Number(ruleCount?.n  || 0),
        logSources:        Number(srcCount?.n   || 0),
        integrations:      Number(connCount?.n  || 0),
        slaConfigs:        Number(slaCount?.n   || 0),
        // Was a hardcoded 0 sitting among four real counts, so it read as
        // "measured: zero" rather than "not counted". Count the real rows.
        complianceReports: Number(reportCount?.n || 0),
      },
      // `status` was the literal "healthy" — nothing was probed, so this panel
      // reported the platform healthy during a total database outage. The
      // sibling /api/health endpoint was already hardened to fail CLOSED
      // (invariant #675); this one had the exact defect that fix existed to
      // remove. It now derives from the same kind of live probe.
      //
      // B48 EXSIEM-B48-UI-006: this status is a DATABASE probe, nothing more —
      // `scope` says so explicitly, so no consumer may render it as an
      // "all systems" claim. The aggregate that has actually verified every
      // component is /api/siem/system-health's `status`.
      // dbReachable/status are a tenant-visible liveness answer; process uptime
      // is node scope and is omitted for non-admins (DEF-81-001).
      health: {
        status: dbHealthy ? "healthy" : "degraded",
        scope: "database",
        dbReachable: dbHealthy,
        ...(platformViewer ? { uptime: uptimeSec } : {}),
      },
      telemetryScope: telemetryScopeFor(req),
    });
  } catch (err: any) {
    siemLog.error(`dashboard/summary error: ${err?.message ?? String(err)}`, { stack: err?.stack });
    res.status(500).json({ message: "Failed to fetch dashboard summary" });
  }
});
// POST /api/sigma/import — import one or more Sigma rules from YAML
router.post("/sigma/import", isAuthenticated, requireContentDev, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = configTenantId(req);
    if (!tenantId) {
      return res.status(400).json({ error: "Tenant context required" });
    }
    const { yaml: yamlText } = req.body;
    if (!yamlText || typeof yamlText !== 'string') {
      return res.status(400).json({ error: "Request body must contain a 'yaml' string field" });
    }
    const result = await importSigmaRules(yamlText, tenantId, { actor: actorFromRequest(req) });
    res.json(result);
  } catch (error: any) {
    siemLog.error(`Error importing Sigma rules: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to import Sigma rules" });
  }
});

// POST /api/sigma/preview — parse and convert a Sigma rule without saving
router.post("/sigma/preview", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId || 'preview';
    const { yaml: yamlText } = req.body;
    if (!yamlText || typeof yamlText !== 'string') {
      return res.status(400).json({ error: "Request body must contain a 'yaml' string field" });
    }
    let sigmaRules;
    try {
      sigmaRules = parseMultipleSigmaYaml(yamlText);
    } catch (err: any) {
      return res.status(400).json({ error: `YAML parse error: ${err.message}` });
    }
    // Convert per-rule so one unsupported condition (parenthesized / resolves-to-nothing,
    // which sigmaImporter now throws on) surfaces as that rule's error instead of 500ing
    // the whole preview batch.
    const previews = sigmaRules.map((sigma) => {
      try {
        return { sigma, converted: convertSigmaToCorrelationRule(sigma, tenantId) };
      } catch (err: any) {
        return { sigma, error: err?.message ?? String(err) };
      }
    });
    res.json({ rules: previews });
  } catch (error: any) {
    siemLog.error(`Error previewing Sigma rules: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to preview Sigma rules" });
  }
});

// GET /api/sigma/rules — list all sigma-imported correlation rules
router.get("/sigma/rules", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = configTenantId(req);
    if (!tenantId) {
      return res.status(400).json({ error: "Tenant context required" });
    }
    const rules = await listSigmaImportedRules(tenantId);
    res.json({ rules });
  } catch (error: any) {
    siemLog.error(`Error listing Sigma rules: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to list Sigma rules" });
  }
});

// DELETE /api/sigma/rules/:id — delete a sigma-imported rule
router.delete("/sigma/rules/:id", isAuthenticated, requireContentDev, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = configTenantId(req);
    const userId = (req.user as any)?.id;
    if (!tenantId) {
      return res.status(400).json({ error: "Tenant context required" });
    }
    // Detach referencing alerts first (see correlation-rules delete) — the FK has
    // no ON DELETE, so a fired-once Sigma-derived rule would otherwise 500 on delete.
    await db.execute(sql`UPDATE alerts SET correlation_rule_id = NULL WHERE correlation_rule_id = ${req.params.id} AND tenant_id = ${tenantId}`);

    const [deleted] = await db.delete(correlationRules)
      .where(and(eq(correlationRules.id, req.params.id), eq(correlationRules.tenantId, tenantId)))
      .returning();
    if (!deleted) {
      return res.status(404).json({ error: "Rule not found" });
    }
    auditLog(SecurityEvents.CONFIG_CHANGE, { userId,
      action: 'sigma_rule_deleted',
      ruleId: req.params.id,
      tenantId,
    });
    await recordRuleVersion({ tenantId, ruleId: deleted.id, rule: deleted, previousRule: deleted, action: "deleted", actor: actorFromRequest(req) });
    res.status(204).send();
  } catch (error: any) {
    siemLog.error(`Error deleting Sigma rule: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to delete Sigma rule" });
  }
});

// ===== TASK 1: FALSE POSITIVE FEEDBACK + CORRELATION RULE STATS =====

// POST /api/siem/alerts/:id/feedback — mark alert as FP/TP
router.post("/alerts/:id/feedback", isAuthenticated, requireAnalyst, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId;
    const userId = (req.user as any)?.id;
    const { isFalsePositive, reason } = req.body;
    if (typeof isFalsePositive !== "boolean") {
      return res.status(400).json({ error: "isFalsePositive (boolean) is required" });
    }
    // Shared with /api/alerts/:id/feedback (server/alertFeedback.ts): status,
    // metadata.feedback, the rule's FP counter and the alert note move together.
    const r = await recordAlertFeedback({
      tenantId, alertId: req.params.id, isFalsePositive,
      reason: typeof reason === "string" ? reason : null,
      userId, userEmail: (req.user as any)?.email ?? (req.user as any)?.claims?.email ?? null,
    });
    if (!r.found) return res.status(404).json({ error: "Alert not found" });
    auditLog(SecurityEvents.ALERT_UPDATED, { userId, alertId: req.params.id, isFalsePositive, reason, tenantId });
    res.json({ success: true, status: r.status, isFalsePositive });
  } catch (err: any) {
    siemLog.error(`Alert feedback error: ${err?.message ?? String(err)}`, { stack: err?.stack });
    res.status(500).json({ error: "Failed to record feedback" });
  }
});

// GET /api/siem/correlation-rules/:id/stats — per-rule FP/TP stats
router.get("/correlation-rules/:id/stats", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId;
    // Shared with /api/correlation-rules/:id/stats (server/alertFeedback.ts).
    const stats = await correlationRuleStats(tenantId, req.params.id);
    if (!stats) return res.status(404).json({ error: "Rule not found" });
    res.json(stats);
  } catch (err: any) {
    siemLog.error(`Correlation rule stats error: ${err?.message ?? String(err)}`, { stack: err?.stack });
    res.status(500).json({ error: "Failed to fetch rule stats" });
  }
});

// POST /api/siem/correlation-rules/:id/suppress — suppress for N hours
router.post("/correlation-rules/:id/suppress", isAuthenticated, requireContentDev, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId;
    const userId = (req.user as any)?.id;
    const { hours, reason } = req.body;

    // Bound `hours`: the old check accepted any positive number. `hours = 1e16`
    // pushed `Date.now() + hours*3.6e6` past the JS Date max (8.64e15 ms) → an
    // Invalid Date whose .toISOString() throws (reproducible 500); a merely-large
    // value like 1e9 wrote a year-116000 suppressedUntil → the rule was suppressed
    // effectively forever (a silent detection blind spot the field exists to bound).
    // Cap at one year and reject NaN/Infinity.
    const MAX_SUPPRESS_HOURS = 24 * 365; // 8760h = 1 year
    if (typeof hours !== "number" || !Number.isFinite(hours) || hours <= 0 || hours > MAX_SUPPRESS_HOURS) {
      return res.status(400).json({ error: `hours must be a positive number ≤ ${MAX_SUPPRESS_HOURS}` });
    }
    if (!reason || typeof reason !== "string") {
      return res.status(400).json({ error: "reason (string) is required" });
    }

    const suppressedUntil = new Date(Date.now() + hours * 3_600_000);

    // Store suppressedUntil in ruleLogic jsonb field (non-destructive merge)
    const [updated] = await db.execute(sql`
      UPDATE correlation_rules
         SET rule_logic = COALESCE(rule_logic, '{}'::jsonb)
                       || ${JSON.stringify({ suppressedUntil: suppressedUntil.toISOString(), suppressReason: reason })}::jsonb,
             updated_at = NOW()
       WHERE id = ${req.params.id}
         AND tenant_id = ${tenantId}
      RETURNING id, name
    `).then((r: any) => r.rows ?? r).catch(() => [null]);

    if (!updated) return res.status(404).json({ error: "Rule not found" });

    auditLog(SecurityEvents.CONFIG_CHANGE, { userId,
      action: "correlation_rule_suppressed",
      ruleId: req.params.id,
      hours,
      suppressedUntil: suppressedUntil.toISOString(),
      reason,
      tenantId,
    });

    res.json({ success: true, suppressedUntil, hours, reason });
  } catch (err: any) {
    siemLog.error(`Correlation rule suppress error: ${err?.message ?? String(err)}`, { stack: err?.stack });
    res.status(500).json({ error: "Failed to suppress rule" });
  }
});

// GET /api/siem/correlation-rules/noisy — rules with >30% FP rate
router.get("/correlation-rules/noisy", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId;

    const rules = await db.select({
      id: correlationRules.id,
      name: correlationRules.name,
      triggerCount: correlationRules.triggerCount,
      falsePositiveCount: correlationRules.falsePositiveCount,
      lastTriggered: correlationRules.lastTriggered,
      isEnabled: correlationRules.isEnabled,
    }).from(correlationRules)
      .where(and(
        eq(correlationRules.tenantId, tenantId),
        sql`COALESCE(${correlationRules.triggerCount}, 0) > 0`,
        sql`CAST(COALESCE(${correlationRules.falsePositiveCount}, 0) AS FLOAT)
            / CAST(COALESCE(${correlationRules.triggerCount}, 1) AS FLOAT) > 0.30`,
      ))
      .orderBy(sql`CAST(COALESCE(${correlationRules.falsePositiveCount}, 0) AS FLOAT)
                    / CAST(COALESCE(${correlationRules.triggerCount}, 1) AS FLOAT) DESC`)
      .limit(200);

    const enriched = rules.map((r: (typeof rules)[number]) => ({
      ...r,
      fpRate: r.triggerCount ? (r.falsePositiveCount ?? 0) / r.triggerCount : 0,
    }));

    res.json({ noisyRules: enriched });
  } catch (err: any) {
    siemLog.error(`Noisy rules error: ${err?.message ?? String(err)}`, { stack: err?.stack });
    res.status(500).json({ error: "Failed to fetch noisy rules" });
  }
});

// ===== TASK 2: COMPLIANCE REPORT GENERATION =====

// POST /api/siem/compliance/report — generate a structured compliance report
router.post("/compliance/report", isAuthenticated, requireAnalyst, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId;
    const { framework, format } = req.body;

    const VALID_FRAMEWORKS = ["SOC2", "HIPAA", "PCI_DSS", "NIST_CSF", "ISO27001"];
    if (!framework || !VALID_FRAMEWORKS.includes(framework)) {
      return res.status(400).json({ error: `framework must be one of: ${VALID_FRAMEWORKS.join(", ")}` });
    }
    if (format && !["json", "csv"].includes(format)) {
      return res.status(400).json({ error: "format must be 'json' or 'csv'" });
    }

    // Scope strictly to the tenant enforceTenantIsolation resolved (req.tenantId).
    // Do NOT honor a body.tenantId override here: the isolation guard checks only
    // `req.query.tenantId || req.body.tenantId` (first truthy wins), so a regular
    // user who passes a matching ?tenantId=<own> alongside body.tenantId=<victim>
    // sails past the cross-tenant check while an override would scope the report to
    // the victim — a cross-tenant leak. A superadmin's tenant selection (header/
    // query/body) is already folded into req.tenantId upstream, so no override is
    // needed for the legitimate case either.
    const effectiveTenant = tenantId;

    // ── Gather evidence from DB ──────────────────────────────────────────────
    const now = new Date();
    const since7d  = new Date(now.getTime() - 7  * 86_400_000);
    const since30d = new Date(now.getTime() - 30 * 86_400_000);
    const since90d = new Date(now.getTime() - 90 * 86_400_000);

    // Log event counts
    const [logs7d]  = await db.select({ n: count() }).from(securityLogs).where(and(eq(securityLogs.tenantId, effectiveTenant), gte(securityLogs.createdAt, since7d)));
    const [logs30d] = await db.select({ n: count() }).from(securityLogs).where(and(eq(securityLogs.tenantId, effectiveTenant), gte(securityLogs.createdAt, since30d)));
    const [logs90d] = await db.select({ n: count() }).from(securityLogs).where(and(eq(securityLogs.tenantId, effectiveTenant), gte(securityLogs.createdAt, since90d)));

    // Alert counts by severity (30d)
    const alertsBySev = await db.select({ severity: alerts.severity, n: count() })
      .from(alerts)
      .where(and(eq(alerts.tenantId, effectiveTenant), gte(alerts.createdAt, since30d)))
      .groupBy(alerts.severity);
    const alertSevMap: Record<string, number> = {};
    for (const r of alertsBySev) alertSevMap[r.severity] = Number(r.n ?? 0);

    // Open offenses. Do NOT swallow a query error to 0 here: openOffenses===0
    // marks the incident-response controls (SOC2 CC9.1, NIST RS.AN, ISO A.16.1.2)
    // as PASS, so a masked DB error/timeout would emit a false-green attestation
    // on a tenant that may actually have many unremediated incidents — an errored
    // evidence source must be indistinguishable from neither a clean state. Let it
    // propagate to the handler's try/catch (→ 500 / no report) instead.
    const [openOffenses] = await db.execute(sql`
      SELECT COUNT(*) as n FROM offenses
       WHERE tenant_id = ${effectiveTenant}
         AND status IN ('open', 'investigating', 'escalated')
    `).then((r: any) => r.rows ?? r);

    // Correlation rules enabled/disabled — the rules the realtime pipeline
    // actually evaluates. This counted `detection_rules`, a table nothing
    // evaluates against logs (zeroTrustEngine and reportGenerator say so and
    // were fixed); every tenant is seeded with six enabled rows there, so a
    // brand-new tenant with zero correlation rules attested SOC2 CC7.2 / HIPAA
    // 164.312(c)(1) / NIST DE.CM as PASS. evaluateComplianceRun in this same
    // file already reads correlationRules.isEnabled; the two must agree.
    const drRows = await db.execute(sql`
      SELECT is_enabled, COUNT(*) as n FROM correlation_rules
       WHERE tenant_id = ${effectiveTenant}
       GROUP BY is_enabled
    `).then((r: any) => r.rows ?? []);
    let enabledRules = 0, disabledRules = 0;
    for (const row of drRows as any[]) {
      if (row.is_enabled) enabledRules += Number(row.n ?? 0);
      else disabledRules += Number(row.n ?? 0);
    }

    // Failed logins (30d)
    const [failedLogins] = await db.select({ n: count() }).from(securityLogs)
      .where(and(
        eq(securityLogs.tenantId, effectiveTenant),
        gte(securityLogs.createdAt, since30d),
        // Parenthesize the OR group. and() joins operands with bare " and " and no
        // per-operand parens, so an unwrapped `A OR B OR C` fragment parsed as
        // `(tenant AND time AND A) OR B OR C` (AND binds tighter than OR) — the
        // "authentication failure" / "bad password" branches escaped BOTH the
        // tenant filter and the 30-day window, pulling other tenants' and older
        // rows into this tenant's compliance attestation.
        sql`(${securityLogs.message} ILIKE '%failed%login%' OR ${securityLogs.message} ILIKE '%authentication failure%' OR ${securityLogs.message} ILIKE '%bad password%')`,
      ));

    // Correlation rules (log source count proxy)
    const [corrRuleCount] = await db.select({ n: count() }).from(correlationRules)
      .where(eq(correlationRules.tenantId, effectiveTenant));

    // Asset inventory — total assets vs. how many have checked in recently
    // (via the agent's /api/agents/inventory reports) for NIST CSF ID.AM.
    const [assetTotal] = await db.select({ n: count() }).from(networkAssets)
      .where(eq(networkAssets.tenantId, effectiveTenant));
    const [assetFresh] = await db.select({ n: count() }).from(networkAssets)
      .where(and(
        eq(networkAssets.tenantId, effectiveTenant),
        gte(networkAssets.lastSeen, since30d),
      ));

    const evidence = {
      logEvents7d:   Number(logs7d?.n  ?? 0),
      logEvents30d:  Number(logs30d?.n ?? 0),
      logEvents90d:  Number(logs90d?.n ?? 0),
      alertsBySeverity: alertSevMap,
      openOffenses:  Number((openOffenses as any)?.n ?? 0),
      enabledRules,
      disabledRules,
      failedLogins30d: Number(failedLogins?.n ?? 0),
      correlationRules: Number(corrRuleCount?.n ?? 0),
      assetTotal: Number(assetTotal?.n ?? 0),
      assetFresh30d: Number(assetFresh?.n ?? 0),
    };

    // ── Framework → controls mapping ─────────────────────────────────────────
    type ControlStatus = "pass" | "fail" | "partial";
    interface Control {
      controlId: string;
      controlName: string;
      status: ControlStatus;
      evidence: string;
      recommendation: string;
    }

    function hasLogs(): ControlStatus {
      return evidence.logEvents30d > 0 ? "pass" : "fail";
    }
    function hasRules(): ControlStatus {
      return enabledRules > 0 ? "pass" : "fail";
    }
    function hasMonitoring(): ControlStatus {
      // Full monitoring = logs flowing AND rules enabled → pass. Some-but-not-all
      // → partial. But a tenant with NEITHER logs nor rules has no monitoring at
      // all and must score "fail" (0), not "partial" (0.5) — otherwise an empty
      // tenant gets half credit on Security Continuous Monitoring (SOC2 CC7.1,
      // PCI 11.5, NIST DE.CM), over-reporting compliance.
      if (evidence.logEvents30d > 0 && enabledRules > 0) return "pass";
      if (evidence.logEvents30d === 0 && enabledRules === 0) return "fail";
      return "partial";
    }

    // Looks up the most recent agent-reported SCA (configuration assessment)
    // check whose title matches titlePattern. Returns null when no such
    // check has ever run for this tenant — callers should fall back to an
    // honest "not yet assessed" status rather than presenting a false pass.
    async function getScaCheckResult(titlePattern: string): Promise<"pass" | "fail" | null> {
      const [row] = await db.select({
        result: sql<string>`${securityLogs.rawPayload}->>'result'`,
      }).from(securityLogs)
        .where(and(
          eq(securityLogs.tenantId, effectiveTenant),
          // Both spellings: rows are stored folded now (compliance_sca), but rows
          // ingested before the writer folded still carry the agent's hyphen.
          inArray(securityLogs.category, ["compliance_sca", "compliance-sca"]),
          sql`${securityLogs.rawPayload}->>'title' ILIKE ${'%' + titlePattern + '%'}`,
        ))
        .orderBy(desc(securityLogs.createdAt))
        .limit(1);
      if (row?.result === "passed") return "pass";
      if (row?.result === "failed") return "fail";
      return null;
    }

    let controls: Control[] = [];

    if (framework === "SOC2") {
      controls = [
        {
          controlId: "CC6.1",
          controlName: "Logical and Physical Access Controls",
          // No access/auth logs at all ⇒ "fail", NOT "pass": a tenant with zero
          // ingested logs has 0 failed logins, which used to satisfy `< 100` and
          // attest full pass with no supporting evidence. Mirrors hasLogs().
          status: evidence.logEvents30d === 0 ? "fail" : evidence.failedLogins30d < 100 ? "pass" : "partial",
          evidence: `${evidence.failedLogins30d} failed login attempts in last 30 days. ${alertSevMap.critical ?? 0} critical alerts.`,
          recommendation: evidence.logEvents30d === 0 ? "No access/authentication logs ingested — access controls cannot be attested; begin log collection." : evidence.failedLogins30d >= 100 ? "Investigate high failed-login volume; consider account lockout policies." : "Continue monitoring access attempts.",
        },
        {
          controlId: "CC7.1",
          controlName: "System Operations Monitoring",
          status: hasMonitoring(),
          evidence: `${evidence.logEvents30d} log events in 30 days. ${enabledRules} detection rules enabled. ${evidence.openOffenses} open incidents.`,
          recommendation: enabledRules === 0 ? "Enable detection rules to monitor system operations." : "Maintain active monitoring with tuned detection rules.",
        },
        {
          controlId: "CC7.2",
          controlName: "Security Event Detection",
          status: hasRules(),
          evidence: `${enabledRules} active detection rules. ${evidence.correlationRules} correlation rules. Alerts: critical=${alertSevMap.critical ?? 0}, high=${alertSevMap.high ?? 0}.`,
          recommendation: disabledRules > enabledRules ? "Review and re-enable disabled detection rules." : "Keep detection coverage updated.",
        },
        {
          controlId: "CC9.1",
          controlName: "Risk Mitigation Activities",
          status: evidence.openOffenses === 0 ? "pass" : evidence.openOffenses < 5 ? "partial" : "fail",
          evidence: `${evidence.openOffenses} open security incidents requiring resolution.`,
          recommendation: evidence.openOffenses > 0 ? "Remediate open incidents and document response actions." : "Continue incident response processes.",
        },
      ];
    } else if (framework === "HIPAA") {
      // No shipped SCA policy currently checks TLS/transmission-security
      // configuration, so this normally stays "partial" with honest text —
      // it only flips to a real pass/fail once a check matching "TLS" or
      // "encrypt" has actually run for this tenant.
      const transmissionResult = (await getScaCheckResult("TLS")) ?? (await getScaCheckResult("encrypt"));
      controls = [
        {
          controlId: "§164.312(a)(1)",
          controlName: "Access Control",
          status: hasLogs(),
          evidence: `${evidence.logEvents30d} access events logged in 30 days. ${evidence.failedLogins30d} failed authentications.`,
          recommendation: evidence.failedLogins30d > 50 ? "Review access patterns; enforce MFA for all users." : "Maintain access logging and periodic review.",
        },
        {
          controlId: "§164.312(b)",
          controlName: "Audit Controls",
          // This measures only that audit logs are being COLLECTED (rows present
          // in the last 90d), NOT that retention spans 90 days / 6 years — so it
          // can't be a full "pass". Logs present → partial (collection active,
          // retention span unverified); none → fail. Over-claiming a retention
          // "pass" from a recency row-count is a false attestation.
          status: evidence.logEvents90d > 0 ? "partial" : "fail",
          evidence: `${evidence.logEvents90d} audit log entries present in the last 90 days (log collection active; retention span not verified by this check).`,
          recommendation: evidence.logEvents90d === 0 ? "Enable and configure audit logging immediately." : "Verify the retention policy enforces the required 6-year HIPAA log retention.",
        },
        {
          controlId: "§164.312(c)(1)",
          controlName: "Integrity Controls",
          status: hasRules(),
          evidence: `${enabledRules} integrity monitoring rules active. ${evidence.correlationRules} correlation rules.`,
          recommendation: enabledRules === 0 ? "Enable integrity monitoring detection rules." : "Periodically validate integrity monitoring coverage.",
        },
        {
          controlId: "§164.312(e)(1)",
          controlName: "Transmission Security",
          status: transmissionResult ?? "partial",
          evidence: transmissionResult
            ? `Endpoint configuration assessment ${transmissionResult === "pass" ? "confirmed" : "flagged a failure in"} TLS/transmission-security settings.`
            : "No endpoint configuration check for TLS/transmission security has run yet. Log transmission to ExSIEM itself uses TLS.",
          recommendation: transmissionResult === "fail"
            ? "Investigate and remediate the failed transmission-security check."
            : "Enable Configuration Assessment (SCA) scanning with a policy covering TLS/transmission security.",
        },
      ];
    } else if (framework === "PCI_DSS") {
      const auditLogProtectionResult = await getScaCheckResult("log directory");
      controls = [
        {
          controlId: "Req 10.2",
          controlName: "Audit Log Implementation",
          status: hasLogs(),
          evidence: `${evidence.logEvents30d} events logged (30d). Log sources active with SIEM ingestion.`,
          recommendation: evidence.logEvents30d === 0 ? "Configure log sources immediately." : "Ensure all in-scope systems send logs to SIEM.",
        },
        {
          controlId: "Req 10.5",
          controlName: "Secure Audit Logs",
          status: auditLogProtectionResult ?? "partial",
          evidence: auditLogProtectionResult
            ? `Endpoint configuration assessment ${auditLogProtectionResult === "pass" ? "confirmed" : "flagged a failure in"} log directory permissions, in addition to tenant-isolated storage in ExSIEM.`
            : "Log data stored with tenant isolation and access controls. No endpoint check on local log file permissions has run yet.",
          recommendation: auditLogProtectionResult === "fail"
            ? "Correct log directory permissions on the flagged host(s)."
            : "Enable Configuration Assessment (SCA) scanning to verify log file permissions on endpoints.",
        },
        {
          controlId: "Req 10.6",
          controlName: "Review Logs and Security Events",
          status: enabledRules > 0 ? "pass" : "fail",
          evidence: `${enabledRules} detection rules reviewing events continuously. ${alertSevMap.high ?? 0} high alerts in 30d.`,
          recommendation: enabledRules === 0 ? "Enable automated log review rules." : "Review all high/critical alerts within 24 hours.",
        },
        {
          controlId: "Req 11.5",
          controlName: "Change-Detection Mechanism",
          status: hasMonitoring(),
          evidence: `${evidence.correlationRules} correlation rules for change detection. ${evidence.openOffenses} open incidents.`,
          recommendation: "Implement file integrity monitoring and alert on unauthorized changes.",
        },
      ];
    } else if (framework === "NIST_CSF") {
      const assetStatus: ControlStatus =
        evidence.assetTotal === 0 ? "fail" :
        evidence.assetFresh30d >= evidence.assetTotal ? "pass" : "partial";
      controls = [
        {
          controlId: "ID.AM",
          controlName: "Asset Management (Identify)",
          status: assetStatus,
          evidence: evidence.assetTotal === 0
            ? `No assets in inventory. ${evidence.logEvents30d} log events captured in 30 days from unidentified sources.`
            : `${evidence.assetTotal} assets in inventory, ${evidence.assetFresh30d} reporting within the last 30 days.`,
          recommendation: evidence.assetTotal === 0
            ? "Enable asset inventory collection on agents, or add assets manually."
            : evidence.assetFresh30d < evidence.assetTotal
              ? "Investigate assets that haven't reported recently — they may be offline or missing agent coverage."
              : "Continue periodic asset inventory collection.",
        },
        {
          controlId: "PR.AC",
          controlName: "Access Control (Protect)",
          // No access/auth logs ⇒ "fail" (see CC6.1) — 0 failed logins from an
          // empty tenant must not satisfy `< 200` and attest a false pass.
          status: evidence.logEvents30d === 0 ? "fail" : evidence.failedLogins30d < 200 ? "pass" : "partial",
          evidence: `${evidence.failedLogins30d} failed authentications in 30 days. Access events logged.`,
          recommendation: evidence.logEvents30d === 0 ? "No access/authentication logs ingested — access controls cannot be attested; begin log collection." : "Enforce least-privilege and MFA; review failed login patterns.",
        },
        {
          controlId: "DE.CM",
          controlName: "Security Continuous Monitoring (Detect)",
          status: hasMonitoring(),
          evidence: `${enabledRules} active rules. ${evidence.correlationRules} correlation rules. ${evidence.logEvents30d} events (30d).`,
          recommendation: "Tune rules to reduce false-positive rate below 20%.",
        },
        {
          controlId: "RS.AN",
          controlName: "Incident Analysis (Respond)",
          status: evidence.openOffenses < 3 ? "pass" : "partial",
          evidence: `${evidence.openOffenses} open incidents. Alert-to-incident workflow active.`,
          recommendation: evidence.openOffenses >= 3 ? "Prioritize closure of open incidents." : "Document response runbooks for each incident type.",
        },
        {
          controlId: "RC.RP",
          controlName: "Recovery Planning (Recover)",
          status: "partial",
          evidence: "Incident lifecycle tracked in SIEM. Resolution workflows configured.",
          recommendation: "Formalize recovery playbooks; test disaster recovery procedures.",
        },
      ];
    } else { // ISO27001
      const logProtectionResult = await getScaCheckResult("log directory");
      controls = [
        {
          controlId: "A.12.4.1",
          controlName: "Event Logging",
          // Key status on the SAME 90-day window the evidence + recommendation cite
          // (was hasLogs(), a 30-day check — a tenant with logs 31–90d ago but none in
          // the last 30d rendered status="fail" beside evidence attesting "N events
          // logged in the last 90 days (event logging active)" and a retention-tweak
          // recommendation, a self-contradictory row). Return "partial" (not "pass")
          // for logs-present: this row measures only that events are COLLECTED, not
          // that retention spans the required period — matching the hardened HIPAA
          // §164.312(b) control, whose comment warns that a "pass" from a recency
          // row-count is a false attestation.
          status: evidence.logEvents90d > 0 ? "partial" : "fail",
          evidence: `${evidence.logEvents90d} events logged in the last 90 days (event logging active; retention span not verified by this check).`,
          recommendation: evidence.logEvents90d === 0 ? "Enable event logging immediately." : "Verify the retention policy enforces the required log-retention period.",
        },
        {
          controlId: "A.12.4.2",
          controlName: "Protection of Log Information",
          status: logProtectionResult ?? "partial",
          evidence: logProtectionResult
            ? `Endpoint configuration assessment ${logProtectionResult === "pass" ? "confirmed" : "flagged a failure in"} log directory permissions, in addition to tenant-isolated storage in ExSIEM.`
            : "Logs stored with tenant isolation, access controls enforced. No endpoint check on local log file permissions has run yet.",
          recommendation: logProtectionResult === "fail"
            ? "Correct log directory permissions on the flagged host(s)."
            : "Enable Configuration Assessment (SCA) scanning to verify log file permissions on endpoints.",
        },
        {
          controlId: "A.12.4.3",
          controlName: "Administrator and Operator Logs",
          status: hasLogs(),
          evidence: `${evidence.logEvents30d} events in 30d including administrative actions.`,
          recommendation: "Ensure privileged user sessions are fully audited.",
        },
        {
          controlId: "A.12.6.1",
          controlName: "Management of Technical Vulnerabilities",
          status: hasRules(),
          evidence: `${enabledRules} detection rules active. ${alertSevMap.critical ?? 0} critical alerts in 30d.`,
          recommendation: "Integrate vulnerability scanner outputs with SIEM for correlation.",
        },
        {
          controlId: "A.16.1.2",
          controlName: "Reporting Information Security Events",
          status: evidence.openOffenses < 5 ? "pass" : "partial",
          evidence: `${evidence.openOffenses} open incidents. Incident detection active.`,
          recommendation: "Define and test incident escalation procedures.",
        },
      ];
    }

    const passed   = controls.filter(c => c.status === "pass").length;
    const failed   = controls.filter(c => c.status === "fail").length;
    const partial  = controls.filter(c => c.status === "partial").length;
    const overallScore = controls.length > 0 ? Math.round((passed + partial * 0.5) / controls.length * 100) : 0;

    const report = {
      framework,
      generatedAt: now.toISOString(),
      tenantId: effectiveTenant,
      summary: {
        totalControls: controls.length,
        passed,
        failed,
        partial,
        overallScore,
      },
      evidence,
      controls,
    };

    if (format === "csv") {
      // Quote every cell and defang spreadsheet-formula injection (=, +, -, @,
      // tab, CR) by prefixing a tab — same helper contract the other CSV exports
      // use. These controls are server-generated today, but routing all cells
      // through this keeps the path safe if any tenant-supplied text is ever
      // folded into evidence/recommendation.
      const cell = (v: any) => {
        let s = String(v ?? "");
        if (/^[=+\-@\t\r]/.test(s)) s = "\t" + s;
        return `"${s.replace(/"/g, '""')}"`;
      };
      const header = "controlId,controlName,status,evidence,recommendation";
      const rows = controls.map(c =>
        [c.controlId, c.controlName, c.status, c.evidence, c.recommendation].map(cell).join(",")
      );
      res.setHeader("Content-Type", "text/csv");
      res.setHeader("Content-Disposition", `attachment; filename="${framework}_compliance_report.csv"`);
      return res.send([header, ...rows].join("\n"));
    }

    res.json(report);
  } catch (err: any) {
    siemLog.error(`Compliance report error: ${err?.message ?? String(err)}`, { stack: err?.stack });
    res.status(500).json({ error: "Failed to generate compliance report" });
  }
});

// GET /api/siem/compliance/coverage-matrix?framework=X[&format=csv]
// The control → detection-rule coverage matrix: for each framework control that
// expects threat detection, which of the tenant's ENABLED rules satisfy it (by
// ATT&CK technique/tactic), the coverage %, and the named gaps. This is the
// auditor-facing artifact the count-based report can't produce.
router.get("/compliance/coverage-matrix", isAuthenticated, requireAnalyst, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId;
    const framework = String(req.query.framework ?? "").toUpperCase();
    const format = String(req.query.format ?? "json").toLowerCase();
    const { frameworkHasCoverage, computeCoverageMatrix, coverageMatrixToCsv } = await import("../complianceCoverage");
    if (!frameworkHasCoverage(framework)) {
      return res.status(400).json({ error: "framework must be one of: SOC2, PCI_DSS, HIPAA, NIST_CSF, ISO27001" });
    }
    if (format !== "json" && format !== "csv") {
      return res.status(400).json({ error: "format must be 'json' or 'csv'" });
    }
    const matrix = await computeCoverageMatrix(framework, tenantId);
    if (format === "csv") {
      res.setHeader("Content-Type", "text/csv");
      res.setHeader("Content-Disposition", `attachment; filename="${framework}_coverage_matrix.csv"`);
      return res.send(coverageMatrixToCsv(matrix));
    }
    res.json(matrix);
  } catch (err: any) {
    siemLog.error(`Coverage matrix error: ${err?.message ?? String(err)}`, { stack: err?.stack });
    res.status(500).json({ error: "Failed to compute coverage matrix" });
  }
});

// ===== TASK 3: ALERT SUPPRESSION RULE ENGINE =====

import {
  getSuppressionRules, createSuppressionRule, deleteSuppressionRule, suggestSuppressionRule,
  suggestSuppressionRulesFromHistory, isSuppressionField, SUPPRESSION_ALERT_FIELDS } from "../suppressionEngine";
import { registerTuningRoutes } from "../tuningRoutes";
import { recordSuppressionOrigin } from "../suppressionOrigin";
registerTuningRoutes(router);   // POST /offenses/:id/tuning-proposals — server/tuningRoutes.ts

// GET /api/siem/suppression-rules — list rules
router.get("/suppression-rules", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId;
    const rules = await getSuppressionRules(tenantId);
    res.json({ rules });
  } catch (err: any) {
    siemLog.error(`List suppression rules error: ${err?.message ?? String(err)}`, { stack: err?.stack });
    res.status(500).json({ error: "Failed to fetch suppression rules" });
  }
});

// POST /api/siem/suppression-rules — create a rule
router.post("/suppression-rules", isAuthenticated, requireContentDev, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId;
    const userId = (req.user as any)?.id || "system";

    const { name, description, conditions, suppressDurationMinutes, reason, expiresAt } = req.body;
    if (!name || !Array.isArray(conditions) || conditions.length === 0) {
      return res.status(400).json({ error: "name and conditions[] are required" });
    }
    // Reject a degenerate empty-value match condition. `contains`/`startsWith`/
    // `regex` with an empty value matches EVERY alert, so a rule whose conditions
    // are all such would silently suppress the whole tenant's alerting. The engine
    // now fails such conditions closed, but reject at the door so the operator gets
    // a clear error instead of an inert rule.
    // endsWith belongs in this list too — it was the one string operator missing,
    // so an empty-valued endsWith passed the door and became an inert rule instead
    // of a clear error, which is exactly what this check exists to prevent.
    const emptyMatch = conditions.find((c: any) =>
      (c?.operator === "contains" || c?.operator === "startsWith" ||
       c?.operator === "endsWith" || c?.operator === "regex") &&
      (c?.value === undefined || c?.value === null || String(c.value).trim() === ""));
    if (emptyMatch) {
      return res.status(400).json({ error: `condition operator "${emptyMatch.operator}" requires a non-empty value (an empty value matches every alert)` });
    }
    // The rest of the degenerate set. These fail toward alerting in the engine
    // rather than blanket-suppressing, so they are safe — but they store a rule
    // that can NEVER fire, which an operator reads as "suppression configured"
    // while every alert it was meant to silence keeps arriving. An inert rule is
    // a worse outcome than an error, because nothing ever says so.
    //   in / notIn : the value is a comma list; empty after trimming => empty list
    //                => the engine's `l.length ? … : false` never matches.
    //   equals / notEquals : a null value is `cond.value == null => false`, so even
    //                the NEGATED form cannot match — deliberately, since comparing
    //                against null once inverted `notEquals` into blanket suppression.
    const inertList = conditions.find((c: any) =>
      (c?.operator === "in" || c?.operator === "notIn") &&
      String(c?.value ?? "").split(",").map((v: string) => v.trim()).filter(Boolean).length === 0);
    if (inertList) {
      return res.status(400).json({ error: `condition operator "${inertList.operator}" requires a non-empty comma-separated list (an empty list never matches, so the rule would never fire)` });
    }
    const inertEquals = conditions.find((c: any) =>
      (c?.operator === "equals" || c?.operator === "notEquals") && (c?.value === undefined || c?.value === null));
    if (inertEquals) {
      return res.status(400).json({ error: `condition operator "${inertEquals.operator}" requires a value (a null value never matches, so the rule would never fire)` });
    }
    // Reject a field the matcher is never handed. The rule-builder's field control
    // is free text, and a field outside the alert shape is worse than inert: with
    // `notExists` it is unconditionally true, so one condition silences the whole
    // tenant's alerting. The engine now fails such conditions closed, but say so at
    // the door rather than storing a rule that cannot do what its author intended.
    const unknownField = conditions.find((c: any) => !isSuppressionField(String(c?.field ?? "")));
    if (unknownField) {
      return res.status(400).json({
        error: `unknown suppression field "${unknownField.field}" — must be one of: ${SUPPRESSION_ALERT_FIELDS.join(", ")}`,
      });
    }

    const rule = await createSuppressionRule({
      name,
      description: description ?? "",
      tenantId,
      conditions,
      suppressDurationMinutes: suppressDurationMinutes ?? 0,
      reason: reason ?? "",
      createdBy: userId,
      isActive: true,
      expiresAt: expiresAt ? new Date(expiresAt) : undefined,
    });

    // Tuned from a case or an offense? Say so on the object itself — the rule's
    // description is prose, a timeline row is a record. Best-effort by design.
    await recordSuppressionOrigin({ tenantId, userId, rule, caseId: req.body.originCaseId, offenseId: req.body.originOffenseId });
    res.status(201).json(rule);
  } catch (err: any) {
    siemLog.error(`Create suppression rule error: ${err?.message ?? String(err)}`, { stack: err?.stack });
    res.status(500).json({ error: "Failed to create suppression rule" });
  }
});

// DELETE /api/siem/suppression-rules/:id — delete a rule
router.delete("/suppression-rules/:id", isAuthenticated, requireContentDev, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId;
    await deleteSuppressionRule(req.params.id, tenantId);
    res.status(204).send();
  } catch (err: any) {
    siemLog.error(`Delete suppression rule error: ${err?.message ?? String(err)}`, { stack: err?.stack });
    res.status(500).json({ error: "Failed to delete suppression rule" });
  }
});

// POST /api/siem/suppression-rules/suggest — suggest a suppression rule based on FP history
router.post("/suppression-rules/suggest", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId;
    const { alertId } = req.body ?? {};

    // With an alertId → suggest a rule for that one alert ({suggestion}).
    // Without one → the page-level "Suggest Rules" action: propose rules across
    // the tenant's whole FP history ({suggestions:[…]}). The client accepts both.
    if (alertId) {
      const suggestion = await suggestSuppressionRule(alertId, tenantId);
      return res.json({ suggestion });
    }

    const suggestions = await suggestSuppressionRulesFromHistory(tenantId);
    return res.json({ suggestions });
  } catch (err: any) {
    siemLog.error(`Suggest suppression rule error: ${err?.message ?? String(err)}`, { stack: err?.stack });
    res.status(500).json({ error: "Failed to suggest suppression rule" });
  }
});

// ===== TASK 4: DETECTION RULE TEST MATCHER =====

// POST /api/siem/detection-rules/test-match — test rule conditions against a log line
router.post("/detection-rules/test-match", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const { conditions, logLine } = req.body;

    if (!logLine || typeof logLine !== "string") {
      return res.status(400).json({ error: "logLine (string) is required" });
    }
    if (!Array.isArray(conditions)) {
      return res.status(400).json({ error: "conditions (array) is required" });
    }

    const matchedConditions: string[] = [];
    const conditionResults: { description: string; matched: boolean }[] = [];

    for (const cond of conditions) {
      // Conditions arrive as raw JSON from the rule builder — a null/array entry
      // or a non-string field/value (number, object) must not crash the tester.
      // Coerce to strings and treat a non-object entry as empty. Previously a
      // null condition (cond.field on null) or a numeric field (field.replace)
      // threw outside the inner try/catch and 500'd the endpoint.
      const c = (cond && typeof cond === "object") ? cond : {};
      const field  = c.field != null ? String(c.field) : "message";
      const op     = c.operator != null ? String(c.operator) : "contains";
      const value  = c.value != null ? String(c.value) : "";

      // For test-match, treat the logLine as the "message" field;
      // all other fields are resolved from logLine via simple key=value extraction
      let fieldValue = logLine;
      if (field !== "message") {
        // Escape the field name before interpolating into regex to prevent ReDoS
        const escapedField = field.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
        const kv = new RegExp(`(?:^|\\s)${escapedField}[=:]([^\\s"]+|"[^"]*")`, "i").exec(logLine);
        if (kv) fieldValue = kv[1].replace(/^"|"$/g, "");
        else fieldValue = ""; // field not found in log line
      }

      let matched = false;
      const desc = `${field} ${op} "${value}"`;

      try {
        switch (op) {
          case "contains":      matched = fieldValue.toLowerCase().includes(value.toLowerCase()); break;
          case "not_contains":  matched = !fieldValue.toLowerCase().includes(value.toLowerCase()); break;
          case "equals":        matched = fieldValue === value; break;
          case "not_equals":    matched = fieldValue !== value; break;
          case "starts_with":   matched = fieldValue.toLowerCase().startsWith(value.toLowerCase()); break;
          case "ends_with":     matched = fieldValue.toLowerCase().endsWith(value.toLowerCase()); break;
          case "regex":         matched = isSafeRegex(value) && new RegExp(value, "i").test(fieldValue); break;
          case "not_regex":     matched = isSafeRegex(value) && !new RegExp(value, "i").test(fieldValue); break;
          case "exists":        matched = fieldValue !== ""; break;
          case "not_exists":    matched = fieldValue === ""; break;
          default:              matched = fieldValue.toLowerCase().includes(value.toLowerCase());
        }
      } catch {
        matched = false;
      }

      conditionResults.push({ description: desc, matched });
      if (matched) matchedConditions.push(desc);
    }

    const allMatched = conditions.length > 0 && conditionResults.every(r => r.matched);
    const anyMatched = conditionResults.some(r => r.matched);

    const explanation = allMatched
      ? `All ${conditions.length} condition(s) matched — this log line WOULD trigger the rule.`
      : anyMatched
        ? `${matchedConditions.length} of ${conditions.length} condition(s) matched — rule requires ALL conditions (AND logic), so this would NOT trigger.`
        : `No conditions matched — this log line would NOT trigger the rule.`;

    res.json({
      matched: allMatched,
      matchedConditions,
      conditionResults,
      explanation,
    });
  } catch (err: any) {
    siemLog.error(`Detection rule test-match error: ${err?.message ?? String(err)}`, { stack: err?.stack });
    res.status(500).json({ error: "Failed to test rule match" });
  }
});

// ── Single-item reads (GET :id) ─────────────────────────────────────────────
// REST symmetry: these resources already supported PATCH/DELETE by id but had no
// single-item GET, so editing UIs had to pull the whole list and filter client-
// side (the same gap the log-sources detail view hit). Registered at the END of
// the router so literal sub-routes (/correlation-rules/stats, /noisy, …) match
// first and are never shadowed by :id. All are tenant-scoped; none expose secrets.

router.get("/correlation-rules/:id", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = requestTenantId(req);
    const isSuperAdmin = (req as any).isSuperAdmin;
    if (!isSuperAdmin && !tenantId) return res.status(400).json({ error: "Tenant context required" });
    const where = and(
      eq(correlationRules.id, req.params.id),
      workspacePredicate(correlationRules.tenantId, req),
    );
    const [rule] = await db.select().from(correlationRules).where(where);
    if (!rule) return res.status(404).json({ error: "Rule not found" });
    res.json(presentCorrelationRule(rule));
  } catch (error: any) {
    siemLog.error(`GET /correlation-rules/:id failed: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to fetch rule" });
  }
});

router.get("/sla-configs/:id", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = requestTenantId(req);
    const isSuperAdmin = (req as any).isSuperAdmin;
    if (!isSuperAdmin && !tenantId) return res.status(400).json({ error: "Tenant context required" });
    const where = and(
      eq(slaConfigurations.id, req.params.id),
      workspacePredicate(slaConfigurations.tenantId, req),
    );
    const [cfg] = await db.select().from(slaConfigurations).where(where);
    if (!cfg) return res.status(404).json({ error: "SLA config not found" });
    res.json(cfg);
  } catch (error: any) {
    siemLog.error(`GET /sla-configs/:id failed: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to fetch SLA config" });
  }
});

router.get("/suppression-rules/:id", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = requestTenantId(req);
    if (!tenantId) return res.status(400).json({ error: "Tenant context required" });
    const rule = (await getSuppressionRules(tenantId)).find((r) => r.id === req.params.id);
    if (!rule) return res.status(404).json({ error: "Suppression rule not found" });
    res.json(rule);
  } catch (error: any) {
    siemLog.error(`GET /suppression-rules/:id failed: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to fetch suppression rule" });
  }
});

router.get("/ai-task-assignments/:id", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = configTenantId(req);
    const assignment = (await aiModelProvider.getTaskAssignments(tenantId)).find((a) => a.id === req.params.id);
    if (!assignment) return res.status(404).json({ error: "Task assignment not found" });
    res.json(assignment);
  } catch (error: any) {
    siemLog.error(`GET /ai-task-assignments/:id failed: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to fetch task assignment" });
  }
});

// One-time, idempotent backfill: hash any legacy plaintext webhook tokens so a
// DB-read compromise can't surface live, replayable tokens for sources created
// before token hashing landed. The dual-read verifySourceToken keeps un-migrated
// rows working in the meantime; this closes them. Leader-gated (one worker) and
// safe to re-run — the `NOT LIKE 'sha256:%'` predicate skips already-hashed rows.
async function backfillWebhookTokenHashes(): Promise<void> {
  try {
    const rows = await db.select({ id: logIngestionSources.id, webhookToken: logIngestionSources.webhookToken })
      .from(logIngestionSources)
      .where(sql`webhook_token IS NOT NULL AND webhook_token NOT LIKE 'sha256:%'`)
      .limit(10000);
    for (const r of rows) {
      if (!r.webhookToken) continue;
      await db.update(logIngestionSources)
        .set({ webhookToken: hashSourceToken(r.webhookToken) })
        .where(eq(logIngestionSources.id, r.id));
    }
    if (rows.length) siemLog.info(`Backfilled ${rows.length} log-source webhook-token hash(es)`);
  } catch (e: any) {
    siemLog.warn(`Log-source token hash backfill skipped: ${e?.message ?? String(e)}`);
  }
}
if (workerId() <= 1) {
  // Defer briefly so it never contends with startup-critical work.
  setTimeout(() => { void backfillWebhookTokenHashes(); }, 15_000).unref?.();
}

export default router;
