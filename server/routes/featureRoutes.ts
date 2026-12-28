/**
 * ExSIEM Feature Routes v0.1.0
 * Routes for: SOAR Playbooks, UEBA Behavior Analytics, Dark Web Monitoring
 *
 * #StumpIndustriesLLC;)
 */

import { Router, Request, Response } from "express";
import { z } from "zod";
import { db } from "../db";
import { isAuthenticated } from "../auth";
import { requireContentDev, requireAdmin, requireAnalyst } from "../rbac";
import { redactPlatformTelemetry } from "../platformTelemetryScope";
import { enforceTenantIsolation, apiLimiter, aiSearchLimiter, exqlSearchLimiter, requestTenantId, auditLog } from "../security";
import { asyncHandler } from "../lib/asyncHandler";
import { exqlInFlightCap } from "../exqlInFlight";
import { createChildLogger } from "../logger";
const featureLog = createChildLogger("features");
import {
  soarPlaybooks, soarPlaybookSteps, soarPlaybookExecutions,
  uebaUserProfiles, uebaAnomalies, uebaRiskRules,
  credentialMonitoringDomains, credentialBreaches, alerts,
  partialForPatch,
} from "@shared/schema";
import { eq, and, or, isNull, desc, sql } from "drizzle-orm";
import { scanDomainNow } from "../darkWebMonitor";
import { storage } from "../storage";
import os from "os";
import { investigate, getAvailableActions } from "../agenticAI";
import { getStorageTierStats, runTieringCycle } from "../storageTieringEngine";
import { getRelatedOffensesForArtifact } from "../artifactLifecycle";
import { handleOllamaDiscovery } from "../ollamaDiscovery";
import { getPipelineStats } from "../realtimePipeline";
import { zeroResultConsistencyCheck } from "../searchConsistency";
import { batchLogWriter } from "../batchLogWriter";
import { PARSER_REGISTRY } from "../logParsers";
import { customParsers } from "@shared/schema";
import { testParser, getCustomParserStats, getTenantParserStats, refreshCustomParsers, isSafeRegex } from "../customParserEngine";
import { answerParserNotOwned, inheritedParserFor, inheritedParserRowsFor, ownParserMarks, presentInheritedParser } from "../inheritedParsers";
import { PARSER_CONTENT, clearOptOutsOfContent } from "../inheritedContent";
import { optOutHandlersFor } from "../inheritedOptOut";
import { generateCustomParser } from "../customParserGenerator";
import { getGateVerdicts } from "../gateVerdicts";
import { getGateStats } from "../logGate";
import { DETECTORS, BLADE_CONFIG } from "../uebaEngine";
import { runCausalityAnalysis, analyzeOffense } from "../causalityEngine";
import { executeExQL, EXQL_SYNTAX_HELP, structuredExQLPreflight } from "../exqlEngine"; import { queryStatesItsOwnWindow } from "../exqlTimeWindow"; import { fetchLogEvidence } from "../lib/logEvidence"; import { RESIDENT_COUNT_TTL_MS } from "../lib/residentTierCounts";
import { getSavedSearch, getRunHistory } from "../savedSearches";
import { aiTaskAssignments } from "@shared/schema";
import {
  aiTaskPolicies, aiInferenceEvents, aiFeedbackEvents,
  aiImprovementRecommendations,
} from "@shared/schema";
import { gte, lt, avg, count, lte } from "drizzle-orm";
import { DEFAULT_HOT_DAYS, DEFAULT_WARM_PERIOD_DAYS } from "@shared/tierDefaults";

/**
 * Page offset for the ExQL endpoints. It reached Postgres as whatever
 * Number(req.body.offset) produced: 1e12 forced an ordered scan of the whole
 * tenant before discarding the rows, "Infinity" became `OFFSET Infinity` (a raw
 * PG error echoed to the client), and "abc" (NaN) silently dropped the clause.
 * An integer within a bounded window, or a 400.
 */
const EXQL_MAX_OFFSET = 100_000;
function exqlOffset(v: unknown): number | null {
  if (v === undefined || v === null || v === "") return 0;
  const n = Number(v);
  if (!Number.isInteger(n) || n < 0 || n > EXQL_MAX_OFFSET) return null;
  return n;
}

const router = Router();

// Apply rate limiting to all feature routes
router.use(apiLimiter);

// NOTE: POST /api/ueba/analyze is registered canonically in routes.ts (with the
// stronger apiLimiter + requireAnalyst RBAC chain) and, because that mount is
// registered before this router (app.use('/api', featureRoutes)), it always
// wins. A second registration here was dead, shadowed code AND a weaker authz
// path (no requireAnalyst), so it has been removed to keep one authoritative,
// analyst-gated handler for the route.

// ===== DARK WEB MONITORING (manual scan trigger) =====

// requireAnalyst: this mutating endpoint writes credentialBreaches rows and drives
// outbound HIBP fan-out — every sibling credential-monitoring mutation is
// admin/analyst gated, but this one was bare isAuthenticated, so a viewer could
// trigger scans (and the breach-detection-suppression abuse below it).
router.post("/credential-monitoring/domains/:id/scan", isAuthenticated, requireAnalyst, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId;
    const domains = await storage.getCredentialMonitoringDomains(tenantId);
    if (!domains.some(d => d.id === req.params.id)) {
      return res.status(404).json({ error: "Domain not found" });
    }
    const result = await scanDomainNow(req.params.id, tenantId);
    res.json(result);
  } catch (error: any) {
    // Surface the manual-scan guards (breaker open / cooldown / unverified domain)
    // with actionable status codes rather than a generic 500.
    const code = error?.code;
    if (code === "DARKWEB_CIRCUIT_OPEN") return res.status(503).json({ error: error.message });
    if (code === "DARKWEB_SCAN_COOLDOWN") return res.status(429).json({ error: error.message });
    if (code === "DARKWEB_DOMAIN_UNVERIFIED") return res.status(403).json({ error: error.message });
    featureLog.error(`Route error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Internal server error" });
  }
});


router.get("/storage/tier-stats", isAuthenticated, enforceTenantIsolation, asyncHandler(async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId;
    if (!tenantId) return res.status(400).json({ error: "Tenant required" });
    const stats = await getStorageTierStats(tenantId, { maxAgeMs: RESIDENT_COUNT_TTL_MS }); // a screen reuses the count; it is a scan of the tenant's resident logs
    res.json({
      ...stats,
      tierPolicy: {
        // The out-of-the-box windows; a tenant's retention policy can set its own.
        hot: `${DEFAULT_HOT_DAYS} days — PostgreSQL, full indexes, fastest queries`,
        warm: `the next ${DEFAULT_WARM_PERIOD_DAYS} days — PostgreSQL`,
        cold: "after that, to 6 months — Compressed NDJSON in object storage (S3/GCS/MinIO/local)",
        frozen: "Unlimited — Max-compressed archive, cheapest storage class",
      },
    });
  } catch (error: any) {
    featureLog.error(`Route error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to fetch tier stats" });
  }
}));

// Admin-only: runTieringCycle() migrates log data across hot/warm/cold/frozen
// tiers for ALL tenants (it ignores the request tenant, so enforceTenantIsolation
// alone is no protection). A cron-driven maintenance job; a viewer must not be
// able to force an expensive cross-tenant migration (DoS + premature demotion).
router.post("/storage/tier-cycle", isAuthenticated, requireAdmin, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    await runTieringCycle();
    res.json({ message: "Tiering cycle completed" });
  } catch (error: any) {
    featureLog.error(`Route error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Tiering cycle failed" });
  }
});


// ===== ARTIFACT CROSS-CASE CORRELATION =====


router.get("/artifacts/cross-case/:value", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId;
    if (!tenantId) return res.status(400).json({ error: "Tenant required" });

    const results = await getRelatedOffensesForArtifact(req.params.value, tenantId);
    res.json({
      artifactValue: req.params.value,
      offenseCount: results.length,
      offenses: results,
    });
  } catch (error: any) {
    featureLog.error(`Route error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Cross-case lookup failed" });
  }
});


// ===== OLLAMA AUTO-DISCOVERY =====


// Admin-only: discovery registers AI-model config rows and repoints the
// default/highest-priority model GLOBALLY (non-tenant-scoped). Merely testing a
// model already requires requireAdmin (productionSiem.ts /ai-models/:id/test), so
// registering + re-prioritizing must too — otherwise any viewer could inject or
// redirect the AI model used for analysis system-wide.
router.post("/ai/ollama-discover", isAuthenticated, requireAdmin, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    // Scope discovery to the requesting tenant — models register under this
    // tenant, not platform-wide (which every tenant would then see + get
    // re-prioritized by). enforceTenantIsolation sets/validates req.tenantId.
    const result = await handleOllamaDiscovery((req as any).tenantId);
    res.json(result);
  } catch (error: any) {
    featureLog.error(`Route error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Ollama discovery failed" });
  }
});

// ===== LIVE DASHBOARD STATS (for WebSocket counters) =====


router.get("/dashboard/live-stats", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId;
    const pipeline = getPipelineStats();
    const ingestion = batchLogWriter.getStats();

    // Get live counts from DB
    const [alertCount] = await db.select({ count: sql<number>`count(*)::int` })
      .from(alerts).where(and(
        eq(alerts.tenantId, tenantId),
        eq(alerts.status, "new"),
      ));

    const [offenseCount] = await db.select({ count: sql<number>`count(*)::int` })
      .from(soarPlaybookExecutions).where(
        eq(soarPlaybookExecutions.tenantId, tenantId)
      );

    const mem = process.memoryUsage();

    // openAlerts is the only tenant-derived figure here; everything else is the
    // node's pipeline accumulator, its heap, and the host CPU count. Non-admins
    // keep their alert count and lose the rest (DEF-81-001).
    res.json(redactPlatformTelemetry(req, {
      eps: ingestion.eventsPerSecond || 0,
      totalLogsProcessed: pipeline.logsProcessed || 0,
      totalAlertsCreated: pipeline.alertsCreated || 0,
      totalOffensesCreated: pipeline.offensesCreated || 0,
      aiAnalysesRun: pipeline.aiAnalyzed || 0,
      correlationMatches: pipeline.correlationMatches || 0,
      openAlerts: alertCount?.count || 0,
      memoryUsedMB: Math.round(mem.heapUsed / 1024 / 1024),
      memoryTotalMB: Math.round(mem.heapTotal / 1024 / 1024),
      cpuCount: os.cpus().length,
      uptimeSeconds: Math.floor(process.uptime()),
    }, ["eps", "totalLogsProcessed", "totalAlertsCreated", "totalOffensesCreated",
        "aiAnalysesRun", "correlationMatches", "memoryUsedMB", "memoryTotalMB",
        "cpuCount", "uptimeSeconds"]));
  } catch (error: any) {
    featureLog.error(`Route error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to fetch live stats" });
  }
});


// ===== LOG PARSER REGISTRY =====


router.get("/parsers", isAuthenticated, async (req: Request, res: Response) => {
  try {
    res.json({
      totalParsers: PARSER_REGISTRY.length,
      parsers: PARSER_REGISTRY,
    });
  } catch (error: any) {
    featureLog.error(`Route error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to fetch parser registry" });
  }
});


// ===== CUSTOM PARSER EDITOR (QRadar DSM Editor equivalent) =====


// List custom parsers: the tenant's own rules PLUS the platform-global
// (NULL-tenant) rules that run against this tenant's stream anyway — showing
// a rule that already applies to you is transparency, not disclosure (the
// B47-P2-01 boundary is other TENANTS' rules, which stay invisible) — PLUS,
// where the tenant hierarchy's links let the tenant see them, the parsers it
// inherits from the tenants above (phase 2b: read-only, under this tenant's
// id, marked with the owner's name). The UI badges global and inherited rows
// and tenant users cannot edit them. Superadmins with no tenant selected see
// everything.
router.get("/custom-parsers", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId;
    const q = db.select().from(customParsers);
    const parsers = await (tenantId
      ? q.where(or(eq(customParsers.tenantId, tenantId), isNull(customParsers.tenantId)))
      : q)
      .orderBy(customParsers.priority)
      .limit(1000);
    if (!tenantId) return res.json(parsers);
    const marks = await ownParserMarks(tenantId, parsers);
    const own = parsers.map((p: typeof parsers[number]) => ({ ...p, inherited: false, ...(marks.get(p.id) ?? { inheritedBy: 0, optOutCount: 0 }) }));
    res.json([...own, ...(await inheritedParserRowsFor(tenantId))]);
  } catch (error: any) {
    featureLog.error(`Route error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to list custom parsers" });
  }
});

// Get custom parser stats (must be before /:id to avoid route shadowing).
// Tenant-scoped (B47-P2-01): a tenant caller gets only their own rule count
// plus the count of platform-global rules that legitimately apply to them —
// never process-wide compiled state or other tenants' override names. The
// tenant is resolved server-side by enforceTenantIsolation; a client-supplied
// tenant ID is never authority. Superadmins with no tenant context get the
// platform-wide diagnostics (loaded/overrides/refresh health), explicitly
// labelled as platform scope.
router.get("/custom-parsers/stats", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId: string | null = (req as any).tenantId ?? null;
    const isSuperAdmin = (req as any).isSuperAdmin;
    if (tenantId) {
      return res.json({ scope: "tenant", ...getTenantParserStats(tenantId) });
    }
    if (isSuperAdmin) {
      return res.json({ scope: "platform", ...getCustomParserStats() });
    }
    return res.status(400).json({ error: "Tenant context required" });
  } catch (error: any) {
    featureLog.error(`Route error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to get stats" });
  }
});

// Get a single custom parser
router.get("/custom-parsers/:id", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId;
    const [parser] = await db.select().from(customParsers).where(eq(customParsers.id, req.params.id));
    // Readable: your own tenant's rule, or a platform-global rule (it already
    // runs on your stream), or an inherited rule the links let you see
    // (phase 2b, read-only). Another tenant's rule stays a 404.
    if (!parser || (parser.tenantId !== null && parser.tenantId !== tenantId && !(req as any).isSuperAdmin)) {
      const hit = parser && tenantId ? await inheritedParserFor(tenantId, parser.id) : null;
      if (!hit) return res.status(404).json({ error: "Parser not found" });
      return res.json(presentInheritedParser(hit.item, tenantId, hit.ownerName));
    }
    res.json(parser);
  } catch (error: any) {
    featureLog.error(`Route error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to fetch parser" });
  }
});

// Create a new custom parser
/**
 * "Lines containing ACMEPAY" is how an analyst says which lines a parser is for.
 * The engine wants a regex, and the save route required one — so a parser that
 * tested fine on a plain substring could not be saved until its author wrote a
 * regular expression for the same thing. When only the substring is given, the
 * regex is that substring, escaped.
 */
function withDetectRegex(body: any, isPatch = false): any {
  if (!body || typeof body !== "object") return body;
  const rx = typeof body.detectRegex === "string" ? body.detectRegex.trim() : body.detectRegex;
  const has = typeof body.detectContains === "string" && body.detectContains.trim() !== "";
  if (rx === "" || rx === undefined || rx === null) {
    if (has) return { ...body, detectRegex: String(body.detectContains).trim().replace(/[.*+?^${}()|[\]\\]/g, "\\$&") };
    if (isPatch) { const { detectRegex: _drop, ...rest } = body; return rest; }
  }
  return body;
}
/** One readable line from a schema failure, so the form can say what to fix. */
function parserValidationMessage(issues: readonly { path: PropertyKey[]; message: string }[]): string {
  const first = issues[0];
  if (!first) return "Validation failed";
  const where = first.path.map(String).join(".");
  if (where === "detectRegex") return "Say which lines this parser is for: fill in \"Lines containing\" or a detection regex.";
  if (where === "fieldRules") return "Add at least one field to extract.";
  return `Validation failed — ${where || "request"}: ${first.message}`;
}

const customParserSchema = z.object({
  name: z.string().min(1).max(200),
  description: z.string().max(2000).optional(),
  isEnabled: z.boolean().default(true),
  priority: z.number().int().min(1).max(999).default(100),
  detectRegex: z.string().min(1),
  detectContains: z.string().optional(),
  fieldRules: z.array(z.object({
    field: z.string().min(1),
    regex: z.string().optional(),
    group: z.number().int().optional(),
    value: z.string().optional(),
    default: z.string().optional(),
    map: z.record(z.string(), z.string()).optional(),
    type: z.enum(["string", "number"]).optional(),
  })).min(1),
  defaultSource: z.string().optional(),
  defaultCategory: z.string().optional(),
  defaultLevel: z.enum(["error", "warn", "info", "debug"]).optional(),
  timestampField: z.string().optional(),
  timestampFormat: z.string().optional(),
  overridesBuiltIn: z.string().optional(),
  // B47-P2-02: deliberate global authoring. "global" stores tenant_id NULL —
  // the engine's intentional every-tenant bucket. Superadmin-only, and it
  // requires the explicit confirmGlobal acknowledgement below; a client-
  // supplied tenantId is never accepted as scope authority.
  scope: z.enum(["tenant", "global"]).optional(),
  confirmGlobal: z.boolean().optional(),
  // Policy propagation (phase 2b): in force for the tenants below this one,
  // and whether they may opt out. Meaningless on a global parser (it already
  // runs for every tenant) and dropped there.
  appliesToChildren: z.boolean().optional(),
  childMayDisable: z.boolean().optional(),
});

// A child's opt-out of an inherited parser, and the owner's view of who opted
// out (server/inheritedOptOut.ts, the contract every content type shares).
const parserOptOut = optOutHandlersFor({
  contentType: PARSER_CONTENT,
  idKey: "parserId",
  appliesFrom: "the parser engine's next refresh (within a minute)",
  ownRow: async (tenantId, id) => (await db.select().from(customParsers).where(and(eq(customParsers.id, id), eq(customParsers.tenantId, tenantId))).limit(1))[0] ?? null,
  inheritedFor: inheritedParserFor,
});

/**
 * A new custom parser's body, validated the way POST /custom-parsers stores it:
 * the schema, then every regex compiled and checked for catastrophic
 * backtracking. One function, because a content-pack import
 * (server/contentPack.ts) creates parsers too, and a parser that arrives in a
 * pack must pass exactly what one typed into the editor passes.
 */
export function validateNewCustomParser(body: any): { ok: false; status: number; body: Record<string, unknown> } | { ok: true; data: any } {
  const parsed = customParserSchema.safeParse(withDetectRegex(body));
  if (!parsed.success) return { ok: false, status: 400, body: { error: parserValidationMessage(parsed.error.issues), details: parsed.error.issues } };

  // Validate regex safety (ReDoS + compilation)
  if (!isSafeRegex(parsed.data.detectRegex)) {
    return { ok: false, status: 400, body: { error: "detectRegex rejected: potential ReDoS pattern or too complex" } };
  }
  try { new RegExp(parsed.data.detectRegex); } catch (e: any) {
    return { ok: false, status: 400, body: { error: `Invalid detect regex: ${e.message}` } };
  }
  for (const rule of parsed.data.fieldRules) {
    if (rule.regex) {
      if (!isSafeRegex(rule.regex)) {
        return { ok: false, status: 400, body: { error: `Field "${rule.field}" regex rejected: potential ReDoS pattern or too complex` } };
      }
      try { new RegExp(rule.regex); } catch (e: any) {
        return { ok: false, status: 400, body: { error: `Invalid regex for field "${rule.field}": ${e.message}` } };
      }
    }
  }
  return { ok: true, data: parsed.data };
}

router.post("/custom-parsers", isAuthenticated, requireContentDev, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId;
    const userId = (req.user as any)?.claims?.sub;
    const checked = validateNewCustomParser(req.body);
    if (!checked.ok) return res.status(checked.status).json(checked.body);
    const parsed = { data: checked.data };

    // B47-P2-02 — deliberate global scope. The runtime has always supported a
    // NULL-tenant parser that runs for EVERY tenant's stream, but no supported
    // control could author one, so it existed only via direct DB manipulation.
    // The gate here is three-fold and none of it comes from the client's
    // tenant fields: (1) superadmin only — enforceTenantIsolation derives
    // isSuperAdmin from the authenticated user, never from headers/body;
    // (2) an explicit confirmGlobal acknowledgement, so a generic "save"
    // client can't create one by accident; (3) the creation is audit-logged
    // with the actor. A non-superadmin asking for global scope is refused
    // loudly — not silently downgraded to their own tenant, which would store
    // a different rule than the one they reviewed.
    const { scope, confirmGlobal, ...parserData } = parsed.data as any;
    const wantsGlobal = scope === "global";
    if (wantsGlobal) {
      if (!(req as any).isSuperAdmin) {
        return res.status(403).json({ error: "Global parsers apply to every tenant's log stream — only a superadmin may create one" });
      }
      if (confirmGlobal !== true) {
        return res.status(400).json({ error: "Global scope requires confirmGlobal: true — this parser will run against EVERY tenant's logs" });
      }
    } else if (!tenantId) {
      // Superadmin with no tenant selected and no explicit global scope: refuse
      // rather than guess. NULL tenant_id IS global scope in this engine, so an
      // implicit NULL here would create a global parser without the
      // acknowledgement above.
      return res.status(400).json({ error: "Select a tenant, or set scope: \"global\" (with confirmGlobal) to create a platform-global parser" });
    }

    const [result] = await db.insert(customParsers).values({
      ...parserData,
      tenantId: wantsGlobal ? null : tenantId,
      createdBy: userId,
      appliesToChildren: !wantsGlobal && parserData.appliesToChildren === true,
      childMayDisable: !wantsGlobal && parserData.appliesToChildren === true && parserData.childMayDisable === true,
    } as any).returning();

    if (wantsGlobal) {
      auditLog("global_custom_parser_created", {
        userId, parserId: result.id, parserName: result.name, priority: result.priority,
      }, req);
    }

    // Hot-reload parsers
    await refreshCustomParsers();

    res.status(201).json(result);
  } catch (error: any) {
    featureLog.error(`Route error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to create parser" });
  }
});

// Update a custom parser
router.patch("/custom-parsers/:id", isAuthenticated, requireContentDev, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId;
    const [existing] = await db.select().from(customParsers).where(eq(customParsers.id, req.params.id)).limit(1);
    if (!existing) return res.status(404).json({ error: "Parser not found" });
    // A global (NULL-tenant) rule runs on every tenant's stream, so editing it
    // is a platform action: superadmin only, and audit-logged below. Tenant
    // rules keep the original owner-only check.
    const isGlobalRow = (existing as any).tenantId == null;
    if (isGlobalRow) {
      if (!(req as any).isSuperAdmin) {
        return res.status(403).json({ error: "This is a platform-global parser — only a superadmin may modify it" });
      }
    } else if ((existing as any).tenantId !== tenantId) {
      // An inherited parser the tenant may see is a 403 that says where to change it (phase 2b); anything else the 404 it always was.
      return answerParserNotOwned(res, tenantId, req.params.id);
    }
    const parsed = partialForPatch(customParserSchema).safeParse(withDetectRegex(req.body, true));
    if (!parsed.success) return res.status(400).json({ error: parserValidationMessage(parsed.error.issues), details: parsed.error.issues });

    // Validate regex safety AND compilability on update — exactly as create does.
    // isSafeRegex is a lexical shape/ReDoS check that does NOT compile the pattern,
    // so a syntactically-invalid-but-safe-shaped regex (e.g. "(unbalanced", "[a-")
    // passed it. POST also runs `new RegExp(...)` and 400s on a throw; PATCH did
    // not — so an uncompilable regex was stored with a 200 success response, and
    // compileParser then silently DROPS the parser at hot-reload (returns null on
    // the compile throw). The result: a content-dev's edit reports success while
    // killing the parser. Reject an uncompilable pattern here, matching create.
    if (parsed.data.detectRegex !== undefined) {
      if (!isSafeRegex(parsed.data.detectRegex)) {
        return res.status(400).json({ error: "detectRegex rejected: potential ReDoS pattern or too complex" });
      }
      try { new RegExp(parsed.data.detectRegex); } catch (e: any) {
        return res.status(400).json({ error: `Invalid detect regex: ${e.message}` });
      }
    }
    for (const rule of (parsed.data.fieldRules || [])) {
      if (rule.regex) {
        if (!isSafeRegex(rule.regex)) {
          return res.status(400).json({ error: `Field "${rule.field}" regex rejected: potential ReDoS pattern or too complex` });
        }
        try { new RegExp(rule.regex); } catch (e: any) {
          return res.status(400).json({ error: `Invalid regex for field "${rule.field}": ${e.message}` });
        }
      }
    }

    // scope/confirmGlobal are create-time controls, not columns — and scope is
    // deliberately NOT editable here: promoting an existing tenant rule to
    // global (or demoting one) silently changes whose logs it parses. Create a
    // new rule with the intended scope instead.
    const { scope: _scope, confirmGlobal: _confirm, ...updateData } = parsed.data as any;
    if (isGlobalRow) { delete updateData.appliesToChildren; delete updateData.childMayDisable; }   // a global parser already runs for every tenant
    else if (updateData.appliesToChildren === false) updateData.childMayDisable = false;          // the allowance means nothing without propagation
    const [result] = await db.update(customParsers)
      .set({ ...updateData, updatedAt: new Date() })
      .where(eq(customParsers.id, req.params.id))
      .returning();
    if (!result) return res.status(404).json({ error: "Parser not found" });

    if (isGlobalRow) {
      auditLog("global_custom_parser_updated", {
        userId: (req.user as any)?.claims?.sub, parserId: result.id, parserName: result.name,
        changes: Object.keys(updateData),
      }, req);
    }

    await refreshCustomParsers();
    res.json(result);
  } catch (error: any) {
    featureLog.error(`Error updating custom parser: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to update parser" });
  }
});

// Delete a custom parser
router.delete("/custom-parsers/:id", isAuthenticated, requireContentDev, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId;
    const [existing] = await db.select().from(customParsers).where(eq(customParsers.id, req.params.id)).limit(1);
    if (!existing) return res.status(404).json({ error: "Parser not found" });
    const isGlobalRow = (existing as any).tenantId == null;
    if (isGlobalRow) {
      if (!(req as any).isSuperAdmin) {
        return res.status(403).json({ error: "This is a platform-global parser — only a superadmin may delete it" });
      }
      // eq(tenantId) with a NULL never matches (SQL `= NULL`), so the old
      // tenant-scoped delete was a silent no-op for global rows that still
      // reported deleted:true. Match NULL explicitly.
      await db.delete(customParsers).where(and(eq(customParsers.id, req.params.id), isNull(customParsers.tenantId)));
      auditLog("global_custom_parser_deleted", {
        userId: (req.user as any)?.claims?.sub, parserId: req.params.id, parserName: (existing as any).name,
      }, req);
    } else {
      if ((existing as any).tenantId !== tenantId) {
        return answerParserNotOwned(res, tenantId, req.params.id);
      }
      await db.delete(customParsers).where(and(eq(customParsers.id, req.params.id), eq(customParsers.tenantId, tenantId)));
      await clearOptOutsOfContent(PARSER_CONTENT, req.params.id).catch(() => undefined); // the children's opt-outs go with it
    }
    await refreshCustomParsers();
    res.json({ deleted: true });
  } catch (error: any) {
    featureLog.error(`Route error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to delete parser" });
  }
});

// A child tenant's opt-out of an inherited parser (where the owner allows it),
// and the owner's view of which children opted out (phase 2b).
// `enforceTenantIsolation` is an async middleware that answers or calls next()
// itself; the lint rule cannot see that (same note as server/tuningRoutes.ts).
// eslint-disable-next-line @typescript-eslint/no-misused-promises
router.post("/custom-parsers/:id/opt-out", isAuthenticated, requireContentDev, enforceTenantIsolation, asyncHandler(async (req: Request, res: Response) => parserOptOut.optOut(req, res)));
// eslint-disable-next-line @typescript-eslint/no-misused-promises
router.delete("/custom-parsers/:id/opt-out", isAuthenticated, requireContentDev, enforceTenantIsolation, asyncHandler(async (req: Request, res: Response) => parserOptOut.optIn(req, res)));
// eslint-disable-next-line @typescript-eslint/no-misused-promises
router.get("/custom-parsers/:id/opt-outs", isAuthenticated, enforceTenantIsolation, asyncHandler(async (req: Request, res: Response) => parserOptOut.optOuts(req, res)));

// ── What the log gate did, by source ─────────────────────────────────────────
// "Where did this source's logs go?" — stored, kept because a detection rule
// matches, or dropped and for which reason, with the last few dropped lines of
// each. The samples are the tenant's own raw logs, so this is tenant-scoped for
// every role: nobody reads another tenant's lines here, a superadmin included.
// In a cluster each worker answers from its own slice (as parser health does).
router.get("/gate-verdicts", apiLimiter, isAuthenticated, requireAdmin, enforceTenantIsolation, (req: Request, res: Response) => {
  const tenantId = requestTenantId(req);
  if (!tenantId) return res.status(403).json({ error: "No tenant on this session" });
  const v = getGateVerdicts(tenantId, 200);
  const g = getGateStats() as any;
  res.json({
    ...v,
    // Settings the verdicts depend on, so the page can explain them truthfully.
    gate: { enabled: g.gateEnabled !== false, minScore: g.minScore, keepsRuleMatches: process.env.LOG_GATE_KEEP_RULE_MATCHES !== "off", reduction: g.reductionEnabled === true },
  });
});

// Live test a parser against sample log lines (does NOT save)
// requireContentDev: testParser compiles + runs the supplied regex SYNCHRONOUSLY
// in the request handler, so this is the same trust level as creating a parser —
// it must not be reachable by every authenticated user (a crafted regex could
// otherwise stall the event loop). isSafeRegex (see customParserEngine) rejects
// catastrophic patterns, and lines are length-capped below.
router.post("/custom-parsers/test", apiLimiter, isAuthenticated, requireContentDev, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const { config, sampleLines } = req.body;
    if (!config || !sampleLines || !Array.isArray(sampleLines)) {
      return res.status(400).json({ error: "Requires 'config' object and 'sampleLines' string array" });
    }
    if (sampleLines.length > 20) {
      return res.status(400).json({ error: "Maximum 20 sample lines per test" });
    }
    const sanitizedLines = sampleLines.map((l: any) => String(l).substring(0, 2000));
    const result = testParser(config, sanitizedLines);
    res.json(result);
  } catch (error: any) {
    featureLog.error(`Route error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Test failed" });
  }
});

// AI-generate a custom parser from sample log lines (Charlotte-AI-style).
// Does NOT save — returns a draft config plus measured validation (match
// coverage per sample line, per-field extraction counts) for the analyst to
// review, tweak, live-test and then save via POST /custom-parsers, which
// re-runs the full regex-safety validation on whatever is actually submitted.
// requireContentDev for the same reason as /test: the draft is compiled and
// executed synchronously against the samples in this request. aiSearchLimiter:
// this fans out to a configured AI model (token spend + latency), the same
// limiter class as the other AI generation endpoints.
const aiGenerateSchema = z.object({
  sampleLines: z.array(z.string().min(1).max(2000)).min(1).max(20),
  hint: z.string().max(1000).optional(),
  // Iterative refinement: pass the current editor draft and use `hint` as the
  // change request — the AI revises this parser instead of starting over.
  // Passthrough by design: the draft is only serialized into the prompt (size-
  // capped in the generator); whatever comes back is fully re-validated.
  currentParser: z.object({}).passthrough().optional(),
});

router.post("/custom-parsers/ai-generate", aiSearchLimiter, isAuthenticated, requireContentDev, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId;
    const userId = (req.user as any)?.claims?.sub;
    const parsed = aiGenerateSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: "Validation failed", details: parsed.error.issues });
    }
    const result = await generateCustomParser(parsed.data.sampleLines, {
      tenantId,
      userId,
      hint: parsed.data.hint,
      currentParser: parsed.data.currentParser,
    });
    // 200 for a validated draft AND for a draft that failed validation (the
    // analyst still gets the draft + errors to hand-fix); 502 only when the AI
    // produced nothing usable at all.
    if (!result.success && !result.parser) {
      return res.status(502).json({ error: result.error || "Parser generation failed" });
    }
    res.json(result);
  } catch (error: any) {
    featureLog.error(`Route error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Parser generation failed" });
  }
});



// ===== ANALYTICS ENGINE STATS =====


router.get("/blade/detectors", isAuthenticated, async (req: Request, res: Response) => {
  try {
    const detectors = DETECTORS.map(d => ({
      name: d.name,
      tactic: d.tactic,
    }));

    const tactics = [...new Set(DETECTORS.map(d => d.tactic))];

    res.json({
      totalDetectors: DETECTORS.length,
      tactics: tactics.length,
      config: {
        cycleIntervalSeconds: BLADE_CONFIG.CYCLE_INTERVAL_MS / 1000,
        baselineWindowDays: BLADE_CONFIG.BASELINE_WINDOW_DAYS,
        minEventsForBaseline: BLADE_CONFIG.MIN_EVENTS_FOR_BASELINE,
        anomalyZScoreThreshold: BLADE_CONFIG.ANOMALY_ZSCORE_THRESHOLD,
      },
      detectorsByTactic: tactics.map(t => ({
        tactic: t,
        detectors: detectors.filter(d => d.tactic === t).map(d => d.name),
      })),
      detectors,
    });
  } catch (error: any) {
    featureLog.error(`Route error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to fetch detector info" });
  }
});


// ===== CAUSALITY ENGINE — Attack Chain Analysis =====


// Trigger causality analysis for a tenant
router.post("/causality/analyze", apiLimiter, isAuthenticated, requireAnalyst, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = requestTenantId(req);
    if (!tenantId) return res.status(400).json({ error: "Tenant context required" });
    const result = await runCausalityAnalysis(tenantId);
    res.json(result);
  } catch (error: any) {
    featureLog.error(`Route error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Causality analysis failed" });
  }
});

// Analyze causality chain for a specific offense
router.post("/causality/offense/:offenseId", apiLimiter, isAuthenticated, requireAnalyst, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = requestTenantId(req);
    if (!tenantId) return res.status(400).json({ error: "Tenant context required" });
    const result = await analyzeOffense(req.params.offenseId, tenantId);
    res.json({
      chainId: result.chainId,
      rootCause: result.rootCause ? {
        type: result.rootCause.type,
        title: result.rootCause.title,
        timestamp: result.rootCause.timestamp,
        sourceIp: result.rootCause.sourceIp,
        mitreTactic: result.rootCause.mitreTactic,
        mitreTechnique: result.rootCause.mitreTechnique,
      } : null,
      timeline: result.timeline.map(e => ({
        id: e.id, type: e.type, title: e.title, timestamp: e.timestamp,
        severity: e.severity, sourceIp: e.sourceIp, destinationIp: e.destinationIp,
        mitreTactic: e.mitreTactic, mitreTechnique: e.mitreTechnique,
      })),
      attackZone: result.attackZone,
      killChainPhases: result.chain?.killChainPhases || [],
      confidence: result.chain?.confidence || 0,
    });
  } catch (error: any) {
    featureLog.error(`Route error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Offense analysis failed" });
  }
});


// ===== ExQL — ExSIEM Query Language =====


// Inject timeRange and limit body params into the ExQL query text if not already present
export function enrichExQLQuery(query: string, timeRange?: string, limit?: number): string {
  let q = query.trim();
  // Inject time range if not already in query.
  // v10 BUG-F: normalise common UI/curl variants — `last_7d`, `last 7d`,
  // `last-7d`, `7d`, `24h` all canonicalise to `Nx` (e.g. "7d") before
  // we wrap with "last ". Previously only `^\d+[hdmws]$` was accepted,
  // so the UI's `last_7d` was silently dropped → "no time range — defaulted
  // to hot/warm only" plan with no filter applied.
  const hasTimeExpr = queryStatesItsOwnWindow(q); // the parser's answer — a private regex here missed `last 24h` (exqlTimeWindow.ts)
  if (!hasTimeExpr && timeRange) {
    let canonical: string | undefined;
    const tr = String(timeRange).trim().toLowerCase();
    const direct = tr.match(/^(\d+)\s*([hdmsw])$/);                  // "7d", "24 h"
    const lastForm = tr.match(/^last[\s_-]+(\d+)\s*([hdmsw])$/);     // "last_7d", "last 7d", "last-7d"
    if (direct)        canonical = `${direct[1]}${direct[2]}`;
    else if (lastForm) canonical = `${lastForm[1]}${lastForm[2]}`;
    if (canonical) {
      const pipeIdx = q.indexOf("|");
      const timeToken = `last ${canonical}`;
      if (pipeIdx >= 0) {
        q = q.slice(0, pipeIdx).trimEnd() + " " + timeToken + " " + q.slice(pipeIdx);
      } else {
        q = q + " " + timeToken;
      }
    }
  }
  // Inject limit as head pipe if not already present
  const hasHead = /\|\s*(?:head|tail|limit)\s+\d+/i.test(q);
  if (!hasHead && limit && Number.isInteger(limit) && limit > 0 && limit <= 10000) {
    q = q.trimEnd() + " | head " + limit;
  }
  return q;
}


// exqlSearchLimiter, NOT aiSearchLimiter (B35 audit P2-01): this endpoint only
// ever runs executeExQL on an already-structured query — no model is invoked on
// any path through it — yet it shipped behind the 10-per-5-minute AI budget,
// so dashboards, saved searches and the ExQL Explorer exhausted "AI" quota
// while performing zero inference and analysts hit 429 after ~20 queries.
// The structured limiter (300/min) is the one sized — and documented in
// security.ts — for exactly this deterministic query traffic.
// In-flight concurrency for ExQL is bounded by exqlInFlightCap in the route
// chain (server/exqlInFlight.ts: EXQL_MAX_INFLIGHT_PER_USER / _PER_WORKER, the
// settings the reference documents). A second, private counter used to sit
// inside /exql/execute as well — 3 per user, 12 per worker read from an
// undocumented EXQL_MAX_INFLIGHT, and never disabled — so the documented knobs
// were partly inert on this route: raising the worker cap past 12 changed
// nothing, and `0` did not disable anything. One cap, one setting.
router.post("/exql/execute", exqlSearchLimiter, isAuthenticated, exqlInFlightCap, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    // tenantId is null for superadmins (cross-tenant) and a string for regular users
    const tenantId: string | null = (req as any).tenantId ?? null;
    const isSuperAdmin = (req as any).isSuperAdmin;
    if (!isSuperAdmin && !tenantId) return res.status(400).json({ error: "Tenant context required" });
    const { query, offset, timeRange, limit } = req.body;
    if (!query || typeof query !== "string") return res.status(400).json({ error: "Query required" });
    const enriched = enrichExQLQuery(query, timeRange, limit ? Number(limit) : undefined);
    // Fail fast on malformed structured queries — same contract as ai-search
    // (see structuredExQLPreflight). Runs on the ENRICHED query so injected
    // time/head pipes are covered too.
    const rejected = structuredExQLPreflight(enriched);
    if (rejected) return res.status(rejected.status).json(rejected.body);
    const pageOffset = exqlOffset(offset);
    if (pageOffset === null) return res.status(400).json({ error: `offset must be an integer between 0 and ${EXQL_MAX_OFFSET}` });
    // `boundedCount: true` (the Query screen sends it) lets the hot tier stop
    // counting at EXQL_CH_TOTAL_CAP and label the total "at least N"; an API
    // client that does not ask keeps the exact count.
    const result = await executeExQL(enriched, tenantId, pageOffset, { boundedHotCount: req.body?.boundedCount === true, completeTotal: req.body?.completeTotal === true, totalCursor: req.body?.totalCursor });
    await attachZeroResultConsistency(result, query, enriched, tenantId);
    res.json({ ...result, query: result.query || enriched });
  } catch (error: any) {
    featureLog.error(`ExQL execute error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Query execution failed" });
  }
});

// Ingest-to-search consistency for the structured ExQL surfaces (B50-UI-002).
// A structured query's semantics must not be silently widened, so the probe
// only ATTACHES warnings here (unlike AI Log Search, which serves the hot-store
// rows as a marked fallback): when the search tier answers 0 for a row query
// while the tenant's relational store contains events matching the query's
// high-value terms — or accepted rows are still queued for indexing — the UI
// renders the warning instead of presenting a clean "0 results" conclusion.
async function attachZeroResultConsistency(result: any, originalQuery: string, exqlQuery: string, tenantId: string | null): Promise<void> {
  try {
    if (!result?.success || result.totalCount !== 0 || result.aggregation || result.timechart || !tenantId) return;
    const probe = await zeroResultConsistencyCheck({ originalQuery, exqlQuery, tenantId });
    if (probe && probe.warnings.length > 0) {
      result.warnings = [...(result.warnings ?? []), ...probe.warnings];
    }
  } catch { /* the probe must never break the search response */ }
}

// The retained documents of one event, fetched when it is opened. An archive
// search does not read the payload columns unless the query asks for them, so
// Log Search asks here instead of saying nothing was retained
// (server/lib/logEvidence.ts). `at` is the event's own timestamp: it bounds the
// archive read. Tenant-scoped; reads only.
// `enforceTenantIsolation` answers or calls next() itself; the lint rule cannot
// see that (same note as logSourceOnboardingRoutes.ts).
// eslint-disable-next-line @typescript-eslint/no-misused-promises
router.get("/logs/evidence/:id", apiLimiter, isAuthenticated, requireAnalyst, enforceTenantIsolation, asyncHandler(async (req: Request, res: Response) => {
  try {
    const tenantId = requestTenantId(req);
    if (!tenantId) return res.status(400).json({ error: "Select a tenant to read an event's evidence." });
    const id = String(req.params.id ?? "");
    if (!id || id.length > 200) return res.json({ state: "not_found" });
    const atRaw = typeof req.query.at === "string" ? req.query.at : "";
    const at = atRaw ? new Date(atRaw) : null;
    if (at && !Number.isFinite(at.getTime())) return res.status(400).json({ error: "`at` must be the event's timestamp (ISO 8601)." });
    const answer = await fetchLogEvidence({ tenantId, id, at });
    return res.json(answer); // the state is the answer; "not_found" is one of four, not a transport error
  } catch (err: any) {
    featureLog.error("log evidence read failed", { error: err?.message ?? String(err) });
    return res.status(500).json({ error: "The event's evidence could not be read." });
  }
}));

// /api/logs/exql — UI alias for /api/exql/execute (same structured-only path,
// same structured limiter; see the P2-01 note above).
router.post("/logs/exql", exqlSearchLimiter, isAuthenticated, exqlInFlightCap, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId: string | null = (req as any).tenantId ?? null;
    const isSuperAdmin = (req as any).isSuperAdmin;
    if (!isSuperAdmin && !tenantId) return res.status(400).json({ error: "Tenant context required" });
    const { query, offset, timeRange, limit } = req.body;
    if (!query || typeof query !== "string") return res.status(400).json({ error: "Query required" });
    const enriched = enrichExQLQuery(query, timeRange, limit ? Number(limit) : undefined);
    // Same fail-fast preflight as /exql/execute — the alias must never drift.
    const rejected = structuredExQLPreflight(enriched);
    if (rejected) return res.status(rejected.status).json(rejected.body);
    const pageOffset = exqlOffset(offset);
    if (pageOffset === null) return res.status(400).json({ error: `offset must be an integer between 0 and ${EXQL_MAX_OFFSET}` });
    // `boundedCount: true` (the Query screen sends it) lets the hot tier stop
    // counting at EXQL_CH_TOTAL_CAP and label the total "at least N"; an API
    // client that does not ask keeps the exact count.
    const result = await executeExQL(enriched, tenantId, pageOffset, { boundedHotCount: req.body?.boundedCount === true, completeTotal: req.body?.completeTotal === true, totalCursor: req.body?.totalCursor });
    await attachZeroResultConsistency(result, query, enriched, tenantId);
    res.json({ ...result, query: result.query || enriched });
  } catch (error: any) {
    featureLog.error(`ExQL execute error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Query execution failed" });
  }
});

router.get("/exql/syntax", isAuthenticated, async (req: Request, res: Response) => {
  res.set("Cache-Control", "private, max-age=3600, stale-while-revalidate=86400");
  res.json(EXQL_SYNTAX_HELP);
});

// ===== Threat Intelligence Hub =====
// (CRUD endpoints live in server/routes.ts — see the /api/threat-intel/* block.
// They predated this router and were missed during the original migration; the
// previous duplicates here were dead code that bypassed tenant scoping.)

// ===== Saved Searches (Scheduled Queries) =====
// (CRUD endpoints live in server/routes.ts. /history endpoint kept here.)

router.get("/saved-searches/:id/history", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId;
    const existing = await getSavedSearch(req.params.id);
    if (!existing || existing.tenantId !== tenantId) {
      return res.status(404).json({ error: "Not found" });
    }
    res.json(getRunHistory(req.params.id));
  } catch (err: any) {
    featureLog.error(`Route error: ${err?.message ?? String(err)}`, { stack: err?.stack });
    res.status(500).json({ error: "Failed to get run history" });
  }
});
// Note: /api/ai-analyst/actions is served by routes.ts (getAvailableActions)

export default router;
