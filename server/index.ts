// FIRST import, deliberately: pins process.env.TZ = "UTC" before any module
// reads a clock. See server/bootTimezone.ts — a local process timezone makes
// JS Date parameters and bulk-ingest timestamps disagree by the UTC offset in
// the same column, which silently empties every ExQL query that carries an
// upper time bound.
import { REQUESTED_TZ, TZ_WAS_OVERRIDDEN } from "./bootTimezone";
// SECOND import, deliberately: opens the UDP syslog port before the rest of the
// process loads, so a restart does not refuse datagrams while it does. See
// server/syslogEarlyIntake.ts.
import "./syslogEarlyIntakeBoot";
import { drainEarlyIntake } from "./syslogEarlyIntake";
import { startContainmentLeaseSweep, stopContainmentLeaseSweep } from "./containmentDispatch";
import express, { type Request, Response, NextFunction } from "express";
import compression from "compression";
import { describeKeyExchange } from "./lib/postQuantumTls";
import { guardBodyDecoders } from "./lib/bodyDecoderGuard";
import { createChildLogger } from "./logger";
// Egress proxy for every raw fetch() in the process — wrapped once, before any
// module has a chance to call it. No proxy configured → fetch is untouched.
import { installGlobalFetchProxy, describeEgress } from "./lib/egressProxy";
import { resolveListenHost, describeListenHost } from "./lib/listenAddress";
installGlobalFetchProxy();
const startLog = createChildLogger("start");
if (TZ_WAS_OVERRIDDEN) {
  startLog.info(
    `Process timezone pinned to UTC (TZ=${REQUESTED_TZ} was set). Timestamps are stored and ` +
    `compared in UTC so range queries stay correct; the UI renders in the viewer's zone.`,
  );
}
import { startCluster, getNodeHealthFacts, workerId, reportWorkerStats, startRateSync, workerRole, shouldBindIngestListeners, plannedExitCode, announceListening, provideLocalListenersDown } from "./cluster";
import { registerRoutes, resolveIngestAuth } from "./routes";
// Static serving + log() come from staticServe, NOT ./vite: vite.ts imports the
// devDependencies vite/@vitejs/plugin-react/vite-plugin-compression2, and a
// static import here kept them top-level in dist/index.js, so the root
// Dockerfile's `npm ci --production` image died at boot with
// ERR_MODULE_NOT_FOUND. The dev server is loaded lazily below, in development only.
import { serveStatic, log } from "./staticServe";
import { requestContext, auditMiddleware, performanceMiddleware } from "./middleware/audit";
import { securityHeaders, requestId, sanitizeBody, preventPathTraversal, detectSQLInjection, deepRedact } from "./securityHardening";
import { PerformanceMonitor, initializePerformanceMonitoring, initSystemMetricsPersistence, stopSystemMetricsPersistence } from "./middleware/performance-monitoring";
import { errorLog } from "./logger";
import { wsManager } from "./websocket";
import { getSessionStore, getSession, isAuthenticated } from "./auth";
import passport from "passport";
import { setCycleWatchLogger } from "./cycleWatch";
import { startSyslogServer, releaseSyslogHold, closeSyslogIntake, closeSyslogIntakeNow, stopSyslogServerKeepingEverything, leaveSyslogPortGroup, getSyslogListenerState } from "./syslogServer";
import { HEC_PATH_PREFIXES, hecRawBody, hecAuthBeforeBody } from "./hecReceiver";
import { startBeatsReceiver, stopBeatsReceiver } from "./beatsReceiver";
import { startFileTailer, stopFileTailer } from "./fileTailer";
import { startCloudTrailPollers, stopCloudTrailPollers } from "./cloudTrailPoller";
import { startAzureCollectors, stopAzureCollectors } from "./azureEventHub";
import { batchLogWriter } from "./batchLogWriter";
import { aiResourceManager } from "./aiResourceManager";
import { startRealtimePipeline, ensureRulesLoaded, refreshRulesIfChanged, getNotificationsSuppressed, getPipelineStats, setRuleContentGate, refreshCorrelationRulesNow } from "./realtimePipeline";
import { seedOutOfBoxRules, shippedRuleContentSettled } from "./outOfBoxRules";
import { seedDefaultGateRules } from "./defaultGateRules";
import { seedOutOfBoxAgentDetectionRules } from "./outOfBoxAgentRules";
import { seedDefaultRoles } from "./seedDefaultRoles";
import { seedDefaultPolicies as seedRetentionAndStorageDefaults } from "./seedDefaultPolicies";
import { ensureNodeMetricsTable } from "./fleetMonitor";
import { ensureAttackChainsTable } from "./attackChainPredictor";
import { ensureMaintenanceTable, startMaintenanceMonitor } from "./maintenanceMonitor";
import { ensureApiKeyColumns } from "./apiKeyService";
import { ensureScimSchema } from "./scimRoutes";
import { ensurePasskeySchema } from "./passkeys";
import { seedOutOfBoxPlaybooks } from "./outOfBoxPlaybooks";
import { seedBuiltInDataFieldsOnStartup } from "./dataFieldSeeder";
import { startUebaEngine } from "./uebaEngine";
import { startDarkWebMonitor } from "./darkWebMonitor";
import { optimizeDatabase, optimizeBrinIndexes, startPartitionScheduler } from "./dbOptimize";
import { startStagingFlusher } from "./stagingFlusher";
import { startIngestQueueDrain } from "./ingestQueueDrain";
import { startCapacityMonitor, getCapacityState } from "./capacityMonitor";
import { startGrowthAdvisor, growthHourFrom } from "./growthAdvisor";
import { startCapacityHistory, ensureCapacityHistoryTable } from "./growthHistory";
import { startTableReclaim } from "./tableReclaim";
import { startGeoipAutoSync } from "./geoipAutoSync";
import { startLeaderElection, stopLeaderElection, onBecomeLeader, onLoseLeader, isClusterLeader } from "./leaderElection";
import { ensureRevocationTable, startRevocationRefresh } from "./aiAgentRevocation";
import { ensureAgentServiceTables, sweepExpiredInstances } from "./aiAgentService";
import { ensureDecisionTable } from "./aiAgentGateway";
import { sweepExpiredInstanceKeys } from "./aiAgentKeys";
import { sweepBehaviorWindows } from "./aiAgentBehavior";
import { startAuditSealer } from "./auditSeal";
import { startRollupRefresher } from "./rollupRefresher";
import { startDistinctRollupRefresher } from "./distinctRollupRefresher";
import { startRetentionEnforcement } from "./retentionEngine";
import { startDetectionDecayWatch, stopDetectionDecayWatch } from "./detectionDecay";
import { cleanupOrphanedExecutions, expireStalePendingApprovals } from "./soarEngine";
import { startSoarScheduler, stopSoarScheduler } from "./soarScheduler";
import { startCaseSlaSweeper, stopCaseSlaSweeper } from "./caseSlaSweeper";
import { startAlertStitching } from "./alertStitchingEngine";
import { startStorageTiering } from "./storageTieringEngine";
import { startUnknownSourceReattribution, stopUnknownSourceReattribution } from "./unknownSourceReattribution";
import { startArtifactLifecycle } from "./artifactLifecycle";
import { autoDiscoverLocalAi } from "./localAiDiscovery";
import { detectHardware } from "./hardwareDetector";
import { startCustomParserRefresh, tryCustomParsers, isBuiltInOverridden } from "./customParserEngine";
import { setCustomParserHook } from "./logParsers";
import { startCausalityEngine } from "./causalityEngine";
import { startThreatIntelHub } from "./threatIntelHub";
import { startAgentQueryPackScheduler } from "./agentQueryPacks";
import { startDetectionContentHub } from "./detectionContentHub";
import { registerDetectionContentRoutes } from "./detectionContentRoutes";
import { registerConfigGitBackupRoutes } from "./configGitBackupRoutes";
import { rowSecurityMode } from "./lib/rowSecurityContext";
import { startConfigGitBackupScheduler, stopConfigGitBackupScheduler } from "./configGitBackup";
import { db, warmupPool, withStartupDdlLock } from "./db";
import { ensureRuleVersionsTable } from "./ruleVersioning";
import { ensureContentPackTables } from "./contentPack";
import { storage } from "./storage";
import * as schema from "../shared/schema";
import { sql } from "drizzle-orm";
import { startSourceHealthMonitor, stopSourceHealthMonitor } from "./sourceHealthMonitor";
import { startDetectionValidation, stopDetectionValidation } from "./detectionValidation";
import { sweepAgentHealth } from "./agentHealth";
import { rolloutTick } from "./agentRollout";
import { alertOnExpiredActions } from "./expiredActionAlerts";
import { startSavedSearchScheduler } from "./savedSearches";
import { registerTicketWebhookRoute, startTicketSyncScheduler, stopTicketSyncScheduler } from "./ticketSync";
import { startAssetDiscovery } from "./assetDiscovery";
import { scheduleAssetRiskScoring } from "./assetRiskEngine";
import { registerCaseRoutes, ensureCaseTables } from "./caseRoutes";
import { registerReadinessRoutes } from "./readinessRoutes";
import { registerNetflowRoutes } from "./netflowRoutes";
import { startNetflowCollector } from "./netflowCollector";
import { initDeceptionEngine, mountHoneypotDispatcher } from "./deceptionEngine";
import { registerDeceptionRoutes } from "./deceptionRoutes";
import { registerAgentTripwireRoutes } from "./agentTripwireRoutes";
import { registerAgentInventoryRoutes } from "./agentInventoryRoutes";
import { registerContainmentImpactRoutes } from "./containmentImpactRoutes";
import { registerAttackReplayRoutes } from "./attackReplayRoutes";
import { registerAssuranceRoutes } from "./assuranceRoutes";
import { startIngestLedger, stopIngestLedger, flushIngestLedger, flushIngestRefusals } from "./ingestLedger";
import { startSourceClockWatch, stopSourceClockWatch, flushSourceClocks } from "./sourceClock";
import { startAlertSealer, stopAlertSealer } from "./alertSeal";
import { registerFederatedRoutes, startFederatedPingCycle } from "./federatedSearch";
import { startAttackChainAnalyzer } from "./attackChainPredictor";
import { registerThreatHuntingRoutes } from "./threatHuntingRoutes";
import { registerOffenseLogLinkRoutes } from "./offenseLogLinkRoutes";
import { registerUserNotificationRoutes, ensureUserNotificationsSchema } from "./userNotifications";
import { registerOsvMirrorRoutes } from "./osvMirrorRoutes";
import { ensureOsvMirrorSchema } from "./osvMirrorStore";
import { startVulnerabilityDataScheduler } from "./vulnerabilityDataScheduler";
import { registerBreachCalculatorRoutes } from "./breachCalculator";
import { registerHuntWorkbenchRoutes } from "./huntWorkbenchRoutes";
import { registerSOCGamificationRoutes } from "./socGamificationRoutes";
import { startCommunitySyncCycle } from "./communityThreatNetwork";
import { registerCommunityRoutes } from "./communityRoutes";
import { registerMitreCoverageRoutes } from "./mitreCoverageRoutes";
import { registerExecutiveRiskRoutes } from "./executiveRiskRoutes";
import { startSupplyChainMonitor } from "./supplyChainMonitor";
import { registerSupplyChainRoutes } from "./supplyChainRoutes";
import { startZeroTrustScheduler } from "./zeroTrustEngine";
import { registerZeroTrustRoutes } from "./zeroTrustRoutes";
import { registerNodeRegistryRoutes, startNodeHealthMonitor } from "./nodeRegistry";
import { initAILoadBalancer, registerAIPoolRoutes } from "./aiEndpointPool";
import { startHeartbeatCycle, getForwardBufferDropped } from "./ingestForwarder";
import { startFleetMonitor } from "./fleetMonitor";
import { registerFleetRoutes } from "./fleetRoutes";
import { registerExNormRoutes } from "./routes/exnorm";
import { registerSearchSuggestionRoutes } from "./routes/searchSuggestions";
import { registerTenantHierarchyRoutes } from "./routes/tenantHierarchy";
import { primeTenantHierarchy } from "./tenantHierarchy";
import { startCloudApiPoller, stopCloudApiPoller } from "./cloudApiPoller";
import { registerUpdateRoutes, initUpdateChecker } from "./updateService";
import { initWebPush } from "./webPushService";
import { describeApns } from "./apnsSender";
import { registerPushRoutes, initPushSchema } from "./pushRoutes";
import { registerSupportRoutes } from "./supportRoutes";
import { registerLicenseRoutes } from "./licenseRoutes";
import { licenseGate } from "./middleware/licenseGate";
import { retryPendingPings } from "./registrationPing";
import { seedDefaultPolicies } from "./aiTaskPolicies";
import { getHardwareProfile } from "./aiHarnessProfiler";
import { startBreachLikelihoodScheduler } from "./breachLikelihoodEngine";
import { initReportScheduler, stopReportScheduler } from "./reportScheduler";
import { initComplianceReportScheduler, stopComplianceReportScheduler } from "./complianceReportScheduler";
import { startEnrichmentWorker } from "./iocEnrichmentService";
import { setupTimescaleDB } from "./timescaledbSetup";
import { clickhouse } from "./clickhouseClient";
import { startEdrCollectors, stopEdrCollectors } from "./edrCollectors";
import { apiLimiter, enforceTenantIsolation } from "./security";
import { BRAND_HASHTAG, BRAND_PRODUCT, BRAND_VENDOR } from "@shared/brand";
import { REUSE_PORT } from "./lib/reusePort";

// ── Process-level error handlers ─────────────────────────────────────────────
// Catch async errors that escape all route try/catch blocks
process.on('unhandledRejection', (reason: any, promise: Promise<any>) => {
  const err = reason instanceof Error ? reason : new Error(String(reason));
  errorLog(err, { event: 'unhandledRejection', promise: String(promise) });
  // Do NOT exit — let the worker continue serving other requests
});

// Catch synchronous errors that escape all try/catch blocks.
// Some recoverable errors should NOT kill the worker — most notably
// syslog/Piscina worker boot failures (ERR_MODULE_NOT_FOUND on a missing
// loader, transient ECONNREFUSED on PG warm-up). Those leak out as
// uncaughtException in Node 22 from background promises. Exiting the
// whole worker creates a crash loop that prevents the rest of the API
// from coming up at all. Log and continue for those; only exit on truly
// unrecoverable errors.
const RECOVERABLE_PATTERNS = [
  /ERR_MODULE_NOT_FOUND/,           // worker loader missing — log, keep serving HTTP
  /Cannot find module.*syslogWorker/, // syslog worker resolution miss
  /piscina/i,                       // any Piscina internal that bubbled out
  /ECONNREFUSED.*5432/,             // PG hiccup during background refresh
  // Transient client/network socket faults must NEVER kill a worker. A reset
  // during a WS-upgrade auth window, a half-open agent/syslog socket, or a
  // load-balancer health-check RST would otherwise reach uncaughtException and
  // exit(1). Individual handlers already guard these (e.g. websocket upgrade),
  // this is the belt-and-suspenders backstop so no unguarded emitter is fatal.
  /\b(ECONNRESET|EPIPE|ECONNABORTED|ETIMEDOUT|ERR_STREAM)\b/,
];
process.on('uncaughtException', (err: Error) => {
  errorLog(err, { event: 'uncaughtException' });
  const msg = `${err?.message || ''} ${err?.stack || ''}`;
  if (RECOVERABLE_PATTERNS.some(p => p.test(msg))) {
    // Don't exit — HTTP API can keep serving even if a background subsystem
    // is degraded. Operator sees the error in the log and via /api/health.
    return;
  }
  // Best-effort: drain in-memory ingest batches to the durable spool BEFORE we
  // exit, so a fatal crash doesn't lose the un-flushed tail (it replays on the
  // next boot). Synchronous + fully guarded so it can't itself throw/hang the
  // crash path; a no-op when the spool is disabled.
  try {
    const spilled = batchLogWriter.spillPendingToSpoolSync();
    if (spilled > 0) errorLog(new Error(`crash-drain: spilled ${spilled} pending ingest events to the spool before exit`), { event: 'uncaughtException.spill' });
  } catch { /* never let the crash handler crash */ }
  // Give logger time to flush, then exit — cluster will restart the worker
  setTimeout(() => process.exit(1), 500);
});

// Timer for the leader-only agent-health sweep (see onBecomeLeader block).
// Module-scoped so stopSingletonEngines() can clear it when this node loses
// leadership — the sweep runs setInterval, not a self-contained engine module.
// Stop handle for the leader-only OSV mirror sync scheduler (onBecomeLeader block).
let stopVulnerabilityData: (() => void) | null = null;
let _agentSweepTimer: NodeJS.Timeout | null = null;
function stopAgentHealthSweep(): void {
  if (_agentSweepTimer) { clearInterval(_agentSweepTimer); _agentSweepTimer = null; }
}

// Timer for the leader-only SOAR approval-expiry sweep (onBecomeLeader block).
// Module-scoped for the same reason as the agent-health sweep: it is a bare
// setInterval, so stopSingletonEngines() needs a handle to clear it on demotion —
// otherwise it keeps firing on a node that has lost leadership (leaked timer +
// singleton-stop-contract violation).
let _approvalSweepTimer: NodeJS.Timeout | null = null;
function stopApprovalExpirySweep(): void {
  if (_approvalSweepTimer) { clearInterval(_approvalSweepTimer); _approvalSweepTimer = null; }
}

// Stop every cluster-singleton engine started in the onBecomeLeader block.
// Fired when this node LOSES leadership (see the onLoseLeader registration) so a
// demoted ex-leader stops writing to shared tenant tables — otherwise it and the
// newly-elected leader both run UEBA/retention/tiering/community-sync/etc.,
// duplicating writes and racing (the split-brain the leader gate exists to
// prevent). Engines are stopped in reverse order of startup. Each stop fn is
// optional-chained (?.()) as a safety net against name drift and wrapped so one
// failure never blocks the rest. Idempotent: every stop* is a no-op if already
// stopped, so a spurious loss→(re)gain flap is harmless.
// Handles for the staggered singleton starts scheduled by onBecomeLeader (up to ~108s
// out). If this node is demoted mid-stagger, stopSingletonEngines() must cancel the
// still-pending starts — otherwise they fire on the demoted node AFTER its onLoseLeader
// already ran, re-launching engines with no further stop event → persistent split-brain.
const _staggerTimers: ReturnType<typeof setTimeout>[] = [];

async function stopSingletonEngines(): Promise<void> {
  // Cancel any staggered starts still pending from onBecomeLeader before stopping the
  // engines already started, so a node demoted mid-stagger cannot re-launch them.
  for (const h of _staggerTimers.splice(0)) { try { clearTimeout(h); } catch { /* noop */ } }
  const mod = async (p: string): Promise<any> => { try { return await import(p); } catch { return {}; } };
  const [
    causality, threatIntel, savedSearch, detectionContent, ueba, darkWeb, retention,
    alertStitch, tiering, artifact, maintenance, assetDisc, assetRisk,
    attackChain, federated, community, supplyChain, zeroTrust, nodeReg,
    fleet, update, breach, enrichment, rollup, distinctRollup,
  ] = await Promise.all([
    mod("./causalityEngine"), mod("./threatIntelHub"), mod("./savedSearches"),
    mod("./detectionContentHub"),
    mod("./uebaEngine"), mod("./darkWebMonitor"), mod("./retentionEngine"),
    mod("./alertStitchingEngine"), mod("./storageTieringEngine"), mod("./artifactLifecycle"),
    mod("./maintenanceMonitor"), mod("./assetDiscovery"), mod("./assetRiskEngine"),
    mod("./attackChainPredictor"), mod("./federatedSearch"), mod("./communityThreatNetwork"),
    mod("./supplyChainMonitor"), mod("./zeroTrustEngine"), mod("./nodeRegistry"),
    mod("./fleetMonitor"), mod("./updateService"), mod("./breachLikelihoodEngine"),
    mod("./iocEnrichmentService"), mod("./rollupRefresher"), mod("./distinctRollupRefresher"),
  ]);

  const auditSeal = await mod("./auditSeal");
  const queryPacks = await mod("./agentQueryPacks");
  const stops: Array<[string, () => void]> = [
    // A demoted ex-leader must stop sealing, or it and the new leader both read
    // the same watermark and mint two checkpoints over overlapping ranges.
    ["auditSealer",          () => auditSeal.stopAuditSealer?.()],
    ["agentQueryPacks",      () => queryPacks.stopAgentQueryPackScheduler?.()],
    ["enrichmentWorker",     () => enrichment.stopEnrichmentWorker?.()],
    // system_metrics rows are INSERTed on a timer + on every PerformanceMonitor
    // alert with no per-run CAS, so a demoted ex-leader must stop persisting or it
    // and the new leader double-write metrics for the same interval (split brain).
    ["systemMetricsPersistence", () => stopSystemMetricsPersistence()],
    // Rollup refreshers UPSERT shared aggregate tables (log_rollup_hourly + HLL
    // sketches) with no per-run CAS, so a demoted ex-leader must stop them or it
    // and the new leader double-write the same aggregates. (The report scheduler
    // is intentionally NOT here: its per-firing DB CAS already collapses multi-node
    // firings to one, and the partition manager is idempotent CREATE IF NOT EXISTS.)
    ["distinctRollupRefresher", () => distinctRollup.stopDistinctRollupRefresher?.()],
    ["rollupRefresher",      () => rollup.stopRollupRefresher?.()],
    ["breachLikelihood",     () => breach.stopBreachLikelihoodScheduler?.()],
    ["updateChecker",        () => update.stopUpdateChecker?.()],
    ["fleetMonitor",         () => fleet.stopFleetMonitor?.()],
    ["nodeHealthMonitor",    () => nodeReg.stopNodeHealthMonitor?.()],
    ["zeroTrust",            () => zeroTrust.stopZeroTrustScheduler?.()],
    ["supplyChain",          () => supplyChain.stopSupplyChainMonitor?.()],
    ["communitySync",        () => community.stopCommunitySyncCycle?.()],
    ["federatedPing",        () => federated.stopFederatedPingCycle?.()],
    ["attackChain",          () => attackChain.stopAttackChainAnalyzer?.()],
    ["assetRisk",            () => assetRisk.stopAssetRiskScoring?.()],
    ["assetDiscovery",       () => assetDisc.stopAssetDiscovery?.()],
    ["agentHealthSweep",     () => stopAgentHealthSweep()],
    ["approvalExpirySweep",  () => stopApprovalExpirySweep()],
    ["soarScheduler",        () => stopSoarScheduler()],
    ["ticketSyncScheduler",  () => stopTicketSyncScheduler()],
    ["caseSlaSweeper",       () => stopCaseSlaSweeper()],
    ["maintenanceMonitor",   () => maintenance.stopMaintenanceMonitor?.()],
    ["artifactLifecycle",    () => artifact.stopArtifactLifecycle?.()],
    ["storageTiering",       () => tiering.stopStorageTiering?.()],
    // UPDATEs security_logs on a timer with no per-run CAS; a demoted ex-leader
    // sweeping beside the new leader is harmless for correctness (both guard on
    // source='unknown') but doubles the write load the slow pace exists to avoid.
    ["sourceReattribution",  () => stopUnknownSourceReattribution()],
    ["alertStitching",       () => alertStitch.stopAlertStitching?.()],
    ["retentionEnforcement", () => retention.stopRetentionEnforcement?.()],
    ["detectionDecayWatch",  () => stopDetectionDecayWatch()],
    ["darkWebMonitor",       () => darkWeb.stopDarkWebMonitor?.()],
    ["uebaEngine",           () => ueba.stopUebaEngine?.()],
    ["aiResourceManager",    () => aiResourceManager.stop()],
    ["savedSearchScheduler", () => savedSearch.stopSavedSearchScheduler?.()],
    ["cloudApiPoller",       () => stopCloudApiPoller()],
    ["cloudTrailPollers",    () => stopCloudTrailPollers()],
    ["azureCollectors",      () => stopAzureCollectors()],
    ["sourceHealthMonitor",  () => stopSourceHealthMonitor()],
    ["detectionValidation",  () => stopDetectionValidation()],
    ["threatIntelHub",       () => threatIntel.stopThreatIntelHub?.()],
    ["detectionContentHub",  () => detectionContent.stopDetectionContentHub?.()],
    ["configGitBackup",      () => stopConfigGitBackupScheduler()],
    ["causalityEngine",      () => causality.stopCausalityEngine?.()],
  ];
  for (const [name, stop] of stops) {
    try { stop(); } catch (e: any) {
      startLog.error(`[Leader] singleton stop failed (${name}): ${e?.message ?? String(e)}`);
    }
  }
}

/**
 * Main server startup — called once per worker process (or once in single-process mode).
 * The cluster manager (startCluster) decides how many times this runs.
 */
async function startServer(): Promise<void> {
  // A stop that arrives while this process is still starting. The full stop is
  // defined at the end of start-up, after the process has what it stops; until
  // then SIGTERM had no handler at all, so a worker that was still loading — or
  // waiting for its rule library, up to a minute on a follower — was killed
  // outright by any stop or restart (measured: "Worker 2 exited during primary
  // shutdown (SIGTERM)", 82 ms after the signal). What it has accepted by then
  // is held, and a held line is a journaled line: put the journal on disk,
  // spill anything already in the writer, and leave cleanly for the next start
  // to replay it.
  //
  // Not in the turn the signal arrives in, though: this process has been
  // loading without returning to the event loop, so lines SENT before the
  // signal are still in the socket's queue in the kernel, and an exit now
  // discards them unread (drainEarlyIntake has the measurement). The socket is
  // read until it is quiet, then everything accepted is put on disk.
  let stopWhileStartingStarted = false;
  const stopWhileStarting = (signal: NodeJS.Signals) => {
    if (stopWhileStartingStarted) return; // a second signal of the same stop
    stopWhileStartingStarted = true;
    log(`${signal} received while still starting — what was accepted is journaled for the next start`);
    void drainEarlyIntake().catch(() => {}).then(() => leaveSyslogPortGroup()).catch(() => {}).then(() => {
      try { stopSyslogServerKeepingEverything(); } catch (e: any) { log(`syslog stop while starting failed: ${e?.message ?? String(e)}`); }
      try { batchLogWriter.spillPendingToSpoolSync(); } catch { /* exiting */ }
      process.exit(0);
    });
  };
  // ONE listener per signal for the life of the process, pointing at whichever
  // stop is current. Swapping listeners instead (remove the start-up one, add
  // the full one) loses signals: removing the last listener closes Node's
  // signal handle, and a signal that had already been caught but not yet
  // dispatched — it arrived during the long synchronous stretch at the end of
  // start-up — is discarded with it. Measured: a worker signalled 8 s into its
  // start ignored all three SIGTERMs of a stop and kept running until the
  // primary gave up on it 35 s later.
  let onStopSignal: (signal: NodeJS.Signals) => void = stopWhileStarting;
  process.on("SIGTERM", () => onStopSignal("SIGTERM"));
  process.on("SIGINT", () => onStopSignal("SIGINT"));
  // Security: validate environment before starting
  const { enforceStartupSecurity } = await import("./securityHardening");
  enforceStartupSecurity();

  // Warm up connection pool to eliminate cold-start latency on first requests
  warmupPool().catch(() => {});

  // Apply lightweight schema migrations that add columns to existing tables.
  //
  // B34 P2: every statement below is AWAITED, and the whole block runs under a
  // cross-process Postgres advisory lock (withStartupDdlLock). Before this the
  // statements were fire-and-forget and every cluster worker ran them
  // concurrently, so a PRISTINE database's first multi-worker boot raced its
  // idempotent create-table DDL in the catalog and logged duplicate-key errors.
  // Serialized, the first process to the lock does the real work and the rest
  // find everything already present. Awaiting also means a worker only reaches
  // listen() with its schema init complete, so "listening" implies "schema
  // ready" for the cluster manager's staggered cold-start fork (cluster.ts).
  // Per-statement catches are kept: a single failed idempotent migration must
  // degrade to a warning, never abort startup.
  await withStartupDdlLock(async () => { await Promise.all([
  db.execute(sql.raw("ALTER TABLE tenants ADD COLUMN IF NOT EXISTS mfa_required BOOLEAN DEFAULT false"))
    .catch((e: any) => startLog.warn(`tenants mfa_required column migration skipped: ${e?.message ?? String(e)}`, { stack: e?.stack })),

  // Pre-create the express-session store table with IDEMPOTENT DDL, matching
  // the artifact names connect-pg-simple's own table.sql would produce for
  // tableName "sessions" (it string-replaces the table name only — the pkey
  // constraint and expire index keep their "session" spellings, so existing
  // installs no-op here). connect-pg-simple's createTableIfMissing path is
  // check-then-CREATE without IF NOT EXISTS, which is exactly the pristine-DB
  // multi-worker race this block exists to remove; with the table created
  // here, its to_regclass() probe finds it and its unsafe DDL never runs.
  db.execute(sql.raw(`CREATE TABLE IF NOT EXISTS "sessions" (
    "sid" varchar NOT NULL COLLATE "default",
    "sess" json NOT NULL,
    "expire" timestamp(6) NOT NULL,
    CONSTRAINT "session_pkey" PRIMARY KEY ("sid")
  )`))
    .then(() => db.execute(sql.raw(`CREATE INDEX IF NOT EXISTS "IDX_session_expire" ON "sessions" ("expire")`)))
    .catch((e: any) => startLog.warn(`sessions table pre-create skipped: ${e?.message ?? String(e)}`, { stack: e?.stack })),

  // Account-enablement column backing the admin "deactivate user" control. Was
  // accepted by PATCH /api/users/:id and used to revoke sessions but never
  // persisted (no column) and never checked at login — a disabled user could log
  // straight back in. NOT NULL DEFAULT true so existing rows stay enabled; auth
  // paths fail closed on is_active = false.
  db.execute(sql.raw("ALTER TABLE users ADD COLUMN IF NOT EXISTS is_active BOOLEAN NOT NULL DEFAULT true"))
    .catch((e: any) => startLog.warn(`users is_active column migration skipped: ${e?.message ?? String(e)}`, { stack: e?.stack })),

  // SSO identity links (review D-06): the (config, NameID/sub) → user binding
  // that makes a per-tenant SSO login bind by SUBJECT once linked, never by a
  // possibly-edited IdP email. Fresh installs get it from shared/schema.ts; this
  // backfills existing DBs so the first post-upgrade SSO login can persist its
  // link. Columns and index names match the schema declaration exactly, so
  // db:push has nothing to add or drop afterwards.
  db.execute(sql.raw(`CREATE TABLE IF NOT EXISTS sso_identity_links (
    id varchar PRIMARY KEY DEFAULT gen_random_uuid(),
    config_id text NOT NULL,
    tenant_id varchar NOT NULL,
    protocol text NOT NULL,
    subject text NOT NULL,
    user_id varchar NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at timestamp DEFAULT now(),
    last_login_at timestamp
  )`))
    .then(() => db.execute(sql.raw(`CREATE UNIQUE INDEX IF NOT EXISTS sso_identity_links_config_subject_uniq ON sso_identity_links (config_id, subject)`)))
    .then(() => db.execute(sql.raw(`CREATE INDEX IF NOT EXISTS sso_identity_links_user_idx ON sso_identity_links (user_id)`)))
    .catch((e: any) => startLog.warn(`sso_identity_links table migration skipped: ${e?.message ?? String(e)}`, { stack: e?.stack })),

  // Generic categorization tags for the SOAR `tag_entity` action. The action's
  // UPDATE (soarEngine.ts) appends to a jsonb `tags` column on alerts/offenses,
  // but the column was never declared — so every tag_entity step (shipped in
  // out-of-box playbooks) threw "column tags does not exist". Backfill existing
  // DBs; fresh installs get it from shared/schema.ts.
  // Forwarder secret (audit F-003): the legacy BindPlane/Fluent Bit ingest routes
  // authenticated on a UUID in the URL path, which was the whole credential.
  // Fresh installs get these from shared/schema.ts; this backfills existing DBs so
  // an upgrade can start accepting a header secret without a manual migration.
  db.execute(sql.raw("ALTER TABLE tenants ADD COLUMN IF NOT EXISTS forwarder_secret_hash TEXT"))
    .catch((e: any) => startLog.warn(`tenants forwarder_secret_hash migration skipped: ${e?.message ?? String(e)}`, { stack: e?.stack })),
  db.execute(sql.raw("ALTER TABLE tenants ADD COLUMN IF NOT EXISTS forwarder_secret_set_at TIMESTAMP"))
    .catch((e: any) => startLog.warn(`tenants forwarder_secret_set_at migration skipped: ${e?.message ?? String(e)}`, { stack: e?.stack })),
  db.execute(sql.raw("ALTER TABLE alerts ADD COLUMN IF NOT EXISTS tags JSONB DEFAULT '[]'::jsonb"))
    .catch((e: any) => startLog.warn(`alerts tags column migration skipped: ${e?.message ?? String(e)}`, { stack: e?.stack })),
  db.execute(sql.raw("ALTER TABLE offenses ADD COLUMN IF NOT EXISTS tags JSONB DEFAULT '[]'::jsonb"))
    .catch((e: any) => startLog.warn(`offenses tags column migration skipped: ${e?.message ?? String(e)}`, { stack: e?.stack })),
  // F-014: immutable offense-deletion archive (recycle bin). Fresh installs get it
  // from shared/schema.ts via drizzle-kit push; this backfills existing DBs so a
  // delete can snapshot evidence before the hard delete without a manual migration.
  db.execute(sql.raw(`CREATE TABLE IF NOT EXISTS offense_deletions (
    id varchar PRIMARY KEY DEFAULT gen_random_uuid(),
    offense_id varchar NOT NULL,
    tenant_id varchar,
    snapshot jsonb NOT NULL,
    deleted_by varchar,
    deleted_at timestamp DEFAULT now()
  )`))
    .catch((e: any) => startLog.warn(`offense_deletions table migration skipped: ${e?.message ?? String(e)}`, { stack: e?.stack })),

  // SOAR visual-builder node coordinates. The editor let users drag step nodes but
  // never persisted x/y, so a custom canvas layout snapped back to the default
  // vertical column on every reload. Backfill existing DBs; fresh installs get it
  // from shared/schema.ts.
  db.execute(sql.raw("ALTER TABLE soar_playbook_steps ADD COLUMN IF NOT EXISTS position_x INTEGER"))
    .catch((e: any) => startLog.warn(`soar_playbook_steps position_x column migration skipped: ${e?.message ?? String(e)}`, { stack: e?.stack })),
  db.execute(sql.raw("ALTER TABLE soar_playbook_steps ADD COLUMN IF NOT EXISTS position_y INTEGER"))
    .catch((e: any) => startLog.warn(`soar_playbook_steps position_y column migration skipped: ${e?.message ?? String(e)}`, { stack: e?.stack })),
  // Custom playbook icons (data-URL, validated/size-capped at the routes).
  // V74-AI-002: the author's execution boundary, re-read by the engine before
  // every step. A playbook created before this column existed has NULL, i.e.
  // unrestricted — which is exactly its behaviour up to now, so no back-fill.
  db.execute(sql.raw("ALTER TABLE soar_playbooks ADD COLUMN IF NOT EXISTS execution_policy JSONB"))
    .catch((e: any) => startLog.warn(`soar_playbooks execution_policy column migration skipped: ${e?.message ?? String(e)}`, { stack: e?.stack })),
  db.execute(sql.raw("ALTER TABLE soar_playbooks ADD COLUMN IF NOT EXISTS icon TEXT"))
    .catch((e: any) => startLog.warn(`soar_playbooks icon column migration skipped: ${e?.message ?? String(e)}`, { stack: e?.stack })),
  // Case ↔ SOAR linkage: which investigation case a run acted on, resolved at
  // insert. Fresh installs get it from shared/schema.ts; this backfills existing
  // DBs so a bare-metal upgrade that skips db:push doesn't break every
  // execution insert/read (drizzle enumerates the column on all of them).
  db.execute(sql.raw("ALTER TABLE soar_playbook_executions ADD COLUMN IF NOT EXISTS case_id VARCHAR"))
    .catch((e: any) => startLog.warn(`soar_playbook_executions case_id column migration skipped: ${e?.message ?? String(e)}`, { stack: e?.stack })),
  // MSSP analyst tenant grants. Fresh installs get it from shared/schema.ts;
  // this backfills existing DBs so a bare-metal upgrade that skips db:push
  // doesn't 500 the grant lookups (which fail closed — grants would simply
  // never resolve, locking MSSP analysts out of switched views).
  db.execute(sql.raw(`CREATE TABLE IF NOT EXISTS user_tenant_grants (
    id VARCHAR PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id VARCHAR NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    tenant_id VARCHAR NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    granted_by VARCHAR,
    created_at TIMESTAMP DEFAULT NOW(),
    CONSTRAINT uq_user_tenant_grant UNIQUE (user_id, tenant_id)
  )`))
    .catch((e: any) => startLog.warn(`user_tenant_grants table migration skipped: ${e?.message ?? String(e)}`, { stack: e?.stack })),
  // Playbook version history (snapshots for diff/revert). Fresh installs get it
  // from shared/schema.ts; this backfills existing DBs.
  db.execute(sql.raw(`CREATE TABLE IF NOT EXISTS soar_playbook_versions (
    id VARCHAR PRIMARY KEY DEFAULT gen_random_uuid(),
    playbook_id VARCHAR NOT NULL REFERENCES soar_playbooks(id) ON DELETE CASCADE,
    version INTEGER NOT NULL,
    change_source TEXT NOT NULL,
    snapshot JSONB NOT NULL,
    created_by VARCHAR,
    created_at TIMESTAMP DEFAULT now()
  )`)).then(() =>
    db.execute(sql.raw("CREATE INDEX IF NOT EXISTS idx_soar_pb_versions ON soar_playbook_versions (playbook_id, version)"))
  ).catch((e: any) => startLog.warn(`soar_playbook_versions table migration skipped: ${e?.message ?? String(e)}`, { stack: e?.stack })),

  // Purge any plaintext agent API keys left over from before hash-only storage.
  // Agents now authenticate via api_key_hash (see storage.getAgentByApiKey), so
  // scrubbing the plaintext column removes a directly-usable credential from the
  // DB at rest without affecting live agents. Idempotent / safe to re-run.
  db.execute(sql.raw("UPDATE agents SET api_key = NULL WHERE api_key IS NOT NULL AND api_key_hash IS NOT NULL"))
    .catch((e: any) => startLog.warn(`agent plaintext key scrub skipped: ${e?.message ?? String(e)}`, { stack: e?.stack })),

  // Ensure the canonical "default" tenant exists. It is the catch-all home for
  // data that arrives without an explicit tenant (demo seed, ungated ingestion)
  // and the tenant superadmins/unassigned users view by default, so ExSIEM works
  // as a single org out of the box.
  db.execute(sql`
    INSERT INTO tenants (id, name, contact_email)
    VALUES (${schema.DEFAULT_TENANT_ID}, 'Default Organization', 'admin@localhost')
    ON CONFLICT (id) DO NOTHING
  `)
    // Seed default RBAC roles for the default tenant (after the tenant row
    // exists) so superadmins/unassigned users — who view the default tenant —
    // get the standard admin/analyst/viewer roles out of the box.
    .then(() => seedDefaultRoles(schema.DEFAULT_TENANT_ID))
    // Seed the global default retention policy and the default tenant's log
    // storage config (after the tenant row exists — the config FK-references
    // it), so a fresh install has visible, editable policies instead of
    // invisible hard-coded engine fallbacks.
    .then(() => seedRetentionAndStorageDefaults(schema.DEFAULT_TENANT_ID))
    .catch((e: any) => startLog.warn(`default tenant seed skipped: ${e?.message ?? String(e)}`, { stack: e?.stack })),

  // Ensure the canonical "system" actor exists. Engine-generated offenses
  // (correlation, alert-stitching, BLADE/UEBA, AI-batch, the REST auto-offense
  // path) attribute themselves with `createdBy: "system"`, and the incident-
  // narrative engine attributes its offense_note author to that same value.
  // BOTH offenses.created_by and offense_notes.author_id are FK-constrained to
  // users(id), so without a real "system" user row every one of those inserts
  // FK-violates at runtime — silently killing engine offense creation (the
  // insert throws inside its transaction and is swallowed). This row is an
  // attribution target only: no tenant, no role, is_active=false so it can
  // never be a login principal. Idempotent / safe to re-run.
  db.execute(sql`
    INSERT INTO users (id, email, first_name, last_name, is_active)
    VALUES ('system', 'system@exsiem.local', 'ExSIEM', 'System', false)
    ON CONFLICT (id) DO NOTHING
  `)
    .catch((e: any) => startLog.warn(`system user seed skipped: ${e?.message ?? String(e)}`, { stack: e?.stack })),

  // Create node_metrics eagerly so the Fleet dashboard endpoints don't 500
  // during the ~60s before the (staggered) fleet monitor first runs.
  // Migrate existing bootstrap superadmins (old per-user pattern: tenant_id ==
  // own id) into the shared default tenant, so user management and their default
  // view align with where demo/ungated data lives.
  db.execute(sql`UPDATE users SET tenant_id = ${schema.DEFAULT_TENANT_ID} WHERE role = 'superadmin' AND tenant_id = id`)
    .catch((e: any) => startLog.warn(`superadmin default-tenant migration skipped: ${e?.message ?? String(e)}`, { stack: e?.stack })),

  ensureNodeMetricsTable().catch((e: any) => startLog.warn(`node_metrics ensure skipped: ${e?.message ?? String(e)}`, { stack: e?.stack })),
  // Same for attack_chains (created lazily by the attack-chain analyzer cycle).
  ensureAttackChainsTable().catch((e: any) => startLog.warn(`attack_chains ensure skipped: ${e?.message ?? String(e)}`, { stack: e?.stack })),
  ensureMaintenanceTable().catch((e: any) => startLog.warn(`maintenance_alerts ensure skipped: ${e?.message ?? String(e)}`, { stack: e?.stack })),
  // The six case tables are boot-created too (drizzle.config.ts protects them
  // from the push). Their CREATE used to run only from a case ROUTE, so a fresh
  // install's first offenses got no auto-created case until someone opened the
  // Cases page. Pre-warmed here; the non-route entry points also await it.
  ensureCaseTables().catch((e: any) => startLog.warn(`case tables ensure skipped: ${e?.message ?? String(e)}`, { stack: e?.stack })),
  // Enterprise API-key columns (allowlist, usage telemetry, rotation lineage) —
  // idempotent ALTER so existing installs gain them without a manual migration.
  ensureApiKeyColumns().catch((e: any) => startLog.warn(`api_keys columns ensure skipped: ${e?.message ?? String(e)}`, { stack: e?.stack })),
  // Notification channels remember their last send test; the readiness model
  // reads it (a channel that never passed a test is not verified delivery).
  db.execute(sql.raw("ALTER TABLE notification_channels ADD COLUMN IF NOT EXISTS last_test_at TIMESTAMP"))
    .catch((e: any) => startLog.warn(`notification_channels last_test_at column migration skipped: ${e?.message ?? String(e)}`, { stack: e?.stack })),
  db.execute(sql.raw("ALTER TABLE notification_channels ADD COLUMN IF NOT EXISTS last_test_ok BOOLEAN"))
    .catch((e: any) => startLog.warn(`notification_channels last_test_ok column migration skipped: ${e?.message ?? String(e)}`, { stack: e?.stack })),
  db.execute(sql.raw("ALTER TABLE notification_channels ADD COLUMN IF NOT EXISTS last_test_error TEXT"))
    .catch((e: any) => startLog.warn(`notification_channels last_test_error column migration skipped: ${e?.message ?? String(e)}`, { stack: e?.stack })),
  // …and their last REAL delivery (migrations/0036), written by the dispatch path.
  db.execute(sql.raw("ALTER TABLE notification_channels ADD COLUMN IF NOT EXISTS last_delivery_at TIMESTAMP"))
    .catch((e: any) => startLog.warn(`notification_channels last_delivery_at column migration skipped: ${e?.message ?? String(e)}`, { stack: e?.stack })),
  db.execute(sql.raw("ALTER TABLE notification_channels ADD COLUMN IF NOT EXISTS last_delivery_ok BOOLEAN"))
    .catch((e: any) => startLog.warn(`notification_channels last_delivery_ok column migration skipped: ${e?.message ?? String(e)}`, { stack: e?.stack })),
  db.execute(sql.raw("ALTER TABLE notification_channels ADD COLUMN IF NOT EXISTS last_delivery_error TEXT"))
    .catch((e: any) => startLog.warn(`notification_channels last_delivery_error column migration skipped: ${e?.message ?? String(e)}`, { stack: e?.stack })),
  // Correlation-rule version history. Fresh installs get the table from
  // shared/schema.ts and managed upgrades from migrations/0025; a worker that
  // restarts onto new code before either has run must not fail its first rule
  // edit, and the runtime-tables gate expects it present after boot.
  ensureRuleVersionsTable()
    .catch((e: any) => startLog.warn(`correlation_rule_versions table creation skipped: ${e?.message ?? String(e)}`, { stack: e?.stack })),
  // Content packs' trusted signers (server/contentPack.ts): created here so it is there before the first import.
  ensureCapacityHistoryTable(),   // the hourly record the growth trend is read from; logs its own failure
  ensureContentPackTables().catch((e: any) => startLog.warn(`content_pack_trusted_signers table creation skipped: ${e?.message ?? String(e)}`, { stack: e?.stack })),
  // SCIM provisioning: scim_tokens + the users.scim_* columns, so an upgraded
  // install has them before the first IdP call (fresh installs get them from
  // db:push; both are declared in shared/schema.ts).
  ensureScimSchema().catch((e: any) => startLog.warn(`scim schema ensure skipped: ${e?.message ?? String(e)}`, { stack: e?.stack })),
  // The personal inbox (user_notifications): declared in shared/schema.ts and
  // migrations/0037; ensured here so a worker restarting onto this code before
  // either has run can still write a case assignment to its owner's bell.
  ensureUserNotificationsSchema().catch((e: any) => startLog.warn(`user_notifications ensure skipped: ${e?.message ?? String(e)}`, { stack: e?.stack })),
  // The local vulnerability mirror's tables (osv_mirror_*): shared/schema.ts and
  // migrations/0038 declare them; ensured here so a worker that restarts onto this
  // code first can still answer a scan from — or write — the mirror.
  ensureOsvMirrorSchema().catch((e: any) => startLog.warn(`osv_mirror ensure skipped: ${e?.message ?? String(e)}`, { stack: e?.stack })),
  // Passkeys: webauthn_credentials, so an upgraded install has it before the
  // first registration (fresh installs get it from db:push, managed upgrades
  // from migrations/0029; all three are declared in shared/schema.ts).
  ensurePasskeySchema().catch((e: any) => startLog.warn(`passkey schema ensure skipped: ${e?.message ?? String(e)}`, { stack: e?.stack })),
  ]); });

  // Initialize ClickHouse schema (no-op if CLICKHOUSE_URL not set)
  if (clickhouse.isEnabled) {
    clickhouse.initSchema().catch((err: any) => startLog.warn(`ClickHouse schema init failed: ${err?.message ?? String(err)}`, { stack: err?.stack }));
  }

  // Backup-directory preflight (B34 audit P2): on a manual/source install the
  // root-owned default backup path otherwise surfaces only when the FIRST
  // scheduled backup fails, days after go-live. Check it loudly at boot —
  // exists/creatable, writable by the service user, not world-accessible,
  // owned by the running uid — but never block startup on it: an install that
  // takes no backups must still serve. Production + worker 1 only, so dev
  // machines (no /var/lib/exsiem) and sibling workers don't repeat the warning.
  if (process.env.NODE_ENV === "production" && workerId() <= 1) {
    import("./backupStorage")
      .then((b) => b.backupDirStartupPreflight())
      .then((problems) => {
        for (const p of problems) startLog.warn(`[BackupPreflight] ${p}`);
        if (problems.length) {
          startLog.warn(
            `[BackupPreflight] Backups may fail until the above is fixed. ` +
            `Set BACKUP_DIR in .env or prepare the directory for the service user.`,
          );
        }
      })
      .catch((e: any) => startLog.warn(`[BackupPreflight] check skipped: ${e?.message ?? String(e)}`));

    // The cold-tier destination gets the same treatment, and for the same
    // reason: its default (/var/lib/exsiem/cold) is not created for the service
    // user by a from-source install, so an unusable directory otherwise surfaces
    // as EACCES inside a scheduled lifecycle run days later — on the job whose
    // whole purpose is to move data off the hot tier.
    import("./storageTieringEngine")
      .then((t) => t.coldStorageStartupPreflight())
      .then((problems) => {
        for (const p of problems) startLog.warn(`[ColdTierPreflight] ${p}`);
        if (problems.length) {
          startLog.warn(
            `[ColdTierPreflight] Cold tiering will fail until the above is fixed. ` +
            `Set COLD_STORAGE_PATH in .env or prepare the directory for the service user.`,
          );
        }
      })
      .catch((e: any) => startLog.warn(`[ColdTierPreflight] check skipped: ${e?.message ?? String(e)}`));

    // Boot is the moment right after the crash or restart that strands a
    // backup: the row says 'running', no process is running it, and nothing
    // ever revisited it (B56-OPS-001). Reconcile expired leases to a terminal
    // state before an operator opens the dashboard and sees a spinner for work
    // nobody is doing. Worker 1 only — the UPDATE is atomic, but there is no
    // reason for every worker to race it.
    import("./backupService")
      .then((b) => b.reconcileStaleBackups())
      .then((n) => { if (n > 0) startLog.warn(`[BackupPreflight] marked ${n} interrupted backup run(s) as failed`); })
      .catch((e: any) => startLog.warn(`[BackupPreflight] backup reconciliation skipped: ${e?.message ?? String(e)}`));
  }

  const app = express();
  // Security headers must apply to EVERY response, including routes registered
  // early in registerRoutes (e.g. /api/health, TLS-cert install, update and
  // cluster-registry routes) that would otherwise resolve before the later
  // applySecurityMiddleware()/helmet registration and ship without headers
  // (and leak X-Powered-By). Registering here — first — makes the CSP,
  // X-Frame-Options, nosniff, Referrer-Policy, HSTS, etc. truly global.
  app.disable("x-powered-by");
  app.use(securityHeaders);

  // ── Machine-ingest fast lane ────────────────────────────────────────────────
  // Token-authenticated ingest paths that never carry a browser session. A CPU
  // profile of a health-only load (middleware cost in isolation) put
  // passport.initialize, express-session and compression's per-request response
  // wrapping among the top user-code entries — pure overhead for a Panorama
  // posting one event per request with a Splunk token. These paths resolve
  // credentials via resolveIngestAuth / the HEC token resolver exclusively
  // (verified per route), so session/passport are semantically inert there, and
  // ingest responses are ~60-byte JSON far below compression's 1 KB threshold.
  // Deliberately NOT listed: /api/siem/logs (session-authenticated isAuthenticated
  // route) and everything else under /api — only provably token-only paths.
  // The health endpoints ride the lane too: probes and LB checks are the other
  // high-rate cookie-less callers.
  const FAST_LANE_PREFIXES = [
    "/services/collector", "/api/hec", "/api/agents/logs", "/api/logs/ingest",
    "/api/otlp", "/api/v1/logs", "/api/v1/metrics", "/api/v1/traces",
    "/v1/logs", "/v1/metrics", "/v1/traces",
    // SCIM provisioning authenticates by bearer token on every call and must
    // never see a session: riding the lane makes the absence of one structural.
    // (No quoted words in this comment — tests/ingest-fast-lane parses every
    // double-quoted string in this array as a prefix.)
    "/scim/",
  ];
  // Health/liveness probes are EXACT paths, never prefixes (V71-OPS-001): with
  // "/api/health" in the startsWith list, the admin-gated /api/health/detailed
  // also skipped session/Passport — req.isAuthenticated was never installed,
  // isAuthenticated threw TypeError, and the request HUNG with no response.
  // The ingest paths above genuinely need prefix semantics; probes do not.
  const FAST_LANE_EXACT = new Set([
    "/health", "/api/health", "/ready", "/api/readiness", "/alive", "/api/liveness",
  ]);
  const onFastLane = (p: string) => {
    if (FAST_LANE_EXACT.has(p)) return true;
    for (const x of FAST_LANE_PREFIXES) if (p.startsWith(x)) return true;
    return false;
  };
  const skipOnFastLane = (mw: (req: Request, res: Response, next: NextFunction) => void) =>
    (req: Request, res: Response, next: NextFunction) =>
      onFastLane(req.path) ? next() : mw(req, res, next);

  app.use(skipOnFastLane(compression({
    threshold: 1024,
    level: 6,
    filter: (req, res) => {
      if (req.headers['accept'] === 'text/event-stream') return false;
      return compression.filter(req, res);
    },
  })));
  // Before EVERY body parser — the HEC capture below, the prefix and global
  // parsers, and the route-level express.raw()/json() in routes.ts: a request
  // that declares a Content-Encoding has each zlib decoder it is piped into
  // given an error listener and detached when the response ends, which is the
  // body-parser 1.20.9 fix for GHSA-27r3-jxmh-p828 applied from outside while
  // 1.20.9 is inside the release-age window (server/lib/bodyDecoderGuard.ts).
  // A request without a Content-Encoding passes straight through.
  app.use(guardBodyDecoders);
  // Splunk HEC raw-body capture — MUST precede the global parsers below. A body
  // stream is consumable once: express.json() would eat a HEC `application/json`
  // event (leaving the handler a parsed object, not the raw text it must scan for
  // Splunk's CONCATENATED multi-object form, which is not valid JSON at all), and
  // express.urlencoded() would mangle a /raw body into form keys. Scoped to the
  // HEC path prefixes only; body-parser marks the body handled so the parsers
  // below skip these requests and every other route is unaffected.
  // Token first, body second: hecRawBody buffers up to 20 MB, and HEC had no
  // rate limiter and no auth until the handler — an unauthenticated sender
  // could hold N × 20 MB of heap before its 401. The limiter is the same one
  // /api/logs/ingest uses.
  //
  // Express 4 does not await middleware: an async middleware's promise is
  // dropped, so a rejection that escapes its own try/catch leaves the request
  // hanging with no response and no log. Routing it to next() hands it to the
  // error handler instead (Express 5 does this itself). Every async middleware
  // registered directly on the app goes through this.
  const asyncMiddleware = (fn: (req: any, res: any, next: any) => Promise<unknown>) =>
    (req: any, res: any, next: (err?: unknown) => void): void => { fn(req, res, next).catch((err: unknown) => next(err)); };
  app.use(HEC_PATH_PREFIXES, apiLimiter, asyncMiddleware(hecAuthBeforeBody), hecRawBody);
  // OTLP/HTTP: POST-only header gate. The route-level otlpAuthGate re-reads the
  // same verdict from req.__otlpAuth, so the DB lookup happens once.
  const otlpAuthBeforeBody = async (req: any, res: any, next: any) => {
    if (req.method !== "POST") return next();
    try {
      const verdict = await resolveIngestAuth(req);
      if (verdict && "status" in verdict) {
        if (verdict.status === 503) res.set("Retry-After", "2");
        return res.status(verdict.status).json({ message: verdict.message });
      }
      if (!verdict?.tenantId) {
        return res.status(401).json({ message: "Valid agent token (Bearer) or X-API-Key required. Create one in ExSIEM Settings → Log Sources." });
      }
      req.__otlpAuth = verdict;
      next();
    } catch {
      res.set("Retry-After", "2");
      return res.status(503).json({ message: "Ingest authentication unavailable" });
    }
  };
  // Body-size limits. Log/telemetry ingestion legitimately posts large JSON
  // batches (OCSF import accepts up to 10k events, agent log batches, OTLP,
  // playbook/IOC-batch imports), so those path prefixes keep the generous 10mb
  // limit. Every OTHER endpoint (offense/case/webhook/user creates, etc.) has
  // no reason to accept megabytes, so it defaults to a much tighter 1mb — a
  // single request can no longer buffer 10mb of JSON on a trivial create, which
  // was a cheap memory-exhaustion DoS vector (v2.868 security audit). A prefix-
  // scoped parser runs first and marks the body handled, so the tight default
  // parser below skips those requests and applies everywhere else.
  //
  // A route-level parser cannot RAISE a limit the global parser has already
  // applied — the stream is consumed (or already rejected) by then. Three ingest
  // surfaces declared limits here that they never received:
  //
  //   /api/fluentbit/logs/:agentId   declares express.raw 10mb → got 1mb
  //   /v1/logs, /api/v1/logs         declare 16mb (OTLP standard aliases, the
  //                                  paths the docs tell exporters to use) → 1mb
  //   /api/otlp/v1/logs              declares 16mb → got 10mb
  //
  // So an OTel exporter pointed at the documented endpoint got a 413 above ~1 MB
  // and retried, backed up its queue, or dropped telemetry — a data-loss path
  // that reads as an ExSIEM outage. The prefix list is now keyed by the limit
  // each protocol actually declares, so the global parser and the route agree by
  // construction instead of by coincidence.
  // Every OTLP alias: the global 1 MB parser used to consume JSON bodies on
  // /v1/metrics and /v1/traces first, so the routes' own 16 MB parser was a
  // no-op and JSON exporters got 413 above ~1 MB. And the auth gate runs
  // BEFORE the parser (as HEC does), so an anonymous 16 MB JSON body is
  // refused from its headers rather than buffered and parsed first.
  const OTLP_HTTP_PREFIXES = ["/v1/logs", "/v1/metrics", "/v1/traces", "/api/v1/logs", "/api/v1/metrics", "/api/v1/traces", "/api/otlp"];
  app.use(OTLP_HTTP_PREFIXES, asyncMiddleware(otlpAuthBeforeBody));
  const BODY_LIMIT_PREFIXES: Array<[string[], string]> = [
    // OTLP: the standard aliases and the namespaced one, at the 16mb their
    // routes declare.
    [OTLP_HTTP_PREFIXES, "16mb"],
    // Inbound ticket-status webhooks (Jira / ServiceNow → case): unauthenticated
    // until the token check inside the handler, so the buffer they can force is
    // held to 256 KB — a Jira issue event is a few KB; nothing legitimate is
    // larger. Prefix-scoped here because a route-level parser cannot LOWER a
    // limit the global parser has already applied.
    [["/api/integrations/tickets/webhook"], "256kb"],
    // Everything else that legitimately batches.
    [["/api/logs", "/api/siem/logs", "/api/agents",
      "/api/ingest", "/services/collector", "/api/hec",
      "/api/soar", "/api/ioc/enrich",
      // A content pack is a file of rules and parsers; a whole library is a few MB.
      "/api/content-packs"], "10mb"],
  ];
  // Fluent Bit's http output sends `json_stream` — records back to back,
  // `{…}{…}` — under Content-Type application/json. That is not one JSON
  // document, so the JSON parser above answered 400 before the route's own
  // decoder (which understands all three out_http formats) ever saw the bytes
  // (audit 110 ING-10). The route reads the raw body, so it gets the raw body:
  // every content type as a Buffer, at the 10 MB the route declares. The NUL
  // and key sanitisers below skip a Buffer by design; the decoder's records go
  // through the writer's sanitation like every other receiver's.
  app.use("/api/fluentbit", express.raw({ type: () => true, limit: "10mb" }));
  for (const [prefixes, limit] of BODY_LIMIT_PREFIXES) {
    app.use(prefixes, express.json({ limit }));
    app.use(prefixes, express.urlencoded({ extended: false, limit }));
  }
  // SCIM 2.0 provisioning (server/scimRoutes.ts): one User per request, so
  // 64 KB is generous; registered BEFORE the 1 MB default so the tighter cap is
  // the one that applies. IdPs send `application/scim+json` (RFC 7644 §3.1),
  // which the default parser's `application/json` type would not parse at all.
  app.use("/scim", express.json({ limit: "64kb", type: ["application/json", "application/scim+json"] }));
  // Every OTHER endpoint (offense/case/webhook/user creates, etc.) has no reason
  // to accept megabytes: a single request can no longer buffer 10mb of JSON on a
  // trivial create, which was a cheap memory-exhaustion DoS vector.
  app.use(express.json({ limit: "1mb" }));
  app.use(express.urlencoded({ extended: false, limit: "1mb" }));
  // Snapshot the body EXACTLY as received, before either defensive pass
  // below gets a chance to touch it (MEDIUM findings #7 and #8, 2.1366.0
  // external review): the NUL-strip immediately following this deletes a
  // byte from string VALUES, and sanitizeBody (later) deletes __proto__/
  // constructor/prototype/$-prefixed KEYS. Both are necessary for most
  // routes — Postgres can't store a raw NUL; those keys can't be allowed to
  // reach a JS object spread or a Mongo-style query — but both also rewrite
  // whatever body they touch with no record anything changed. POST
  // /api/logs/ingest stores req.body verbatim as `rawPayload`, the forensic
  // "what the sender actually sent" copy an analyst pivots to from a log
  // row, so neither a byte nor a key should vanish from a source's own
  // evidence.
  //
  // A NUL still can't survive into req.rawBody as a literal byte — jsonb
  // can't store one, so a column built straight from this snapshot would
  // hit the exact 500 the strip below exists to avoid. Instead it is
  // ENCODED here: replaced with the visible six-character text "\u0000", so
  // the forensic record still shows a NUL was present, and where, rather
  // than silently becoming a shorter string with nothing to say so. Only
  // the ingest route's stored rawPayload reads req.rawBody; everything else
  // (typed columns, downstream object spreads) still goes through the
  // NUL-stripped, sanitized req.body, so neither existing protection changes.
  app.use((req, _res, next) => {
    const b: any = (req as any).body;
    if (b && typeof b === "object" && !Buffer.isBuffer(b)) {
      try {
        const encodeNul = (v: any, depth: number): any => {
          if (depth > 64) return v;
          if (typeof v === "string") return v.includes("\u0000") ? v.replace(/\u0000/g, "\\u0000") : v;
          if (Array.isArray(v)) { for (let i = 0; i < v.length; i++) v[i] = encodeNul(v[i], depth + 1); return v; }
          if (v && typeof v === "object") { for (const k of Object.keys(v)) v[k] = encodeNul(v[k], depth + 1); return v; }
          return v;
        };
        (req as any).rawBody = encodeNul(structuredClone(b), 0);
      } catch { /* unclonable body — ingest falls back to the sanitized copy */ }
    }
    next();
  });
  // Strip NUL (0x00) bytes from structured request bodies. PostgreSQL cannot
  // store NUL in text/varchar, so an input containing one throws at insert time
  // and surfaces as a 500 (found by input fuzzing). NUL is never legitimate in
  // a JSON string here, so drop it before handlers/DB. Raw text bodies (log
  // ingest) are objects-or-undefined here and left untouched.
  app.use((req, _res, next) => {
    const b: any = (req as any).body;
    // Skip a Buffer body (express.raw routes such as the HEC receiver): it is raw
    // bytes, so there are no JSON strings to clean, and Object.keys() on a Buffer
    // enumerates one entry PER BYTE — a 20 MB body would walk 20 million numeric
    // indices to strip nothing. Those bytes reach the DB only after the handler
    // decodes and parses them, where the normal parsed-body path applies.
    if (b && typeof b === "object" && !Buffer.isBuffer(b)) {
      const strip = (v: any, depth: number): any => {
        if (depth > 64) return v;
        if (typeof v === "string") return v.includes("\u0000") ? v.replace(/\u0000/g, "") : v;
        if (Array.isArray(v)) { for (let i = 0; i < v.length; i++) v[i] = strip(v[i], depth + 1); return v; }
        if (v && typeof v === "object") { for (const k of Object.keys(v)) v[k] = strip(v[k], depth + 1); return v; }
        return v;
      };
      try { strip(b, 0); } catch { /* defensive: never block a request on sanitisation */ }
    }
    next();
  });
  // Same NUL strip for query-string params. A `?search=%00…` value flows into
  // ILIKE predicates on ~8 list endpoints (cases, iocs, alerts, correlation-
  // rules, log-sources, siem/logs, community/feed) and 500'd at the DB because
  // PostgreSQL rejects NUL in text. Sanitise req.query in place too.
  app.use((req, _res, next) => {
    const q: any = (req as any).query;
    if (q && typeof q === "object") {
      const strip = (v: any, depth: number): any => {
        if (depth > 64) return v;
        if (typeof v === "string") return v.includes("\u0000") ? v.replace(/\u0000/g, "") : v;
        if (Array.isArray(v)) { for (let i = 0; i < v.length; i++) v[i] = strip(v[i], depth + 1); return v; }
        if (v && typeof v === "object") { for (const k of Object.keys(v)) v[k] = strip(v[k], depth + 1); return v; }
        return v;
      };
      try { strip(q, 0); } catch { /* defensive: never block a request on sanitisation */ }
    }
    next();
  });
  // Accept plain text, syslog, and NDJSON as raw text so the ingest endpoint
  // can split NDJSON on newlines without the JSON parser eating only line 1.
  app.use(express.text({
    type: ["text/plain", "text/syslog", "application/syslog",
           "application/x-ndjson", "application/nd-json", "application/ndjson"],
    limit: "10mb",
  }));

  // Core request-hardening middleware, GLOBAL and BEFORE any route (incl. the
  // early ones — native auth/register, TLS-cert install, license activation —
  // that register ahead of registerRoutes()). Previously these ran only inside
  // applySecurityMiddleware() at the top of registerRoutes(), so the early
  // routes skipped prototype-pollution stripping, path-traversal, and SQL-pattern
  // checks. sanitizeBody must run AFTER the body parsers above (it walks req.body)
  // and before audit logging so the audit trail sees the sanitized body.
  app.use(requestId);
  app.use(sanitizeBody);
  app.use(preventPathTraversal);
  app.use(detectSQLInjection);

  app.use(requestContext);
  app.use(auditMiddleware);
  app.use(performanceMiddleware);
  app.use(PerformanceMonitor.apiPerformanceMiddleware());

  // Initialize session + passport BEFORE any route that requires authentication
  // (license, push, update routes all call isAuthenticated, so session must be ready first).
  // The machine-ingest fast lane (see FAST_LANE_PREFIXES above) skips all three:
  // those paths authenticate by token on every request and never read
  // req.session / req.user / req.isAuthenticated().
  app.use(skipOnFastLane(getSession()));
  app.use(skipOnFastLane(passport.initialize()));
  app.use(skipOnFastLane(passport.session()));
  // A request that selects a tenant gets this worker's tenant-hierarchy
  // snapshot loaded BEFORE its route's guards run, so a role guard registered
  // ahead of enforceTenantIsolation (rbac.ts effectiveRoleFor) answers from the
  // current parent links instead of from "unknown". Warms only; never refuses.
  app.use(skipOnFastLane(primeTenantHierarchy));

  // Register update routes early (before catch-all /api handlers in registerRoutes)
  registerUpdateRoutes(app);

  // Register push notification routes early (VAPID public key endpoint has no auth)
  registerPushRoutes(app);

  // License activation routes (exempt from license gate — must register first)
  registerLicenseRoutes(app);

  // License gate — blocks unlicensed API access after the exempt license/auth routes
  app.use(asyncMiddleware(licenseGate));

  // Registration / support routes
  registerSupportRoutes(app);

  // Mount the single honeypot dispatcher BEFORE registerRoutes(app) and the SPA
  // catch-all (serveStatic/setupVite below). It consults the mutable activeRoutes map
  // at request time, so honeypot traps fire regardless of Express layer order — the
  // old per-path app.all() layers were appended AFTER the terminal "*" catch-all
  // (initDeceptionEngine is async+unawaited; custom traps are created at runtime), so
  // Express matched the catch-all first and every HTTP trap was dead.
  mountHoneypotDispatcher(app);
  // Load built-in + persisted honeypots into activeRoutes (async; the dispatcher above
  // picks them up as soon as they land in the map). Deliberately not awaited: boot
  // must not wait on the honeypot table, and a rejection is reported by the
  // process-level unhandledRejection handler above rather than failing startup.
  void initDeceptionEngine(app);

  // Inbound ticket-status webhook (Jira / ServiceNow → case). Registered BEFORE
  // registerRoutes for the same reason as the node registry below: it is
  // machine-authenticated by the integration's own shared secret, and the
  // `/api/integrations` mount inside registerRoutes carries isAuthenticated +
  // enforceTenantIsolation, which would 401 a ticket system's POST first.
  registerTicketWebhookRoute(app);

  // Cluster node registry routes must be registered BEFORE registerRoutes so the
  // unauthenticated heartbeat/register/forward endpoints are not shadowed by the
  // app.use('/api', isAuthenticated, ...) middleware registered inside registerRoutes.
  // Detection content source management (list/add/remove/poll-now).
  registerDetectionContentRoutes(app);
  // Configuration backup to a Git repository (settings, test, preview, run, history).
  registerConfigGitBackupRoutes(app);

  registerNodeRegistryRoutes(app);

  // Row-level security (EXSIEM_ROW_SECURITY=enforce). Installed before the
  // server listens: the pools already switch scoped requests to the confined
  // role, so that role and its policies must exist before the first request.
  // An operator who asked for enforcement and cannot have it gets a refusal to
  // start with the reason, not a server that quietly runs without it.
  if (rowSecurityMode() === "enforce") {
    const { installRowSecurity } = await import("./rowSecurity");
    try {
      await installRowSecurity();
    } catch (e: any) {
      startLog.error(`[startup] row security could not be installed: ${e?.message ?? String(e)}`);
      process.exit(1);
    }
    // Modules create some of their tables during startup, after this point.
    // Cover them once the staggered starts have run.
    setTimeout(() => { installRowSecurity().catch((e: any) => startLog.error(`row security: second pass failed: ${e?.message ?? String(e)}`)); }, 180_000).unref();
  }

  const server = await registerRoutes(app);

  // Register new feature route modules
  registerCaseRoutes(app);
  registerUserNotificationRoutes(app); // the personal inbox behind the bell (server/userNotifications.ts)
  registerOsvMirrorRoutes(app); // the local vulnerability mirror's status and sync control (server/osvMirrorRoutes.ts)
  registerReadinessRoutes(app);
  registerNetflowRoutes(app, isAuthenticated, enforceTenantIsolation, apiLimiter);
  registerDeceptionRoutes(app);
  registerAgentTripwireRoutes(app);
  registerAgentInventoryRoutes(app);
  registerContainmentImpactRoutes(app);
  registerAttackReplayRoutes(app);
  registerAssuranceRoutes(app);
  registerFederatedRoutes(app);
  registerThreatHuntingRoutes(app);
  registerOffenseLogLinkRoutes(app);
  registerBreachCalculatorRoutes(app);
  registerHuntWorkbenchRoutes(app);
  registerSOCGamificationRoutes(app);
  registerCommunityRoutes(app);
  registerMitreCoverageRoutes(app);
  registerExecutiveRiskRoutes(app);
  registerSupplyChainRoutes(app);
  registerZeroTrustRoutes(app);
  registerAIPoolRoutes(app);
  registerFleetRoutes(app);
  // ExNorm — the normalized data model and its spelling resolver (static
  // product vocabulary, shared/exnorm.ts). Registered here rather than inside
  // registerRoutes so the route layer's largest module does not grow for it.
  registerExNormRoutes(app);
  // The host and user names Log Search suggests as you type (per tenant).
  registerSearchSuggestionRoutes(app);
  // The tenant hierarchy: an MSSP parent tenant over its child tenants, the
  // overview behind /tenants/overview and the switcher's descendant list
  // (server/routes/tenantHierarchy.ts). Here rather than inside registerRoutes
  // so the route layer's largest module does not grow for it.
  registerTenantHierarchyRoutes(app);

  // ── API 404 guard — must be registered after all /api/* routes ──────────────
  // Prevents the SPA catch-all from returning index.html for undefined API paths.
  app.use('/api', (_req: Request, res: Response) => {
    res.status(404).json({ error: 'Not Found' });
  });

  // deepRedact (recursive, substring, case-insensitive) lives in securityHardening
  // so it is shared + unit-tested. It replaces the old handler's shallow, four-key,
  // top-level-only redaction that logged req.query in the clear and missed any
  // nested secret (config.apiKey, credentials.token, headers.authorization).

  app.use((err: any, req: Request, res: Response, _next: NextFunction) => {
    const status = err.status || err.statusCode || 500;
    const rawMessage = err.message || "Internal Server Error";
    errorLog(err instanceof Error ? err : new Error(rawMessage), {
      event: 'express_error',
      path: req.path,
      method: req.method,
      statusCode: status,
      query: deepRedact(req.query),
      body: deepRedact(req.body),
    }, (req as any).user, req);
    if (!res.headersSent) {
      // In production, suppress internal error details to prevent information leakage
      // (DB error messages, stack traces, schema information).
      // Only expose the message for client errors (4xx) or when it's explicitly safe.
      const isClientError = status >= 400 && status < 500;
      const safeMessage = isClientError ? rawMessage : "Internal Server Error";
      res.status(status).json({ message: safeMessage });
    }
  });

  if (app.get("env") === "development") {
    // A NON-LITERAL specifier on purpose. `npm run build` bundles this file
    // with esbuild and no code splitting, and esbuild inlines a dynamic import
    // of a literal relative path — which would hoist vite.ts's static
    // `import "vite"` right back to the top of dist/index.js and break the
    // `npm ci --production` image at boot. A runtime-resolved specifier is
    // left alone; tsx resolves it relative to this file in development.
    const devServerModule = "./vite";
    const { setupVite } = await import(/* @vite-ignore */ devServerModule);
    await setupVite(app, server);
  } else {
    serveStatic(app);
  }

  const port = parseInt(process.env.PORT || "5000", 10);
  // HOST is honoured (audit M-02): install.sh binds a standalone host to
  // loopback so nginx is the only client of the Node port. Unset keeps the
  // 0.0.0.0 every existing install runs with; an invalid value refuses to boot
  // rather than quietly binding every interface — see server/lib/listenAddress.
  const _apiHost = (() => {
    try { return resolveListenHost(); }
    catch (e: any) {
      startLog.error(`[startup] ${e?.message ?? String(e)}`);
      process.exit(1);
    }
  })();
  const sessionStore = getSessionStore();
  wsManager.initialize(server, sessionStore, process.env.SESSION_SECRET);

  // An http.Server 'error' with no listener reaches uncaughtException. EADDRINUSE
  // during a rolling restart (old worker's port lingering) is the realistic case;
  // retry the bind briefly instead of letting it become a fatal crash-loop. Any
  // other listen error is logged; the process-level handler still governs exit.
  let _bindRetries = 0;
  server.on("error", (err: any) => {
    if (err?.code === "EADDRINUSE" && _bindRetries < 5) {
      _bindRetries++;
      startLog.warn(`[startup] port ${port} busy (EADDRINUSE) — retry ${_bindRetries}/5 in 1s`);
      // Retry on the SAME address this worker was meant to hold — an ingest
      // worker must not fall back onto the public port and start taking API
      // traffic it cannot answer promptly.
      setTimeout(() => {
        try { server.close(); } catch {}
        const r = workerRole();
        server.listen(r === "ingest"
          ? { port: 0, host: "127.0.0.1" }
          : { port, host: _apiHost.host, reusePort: REUSE_PORT });
      }, 1000);
      return;
    }
    startLog.error(`[startup] HTTP server error: ${err?.message ?? String(err)}`, { stack: err?.stack });
  });

  // ── HTTP resilience timeouts ────────────────────────────────────────────────
  // Node's defaults leave two gaps for a long-lived ingest server:
  //  • keepAliveTimeout defaults to 5s — SHORTER than a typical load balancer's
  //    ~60s idle, so the LB races to reuse a socket the server just closed and the
  //    client gets a spurious 502. Set it ABOVE the LB idle (default 65s).
  //  • headersTimeout / requestTimeout bound a slow or stuck client (slowloris) and
  //    a wedged handler so a connection self-heals instead of pinning a socket slot
  //    forever. requestTimeout is generous (5 min) so legitimate long requests —
  //    large exports, backups, PDF generation — are not cut off; set REQUEST_TIMEOUT
  //    _MS=0 to disable, or lower it behind an LB that enforces its own cap.
  server.keepAliveTimeout = Math.max(1_000, Number(process.env.KEEPALIVE_TIMEOUT_MS) || 65_000);
  // Node requires headersTimeout > keepAliveTimeout, else it can close a live
  // keep-alive connection mid-request; keep a small margin above it.
  server.headersTimeout = Math.max(server.keepAliveTimeout + 1_000, Number(process.env.HEADERS_TIMEOUT_MS) || 66_000);
  const _reqTimeout = process.env.REQUEST_TIMEOUT_MS !== undefined ? Number(process.env.REQUEST_TIMEOUT_MS) : 300_000;
  if (Number.isFinite(_reqTimeout) && _reqTimeout >= 0) server.requestTimeout = _reqTimeout; // 0 disables

  // An INGEST worker still listens — every piece of boot initialisation below
  // hangs off this callback — but on an ephemeral loopback port, so the kernel
  // never hands it a public connection. It exists to drain the firehose; API
  // latency on this node no longer depends on which worker answers.
  const _role = workerRole();
  const _listenPort = _role === "ingest" ? 0 : port;
  const _listenHost = _role === "ingest" ? "127.0.0.1" : _apiHost.host;

  // The boot sequence, run once the listener is up. node never awaits a listen
  // callback, so this is invoked with `void` below: a rejection here was always
  // an unhandled rejection (logged by the process-level handler above, worker
  // kept alive) and still is — the `void` only says so where it happens.
  const onListening = async () => {
    // First, before anything that can take time: the primary is holding the
    // ingest workers until slot 1 says it is listening.
    announceListening();
    const wid = workerId();
    const label = wid ? `Worker ${wid}` : "Server";
    log(_role === "ingest"
      ? `${label} [ingest] — syslog/NetFlow/Beats only, no API traffic`
      : `${label}${_role === "api" ? " [api]" : ""} serving on port ${port}, bound to ${describeListenHost(_apiHost)}`);
    // House tag on the boot line, once per node. Log text only — never a wire field.
    if (wid <= 1) log(`${BRAND_PRODUCT} — ${BRAND_VENDOR} ${BRAND_HASHTAG}`);
    // Where OUTBOUND traffic goes — feeds, update checks, AI providers,
    // webhooks — so a feed that "never fetched" behind a corporate proxy is
    // diagnosable from the boot line. Credentials are never printed.
    if (wid <= 1 && _role !== "ingest") log(`Egress: ${describeEgress()}`);
    // Whether this process's own TLS (Beats receiver, outbound) is post-quantum.
    if (wid <= 1) log(`TLS key exchange: ${describeKeyExchange()}`);

    // Say, at boot, what OTHER machines dial. The API binds 0.0.0.0 and always
    // has, so "ExSIEM is only on 127.0.0.1" was never true of the socket — it
    // was true of the address the product handed out, because an administrator
    // browsing on the box got installers and QR codes built from their own
    // Host header. Printing the reachable addresses here means the answer is
    // in the log before the first agent is installed, not after one fails.
    if (wid <= 1 && _role !== "ingest") {
      void (async () => {
        try {
          const { resolveBootReachability } = await import("./lib/bootReachability");
          // What this banner may call reachable is decided from the address the
          // listener is actually BOUND to. It used to paste this host's LAN
          // address onto the Node port unconditionally, so a loopback-bound
          // install advertised an endpoint nothing could dial — and memoized
          // the same dead origin for e-mailed links (audit L-04). The whole
          // decision, address resolution included, lives in one module so the
          // regression can exercise exactly this path.
          const decision = await resolveBootReachability({
            bindHost: _apiHost.host,
            port: String(port),
            publicBaseUrl: process.env.PUBLIC_BASE_URL,
          });
          for (const line of decision.lines) log(line);
        } catch { /* a boot banner must never take the server down */ }
      })();
    }

    initializePerformanceMonitoring(workerId());

    // NOTE: system-metrics/health persistence is a cluster-wide singleton and is
    // registered via onBecomeLeader below (next to the other shared-aggregate
    // writers), NOT here — persistSystemMetrics appends non-idempotent per-tenant
    // rows, so a per-node worker-1 gate would over-count by the node count.

    // Start batch log writer — must start before syslog server
    batchLogWriter.start();

    // Zero-drop: replay any durably-spooled events left by a prior crash or
    // shutdown, straight into storage with an idempotent write (ON CONFLICT id,
    // so a re-presented row can't duplicate). Non-blocking so startup isn't
    // delayed; no-op unless INGEST_SPOOL_ENABLED and a spool exists on disk.
    if (batchLogWriter.hasSpooledData()) {
      // The canonical DUAL-write replay (see replayFromSpoolDualWrite): Postgres
      // first with the idempotent ON CONFLICT id, then best-effort ClickHouse —
      // counted on failure, since the cursor advances and those events are then
      // permanently absent from the CH tier. Skips _pgOnly retries on the CH leg
      // (their rows are already there; MergeTree would duplicate them). The
      // capacity monitor's freed-capacity replay uses the SAME method, so both
      // paths stay one shape by construction.
      batchLogWriter
        .replayFromSpoolDualWrite()
        .then((r) => { if (r.replayed > 0) log(`Replayed ${r.replayed} durably-spooled events from a prior run`); })
        .catch((e: any) => log(`Spool replay failed (will retry next boot): ${e?.message ?? String(e)}`));
    }

    // Start staging table flusher when SYSLOG_STAGING_TABLE=true.
    // Only worker 1 (or single-process mode) runs the flusher — one drainer
    // is enough, and running it in every cluster worker wastes copyPool slots.
    if (workerId() <= 1) {
      startStagingFlusher();
    }

    // Start the durable ingest-queue drain when INGEST_QUEUE_MODE=pg (sub-phase 2).
    // Runs on worker 1 of every node — FOR UPDATE SKIP LOCKED lets all nodes drain
    // the shared queue concurrently, so adding a node raises burn-down throughput
    // and retires the single-manager ingestForwarder SPOF. No-op when the flag is off.
    if (workerId() <= 1) {
      startIngestQueueDrain();
    }

    // Capacity signal + scale-out (sub-phase 3): sample queue/spool depth and
    // enqueue-vs-drain rate, drive the healthy→backing_up→spilling→critical state
    // machine, elastically add drain lanes under backlog, and poke the scale-out
    // webhook on critical. Feeds /api/health's ingest block and /metrics. Runs on
    // every node's worker 1 (each node monitors its own local pressure).
    if (workerId() <= 1) {
      startCapacityMonitor();
    }

    // Does this server need to grow? Every worker keeps an hour of its own
    // measurements (how busy, how full); the one running the capacity monitor
    // also notes when ingest is behind. The maintenance monitor turns the
    // node's hour into advice (server/growthAdvisor.ts).
    startGrowthAdvisor(workerId() <= 1 ? () => getCapacityState() !== "healthy" : undefined);
    // …and one worker per node writes the node's hour to capacity_history, so
    // the advice can also say how long the room lasts (server/growthHistory.ts).
    if (workerId() <= 1) startCapacityHistory(() => growthHourFrom(getNodeHealthFacts()));
    // Give back the disk deleted logs leave behind (server/tableReclaim.ts). One
    // worker per node checks; nodes take turns through an advisory lock.
    if (workerId() <= 1) startTableReclaim();
    // Keep the MaxMind GeoIP database current once a license is linked
    // (server/geoipAutoSync.ts). One worker per node; nodes take turns.
    if (workerId() <= 1) startGeoipAutoSync();

    // Cluster leader election (Tier 2 HA). One election participant per node
    // (worker ≤1). When CLUSTER_LEADER_ELECTION=true it acquires a Postgres
    // advisory lock so the cluster-wide singleton engines below run on exactly
    // ONE node; when off, isClusterLeader() falls back to the per-node worker gate
    // and onBecomeLeader fires immediately (unchanged single-node behavior).
    if (workerId() <= 1) {
      startLeaderElection().catch((e: any) =>
        startLog.error(`[Leader] election start failed: ${e?.message ?? String(e)}`));
    }

    // Readiness waits for the SHIPPED library, not for any one rule
    // (EXSIEM-110-R04): installed before the pipeline's first refresh so that
    // refresh cannot latch ready on the small packs seeded ahead of the library.
    setRuleContentGate(shippedRuleContentSettled);

    // Start real-time analysis pipeline (AI sampling + correlation engine)
    startRealtimePipeline();

    // Seed out-of-box correlation rules for all tenants (first run only).
    // Guard with workerId so only worker 1 (or single-process) seeds — not all workers.
    if (workerId() <= 1) {
      seedOutOfBoxRules().then(({ seeded, skipped }) => {
        if (seeded > 0) log(`Seeded ${seeded} out-of-box correlation rules`);
        if (skipped > 0) log(`Skipped ${skipped} rules (already exist)`);
        // Load what was just inserted now, not at the next interval or the
        // rule-change poll (R04): a forced full refresh, which also records the
        // new fingerprint, so the seeding worker is live the moment its rows land
        // and the other workers follow within the pipeline's rule-change poll.
        // refreshRulesIfChanged() is skipped (returns false) while another
        // refresh or poll is in flight — one that may have read the table
        // before these rows landed — so fall back to the forced reload then.
        if (seeded > 0) return refreshRulesIfChanged().then((ran) => (ran ? undefined : refreshCorrelationRulesNow()));
      }).catch((err: any) => startLog.error(`[Seed] Rule seeding error: ${err?.message ?? String(err)}`, { stack: err?.stack }));

      seedOutOfBoxPlaybooks().then(({ seeded, skipped }) => {
        if (seeded > 0) log(`Seeded ${seeded} out-of-box SOAR playbooks`);
        if (skipped > 0) log(`Skipped ${skipped} playbooks (already exist)`);
      }).catch((err: any) => startLog.error(`[Seed] Playbook seeding error: ${err?.message ?? String(err)}`, { stack: err?.stack }));

      seedDefaultGateRules().then(({ seeded }) => {
        if (seeded > 0) log(`Seeded ${seeded} default log-gate rules`);
      }).catch((err: any) => startLog.error(`[Seed] Gate-rule seeding error: ${err?.message ?? String(err)}`, { stack: err?.stack }));

      // The built-in data-field catalog. This had NO startup seeder at all: the
      // only thing that ever installed it was a button on the Data Fields page,
      // so a fresh install shipped zero fields and an install that pressed the
      // button once stayed frozen at that day's catalog. One production install
      // sat at 82 while the catalog, the README and the page all said 1,065.
      // Additive, global scope, advisory-locked — see server/dataFieldSeeder.ts.
      seedBuiltInDataFieldsOnStartup().then(({ seeded, total }) => {
        if (seeded > 0) log(`Installed ${seeded} built-in data fields (catalog ships ${total})`);
      }).catch((err: any) => startLog.error(`[Seed] Data-field seeding error: ${err?.message ?? String(err)}`, { stack: err?.stack }));

      seedOutOfBoxAgentDetectionRules().then(({ seeded, skipped }) => {
        if (seeded > 0) log(`Seeded ${seeded} out-of-box agent detection rules`);
        if (skipped > 0) log(`Skipped ${skipped} agent rules (already exist)`);
      }).catch((err: any) => startLog.error(`[Seed] Agent-rule seeding error: ${err?.message ?? String(err)}`, { stack: err?.stack }));

      // Apply DB performance optimizations once, SERIALIZED and LEADER-GATED.
      // optimizeDatabase() and optimizeBrinIndexes() both issue CREATE/DROP INDEX
      // CONCURRENTLY on security_logs (each takes SHARE UPDATE EXCLUSIVE). Running
      // them as two un-awaited promises deadlocked at the PG level on ONE node, and
      // firing on every node's worker-1 (this block was NOT leader-gated, unlike the
      // schedulers below) deadlocked ACROSS nodes. Chain them (removes the same-node
      // race) and gate on leadership (removes the cross-node race) — matching the
      // singleton-scheduler pattern that follows.
      // VAPID setup is per PROCESS, not per leader: alerts are dispatched (and
      // /api/push/vapid-public-key is served) from whichever worker handled the
      // request; on every non-leader worker push reported "VAPID keys not
      // configured" and subscription got an empty key.
      initWebPush();
      {
        // A native iOS app's tokens are paged over APNs only with a push key; a
        // half-configured key is said here once rather than at every offense.
        const apns = describeApns();
        if (apns.configured) startLog.info(`Native iOS push: ${apns.detail}`);
        else if (apns.problem) startLog.warn(`Native iOS push disabled: ${apns.problem}`);
      }
      onBecomeLeader(() => {
        optimizeDatabase()
          .then(() => optimizeBrinIndexes())
          .catch((err: any) => startLog.error(`[DB-Optimize] Error: ${err?.message ?? String(err)}`, { stack: err?.stack }));
      });

      // Cluster-wide singleton schedulers — exactly one across the whole cluster,
      // not one per node. Gated on leadership (onBecomeLeader fires now on the
      // leader / single node, or on a later failover promotion). Partition manager,
      // rollup refresher, and HLL distinct rollup all UPSERT shared aggregate
      // tables; running them on every node duplicates the work and races.
      onBecomeLeader(() => startPartitionScheduler());
    onBecomeLeader(() => startContainmentLeaseSweep());
      onBecomeLeader(() => startRollupRefresher());
      onBecomeLeader(() => startDistinctRollupRefresher());
      // Scheduled compliance-report dispatch (isScheduled/scheduleFrequency were
      // persisted + shown in the UI but nothing generated/emailed them). Cluster
      // singleton — one node advances nextScheduledRun + emails, never per-node.
      onBecomeLeader(() => { initComplianceReportScheduler().catch((err: any) => startLog.warn(`[Compliance Scheduler] Init skipped: ${err?.message ?? String(err)}`)); });
      onLoseLeader(() => stopComplianceReportScheduler());
      // The vulnerability data (server/vulnerabilityDataScheduler.ts): the OSV mirror's
      // sync and the NVD product store's refresh — a cluster singleton, one node
      // downloads and ingests, the rest read what it wrote. An install's starter set
      // starts downloading here; quiet when nothing is due.
      onBecomeLeader(() => { stopVulnerabilityData = startVulnerabilityDataScheduler(); });
      onLoseLeader(() => { stopVulnerabilityData?.(); stopVulnerabilityData = null; });
      // Same singleton requirement: persistSystemMetrics appends per-tenant
      // system_metrics / system_health_metrics rows (no upsert), so it must run on
      // exactly one node, not every node's worker-1.
      onBecomeLeader(() => initSystemMetricsPersistence({ db, storage, schema, sql }));
    }

    // Seed AI harness task policies (no-op if already present) and warm hardware cache
    if (workerId() <= 1) {
      seedDefaultPolicies().catch((err: any) =>
        startLog.warn(`[AI Harness] Policy seeding skipped: ${err?.message ?? String(err)}`, { stack: err?.stack })
      );
      getHardwareProfile().catch((err: any) =>
        startLog.warn(`[AI Harness] Hardware profile warm-up skipped: ${err?.message ?? String(err)}`, { stack: err?.stack })
      );

      // Initialize scheduled report delivery — a cluster-wide singleton. On the
      // per-node worker gate this DELIVERED every scheduled report once PER NODE
      // (duplicate report emails to customers in a multi-node cluster). Gate on
      // leadership so exactly one node delivers.
      onBecomeLeader(() => {
        initReportScheduler().catch((err: any) =>
          startLog.warn(`[Report Scheduler] Init skipped: ${err?.message ?? String(err)}`, { stack: err?.stack })
        );
      });
      // …and stop on demotion, like the compliance scheduler: the 50 s claim
      // prevented double delivery, but a demoted ex-leader still rendered every
      // report (metrics + model call) before losing the claim.
      onLoseLeader(() => stopReportScheduler());
    onLoseLeader(() => stopContainmentLeaseSweep());

      // TimescaleDB hypertable (non-fatal if extension not installed)
      setupTimescaleDB().catch(err => startLog.warn(`TimescaleDB setup skipped: ${err?.message ?? String(err)}`, { stack: err?.stack }));
    }

    // Detect hardware (cached) then auto-discover all local AI servers
    // (Ollama, LM Studio, Jan, vLLM, llama.cpp, GPT4All, text-gen-webui)
    const hw = detectHardware();
    startLog.info("Hardware", {
      cpu: `${hw.cpu.model} (${hw.cpu.cores}c/${hw.cpu.threads}t)`,
      ramGB: +(hw.ramMB / 1024).toFixed(1),
      gpus: hw.gpus.length ? hw.gpus.map(g => g.name) : ['none'],
      backend: hw.recommendedAiBackend,
    });
    // The installer's retired stand-in AI left its model row behind, enabled and
    // pointing at a port nothing listens on (lib/aiModelReadiness.ts). Before
    // discovery, so a real local model is what gets assigned.
    try {
      const { retireMockAiRegistrations } = await import("./lib/aiModelReadiness");
      const { db } = await import("./db");
      const { aiModels } = await import("@shared/schema");
      const { eq } = await import("drizzle-orm");
      const gone = await retireMockAiRegistrations(await db.select().from(aiModels), async (id, note) => {
        await db.update(aiModels).set({ isEnabled: false, description: note }).where(eq(aiModels.id, id));
      });
      if (gone.length) startLog.warn(`AI models: disabled ${gone.length} registration(s) of the retired stand-in AI on 127.0.0.1:11435 — nothing answers there`);
    } catch (e: any) { startLog.warn(`AI models: could not check for the retired stand-in registration: ${e?.message ?? String(e)}`); }
    autoDiscoverLocalAi().then(async r => {
      if (r.serversFound > 0)
        startLog.info(`Local AI: ${r.serversFound} server(s), ${r.modelsRegistered} model(s) registered`);
      // OUT OF THE BOX. Task POLICIES seed above; task ASSIGNMENTS — the rows
      // that decide which model serves each of the 20 task types, and with what
      // instructions — were written by nothing but an admin filling in the form
      // twenty times. So a fresh install had a working discovered model and an
      // empty assignment table, and aiModelProvider.getClientForTask fell
      // through to the generic fallback on every call: the per-task system
      // prompts this product ships were never once used.
      //
      // Seeding changes no data flow — with no assignment that same model was
      // already serving the task via the fallback — it only lets the task have
      // its own instructions. It is idempotent, leaves any task that already
      // has a row alone, and is a no-op until an enabled model exists, so it is
      // safe on every boot. Runs AFTER discovery, which is what supplies the
      // model to assign on a first boot.
      const { ensureDefaultTaskAssignments } = await import("./aiTaskDefaults");
      for (const t of await storage.getTenants()) {
        try {
          const seeded = await ensureDefaultTaskAssignments(t.id);
          if (seeded.created > 0)
            startLog.info(`[AI Harness] assigned ${seeded.created} task(s) for tenant ${t.id}`);
        } catch (e: any) {
          startLog.warn(`[AI Harness] task assignment seeding failed for tenant ${t.id}: ${e?.message ?? String(e)}`);
        }
      }
    }).catch((e: any) => startLog.info(`Local AI discovery skipped: ${e?.message ?? String(e)}`));

    // Start custom parser engine (loads user-defined parsers, hooks into log pipeline)
    setCustomParserHook(tryCustomParsers, isBuiltInOverridden);
    startCustomParserRefresh();

    // Heavy background engines that write to shared tenant tables run on exactly
    // ONE process cluster-wide — running them on every worker (or every NODE)
    // causes duplicate writes / race conditions (UEBA anomalies, retention deletes,
    // tiering moves, community-sync fabrication, …). Gated on cluster leadership:
    // with election off this is the historical per-node worker-1 gate; with it on,
    // only the elected leader node runs the block (fires now if leader, or on a
    // later failover promotion). Staggered by 4s each to avoid pool exhaustion.
    onBecomeLeader(() => {
      let _delay = 0;
      const _stagger = (fn: () => void) => {
        const h = setTimeout(() => {
          // A node demoted before this fires already ran stopSingletonEngines (which
          // also clears _staggerTimers), but guard at fire time too: never launch a
          // singleton engine unless this node is still the leader.
          if (!isClusterLeader()) return;
          // A synchronous throw from a start* fn here escapes to uncaughtException
          // and (if the message isn't recoverable) KILLS the leader worker — one
          // bad engine start would take down the whole singleton set. Contain it:
          // a failed engine start is logged and the others still boot.
          try {
            fn();
          } catch (e: any) {
            startLog.error(`[startup] a leader singleton engine failed to start: ${e?.message ?? String(e)}`, { stack: e?.stack });
          }
        }, _delay);
        h.unref();
        _staggerTimers.push(h);
        _delay += 4_000;
      };

      // Start causality engine (attack chain discovery, 10-min cycle)
      _stagger(() => startCausalityEngine());

      // Start threat intelligence hub (IOC feed polling + log correlation, 30-min cycle)
      _stagger(() => startThreatIntelHub());

      // Detection content sources (community Sigma packs). Leader-gated like the
      // threat-intel hub: it polls remote sources and writes shared correlation
      // rules, so running it per-worker would poll each source N times and race
      // the same inserts.
      _stagger(() => startDetectionContentHub());

      // Configuration backup to Git. A run claims its tenant in the database, so
      // this is leader-started only to avoid N workers waking to find nothing due.
      _stagger(() => startConfigGitBackupScheduler());

      // Start source health monitor (detects silent/dead log sources, 5-min cycle)
      _stagger(() => startSourceHealthMonitor());

      // Continuous detection validation (opt-in DETECTION_VALIDATION=on): re-runs
      // the purple-team scenario library through the live pipeline and alerts when
      // a previously-firing detection silently breaks. Leader-only singleton.
      _stagger(() => startDetectionValidation());

      // Agent query packs: recurring live queries fanned out on their interval (leader-only; the answers are diffed into events wherever they land)
      _stagger(() => startAgentQueryPackScheduler());

      // Start cloud API poller (pull-based ingestion for cloud_api type sources, 60s cycle)
      _stagger(() => startCloudApiPoller());
      // CloudTrail + Azure are CLUSTER-SINGLETON, deliberately unlike the
      // worker-gated edrCollectors below. Their poll cursor lives in a SHARED
      // table, so running them on worker 1 of EVERY node means N nodes racing
      // the same watermark: each advances it past objects the others have not
      // read yet, and the losers' events are skipped for good. Leader-gating is
      // the only safe placement for a poller with shared cursor state.
      _stagger(() => startCloudTrailPollers());
      _stagger(() => startAzureCollectors());

      // Start saved search scheduler (runs scheduled ExQL queries every minute)
      _stagger(() => startSavedSearchScheduler());

      // Start adaptive AI resource manager
      _stagger(() => aiResourceManager.start());

      // Start UEBA behavior analysis engine (5-minute cycle)
      _stagger(() => startUebaEngine());

      // Start dark web / credential monitoring (15-minute scan cycle)
      _stagger(() => startDarkWebMonitor());

      // Clean up any SOAR executions orphaned by a previous crash (leader worker only)
      _stagger(() => { cleanupOrphanedExecutions().catch(() => {}); });

      // Register enabled cron-based SOAR playbooks only on the elected leader.
      // Reconciliation also applies playbook enable/disable and schedule edits.
      _stagger(() => startSoarScheduler());

      // Latch newly SLA-breached cases once a minute (durable timeline entry,
      // live case:sla-breached event, per-tenant digest notification) — before
      // this, a breach on an untouched case was invisible until someone opened
      // it. Leader-gated like every other shared-table writer.
      _stagger(() => startCaseSlaSweeper());

      // Ticket poll fallback (Jira / ServiceNow → case status for open cases
      // whose integration opts into polling; TICKET_SYNC_INTERVAL_MINUTES, 0
      // disables). Writes case status, so leader-only like the SLA sweeper.
      _stagger(() => startTicketSyncScheduler());

      // Expire waiting_approval SOAR executions past their playbook's
      // approvalTimeoutMinutes window (the knob was configurable + shown in the UI
      // but nothing enforced it — approvals lingered forever, and a late approval
      // could still fire stale containment actions). Minute-granular timeouts, so a
      // 5-minute sweep is ample; leader-gated like the other SOAR maintenance.
      _stagger(() => {
        expireStalePendingApprovals().catch(() => {});
        stopApprovalExpirySweep(); // clear any prior handle before re-arming (re-promotion)
        _approvalSweepTimer = setInterval(() => { expireStalePendingApprovals().catch(() => {}); }, 5 * 60_000);
        _approvalSweepTimer.unref?.();
      });

      // Start retention enforcement (hourly — deletes expired data per policy)
      _stagger(() => startRetentionEnforcement());

      // Once a day: which detections stopped being able to fire since the last
      // look — a technique that was covered and whose telemetry no longer
      // arrives. Leader-only, like every sweep that raises alerts.
      _stagger(() => startDetectionDecayWatch());

      // Start alert stitching engine (60-second cycle — groups alerts into offenses, runs SmartScore)
      _stagger(() => startAlertStitching());

      // Start storage tiering engine (hourly — defaults in shared/tierDefaults.ts: hot 7d → warm 30d → cold → frozen)
      _stagger(() => startStorageTiering());

      // Heal stored source='unknown' rows in the background (2k rows / 5 min,
      // leader only) — deliberately slow so it never competes with live ingest.
      _stagger(() => startUnknownSourceReattribution());

      // Start artifact lifecycle engine (correlation 5min, relevance decay + retention hourly, max 1yr)
      _stagger(() => startArtifactLifecycle());

      // Probe platform health (disk, DB, ClickHouse, ingestion) and alert
      // operators on problems/recoveries via notification channels + email.
      _stagger(() => startMaintenanceMonitor());

      // Expire stale active-response actions (pending/sent past their TTL) so
      // a long-offline endpoint agent never executes a stale privileged
      // command. Runs every minute; safety-critical, so it's cheap and steady.
      _stagger(() => {
        const sweep = () => {
          // An expired action NEVER RAN. The operator (or the playbook) that
          // dispatched it saw "dispatched" and nothing since; the row quietly
          // flipped to 'expired' and the count returned here used to be thrown
          // away by this very line. That is the third face of the same defect
          // the containment work fixed: an action that failed on the endpoint
          // now alerts, and an action the endpoint never collected did not.
          // It is also the LIKELIER case — the reason you are isolating a host
          // is often the same reason its agent has stopped answering.
          storage.expireStaleAgentActions()
            .then((expired) => alertOnExpiredActions(storage as any, expired, startLog))
            .catch(() => {});
          // Same cadence for stale live queries (pending/sent past TTL) so a
          // long-offline endpoint never answers a stale question.
          storage.expireStaleAgentQueries().catch(() => {});
          // Fleet health SLA (Wave 8b): flag agents that missed their heartbeat
          // window as 'stale' and raise transition-debounced alerts through the
          // normal alert pipeline. Degraded-from-heartbeat + optional
          // auto-quarantine of reachable, tamper-flagged agents also run here.
          sweepAgentHealth({ storage: storage as any, log: (m, meta) => startLog.info(`[fleet-health] ${m}`, meta) })
            .catch((e: any) => startLog.error(`[fleet-health] sweep failed: ${e?.message ?? String(e)}`));
          // Advance staged fleet-update rollouts: settle what moved, and
          // release the next wave only once the last one came back healthy.
          // Everything it needs is in the database, so a restart mid-rollout
          // resumes where it stopped instead of abandoning it half-applied.
          rolloutTick({ storage: storage as any, log: (m, meta) => startLog.info(`[rollout] ${m}`, meta) })
            .catch((e: any) => startLog.error(`[rollout] tick failed: ${e?.message ?? String(e)}`));
        };
        sweep();
        _agentSweepTimer = setInterval(sweep, 60_000);
        _agentSweepTimer.unref?.();
      });

      // Auto-discover assets from ingested log IPs every 5 minutes
      _stagger(() => startAssetDiscovery(5 * 60 * 1000));

      // Score asset risk (criticality × alert activity × exposure) every 15 minutes
      _stagger(() => scheduleAssetRiskScoring());

      // Start attack chain predictor (5-minute cycle — groups alerts into kill chains, predicts next moves)
      _stagger(() => startAttackChainAnalyzer());

      // Start federated instance ping cycle (5-minute cycle — health checks remote ExSIEM instances)
      _stagger(() => startFederatedPingCycle());

      // Start community threat intel sync (30-minute cycle — syncs IOCs with community network)
      _stagger(() => startCommunitySyncCycle());

      // Start supply chain risk monitor (15-minute scan cycle)
      _stagger(() => startSupplyChainMonitor());

      // Start Zero Trust posture scheduler (weekly assessment cycle)
      _stagger(() => startZeroTrustScheduler());

      // Initialize Web Push (VAPID key setup)
      initPushSchema().catch(() => {});

      // Retry any registration pings that failed during a previous startup
      // (e.g. install done offline, internet restored later)
      retryPendingPings().catch(() => {});

      // Start cluster node health monitor (marks stale ingest nodes offline).
      // _stagger's try/catch contains a synchronous throw only; these two
      // starters are async, so their rejection is caught here and logged the
      // same way — one failed engine start must not be an unhandled rejection.
      const staggerLog = (what: string) => (e: any) =>
        startLog.error(`[startup] ${what} failed to start: ${e?.message ?? String(e)}`, { stack: e?.stack });
      _stagger(() => { startNodeHealthMonitor().catch(staggerLog("node health monitor")); });

      // Initialize AI endpoint pool (multi-server load balancer)
      initAILoadBalancer();

      // Start fleet monitor (polls all nodes every 30s for metrics)
      _stagger(() => { startFleetMonitor().catch(staggerLog("fleet monitor")); });

      // Start update checker (polls GitHub releases every 6h)
      _stagger(() => initUpdateChecker());

      // Start predictive breach likelihood scheduler (5-minute cycle)
      _stagger(() => startBreachLikelihoodScheduler());

      // Start IOC enrichment worker (10-second cycle, enriches recent source IPs)
      _stagger(() => startEnrichmentWorker());

      // Audit-trail tamper-evidence: periodically seal what has been written and
      // sign the seal with a key that is NOT in the database, so an attacker who
      // reaches the DB cannot quietly rewrite the record of what they did.
      // Leader-gated with the rest — two nodes sealing concurrently would race the
      // checkpoint watermark and produce overlapping ranges.
      _stagger(() => startAuditSealer());
    });

    // Failover safety: if this node is demoted (lock lost / DB blip / a peer wins
    // re-election), stop every singleton engine started above so the demoted node
    // stops racing the new leader on shared tenant tables. No-op when leader
    // election is disabled (onLoseLeader never fires — the historical worker-1
    // gate has no demotion event).
    onLoseLeader(() => {
      startLog.warn("[Leader] lost leadership — stopping cluster-singleton engines");
      void stopSingletonEngines();
    });

    // Start EDR / cloud pull integrations (scheduled pollers, worker 1 only)
    if (wid === 0 || wid === 1) {
      startEdrCollectors();
    }

    // Start ingest-mode heartbeat + log forwarding (only runs when EXSIEM_MODE=ingest)
    startHeartbeatCycle();

    // F-001: do NOT bind the telemetry listeners until the built-in correlation
    // rules are seeded AND loaded into the in-memory cache. Otherwise a fresh
    // install accepts syslog/NetFlow the pipeline can't yet evaluate (persisted
    // but never correlated — a permanent detection blind window). ensureRulesLoaded
    // force-loads the cache (bypassing the 120s interval) and, on follower workers,
    // waits for the leader's seed to land in the DB. It fails OPEN after its
    // timeout so a broken seed can't wedge boot — the readiness probe stays 503
    // (see server/routes/health.ts) until rules are actually present.
    // The syslog listeners open BEFORE that wait, holding what they accept: a
    // UDP sender has no retry, and with the port closed until the rules loaded
    // every restart discarded up to a minute of logs. Held lines are journaled
    // and processed when the hold is released below — so F-001 still holds
    // (nothing is processed against a library that is not there yet) and the
    // log is not lost to keep it. See "Accepting before the pipeline is ready"
    // in syslogServer.ts.
    provideLocalListenersDown(() => getSyslogListenerState().down.length);
    startIngestLedger();
    startSourceClockWatch();
    startAlertSealer({ listen: workerId() <= 1 });   // one process per node listens for new alerts; every process keeps the timer
    void import("./ruleRetro").then((m) => m.ensureRuleRetroTable()).catch(() => {});
    setCycleWatchLogger((m) => log(m, "cycle-watch"));
    if (shouldBindIngestListeners()) startSyslogServer({ held: true });
    const _rulesReady = await ensureRulesLoaded();
    if (!_rulesReady) {
      startLog.warn("[startup] correlation rules not loaded before listener bind — telemetry listeners starting anyway; readiness stays not-ready until rules load");
    }

    // AI-agent containment. Deliberately PER PROCESS, not leader-gated: every
    // worker enforces revocation on its own requests, so each needs its own local
    // mirror of the durable list. A leader-only refresh would leave followers
    // enforcing a stale — or, before the first load, an absent — revocation set,
    // which is exactly the per-process blind spot this codebase keeps removing.
    // Until a worker's first successful read, agent-type revocation fails CLOSED.
    ensureRevocationTable()
      .then(() => startRevocationRefresh())
      .catch((err: any) => {
        // Leave the refresher running anyway: it retries on its interval, and the
        // fail-closed rule means the agent stays halted until a read succeeds.
        startLog.error(`[AI containment] revocation table init failed — agent actions stay halted until it recovers: ${err?.message ?? String(err)}`);
        startRevocationRefresh();
      });

    // Housekeeping for the agent identity system. Each sweep is individually
    // bounded (the modules cap how much they scan per call), and each is wrapped
    // so one failing sweep cannot stop the others or kill the interval. None of
    // them is load-bearing for correctness: reads filter by timestamp and the
    // in-memory stores are capped, so a sweep that never runs costs memory, not
    // a wrong decision.
    const startAgentIdentitySweeps = () => {
      const t = setInterval(() => {
        void sweepExpiredInstances().catch((e: any) =>
          startLog.warn(`[AI identity] instance sweep failed: ${e?.message ?? String(e)}`));
        try { sweepExpiredInstanceKeys(); } catch (e: any) {
          startLog.warn(`[AI identity] key sweep failed: ${e?.message ?? String(e)}`);
        }
        try { sweepBehaviorWindows(); } catch (e: any) {
          startLog.warn(`[AI identity] behaviour sweep failed: ${e?.message ?? String(e)}`);
        }
      }, 5 * 60 * 1000);
      t.unref?.();
    };

    // Agent identity system tables, per process for the same reason as the
    // revocation mirror above: every worker verifies its OWN requests, so every
    // worker needs the instance registry, the token log and the decision trail.
    // A failure here is logged and left: the gateway denies while the tables are
    // unreadable, which halts side effects rather than waving them through.
    //
    // ORDERING: this block does not depend on the revocation setup above having
    // FINISHED, but the subsystem it starts does depend on it having RUN.
    // issueAttestation() consults isRevoked(), which fails closed until the
    // mirror has loaded once — so until that first refresh lands, every
    // attestation is correctly refused with "revocation list unavailable" and no
    // agent can take a side-effecting action. That is the right direction and
    // costs nothing here, because attestation only happens on a request, long
    // after both have settled. It is stated because the failure it produces reads
    // like a broken identity system rather than a revocation mirror that has not
    // loaded yet: do not move the revocation setup below this without
    // understanding that a startup-time attestation would then refuse.
    Promise.all([ensureAgentServiceTables(), ensureDecisionTable()])
      .then(() => startAgentIdentitySweeps())
      .catch((err: any) => {
        startLog.error(`[AI identity] table init failed — agent side effects stay refused until it recovers: ${err?.message ?? String(err)}`);
        startAgentIdentitySweeps();
      });

    // The high-volume network listeners bind ONLY on workers that are not
    // serving the API. Correlation is CPU-bound and single-threaded per worker,
    // so a worker draining the firehose cannot answer HTTP promptly — measured
    // at 2,000 EPS, requests landing on the ingesting worker took seconds while
    // the identical query took 3 ms in Postgres. With CLUSTER_WORKERS=1 (or
    // INGEST_WORKERS=0) the role is "combined" and behaviour is unchanged.
    if (shouldBindIngestListeners()) {
      // NetFlow/IPFIX collector (UDP 2055 + 4739, SO_REUSEPORT across ingest workers)
      startNetflowCollector();

      // Syslog receiver (UDP + TCP, SO_REUSEPORT allows every ingest worker to
      // bind). Already listening since before the rules wait; this ends the hold
      // (and starts the listeners on a path that did not open them early).
      startSyslogServer();
      releaseSyslogHold(_rulesReady ? "the rule library is loaded" : "the rule library did not load in time");
    }

    // Elastic Beats / Lumberjack listener (Filebeat, Winlogbeat, …). A network
    // LISTENER, so every worker binds via SO_REUSEPORT exactly like syslog above
    // — the kernel load-balances connections and more workers means more
    // capacity. ON by default (BEATS_ENABLED=false turns it off) and, like
    // syslog, unauthenticated unless BEATS_SHARED_TOKEN / BEATS_TLS_CLIENT_CA /
    // BEATS_REQUIRE_SOURCE_MATCH is set — enforceStartupSecurity warns at boot.
    if (shouldBindIngestListeners()) startBeatsReceiver();

    // Server-side file tailer. Gated to ONE worker per NODE — not leader-gated:
    // the files are host-local, so every node must tail its own, but two workers
    // on the SAME host tailing one file would double-ingest every line.
    if (wid === 0 || wid === 1) {
      startFileTailer();
    }

    // Start OTLP exporter (egress) — forwards detection alerts to an external
    // OTEL collector as OTLP logs. No-op unless ENABLE_OTLP_EXPORT=true.
    try { const { startOtlpExporter } = await import("./otlpExporter"); startOtlpExporter(); }
    catch (e: any) { startLog.warn(`OTLP exporter start failed: ${e?.message ?? String(e)}`); }

    // Publish this worker's rate-limit counts so the fleet enforces ONE copy of
    // each configured limit instead of one per worker. No-op single-process.
    startRateSync();

    // Report this worker's batch-writer stats to the cluster primary every 5 seconds.
    // reportWorkerStats ends in process.send(); during an IPC-channel teardown
    // (worker respawn/shutdown race) that throws ERR_IPC_CHANNEL_CLOSED
    // SYNCHRONOUSLY — not a recoverable pattern, so it would reach
    // uncaughtException and exit(1). Guard it: a dropped stats frame is harmless.
    setInterval(() => {
      try {
        const s = batchLogWriter.getStats();
        reportWorkerStats({
          eps:           s.eventsPerSecond,
          peakEps:       s.peakEps,
          totalEnqueued: s.totalEnqueued,
          totalWritten:  s.totalWritten,
          totalDropped:  s.totalDropped,
          // Each worker spools to its own directory, so the node-wide spool
          // picture only exists once the primary sums these.
          totalSpooled:         s.totalSpooled,
          spoolDroppedDiskFull: s.spoolDroppedDiskFull,
          spoolBytes:           s.spoolBytes,
          notifySuppressed:     getNotificationsSuppressed(),
          // Ingest-node forward-buffer loss is per-worker module state, so it has
          // to travel the same IPC path as the spool counters — otherwise the
          // node-wide SLO series would report whichever worker happened to serve
          // the scrape, and jitter between scrapes reads as a counter reset.
          forwardDropped:       getForwardBufferDropped(),
          // A listener that could not bind is retried; until it is open the
          // node's ingest health has to say so, from whichever worker is asked.
          syslogListenersDown:  getSyslogListenerState().down.length,
          // Detection-pipeline counters travel the same IPC path and for the same
          // reason: the pipeline runs in whichever worker ingested, so a poll of
          // /api/system-status served by an API worker read all zeros — and with
          // several workers the panel flapped between the real numbers and zero
          // from one refresh to the next.
          ...getPipelineStats(),
        });
      } catch {
        // IPC channel closed during teardown — drop this frame (never fatal).
      }
    }, 5_000).unref();

    // How long the shutdown waits on the OTLP/HEC/webhook export flush before giving up
    // on it. It is the only drain whose peer is somebody else's server.
    const OTLP_SHUTDOWN_FLUSH_MS = 5_000;

    // Graceful shutdown — stop all engines and flush buffers before exit.
    // A hard-exit safety net fires after 15s so a hung stop()/flush doesn't
    // pin the process forever (systemd would kill it eventually but the
    // explicit floor lets the operator see the abnormal shutdown in logs).
    let shuttingDown = false;
    const gracefulShutdown = async (signal: string) => {
      // A second signal while the stop is running is ignored, not obeyed. See
      // the handlers below for why one always arrives.
      if (shuttingDown) return;
      shuttingDown = true;
      log(`${signal} received — stopping all engines...`);

      // Stop accepting NEW connections immediately so a rolling restart / systemd
      // stop drains cleanly. Without this the listener kept accepting throughout
      // the up-to-30s teardown and in-flight requests were severed by the final
      // process.exit. Existing connections keep working until the engines finish.
      try { server.close(); } catch (e: any) { log(`server.close failed: ${e?.message ?? String(e)}`); }

      // Force-exit if shutdown takes more than 30 seconds
      const shutdownTimer = setTimeout(() => {
        log("Shutdown timeout exceeded — forcing exit");
        closeSyslogIntakeNow();
        process.exit(1);
      }, 30_000).unref();

      // Stop background engines first (they write to DB)
      const { stopAlertStitching } = await import("./alertStitchingEngine");
      const { stopArtifactLifecycle } = await import("./artifactLifecycle");
      const { stopStorageTiering } = await import("./storageTieringEngine");
      const { stopRetentionEnforcement } = await import("./retentionEngine");
      const { stopUebaEngine } = await import("./uebaEngine");
      const { stopDarkWebMonitor } = await import("./darkWebMonitor");
      const { stopCustomParserRefresh } = await import("./customParserEngine");
      const { stopCausalityEngine } = await import("./causalityEngine");
      const { stopThreatIntelHub } = await import("./threatIntelHub");
      const { stopDetectionContentHub } = await import("./detectionContentHub");
      const { stopSavedSearchScheduler } = await import("./savedSearches");

      const engineStops: Array<[string, () => void]> = [
        ["sourceReattribution", stopUnknownSourceReattribution],
        ["alertStitching",    stopAlertStitching],
        ["artifactLifecycle", stopArtifactLifecycle],
        ["storageTiering",    stopStorageTiering],
        ["retentionEnforcement", stopRetentionEnforcement],
        ["detectionDecayWatch", stopDetectionDecayWatch],
        ["uebaEngine",        stopUebaEngine],
        ["darkWebMonitor",    stopDarkWebMonitor],
        ["customParserRefresh", stopCustomParserRefresh],
        ["causalityEngine",   stopCausalityEngine],
        ["threatIntelHub",    stopThreatIntelHub],
        ["detectionContentHub", stopDetectionContentHub],
        ["configGitBackup",   stopConfigGitBackupScheduler],
        ["sourceHealthMonitor", stopSourceHealthMonitor],
        ["detectionValidation", stopDetectionValidation],
        ["cloudApiPoller",    stopCloudApiPoller],
        ["cloudTrailPollers", stopCloudTrailPollers],
        ["azureCollectors",   stopAzureCollectors],
        ["savedSearchScheduler", stopSavedSearchScheduler],
        ["ticketSyncScheduler", stopTicketSyncScheduler],
        ["edrCollectors",     stopEdrCollectors],
        ["aiResourceManager", () => aiResourceManager.stop()],
      ];

      for (const [name, stop] of engineStops) {
        try { stop(); } catch (e: any) {
          log(`Engine stop failed (${name}): ${e?.message ?? String(e)}`);
        }
      }

      // Stop the ingest PRODUCERS first so no new events enter the writer's
      // lanes after we flush/spill them. The netflow collector's stop awaits its
      // own buffer flush (up to 200 rows / a pending 500ms timer) — otherwise
      // process.exit fired before that timer and every graceful shutdown lost the
      // buffered flows; the syslog stop closes the UDP/TCP sockets + Piscina pool
      // so late parser callbacks can't enqueue into lanes whose timers are cleared.
      try {
        const { stopNetflowCollector } = await import("./netflowCollector");
        await stopNetflowCollector();
      } catch (e: any) { log(`netflowCollector stop failed: ${e?.message}`); }
      try {
        const { stopSyslogServer } = await import("./syslogServer");
        // Awaited, as the comment above requires: the stop drains the buffered
        // lines through the pool and destroys it. Unawaited, the flush below ran
        // while that drain was still enqueueing, and this catch never saw a
        // failure because a rejected promise does not throw into it.
        await stopSyslogServer();
      } catch (e: any) { log(`syslogServer stop failed: ${e?.message}`); }
      // Beats + file tailer are ingest PRODUCERS: stop them here, before the
      // batch writer is flushed, so nothing new enters the lanes afterwards.
      // The tailer persists its (inode,offset) registry on stop, which is what
      // makes a restart resume instead of re-reading or skipping.
      try { await stopBeatsReceiver(); } catch (e: any) { log(`beatsReceiver stop failed: ${e?.message}`); }
      try { await stopFileTailer(); } catch (e: any) { log(`fileTailer stop failed: ${e?.message}`); }
      try {
        const { stopOtlpGrpcServer } = await import("./otlpGrpc");
        stopOtlpGrpcServer();
      } catch (e: any) { log(`otlpGrpc stop failed: ${e?.message}`); }
      try {
        // The exporter batches alerts per destination and ships them on a timer.
        // stopOtlpExporter() flushes too, but it is synchronous and can only drop the
        // promise, so the batch raced process.exit and a restart lost whatever had not
        // been shipped. This is the one drain that talks to a THIRD PARTY rather than to
        // our own database, so it gets its own deadline: processRetries() walks the due
        // retry entries serially, each bounded only by its destination's timeoutMs
        // (OTLP_EXPORT_TIMEOUT_MS, 5s), so a collector that has been down long enough to
        // build a backlog could otherwise spend the whole 30s force-exit budget and turn
        // a clean restart into an unclean one. Best-effort and bounded beats both losing
        // the batch silently and holding the stop open.
        const { stopOtlpExporter, flushOtlpExport } = await import("./otlpExporter");
        let flushed = false;
        await Promise.race([
          flushOtlpExport().then(() => { flushed = true; }),
          new Promise<void>((r) => setTimeout(r, OTLP_SHUTDOWN_FLUSH_MS).unref()),
        ]);
        if (!flushed) log(`otlpExporter flush did not finish within ${OTLP_SHUTDOWN_FLUSH_MS} ms — the undelivered batch is left to the spool/retry queue`);
        stopOtlpExporter();
      } catch (e: any) { log(`otlpExporter stop failed: ${e?.message}`); }

      // Stop WebSocket server and ingest forwarder before log writer
      try { wsManager.shutdown(); } catch (e: any) { log(`wsManager shutdown failed: ${e?.message}`); }
      try {
        const { stopIngestForwarder } = await import("./ingestForwarder");
        stopIngestForwarder();
      } catch (e: any) { log(`ingestForwarder stop failed: ${e?.message}`); }
      // Stop the durable ingest-queue drain. In-flight rows are safe: the drain
      // move is an atomic CTE, so anything not yet committed stays queued in
      // Postgres and is redelivered when a drainer next runs. No-op when off.
      try {
        const { stopIngestQueueDrain } = await import("./ingestQueueDrain");
        stopIngestQueueDrain();
      } catch (e: any) { log(`ingestQueueDrain stop failed: ${e?.message}`); }
      try {
        const { stopCapacityMonitor } = await import("./capacityMonitor");
        stopCapacityMonitor();
      } catch (e: any) { log(`capacityMonitor stop failed: ${e?.message}`); }
      // Release cluster leadership so a peer promotes immediately (don't wait for
      // the DB session to time out).
      // Stop every leader-gated singleton BEFORE releasing the lock. Releasing
      // first let a peer promote and start its sealer/rollups/schedulers while
      // this node's timers kept firing until process.exit — the split-brain the
      // leadership gate exists to prevent, on every rolling restart.
      try { await stopSingletonEngines(); } catch (e: any) { log(`stopSingletonEngines during shutdown failed: ${e?.message}`); }
      try { stopLeaderElection(); } catch (e: any) { log(`leaderElection stop failed: ${e?.message}`); }

      // Drain queued AI verdicts before the writer, while ClickHouse is still
      // reachable. queueAIEnrichment coalesces into an in-memory Map flushed on a
      // timer, so up to CH_ENRICH_MAX_PENDING (20k) classifier verdicts sat there
      // with nothing to persist them on shutdown — every restart and every deploy
      // silently discarded them, and the affected rows keep ai_category='' with
      // no record that a verdict was ever reached.
      try {
        const { clickhouse } = await import("./clickhouseClient");
        if (clickhouse.isEnabled) {
          const n = await clickhouse.flushEnrichment();
          if (n > 0) log(`Flushed ${n} pending AI enrichment verdict(s) to ClickHouse`);
          const left = clickhouse.enrichmentStats.pending;
          if (left > 0) log(`WARNING: ${left} AI enrichment verdict(s) could not be flushed and are lost`);
        }
      } catch (e: any) { log(`AI enrichment flush failed: ${e?.message ?? String(e)}`); }

      // Flush and stop log writer last (it needs DB connection)
      let ackedEventsLost = 0;
      try {
        await batchLogWriter.flushAll();
        // Zero-drop: anything that couldn't be flushed (DB down at shutdown) is
        // spilled to the durable spool so it survives the restart and replays at
        // boot. No-op when the spool is disabled (production defaults it ON —
        // see batchLogWriter's SPOOL_ENABLED, B42-P1-01).
        const spilled = batchLogWriter.spillAllLanes();
        if (spilled > 0) log(`Spilled ${spilled} unflushed events to the durable ingest spool`);
        // B42-P1-01: whatever is STILL buffered here was acknowledged to a
        // sender and is about to die with the process. That must never look
        // like a clean shutdown — report the backlog and exit unclean so
        // supervisors and operators see the loss instead of a green restart.
        ackedEventsLost = batchLogWriter.pendingBufferedCount();
        batchLogWriter.stop();
        // The ledger's last counts, after the writer's last flush and spill.
        stopIngestLedger(); await flushIngestLedger().catch(() => {}); await flushIngestRefusals().catch(() => {});
        stopSourceClockWatch(); await flushSourceClocks().catch(() => {});
        await stopAlertSealer().catch(() => {});
      } catch (e: any) { log(`batchLogWriter flush failed: ${e?.message}`); }

      // IOC detection counters are coalesced in memory between flush windows
      // (see queueIocDetectionBump). A clean stop writes whatever is pending so
      // a planned restart never costs an operator their hit counts.
      try {
        const { flushIocDetectionBumps } = await import("./realtimePipeline");
        await flushIocDetectionBumps();
      } catch (e: any) { log(`IOC counter flush failed: ${e?.message}`); }

      // Threshold-rule matches are counted in memory for up to THRESHOLD_FLUSH_MS
      // before the streaming engine writes them (server/thresholdCounters.ts). A
      // clean stop writes the pending buckets, checks the touched keys and lets
      // any crossing fire, so a planned restart never drops the last events of
      // a window — the one case a threshold rule cannot afford to lose.
      try {
        const { flushThresholdCounters, stopThresholdCounters } = await import("./thresholdCounters");
        await flushThresholdCounters();
        stopThresholdCounters();
      } catch (e: any) { log(`threshold counter flush failed: ${e?.message}`); }

      // The host and user names Log Search suggests are collected in memory
      // between 15-second writes (server/observedValues.ts), and the flushAll
      // above has just noted the last of them. Written here, awaited, before the
      // audit drain below.
      try {
        const { flushObservedValues } = await import("./observedValues");
        await flushObservedValues();
      } catch (e: any) { log(`observed-names flush failed: ${e?.message}`); }

      // Log→offense evidence mappings deferred by the FK race (offenseEvidence.ts):
      // a single-event rule that fires BEFORE its log is written queues the mapping and
      // the next batch flush reconciles it. The last batch of a shift has no next flush,
      // so those offenses kept an evidence row short and a log_count that did not match
      // what the analyst could open. The flush above committed the logs, so this is the
      // moment the queue can still land.
      try {
        const { drainPendingOffenseMappings } = await import("./offenseEvidence");
        await drainPendingOffenseMappings();
      } catch (e: any) { log(`offense-mapping reconcile during shutdown failed: ${e?.message}`); }

      // API-key usage is coalesced per key for API_KEY_USAGE_FLUSH_MS before it reaches
      // api_keys.usage_count / last_used_at. A restart inside that window used to drop it,
      // which shows up as a key that looks unused — the signal an operator revokes on.
      try {
        const { flushApiKeyUsage } = await import("./apiKeyService");
        await flushApiKeyUsage();
      } catch (e: any) { log(`API-key usage flush failed: ${e?.message}`); }

      // Notifications dropped by the per-tenant rate cap are counted in memory and
      // reported once a minute. A restart in that minute was the one case where the
      // operator's pages were suppressed AND the record of the suppression was too.
      try {
        const { flushNotificationSuppression } = await import("./realtimePipeline");
        flushNotificationSuppression();
      } catch (e: any) { log(`notification-suppression report failed: ${e?.message}`); }

      // LAST of the DB writes, because every step above can still emit one. auditLog()
      // registers its durable write synchronously and never awaits it, so the row for a
      // compliance-critical event (an export, a lockdown, a retention change, a user
      // deleted) lands milliseconds after the response — and a SIGTERM in those
      // milliseconds left the event in winston only, missing from the
      // security_audit_events table the audit UI and compliance queries read. That is
      // the table's whole reason to exist, so the drain belongs in every planned stop.
      try {
        const { awaitPendingAuditWrites } = await import("./security");
        await awaitPendingAuditWrites();
      } catch (e: any) { log(`pending audit-write drain failed: ${e?.message}`); }

      clearTimeout(shutdownTimer);
      if (ackedEventsLost > 0) {
        log(`SHUTDOWN LOSS: ${ackedEventsLost} acknowledged event(s) could not be persisted or spooled ` +
          `(DB unreachable and spool disabled/full) — exiting UNCLEAN so this is never mistaken for a clean stop. ` +
          `Enable INGEST_SPOOL_ENABLED (production default) to make shutdown lossless.`);
        await closeSyslogIntake();
        process.exit(1);
      }
      log("All engines stopped — exiting");
      // A planned heap recycle (cluster.ts startHeapGuard) arrives here through
      // SIGTERM so the flush/spill above runs; exit with ITS code so the
      // primary respawns the slot instead of reading a clean stop.
      // The UDP syslog socket was left open through all of the above, journaling
      // what arrived; it closes here, as the last thing this process does.
      await closeSyslogIntake();
      process.exit(plannedExitCode() ?? 0);
    };
    // A signal handler cannot be awaited. gracefulShutdown catches each step's
    // failure itself and ends in process.exit either way, so the promise is
    // deliberately dropped here.
    //
    // Handled every time, not once. A worker is signalled TWICE on an ordinary stop: systemd
    // (KillMode=control-group, the default) and `docker stop` under dumb-init
    // signal every process in the group, and the primary forwards the signal to
    // its workers as well. With process.once() the first SIGTERM started the stop and
    // removed the handler, and the second took Node's default action — the
    // worker was killed mid-flush, by a signal, so not even the "exit" spill
    // below ran. Measured with two workers: both gone 95 ms after SIGTERM, one
    // of them "exited (SIGTERM)", and every line accepted in the 2.6 s before
    // the stop was missing afterwards.
    // From here the stop signal runs the full stop (see onStopSignal, at the
    // top of startServer, for why the listener itself is not replaced).
    onStopSignal = (signal) => { void gracefulShutdown(signal); };
    // Last line of defence: if this process is ended by anything that bypasses
    // the graceful path (the cluster child's exit(0) when the primary's IPC
    // channel closes, an unexpected process.exit), spill the lanes to the
    // durable spool synchronously so acknowledged events survive the restart.
    process.on("exit", () => {
      try {
        const spilled = batchLogWriter.spillPendingToSpoolSync();
        if (spilled > 0) log(`Spilled ${spilled} buffered event(s) to the durable spool at process exit`);
      } catch { /* exiting — nothing else to do */ }
    });
  };

  server.listen({ port: _listenPort, host: _listenHost, reusePort: REUSE_PORT && _role !== "ingest" }, () => {
    void onListening();
  });
}

// Launch using cluster manager (handles forking, worker monitoring, and restart)
startCluster(startServer);
