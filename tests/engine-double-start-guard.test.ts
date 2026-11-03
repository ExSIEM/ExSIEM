/**
 * Every background-engine start function must carry a double-start guard
 * (item #188, defense-in-depth).
 *
 * Most engines already guarded against being started twice (an interval-handle
 * check like `if (_timer) return;` or a started-flag); a minority did not, so a
 * double invocation (hot-reload, re-entrant boot path, future refactor) would
 * spawn duplicate timers/listeners — duplicate work, duplicate alerts, and in
 * the reuseAddr/reusePort socket engines (syslog, netflow) duplicate INGESTION
 * of every datagram. This pins the full inventory: each start function's body
 * must contain its guard, so removing one (or adding a new unguarded copy of a
 * pinned engine) fails the suite.
 *
 * Source-invariant by design — these functions bind sockets / take DB handles
 * at import time, so importing them all in one process is not practical.
 * Run: npx tsx tests/engine-double-start-guard.test.ts
 */
import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";

const __dirname = dirname(fileURLToPath(import.meta.url));
const serverDir = join(__dirname, "..", "server");
let passed = 0, failed = 0;
function ok(cond: any, msg: string) {
  if (cond) { passed++; console.log(`  ✅ ${msg}`); }
  else { failed++; console.log(`  ❌ FAIL: ${msg}`); }
}

/** Slice a file from the start-function declaration to the next top-level export (or +6000 chars). */
function fnBody(file: string, fn: string): string {
  const src = readFileSync(join(serverDir, file), "utf8");
  const m = src.match(new RegExp(`export (?:async )?function ${fn}\\(`));
  if (!m || m.index === undefined) return "";
  const rest = src.slice(m.index);
  const next = rest.slice(10).search(/\nexport /);
  return next === -1 ? rest.slice(0, 6000) : rest.slice(0, next + 10);
}

// (file, startFunction, guard regex the body must contain, [guard must precede this await])
const ENGINES: Array<[string, string, RegExp, RegExp?]> = [
  // ── previously guarded (pinned so the convention can't regress) ───────────
  ["retentionEngine.ts", "startRetentionEnforcement", /if \(retentionTimer\) return/],
  ["communityThreatNetwork.ts", "startCommunitySyncCycle", /if \(syncInterval\) return/],
  ["cloudApiPoller.ts", "startCloudApiPoller", /if \(_pollTimer\) return/],
  ["uebaEngine.ts", "startUebaEngine", /if \(cycleTimer\) return/],
  ["otlpGrpc.ts", "startOtlpGrpcServer", /if \(server\) return/],
  ["detectionValidation.ts", "startDetectionValidation", /if \(timer\) return/],
  ["iocEnrichmentService.ts", "startEnrichmentWorker", /if \(workerInterval\) return/],
  ["capacityMonitor.ts", "startCapacityMonitor", /if \(_timer\) return/],
  ["dbOptimize.ts", "startPartitionScheduler", /if \(_partitionTimer\) return/],
  ["otlpExporter.ts", "startOtlpExporter", /exporterStarted/],
  ["sourceHealthMonitor.ts", "startSourceHealthMonitor", /if \(monitorTimer\) return/],
  ["assetDiscovery.ts", "startAssetDiscovery", /if \(_timer\) return/],
  ["sourceConfigCache.ts", "startSourceConfigCache", /if \(_timer\) return/],
  ["edrCollectors.ts", "startEdrCollectors", /if \(_running\) return/],
  ["storageTieringEngine.ts", "startStorageTiering", /if \(tieringTimer\) return/],
  ["deceptionEngine.ts", "startHoneyTokenScanner", /if \(_honeyTokenTimer\) return/],
  ["maintenanceMonitor.ts", "startMaintenanceMonitor", /if \(_timer\) return/],
  ["breachLikelihoodEngine.ts", "startBreachLikelihoodScheduler", /if \(schedulerTimer\) return/],
  ["fleetMonitor.ts", "startFleetMonitor", /if \(monitorTimer\) return/, /await ensureNodeMetricsTable/],
  ["supplyChainMonitor.ts", "startSupplyChainMonitor", /if \(scanTimer\) return/],
  ["attackChainPredictor.ts", "startAttackChainAnalyzer", /if \(analyzerTimer\) return/],
  ["realtimePipeline.ts", "startReferenceSetRefresher", /if \(_refSetTimer\) return/],
  ["federatedSearch.ts", "startFederatedPingCycle", /if \(pingTimer\) return/],
  // ── guards added by item #188 (the fix under test) ────────────────────────
  ["ingestForwarder.ts", "startHeartbeatCycle", /if \(heartbeatInterval\) return/],
  ["huntWorkbenchRoutes.ts", "startHuntScheduler", /if \(huntSchedulerTimer\) return/],
  ["savedSearches.ts", "startSavedSearchScheduler", /if \(schedulerTimer\) return/],
  ["artifactLifecycle.ts", "startArtifactLifecycle", /if \(correlationTimer \|\| lifecycleTimer\) return/],
  ["darkWebMonitor.ts", "startDarkWebMonitor", /if \(scanTimer\) return/],
  ["customParserEngine.ts", "startCustomParserRefresh", /if \(refreshTimer\) return/],
  ["rollupRefresher.ts", "startRollupRefresher", /if \(_timer\) return/],
  ["distinctRollupRefresher.ts", "startDistinctRollupRefresher", /if \(_timer\) return/],
  ["causalityEngine.ts", "startCausalityEngine", /if \(cycleTimer\) return/],
  ["threatIntelHub.ts", "startThreatIntelHub", /if \(cycleTimer\) return/],
  ["alertStitchingEngine.ts", "startAlertStitching", /if \(stitchTimer\) return/],
  ["stagingFlusher.ts", "startStagingFlusher", /if \(_timer\) return/],
  // The drain guards on its loop timer AND its init-retry timer since 2026-11-01 (a failed table init retries).
  ["ingestQueueDrain.ts", "startIngestQueueDrain", /if \(_timer \|\| _initTimer\) return/],
  ["zeroTrustEngine.ts", "startZeroTrustScheduler", /if \(scheduleTimer\) return/],
  ["leaderElection.ts", "startLeaderElection", /if \(_timer\) return/, /await tryAcquire/],
  ["nodeRegistry.ts", "startNodeHealthMonitor", /if \(_healthTimer\) return/, /await ensureClusterNodesTable/],
  ["syslogServer.ts", "startSyslogServer", /if \(udpServer \|\| tcpServer\) return/],
  ["netflowCollector.ts", "startNetflowCollector", /if \(sock2055 \|\| sock4739\) return/],
  ["puntConsumer.ts", "startPuntConsumer", /if \(_puntStarted\) return/],
  ["realtimePipeline.ts", "startRealtimePipeline", /if \(_pipelineStarted\) return/],
];

console.log("\n=== engine start functions carry a double-start guard ===");
for (const [file, fn, guard, beforeAwait] of ENGINES) {
  const body = fnBody(file, fn);
  ok(body.length > 0, `${file}: ${fn} exists`);
  ok(guard.test(body), `${file}: ${fn} has double-start guard ${guard}`);
  if (beforeAwait) {
    const g = body.search(guard);
    const a = body.search(beforeAwait);
    ok(g !== -1 && a !== -1 && g < a,
      `${file}: ${fn} guard is checked BEFORE ${beforeAwait} (concurrent starts can't both pass)`);
  }
}

// The set-flag engines must set their flag, not merely read it.
console.log("\n=== flag-style guards actually set the flag ===");
ok(/_puntStarted = true/.test(fnBody("puntConsumer.ts", "startPuntConsumer")) ||
   /_puntStarted = true/.test(readFileSync(join(serverDir, "puntConsumer.ts"), "utf8")),
  "puntConsumer sets _puntStarted = true");
ok(/_pipelineStarted = true/.test(fnBody("realtimePipeline.ts", "startRealtimePipeline")),
  "realtimePipeline sets _pipelineStarted = true");
ok(/huntSchedulerTimer = setInterval/.test(readFileSync(join(serverDir, "huntWorkbenchRoutes.ts"), "utf8")),
  "hunt scheduler stores its interval handle (guard has something to check)");

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);
