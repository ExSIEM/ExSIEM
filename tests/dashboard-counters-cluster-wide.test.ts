/**
 * Dashboard counters flapped between the real numbers and zero.
 *
 * Production is clustered by default: `Worker N [api]` processes serve HTTP,
 * and separate `Worker N [ingest]` processes own the syslog/NetFlow/Beats
 * sockets and run the batch writer AND the realtime detection pipeline. Both
 * `batchLogWriter.getStats()` and `getPipelineStats()` are PROCESS-LOCAL, so an
 * API worker's copies have never seen an event.
 *
 * The symptom is not a steady zero — it is a FLICKER, which is why it reads as
 * "the dashboards broke again". Twelve consecutive polls of /api/system-status
 * on one 4-worker node, with no ingest at all in between, measured before the
 * fix:
 *
 *     poll 1-6:   enqueued=0    logsProcessed=0    alertsCreated=0
 *     poll 7-9:   enqueued=309  logsProcessed=309  alertsCreated=55
 *     poll 10-12: enqueued=0    logsProcessed=0    alertsCreated=0
 *
 * Nine polls zero, three polls true, decided purely by which worker the load
 * balancer picked. After the fix the same run returns the true numbers 12/12.
 *
 * Affected panels: the Detection Pipeline card on the main dashboard (all six
 * stages, via /api/system-status) and the Operations Dashboard's Events/Sec
 * tile (via /api/siem/metrics/realtime).
 *
 * This pins the shape, not the numbers: every process-local ingest/pipeline
 * counter these routes serve must consult the cluster aggregate, and
 * getClusterStats must actually expose a fleet-wide value for each. A
 * single-process run still falls back to the local reader, which is the process
 * doing the work there.
 *
 * Run: npx tsx tests/dashboard-counters-cluster-wide.test.ts
 */
import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";
import { readRouteSource } from "./_route-source";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) {
  if (cond) { passed++; console.log("  ✓ " + msg); }
  else { failed++; fails.push(msg); console.log("  ❌ " + msg); }
}

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");

const clusterSrc = read("server/cluster.ts");
const indexSrc   = read("server/index.ts");
const routes     = readRouteSource();
const prodSiem   = read("server/routes/productionSiem.ts");

const PIPELINE_FIELDS = [
  "logsProcessed", "aiSampled", "aiAnalyzed", "aiErrors",
  "correlationMatches", "alertsCreated", "offensesCreated",
];

console.log("\n=== the pipeline counters reach the primary at all ===");
// A route can only prefer a cluster value for a counter the workers actually
// SEND. Before the fix WorkerStats carried the ingest counters only, so there
// was no fleet-wide pipeline number to prefer and the local zero was the sole
// option. Scope to the WORKER_STATS ingest handler, not the file: cluster.ts
// mentions these names in several places.
const wsAt = clusterSrc.indexOf('if (msg?.type === "WORKER_STATS")');
ok(wsAt >= 0, "the primary's WORKER_STATS handler exists");
const wsBody = clusterSrc.slice(wsAt, clusterSrc.indexOf("});", wsAt));
for (const f of PIPELINE_FIELDS) {
  ok(new RegExp(`${f}:\\s*Number\\(msg\\.${f}\\)\\s*\\|\\|\\s*0`).test(wsBody),
    `the primary records ${f} from the worker frame (coerced, so an older worker contributes 0 not NaN)`);
}

console.log("\n=== the worker actually sends them ===");
// The 5s reportWorkerStats heartbeat in index.ts is the only sender. Without
// this spread the fields above would be permanently undefined -> 0.
ok(/getPipelineStats/.test(indexSrc),
  "index.ts imports getPipelineStats");
const repAt = indexSrc.indexOf("reportWorkerStats({");
ok(repAt >= 0, "the worker stats heartbeat exists");
const repBody = indexSrc.slice(repAt, indexSrc.indexOf("});", repAt));
ok(/\.\.\.getPipelineStats\(\)/.test(repBody),
  "the heartbeat carries the pipeline counters alongside the writer counters");

console.log("\n=== getClusterStats exposes a fleet-wide pipeline ===");
const statsAt = clusterSrc.indexOf("export function getClusterStats");
ok(statsAt >= 0, "getClusterStats exists");
const statsBody = clusterSrc.slice(statsAt, statsAt + 3600);
for (const f of PIPELINE_FIELDS) {
  ok(new RegExp(`${f}:\\s*sum\\(`).test(statsBody),
    `getClusterStats sums ${f} across workers`);
}

console.log("\n=== /api/system-status serves the fleet, not this process ===");
// Scope to the handler. /api/metrics elsewhere in routes.ts already reads the
// cluster correctly, so a file-wide match would stay green even if this route
// reverted to the local counters — the assertion-that-cannot-fail shape.
const ssAt = routes.indexOf('app.get(["/api/system-status"');
ok(ssAt >= 0, "/api/system-status is registered");
const ssBody = routes.slice(ssAt, routes.indexOf("app.get(", ssAt + 20));

ok(/const clusterSnapshot = getClusterStats\(\)/.test(ssBody),
  "the handler reads a cluster snapshot");
ok(/pipeline:\s*mergeClusterFirst\(getPipelineStats\(\),\s*clusterSnapshot\.pipeline\)/.test(ssBody),
  "the pipeline block is overlaid with the fleet-wide pipeline");
ok(/ingestion:\s*mergeClusterFirst\(batchLogWriter\.getStats\(\)/.test(ssBody),
  "the ingestion block is overlaid with the fleet-wide ingest counters");
for (const [field, src] of [
  ["eventsPerSecond", "totalEps"],
  ["peakEps",         "totalPeakEps"],
  ["totalEnqueued",   "totalEnqueued"],
  ["totalWritten",    "totalWritten"],
  ["totalDropped",    "totalDropped"],
] as Array<[string, string]>) {
  ok(new RegExp(`${field}:\\s*clusterSnapshot\\.${src}`).test(ssBody),
    `ingestion.${field} is sourced from clusterSnapshot.${src}`);
}
// The exact pre-fix spellings must not come back — these are the bare
// process-local reads that produced the flicker.
ok(!/pipeline:\s*getPipelineStats\(\),/.test(ssBody),
  "the bare `pipeline: getPipelineStats()` form is gone");
ok(!/ingestion:\s*batchLogWriter\.getStats\(\),/.test(ssBody),
  "the bare `ingestion: batchLogWriter.getStats()` form is gone");

console.log("\n=== the overlay only overwrites where the fleet has an answer ===");
// mergeClusterFirst must not blank a local value with a cluster field the fleet
// has not reported. A whole-object swap, or an overlay that accepted undefined
// / 0, would turn "no snapshot yet" (a fresh boot, a rolling restart) into a
// dashboard full of zeros — the very bug, re-created from the other direction.
const mcfAt = routes.indexOf("function mergeClusterFirst");
ok(mcfAt >= 0, "mergeClusterFirst is defined");
const mcfBody = routes.slice(mcfAt, routes.indexOf("\n}", mcfAt));
ok(/typeof v === "number"/.test(mcfBody) && /Number\.isFinite\(v\)/.test(mcfBody),
  "non-numeric / non-finite cluster values are ignored");
ok(/v > 0/.test(mcfBody),
  "a zero or unreported cluster counter leaves the local value in place");

console.log("\n=== /api/siem/metrics/realtime serves the fleet ===");
// Both paths matter: this route answers from a per-tenant cache most of the
// time, and the cache-hit path re-reads eventsPerSecond fresh. Fixing only the
// cold path would leave the tile flickering for the 30s cache lifetime, which
// is nearly always.
ok(/function liveEventsPerSecond\(\)/.test(prodSiem),
  "a single fleet-wide events/sec reader is defined");
ok(/getClusterStats\(\)\.totalEps\s*\|\|\s*batchLogWriter\.getStats\(\)\.eventsPerSecond/.test(prodSiem),
  "it prefers the cluster total and falls back to the local writer");

const rtAt = prodSiem.indexOf('router.get("/metrics/realtime"');
ok(rtAt >= 0, "/metrics/realtime is registered");
const rtBody = prodSiem.slice(rtAt, prodSiem.indexOf("router.get(", rtAt + 20));
const rtReads = rtBody.match(/eventsPerSecond:\s*[^\n,]+/g) ?? [];
ok(rtReads.length >= 2, "the handler reports eventsPerSecond on both the cached and fresh paths");
ok(rtReads.every((r) => /liveEventsPerSecond\(\)/.test(r)),
  "BOTH paths read it fleet-wide (a cache-hit-only miss would flicker for the whole cache TTL)");
ok(!/eventsPerSecond:\s*batchLogWriter\.getStats\(\)\.eventsPerSecond/.test(rtBody),
  "the process-local `batchLogWriter.getStats().eventsPerSecond` read is gone from this handler");

console.log("\n=== /api/siem/dashboard/summary's Events/Sec card serves the fleet ===");
// The KPI card row on the same Operations page. Read locally it sat at 0 while
// the Events/sec panel further down (fed by /metrics/realtime) showed the true
// rate — two numbers for the same thing, on one page, disagreeing.
const dsAt = prodSiem.indexOf('router.get("/dashboard/summary"');
ok(dsAt >= 0, "/dashboard/summary is registered");
const dsBody = prodSiem.slice(dsAt, prodSiem.indexOf("router.get(", dsAt + 20));
ok(/id:\s*"eps",[^\n]*value:\s*liveEventsPerSecond\(\)/.test(dsBody),
  "the Events/Sec card is fed by the fleet-wide reader");
ok(!/value:\s*bwStats\.eventsPerSecond/.test(dsBody),
  "the process-local `bwStats.eventsPerSecond` card value is gone");

console.log("\n=== /api/siem/system-health judges ingest from the fleet ===");
// Same defect, worse consequence: the log_ingestion component's
// degraded/healthy VERDICT is computed from dropped/spool counters. Judged
// from an API worker's own untouched zeros, an ingest worker actively
// shedding events still read "healthy" on the operations dashboard — the
// exact condition the B48 fix put there to expose. The Events/sec and
// Dropped Events tiles on the same page read the same locals.
const shAt = prodSiem.indexOf('router.get("/system-health"');
ok(shAt >= 0, "/system-health is registered");
const shBody = prodSiem.slice(shAt, prodSiem.indexOf("router.get(", shAt + 20));
ok(/const fleet = getClusterStats\(\)/.test(shBody),
  "the handler reads the cluster snapshot");
for (const [name, re] of [
  ["events/sec",      /fleet\.totalEps\s*\|\|\s*batchStats\?\.eventsPerSecond/],
  ["dropped events",  /fleet\.totalDropped\s*\|\|\s*batchStats\?\.totalDropped/],
  ["spool backlog",   /fleet\.spoolBytes\s*\|\|\s*batchStats\?\.spoolBytes/],
  ["spool evictions", /fleet\.spoolDroppedDiskFull\s*\|\|\s*batchStats\?\.spoolDroppedDiskFull/],
] as Array<[string, RegExp]>) {
  ok(re.test(shBody), `${name} is read fleet-first with the local writer as single-process fallback`);
}
ok(/eventsPerSecond:\s*ingestEps/.test(shBody),
  "the log_ingestion component serves the fleet-wide events/sec");
ok(!/eventsPerSecond:\s*batchStats\?\.eventsPerSecond/.test(shBody),
  "the process-local `batchStats?.eventsPerSecond` read is gone from the component");
// And the fleet-wide spool counters the verdict needs must actually exist.
const statsBody2 = clusterSrc.slice(statsAt, statsAt + 4200);
for (const f of ["totalSpooled", "spoolDroppedDiskFull", "spoolBytes"]) {
  ok(new RegExp(`${f}:\\s*sum\\('${f}'\\)`).test(statsBody2),
    `getClusterStats sums ${f} across workers`);
}

console.log(`\n${passed} passed, ${failed} failed`);
if (fails.length) { console.log("FAILURES:"); fails.forEach(f => console.log(" - " + f)); }
process.exit(failed > 0 ? 1 : 0);
