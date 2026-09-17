/**
 * The Live EPS widget read a counter that is always zero where it was read.
 *
 * Production is clustered by default: `Worker N [api]` processes serve HTTP, and
 * separate `Worker N [ingest]` processes own the syslog/NetFlow/Beats sockets and
 * run the batch writer. `batchLogWriter.getStats()` is PROCESS-LOCAL, so an API
 * worker's copy has never enqueued or written anything — it reads 0 no matter how
 * hard the node is ingesting.
 *
 * `/api/stream/ingest-metrics` built its SSE payload from exactly those local
 * counters, so the widget it feeds sat at "Live EPS 0 / Peak 0" forever on any
 * clustered install. Measured on a 4-worker node (2 api + 2 ingest) at 300 EPS,
 * with the live log tail simultaneously delivering thousands of events:
 *
 *     data: {"eps":0,"peakEps":0,"totalEnqueued":0,"totalWritten":0,...,"workerCount":4}
 *
 * Note `workerCount: 4` in that same payload — the route already had a
 * cluster-aware source in hand and used it for the worker count only.
 *
 * The JSON `/api/metrics` sibling had already hit this and fixed it, and says so
 * at the fix: "ingest runs in whichever worker owns the socket, and an API request
 * is served by a DIFFERENT worker, so this worker's own writer reads 0 while the
 * node is at full rate." The SSE route was never converted. After the fix the same
 * run reports eps 53, peakEps 53, totalEnqueued 3396, totalWritten 3272.
 *
 * This pins the shape rather than the numbers: the SSE payload must prefer the
 * cluster aggregate for every ingest counter, and getClusterStats must actually
 * expose one for each. A single-process run still falls back to the local writer,
 * which is the process doing the work there.
 *
 * Run: npx tsx tests/ingest-metrics-cluster-wide.test.ts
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

const routes = readRouteSource();
const clusterSrc = read("server/cluster.ts");

console.log("\n=== getClusterStats exposes every ingest counter ===");
// The route can only prefer a cluster value for a field the aggregator actually
// sums. totalEnqueued was carried per worker (WorkerStats) but never summed, so
// there was nothing to prefer and the local zero was the only option.
const statsAt = clusterSrc.indexOf("export function getClusterStats");
ok(statsAt >= 0, "getClusterStats exists");
const statsBody = clusterSrc.slice(statsAt, statsAt + 2400);
for (const field of ["totalEps", "totalPeakEps", "totalEnqueued", "totalWritten", "totalDropped"]) {
  ok(new RegExp(`${field}:\\s*sum\\(`).test(statsBody),
    `getClusterStats sums ${field} across workers`);
}

console.log("\n=== the SSE payload prefers the cluster aggregate ===");
const sseAt = routes.indexOf("app.get('/api/stream/ingest-metrics'");
ok(sseAt >= 0, "/api/stream/ingest-metrics is registered");
// Scope to the handler, not the file: /api/metrics elsewhere in routes.ts already
// reads clusterStats correctly, so a file-wide match would stay green even if this
// route went back to the local counters — the assertion-that-cannot-fail shape.
const sseBody = routes.slice(sseAt, sseAt + 2600);

// Each ingest counter must read cluster-first. The local value may remain as the
// `||` fallback for a single-process run; what must not happen is the local value
// appearing ALONE, which is the pre-fix state.
const CLUSTER_FIRST: Array<[string, RegExp]> = [
  ["eps",           /eps:\s*clusterStats\.totalEps\s*\|\|/],
  ["peakEps",       /peakEps:\s*clusterStats\.totalPeakEps\s*\|\|/],
  ["totalEnqueued", /totalEnqueued:\s*clusterStats\.totalEnqueued\s*\|\|/],
  ["totalWritten",  /totalWritten:\s*clusterStats\.totalWritten\s*\|\|/],
  ["totalDropped",  /totalDropped:\s*clusterStats\.totalDropped\s*\|\|/],
];
for (const [field, re] of CLUSTER_FIRST) {
  ok(re.test(sseBody), `${field} reads the cluster aggregate before the process-local writer`);
}

// The specific pre-fix spellings must not come back: `eps: stats.eventsPerSecond`
// and friends are the process-local reads that produced the constant zero.
ok(!/eps:\s*stats\.eventsPerSecond\s*\|\|\s*0/.test(sseBody),
  "the process-local `eps: stats.eventsPerSecond` form is gone");
ok(!/totalWritten:\s*stats\.totalWritten\s*\|\|\s*0/.test(sseBody),
  "the process-local `totalWritten: stats.totalWritten` form is gone");

console.log("\n=== queue depth stays honestly local ===");
// Deliberately NOT cluster-wide: the primary's worker snapshot carries no per-lane
// depths, so this worker's own lanes are the only ones it can answer for. Pinned so
// nobody "fixes" it into a fabricated node-wide number.
ok(/queueDepth:\s*totalQueueDepth/.test(sseBody),
  "queueDepth remains the local lane sum (the snapshot carries no per-lane depths)");

console.log(`\n${passed} passed, ${failed} failed`);
if (fails.length) { console.log("FAILURES:"); fails.forEach(f => console.log(" - " + f)); }
process.exit(failed > 0 ? 1 : 0);
