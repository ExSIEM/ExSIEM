/**
 * `/metrics` must report the NODE, not whichever worker answered the scrape.
 *
 * Every worker runs the full Express server and the kernel load-balances new
 * TCP connections across them (cluster.ts: "TCP: The OS kernel load-balances new
 * TCP connections across workers"), so a Prometheus scrape of `/metrics` lands
 * on an arbitrary worker. The endpoint rendered `batchLogWriter.getStats()`
 * directly — instance state on that one worker — and published it under
 * unqualified names like `exsiem_ingest_dropped_total`.
 *
 * Two failures, both silent:
 *
 *   1. THE SLO CAN REPORT CLEAN WHILE LOGS ARE LOST. The whole zero-drop
 *      programme is measured by `exsiem_ingest_dropped_total == 0`. If worker 3
 *      dropped 500 events and the scrape lands on worker 5, the answer is 0.
 *      Nothing is wrong with the scrape, the endpoint, or the alert rule — the
 *      number is simply somebody else's.
 *
 *   2. EVERY COUNTER IS NON-MONOTONIC ACROSS SCRAPES. Consecutive scrapes hit
 *      different workers with different totals, so the series walks up and down.
 *      Prometheus defines a counter decrease as a process restart and
 *      `rate()`/`increase()` add the whole new value on top of what they already
 *      counted, so every rate derived from these was inflated garbage.
 *
 * Note the endpoint was already inconsistent with itself: `getWorkerRecycles()`
 * in the same file reads the primary's broadcast and IS fleet-wide, and the
 * older admin `/api/metrics` route has used `getClusterStats()` all along. The
 * aggregation plumbing existed; `/metrics` just didn't use it.
 *
 * The fix aggregates over the fleet, with three properties this file pins:
 *
 *   - COUNTERS sum over every known worker INCLUDING stale ones. Dropping a
 *     worker that merely missed a 5s heartbeat would make the counter dip and
 *     recover — manufacturing exactly the phantom reset described above.
 *   - GAUGES sum over fresh workers only. A silent worker is not currently
 *     doing 12k EPS, and counting it would mask capacity that just vanished.
 *   - `queue_depth` is NOT summed. ingest_queue is one shared Postgres table
 *     every worker reads, so summing it multiplies the backlog by the worker
 *     count and fires capacity alerts with nothing behind them.
 *
 * And single-process mode must keep working: `reportWorkerStats()` returns early
 * when there is no `cluster.worker`, so the fleet map is EMPTY and a naive
 * switch to the aggregate would publish all-zeros on every non-clustered
 * install. `available:false` forces the local fallback.
 *
 * Pure/static: no cluster, no DB, no network. Runs in the unit job.
 * Usage: npx tsx tests/metrics-fleet-aggregation.test.ts
 *
 * #StumpIndustriesLLC;)
 */
import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";
import { readRouteSource } from "./_route-source";

// Reverting the fix removes aggregateFleetIngest/getFleetIngestTotals. Shim them
// with the OLD behaviour — no fleet view at all, so every caller falls back to
// its local worker — and report WHICH guarantee broke rather than dying on the
// import.
const _cluster: any = await import("../server/cluster");
const aggregateFleetIngest: (s: any[], now: number, fresh?: number) => any =
  _cluster.aggregateFleetIngest ??
  (() => ({ available: false, workers: 0, totalEnqueued: 0, totalWritten: 0, totalDropped: 0,
            totalSpooled: 0, spoolDroppedDiskFull: 0, eventsPerSecond: 0, peakEps: 0, spoolBytes: 0 }));

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}
const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");

const NOW = 1_700_000_000_000;
/** One worker's heartbeat. `ageMs` is how long ago it last reported. */
function w(id: number, o: Partial<Record<string, number>> & { ageMs?: number }) {
  return {
    workerId: id, pid: 1000 + id, lastSeen: NOW - (o.ageMs ?? 0),
    eps: o.eps ?? 0, peakEps: o.peakEps ?? 0,
    totalEnqueued: o.totalEnqueued ?? 0, totalWritten: o.totalWritten ?? 0,
    totalDropped: o.totalDropped ?? 0, totalSpooled: o.totalSpooled ?? 0,
    spoolDroppedDiskFull: o.spoolDroppedDiskFull ?? 0, spoolBytes: o.spoolBytes ?? 0,
    memoryMB: 0, uptime: 0,
    gateTotal: 0, gateStored: 0, gateDroppedNoise: 0, gateDroppedTenantRule: 0,
    gateDroppedLowScore: 0, gateDroppedDuplicate: 0, gateDroppedRateLimit: 0,
    gateDroppedAI: 0, gateAiClassified: 0,
  } as any;
}

console.log("\n=== the defect: one worker's counter is not the node's ===");
{
  // Eight workers; only worker 3 dropped anything. This is the realistic shape:
  // SO_REUSEPORT spreads connections, so one busy worker sheds while the rest
  // are quiet.
  const fleet = [
    w(1, { totalWritten: 10_000 }), w(2, { totalWritten: 10_000 }),
    w(3, { totalWritten: 9_500, totalDropped: 500 }),
    w(4, { totalWritten: 10_000 }), w(5, { totalWritten: 10_000 }),
    w(6, { totalWritten: 10_000 }), w(7, { totalWritten: 10_000 }), w(8, { totalWritten: 10_000 }),
  ];

  // OLD behaviour: whatever worker the kernel routed the scrape to.
  const scrapedWorker5 = fleet[4].totalDropped;
  ok(scrapedWorker5 === 0,
    "scraping worker 5 reported dropped=0 — the SLO looked MET while 500 events were lost");
  const scrapedWorker3 = fleet[2].totalDropped;
  ok(scrapedWorker3 === 500 && scrapedWorker5 !== scrapedWorker3,
    "…and consecutive scrapes of different workers disagree (0 vs 500) on the same counter");

  // NEW behaviour: the node.
  const agg = aggregateFleetIngest(fleet, NOW);
  ok(agg.available === true, "the fleet view is available when workers are reporting");
  ok(agg.totalDropped === 500,
    "the node-wide drop total is 500 regardless of which worker answers");
  ok(agg.totalWritten === 79_500,
    `…and throughput is the node's, not one worker's 1/8 share (${agg.totalWritten})`);
  ok(agg.workers === 8, "…and the worker count is published so the reader knows the basis");
}

console.log("\n=== counters stay monotonic when a worker misses a heartbeat ===");
{
  // A worker that skipped one 5s heartbeat has NOT un-dropped its events.
  // Excluding it would make the counter fall and recover, which Prometheus
  // reads as a reset — the exact garbage-rate failure this fix is about.
  const before = aggregateFleetIngest(
    [w(1, { totalDropped: 100 }), w(2, { totalDropped: 40 })], NOW);
  const during = aggregateFleetIngest(
    [w(1, { totalDropped: 100 }), w(2, { totalDropped: 40, ageMs: 30_000 })], NOW);
  ok(before.totalDropped === 140, "two live workers total 140 drops");
  ok(during.totalDropped === 140,
    "…and the total is STILL 140 when one goes quiet — a stale worker's drops really happened");
  ok(during.totalDropped >= before.totalDropped,
    "…so the counter never moves backwards (a decrease would read as a counter reset)");
}

console.log("\n=== gauges exclude a worker that has gone silent ===");
{
  // The opposite rule, and for the opposite reason: "events per second" is a
  // claim about NOW. A dead worker is not currently doing 5,000 EPS, and
  // counting it would hide the fact that capacity just fell.
  const live = aggregateFleetIngest([w(1, { eps: 5000 }), w(2, { eps: 5000 })], NOW);
  const oneGone = aggregateFleetIngest(
    [w(1, { eps: 5000 }), w(2, { eps: 5000, ageMs: 30_000 })], NOW);
  ok(live.eventsPerSecond === 10_000, "two live workers report 10,000 EPS");
  ok(oneGone.eventsPerSecond === 5_000,
    "…and a silent worker stops counting toward live throughput (5,000)");
  ok(oneGone.workers === 1, "…and the published worker count drops with it");

  // Spool bytes is a gauge too — bytes on a dead worker's disk are not part of
  // what the live node is currently holding.
  const sb = aggregateFleetIngest(
    [w(1, { spoolBytes: 1024 }), w(2, { spoolBytes: 2048, ageMs: 30_000 })], NOW);
  ok(sb.spoolBytes === 1024, "spool bytes counts live workers only");
  ok(sb.totalSpooled === 0 && sb.spoolDroppedDiskFull === 0,
    "…while the spool COUNTERS are unaffected by staleness");
}

console.log("\n=== single-process mode must not report all zeros ===");
{
  // reportWorkerStats() returns early with no cluster.worker, so the map stays
  // empty forever on a non-clustered install. A naive switch to the aggregate
  // would publish 0 for every counter on the most common deployment there is.
  const none = aggregateFleetIngest([], NOW);
  ok(none.available === false,
    "an empty fleet reports available:false rather than a confident zero");
  ok(none.workers === 0, "…with zero workers");

  const metrics = read("server/routes/metrics.ts");
  ok(/fleet\.available \?/.test(metrics),
    "metrics.ts falls back to the local stats when no fleet view exists");
  const fallbacks = (metrics.match(/fleet\.available \?/g) || []).length;
  ok(fallbacks >= 6,
    `…on every node-wide series, not just the SLO one (${fallbacks} fallbacks)`);
}

console.log("\n=== queue depth is shared state and must NOT be summed ===");
{
  const metrics = read("server/routes/metrics.ts");
  // The whole point: ingest_queue is one Postgres table. Summing every worker's
  // read of it multiplies the backlog by the worker count.
  ok(/exsiem_ingest_queue_depth[\s\S]{0,240}?"gauge", m\.queueDepth\)/.test(metrics),
    "queue depth still comes from the shared-table read, not a fleet sum");
  ok(/shared table — not per-worker/.test(metrics),
    "…and the reason is stated where the next person would otherwise 'fix' it");
}

console.log("\n=== the wire format survives a rolling restart ===");
{
  // A worker running the previous build sends no spool fields. `undefined` in a
  // sum yields NaN, which renders literally as "NaN" in the Prometheus text
  // format and breaks the scrape for EVERY series in the response, not just one.
  const partial: any = w(1, { totalDropped: 10 });
  delete partial.totalSpooled; delete partial.spoolBytes; delete partial.spoolDroppedDiskFull;
  const agg = aggregateFleetIngest([partial, w(2, { totalSpooled: 5 })], NOW);
  ok(Number.isFinite(agg.totalSpooled) && agg.totalSpooled === 5,
    "a worker with no spool fields contributes 0, not NaN");
  ok(Number.isFinite(agg.spoolBytes) && Number.isFinite(agg.spoolDroppedDiskFull),
    "…and every other spool aggregate stays finite");

  const cl = read("server/cluster.ts");
  ok(/totalSpooled: Number\(msg\.totalSpooled\) \|\| 0/.test(cl),
    "cluster.ts coerces the IPC payload rather than spreading it verbatim");
}

console.log("\n=== the endpoint publishes node-wide numbers under the SLO names ===");
{
  const metrics = read("server/routes/metrics.ts");
  ok(/getFleetIngestTotals/.test(metrics),
    "metrics.ts reads the fleet totals");
  ok(/"counter", nodeDropped\)/.test(metrics),
    "exsiem_ingest_dropped_total renders the node-wide value");
  ok(/exsiem_cluster_workers/.test(metrics),
    "…and exsiem_cluster_workers publishes how many workers the totals cover");
  ok(/node-wide/.test(metrics),
    "…and the HELP text says so, so nobody reads it as per-worker");

  // The plumbing already existed and was already used correctly next door —
  // evidence this was an oversight, and a guard so it isn't undone.
  ok(/getWorkerRecycles/.test(metrics) && /getClusterStats/.test(readRouteSource()),
    "the fleet-aggregation mechanism this now uses was already in the codebase");

  // Readiness is the other place a node-level number is actually returned.
  const health = read("server/routes/health.ts");
  ok(/getFleetIngestTotals/.test(health) && /fleet\.available \?/.test(health),
    "the not_ready body carries the node-wide totals so the eviction is diagnosable");
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) { console.log("\nFailures:\n  - " + fails.join("\n  - ")); process.exit(1); }
process.exit(0);
