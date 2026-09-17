/**
 * Sub-phase 3 — capacity signal + scale-out.
 *
 * The state machine core (decideCapacityState) is a PURE function of one sample,
 * so it is exhaustively unit-tested here with no timers/DB/network. Plus the
 * Prometheus render shape, the readiness contract (spilling stays in rotation,
 * only critical pulls out), and the wiring invariants.
 */
// Runs in the DB-free typecheck-and-tests job but dynamically imports
// ../server/capacityMonitor.ts, which transitively imports ./db (throws at load
// without DATABASE_URL). A dummy DSN lets the import resolve; these tests call
// only pure functions (decideCapacityState/isIngestReady) — no query is issued.
if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgres://ci:ci@127.0.0.1:5432/ci_novalue";

import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";
// The route corpus (routes.ts + server/routes/*.ts), not routes.ts alone: the
// handlers this file pins can move to a split module without warning.
import { readRouteSource } from "./_route-source";

const __dirname = dirname(fileURLToPath(import.meta.url));
const SERVER = join(__dirname, "..", "server");
const read = (p: string) => readFileSync(join(SERVER, p), "utf8");

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const { decideCapacityState, isIngestReady } = await import("../server/capacityMonitor.ts");

// Baseline healthy sample; override fields per case.
const base = {
  queueDepth: 0, spoolBytes: 0, totalDropped: 0, spoolEvicted: 0,
  enqueueRate: 0, drainRate: 0, prevDropped: 0, prevEvicted: 0,
};
const S = (o: Partial<typeof base>) => ({ ...base, ...o });

console.log("\n=== decideCapacityState: healthy ===");
{
  ok(decideCapacityState(S({})) === "healthy", "empty pipeline → healthy");
  ok(decideCapacityState(S({ queueDepth: 100, enqueueRate: 10, drainRate: 1000 })) === "healthy",
    "shallow queue + drain outpacing enqueue → healthy");
  ok(decideCapacityState(S({ drainRate: 5000 })) === "healthy", "draining with empty queue → healthy");
}

console.log("\n=== decideCapacityState: backing_up ===");
{
  ok(decideCapacityState(S({ queueDepth: 60_000 })) === "backing_up",
    "queue past backup threshold → backing_up");
  ok(decideCapacityState(S({ queueDepth: 500, enqueueRate: 2000, drainRate: 500 })) === "backing_up",
    "producers outrunning the drain with a non-empty queue → backing_up");
  ok(decideCapacityState(S({ queueDepth: 0, enqueueRate: 9999, drainRate: 1 })) === "healthy",
    "empty queue, even if enqueue>drain, is still healthy (nothing waiting)");
}

console.log("\n=== decideCapacityState: spilling (working, must stay 200) ===");
{
  ok(decideCapacityState(S({ spoolBytes: 1 })) === "spilling", "any spool bytes → spilling");
  ok(decideCapacityState(S({ spoolBytes: 1024 * 1024, queueDepth: 999_999 })) === "spilling",
    "spilling outranks backing_up (spool is the durable relief in progress)");
  ok(isIngestReady("spilling") === true, "a spilling node stays READY (stays in the LB)");
  ok(isIngestReady("backing_up") === true, "a backing_up node stays READY");
}

console.log("\n=== decideCapacityState: critical (readiness down) ===");
{
  ok(decideCapacityState(S({ totalDropped: 5, prevDropped: 0 })) === "critical",
    "a NEW unsanctioned drop since last sample → critical (SLO breach)");
  ok(decideCapacityState(S({ spoolEvicted: 3, prevEvicted: 0 })) === "critical",
    "a NEW disk-full eviction → critical (sanctioned loss is firing)");
  ok(decideCapacityState(S({ spoolBytes: 6000 * 1024 * 1024 })) === "critical",
    "spool disk at/above the critical MB cap → critical");
  ok(decideCapacityState(S({ queueDepth: 600_000, enqueueRate: 5000, drainRate: 100 })) === "critical",
    "deep queue growing faster than it drains → critical");
  ok(decideCapacityState(S({ queueDepth: 600_000, enqueueRate: 100, drainRate: 5000 })) === "spilling"
    || decideCapacityState(S({ queueDepth: 600_000, enqueueRate: 100, drainRate: 5000 })) === "backing_up",
    "deep queue but drain OUTPACING enqueue is NOT critical (it's recovering)");
  ok(isIngestReady("critical") === false, "a critical node is NOT ready (pulled from rotation)");

  // Steady state: dropped counter high but UNCHANGED since last sample → not a
  // new loss → not critical on that axis (the loss already happened & alerted).
  ok(decideCapacityState(S({ totalDropped: 100, prevDropped: 100 })) === "healthy",
    "a flat (unchanged) drop counter does not re-trigger critical");
}

console.log("\n=== ordering: critical dominates spilling dominates backing_up ===");
{
  // Everything true at once → critical wins.
  ok(decideCapacityState(S({ totalDropped: 1, prevDropped: 0, spoolBytes: 999, queueDepth: 999_999 })) === "critical",
    "new drop + spool + deep queue → critical (highest severity wins)");
}

console.log("\n=== Prometheus render ===");
{
  process.env.METRICS_ENABLED = "true";
  const { renderPrometheus, metricsEnabled } = await import("../server/routes/metrics.ts");
  ok(metricsEnabled() === true, "metricsEnabled() true when METRICS_ENABLED=true");
  const text = renderPrometheus();
  ok(/# HELP exsiem_ingest_dropped_total/.test(text), "renders the zero-drop SLO series with HELP");
  ok(/# TYPE exsiem_ingest_dropped_total counter/.test(text), "SLO series is typed as a counter");
  ok(/exsiem_ingest_spool_evicted_total \d+/.test(text), "surfaces sanctioned disk-full evictions separately");
  ok(/exsiem_ingest_queue_depth \d+/.test(text), "exposes queue depth gauge");
  ok(/exsiem_ingest_spool_bytes \d+/.test(text), "exposes spool bytes gauge");
  ok(/exsiem_ingest_capacity_state\{state="critical"\} [01]/.test(text), "exposes capacity state series");
  ok(/exsiem_ingest_ready [01]/.test(text), "exposes readiness gauge");
  // Every metric line is `name value` or `name{labels} value` — no dangling HELP.
  const bad = text.split("\n").filter(l => l && !l.startsWith("#") && !/^\w+(\{[^}]*\})? -?\d+(\.\d+)?$/.test(l));
  ok(bad.length === 0, `all metric lines are valid Prometheus (${bad.length} malformed)`);
  delete process.env.METRICS_ENABLED;
  ok((await import("../server/routes/metrics.ts")).metricsEnabled() === false, "metricsEnabled() false by default (404 when off)");
}

console.log("\n=== elastic drain lanes ===");
{
  const { setDrainLanes, getDrainLaneInfo } = await import("../server/ingestQueueDrain.ts");
  const info = getDrainLaneInfo();
  ok(setDrainLanes(info.max + 100) === info.max, "setDrainLanes clamps to max");
  ok(setDrainLanes(0) === info.base, "setDrainLanes clamps to base (never below)");
}

console.log("\n=== source / wiring invariants ===");
{
  const health = read("routes/health.ts");
  ok(/ingest,?\s*\n\s*responseTime/.test(health) || /ingest,/.test(health), "health payload includes the ingest block");
  ok(/ingest\.state === 'critical' \? 'degraded' : 'healthy'/.test(health),
    "spilling/backing_up stays healthy (200); only critical degrades the top-level status");
  ok(/if \(!isIngestReady\(state\)\)/.test(health) && /status\(503\)/.test(health),
    "readiness flips 503 only when ingest is critical");

  const routes = readRouteSource();
  ok(/app\.get\('\/metrics', prometheusMetrics\)/.test(routes), "/metrics route registered");

  const index = read("index.ts");
  ok(/startCapacityMonitor\(\)/.test(index), "index.ts starts the capacity monitor");
  ok(/stopCapacityMonitor/.test(index), "index.ts stops the capacity monitor on shutdown");

  const cap = read("capacityMonitor.ts");
  ok(/INGEST_SCALEOUT_WEBHOOK/.test(cap), "scale-out webhook is configurable");
  ok(/WEBHOOK_COOLDOWN_MS/.test(cap), "webhook is debounced (cooldown) so it can't hammer the orchestrator");
}

console.log(`\n=== capacity-monitor: ${passed} passed, ${failed} failed ===`);
if (failed > 0) { console.log("❌ FAILURES"); process.exit(1); }
console.log("✅ Capacity signal: spilling stays in rotation, critical scales out, SLO exposed.");
process.exit(0);
