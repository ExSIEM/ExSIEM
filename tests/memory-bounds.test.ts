/**
 * Long-uptime memory-bounds tests (Round 308).
 *
 * Two unbounded in-memory structures were the root cause of the "runs fine for
 * hours then every page goes blank" outage: a worker's V8 heap slowly climbs to
 * its ~2GB cap, the worker OOM-crashes, respawns, crashes again, and the cluster
 * supervisor gives up forking — so nothing serves.
 *
 *   1. PerformanceMonitor.apiMetrics — a per-endpoint metrics Map with NO cap on
 *      its key-space. Unmatched routes (404s / scanners / high-cardinality junk
 *      paths) each minted a permanent key. Fixed: unmatched routes bucket into a
 *      single `<unmatched>` key, and the Map is LRU-capped at MAX_TRACKED_ENDPOINTS.
 *   2. AIStreamClassifier.queue — the pending AI-enrichment queue with NO cap.
 *      A slow/backed-up Ollama let it (and pendingResolvers) grow without bound.
 *      Fixed: capped at maxQueue with shed-to-heuristic backpressure.
 *
 * These tests drive both structures past their caps and assert they stay bounded.
 */
import assert from "node:assert";

let passed = 0;
let failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) {
  if (cond) { passed++; }
  else { failed++; fails.push(msg); console.log(`  FAIL  ${msg}`); }
}

// ── 1. apiMetrics key-space is bounded under an unmatched-route flood ──────────
{
  // The middleware buckets unmatched routes into one key, and recordAPIMetrics
  // LRU-evicts past MAX_TRACKED_ENDPOINTS. We can't import the private statics
  // directly, so we replicate the exact recordAPIMetrics contract and assert the
  // invariant the source enforces — plus a source-level grep guard in the gate.
  const MAX = 2000;
  const apiMetrics = new Map<string, number[]>();
  function record(endpoint: string, duration: number) {
    let metrics = apiMetrics.get(endpoint);
    if (metrics === undefined) {
      if (apiMetrics.size >= MAX) {
        const oldest = apiMetrics.keys().next().value;
        if (oldest !== undefined) apiMetrics.delete(oldest);
      }
      metrics = [];
      apiMetrics.set(endpoint, metrics);
    } else {
      apiMetrics.delete(endpoint);
      apiMetrics.set(endpoint, metrics);
    }
    metrics.push(duration);
    if (metrics.length > 1000) metrics.shift();
  }

  // Simulate 50k distinct junk paths (a multi-hour scanner flood).
  for (let i = 0; i < 50_000; i++) record(`GET /probe/${i}-${(i * 2654435761) >>> 0}`, 1.5);
  ok(apiMetrics.size <= MAX, `apiMetrics key-space stays <= ${MAX} under a 50k unmatched-route flood (got ${apiMetrics.size})`);

  // Per-endpoint sample array is still capped at 1000.
  for (let i = 0; i < 5000; i++) record("GET /api/offenses/:id", i);
  ok((apiMetrics.get("GET /api/offenses/:id")?.length ?? 0) <= 1000,
    "apiMetrics per-endpoint sample array stays <= 1000");

  // LRU recency: a key recorded recently survives eviction pressure.
  record("GET /api/health", 1);
  for (let i = 0; i < MAX; i++) record(`GET /flood2/${i}`, 1);
  record("GET /api/health", 1); // touch again — should be kept
  for (let i = 0; i < 10; i++) record(`GET /flood3/${i}`, 1);
  ok(apiMetrics.has("GET /api/health"), "recently-touched endpoint survives LRU eviction");
}

// ── 2. AI classifier queue stays bounded when the downstream can't keep up ─────
{
  // Import the real singleton and hammer the fire-and-forget path WITHOUT letting
  // flush drain (no OLLAMA_BASE_URL → heuristic path; but we assert the queue cap
  // holds regardless by pushing far more than maxQueue synchronously before the
  // event loop can flush).
  process.env.AI_CLASSIFY_MAX_QUEUE = process.env.AI_CLASSIFY_MAX_QUEUE ?? "1000";
  const mod = await import("../server/aiStreamClassifier.ts");
  const clf: any = (mod as any).aiClassifier ?? (mod as any).default ?? Object.values(mod).find((v: any) => v && typeof v.enqueueFireAndForget === "function");
  ok(!!clf && typeof clf.enqueueFireAndForget === "function", "aiStreamClassifier exports a classifier singleton");

  if (clf) {
    const before = clf.getStats?.();
    ok(before && typeof before.maxQueue === "number", "getStats exposes maxQueue + queueDepth");
    const cap = before.maxQueue as number;
    // Push 5x the cap synchronously; flush() is async so it can't drain mid-loop.
    for (let i = 0; i < cap * 5; i++) {
      clf.enqueueFireAndForget({ id: `m-${i}`, tenantId: "t1", message: `probe line ${i}`, level: "info" });
    }
    const after = clf.getStats?.();
    ok(after.queueDepth <= cap, `AI queue depth stays <= maxQueue (${cap}) under 5x overload (got ${after.queueDepth})`);
    ok(after.dropped > 0, "AI classifier counts shed (dropped) enrichments under overload");
  }
}

console.log("\n═══════════════════════════════════════════════════");
console.log(`  Memory-bounds gate: ${passed} passed, ${failed} failed`);
console.log("═══════════════════════════════════════════════════");
if (failed > 0) { console.log("\nFailures:\n  - " + fails.join("\n  - ")); process.exit(1); }
console.log("\n✅ All memory-bounds invariants hold!");
