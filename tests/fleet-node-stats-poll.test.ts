/**
 * The fleet dashboard's data plane actually exists.
 *
 * The fleet poller (fleetMonitor.pollNode) and the fleet alert fan-out
 * (/api/fleet/alerts) authenticate to peer nodes with an x-cluster-key header.
 * For as long as the feature existed they targeted endpoints that could never
 * answer that credential:
 *
 *   • /api/system/gate-stats — session-authenticated (isAuthenticated +
 *     requireAdmin), so a cluster-key poll got 401 on every cycle;
 *   • /api/stats/summary    — never registered anywhere, 404;
 *   • /api/alerts           — session/API-key authenticated, 401 for the
 *     alert-feed fan-out against every node.
 *
 * Result: every node card — the manager's included — showed 0 EPS, 0 alerts and
 * no storage, and the Unified Alert Feed showed permanent partial coverage with
 * nothing in it. ("Fleet dashboard is all broken.")
 *
 * Contracts pinned here, read from source so they cannot drift:
 *
 * 1. EVERY peer endpoint the fleet code fetches with a cluster key is actually
 *    registered in nodeRegistry.ts AND guarded by checkClusterKey — the one
 *    auth scheme the poller's header can satisfy. (/api/health is the exempt
 *    public liveness endpoint and must be registered unauthenticated.)
 * 2. The dead targets stay dead: no fleet fetch of /api/system/gate-stats,
 *    /api/stats/summary, or a peer's session-authenticated /api/alerts.
 * 3. The manager self-poll reads stats IN-PROCESS (collectLocalNodeStats) —
 *    never over HTTP with auth it cannot hold — and the /api/cluster/node-stats
 *    endpoint serves that same function, so poller and server share one shape
 *    by construction (the old poller read epsCurrentWindow/accepted fields the
 *    old endpoint never produced).
 * 4. Heartbeat EPS is consulted for a REACHABLE node whose polled EPS is zero
 *    (an ingest node forwards logs and never touches its own batch writer), not
 *    only for a fully unreachable one.
 * 5. The manager's own alerts — where detection alerts are created — are part
 *    of /api/fleet/alerts and accounted for in its coverage envelope.
 *
 * Run: npx tsx tests/fleet-node-stats-poll.test.ts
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
const stripComments = (s: string) =>
  s.replace(/\/\*[\s\S]*?\*\//g, "").replace(/^\s*\/\/.*$/gm, "");

const monitor = stripComments(read("server/fleetMonitor.ts"));
const fleetRoutes = stripComments(read("server/fleetRoutes.ts"));
const registry = stripComments(read("server/nodeRegistry.ts"));
const routes = readRouteSource();

// ── 1. every cluster-key fetch targets a checkClusterKey-guarded route ────────
console.log("\n=== every peer fetch has a cluster-key-authenticated server ===");

// Paths fetched on a node's base URL by the poller and the alert fan-out.
const fetched = new Set<string>();
for (const src of [monitor, fleetRoutes]) {
  for (const m of src.matchAll(/\$\{base\}(\/api\/[a-z0-9/_-]+)/g)) fetched.add(m[1]);
  for (const m of src.matchAll(/:\$\{node\.port\}(\/api\/[a-z0-9/_-]+)/g)) fetched.add(m[1]);
}
ok(fetched.size >= 3,
  `peer fetch targets extracted from fleetMonitor/fleetRoutes (${[...fetched].sort().join(", ")})`);

for (const path of [...fetched].sort()) {
  if (path === "/api/health") {
    // Public liveness — must exist, unauthenticated, in routes.ts.
    ok(/app\.get\('\/api\/health', healthCheck\)/.test(routes),
      "/api/health is registered as the public health check");
    continue;
  }
  const at = registry.indexOf(`"${path}"`);
  ok(at >= 0, `${path} is registered in nodeRegistry.ts`);
  if (at < 0) continue;
  // The handler body runs from registration to the next route registration.
  const nextRoute = registry.indexOf('app.', registry.indexOf('async', at));
  const body = registry.slice(at, nextRoute > at ? nextRoute : undefined);
  ok(/checkClusterKey\(req, res\)/.test(body),
    `${path} is guarded by checkClusterKey (the auth the poller's header satisfies)`);
  ok(/enforceClusterTransport/.test(registry.slice(Math.max(0, at - 200), at + 120)),
    `${path} rides the cluster transport policy (enforceClusterTransport)`);
}

// ── 2. the dead targets stay dead ─────────────────────────────────────────────
console.log("\n=== the unanswerable endpoints are no longer polled ===");
ok(!monitor.includes("/api/system/gate-stats"),
  "poller no longer targets session-authenticated /api/system/gate-stats (was a guaranteed 401)");
ok(!monitor.includes("/api/stats/summary"),
  "poller no longer targets nonexistent /api/stats/summary (was a guaranteed 404)");
ok(!/\$\{node\.port\}\/api\/alerts\?/.test(fleetRoutes),
  "alert fan-out no longer targets a peer's session-authenticated /api/alerts");
ok(/\/api\/cluster\/alerts\?severity=/.test(fleetRoutes),
  "alert fan-out targets the cluster-key /api/cluster/alerts endpoint");

// ── 3. manager stats are in-process; endpoint and poller share one shape ──────
console.log("\n=== manager self-poll is in-process; one shape, one function ===");
ok(/isManager\s*\?\s*collectLocalNodeStats\(\)\s*:\s*protectedFetch\(`\$\{base\}\/api\/cluster\/node-stats`\)/.test(monitor),
  "pollNode: manager reads collectLocalNodeStats() in-process; remote nodes are fetched from /api/cluster/node-stats");
ok(/export async function collectLocalNodeStats\(\)/.test(monitor) &&
   /export interface LocalNodeStats/.test(monitor),
  "collectLocalNodeStats/LocalNodeStats are the exported single source of the stats shape");
{
  const at = registry.indexOf('"/api/cluster/node-stats"');
  const body = registry.slice(at, at >= 0 ? registry.indexOf("app.", registry.indexOf("async", at)) : 0);
  ok(at >= 0 && /res\.json\(await collectLocalNodeStats\(\)\)/.test(body),
    "/api/cluster/node-stats serves collectLocalNodeStats() verbatim — the poller cannot read fields the server does not produce");
}
// The INSERT consumes the shared shape, not fields of a payload that never had them.
ok(/\$\{stats\?\.epsCurrentWindow \|\| heartbeatEps\}/.test(monitor) &&
   /\$\{stats\?\.accepted \?\? 0\}/.test(monitor) &&
   /\$\{stats\?\.alertsCritical \?\? 0\}/.test(monitor) &&
   /\$\{stats\?\.logStorageGb \?\? null\}/.test(monitor),
  "the metrics INSERT reads eps/accepted/alerts/storage from the shared stats shape");

// ── 4. heartbeat EPS covers reachable-but-zero nodes ──────────────────────────
console.log("\n=== heartbeat EPS is not gated on total unreachability ===");
ok(/if \(!isManager && \(!isOnline \|\| !\(\(stats\?\.epsCurrentWindow \?\? 0\) > 0\)\)\)/.test(monitor),
  "heartbeat EPS is consulted when the polled EPS is zero (forwarding ingest node), not only when the node is unreachable");
ok(/if \(!isOnline\) \{\s*isOnline = true;/.test(monitor),
  "heartbeat still promotes an HTTP-unreachable node to online (degraded), as before");

// ── 5. the manager's own alerts are in the unified feed ───────────────────────
console.log("\n=== the manager's alerts are part of the unified feed ===");
ok(/getLocalRecentAlerts\(\["critical", "high"\], 20\)/.test(fleetRoutes),
  "/api/fleet/alerts includes the manager's local alerts (where detection alerts are created)");
ok(/nodeReports\.push\(\{ nodeId: "manager", nodeName: "manager", nodeIp: "local", status: "ok" \}\)/.test(fleetRoutes),
  "the manager is accounted for in the coverage envelope like any other node");
ok(/requestedNodes: onlineNodes\.length \+ 1/.test(fleetRoutes) &&
   /queriedNodes: safeNodes\.length \+ 1/.test(fleetRoutes),
  "coverage counts include the manager, so successfulNodes can never exceed requestedNodes");

console.log("\n═══════════════════════════════════════════════════");
console.log(`  fleet node-stats poll gate: ${passed} passed, ${failed} failed`);
console.log("═══════════════════════════════════════════════════");
if (failed > 0) { console.log("\nFailures:\n  - " + fails.join("\n  - ")); process.exit(1); }
console.log("\n✅ The fleet dashboard's data plane exists end to end — every poll target answers its credential.");
