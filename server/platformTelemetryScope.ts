/**
 * One policy for platform-scope telemetry.
 *
 * Some numbers this product reports are TENANT data — an alert count, a source
 * breakdown, an offense aggregate. They come from the database with a
 * `tenant_id` predicate, and every authenticated user is entitled to their own.
 *
 * Others are PLATFORM data — `getPipelineStats()`, `batchLogWriter.getStats()`,
 * `getClusterStats()`, `getFileTailerStats()`, `os.*`, `process.*`. These are
 * in-memory counters for the whole node or the whole cluster. They have no
 * tenant partition and cannot be given one by filtering the request: in a
 * multi-tenant or MSSP deployment they let any tenant read the estate's ingest
 * volume, detection activity, AI spend and host shape.
 *
 * The rule, stated once so it cannot drift route by route:
 *
 *   Tenant-derived counts  → any authenticated user, scoped to their tenant.
 *   Platform/node/process  → admin or superadmin only.
 *
 * Two ways to apply it, and which one to use is decided by the payload:
 *
 *   - A route whose response is ENTIRELY platform telemetry gets `requireAdmin`
 *     in its middleware chain. There is nothing left to serve a tenant user.
 *
 *   - A route that MIXES the two keeps serving the tenant half to everyone and
 *     drops the platform half for non-admins, via `redactPlatformTelemetry`.
 *     Gating these outright would break working dashboards; `/api/system-status`
 *     alone has six callers, one of them the app shell on every page.
 *
 * Why fields are DELETED and never zeroed: a zero is a measurement. Blanking
 * `eps` to 0 tells an analyst the platform ingested nothing, which is a health
 * claim nobody made — the same trap `/api/system/performance` already documents
 * on its 503 path, where it returns `null` rather than an empty object because
 * "empty objects render as 0% CPU and 0 bytes of memory". Absent means absent.
 * `telemetryScope` says which of the two responses the caller is holding, so a
 * consumer can render "platform administrator required" instead of a false 0.
 *
 * Introduced for DEF-81-001, which reported five such routes. A sweep for the
 * underlying call sites found eight (nine paths); the three the report did not
 * name — `/api/storage/stats`, `/api/siem/metrics/performance` (which also
 * returned the process PID, Node version and host platform) and
 * `/api/siem/dashboard/summary` — were the same defect on routes nobody had
 * looked at. `tests/platform-telemetry-scope.test.ts` enumerates the call sites
 * from source so a ninth cannot appear unnoticed.
 */
import type { Request } from "express";

/**
 * The platform-scope data sources, owned here rather than in the test.
 *
 * `tests/platform-telemetry-scope.test.ts` enumerates route handlers by matching
 * these, so this list is the gate's source of truth: a route reading any of them
 * must be admin-gated or redacted, or CI fails.
 *
 * v82 is why this moved out of the test. The v81 sweep matched a hand-written
 * list of getters — `getPipelineStats`, the batch writer, the cluster, the file
 * tailer, `os.*`, `process.*` — and `PerformanceMonitor` was not on it, so six
 * `/api/performance/*` routes reading host CPU, load average, memory and
 * node-wide per-endpoint timing never entered the enumeration at all. The gate
 * was green and the routes were open.
 *
 * `PerformanceMonitor\.` is listed as a CLASS prefix, not as individual method
 * names, so a method added to it later is covered without anyone editing this.
 * When a new platform-scope source appears, add it here — that is the one edit
 * that keeps the gate honest.
 *
 * `getHardwareProfile()` is deliberately NOT listed. `/api/ai/harness/metrics`
 * reads it to derive a health verdict and never returns the profile, so a
 * blanket entry would fail a route that discloses nothing. The two routes that
 * DO return it — `/hardware` and `/config` — are asserted individually in the
 * gate instead. Matching reads is a proxy for what a response discloses, and
 * this is where the proxy needs a hand.
 *
 * A caveat worth stating plainly: this is still a list. It cannot know about a
 * source nobody has told it about, which is exactly how v82 found what v81
 * missed, and v83 again after that. It narrows the gap; it does not close it.
 */
export const PLATFORM_TELEMETRY_SOURCES: readonly string[] = [
  "getPipelineStats()",
  "batchLogWriter.getStats()",
  "getClusterStats()",
  "getFileTailerStats()",
  "liveEventsPerSecond()",
  // Whole class: host CPU/memory/load, and per-endpoint timing for every
  // tenant's traffic on this node. Several of its methods accept a tenantId and
  // ignore it, so a tenant-looking call site proves nothing.
  "PerformanceMonitor.",
  // v83: node-wide live-tail subscriber count, and the AI load balancer's
  // request/token/latency/queue counters plus the shared AI cache — whose
  // topQueries carries other tenants' query text.
  "liveSubscriberCount()",
  "aiLoadBalancer.getStats()",
  "os.cpus()",
  "os.freemem()",
  "os.totalmem()",
  "os.loadavg()",
  "process.memoryUsage()",
  "process.uptime()",
];

/** What a response's platform-scope fields represent for this caller. */
export type TelemetryScope = "platform" | "tenant";

/**
 * May this request see platform-wide telemetry?
 *
 * Reads the same server-controlled session role `requireRole` uses, with the
 * same fail-safe: an absent or unrecognised role is treated as the least
 * privileged, never as an administrator. Deliberately NOT `user.claims.role` —
 * that is the raw IdP token, which a user-influenceable attribute could set.
 */
export function canViewPlatformTelemetry(req: Request): boolean {
  const role = (req as any).user?.role;
  return role === "admin" || role === "superadmin";
}

/** `"platform"` when the caller is receiving the unredacted response. */
export function telemetryScopeFor(req: Request): TelemetryScope {
  return canViewPlatformTelemetry(req) ? "platform" : "tenant";
}

/**
 * Strip platform-scope keys from a mixed payload unless the caller is an admin.
 *
 * `platformKeys` are removed outright for a non-admin — not set to 0, null or
 * {} — and `telemetryScope` is stamped on every response so the absence is
 * legible as policy rather than as a missing measurement.
 *
 * Returns a new object; the caller's payload is not mutated.
 */
export function redactPlatformTelemetry<T extends Record<string, any>>(
  req: Request,
  payload: T,
  platformKeys: readonly (keyof T & string)[],
): T & { telemetryScope: TelemetryScope } {
  const scope = telemetryScopeFor(req);
  const out: Record<string, any> = { ...payload, telemetryScope: scope };
  if (scope !== "platform") {
    for (const k of platformKeys) delete out[k];
  }
  return out as T & { telemetryScope: TelemetryScope };
}
