/**
 * Asset Auto-Discovery Service
 * Periodically scans recent security logs for new source/destination IPs
 * and upserts them into networkAssets so the asset inventory stays current.
 * Runs in the background — safe to disable by not calling startAssetDiscovery().
 *
 * #StumpIndustriesLLC;)
 */
import { db } from "./db";
import { securityLogs, networkAssets } from "@shared/schema";
import { and, eq, gte, isNotNull, ne, sql } from "drizzle-orm";
import { createChildLogger } from "./logger";
import { probe, takeCapped } from "./sweepCoverage";

const log = createChildLogger("asset-discovery");

// RFC-1918 and loopback — don't pollute the asset inventory with these
const PRIVATE_IP_PATTERNS = [
  /^127\./,
  /^10\./,
  /^172\.(1[6-9]|2\d|3[01])\./,
  /^192\.168\./,
  /^169\.254\./,
  /^100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\./, // CGNAT 100.64.0.0/10 (RFC 6598) — not internet-routable
  /^::1$/,
  /^f[cd][0-9a-f]{2}:/i, // IPv6 Unique Local Addresses fc00::/7 (fc/fd) — internal, never internet-routable
  /^fe[89ab][0-9a-f]:/i, // IPv6 link-local fe80::/10 (fe80–febf), not just fe80:
];

function isRoutablePublicIP(ip: string): boolean {
  return !PRIVATE_IP_PATTERNS.some((p) => p.test(ip));
}

// Simple IP validation
const IP_RE = /^(\d{1,3}\.){3}\d{1,3}$|^[0-9a-fA-F:]{2,39}$/;

const PER_TENANT_ROW_CAP = 500;

// Scan recent logs for new public source IPs and upsert them as assets.
// `tenantId` scopes the scan to one tenant: when supplied, the row cap applies to
// THAT tenant alone, so one noisy tenant can't consume a global budget and starve
// others' discovery (the manual trigger always passes it; the background sweep
// fans out per tenant — see discoverAllTenants). Omitting it preserves the old
// all-tenant single-pass behavior for any legacy caller.
export async function discoverFromLogs(lookbackMs: number = 5 * 60 * 1000, tenantId?: string) {
  const since = new Date(Date.now() - lookbackMs);

  const conditions = [
    gte(securityLogs.timestamp, since),
    isNotNull(securityLogs.sourceIp),
    isNotNull(securityLogs.tenantId),
    ne(securityLogs.sourceIp, ""),
  ];
  if (tenantId) conditions.push(eq(securityLogs.tenantId, tenantId));

  // Fetch distinct (tenantId, sourceIp) pairs seen in the lookback window
  const rows = await db
    .selectDistinct({
      tenantId: securityLogs.tenantId,
      ip: securityLogs.sourceIp,
      source: securityLogs.source,
    })
    .from(securityLogs)
    .where(and(...conditions))
    .limit(PER_TENANT_ROW_CAP);

  // Deduplicate by (tenantId, ip) and filter invalid/private IPs
  const seen = new Map<string, { tenantId: string; ip: string; source: string | null }>();
  for (const row of rows) {
    const { tenantId, ip, source } = row;
    if (!tenantId || !ip || !IP_RE.test(ip)) continue;
    if (!isRoutablePublicIP(ip)) continue;
    const key = `${tenantId}:${ip}`;
    if (!seen.has(key)) seen.set(key, { tenantId, ip, source: source ?? null });
  }

  if (seen.size === 0) return;

  const now = new Date();
  const entries = Array.from(seen.values()).map(({ tenantId, ip, source }) => ({
    name: ip,
    assetType: "unknown" as const,
    ipAddress: ip,
    tenantId,
    status: "active",
    criticality: "low",
    lastSeen: now,
    discoveredAt: now,
    updatedAt: now,
    metadata: { discoveredBy: "log_auto_discovery", logSource: source ?? "syslog" },
  }));

  try {
    // Single bulk upsert: update lastSeen/updatedAt on conflict, insert new rows otherwise.
    // The unique index on (tenant_id, ip_address) is PARTIAL — it has WHERE
    // tenant_id IS NOT NULL AND ip_address IS NOT NULL in shared/schema.ts.
    // PG only matches a partial unique index for ON CONFLICT when the
    // statement supplies an identical WHERE predicate. Without
    // targetWhere, the planner raises:
    //   no unique or exclusion constraint matching the ON CONFLICT specification
    // — visible as 'Asset bulk upsert failed' in the discovery log on
    // every syslog batch.
    await db.insert(networkAssets).values(entries).onConflictDoUpdate({
      target: [networkAssets.tenantId, networkAssets.ipAddress],
      targetWhere: sql`${networkAssets.tenantId} IS NOT NULL AND ${networkAssets.ipAddress} IS NOT NULL`,
      set: { lastSeen: now, updatedAt: now },
    });
    log.debug(`Asset discovery upserted ${entries.length} asset(s)`);
  } catch (err: any) {
    log.warn(`Asset bulk upsert failed: ${err?.message ?? String(err)}`, { stack: err?.stack });
  }
}

// Cap on tenants processed per background sweep — a backstop against an
// unbounded fan-out, not an expected limit (real deployments have far fewer).
const MAX_TENANTS_PER_SWEEP = 2000;

// Background sweep: enumerate tenants with recent activity and run discovery for
// each one under its OWN row cap. This replaces a single global .limit(500) scan
// in which one high-volume tenant could consume the entire budget and leave other
// tenants' new assets permanently undiscovered while the flood continued.
export async function discoverAllTenants(lookbackMs: number = 5 * 60 * 1000) {
  const since = new Date(Date.now() - lookbackMs);
  const tenants = takeCapped(await db
    .selectDistinct({ tenantId: securityLogs.tenantId })
    .from(securityLogs)
    .where(and(gte(securityLogs.timestamp, since), isNotNull(securityLogs.tenantId)))
    .limit(probe(MAX_TENANTS_PER_SWEEP)),
    MAX_TENANTS_PER_SWEEP, "asset-discovery:tenants", "tenant");
  for (const { tenantId } of tenants) {
    if (!tenantId) continue;
    try {
      await discoverFromLogs(lookbackMs, tenantId);
    } catch (e: any) {
      log.warn(`Asset discovery failed for tenant ${tenantId}: ${e?.message ?? String(e)}`, { stack: e?.stack });
    }
  }
}

let _timer: ReturnType<typeof setInterval> | null = null;

export function startAssetDiscovery(intervalMs: number = 5 * 60 * 1000) {
  if (_timer) return;
  // Run once immediately (5-min lookback), then on the interval — per-tenant so
  // no single tenant starves the others.
  discoverAllTenants(intervalMs).catch((e: any) =>
    log.error(`Initial asset discovery failed: ${e?.message ?? String(e)}${e?.cause?.message ? ` | cause: ${e.cause.message}` : ''}`, { stack: e?.stack }),
  );
  _timer = setInterval(() => {
    discoverAllTenants(intervalMs).catch((e: any) =>
      log.error(`Periodic asset discovery failed: ${e?.message ?? String(e)}${e?.cause?.message ? ` | cause: ${e.cause.message}` : ''}`, { stack: e?.stack }),
    );
  }, intervalMs);
  _timer.unref();
  log.info(`Asset auto-discovery started (interval: ${intervalMs / 60000} min)`);
}

export function stopAssetDiscovery() {
  if (_timer) {
    clearInterval(_timer);
    _timer = null;
    log.info("Asset auto-discovery stopped");
  }
}
