/**
 * Asset Auto-Discovery Service
 * Periodically scans recent security logs for new source/destination IPs
 * and upserts them into networkAssets so the asset inventory stays current.
 * Runs in the background — safe to disable by not calling startAssetDiscovery().
 */
import { db } from "./db";
import { securityLogs, networkAssets } from "@shared/schema";
import { sql, and, eq, gte, isNotNull, ne } from "drizzle-orm";
import { createChildLogger } from "./logger";

const log = createChildLogger("asset-discovery");

// RFC-1918 and loopback — don't pollute the asset inventory with these
const PRIVATE_IP_PATTERNS = [
  /^127\./,
  /^10\./,
  /^172\.(1[6-9]|2\d|3[01])\./,
  /^192\.168\./,
  /^169\.254\./,
  /^::1$/,
  /^fe80:/i,
];

function isRoutablePublicIP(ip: string): boolean {
  return !PRIVATE_IP_PATTERNS.some((p) => p.test(ip));
}

// Simple IP validation
const IP_RE = /^(\d{1,3}\.){3}\d{1,3}$|^[0-9a-fA-F:]{2,39}$/;

async function discoverFromLogs(lookbackMs: number = 5 * 60 * 1000) {
  const since = new Date(Date.now() - lookbackMs);

  // Fetch distinct (tenantId, sourceIp) pairs seen in the lookback window
  const rows = await db
    .selectDistinct({
      tenantId: securityLogs.tenantId,
      ip: securityLogs.sourceIp,
      source: securityLogs.source,
    })
    .from(securityLogs)
    .where(
      and(
        gte(securityLogs.timestamp, since),
        isNotNull(securityLogs.sourceIp),
        isNotNull(securityLogs.tenantId),
        ne(securityLogs.sourceIp, ""),
      ),
    )
    .limit(500);

  let upserted = 0;

  for (const row of rows) {
    const { tenantId, ip, source } = row;
    if (!tenantId || !ip || !IP_RE.test(ip)) continue;

    // Skip RFC-1918 / loopback — those are already covered by manual asset entries
    if (!isRoutablePublicIP(ip)) continue;

    try {
      // Upsert: if an asset with this IP already exists for the tenant, update lastSeen;
      // otherwise create a minimal asset record tagged as "discovered".
      const existing = await db
        .select({ id: networkAssets.id })
        .from(networkAssets)
        .where(and(eq(networkAssets.tenantId, tenantId), eq(networkAssets.ipAddress, ip)))
        .limit(1);

      if (existing.length > 0) {
        await db
          .update(networkAssets)
          .set({ lastSeen: new Date(), updatedAt: new Date() })
          .where(and(eq(networkAssets.id, existing[0].id), eq(networkAssets.tenantId, tenantId)));
      } else {
        await db.insert(networkAssets).values({
          name: ip,
          assetType: "unknown",
          ipAddress: ip,
          tenantId,
          status: "active",
          criticality: "low",
          lastSeen: new Date(),
          discoveredAt: new Date(),
          metadata: { discoveredBy: "log_auto_discovery", logSource: source ?? "syslog" },
        });
        upserted++;
      }
    } catch (err: any) {
      // Non-fatal — log and continue
      log.warn(`Asset upsert failed for ${ip} (tenant=${tenantId}): ${err?.message ?? String(err)}`, { stack: err?.stack });
    }
  }

  if (upserted > 0) {
    log.info(`Auto-discovered ${upserted} new asset(s) from logs`);
  }
}

let _timer: ReturnType<typeof setInterval> | null = null;

export function startAssetDiscovery(intervalMs: number = 5 * 60 * 1000) {
  if (_timer) return;
  // Run once immediately (5-min lookback), then on the interval
  discoverFromLogs(intervalMs).catch((e: any) =>
    log.error(`Initial asset discovery failed: ${e?.message ?? String(e)}${e?.cause?.message ? ` | cause: ${e.cause.message}` : ''}`, { stack: e?.stack }),
  );
  _timer = setInterval(() => {
    discoverFromLogs(intervalMs).catch((e: any) =>
      log.error(`Periodic asset discovery failed: ${e?.message ?? String(e)}${e?.cause?.message ? ` | cause: ${e.cause.message}` : ''}`, { stack: e?.stack }),
    );
  }, intervalMs);
  log.info(`Asset auto-discovery started (interval: ${intervalMs / 60000} min)`);
}

export function stopAssetDiscovery() {
  if (_timer) {
    clearInterval(_timer);
    _timer = null;
    log.info("Asset auto-discovery stopped");
  }
}
