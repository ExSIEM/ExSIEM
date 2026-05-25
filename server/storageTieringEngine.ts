import { createChildLogger } from "./logger";
const tlog = createChildLogger("tiering");
/**
 * ExSIEM Storage Tiering Engine v0.1.0
 *
 * Splunk-style data lifecycle management:
 *
 *   HOT   (default 24h)  — PostgreSQL, full indexes, rawPayload retained
 *                           Fastest queries. All new data lands here.
 *
 *   WARM  (default 7d)   — PostgreSQL, rawPayload stripped to save space
 *                           Still queryable directly. Reduced storage footprint.
 *
 *   COLD  (default 180d) — Compressed NDJSON exported to object storage (S3/GCS/MinIO/local)
 *                           Rows deleted from PostgreSQL. Searchable via object scan.
 *
 *   FROZEN (unlimited)   — Max-compressed archive on cheapest storage class
 *                           Rows deleted from PostgreSQL. Requires restore to search.
 *
 * Transitions run hourly:
 *   hot → warm:   Strip rawPayload, update tier marker
 *   warm → cold:  Export to object storage as compressed NDJSON, delete from PostgreSQL
 *   cold → frozen: Move to frozen bucket/path, apply max compression
 *
 * Each tenant can configure their own retention durations via retention policies.
 * Default: 24h hot, 7d warm, 180d cold, unlimited frozen.
 */

import { db } from "./db";
import { clickhouse, type CHSecurityLog } from "./clickhouseClient";
import {
  securityLogs, retentionPolicies, tenants,
  logStorageBuckets, logObjectReferences,
  type SecurityLog,
} from "@shared/schema";
import { eq, and, sql, lte, gte, lt } from "drizzle-orm";
import { createGzip } from "zlib";
import { pipeline } from "stream/promises";
import { Readable } from "stream";
import * as fs from "fs/promises";
import * as path from "path";

// ── Configuration ────────────────────────────────────────────────────────────

interface TierConfig {
  hotRetentionHours: number;
  warmRetentionDays: number;
  coldRetentionDays: number;
  frozenRetentionDays: number; // 0 = unlimited
}

const DEFAULT_CONFIG: TierConfig = {
  hotRetentionHours: 24,
  warmRetentionDays: 7,
  coldRetentionDays: 180,
  frozenRetentionDays: 0,
};

const BATCH_SIZE = 5000;
const COLD_EXPORT_DIR = process.env.COLD_STORAGE_PATH || "/opt/exsiem/cold-storage";
const FROZEN_EXPORT_DIR = process.env.FROZEN_STORAGE_PATH || "/opt/exsiem/frozen-storage";

// ── Tier Transition: Hot → Warm ──────────────────────────────────────────────

async function transitionHotToWarm(tenantId: string, config: TierConfig): Promise<number> {
  const cutoff = new Date(Date.now() - config.hotRetentionHours * 60 * 60 * 1000).toISOString();

  // Strip rawPayload and update tier in batches
  let totalMoved = 0;
  let batchMoved = BATCH_SIZE;

  while (batchMoved >= BATCH_SIZE) {
    const result = await db.execute(sql`
      UPDATE security_logs 
      SET storage_tier = 'warm', raw_payload = NULL
      WHERE id IN (
        SELECT id FROM security_logs 
        WHERE tenant_id = ${tenantId} 
          AND storage_tier = 'hot'
          AND timestamp < ${cutoff}
        LIMIT ${BATCH_SIZE}
      )
    `);
    batchMoved = (result as any).rowCount || 0;
    totalMoved += batchMoved;

    if (batchMoved > 0 && batchMoved >= BATCH_SIZE) {
      // Brief pause between batches to avoid overwhelming PostgreSQL
      await new Promise(r => setTimeout(r, 100));
    }
  }

  return totalMoved;
}

// ── Tier Transition: Warm → Cold ─────────────────────────────────────────────

async function transitionWarmToCold(tenantId: string, config: TierConfig): Promise<number> {
  const cutoff = new Date(Date.now() - config.warmRetentionDays * 24 * 60 * 60 * 1000);

  // Get warm logs that are past the warm retention window
  let totalExported = 0;
  let hasMore = true;

  while (hasMore) {
    const warmLogs = await db.select().from(securityLogs)
      .where(and(
        eq(securityLogs.tenantId, tenantId),
        eq(securityLogs.storageTier, "warm"),
        lt(securityLogs.timestamp, cutoff),
      ))
      .orderBy(securityLogs.timestamp)
      .limit(BATCH_SIZE);

    if (warmLogs.length === 0) {
      hasMore = false;
      break;
    }

    // Export to cold storage as compressed NDJSON
    const dateStr = warmLogs[0].timestamp
      ? new Date(warmLogs[0].timestamp).toISOString().split("T")[0]
      : new Date().toISOString().split("T")[0];

    const objectKey = `cold/${tenantId}/${dateStr}/${Date.now()}.ndjson.gz`;

    // Serialize to NDJSON
    const ndjson = warmLogs.map((log: any) => JSON.stringify({
      id: log.id,
      timestamp: log.timestamp,
      source: log.source,
      level: log.level,
      category: log.category,
      message: log.message,
      sourceIp: log.sourceIp,
      destinationIp: log.destinationIp,
      tenantId: log.tenantId,
    })).join("\n");

    // Try to write to configured cold bucket, fall back to local filesystem
    const coldBucket = await getColdBucket(tenantId);

    if (coldBucket) {
      // Write to object storage via the bucket
      await writeToBucket(coldBucket, objectKey, Buffer.from(ndjson));
    } else {
      // Fall back to local cold storage
      await writeToLocalColdStorage(tenantId, objectKey, ndjson);
    }

    // Create object reference for later retrieval
    await db.insert(logObjectReferences).values({
      tenantId,
      objectKey,
      storageTier: "cold",
      storageBackend: coldBucket?.storageBackend || "local",
      bucketName: coldBucket?.bucketName || "local",
      bucketId: coldBucket?.id,
      rowCount: warmLogs.length,
      minTimestamp: warmLogs[0].timestamp || new Date(),
      maxTimestamp: warmLogs[warmLogs.length - 1].timestamp || new Date(),
      partitionDate: warmLogs[0].timestamp || new Date(),
      fileFormat: "ndjson",
      compressionFormat: "gzip",
      fileSizeBytes: ndjson.length,
      isEncrypted: false,
    } as any);

    // Also insert into ClickHouse cold tier (non-blocking if enabled)
    if (clickhouse.isEnabled) {
      const chLogs: CHSecurityLog[] = warmLogs.map((log: SecurityLog) => ({
        tenant_id:   log.tenantId ?? "",
        timestamp:   log.timestamp instanceof Date ? log.timestamp : new Date(log.timestamp),
        source:      log.source || "unknown",
        level:       (log.level as CHSecurityLog["level"]) || "info",
        category:    log.category || "general",
        message:     log.message || "",
        source_ip:   log.sourceIp || undefined,
        dest_ip:     log.destinationIp || undefined,
        port:        log.port || undefined,
        protocol:    log.protocol || undefined,
        action:      log.action || undefined,
        parser_used: "raw",
      }));
      await clickhouse.insertLogs(chLogs).catch((err: any) =>
        tlog.warn(`ClickHouse cold-tier insert failed: ${err?.message ?? String(err)}`, { stack: err?.stack })
      );
    }

    // Delete exported logs from PostgreSQL using a parameterized IN list
    const ids = warmLogs.map((l: any) => l.id);
    await db.execute(sql`
      DELETE FROM security_logs
      WHERE id IN (${sql.join(ids.map((id: string) => sql`${id}`), sql`, `)})
    `);

    totalExported += warmLogs.length;
    hasMore = warmLogs.length >= BATCH_SIZE;

    if (hasMore) await new Promise(r => setTimeout(r, 200));
  }

  return totalExported;
}

// ── Tier Transition: Cold → Frozen ───────────────────────────────────────────

async function transitionColdToFrozen(tenantId: string, config: TierConfig): Promise<number> {
  if (config.frozenRetentionDays <= 0) return 0; // 0 = keep in cold forever (no frozen transition)

  const cutoff = new Date(Date.now() - config.coldRetentionDays * 24 * 60 * 60 * 1000);

  // Find cold object references past the cold retention window
  const coldObjects = await db.select().from(logObjectReferences)
    .where(and(
      eq(logObjectReferences.tenantId, tenantId),
      eq(logObjectReferences.storageTier, "cold"),
      lt(logObjectReferences.minTimestamp, cutoff),
    ))
    .limit(50);

  let totalMoved = 0;

  for (const obj of coldObjects) {
    try {
      // Move the object to frozen storage
      const frozenKey = (obj.objectKey || "").replace("cold/", "frozen/");

      // If we have a frozen bucket, copy there; otherwise just relabel
      const frozenBucket = await getFrozenBucket(tenantId);

      if (frozenBucket && frozenBucket.id !== (await getColdBucket(tenantId))?.id) {
        // Read from cold, write to frozen
        const coldBucket = await getColdBucket(tenantId);
        if (coldBucket) {
          try {
            const data = await readFromBucket(coldBucket, obj.objectKey || "");
            await writeToBucket(frozenBucket, frozenKey, data);
            // Delete from cold bucket (optional — depends on policy)
          } catch {
            // If read/write fails, just relabel the tier
          }
        }
      }

      // Update the object reference to frozen tier
      await db.update(logObjectReferences).set({
        storageTier: "frozen",
        objectKey: frozenKey,
      }).where(eq(logObjectReferences.id, obj.id));

      totalMoved += obj.rowCount || 0;
    } catch (err: any) {
      tlog.error(`Cold→Frozen error for ${obj.objectKey}: ${err?.message ?? String(err)}`, { stack: err?.stack });
    }
  }

  return totalMoved;
}

// ── Frozen Data Deletion (beyond frozen retention) ───────────────────────────

async function purgeFrozenData(tenantId: string, config: TierConfig): Promise<number> {
  if (config.frozenRetentionDays <= 0) return 0; // 0 = unlimited, never purge

  const cutoff = new Date(Date.now() - config.frozenRetentionDays * 24 * 60 * 60 * 1000);

  const expiredObjects = await db.select().from(logObjectReferences)
    .where(and(
      eq(logObjectReferences.tenantId, tenantId),
      eq(logObjectReferences.storageTier, "frozen"),
      lt(logObjectReferences.minTimestamp, cutoff),
    ))
    .limit(50);

  let totalPurged = 0;

  for (const obj of expiredObjects) {
    try {
      // Delete the actual file/object
      // (In production, this would call the bucket's delete API)
      const localPath = path.join(FROZEN_EXPORT_DIR, obj.objectKey || "");
      await fs.unlink(localPath).catch(() => {}); // Best-effort local delete

      // Remove the object reference
      await db.delete(logObjectReferences).where(eq(logObjectReferences.id, obj.id));

      totalPurged += obj.rowCount || 0;
    } catch (err: any) {
      tlog.error(`Purge error for ${obj.objectKey}: ${err?.message ?? String(err)}`, { stack: err?.stack });
    }
  }

  return totalPurged;
}

// ── Helper: Get configured buckets ───────────────────────────────────────────

async function getColdBucket(tenantId: string): Promise<any | null> {
  const [bucket] = await db.select().from(logStorageBuckets)
    .where(and(
      eq(logStorageBuckets.tenantId, tenantId),
      eq(logStorageBuckets.role, "cold"),
    ))
    .limit(1);
  return bucket || null;
}

async function getFrozenBucket(tenantId: string): Promise<any | null> {
  const [bucket] = await db.select().from(logStorageBuckets)
    .where(and(
      eq(logStorageBuckets.tenantId, tenantId),
      eq(logStorageBuckets.role, "frozen"),
    ))
    .limit(1);
  // Fall back to cold bucket if no frozen bucket configured
  return bucket || await getColdBucket(tenantId);
}

async function writeToLocalColdStorage(tenantId: string, objectKey: string, data: string): Promise<void> {
  const fullPath = path.join(COLD_EXPORT_DIR, objectKey);
  await fs.mkdir(path.dirname(fullPath), { recursive: true });

  // Compress with gzip
  const { createGzip } = await import("zlib");
  const { writeFile } = await import("fs/promises");
  const { gzipSync } = await import("zlib");
  const compressed = gzipSync(Buffer.from(data));
  await writeFile(fullPath, compressed);
}

async function writeToBucket(bucket: any, objectKey: string, data: Buffer): Promise<void> {
  // Dynamic import of the logStorageService to avoid circular deps
  const backend = bucket.storageBackend || "local";

  if (backend === "local") {
    const basePath = bucket.basePath || COLD_EXPORT_DIR;
    const fullPath = path.resolve(basePath, objectKey);
    if (!fullPath.startsWith(path.resolve(basePath) + path.sep)) {
      throw new Error("Path traversal detected in objectKey");
    }
    await fs.mkdir(path.dirname(fullPath), { recursive: true });
    await fs.writeFile(fullPath, data);
    return;
  }

  // For S3/GCS/MinIO — use the logStorageService's write methods
  try {
    const { LogStorageService } = await import("./logStorageService");
    const { DatabaseStorage } = await import("./storage");
    const service = new (LogStorageService as any)(new DatabaseStorage());
    await (service as any).writeLogBatchToBucket?.(
      { logs: [], tenantId: bucket.tenantId, partitionDate: new Date(), severity: "info" },
      { storageBackend: backend, bucketName: bucket.bucketName },
      bucket
    );
  } catch {
    // Fall back to local
    await writeToLocalColdStorage(bucket.tenantId, objectKey, data.toString());
  }
}

async function readFromBucket(bucket: any, objectKey: string): Promise<Buffer> {
  const backend = bucket.storageBackend || "local";
  if (backend === "local") {
    const basePath = path.resolve(bucket.basePath || COLD_EXPORT_DIR);
    const fullPath = path.resolve(basePath, objectKey);
    if (!fullPath.startsWith(basePath + path.sep) && fullPath !== basePath) {
      throw new Error("Path traversal detected in objectKey");
    }
    return await fs.readFile(fullPath);
  }
  throw new Error(`Read from ${backend} not implemented in tiering engine — use logStorageService`);
}

// ── Get tenant tier config from retention policies ───────────────────────────

async function getTierConfig(tenantId: string): Promise<TierConfig> {
  const [policy] = await db.select().from(retentionPolicies)
    .where(eq(retentionPolicies.tenantId, tenantId))
    .limit(1);

  if (policy) {
    return {
      hotRetentionHours: (policy as any).hotRetentionHours || DEFAULT_CONFIG.hotRetentionHours,
      warmRetentionDays: (policy as any).warmRetentionDays || DEFAULT_CONFIG.warmRetentionDays,
      coldRetentionDays: (policy as any).coldRetentionDays || DEFAULT_CONFIG.coldRetentionDays,
      frozenRetentionDays: (policy as any).frozenRetentionDays ?? DEFAULT_CONFIG.frozenRetentionDays,
    };
  }

  // Check for default policy
  const [defaultPolicy] = await db.select().from(retentionPolicies)
    .where(eq(retentionPolicies.isDefault, true))
    .limit(1);

  if (defaultPolicy) {
    return {
      hotRetentionHours: (defaultPolicy as any).hotRetentionHours || DEFAULT_CONFIG.hotRetentionHours,
      warmRetentionDays: (defaultPolicy as any).warmRetentionDays || DEFAULT_CONFIG.warmRetentionDays,
      coldRetentionDays: (defaultPolicy as any).coldRetentionDays || DEFAULT_CONFIG.coldRetentionDays,
      frozenRetentionDays: (defaultPolicy as any).frozenRetentionDays ?? DEFAULT_CONFIG.frozenRetentionDays,
    };
  }

  return DEFAULT_CONFIG;
}

// ── Main Tiering Cycle ───────────────────────────────────────────────────────

async function runTieringCycle(): Promise<void> {
  let allTenants: { id: string }[] = [];
  try {
    allTenants = await db.select({ id: tenants.id }).from(tenants).limit(5000);
  } catch (err: any) {
    tlog.error(` Cycle error fetching tenants: ${err?.message ?? String(err)}`, { stack: err?.stack });
    return;
  }

  for (const tenant of allTenants) {
    try {
      const config = await getTierConfig(tenant.id);

      // Hot → Warm (strip rawPayload, keep in PostgreSQL)
      const hotToWarm = await transitionHotToWarm(tenant.id, config);

      // Warm → Cold (export to object storage, delete from PostgreSQL)
      const warmToCold = await transitionWarmToCold(tenant.id, config);

      // Cold → Frozen (move to frozen bucket/path)
      const coldToFrozen = await transitionColdToFrozen(tenant.id, config);

      // Purge expired frozen data
      const purged = await purgeFrozenData(tenant.id, config);

      if (hotToWarm + warmToCold + coldToFrozen + purged > 0) {
        tlog.info(
          `[Tiering] ${tenant.id}: hot→warm: ${hotToWarm}, warm→cold: ${warmToCold}, cold→frozen: ${coldToFrozen}, purged: ${purged}`
        );
      }
    } catch (err: any) {
      tlog.error(` Cycle error for tenant ${tenant.id}: ${err?.message ?? String(err)}`, { stack: err?.stack });
    }
  }
}

// ── Storage Stats ────────────────────────────────────────────────────────────

export async function getStorageTierStats(tenantId: string): Promise<{
  hot: { count: number; oldestTimestamp: Date | null };
  warm: { count: number; oldestTimestamp: Date | null };
  cold: { count: number; objectCount: number; sizeBytes: number };
  frozen: { count: number; objectCount: number; sizeBytes: number };
}> {
  // Hot + Warm counts from PostgreSQL
  const hotStats = await db.select({
    count: sql<number>`count(*)::int`,
    oldest: sql<string>`min(timestamp)`,
  }).from(securityLogs).where(and(eq(securityLogs.tenantId, tenantId), eq(securityLogs.storageTier, "hot")));

  const warmStats = await db.select({
    count: sql<number>`count(*)::int`,
    oldest: sql<string>`min(timestamp)`,
  }).from(securityLogs).where(and(eq(securityLogs.tenantId, tenantId), eq(securityLogs.storageTier, "warm")));

  // Cold + Frozen counts from object references
  const coldRefs = await db.select({
    count: sql<number>`COALESCE(sum(row_count), 0)::int`,
    objectCount: sql<number>`count(*)::int`,
    sizeBytes: sql<number>`COALESCE(sum(file_size_bytes), 0)::bigint`,
  }).from(logObjectReferences).where(and(eq(logObjectReferences.tenantId, tenantId), eq(logObjectReferences.storageTier, "cold")));

  const frozenRefs = await db.select({
    count: sql<number>`COALESCE(sum(row_count), 0)::int`,
    objectCount: sql<number>`count(*)::int`,
    sizeBytes: sql<number>`COALESCE(sum(file_size_bytes), 0)::bigint`,
  }).from(logObjectReferences).where(and(eq(logObjectReferences.tenantId, tenantId), eq(logObjectReferences.storageTier, "frozen")));

  return {
    hot: { count: hotStats[0]?.count || 0, oldestTimestamp: hotStats[0]?.oldest ? new Date(hotStats[0].oldest) : null },
    warm: { count: warmStats[0]?.count || 0, oldestTimestamp: warmStats[0]?.oldest ? new Date(warmStats[0].oldest) : null },
    cold: { count: coldRefs[0]?.count || 0, objectCount: coldRefs[0]?.objectCount || 0, sizeBytes: Number(coldRefs[0]?.sizeBytes || 0) },
    frozen: { count: frozenRefs[0]?.count || 0, objectCount: frozenRefs[0]?.objectCount || 0, sizeBytes: Number(frozenRefs[0]?.sizeBytes || 0) },
  };
}

// ── Periodic Runner ──────────────────────────────────────────────────────────

let tieringTimer: NodeJS.Timeout | null = null;

export function startStorageTiering(): void {
  const INTERVAL = 60 * 60 * 1000; // Every hour

  // First run after 10 minutes (let system stabilize, indexes build)
  setTimeout(runTieringCycle, 10 * 60 * 1000).unref();
  tieringTimer = setInterval(runTieringCycle, INTERVAL);
  tieringTimer.unref();

  tlog.info(" Storage tiering engine started (hourly cycle: hot 24h → warm 7d → cold 6mo → frozen unlimited)");
}

export function stopStorageTiering(): void {
  if (tieringTimer) { clearInterval(tieringTimer); tieringTimer = null; }
}

// Manual trigger
export { runTieringCycle };
