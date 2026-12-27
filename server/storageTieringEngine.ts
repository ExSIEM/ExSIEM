import { cycleWatch, LONG_CYCLE_LIMIT_MS } from "./cycleWatch";
import { residentTierCounts, forgetResidentTierCounts } from "./lib/residentTierCounts";
import { createChildLogger } from "./logger";
const tlog = createChildLogger("tiering");
/**
 * ExSIEM Storage Tiering Engine v0.1.0
 *
 * Splunk-style data lifecycle management:
 *
 *   HOT   (default 7d)   — PostgreSQL, full indexes, rawPayload retained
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
 * Default: 7d hot, then 30d warm (cold at 37d of age), 180d cold, unlimited frozen
 * (shared/tierDefaults.ts).
 */

import { db, pool } from "./db";
import { writeFileDurable } from "./lib/durableWrite";
import { usableLocalBucketDir } from "./lib/localStoragePath";
import { isOpenOffenseEvidence } from "./lib/openOffenseEvidence";
import { pickBucketForRole } from "./lib/bucketSelection";
import {
  securityLogs, retentionPolicies, tenants,
  logStorageBuckets, logObjectReferences, logStorageConfigs,
  DEFAULT_TENANT_ID,
  type SecurityLog,
} from "@shared/schema";
import { eq, and, sql, lte, gte, lt, inArray, asc, desc } from "drizzle-orm";
// Shared "which policy governs this tenant" precedence — the tiering engine and
// the retention engine must agree on the row, or one can archive/purge under a
// policy the other (and the UI) never saw. See retentionPolicyResolution.ts.
import { POLICY_PRECEDENCE_SQL, pickPolicyPerTenant } from "./retentionPolicyResolution";
import { probe, takeCapped } from "./sweepCoverage";
import { createGzip, gzip } from "zlib";
import { promisify } from "util";
import { pipeline } from "stream/promises";
import { Readable } from "stream";
import * as fs from "fs/promises";
import * as path from "path";
import { DEFAULT_HOT_RETENTION_HOURS, DEFAULT_WARM_RETENTION_DAYS, DEFAULT_HOT_DAYS, DEFAULT_WARM_PERIOD_DAYS } from "@shared/tierDefaults";

// Async gzip for the NDJSON cold-write blobs. gzipSync compressed multi-MB
// batches on the shared event loop during the hourly leader cycle, stalling
// ingest + HTTP for the duration of each compress.
const gzipAsync = promisify(gzip);

// ── Configuration ────────────────────────────────────────────────────────────

interface TierConfig {
  hotRetentionHours: number;
  warmRetentionDays: number;
  coldRetentionDays: number;
  frozenRetentionDays: number; // 0 = unlimited
  // Destructive-purge gate, mirroring the retention engine. autoDelete defaults false
  // (a tenant that set retention windows for tiering/planning but left Auto-Delete OFF
  // must have NOTHING erased); legalHold (complianceMode legal_hold/worm/hold) overrides
  // everything and blocks all destructive erasure. Only purgeFrozenData is destructive —
  // the hot/warm/cold transitions are non-destructive moves and are NOT gated on these.
  autoDelete: boolean;
  legalHold: boolean;
}

const DEFAULT_CONFIG: TierConfig = {
  hotRetentionHours: DEFAULT_HOT_RETENTION_HOURS,
  warmRetentionDays: DEFAULT_WARM_RETENTION_DAYS,
  coldRetentionDays: 180,
  frozenRetentionDays: 0,
  // Fail-safe: no policy → never purge (matches the retention engine's "no policy and
  // no auto-delete default → nothing purged").
  autoDelete: false,
  legalHold: false,
};

const BATCH_SIZE = 5000;

// Matches the retention engine's RETENTION_TENANT_CAP knob so an MSSP raising
// one does not silently leave the other capped at a different number. Read per
// cycle rather than at module load: the cycle is hourly, so the parseInt is
// free, and a load-time constant makes the value depend on whether the env was
// set before this module was first imported — a footgun for anything that
// configures the process programmatically (tests, embedders, a wrapper that
// reads config before booting the engines).
function tenantSweepCap(): number {
  return Math.max(100, parseInt(process.env.RETENTION_TENANT_CAP ?? "5000", 10) || 5000);
}
// v13 QA bug #6: defaults used to be /opt/exsiem/{cold,frozen}-storage, but
// /opt is root-owned — the service user can't mkdir there, every tier
// transition EACCES'd until the operator noticed disk usage wasn't growing.
// install.sh already creates /var/lib/exsiem/cold owned by the service user
// (validator section 11 enforces it); use that as the default. Frozen falls
// under the same parent so one chown covers both.
const COLD_EXPORT_DIR = process.env.COLD_STORAGE_PATH || process.env.COLD_EXPORT_DIR || "/var/lib/exsiem/cold";

/**
 * Is the cold-tier destination usable by the service user? Asked at BOOT.
 *
 * The default is /var/lib/exsiem/cold, and on a from-source install nothing
 * creates it for the service user — so the first indication that cold tiering
 * cannot work is `EACCES` inside writeToLocalColdStorage, during a scheduled
 * lifecycle run, days after go-live, on the job whose entire purpose is to move
 * data off the hot tier. An external audit hit exactly that: its tiering test
 * failed at the write, before it could exercise any lifecycle behaviour, and the
 * cause was a directory permission rather than anything in the code.
 *
 * The backup directory already gets this treatment at boot
 * (backupDirStartupPreflight) for the same reason. This is its counterpart.
 *
 * Never throws and never blocks startup — an install that does no cold tiering
 * must still serve. It returns the problems for the caller to log loudly.
 */
export async function coldStorageStartupPreflight(): Promise<string[]> {
  const fsp = await import("fs/promises");
  const problems: string[] = [];
  const dir = COLD_EXPORT_DIR;
  try {
    await fsp.mkdir(dir, { recursive: true, mode: 0o750 });
  } catch (e: any) {
    problems.push(
      `Cold-tier directory '${dir}' does not exist and could not be created: ${e?.message ?? String(e)}. ` +
      `Create it for the service user, or set COLD_STORAGE_PATH to a writable path.`,
    );
    return problems;   // ownership/mode checks are moot if it isn't there
  }
  // A create that succeeds is not a write that succeeds — a read-only mount and
  // a root-owned parent both pass mkdir with recursive:true when the directory
  // already exists.
  const probe = `${dir}/.exsiem-write-probe-${process.pid}`;
  try {
    await fsp.writeFile(probe, "ok", { mode: 0o600 });
    await fsp.unlink(probe);
  } catch (e: any) {
    problems.push(
      `Cold-tier directory '${dir}' is not writable by the service user: ${e?.message ?? String(e)}. ` +
      `Cold tiering will fail on every lifecycle run until this is fixed — ` +
      `run: chown -R $(id -u) '${dir}' (or set COLD_STORAGE_PATH).`,
    );
    return problems;
  }
  try {
    const st = await fsp.stat(dir);
    const mode = st.mode & 0o777;
    if (mode & 0o007) {
      problems.push(
        `Cold-tier directory '${dir}' is world-accessible (mode ${mode.toString(8)}). ` +
        `It holds exported raw log data — run: chmod o-rwx '${dir}'`,
      );
    }
    const uid = typeof process.getuid === "function" ? process.getuid() : null;
    if (uid !== null && uid !== 0 && st.uid !== uid) {
      problems.push(
        `Cold-tier directory '${dir}' is owned by uid ${st.uid} but ExSIEM runs as uid ${uid}. ` +
        `Writes work today via group/world permissions, but a permissions change can silently ` +
        `break tiering — run: chown ${uid} '${dir}'.`,
      );
    }
  } catch { /* an operator-managed mount may refuse stat; the write probe passed */ }
  return problems;
}
const FROZEN_EXPORT_DIR = process.env.FROZEN_STORAGE_PATH || "/var/lib/exsiem/frozen";

// ── Schema upkeep ────────────────────────────────────────────────────────────
//
// Tracks the original (pre-compression) byte size of each cold-tier object
// so the storage settings UI can show a per-bucket compression ratio.
// Older installs that pre-date this column get it added on first cold
// write; new installs get it via drizzle-kit push. Defensive `IF NOT
// EXISTS` matches the pattern used by other runtime ensure-table helpers
// in the codebase (see e.g. server/threatIntelHub.ts).
let _uncompressedColumnEnsured = false;
async function ensureLogObjectReferencesUncompressedColumn(): Promise<void> {
  if (_uncompressedColumnEnsured) return;
  try {
    await db.execute(sql`
      ALTER TABLE log_object_references
      ADD COLUMN IF NOT EXISTS uncompressed_bytes BIGINT
    `);
    // Column stats for SQL-side file pruning. The reader passes the
    // user's filter values through a JSONB containment check (@>) so
    // partitions whose distinct-value sets don't include the filter
    // value are skipped before any Parquet open. GIN index keeps the
    // pruning cheap as the references table grows into millions.
    await db.execute(sql`
      ALTER TABLE log_object_references
      ADD COLUMN IF NOT EXISTS column_stats JSONB
    `);
    await db.execute(sql`
      CREATE INDEX IF NOT EXISTS log_object_references_column_stats_gin
      ON log_object_references USING GIN (column_stats)
    `);
    // Cold-tier encryption-at-rest metadata. Required for the reader to
    // decrypt; absence means the file is plaintext (back-compat).
    await db.execute(sql`
      ALTER TABLE log_object_references
      ADD COLUMN IF NOT EXISTS encryption_algorithm TEXT,
      ADD COLUMN IF NOT EXISTS encryption_iv        TEXT,
      ADD COLUMN IF NOT EXISTS encryption_auth_tag  TEXT
    `);
    // Also ensure log_storage_buckets.storage_format exists on installs
    // that pre-date the column. The cold-write branch needs to read it
    // to decide between ndjson and parquet.
    await db.execute(sql`
      ALTER TABLE log_storage_buckets
      ADD COLUMN IF NOT EXISTS storage_format TEXT DEFAULT 'ndjson'
    `);
    _uncompressedColumnEnsured = true;
  } catch (err: any) {
    // Not fatal — write path doesn't depend on the column existing,
    // we just lose the ratio in the UI for this row.
    tlog.warn(`Could not ensure schema columns: ${err?.message ?? String(err)}`);
  }
}

// Resolve the tenant's configured gzip level (log_storage_configs.compressionLevel,
// 1-9). Falls back to 6 (zlib default) when unset, out of range, or unreadable.
async function getTenantGzipLevel(tenantId: string): Promise<number> {
  try {
    const [cfg] = await db.select({ level: logStorageConfigs.compressionLevel })
      .from(logStorageConfigs)
      .where(eq(logStorageConfigs.tenantId, tenantId))
      .limit(1);
    const n = Number(cfg?.level);
    if (Number.isFinite(n) && n >= 1 && n <= 9) return Math.floor(n);
  } catch { /* no config row / old schema — use the default */ }
  return 6;
}

// ── Tier Transition: Hot → Warm ──────────────────────────────────────────────

// Whether the ORIGINAL log line survives the hot→warm transition.
//
// This UPDATE used to unconditionally `raw_payload = NULL`, which destroyed the
// verbatim line every device sent after just hotRetentionHours (then 24h by default) —
// so the "6 months of cold retention" an operator configured only ever held the
// PARSER'S SUMMARY of each event, never the evidence itself, and no setting
// anywhere said so. Nothing downstream could recover it: warm→cold hard-deletes
// the PG rows right after export, so the column was already NULL by the time the
// cold writer serialised the batch.
//
// Keeping it costs warm-window PG space — measured on this corpus, raw_payload
// averages ~415 B against a ~1000 B row, so a warm window holds roughly 40% more
// heap. That is the price of retaining the source line, and it is bounded: at
// warm→cold the rows leave PG entirely and gzip takes the raw text down with the
// rest (measured 4.49x on NDJSON — better than the 4.30x without raw, since raw
// lines repeat heavily inside a batch).
//
// Operators who genuinely need the old footprint back can set
// EXSIEM_WARM_KEEP_RAW=false, which restores the strip — deliberately, and with
// the consequence written down here rather than buried in an UPDATE.
// Read per call, not at module load — same reason as tenantSweepCap(): a
// load-time constant makes the setting depend on whether the env was set before
// this module was first imported, so anything configuring the process
// programmatically (a test, an embedder, a wrapper that reads config before
// booting the engines) silently gets the default instead of what it asked for.
// The transition runs hourly; the property read is free.
function warmKeepRaw(): boolean {
  return process.env.EXSIEM_WARM_KEEP_RAW !== "false";
}

async function transitionHotToWarm(tenantId: string, config: TierConfig): Promise<number> {
  const cutoff = new Date(Date.now() - config.hotRetentionHours * 60 * 60 * 1000).toISOString();

  let totalMoved = 0;
  let batchMoved = BATCH_SIZE;

  while (batchMoved >= BATCH_SIZE) {
    const result = await db.execute(sql`
      UPDATE security_logs
      SET storage_tier = 'warm'${warmKeepRaw() ? sql`` : sql`, raw_payload = NULL`}
      WHERE id IN (
        SELECT id FROM security_logs
        WHERE tenant_id = ${tenantId}
          AND (storage_tier = 'hot' OR storage_tier IS NULL)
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

// Pooled-connection-safe Postgres advisory lock. Session-level advisory locks are
// tied to the CONNECTION, so we hold a dedicated client for the lock's lifetime rather
// than acquiring on one pooled connection and unlocking on another. Guards the warm→cold
// transition against a leader-flap split-brain (two nodes briefly both "leader" running
// the same tenant's transition at once) — belt-and-suspenders over the leader election.
// If the lock isn't free, another node/worker owns this tenant's transition right now.
const COLD_TIER_LOCK_CLASS = 0x0c01d; // stable, arbitrary advisory-lock class id (int4)
async function withColdTierLock<T>(tenantId: string, fn: () => Promise<T>): Promise<T | null> {
  const client = await pool.connect();
  try {
    const got = await client.query("SELECT pg_try_advisory_lock($1, hashtext($2)) AS ok", [COLD_TIER_LOCK_CLASS, tenantId]);
    if (!got.rows[0]?.ok) {
      tlog.info(`warm→cold transition for tenant ${tenantId} skipped — advisory lock held by another node`);
      return null;
    }
    try {
      return await fn();
    } finally {
      await client.query("SELECT pg_advisory_unlock($1, hashtext($2))", [COLD_TIER_LOCK_CLASS, tenantId]).catch(() => {});
    }
  } finally {
    client.release();
  }
}

// Remove any stale plaintext export files left in COLD_EXPORT_DIR/.tmp by a crash
// BETWEEN writing the plaintext Parquet and encrypting+moving it. Without this, a
// crash mid-transition could leave decrypted log data sitting on disk indefinitely
// even when cold encryption is enabled. Called on engine startup. (Cold-tier deferred.)
export async function sweepColdTmp(): Promise<number> {
  const tmpDir = path.join(COLD_EXPORT_DIR, ".tmp");
  try {
    const files = await fs.readdir(tmpDir);
    let removed = 0;
    for (const f of files) {
      await fs.unlink(path.join(tmpDir, f)).then(() => { removed++; }).catch(() => {});
    }
    if (removed > 0) tlog.warn(`cold-tier startup sweep removed ${removed} stale tmp export file(s) from ${tmpDir} (crash residue)`);
    return removed;
  } catch {
    return 0; // .tmp doesn't exist yet — nothing to sweep
  }
}

// Encrypt a cold blob for write, choosing envelope (per-file DEK wrapped by the KEK,
// opt-in via EXSIEM_COLD_ENVELOPE_ENCRYPTION) or the direct-KEK scheme. Returns the
// ciphertext plus the metadata to persist (the envelope wrapped-DEK goes in keyId →
// encryption_key_id). The reader routes on `algorithm`, so either scheme reads back.
async function encryptColdForWrite(
  blob: Buffer,
  aad: string,
): Promise<{ blob: Buffer; algorithm: string; iv: string; authTag: string; keyId: string | null }> {
  const mod = await import("./coldTierEncryption");
  if (mod.coldEnvelopeEnabled()) {
    const enc = mod.encryptColdBlobEnvelope(blob, aad);
    return { blob: enc.ciphertext, algorithm: enc.algorithm, iv: enc.iv.toString("hex"), authTag: enc.authTag.toString("hex"), keyId: enc.wrappedKey };
  }
  const enc = mod.encryptColdBlob(blob, aad);
  return { blob: enc.ciphertext, algorithm: enc.algorithm, iv: enc.iv.toString("hex"), authTag: enc.authTag.toString("hex"), keyId: null };
}

async function transitionWarmToCold(tenantId: string, config: TierConfig): Promise<number> {
  // Serialize per-tenant across nodes (leader-flap guard); skip if another holds it.
  const result = await withColdTierLock(tenantId, () => _transitionWarmToColdLocked(tenantId, config));
  return result ?? 0;
}

async function _transitionWarmToColdLocked(tenantId: string, config: TierConfig): Promise<number> {
  const cutoff = new Date(Date.now() - config.warmRetentionDays * 24 * 60 * 60 * 1000);

  // The tenant's configured gzip level (Storage Settings → compressionLevel).
  // Every gzip call in this export path previously ran at zlib's default —
  // the setting was stored but never reached a writer. Loaded once per cycle.
  const gzipLevel = await getTenantGzipLevel(tenantId);

  // Get warm logs that are past the warm retention window
  let totalExported = 0;
  let hasMore = true;

  while (hasMore) {
    // Rows that are evidence of a still-open offense are neither exported nor
    // deleted: the DELETE below cascades log_offense_mapping, so tiering them out
    // emptied the investigation (getLogsByOffense returned nothing) at
    // warmRetentionDays — then 7 days by default — while the retention engine, at
    // logRetentionDays, kept exactly these rows. Same definition as that engine.
    // They stay warm in PostgreSQL and tier out on the first cycle after the
    // offense closes. Selecting them out (rather than skipping them at the
    // DELETE) keeps export and delete in agreement: nothing is half-moved.
    const warmLogs = await db.select().from(securityLogs)
      .where(and(
        eq(securityLogs.tenantId, tenantId),
        eq(securityLogs.storageTier, "warm"),
        lt(securityLogs.timestamp, cutoff),
        sql`NOT ${isOpenOffenseEvidence(sql`${securityLogs.id}`)}`,
      ))
      .orderBy(securityLogs.timestamp)
      .limit(BATCH_SIZE);

    if (warmLogs.length === 0) {
      hasMore = false;
      break;
    }

    // Try to write to configured cold bucket, fall back to local filesystem
    const coldBucket = await getColdBucket(tenantId);

    // LogsDB-style path: when the cold bucket is configured for parquet,
    // serialise the batch with parquetColdWriter (columnar + per-column
    // BROTLI compression + pre-sort). Gives ~4-5x smaller files than gzip
    // NDJSON on representative SIEM data; see server/parquetColdWriter.ts.
    // Otherwise keep the historical gzip-NDJSON path so existing installs
    // don't change format unless an operator flips the bucket flag.
    const useParquet = (coldBucket?.storageFormat ?? "ndjson") === "parquet";
    const dateStr = warmLogs[0].timestamp
      ? new Date(warmLogs[0].timestamp).toISOString().split("T")[0]
      : new Date().toISOString().split("T")[0];

    let objectKey: string;
    let fileFormat: "ndjson" | "parquet";
    let compressionFormat: "gzip" | "brotli" | "zstd" | "none";
    let fileSizeBytes: number;
    let uncompressedBytes: number;
    let columnStats: Record<string, string[]> | null = null;
    // Optional encryption-at-rest. The bucket's encryptionEnabled flag
    // governs whether we encrypt; if true but no master key is configured
    // we fail loudly rather than silently writing plaintext.
    let encryptionAlgorithm: string | null = null;
    let encryptionIv: string | null = null;
    let encryptionAuthTag: string | null = null;
    let encryptionKeyId: string | null = null; // envelope: the wrapped-DEK metadata
    const shouldEncrypt = coldBucket?.encryptionEnabled === true;
    if (shouldEncrypt) {
      const { coldEncryptionAvailable } = await import("./coldTierEncryption");
      if (!coldEncryptionAvailable()) {
        tlog.error(`bucket ${coldBucket?.id} has encryptionEnabled=true but EXSIEM_COLD_MASTER_KEY is missing — skipping this batch`);
        break;
      }
    }

    if (useParquet) {
      // Write Parquet to a tmp path then either upload to the bucket or
      // move it to the local cold dir, depending on backend.
      objectKey = `cold/${tenantId}/${dateStr}/${Date.now()}.parquet`;
      fileFormat = "parquet";
      compressionFormat = "brotli";
      // The tmp Parquet is written PLAINTEXT before optional encryption, so keep the
      // .tmp dir private (0700) and ALWAYS remove the tmp file in finally — a crash
      // between write and encrypt+move must not leave decrypted log data on disk
      // (a startup sweepColdTmp() also clears any residue). (Cold-tier deferred.)
      const tmpDir = path.join(COLD_EXPORT_DIR, ".tmp");
      await fs.mkdir(tmpDir, { recursive: true, mode: 0o700 });
      const tmpPath = path.join(tmpDir, `parquet-${Date.now()}-${Math.random().toString(36).slice(2, 8)}.parquet`);
      try {
        const { writeParquet } = await import("./parquetColdWriter");
        const result = await writeParquet(warmLogs as any[], { outputPath: tmpPath, compression: "BROTLI" });
        uncompressedBytes = result.uncompressedBytes;
        fileSizeBytes = result.compressedBytes;
        columnStats = result.columnStats as any;
        // Read the plaintext Parquet, optionally encrypt, then place it
        // at its final location. We always go through Buffer here so
        // encryption fits the same pipeline whether we're uploading
        // to a bucket or moving into the local cold dir.
        let blob: Buffer = await fs.readFile(tmpPath);
        if (shouldEncrypt) {
          const enc = await encryptColdForWrite(blob, `${tenantId}:${objectKey}`);
          blob = enc.blob;
          encryptionAlgorithm = enc.algorithm;
          encryptionIv = enc.iv;
          encryptionAuthTag = enc.authTag;
          encryptionKeyId = enc.keyId;
          fileSizeBytes = blob.length;
        }
        if (coldBucket) {
          await writeToBucket(coldBucket, objectKey, blob);
        } else {
          // Local fallback: write the (possibly encrypted) blob into the
          // cold dir at objectKey. We can't simply rename the tmp file
          // because encryption rewrites the bytes.
          const finalPath = coldLocalPath(objectKey);
          await fs.mkdir(path.dirname(finalPath), { recursive: true });
          // Durable before the hot rows are deleted (OPS-21).
          await writeLocalVerified(finalPath, blob);
        }
      } finally {
        await fs.unlink(tmpPath).catch(() => {});
      }
    } else {
      // Random suffix (like the parquet tmp path) so two nodes flushing the same
      // tenant/date in the same millisecond during a leader flap can't collide on
      // the key — a collision would let one node's bytes overwrite the other's file
      // while its reference keeps the original IV/authTag, making that encrypted
      // object fail the GCM tag check (unreadable) on read.
      objectKey = `cold/${tenantId}/${dateStr}/${Date.now()}-${Math.random().toString(36).slice(2, 8)}.ndjson.gz`;
      fileFormat = "ndjson";
      compressionFormat = "gzip";

      // Serialize to NDJSON — persist the FULL investigative field set (mirror the
      // Parquet writer). This is the DEFAULT cold format and the PG source rows are
      // hard-deleted right after export, so any field omitted here is permanently
      // lost for the 90–180d window (ClickHouse only retains 90d). The prior 9-field
      // subset dropped user/action/protocol/port/threatScore/hostname/application/iocs,
      // making them unrecoverable and unsearchable in the cold tier.
      const ndjson = warmLogs.map((log: any) => JSON.stringify({
        id: log.id,
        timestamp: log.timestamp,
        source: log.source,
        level: log.level,
        category: log.category,
        message: log.message,
        sourceIp: log.sourceIp,
        destinationIp: log.destinationIp,
        user: log.user,
        action: log.action,
        protocol: log.protocol,
        port: log.port,
        threatScore: log.threatScore,
        hostname: log.hostname,
        application: log.application,
        iocs: log.iocs,
        tenantId: log.tenantId,
        // The ORIGINAL, unparsed log line (raw_payload.raw) plus the parser's
        // ECS tree. Every parsed column above is a lossy DERIVATION of this —
        // `message` is the parser's summary, not what the device actually sent.
        // Omitting these here meant an analyst pivoting to a >warmRetentionDays
        // window got the summary and could never see the source line again,
        // because the PG rows are hard-deleted right after this export. gzip
        // absorbs most of the extra bytes: raw_payload is highly repetitive
        // across a batch, so it compresses far better than the ~4.3x whole-file
        // average and keeps the cold tier honest about what it retained.
        rawPayload: log.rawPayload,
        normalizedPayload: log.normalizedPayload,
      })).join("\n");
      uncompressedBytes = ndjson.length;

      if (coldBucket) {
        // Encrypt when the bucket requires it — this branch previously wrote
        // NDJSON in PLAINTEXT even with encryptionEnabled=true (the Parquet
        // branch encrypted, this one didn't), silently defeating
        // encryption-at-rest for the default ndjson format. We encrypt the exact
        // bytes the plaintext path would persist so the reader (decrypt → same
        // bytes) is unchanged.
        // gzip to match the `.ndjson.gz` key and compressionFormat="gzip" metadata —
        // the bucket branch previously wrote RAW ndjson (only the local fallback
        // gzipped), so every cold file in a configured bucket was ~10x larger than
        // intended and the `.gz` name/metadata lied. The reader gunzips (decrypt →
        // gunzip for the encrypted case), matching the local path's semantics.
        let blob: Buffer = await gzipAsync(Buffer.from(ndjson), { level: gzipLevel });
        if (shouldEncrypt) {
          const enc = await encryptColdForWrite(blob, `${tenantId}:${objectKey}`);
          blob = enc.blob;
          encryptionAlgorithm = enc.algorithm;
          encryptionIv = enc.iv;
          encryptionAuthTag = enc.authTag;
          encryptionKeyId = enc.keyId;
        }
        await writeToBucket(coldBucket, objectKey, blob);
        fileSizeBytes = blob.length;
      } else if (shouldEncrypt) {
        // Local fallback: the unencrypted path stores gzip(ndjson) and the
        // reader gunzips, so encrypt the gzipped bytes (reader: decrypt → gunzip).
        const enc = await encryptColdForWrite(await gzipAsync(Buffer.from(ndjson), { level: gzipLevel }), `${tenantId}:${objectKey}`);
        encryptionAlgorithm = enc.algorithm;
        encryptionIv = enc.iv;
        encryptionAuthTag = enc.authTag;
        encryptionKeyId = enc.keyId;
        const finalPath = coldLocalPath(objectKey);
        await fs.mkdir(path.dirname(finalPath), { recursive: true });
        // Durable before the hot rows are deleted (OPS-21).
        await writeLocalVerified(finalPath, enc.blob);
        fileSizeBytes = enc.blob.length;
      } else {
        // Record the actual on-disk (gzip-compressed) size, not the uncompressed
        // NDJSON length — the latter made the storage-settings compression-ratio card
        // report ~1.0x for files that are heavily compressed.
        fileSizeBytes = await writeToLocalColdStorage(tenantId, objectKey, ndjson, gzipLevel);
      }
    }

    // Create object reference for later retrieval. We also persist the
    // uncompressed byte count so the storage settings UI can show a
    // per-bucket compression ratio (writes are no-op if the column
    // doesn't exist on older installs — handled by ensureTable below).
    await ensureLogObjectReferencesUncompressedColumn();

    // Atomic cutover: insert the cold reference AND hard-delete the warm source
    // rows in ONE transaction. These previously auto-committed separately, so if
    // the DELETE failed (deadlock / statement timeout on the ~5000-id IN list) the
    // cold object + reference were already persisted while the source rows stayed
    // 'warm' — the next cycle re-selected those same rows, wrote a SECOND cold
    // object with the same log ids, and inserted a duplicate reference, so
    // coldTierQuery returned those ids twice (double-counted long-range search and
    // cold rollups). In one transaction, a DELETE (or the critical encryption stamp)
    // failure rolls the reference back so the next cycle re-exports cleanly. The
    // already-written cold blob is then orphaned but invisible (no reference); we
    // best-effort delete it in the catch below.
    const ids = warmLogs.map((l: any) => l.id);
    try {
      await db.transaction(async (tx: any) => {
        await tx.insert(logObjectReferences).values({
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
          fileFormat,
          compressionFormat,
          fileSizeBytes,
          isEncrypted: encryptionAlgorithm !== null,
        } as any);
        // Encryption metadata is CRITICAL: the blob is already ciphertext and the
        // source rows are deleted in this same transaction. If this UPDATE fails
        // (transient blip, or the encryption_* columns are missing on an
        // un-migrated install), throwing rolls the WHOLE transaction back — no
        // reference, no delete — so the source rows survive for a retry and the
        // reader never sees a "plaintext"-looking ref over ciphertext bytes.
        // Operators on an old schema get a clear "run drizzle-kit push" signal.
        if (encryptionAlgorithm) {
          try {
            await tx.execute(sql`
              UPDATE log_object_references
              SET encryption_algorithm = ${encryptionAlgorithm},
                  encryption_iv        = ${encryptionIv},
                  encryption_auth_tag  = ${encryptionAuthTag},
                  encryption_key_id    = ${encryptionKeyId}
              WHERE tenant_id = ${tenantId}
                AND object_key = ${objectKey}
            `);
          } catch (err: any) {
            throw new Error(
              `Refusing to delete warm source rows: could not persist encryption metadata for ${objectKey} ` +
              `(the blob is encrypted-at-rest but the reference would look like plaintext). ` +
              `Ensure the log_object_references encryption_* columns exist (run drizzle-kit push). ` +
              `Underlying error: ${err?.message ?? String(err)}`
            );
          }
        }

        // NOTE: do NOT re-insert these rows into ClickHouse here. When ClickHouse is
        // enabled, the batch writer already persists every log to the CH security_logs
        // table at INGEST (batchLogWriter.ts, with the same `id` plus raw_line/user/
        // hostname — CH is the raw store). The CH table is a plain MergeTree, which
        // does NOT deduplicate by key, so a second insert of the same id on the
        // warm→cold transition produced a DUPLICATE row — doubling long-range
        // fan-out results and double-counting every materialized view (EPS, source,
        // threat rollups) for all tiered data. The ingest write is authoritative;
        // this transition only needs to move the row out of Postgres.
        // A row that became evidence of an open offense AFTER the batch was
        // selected (an offense opened mid-export) must not be deleted — and must
        // not be left behind while its copy sits in this object either. Abort
        // the whole cutover: it rolls back, the blob is cleaned up below, and the
        // next cycle's selection leaves that row out.
        // FOR UPDATE first: a mapping insert takes KEY SHARE on its log row (the
        // FK), so from here no new mapping to these rows can commit before we do.
        const idList = sql.join(ids.map((id: string) => sql`${id}`), sql`, `);
        await tx.execute(sql`SELECT id FROM security_logs WHERE id IN (${idList}) FOR UPDATE`);
        const nowEvidence: any = await tx.execute(sql`
          SELECT l.id FROM security_logs l
          WHERE l.id IN (${idList}) AND ${isOpenOffenseEvidence(sql`l.id`)}
          LIMIT 1
        `);
        if (((nowEvidence.rows ?? nowEvidence) as any[]).length > 0) {
          throw new Error(`warm→cold cutover for ${objectKey} aborted: a row in the batch became evidence of an open offense while it was being exported — retried next cycle without it`);
        }
        await tx.execute(sql`
          DELETE FROM security_logs
          WHERE id IN (${idList})
        `);
      });
    } catch (err: any) {
      // The cutover failed and rolled back (reference gone, source rows intact).
      // Best-effort delete the orphaned cold blob so it doesn't accumulate; the
      // next cycle re-exports these rows cleanly. Rethrow so the caller records it.
      try {
        if (coldBucket) await deleteFromBucket(coldBucket, objectKey);
        else await fs.unlink(coldLocalPath(objectKey)).catch(() => {});
      } catch { /* best-effort orphan cleanup */ }
      throw err;
    }

    // Best-effort UI stamps on the now-committed reference (uncompressed size +
    // column-stats sidecar for coldTierQuery file-pruning). Done AFTER commit and
    // guarded with .catch so a missing column on an old install can't abort the
    // cutover transaction above.
    await db.execute(sql`
      UPDATE log_object_references
      SET uncompressed_bytes = ${uncompressedBytes}
      WHERE tenant_id = ${tenantId}
        AND object_key = ${objectKey}
    `).catch(() => {});
    if (columnStats && Object.keys(columnStats).length > 0) {
      await db.execute(sql`
        UPDATE log_object_references
        SET column_stats = ${JSON.stringify(columnStats)}::jsonb
        WHERE tenant_id = ${tenantId}
          AND object_key = ${objectKey}
      `).catch(() => {});
    }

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

  const coldWhere = and(
    eq(logObjectReferences.tenantId, tenantId),
    eq(logObjectReferences.storageTier, "cold"),
    lt(logObjectReferences.minTimestamp, cutoff),
  );

  // Same starvation shape as the purge below, and the same bounded drain. The
  // warm→cold export creates objects in an unbounded loop; moving only 50 per
  // hourly cycle meant a busy tenant's cold tier grew faster than it drained, so
  // data sat in the expensive tier indefinitely and the "cold 6mo → frozen"
  // lifecycle the engine advertises at startup never actually completed. This
  // transition COPIES bytes between buckets, so its budget is deliberately
  // smaller than the purge's.
  const MOVE_PAGE = Math.max(1, Number(process.env.TIER_MOVE_PAGE_SIZE || 50));
  const MOVE_MAX_OBJECTS = Math.max(MOVE_PAGE, Number(process.env.TIER_MOVE_MAX_OBJECTS || 1000));
  const MOVE_MAX_MS = Math.max(1000, Number(process.env.TIER_MOVE_MAX_MS || 5 * 60_000));
  const moveDeadline = Date.now() + MOVE_MAX_MS;

  let totalMoved = 0;
  let examined = 0;
  // Objects whose copy failed keep storageTier='cold' and match the predicate
  // again next round; skip past them so one unreadable object cannot block the
  // whole tenant's transition forever.
  let stuckOffset = 0;
  let budgetExhausted = false;

  while (true) {
    if (examined >= MOVE_MAX_OBJECTS || Date.now() >= moveDeadline) { budgetExhausted = true; break; }

    const page = await db.select().from(logObjectReferences)
      .where(coldWhere)
      // Tie-broken by id. The offset arithmetic below assumes the next SELECT
      // returns rows in the same relative order as the last one, and `ORDER BY`
      // on a non-unique key gives no such guarantee — ties are ordinary here
      // (a low-volume tenant's exports, or two objects whose newest row lands in
      // the same millisecond). This has not been observed to misbehave, and a
      // tie-saturated drain completes correctly on PostgreSQL 16 today; the
      // ordering is simply not GUARANTEED, and offset paging over a table we are
      // deleting from is the wrong place to depend on the planner's habits.
      .orderBy(asc(logObjectReferences.minTimestamp), asc(logObjectReferences.id))
      .limit(MOVE_PAGE)
      .offset(stuckOffset);

    if (page.length === 0) break;

    const moved = await transitionColdToFrozenPage(page, tenantId, (rows) => { totalMoved += rows; });
    examined += page.length;
    stuckOffset += page.length - moved;

    if (page.length < MOVE_PAGE) break;
  }

  if (budgetExhausted) {
    tlog.warn(
      `Cold→Frozen for tenant ${tenantId} hit its budget after ${examined} objects (${totalMoved} rows moved) — ` +
      `more cold objects remain past the cold window and will be retried next cycle. ` +
      `If this repeats every cycle, raise TIER_MOVE_MAX_OBJECTS / TIER_MOVE_MAX_MS.`,
    );
  }

  return totalMoved;
}

/**
 * Move one page of cold objects to the frozen tier, returning how many OBJECTS
 * were successfully transitioned (row counts go through `addRows`). Split out of
 * transitionColdToFrozen when that became a bounded drain; the per-object logic
 * below is unchanged.
 */
async function transitionColdToFrozenPage(
  coldObjects: any[], tenantId: string, addRows: (rows: number) => void,
): Promise<number> {
  let objectsMoved = 0;

  for (const obj of coldObjects) {
    try {
      // Read from the bucket the object actually lives in, not "the cold bucket".
      const coldBucket = await sourceBucketOf(obj);
      if (!coldBucket) {
        tlog.error(`Cold→Frozen skipped for ${obj.objectKey}: the bucket it was written to ('${obj.bucketName ?? obj.bucketId}') no longer exists — its bytes cannot be located`);
        continue;
      }
      const frozenBucket = await getFrozenBucket(tenantId);
      const hasSeparateFrozenBucket = !!frozenBucket && frozenBucket.id !== coldBucket.id;

      let finalKey = obj.objectKey || "";

      if (hasSeparateFrozenBucket) {
        // Copy bytes VERBATIM from cold bucket to the frozen bucket under the
        // SAME objectKey. We deliberately do NOT rewrite the "cold/"→"frozen/"
        // prefix: for encrypted objects the GCM AAD is bound to
        // `${tenantId}:${objectKey}` at write time (see transitionWarmToCold /
        // encryptColdBlob), and the reader recomputes that AAD from the ref's
        // current objectKey (coldTierQuery). Renaming the key while copying the
        // ciphertext unchanged (no re-encryption) makes the read-side AAD differ
        // from the write-side AAD, so the auth-tag check fails and EVERY
        // encrypted object that transitions to a separate frozen bucket becomes
        // permanently undecryptable — silent, unrecoverable loss of cold
        // evidence. Keeping the key stable (only bucketId changes below) is
        // byte-safe for both plaintext and encrypted objects; the "frozen"
        // tier is already denoted by storageTier, not by the key prefix.
        try {
          const data = await readFromBucket(coldBucket!, finalKey);
          await writeToBucket(frozenBucket!, finalKey, data);
        } catch (copyErr: any) {
          tlog.error(`Cold→Frozen copy failed for ${finalKey}: ${copyErr?.message ?? String(copyErr)}`, { stack: copyErr?.stack });
          continue; // Don't relabel if the copy failed — data would be unreachable
        }
      }
      // When no separate frozen bucket: bytes stay where they are; only the tier label changes.
      // Do NOT rename the objectKey — the file hasn't moved.

      await db.update(logObjectReferences).set({
        storageTier: "frozen",
        objectKey: finalKey,
        // When the bytes were copied to a SEPARATE frozen bucket, the ref must
        // also point at that bucket. The reader resolves the physical path from
        // bucketId/storageBackend (coldTierQuery.resolveBucketBasePath), so
        // leaving these as the cold bucket makes it look for the frozen key
        // under the cold basePath — fs.access fails and the whole object is
        // silently skipped from every query (data unreachable). Mirror the
        // warm→cold reference fields.
        ...(hasSeparateFrozenBucket ? {
          bucketId: frozenBucket!.id,
          storageBackend: frozenBucket!.storageBackend || "local",
          bucketName: frozenBucket!.bucketName || "local",
        } : {}),
      }).where(eq(logObjectReferences.id, obj.id));

      // Reclaim the cold-bucket SOURCE now that the frozen copy is authoritative
      // and the reference points at it. cold→frozen with a separate bucket is a
      // COPY (readFromBucket → writeToBucket); without this delete the cold copy is
      // orphaned — no reference row points at it, so no purge / retention / GDPR
      // erasure path can ever reach it, and "purged" data physically survives in
      // cold storage forever (a false right-to-erasure / retention attestation).
      // Ordered AFTER the reference repoint: a crash in between leaks the cold copy
      // (safe — the frozen copy is authoritative and reachable), never orphans the
      // reference. Best-effort — the data is already safe in frozen, so a delete
      // failure is logged (cold copy leaked, retriable), not fatal. Skipped when the
      // two buckets resolve to the same physical store (deleting would remove the
      // just-written frozen copy under the identical key).
      if (hasSeparateFrozenBucket && !samePhysicalStore(coldBucket!, frozenBucket!)) {
        try {
          await deleteFromBucket(coldBucket!, finalKey);
        } catch (delErr: any) {
          tlog.error(`Cold→Frozen: failed to delete cold-bucket source '${finalKey}' after copy (frozen copy is authoritative and referenced; the cold copy is now orphaned and needs manual reclamation): ${delErr?.message ?? String(delErr)}`);
        }
      }

      addRows(obj.rowCount || 0);
      objectsMoved++;
    } catch (err: any) {
      tlog.error(`Cold→Frozen error for ${obj.objectKey}: ${err?.message ?? String(err)}`, { stack: err?.stack });
    }
  }

  return objectsMoved;
}

// ── Frozen Data Deletion (beyond frozen retention) ───────────────────────────

async function purgeFrozenData(tenantId: string, config: TierConfig): Promise<number> {
  if (config.frozenRetentionDays <= 0) return 0; // 0 = unlimited, never purge
  const cutoff = new Date(Date.now() - config.frozenRetentionDays * 24 * 60 * 60 * 1000);
  return purgeObjectReferencesOlderThan(tenantId, cutoff, ["frozen"]);
}

/**
 * Physically erase archived object references (and their bytes) whose ENTIRE batch
 * is past `cutoff`, for the given storage tiers. This is the single audited byte-
 * deletion path (remote/local, path-traversal guard, idempotency, bytes-then-ref
 * ordering) — reused by the frozen-retention purge AND the retention engine's
 * logRetentionDays enforcement against archived logs (which live only in cold/frozen
 * object storage after warm→cold export, so the live-table retention never saw them).
 */
export async function purgeObjectReferencesOlderThan(
  tenantId: string, cutoff: Date, tiers: Array<"cold" | "frozen">,
): Promise<number> {
  if (tiers.length === 0) return 0;

  const expiredWhere = and(
    eq(logObjectReferences.tenantId, tenantId),
    tiers.length === 1
      ? eq(logObjectReferences.storageTier, tiers[0])
      : inArray(logObjectReferences.storageTier, tiers),
    // Gate the DESTRUCTIVE purge on the NEWEST row (maxTimestamp), not the
    // oldest. Each object bundles a batch spanning [minTimestamp, maxTimestamp];
    // deleting it when only its oldest row aged out (minTimestamp < cutoff)
    // hard-deletes every newer row in the same object that is still inside the
    // retention window — silent data loss. An object may only be purged once
    // all of its rows are past retention, i.e. maxTimestamp < cutoff.
    lt(logObjectReferences.maxTimestamp, cutoff),
  );

  // Drain, don't nibble.
  //
  // This used to be a single `.limit(50)` — 50 objects per tenant per HOURLY
  // cycle. Objects are created by the warm→cold export at up to BATCH_SIZE
  // (5000) rows each, in a loop that runs until the warm window is empty, so
  // CREATION is unbounded while DELETION was capped at ~250k rows/hour. Any
  // tenant sustaining more than ~70 EPS therefore accumulated expired objects
  // faster than they could ever be erased, and the backlog grew without bound.
  //
  // That is not a throughput inconvenience. This is the audited byte-deletion
  // path behind `logRetentionDays` enforcement and GDPR/PCI erasure: data the
  // operator was told is gone stayed on disk indefinitely, and the retention
  // engine reported the capped number as the enforcement result, so nothing
  // anywhere revealed the shortfall.
  //
  // The work stays bounded — by a time budget and an object budget, not by a
  // number so small it guarantees failure — and an exhausted budget is LOGGED
  // with what remains, because a purge that stopped early must never look like
  // a purge that finished.
  const PURGE_PAGE = Math.max(1, Number(process.env.TIER_PURGE_PAGE_SIZE || 50));
  const PURGE_MAX_OBJECTS = Math.max(PURGE_PAGE, Number(process.env.TIER_PURGE_MAX_OBJECTS || 5000));
  const PURGE_MAX_MS = Math.max(1000, Number(process.env.TIER_PURGE_MAX_MS || 5 * 60_000));
  const deadline = Date.now() + PURGE_MAX_MS;

  let totalPurged = 0;   // rows erased (the returned value — unchanged contract)
  let examined = 0;      // objects looked at, for the budget
  // Objects whose BYTES could not be erased keep their reference on purpose (never
  // fake destruction). They match the same predicate every round, so a plain
  // re-SELECT would hand back the identical stuck page forever and the loop would
  // spin without progress. Skipping past them with an offset — successful purges
  // DELETE their row, so they do not shift the window — keeps the drain moving and
  // leaves the stuck ones for the next cycle to retry.
  let stuckOffset = 0;
  let budgetExhausted = false;

  while (true) {
    if (examined >= PURGE_MAX_OBJECTS || Date.now() >= deadline) { budgetExhausted = true; break; }

    const expiredObjects = await db.select().from(logObjectReferences)
      .where(expiredWhere)
      // Oldest first: if the budget does run out, the data that has been past
      // retention the longest is the data that got erased.
      // Same total-order requirement as the cold→frozen drain above: the
      // stuckOffset arithmetic is only sound if ties order deterministically.
      .orderBy(asc(logObjectReferences.maxTimestamp), asc(logObjectReferences.id))
      .limit(PURGE_PAGE)
      .offset(stuckOffset);

    if (expiredObjects.length === 0) break;

    const deleted = await purgeExpiredObjectPage(expiredObjects, (rows) => { totalPurged += rows; });
    examined += expiredObjects.length;
    stuckOffset += expiredObjects.length - deleted;

    if (expiredObjects.length < PURGE_PAGE) break; // last page
  }

  if (budgetExhausted) {
    const [{ remaining } = { remaining: 0 }] = await db
      .select({ remaining: sql<number>`count(*)::int` })
      .from(logObjectReferences).where(expiredWhere) as any;
    tlog.warn(
      `Retention purge for tenant ${tenantId} (${tiers.join("/")}) hit its budget after ${examined} objects ` +
      `(${totalPurged} rows erased) — ${remaining} expired object(s) still past retention and will be retried next cycle. ` +
      `If this repeats every cycle the purge is not keeping up with ingest: raise TIER_PURGE_MAX_OBJECTS / TIER_PURGE_MAX_MS.`,
    );
  }

  return totalPurged;
}

/**
 * Erase one page of expired objects (bytes first, then the reference) and report
 * how many REFERENCES were deleted. Row counts are accumulated through `addRows`
 * so the caller's returned total keeps its original meaning.
 *
 * Split out of purgeObjectReferencesOlderThan when that became a drain loop; the
 * per-object logic below is unchanged.
 */
async function purgeExpiredObjectPage(
  expiredObjects: any[], addRows: (rows: number) => void,
): Promise<number> {
  let refsDeleted = 0;

  for (const obj of expiredObjects) {
    try {
      const backend = (obj as any).storageBackend || "local";

      // Only delete the DB reference once the bytes are actually gone (deleted
      // now, or confirmed already-absent). A transient error leaves the reference
      // in place for the next cycle to retry rather than silently losing track —
      // never fake destruction (a GDPR/PCI "right to erasure" attestation must be
      // truthful).
      let bytesGone = false;

      if (backend !== "local") {
        // Remote (S3/GCS/MinIO): physically erase the object via the storage
        // service (idempotent — an already-absent object counts as gone). The
        // bucket row carries the credentials/endpoint, so a remote object with no
        // bucketId can't be safely erased — retain its reference and warn rather
        // than lose track of undeletable tenant data.
        if (!(obj as any).bucketId) {
          tlog.warn(`Frozen purge skipped for ${obj.objectKey}: remote backend '${backend}' object has no bucketId — reference retained (cannot resolve credentials to erase)`);
          continue;
        }
        const [bucket] = await db.select().from(logStorageBuckets)
          .where(eq(logStorageBuckets.id, (obj as any).bucketId)).limit(1);
        if (!bucket) {
          tlog.warn(`Frozen purge skipped for ${obj.objectKey}: bucket ${(obj as any).bucketId} not found — reference retained`);
          continue;
        }
        try {
          const { LogStorageService } = await import("./logStorageService");
          const { DatabaseStorage } = await import("./storage");
          const service = new (LogStorageService as any)(new DatabaseStorage());
          await service.deleteRawObject(bucket, obj.objectKey || "");
          bytesGone = true;
        } catch (e: any) {
          tlog.error(`Frozen purge: remote byte deletion failed for ${backend}:${obj.objectKey}: ${e?.message ?? String(e)} — reference retained for retry`);
        }
      } else {
        // Local backend: the bytes live under the object's bucket basePath, or
        // COLD_EXPORT_DIR for label-only frozen objects (the tier LABEL changed but
        // the file never physically moved out of the cold dir). The old code looked
        // under FROZEN_EXPORT_DIR, which almost never held the bytes.
        //
        // ENOENT below is only proof of erasure when we looked where the bytes
        // actually are. An object whose bucket is no longer known — its bucket row
        // was deleted (bucket_id is ON DELETE SET NULL, so the reference keeps
        // only the bucket's NAME) or cannot be found — lives in that bucket's
        // directory, not in COLD_EXPORT_DIR. Unlinking in the fallback dir would
        // find nothing, and counting that as "erased" deleted the reference and
        // reported a purge while the real bytes stayed on disk, referenced by
        // nothing. Those references are retained and reported instead.
        // (bucketName "local" with no bucketId is what an export with NO bucket
        // records — those bytes genuinely live in COLD_EXPORT_DIR.)
        let baseResolved = path.resolve(COLD_EXPORT_DIR);
        if (unknownBucketOf(obj)) {
          tlog.error(
            `Retention purge: ${obj.objectKey} was written to storage bucket '${(obj as any).bucketName}', which no longer exists — ` +
            `its bytes are not in ${baseResolved} and cannot be located, so they cannot be erased. Reference retained (not reported as purged); ` +
            `delete the files from that bucket's old location by hand, then delete this reference (log_object_references.id=${obj.id}).`,
          );
          continue;
        }
        if ((obj as any).bucketId) {
          const [bucket] = await db.select().from(logStorageBuckets)
            .where(eq(logStorageBuckets.id, (obj as any).bucketId)).limit(1);
          if (!bucket) {
            tlog.error(`Retention purge skipped for ${obj.objectKey}: bucket ${(obj as any).bucketId} not found — reference retained`);
            continue;
          }
          // Only a directory inside the bucket's tenant's storage area is purged
          // in; one outside it (saved before that rule, or restored) is refused.
          try { baseResolved = await usableLocalBucketDir(bucket, COLD_EXPORT_DIR); }
          catch (e: any) { tlog.error(`Frozen purge: ${e?.message ?? String(e)} — reference retained`); continue; }
        }
        const localPath = path.resolve(baseResolved, obj.objectKey || "");
        if (!localPath.startsWith(baseResolved + path.sep)) {
          tlog.error(`Path traversal blocked for objectKey: ${obj.objectKey} — reference retained`);
          continue;
        }
        try {
          await fs.unlink(localPath);
          bytesGone = true;
        } catch (e: any) {
          if (e?.code === "ENOENT") bytesGone = true;
          else tlog.error(`Frozen purge: byte deletion failed for ${localPath}: ${e?.message ?? String(e)} — reference retained for retry`);
        }
      }

      if (!bytesGone) continue;

      await db.delete(logObjectReferences).where(eq(logObjectReferences.id, obj.id));
      addRows(obj.rowCount || 0);
      refsDeleted++;
    } catch (err: any) {
      tlog.error(`Purge error for ${obj.objectKey}: ${err?.message ?? String(err)}`, { stack: err?.stack });
    }
  }

  return refsDeleted;
}

/**
 * True when an object reference names a storage bucket that is no longer known:
 * no bucketId (its bucket row was deleted — ON DELETE SET NULL) but a bucket
 * name other than "local", which is what an export written with NO bucket
 * records. Such an object's bytes are in the deleted bucket's location, never in
 * COLD_EXPORT_DIR, so nothing that looks only in COLD_EXPORT_DIR may conclude
 * anything about them. (A local bucket literally named "local" whose row was
 * deleted before deletion was refused is indistinguishable from the no-bucket
 * case; that is the one residue this cannot see.) Exported for tests.
 */
export function unknownBucketOf(obj: { bucketId?: string | null; bucketName?: string | null }): boolean {
  if (obj.bucketId) return false;
  const name = String(obj.bucketName ?? "").trim();
  return name !== "" && name !== "local";
}

// ── Helper: Get configured buckets ───────────────────────────────────────────

// The bucket a role writes to: the tenant's PRIMARY bucket of that role, else the
// newest — the same rule as logStorageService.getBucketForTier
// (server/lib/bucketSelection.ts). This used to be `role = … LIMIT 1` with no
// isPrimary and no ORDER BY, so with two cold buckets the export went to
// whichever row the heap returned first, not the one marked Primary.
async function bucketForRole(tenantId: string, role: "cold" | "frozen"): Promise<any | null> {
  const rows = await db.select().from(logStorageBuckets)
    .where(and(eq(logStorageBuckets.tenantId, tenantId), eq(logStorageBuckets.role, role)))
    .orderBy(desc(logStorageBuckets.createdAt), asc(logStorageBuckets.id));
  return pickBucketForRole(rows as any[], role);
}

async function getColdBucket(tenantId: string): Promise<any | null> {
  return bucketForRole(tenantId, "cold");
}

/** The frozen tier's bucket, or null when the tenant has none (objects are then relabelled in place). */
async function getFrozenBucket(tenantId: string): Promise<any | null> {
  return bucketForRole(tenantId, "frozen");
}

/**
 * Where an object's bytes ARE: its own bucket row (bucket_id), or — for an
 * export written with no bucket (bucket_id NULL, bucket name "local") — the
 * cold export directory, as a pseudo-bucket with a blank base path. Not "the
 * tenant's current cold bucket": an object written before the primary changed,
 * or before any bucket existed, does not live there. Null when the location is
 * unknown (its bucket was deleted, or its row is missing).
 */
async function sourceBucketOf(obj: any): Promise<any | null> {
  if (obj.bucketId) {
    const [b] = await db.select().from(logStorageBuckets).where(eq(logStorageBuckets.id, obj.bucketId)).limit(1);
    return b ?? null;
  }
  if (unknownBucketOf(obj)) return null;
  return { id: null, tenantId: obj.tenantId, storageBackend: "local", basePath: "", name: "cold export directory" };
}

// Resolve an objectKey under the cold export dir, rejecting any key that would
// escape it. objectKey is server-built from `cold/${tenantId}/…`, but tenants.id
// is a plain varchar (not a DB-enforced uuid), so if any future tenant-creation
// path accepts a caller-supplied id containing '../' these local writes must not
// escape COLD_EXPORT_DIR — mirrors the guard already in writeToBucket().
function coldLocalPath(objectKey: string): string {
  const base = path.resolve(COLD_EXPORT_DIR);
  const full = path.resolve(base, objectKey);
  if (full !== base && !full.startsWith(base + path.sep)) {
    throw new Error("Path traversal detected in cold objectKey");
  }
  return full;
}

async function writeToLocalColdStorage(tenantId: string, objectKey: string, data: string, gzipLevel = 6): Promise<number> {
  const fullPath = coldLocalPath(objectKey);
  // Owner-only: this is exported raw log data (plaintext when the tenant's
  // encryption is off). Default modes left it 0644 in a 0755 tree.
  await fs.mkdir(path.dirname(fullPath), { recursive: true, mode: 0o700 });

  // Compress with gzip at the tenant's configured level
  const compressed = await gzipAsync(Buffer.from(data), { level: gzipLevel });
  await writeLocalVerified(fullPath, compressed);
  return compressed.length; // actual on-disk size for accurate fileSizeBytes metadata
}

/**
 * Durable local write: tmp file → fsync → rename → stat. The caller DELETEs the
 * hot rows in the same cycle, so "writeFile returned" is not enough — a crash
 * after the DB commit but before page-cache writeback left a reference row that
 * said archived, a missing/short file, and no rows.
 */
async function writeLocalVerified(fullPath: string, data: Buffer): Promise<void> {
  // Exclusive tmp → fsync → rename → fsync(dir) → read back (OPS-21): the
  // rename was not itself durable without the directory fsync, and the two
  // local fallbacks above used a bare writeFile.
  try {
    await writeFileDurable(fullPath, data, { mode: 0o600, verify: "readback" });
  } catch (err) {
    await fs.unlink(fullPath).catch(() => {});
    throw err;
  }
}

async function writeToBucket(bucket: any, objectKey: string, data: Buffer): Promise<void> {
  const backend = bucket.storageBackend || "local";

  if (backend === "local") {
    // Throws for a directory outside the bucket's tenant's storage area, so the
    // export fails and the rows stay hot (the caller never deletes them).
    const basePath = await usableLocalBucketDir(bucket, COLD_EXPORT_DIR);
    const fullPath = path.resolve(basePath, objectKey);
    if (!fullPath.startsWith(basePath + path.sep)) {
      throw new Error("Path traversal detected in objectKey");
    }
    await fs.mkdir(path.dirname(fullPath), { recursive: true, mode: 0o700 });
    await writeLocalVerified(fullPath, data);
    return;
  }

  // For S3/GCS/MinIO — use LogStorageService.putRawObject (passes objectKey + data correctly)
  const { LogStorageService } = await import("./logStorageService");
  const { DatabaseStorage } = await import("./storage");
  const service = new (LogStorageService as any)(new DatabaseStorage());
  await service.putRawObject(bucket, objectKey, data);
  // Read the object back before the caller deletes the hot rows: a remote put
  // that returned without error is not the same as the bytes being there.
  const back: Buffer = await service.getRawObject(bucket, objectKey);
  if (!back || back.length !== data.length || !back.equals(data)) {
    throw new Error(`cold object ${objectKey} did not read back identically from ${backend} (${back?.length ?? 0} of ${data.length} bytes)`);
  }
  // No silent fallback — let the caller handle the failure so the DELETE never runs
}

async function readFromBucket(bucket: any, objectKey: string): Promise<Buffer> {
  const backend = bucket.storageBackend || "local";
  if (backend === "local") {
    const basePath = await usableLocalBucketDir(bucket, COLD_EXPORT_DIR); // refused outside the tenant's area
    const fullPath = path.resolve(basePath, objectKey);
    if (!fullPath.startsWith(basePath + path.sep) && fullPath !== basePath) {
      throw new Error("Path traversal detected in objectKey");
    }
    return await fs.readFile(fullPath);
  }
  // Remote (S3/GCS/MinIO): route through the storage service, which holds the
  // per-backend read implementations + credentials. Previously this threw
  // "not implemented", so a cold/frozen object living on a remote bucket could
  // be written but never read back (re-hydration / restore silently broken).
  const { LogStorageService } = await import("./logStorageService");
  const { DatabaseStorage } = await import("./storage");
  const service = new (LogStorageService as any)(new DatabaseStorage());
  return await service.getRawObject(bucket, objectKey);
}

// True when two bucket rows resolve to the SAME physical storage location. A
// cold/frozen misconfiguration (two distinct bucket rows pointing at one local
// dir or one remote bucket) would mean the cold source and the just-written
// frozen copy share bytes under an identical objectKey — deleting the cold
// source would then destroy the frozen copy too. Exported for tests.
export function samePhysicalStore(a: any, b: any): boolean {
  const backendOf = (x: any) => x.storageBackend || "local";
  if (backendOf(a) !== backendOf(b)) return false;
  if (backendOf(a) === "local") {
    return path.resolve(a.basePath || COLD_EXPORT_DIR) === path.resolve(b.basePath || COLD_EXPORT_DIR);
  }
  return (a.bucketName || "") === (b.bucketName || "")
      && (a.customEndpoint || "") === (b.customEndpoint || "")
      && (a.region || "") === (b.region || "");
}

// Physically delete an object from a bucket (mirrors writeToBucket/readFromBucket
// + the byte-deletion path in purgeObjectReferencesOlderThan). Idempotent: an
// already-absent local object counts as deleted. Exported for tests.
export async function deleteFromBucket(bucket: any, objectKey: string): Promise<void> {
  const backend = bucket.storageBackend || "local";
  if (backend === "local") {
    const basePath = await usableLocalBucketDir(bucket, COLD_EXPORT_DIR); // refused outside the tenant's area
    const fullPath = path.resolve(basePath, objectKey);
    if (!fullPath.startsWith(basePath + path.sep)) {
      throw new Error("Path traversal detected in objectKey");
    }
    try {
      await fs.unlink(fullPath);
    } catch (e: any) {
      if (e?.code !== "ENOENT") throw e; // already-absent = success (idempotent)
    }
    return;
  }
  // Remote (S3/GCS/MinIO): route through the storage service (holds per-backend
  // delete impls + credentials). Idempotent per deleteRawObject.
  const { LogStorageService } = await import("./logStorageService");
  const { DatabaseStorage } = await import("./storage");
  const service = new (LogStorageService as any)(new DatabaseStorage());
  await service.deleteRawObject(bucket, objectKey);
}

// ── Get tenant tier config from retention policies ───────────────────────────

// Destructive-purge decision, exported + pure so the legal-hold / auto-delete gate is
// unit-testable. Only purge frozen bytes when Auto-Delete is explicitly on AND no
// legal/WORM hold is active — identical to the retention engine's gate.
export function shouldPurgeFrozen(config: Pick<TierConfig, "autoDelete" | "legalHold">): boolean {
  return config.autoDelete === true && config.legalHold !== true;
}

export async function getTierConfig(tenantId: string, defaultPolicy?: any, preloadedPolicy?: any): Promise<TierConfig> {
  // Caller can preload the per-tenant policy from a bulk fetch — see
  // runTieringCycle. Falls back to a single-tenant SELECT if not provided.
  const policy = preloadedPolicy
    ?? (await db.select().from(retentionPolicies)
          .where(eq(retentionPolicies.tenantId, tenantId))
          .orderBy(POLICY_PRECEDENCE_SQL)
          .limit(1))[0];

  const effective = policy ?? defaultPolicy;
  if (effective) {
    // Clamp to positive: a negative hot/warm/cold value is truthy, so a bare
    // `x || default` would let it through → cutoff in the FUTURE → tier/export
    // EVERYTHING immediately. Non-positive/NaN → default. frozen keeps 0
    // (= unlimited) as a valid value but rejects negatives.
    const pos = (v: any, def: number) => { const n = Number(v); return Number.isFinite(n) && n >= 1 ? n : def; };
    const nonNeg = (v: any, def: number) => { const n = Number(v); return Number.isFinite(n) && n >= 0 ? n : def; };
    return {
      hotRetentionHours: pos((effective as any).hotRetentionHours, DEFAULT_CONFIG.hotRetentionHours),
      warmRetentionDays: pos((effective as any).warmRetentionDays, DEFAULT_CONFIG.warmRetentionDays),
      coldRetentionDays: pos((effective as any).coldRetentionDays, DEFAULT_CONFIG.coldRetentionDays),
      frozenRetentionDays: nonNeg((effective as any).frozenRetentionDays, DEFAULT_CONFIG.frozenRetentionDays),
      // Same destructive-purge gate the retention engine applies (resolveRetention).
      autoDelete: (effective as any).autoDeleteEnabled === true,
      legalHold: (() => {
        const cm = String((effective as any).complianceMode ?? "").trim().toLowerCase().replace(/-/g, "_");
        return cm === "legal_hold" || cm === "worm" || cm === "hold";
      })(),
    };
  }

  return DEFAULT_CONFIG;
}

// ── Warm-retention boundary lookup (read path) ───────────────────────────────
// The query fan-out gate (exqlEngine) needs to know, cheaply and per query, how
// far back Postgres physically retains logs. warm→cold DELETEs rows older than
// warmRetentionDays from PG, so any query starting older than that boundary MUST
// consult the cold/ClickHouse tier or it silently returns incomplete data. A
// short TTL cache keeps this off the DB on the hot query path.
const _warmRetentionCache = new Map<string, { days: number; expires: number }>();
const WARM_RETENTION_CACHE_TTL_MS = 60_000;

/** Effective warmRetentionDays for a tenant (cached ~60s). Falls back to the
 *  default on any error — safe, since fanning out slightly early is harmless
 *  (the cold tier just contributes fewer rows and the id-dedup drops overlap). */
export async function getWarmRetentionDays(tenantId: string): Promise<number> {
  const now = Date.now();
  const cached = _warmRetentionCache.get(tenantId);
  if (cached && cached.expires > now) return cached.days;
  let days = DEFAULT_CONFIG.warmRetentionDays;
  try {
    // Resolve through the SAME default-policy row the tiering cycle uses.
    // Without it, a tenant with no tenant-specific policy fell back to the
    // hard-coded 7d here while runTieringCycle deleted warm PG rows at the
    // default policy's warmRetentionDays — set that below 7 and queries into
    // the gap were treated as PG-only and silently returned incomplete data,
    // the exact hole this function exists to close.
    const [defaultPolicy] = await db.select().from(retentionPolicies)
      .where(eq(retentionPolicies.isDefault, true))
      .orderBy(POLICY_PRECEDENCE_SQL)
      .limit(1).catch(() => [undefined as any]);
    const cfg = await getTierConfig(tenantId, defaultPolicy);
    days = cfg.warmRetentionDays;
  } catch { /* keep default on error */ }
  _warmRetentionCache.set(tenantId, { days, expires: now + WARM_RETENTION_CACHE_TTL_MS });
  return days;
}

// ── Main Tiering Cycle ───────────────────────────────────────────────────────

let tieringCycleRunning = false;

/** Notices this job if a run never finishes, and lets the next tick run it (server/cycleWatch.ts). */
const _watch_storage_tiering = cycleWatch("storage-tiering", { limitMs: 3 * LONG_CYCLE_LIMIT_MS });
async function runTieringCycle(): Promise<void> {
  if (_watch_storage_tiering.busy(tieringCycleRunning)) {
    tlog.warn("Tiering cycle already in-flight, skipping overlap");
    return;
  }
  tieringCycleRunning = true;
  try {
    await _runTieringCycleInner();
  } finally {
    tieringCycleRunning = false;
  }
}

/**
 * Adopt `tenant_id IS NULL` security_logs rows into the default tenant.
 *
 * Every stage of the lifecycle is keyed by tenant: the cycle below iterates
 * `SELECT id FROM tenants` and each transition filters `WHERE tenant_id = $1`.
 * A row with a NULL tenant therefore matches NO tenant's iteration — it is never
 * moved hot→warm, never exported to cold, never purged by the retention engine,
 * and never returned by a tenant-scoped search. Verified against a live cluster:
 * with a 1h-hot/1d-warm policy and three full cycles, an identical tenant-owned
 * row left PostgreSQL while the NULL-tenant twin was still sitting in the hot
 * tier. It is immortal AND invisible — it occupies uncompressed hot-tier storage
 * for the life of the install and shows up in no query that would reveal it.
 *
 * This is the same NULL-invisibility class the engine already defends against
 * for storage_tier (transitionHotToWarm matches `storage_tier IS NULL` as hot,
 * and getStorageTierStats counts it as hot); tenant_id was simply never given
 * the same treatment.
 *
 * Adoption — rather than a parallel NULL-tenant tiering path — mirrors what
 * ingest already does with unattributable traffic: syslogServer resolves an
 * unmatched source to the default tenant instead of writing a NULL. Bringing
 * orphans to the same place puts them back under a retention policy AND makes
 * them visible, which is the safer failure mode for a SIEM: a log nobody can
 * find is indistinguishable from a log that was never collected.
 */
async function adoptOrphanLogs(): Promise<number> {
  // ONLY the default tenant, and it is looked up directly rather than taken from
  // the caller's tenant list. Two reasons, both about not making this worse than
  // the bug it fixes:
  //
  //  - The caller's list is capped (takeCapped), so on a fleet past the cap the
  //    default tenant may not be in it. Falling back to "whatever tenant came
  //    first" would move unattributed logs into an arbitrary CUSTOMER's tenant,
  //    where that customer would then see them. Orphan rows sitting unowned is a
  //    storage-and-visibility bug; orphan rows landing in someone else's tenant
  //    is a tenant-isolation breach. Never trade the first for the second.
  //  - `default` is the documented home for unattributed ingest — the same
  //    destination syslogServer resolves an unmatched source to — so adoption
  //    puts them where an operator already looks for ungated traffic.
  //
  // No default tenant → adopt nothing and say so. The rows stay exactly as
  // broken as they were, which is strictly better than guessing an owner.
  const [target] = await db.select({ id: tenants.id }).from(tenants)
    .where(eq(tenants.id, DEFAULT_TENANT_ID)).limit(1);
  if (!target) {
    const [{ n }] = (await db.execute(
      sql`SELECT count(*)::int AS n FROM security_logs WHERE tenant_id IS NULL`,
    ) as any).rows ?? [{ n: 0 }];
    if (Number(n) > 0) {
      tlog.warn(
        `[Tiering] ${n} orphan security_logs row(s) (tenant_id IS NULL) cannot be adopted: no "${DEFAULT_TENANT_ID}" ` +
        `tenant exists. They stay outside every retention and tiering sweep, and invisible to search. ` +
        `Adopting them into an arbitrary tenant would expose them to that tenant, so they are left alone.`,
      );
    }
    return 0;
  }

  let total = 0, moved = BATCH_SIZE;
  while (moved >= BATCH_SIZE) {
    const res = await db.execute(sql`
      UPDATE security_logs SET tenant_id = ${target.id}
      WHERE id IN (
        SELECT id FROM security_logs WHERE tenant_id IS NULL LIMIT ${BATCH_SIZE}
      )`);
    moved = (res as any).rowCount || 0;
    total += moved;
    if (moved >= BATCH_SIZE) await new Promise(r => setTimeout(r, 100));
  }
  if (total > 0) {
    tlog.warn(
      `[Tiering] adopted ${total} orphan security_logs row(s) (tenant_id IS NULL) into "${target.id}" — ` +
      `until adopted these were outside every tenant's retention and tiering sweep, and invisible to search`,
    );
  }
  return total;
}

async function _runTieringCycleInner(): Promise<void> {
  let allTenants: { id: string }[] = [];
  try {
    // takeCapped, not a bare .limit(5000): this sweep is the ONLY thing that
    // moves a tenant's logs out of the hot tier and (past warm) out of
    // PostgreSQL entirely, so a tenant that falls past the cap does not merely
    // miss a housekeeping pass — its hot tier grows without bound and nothing
    // says so. sweepCoverage exists for exactly this failure (see its header,
    // which cites this very call site); the retention engine was converted and
    // the tiering engine was missed. There is still no ORDER BY, so WHICH
    // tenants fall past the cap is heap order — stable enough to exclude the
    // same ones every run, unstable enough to change after a VACUUM.
    const cap = tenantSweepCap();
    allTenants = takeCapped(
      await db.select({ id: tenants.id }).from(tenants).limit(probe(cap)),
      cap, "tiering:tenants", "tenant",
    );
  } catch (err: any) {
    tlog.error(` Cycle error fetching tenants: ${err?.message ?? String(err)}`, { stack: err?.stack });
    return;
  }

  // Orphans first: adopting them before the per-tenant loop means they are
  // tiered by this same cycle rather than waiting an hour for the next one.
  try {
    await adoptOrphanLogs();
  } catch (err: any) {
    tlog.error(` Orphan adoption failed: ${err?.message ?? String(err)}`, { stack: err?.stack });
  }

  // Pre-fetch default policy once instead of once per tenant
  const [_defaultTierPolicy] = await db.select().from(retentionPolicies)
    .where(eq(retentionPolicies.isDefault, true))
    .orderBy(POLICY_PRECEDENCE_SQL)
    .limit(1).catch(() => [undefined]);

  // Pre-fetch every tenant-specific policy in one query — was a per-
  // tenant SELECT inside getTierConfig, which compounded N+1 across the
  // tiering cron. Now N → 1.
  const _tenantIds = allTenants.map(t => t.id);
  const _tenantPolicyRows = _tenantIds.length > 0
    ? await db.select().from(retentionPolicies)
        .where(inArray(retentionPolicies.tenantId, _tenantIds))
        .catch(() => [])
    : [];
  const _policyByTenant = pickPolicyPerTenant(_tenantPolicyRows as any[]);

  for (const tenant of allTenants) {
    try {
      const config = await getTierConfig(tenant.id, _defaultTierPolicy, _policyByTenant.get(tenant.id));

      // Hot → Warm (strip rawPayload, keep in PostgreSQL)
      const hotToWarm = await transitionHotToWarm(tenant.id, config);

      // Warm → Cold (export to object storage, delete from PostgreSQL)
      const warmToCold = await transitionWarmToCold(tenant.id, config);

      // Cold → Frozen (move to frozen bucket/path)
      const coldToFrozen = await transitionColdToFrozen(tenant.id, config);

      // Purge expired frozen data — DESTRUCTIVE (irreversible byte erasure), so it is
      // gated on the SAME flags the retention engine enforces: skip entirely under a
      // legal/WORM hold, and only run when Auto-Delete is explicitly enabled. Without
      // this the tiering cycle was a second purge path that erased frozen logs past
      // frozenRetentionDays regardless of hold/opt-in — destroying evidence a tenant
      // under litigation hold (or one that never consented to auto-delete) still needed.
      let purged = 0;
      if (config.legalHold) {
        tlog.info(`[Tiering] ${tenant.id}: frozen purge SKIPPED — complianceMode legal-hold/WORM active`);
      } else if (shouldPurgeFrozen(config)) {
        purged = await purgeFrozenData(tenant.id, config);
      }

      if (hotToWarm + warmToCold + coldToFrozen + purged > 0) forgetResidentTierCounts(tenant.id); // the kept count is now wrong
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

export async function getStorageTierStats(tenantId: string, opts: { maxAgeMs?: number } = {}): Promise<{
  hot: { count: number; oldestTimestamp: Date | null };
  warm: { count: number; oldestTimestamp: Date | null };
  /** When the hot and warm counts were taken (a screen may be shown a kept count). */
  residentCountedAt: Date;
  cold: { count: number; objectCount: number; sizeBytes: number };
  frozen: { count: number; objectCount: number; sizeBytes: number };
}> {
  // Hot + Warm counts from PostgreSQL
  // Counts are cast to bigint (not int): sum(row_count) / count(*) return
  // bigint in Postgres, and casting a value > 2^31-1 to int raises
  // "integer out of range". A busy tenant easily exceeds that over the
  // cold-tier retention window. bigint comes back as a string, so read
  // every count through Number() (as sizeBytes already does).
  // Count NULL storage_tier as HOT, matching the rest of the lifecycle: the
  // schema default is 'hot', ingest (COPY/unnest) writes 'hot' explicitly, and
  // transitionHotToWarm moves rows WHERE storage_tier = 'hot' OR storage_tier IS
  // NULL. A NULL-tier row (legacy/batch residue the engine deliberately defends
  // against — the original CRITICAL storage_tier lifecycle bug) is therefore a
  // hot row. Counting only storage_tier = 'hot' made every such row invisible to
  // the storage dashboard's tier stats — the same NULL-invisibility class as that
  // bug, re-surfacing in the cost/size accounting path: hot under-reported, so
  // capacity/cost projections built on these counts under-count silently.
  // One pass for both tiers, reusable for `maxAgeMs` (server/lib/residentTierCounts.ts):
  // it was two heap scans of the tenant's whole resident share, on every call.
  const resident = await residentTierCounts(tenantId, { maxAgeMs: opts.maxAgeMs ?? 0 });

  // Cold + Frozen counts from object references
  const coldRefs = await db.select({
    count: sql<number>`COALESCE(sum(row_count), 0)::bigint`,
    objectCount: sql<number>`count(*)::bigint`,
    sizeBytes: sql<number>`COALESCE(sum(file_size_bytes), 0)::bigint`,
  }).from(logObjectReferences).where(and(eq(logObjectReferences.tenantId, tenantId), eq(logObjectReferences.storageTier, "cold")));

  const frozenRefs = await db.select({
    count: sql<number>`COALESCE(sum(row_count), 0)::bigint`,
    objectCount: sql<number>`count(*)::bigint`,
    sizeBytes: sql<number>`COALESCE(sum(file_size_bytes), 0)::bigint`,
  }).from(logObjectReferences).where(and(eq(logObjectReferences.tenantId, tenantId), eq(logObjectReferences.storageTier, "frozen")));

  return {
    hot: { count: resident.hot.count, oldestTimestamp: resident.hot.oldest },
    warm: { count: resident.warm.count, oldestTimestamp: resident.warm.oldest },
    residentCountedAt: resident.countedAt,
    cold: { count: Number(coldRefs[0]?.count || 0), objectCount: Number(coldRefs[0]?.objectCount || 0), sizeBytes: Number(coldRefs[0]?.sizeBytes || 0) },
    frozen: { count: Number(frozenRefs[0]?.count || 0), objectCount: Number(frozenRefs[0]?.objectCount || 0), sizeBytes: Number(frozenRefs[0]?.sizeBytes || 0) },
  };
}

// ── Periodic Runner ──────────────────────────────────────────────────────────

let tieringTimer: NodeJS.Timeout | null = null;

export function startStorageTiering(): void {
  // Idempotent: a re-promotion flap must not overwrite (orphan) a running interval —
  // stopStorageTiering can only clear the most-recent handle.
  if (tieringTimer) return;
  const INTERVAL = 60 * 60 * 1000; // Every hour

  // Clear any plaintext tmp export files a prior crash left behind (data-at-rest hygiene).
  sweepColdTmp().catch((e) => tlog.warn(`cold-tier tmp sweep failed: ${e?.message ?? e}`));
  // Same hygiene for READ-side staging: a crash mid-query orphans exsiem-cold-*
  // dirs in /tmp holding decrypted plaintext + downloaded remote objects.
  import("./coldTierQuery").then(({ sweepStaleQueryTmp }) => sweepStaleQueryTmp())
    .catch((e) => tlog.warn(`cold-tier query-tmp sweep failed: ${e?.message ?? e}`));

  // First run after 10 minutes (let system stabilize, indexes build)
  setTimeout(runTieringCycle, 10 * 60 * 1000).unref();
  tieringTimer = setInterval(runTieringCycle, INTERVAL);
  tieringTimer.unref();

  tlog.info(` Storage tiering engine started (hourly cycle; defaults: hot ${DEFAULT_HOT_DAYS}d → warm ${DEFAULT_WARM_PERIOD_DAYS}d → cold to 6mo → frozen unlimited; a retention policy overrides them)`);
}

export function stopStorageTiering(): void {
  if (tieringTimer) { clearInterval(tieringTimer); tieringTimer = null; }
}

// KEK rotation: re-wrap the per-file DEKs of envelope-encrypted cold objects to the
// CURRENT primary KEK, WITHOUT reading or rewriting the (multi-GB) blobs — only the
// tiny wrapped-DEK metadata (encryption_key_id) changes. This is the payoff of
// envelope encryption. Operational flow: add a new EXSIEM_COLD_MASTER_KEY (the new
// primary) while keeping the previous key in EXSIEM_COLD_MASTER_KEY_RING so in-flight
// DEKs still unwrap, then run tools/exsiem-cold-rekey.ts. Idempotent.
//
// Only references NOT already wrapped by the primary are selected, and they are
// walked by id (keyset paging) to the end. This used to take the first 10,000
// envelope references of any key, once: past 10,000 objects it re-scanned the same
// already-current rows on every run and never reached the rest, so the old key
// could never safely be removed. `failed` is returned so the caller can say so.
export async function rewrapColdTierKeys(opts: { tenantId?: string; pageSize?: number } = {}): Promise<{ scanned: number; rewrapped: number; failed: number }> {
  const { rewrapColdKey, coldPrimaryKeyId } = await import("./coldTierEncryption");
  const primary = coldPrimaryKeyId();
  if (!primary) {
    tlog.warn("rewrapColdTierKeys: no cold master key configured — nothing to do");
    return { scanned: 0, rewrapped: 0, failed: 0 };
  }
  const page = Math.max(1, opts.pageSize ?? 1000);
  const current = `env:1:${primary.replace(/[\\%_]/g, (c) => "\\" + c)}:%`; // LIKE-escaped: `_` in a key id is not a wildcard
  let scanned = 0, rewrapped = 0, failed = 0;
  let after = "";
  for (;;) {
    const res: any = await db.execute(sql`
      SELECT id, encryption_key_id AS wrapped
      FROM log_object_references
      WHERE encryption_algorithm = 'aes-256-gcm-env' AND encryption_key_id IS NOT NULL
        AND encryption_key_id NOT LIKE ${current}
        AND id > ${after}
      ${opts.tenantId ? sql`AND tenant_id = ${opts.tenantId}` : sql``}
      ORDER BY id
      LIMIT ${page}
    `);
    const rows: Array<{ id: string; wrapped: string }> = res.rows ?? res ?? [];
    if (rows.length === 0) break;
    for (const r of rows) {
      scanned++;
      try {
        const next = rewrapColdKey(r.wrapped);
        if (next !== r.wrapped) {
          await db.execute(sql`UPDATE log_object_references SET encryption_key_id = ${next} WHERE id = ${r.id} AND encryption_key_id = ${r.wrapped}`);
          rewrapped++;
        }
      } catch (err: any) {
        failed++;
        tlog.error(`rewrapColdTierKeys: failed to re-wrap ref ${r.id}: ${err?.message ?? String(err)}`);
      }
    }
    after = rows[rows.length - 1].id;
    if (rows.length < page) break;
  }
  tlog.info(`rewrapColdTierKeys: scanned ${scanned}, re-wrapped ${rewrapped}, failed ${failed} DEK(s) to primary KEK '${primary}' (blobs untouched)`);
  return { scanned, rewrapped, failed };
}

// Manual trigger
export { runTieringCycle };
