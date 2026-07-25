/**
 * Unified cold-tier query facade.
 *
 * Hot/warm queries hit Postgres directly via `executeExQL`. When the
 * caller's time range extends past the warm-retention boundary, we
 * pull file references from `log_object_references` and dispatch each
 * to the correct decoder:
 *
 *   fileFormat=parquet  → parquetColdReader.searchParquetFiles
 *   fileFormat=ndjson   → gunzip + line-by-line JSON parse
 *
 * The selection step uses tenant + timestamp + (optional) source/level
 * filters indexed on `log_object_references` so old files are pruned
 * before we ever touch the object store. The body-decode pass is
 * bounded by `limit` so cancelling early skips remaining files.
 */
import { db } from "./db";
import { logObjectReferences } from "@shared/schema";
import { and, eq, gte, lte, asc, desc, inArray, sql } from "drizzle-orm";
import { gunzipSync } from "node:zlib";
import path from "node:path";
import fs from "node:fs/promises";
import * as os from "node:os";
import { searchParquetFiles, type ColdQuery, type ColdRow } from "./parquetColdReader";
import { probeBloom } from "./messageBloom";
import { createChildLogger } from "./logger";

const clog = createChildLogger("cold-tier-query");

// Precedence MUST match the writer (storageTieringEngine COLD_EXPORT_DIR):
// COLD_STORAGE_PATH first. If an operator sets COLD_STORAGE_PATH but not
// COLD_EXPORT_DIR, a reader that only checked COLD_EXPORT_DIR looked in the wrong
// directory and silently skipped every locally-tiered file (cold data
// unqueryable). Keep the two in lockstep.
const COLD_EXPORT_DIR = process.env.COLD_STORAGE_PATH || process.env.COLD_EXPORT_DIR || "/var/lib/exsiem/cold";

export interface ColdSearchInput {
  tenantId: string;
  startTime?: Date | null;
  endTime?: Date | null;
  limit?: number;
  textContains?: string;
  filters?: ColdQuery["filters"];
  columns?: string[];
  /** Max files to inspect — guard against an unbounded scan. */
  maxFiles?: number;
  /**
   * Which END of the time range to scan first when `limit` truncates the read.
   * "newest" (default) walks partitions newest-first — right for `head N`.
   * "oldest" walks oldest-first, which is what an ExQL `tail N` needs: the
   * genuinely-oldest rows are in the OLDEST partitions, and a newest-first scan
   * that fills `limit` would never reach them.
   */
  order?: "newest" | "oldest";
}

export interface ColdSearchResult {
  rows: ColdRow[];
  filesScanned: number;
  filesEligible: number;
  parquetFiles: number;
  ndjsonFiles: number;
  bytesRead: number;
  truncated: boolean;
  ms: number;
}

/**
 * Run a tenant-scoped search across the cold tier.
 *
 * Streaming behavior: files are sorted newest-first so a "last hour"
 * query typically terminates after 1-2 files. The `limit` is applied
 * across all files; once met, remaining files are skipped (not opened).
 */
/**
 * Lazily ensure the columns the facade reads exist — covers the
 * "operator installed v2.0 then upgraded to v2.1 before any cold
 * transition fired" sequence where the runtime ALTER in the tiering
 * engine hasn't been reached yet.
 */
let _facadeColumnsEnsured = false;
async function ensureFacadeColumns(): Promise<void> {
  if (_facadeColumnsEnsured) return;
  try {
    await db.execute(sql`ALTER TABLE log_object_references ADD COLUMN IF NOT EXISTS column_stats JSONB`);
    await db.execute(sql`ALTER TABLE log_object_references ADD COLUMN IF NOT EXISTS uncompressed_bytes BIGINT`);
    await db.execute(sql`CREATE INDEX IF NOT EXISTS log_object_references_column_stats_gin ON log_object_references USING GIN (column_stats)`);
    // Encryption-at-rest metadata. Reader queries log_object_references
    // for these columns; missing column would crash the SELECT (Drizzle
    // schema declares them so the planner expects them).
    await db.execute(sql`ALTER TABLE log_object_references ADD COLUMN IF NOT EXISTS encryption_algorithm TEXT`);
    await db.execute(sql`ALTER TABLE log_object_references ADD COLUMN IF NOT EXISTS encryption_iv TEXT`);
    await db.execute(sql`ALTER TABLE log_object_references ADD COLUMN IF NOT EXISTS encryption_auth_tag TEXT`);
    _facadeColumnsEnsured = true;
  } catch (err: any) {
    clog.warn(`failed to ensure facade columns: ${err?.message ?? String(err)}`);
  }
}

export async function searchColdTier(input: ColdSearchInput): Promise<ColdSearchResult> {
  await ensureFacadeColumns();
  const startedAt = Date.now();
  // Clamp caller-supplied bounds so a large limit/maxFiles can't drive an
  // unbounded cold-tier scan into memory (defense-in-depth; most callers pass
  // the defaults).
  const limit = Math.min(Math.max(1, input.limit ?? 10_000), 50_000);
  const maxFiles = Math.min(Math.max(1, input.maxFiles ?? 1000), 5_000);

  // ── 1. Pick candidate files using indexed columns ────────────────────
  const conds: any[] = [eq(logObjectReferences.tenantId, input.tenantId)];
  if (input.endTime) conds.push(lte(logObjectReferences.minTimestamp, input.endTime));
  if (input.startTime) conds.push(gte(logObjectReferences.maxTimestamp, input.startTime));

  // Column-stats pruning: if the caller passes an exact-match filter on
  // one of the low-cardinality columns we stat at write time, skip any
  // partition whose distinct-value set doesn't include that value. The
  // `column_stats IS NULL` branch keeps back-compat with older files
  // written before stats existed — those still get opened and scanned.
  //
  // The `NOT jsonb_exists(column_stats, col)` branch is equally essential:
  // the writer DROPS a column's distinct-value set when its cardinality
  // exceeds STATS_MAX_CARDINALITY (parquetColdWriter droppedHighCard), so
  // for a high-volume file the stat key is simply absent — yet
  // `column_stats` itself is non-null (it always carries `_msg_bloom`).
  // Without this branch `column_stats->col` is SQL NULL, `NULL @> [v]` is
  // NULL, and the whole predicate is NULL → the row is excluded → the file
  // is silently pruned even though it very likely contains the value (that
  // high cardinality is exactly why the stats were dropped). Treat an
  // absent stat key as "unknown, must scan", never as "not present".
  // GIN index on column_stats keeps this fast as the table grows.
  const statFilters = input.filters || {};
  const STAT_COLS = ["source", "level", "category", "action", "protocol"] as const;
  for (const col of STAT_COLS) {
    const v = (statFilters as any)[col];
    if (v === undefined || v === null || String(v).length === 0) continue;
    conds.push(sql`(column_stats IS NULL OR NOT jsonb_exists(column_stats, ${col}) OR column_stats->${col} @> ${JSON.stringify([v])}::jsonb)`);
  }

  // We don't restrict tier="cold" here on purpose: frozen-tier objects
  // share the same Parquet/NDJSON encoding and are queried identically.
  const refs = await db.select().from(logObjectReferences)
    .where(and(...conds))
    .orderBy(input.order === "oldest"
      ? asc(logObjectReferences.partitionDate)
      : desc(logObjectReferences.partitionDate))
    .limit(maxFiles);

  // ── 2. Resolve each ref to a local path ──────────────────────────────
  // S3/GCS-backed buckets need a download step we haven't built yet;
  // for now we only handle local-backed buckets and skip remote refs
  // with a warning so a future PR can add them without changing the
  // facade's contract.
  const parquetFiles: string[] = [];
  const ndjsonRefs: typeof refs = [];
  // Track per-query tmp dirs so we can clean them up at the end. Plaintext
  // decrypted files live on disk for the duration of the search only.
  const tmpDecryptDirs: string[] = [];
  let bloomPruned = 0;
  for (const ref of refs) {
    if ((ref.storageBackend ?? "local") !== "local") {
      clog.warn(`skipping non-local backend ref ${ref.id} (backend=${ref.storageBackend}) — remote read not wired in coldTierQuery yet`);
      continue;
    }
    const basePath = await resolveBucketBasePath(ref.bucketId);
    const localPath = path.resolve(basePath || COLD_EXPORT_DIR, ref.objectKey);
    // Path-traversal guard
    const baseResolved = path.resolve(basePath || COLD_EXPORT_DIR);
    if (!localPath.startsWith(baseResolved + path.sep) && localPath !== baseResolved) {
      clog.warn(`skipping path-traversal candidate ${ref.objectKey}`);
      continue;
    }
    try { await fs.access(localPath); } catch { continue; }

    // Bloom filter check on the message column — short-circuit whole
    // files where the search term cannot be present. False positives
    // are fine (we'll just scan a few extra files); false negatives
    // would silently drop results, which the bloom can't produce by
    // construction (we hash 4-grams of the message at write time).
    if (input.textContains) {
      const bloomB64 = (ref as any).columnStats?._msg_bloom as string | undefined;
      const verdict = probeBloom(bloomB64, input.textContains);
      if (verdict === "miss") { bloomPruned++; continue; }
    }

    // Encryption-at-rest decryption. If the ref has encryption metadata,
    // decrypt the file to a per-process tmp path and route the reader at
    // the decrypted file. Plaintext refs (legacy + encryption-disabled
    // buckets) go through unchanged.
    let readPath = localPath;
    const encAlgo = (ref as any).encryptionAlgorithm as string | null | undefined;
    if (encAlgo) {
      const ivHex = (ref as any).encryptionIv as string | null | undefined;
      const tagHex = (ref as any).encryptionAuthTag as string | null | undefined;
      if (!ivHex || !tagHex) {
        clog.warn(`ref ${ref.id} marked encrypted but missing iv/auth_tag — skipping`);
        continue;
      }
      try {
        const { decryptColdBlobAuto } = await import("./coldTierEncryption");
        const ciphertext = await fs.readFile(localPath);
        // AAD binds the blob to its owner tenant + object key (see encryptColdBlob).
        // A blob relocated into another tenant's ref row fails the auth check here.
        // Legacy (non-AAD) blobs ignore this arg.
        const blobAad = `${(ref as any).tenantId}:${(ref as any).objectKey}`;
        // Envelope-encrypted blobs (algorithm aes-256-gcm-env) carry a wrapped DEK in
        // encryption_key_id; decryptColdBlobAuto unwraps it, direct blobs ignore it.
        const wrappedKey = (ref as any).encryptionKeyId as string | null | undefined;
        const plaintext = decryptColdBlobAuto(ciphertext, Buffer.from(ivHex, "hex"), Buffer.from(tagHex, "hex"), encAlgo, wrappedKey, blobAad);
        // Tmp path is process-scoped and torn down at end of query; we
        // intentionally don't cache decrypted plaintext on disk between
        // queries — defeats the point of encryption-at-rest.
        const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "exsiem-decrypt-"));
        tmpDecryptDirs.push(tmpDir);
        readPath = path.join(tmpDir, path.basename(localPath));
        await fs.writeFile(readPath, plaintext);
      } catch (err: any) {
        clog.error(`decrypt failed for ref ${ref.id}: ${err?.message ?? String(err)} — skipping`);
        continue;
      }
    }

    if (ref.fileFormat === "parquet") parquetFiles.push(readPath);
    else ndjsonRefs.push({ ...ref, _localPath: readPath } as any);
  }
  if (bloomPruned > 0) {
    clog.info(`bloom pruned ${bloomPruned}/${refs.length} files for text="${input.textContains}"`);
  }

  let rows: ColdRow[] = [];
  let bytesRead = 0;

  try {
  // ── 3a. Parquet reader — column-projected, bounded by limit ──────────
  if (parquetFiles.length > 0 && rows.length < limit) {
    const pq = await searchParquetFiles(parquetFiles, {
      tenantId: input.tenantId,
      startTime: input.startTime ?? null,
      endTime: input.endTime ?? null,
      textContains: input.textContains,
      filters: input.filters,
      columns: input.columns,
      limit: limit - rows.length,
    }, { concurrency: 4 });
    rows.push(...pq);
    for (const f of parquetFiles) {
      try { bytesRead += (await fs.stat(f)).size; } catch {}
    }
  }

  // ── 3b. Legacy gzip-NDJSON reader (back-compat) ──────────────────────
  if (rows.length < limit) {
    for (const ref of ndjsonRefs as any[]) {
      if (rows.length >= limit) break;
      try {
        const raw = await fs.readFile(ref._localPath);
        bytesRead += raw.length;
        let txt: string;
        // Distinguish a genuinely-plain NDJSON object from a CORRUPT/truncated gzip:
        // the old blanket catch fell back to raw.toString() on any gunzip failure,
        // so a bit-rotted .ndjson.gz became binary garbage → every JSON.parse failed
        // → 0 rows returned with NO error (silent partial data loss on an investigation
        // read). Gate on the gzip magic bytes: magic present but decompress fails =
        // corrupt → surface loudly and skip, not silently empty.
        const isGz = raw.length >= 2 && raw[0] === 0x1f && raw[1] === 0x8b;
        if (isGz) {
          try { txt = gunzipSync(raw).toString("utf-8"); }
          catch (gzErr: any) {
            clog.error(`cold object ${ref.objectKey ?? ref._localPath} has gzip magic but failed to decompress (corrupt/truncated) — SKIPPING, results may be incomplete: ${gzErr?.message ?? String(gzErr)}`);
            continue;
          }
        } else {
          txt = raw.toString("utf-8"); // legitimately plain (un-gzipped) NDJSON
        }
        const linesToTake = limit - rows.length;
        const matched = scanNdjson(txt, input, linesToTake);
        rows.push(...matched);
      } catch (err: any) {
        clog.warn(`ndjson read failed for ${ref._localPath}: ${err?.message ?? String(err)}`);
      }
    }
  }

  } finally {
    // Wipe per-query decrypted plaintext from /tmp. In a `finally` so it ALWAYS
    // runs — if a reader throws (corrupt segment, worker-pool error) the decrypted
    // copies would otherwise be left behind, and a repeatedly-failing query would
    // fill /tmp over hours (→ Postgres + app both fail) and leave plaintext at
    // rest. Failure of the wipe itself is non-fatal. Done here (after the readers)
    // so the reader has had its time.
    for (const d of tmpDecryptDirs) {
      fs.rm(d, { recursive: true, force: true }).catch(() => {});
    }
  }

  return {
    rows,
    filesScanned: parquetFiles.length + ndjsonRefs.length,
    filesEligible: refs.length,
    parquetFiles: parquetFiles.length,
    ndjsonFiles: ndjsonRefs.length,
    bytesRead,
    truncated: rows.length >= limit,
    ms: Date.now() - startedAt,
  };
}

// In-process LRU for bucket base paths — the same bucket gets hit
// repeatedly within a single search, and bucket rows almost never change.
const bucketCache = new Map<string, string | null>();
async function resolveBucketBasePath(bucketId: string | null): Promise<string | null> {
  if (!bucketId) return null;
  if (bucketCache.has(bucketId)) return bucketCache.get(bucketId) ?? null;
  try {
    const { logStorageBuckets } = await import("@shared/schema");
    const [b] = await db.select({ basePath: logStorageBuckets.basePath })
      .from(logStorageBuckets)
      .where(eq(logStorageBuckets.id, bucketId))
      .limit(1);
    const v = b?.basePath ?? null;
    bucketCache.set(bucketId, v);
    return v;
  } catch (err: any) {
    clog.warn(`bucket lookup failed for ${bucketId}: ${err?.message ?? String(err)}`);
    return null;
  }
}

function scanNdjson(text: string, q: ColdSearchInput, max: number): ColdRow[] {
  const startMs = q.startTime ? new Date(q.startTime).getTime() : -Infinity;
  const endMs = q.endTime ? new Date(q.endTime).getTime() : Infinity;
  const needle = q.textContains?.toLowerCase();
  const filters = q.filters || {};
  const filterPairs = Object.entries(filters).filter(
    ([, v]) => v !== undefined && v !== null && String(v).length > 0,
  ) as [string, string][];

  const out: ColdRow[] = [];
  // Use indexOf-based line splitting so we don't allocate one Array entry
  // per line for files with millions of rows — matters at the GB scale.
  let i = 0;
  while (i < text.length && out.length < max) {
    const j = text.indexOf("\n", i);
    const line = j === -1 ? text.slice(i) : text.slice(i, j);
    i = j === -1 ? text.length : j + 1;
    if (!line) continue;
    let row: any;
    try { row = JSON.parse(line); } catch { continue; }

    if (row.timestamp) {
      const t = new Date(row.timestamp).getTime();
      if (t < startMs || t > endMs) continue;
    }
    // Fail CLOSED on a missing tenant id, matching parquetColdReader: if two
    // tenants share a bucket prefix, a row written without a tenant_id must NOT
    // slip into another tenant's results. (The old `row.tenantId &&` admitted
    // tenant-less rows.)
    if (q.tenantId && row.tenantId !== q.tenantId) continue;

    let skip = false;
    for (const [k, v] of filterPairs) {
      // legacy NDJSON path used camelCase keys; map snake_case filters
      const kCamel = k.replace(/_([a-z])/g, (_, c) => c.toUpperCase());
      if (row[kCamel] !== v && row[k] !== v) { skip = true; break; }
    }
    if (skip) continue;

    if (needle) {
      const m = (row.message ?? "").toLowerCase();
      if (!m.includes(needle)) continue;
    }
    out.push(row);
  }
  return out;
}

/**
 * Build a tenant×partition×format histogram. Cheap — pure SQL.
 * Used by the Storage Settings UI to surface "you have N parquet
 * files / M gzip files / X bytes" for the compression ratio card.
 */
export async function coldTierFileStats(tenantId: string) {
  const refs = await db.select({
    fileFormat: logObjectReferences.fileFormat,
    compressionFormat: logObjectReferences.compressionFormat,
    fileSizeBytes: logObjectReferences.fileSizeBytes,
    rowCount: logObjectReferences.rowCount,
  }).from(logObjectReferences)
    .where(eq(logObjectReferences.tenantId, tenantId));

  const agg: Record<string, { files: number; bytes: number; rows: number }> = {};
  for (const r of refs) {
    const key = `${r.fileFormat ?? "ndjson"}/${r.compressionFormat ?? "gzip"}`;
    if (!agg[key]) agg[key] = { files: 0, bytes: 0, rows: 0 };
    agg[key].files += 1;
    agg[key].bytes += Number(r.fileSizeBytes ?? 0);
    agg[key].rows += Number(r.rowCount ?? 0);
  }
  return agg;
}
