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
 *
 * #StumpIndustriesLLC;)
 */
import { db } from "./db";
import { logObjectReferences } from "@shared/schema";
import { and, eq, gte, lte, asc, desc, inArray, sql } from "drizzle-orm";
import { gunzip } from "node:zlib";
import { promisify } from "node:util";
import path from "node:path";
import fs from "node:fs/promises";
import * as os from "node:os";
import { searchParquetFiles, keepTimeExtremes, orderedReadIsFinal, FAST_COLUMNS, type ColdQuery, type ColdRow, type ColdFileTimeRange } from "./parquetColdReader";
import { probeBloom } from "./messageBloom";
import { coldRowHasKeywords } from "./lib/keywordText";
import { createChildLogger } from "./logger";
import { usableLocalBucketDir } from "./lib/localStoragePath";

const clog = createChildLogger("cold-tier-query");

// Async gunzip: the legacy NDJSON reader decompresses one cold object per loop
// iteration, and gunzipSync blocked the event loop (shared with ingest + HTTP)
// for the whole multi-MB inflate of each object.
const gunzipAsync = promisify(gunzip);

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
  /**
   * Bare search keywords, ANDed, matched across each row (lib/keywordText.ts).
   * Never used to prune by the message bloom: a keyword can be in the payload
   * and nowhere in the message.
   */
  keywords?: string[];
  filters?: ColdQuery["filters"];
  columns?: string[];
  /**
   * Decode the normalized document too (`normalized_payload`, JSON text) on
   * top of the fast projection. It is the widest column after raw_payload, so
   * it is asked for only when the query has a document predicate or projects
   * a document field. Ignored when `columns` is given explicitly.
   */
  withNormalized?: boolean;
  /** Decode the raw record too (`raw_payload`), which keyword searches read. */
  withRaw?: boolean;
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
  /** With `order`: equal timestamps rank by id ascending (a `tail` read) — see ColdQuery.idAsc (Q-R01). */
  idAsc?: boolean;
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
  /** Remote (S3/GCS/MinIO) objects downloaded and scanned for this query. */
  remoteFilesFetched?: number;
  /** Remote objects that could NOT be read (missing bucket row, fetch error). */
  remoteFilesFailed?: number;
  /**
   * LOCAL cold objects that were eligible but could NOT be read — the on-disk
   * file is missing (ref exists, blob gone), its gzip/parquet body is
   * corrupt/truncated, or a local encrypted blob failed to decrypt (wrong IV /
   * bad GCM tag). Counted + surfaced exactly like `remoteFilesFailed` so a
   * partial cold answer over locally-tiered data can never look complete: the
   * bare `continue` that used to swallow these made the search return fewer rows
   * with `truncated=false` and no failure signal.
   */
  filesFailed?: number;
  /**
   * NDJSON records skipped because they could not be parsed. An object holding
   * any is ALSO counted in `filesFailed`/`remoteFilesFailed` (it was not fully
   * read), so existing completeness checks mark the answer partial (OPS-04).
   */
  recordsMalformed?: number;
  /**
   * Bytes transferred from object storage. Tracked separately from `bytesRead`
   * (which counts bytes fed to the decoders) so the staged tmp copy of a remote
   * object isn't counted twice.
   */
  remoteBytesFetched?: number;
  /**
   * True when eligible remote objects went unread because a per-query cap
   * (COLD_REMOTE_MAX_FILES file count, or COLD_REMOTE_MAX_TOTAL_BYTES transfer
   * budget) was hit — the answer is PARTIAL. Distinct from `truncated`, which
   * means the row `limit` was reached.
   */
  remoteTruncated?: boolean;
  /**
   * True when the CANDIDATE-FILE selection itself was capped by `maxFiles`
   * (default 1000) — MORE eligible cold objects matched the tenant+time+filter
   * predicate than we agreed to open, so the ones past the cap were never read
   * and the answer is PARTIAL. Distinct from `truncated` (row `limit` reached)
   * and from `remoteTruncated` (per-query remote transfer cap): this is the
   * FILE-COUNT cap on the indexed selection in step 1. Surfaced exactly like
   * `filesFailed` so a query spanning >maxFiles cold objects can never look
   * complete — the gap was that the cap silently dropped candidates with no
   * signal at all.
   */
  filesTruncated?: boolean;
  /**
   * How many eligible cold objects were dropped by the `maxFiles` cap (total
   * matching candidates − maxFiles). Only computed when `filesTruncated` is
   * true; the extra COUNT is one indexed query, run only in the (rare) cap-hit
   * case. Lets the caller say "N objects unread" rather than just "some".
   */
  filesTruncatedCount?: number;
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

// ── Test hook ───────────────────────────────────────────────────────────────
// The executor's cold-tier failure paths (exqlEngine's gap-fill and cold-only
// catches, EXSIEM-109-010) need a read that THROWS on demand — an outage of the
// database or object store under the read — and a test cannot cause one without
// taking the shared database down. Null restores the real read. Refused in
// production, so a stray call can never stand in for the archive.
let searchOverrideForTests: ((input: ColdSearchInput) => Promise<ColdSearchResult>) | null = null;
export function __setColdTierSearchForTests(fn: ((input: ColdSearchInput) => Promise<ColdSearchResult>) | null): void {
  if (fn && process.env.NODE_ENV === "production") throw new Error("__setColdTierSearchForTests is a test hook");
  searchOverrideForTests = fn;
}

export async function searchColdTier(input: ColdSearchInput): Promise<ColdSearchResult> {
  if (searchOverrideForTests) return searchOverrideForTests(input);
  await ensureFacadeColumns();
  const startedAt = Date.now();
  // Clamp caller-supplied bounds so a large limit/maxFiles can't drive an
  // unbounded cold-tier scan into memory (defense-in-depth; most callers pass
  // the defaults).
  const limit = Math.min(Math.max(1, input.limit ?? 10_000), 50_000);
  const maxFiles = Math.min(Math.max(1, input.maxFiles ?? 1000), 5_000);
  // Remote objects cost a network round-trip + local disk each, so they get a
  // tighter per-query cap than the local file cap. Truncation is logged loudly
  // and reported on the result — never silent.
  const remoteMaxFiles = Math.min(Math.max(1, REMOTE_MAX_FILES_DEFAULT), 5_000);
  let bytesRead = 0;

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
  // Secondary sort on minTimestamp: partitionDate is day-granular, so many
  // files share a date and the maxFiles/limit cut inside the boundary day would
  // otherwise be nondeterministic — the same tail query could return different
  // rows run-to-run, and a mid-day file could fill the row limit while a
  // genuinely-older same-day file is never read.
  // Fetch ONE past the cap so we can distinguish "exactly maxFiles matched"
  // (complete) from ">maxFiles matched" (the cap dropped candidates → PARTIAL).
  // Without the +1 sentinel, refs.length === maxFiles is ambiguous and the
  // truncation would stay silent — the exact failure mode this signal fixes.
  const rawRefs = await db.select().from(logObjectReferences)
    .where(and(...conds))
    .orderBy(...(input.order === "oldest"
      ? [asc(logObjectReferences.partitionDate), asc(logObjectReferences.minTimestamp)]
      : [desc(logObjectReferences.partitionDate), desc(logObjectReferences.maxTimestamp)]))
    .limit(maxFiles + 1);
  const filesTruncated = rawRefs.length > maxFiles;
  // Drop the sentinel (and anything past the cap): we only ever OPEN maxFiles.
  const refs = filesTruncated ? rawRefs.slice(0, maxFiles) : rawRefs;
  // Exact count of eligible-but-unread objects, for an honest "N unread" in the
  // caller's plan. Only pay the extra COUNT when the cap actually bit.
  let filesTruncatedCount = 0;
  if (filesTruncated) {
    try {
      const [cnt] = await db.select({ c: sql<number>`count(*)::int` })
        .from(logObjectReferences)
        .where(and(...conds));
      filesTruncatedCount = Math.max(0, Number(cnt?.c ?? 0) - maxFiles);
    } catch (err: any) {
      clog.warn(`filesTruncated count failed: ${err?.message ?? String(err)}`);
    }
    // Loud, same spirit as the remote-cap warning: a file-count cap that drops
    // candidates must never be silent.
    clog.warn(`cold tier: candidate selection capped at maxFiles=${maxFiles} — ${filesTruncatedCount || "additional"} eligible cold object(s) NOT read (raise maxFiles); results are PARTIAL`);
  }

  // ── 2. Resolve each ref to a readable local path ─────────────────────
  // Local-backed refs are read in place. Remote (S3/GCS/MinIO) refs are
  // DOWNLOADED to a per-query tmp file and then read by the same decoders —
  // previously they were skipped with a warning, which meant an install that
  // tiers cold data to object storage got ZERO rows from those files on every
  // investigation read: a silent, complete data loss on the cold tier that
  // looked like "no results" rather than an error.
  // Resolved objects in a SINGLE list, in the partition order step 1's ORDER BY
  // established, each tagged with its decoder. Keeping ONE ordered list (rather
  // than a parquet[] read fully BEFORE an ndjson[]) is what preserves the
  // newest/oldest ordering across a MIXED-format cold tier: a bucket migrated
  // ndjson→parquet has legacy ndjson in the OLDEST partitions and parquet in the
  // newest, so reading all parquet first made an `order:"oldest"` read (an ExQL
  // `tail N`) fill its row limit from the NEWEST parquet rows and never reach the
  // genuinely-oldest ndjson rows — `tail` silently returning `head`. Step 3 walks
  // this list in order, batching each contiguous same-format run so parquet keeps
  // its concurrent multi-file read.
  const readUnits: Array<{ format: "parquet" | "ndjson"; readPath: string; ref: any }> = [];
  let parquetCount = 0, ndjsonCount = 0;
  // Track per-query tmp dirs so we can clean them up at the end. Plaintext
  // decrypted files (and downloaded remote objects) live on disk for the
  // duration of the search only.
  const tmpDecryptDirs: string[] = [];
  let bloomPruned = 0;
  let remoteFetched = 0, remoteFailed = 0, remoteSkippedOverCap = 0, remoteBytesFetched = 0;
  // LOCAL cold objects that were eligible but unreadable (missing on disk,
  // corrupt/truncated body, or a local encrypted blob that failed to decrypt).
  // These used to be swallowed by a bare `continue`, so the result reported
  // fewer rows as if complete. Counted here and surfaced as `filesFailed`.
  let localFailed = 0;
  // NDJSON records that could not be parsed (OPS-04). Each object holding one
  // is also counted in filesFailed / remoteFilesFailed.
  let recordsMalformed = 0;
  // One storage-service instance per query, created lazily on the first remote
  // ref — not one per object (each construction pulls in the storage layer).
  let remoteReader: any = null;
  const getRemoteReader = async () => {
    if (!remoteReader) {
      const { LogStorageService } = await import("./logStorageService");
      const { DatabaseStorage } = await import("./storage");
      remoteReader = new (LogStorageService as any)(new DatabaseStorage());
    }
    return remoteReader;
  };
  for (const ref of refs) {
    // Bloom filter check on the message column — short-circuit whole
    // files where the search term cannot be present. False positives
    // are fine (we'll just scan a few extra files); false negatives
    // would silently drop results, which the bloom can't produce by
    // construction (we hash 4-grams of the message at write time).
    // Done FIRST so a pruned remote object is never downloaded at all.
    if (input.textContains) {
      const bloomB64 = (ref as any).columnStats?._msg_bloom as string | undefined;
      const verdict = probeBloom(bloomB64, input.textContains);
      if (verdict === "miss") { bloomPruned++; continue; }
    }

    const backend = (ref as any).storageBackend ?? "local";
    const isRemote = backend !== "local";

    // Validate encryption metadata BEFORE any download: a ref marked encrypted
    // but missing its iv/auth_tag can never be decrypted, so downloading the
    // object first would waste the whole transfer (and burn a slot in the
    // remote-files cap) on a file that is guaranteed to be skipped.
    const encAlgo = (ref as any).encryptionAlgorithm as string | null | undefined;
    const encIvHex = (ref as any).encryptionIv as string | null | undefined;
    const encTagHex = (ref as any).encryptionAuthTag as string | null | undefined;
    if (encAlgo && (!encIvHex || !encTagHex)) {
      // An eligible object we can never decrypt is an UNREADABLE object, not an
      // empty one (OPS-03): count it in the tier it lives in, so the answer is
      // marked incomplete instead of silently returning fewer rows.
      clog.warn(`ref ${ref.id} marked encrypted but missing iv/auth_tag — NOT readable, results are incomplete`);
      if (isRemote) remoteFailed++; else localFailed++;
      continue;
    }

    // Obtain the object's bytes (remote) or its on-disk path (local).
    let localPath: string | null = null;   // set for local refs
    let remoteBytes: Buffer | null = null; // set for remote refs
    if (isRemote) {
      if (remoteFetched >= remoteMaxFiles) { remoteSkippedOverCap++; continue; }
      // Per-query TOTAL transfer budget: once crossed, no further remote
      // objects are fetched. Surfaced exactly like the file-count cap
      // (remoteTruncated) — a partial answer must never look complete.
      if (remoteBytesFetched >= REMOTE_MAX_TOTAL_BYTES) { remoteSkippedOverCap++; continue; }
      // Per-object byte ceiling, checked BEFORE any transfer using the size
      // recorded at write time. Remote objects are buffered fully, so a single
      // oversized/compromised object could otherwise OOM the search worker.
      // Counted as a FAILED remote read (like an unreachable object), so the
      // result honestly reports it. logStorageService re-checks against the
      // backend's own size metadata (S3 Content-Length, GCS metadata) in case
      // the ref row under-reports.
      const knownSize = Number((ref as any).fileSizeBytes ?? 0);
      if (knownSize > REMOTE_MAX_OBJECT_BYTES) {
        clog.warn(`ref ${ref.id} is ${knownSize} bytes — over COLD_REMOTE_MAX_OBJECT_BYTES (${REMOTE_MAX_OBJECT_BYTES}), NOT downloaded — results may be incomplete`);
        remoteFailed++; continue;
      }
      const bucket = await resolveBucketRow((ref as any).bucketId);
      if (!bucket) {
        clog.warn(`ref ${ref.id} has backend=${backend} but its bucket row is missing — skipping`);
        remoteFailed++; continue;
      }
      try {
        const service = await getRemoteReader();
        // getRawObject validates objectKey (no "..", no leading "/") and routes
        // to the per-backend reader that holds the credentials — the same path
        // the tiering engine's re-hydration/restore already uses.
        remoteBytes = await service.getRawObject(bucket, (ref as any).objectKey);
        remoteFetched++;
        // Tracked separately from `bytesRead`: the staged tmp copy is stat'd/read
        // by the decoders below, so folding transfer volume into bytesRead would
        // double-count every remote object.
        remoteBytesFetched += remoteBytes?.length ?? 0;
      } catch (err: any) {
        // A single unreachable object must not fail the whole investigation —
        // but it IS surfaced (counted + logged), never silently treated as empty.
        clog.warn(`remote cold read failed for ref ${ref.id} (backend=${backend}, key=${(ref as any).objectKey}): ${err?.message ?? String(err)} — skipping`);
        remoteFailed++; continue;
      }
    } else {
      // The bucket's directory, only if it lies inside its tenant's storage area:
      // one outside it (saved before that rule, or restored) is not read, and the
      // object counts as unreadable so the answer is marked partial.
      let baseResolved: string;
      try {
        const row = (ref as any).bucketId ? await resolveBucketRow((ref as any).bucketId) : null;
        baseResolved = row ? await usableLocalBucketDir(row, COLD_EXPORT_DIR) : path.resolve(COLD_EXPORT_DIR);
      } catch (err: any) {
        clog.warn(`ref ${ref.id}: ${err?.message ?? String(err)} — NOT read, results are incomplete`);
        localFailed++; continue;
      }
      localPath = path.resolve(baseResolved, ref.objectKey);
      // Path-traversal guard
      if (!localPath.startsWith(baseResolved + path.sep) && localPath !== baseResolved) {
        // Refused for safety — and still an eligible object whose rows are not
        // in this answer, so it is counted as unreadable (OPS-03).
        clog.warn(`skipping path-traversal candidate ${ref.objectKey} — NOT read, results are incomplete`);
        localFailed++; continue;
      }
      // A ref that points at a local blob which is no longer on disk (lost to a
      // disk failure, an out-of-band delete, or a botched restore) is a FAILED
      // read, not an empty file: surface it (like a missing remote object) so the
      // answer is honestly marked partial instead of silently short.
      try { await fs.access(localPath); }
      catch {
        clog.warn(`local cold object missing for ref ${ref.id} (key=${(ref as any).objectKey}, path=${localPath}) — results may be incomplete`);
        localFailed++; continue;
      }
    }

    // Encryption-at-rest decryption. If the ref has encryption metadata,
    // decrypt to a per-process tmp path and route the reader at the decrypted
    // file. Plaintext refs (legacy + encryption-disabled buckets) go through
    // unchanged. A downloaded remote object always lands in tmp too, because
    // the decoders below take file paths, not buffers.
    let readPath = localPath!;
    if (encAlgo) {
      try {
        const { decryptColdBlobAuto } = await import("./coldTierEncryption");
        const ciphertext = remoteBytes ?? await fs.readFile(localPath!);
        // AAD binds the blob to its owner tenant + object key (see encryptColdBlob).
        // A blob relocated into another tenant's ref row fails the auth check here.
        // Legacy (non-AAD) blobs ignore this arg.
        const blobAad = `${(ref as any).tenantId}:${(ref as any).objectKey}`;
        // Envelope-encrypted blobs (algorithm aes-256-gcm-env) carry a wrapped DEK in
        // encryption_key_id; decryptColdBlobAuto unwraps it, direct blobs ignore it.
        const wrappedKey = (ref as any).encryptionKeyId as string | null | undefined;
        const plaintext = decryptColdBlobAuto(ciphertext, Buffer.from(encIvHex!, "hex"), Buffer.from(encTagHex!, "hex"), encAlgo, wrappedKey, blobAad);
        // Tmp path is process-scoped and torn down at end of query; we
        // intentionally don't cache decrypted plaintext on disk between
        // queries — defeats the point of encryption-at-rest.
        readPath = await writeQueryTmp(tmpDecryptDirs, (ref as any).objectKey, plaintext);
      } catch (err: any) {
        clog.error(`decrypt failed for ref ${ref.id}: ${err?.message ?? String(err)} — skipping`);
        // An undecryptable object (wrong/rotated KEK, bad GCM tag, truncated
        // ciphertext) is a FAILED read, not an empty file. A downloaded remote
        // object counts under remoteFilesFailed; a LOCAL encrypted blob counts
        // under filesFailed — without it a corrupt local cold blob reported
        // filesFailed=0 while returning zero rows (partial answer looks complete).
        if (isRemote) remoteFailed++; else localFailed++;
        continue;
      }
    } else if (remoteBytes) {
      // Unencrypted remote object — still needs a path for the decoders. Same
      // per-query tmp lifecycle, so it's wiped in the `finally` below.
      try {
        readPath = await writeQueryTmp(tmpDecryptDirs, (ref as any).objectKey, remoteBytes);
      } catch (err: any) {
        clog.warn(`staging remote object failed for ref ${ref.id}: ${err?.message ?? String(err)} — skipping`);
        remoteFailed++; continue;
      }
    }

    if (ref.fileFormat === "parquet") { readUnits.push({ format: "parquet", readPath, ref }); parquetCount++; }
    else { readUnits.push({ format: "ndjson", readPath, ref }); ndjsonCount++; }
  }
  if (remoteFetched > 0) {
    clog.info(`cold tier: fetched ${remoteFetched} remote object(s), ${remoteBytesFetched} bytes (${remoteFailed} failed)`);
  }
  if (remoteSkippedOverCap > 0) {
    // Never let a cap truncate silently — a partial cold answer that looks
    // complete is the failure mode this whole tier is supposed to avoid.
    clog.warn(`cold tier: ${remoteSkippedOverCap} remote object(s) NOT read — per-query cap reached (${remoteMaxFiles} files / ${REMOTE_MAX_TOTAL_BYTES} total bytes; raise COLD_REMOTE_MAX_FILES / COLD_REMOTE_MAX_TOTAL_BYTES); results are PARTIAL`);
  }
  if (bloomPruned > 0) {
    clog.info(`bloom pruned ${bloomPruned}/${refs.length} files for text="${input.textContains}"`);
  }

  let rows: ColdRow[] = [];

  try {
  // ── 3. Read the resolved objects in partition order, one contiguous
  //       same-format run at a time, bounded by `limit`. Reading in this single
  //       order (not ALL parquet then ALL ndjson) is what keeps a limit-truncated
  //       read anchored to the correct end of a mixed-format cold tier — see the
  //       `readUnits` note above.
  // An ORDERED read (head/tail by time) keeps the running top N across runs and
  // stops only when no unread object can hold a row ranking inside it, judged
  // from each object's recorded [min, max] (Q15) — objects overlap in time, so
  // "the first objects filled the limit" is no proof. Unordered reads keep the
  // first-N-in-partition-order contract.
  const order = input.order;
  const rangeOf = (x: { ref: any }): ColdFileTimeRange | null => {
    const min = new Date(x.ref?.minTimestamp ?? NaN).getTime(), max = new Date(x.ref?.maxTimestamp ?? NaN).getTime();
    return Number.isFinite(min) && Number.isFinite(max) ? { min, max } : null;
  };
  const finalFrom = (from: number) => !!order && orderedReadIsFinal(rows, limit, order, readUnits.slice(from).map(rangeOf));
  let u = 0;
  while (u < readUnits.length && (order ? !finalFrom(u) : rows.length < limit)) {
    const fmt = readUnits[u].format;
    let v = u;
    while (v < readUnits.length && readUnits[v].format === fmt) v++;
    const run = readUnits.slice(u, v);
    u = v;

    if (fmt === "parquet") {
      // Parquet reader — column-projected, bounded by the REMAINING limit.
      // A local parquet body that is present but unreadable (corrupt footer,
      // truncated row group) used to be swallowed inside the reader (open failure
      // returned []), so a corrupt cold parquet silently dropped its rows. Collect
      // per-file failures and fold them into `filesFailed`.
      const paths = run.map((x) => x.readPath);
      const pqFail = { count: 0, paths: [] as string[] };
      const pq = await searchParquetFiles(paths, {
        tenantId: input.tenantId,
        startTime: input.startTime ?? null,
        endTime: input.endTime ?? null,
        textContains: input.textContains,
        keywords: input.keywords,
        filters: input.filters,
        columns: input.columns ?? (input.withNormalized || input.withRaw
          ? [...FAST_COLUMNS, ...(input.withNormalized ? ["normalized_payload"] : []), ...(input.withRaw ? ["raw_payload"] : [])]
          : undefined),
        // Ordered: every file may displace rows already held, so each is read for the full N.
        limit: order ? limit : limit - rows.length,
        order, // Q15: the newest/oldest N of each file, not its first N in (source, ip, time) order
        idAsc: input.idAsc,
      }, { concurrency: 4, failures: pqFail, ranges: run.map(rangeOf) });
      // Attribute each failed file to the tier it actually lives in, like the
      // ndjson branch below — a run mixes local files and remote objects staged
      // to tmp, and folding every failure into localFailed misreported corrupt
      // REMOTE objects in the partial-answer diagnostics.
      const remoteByPath = new Map(run.map((x) => [x.readPath, ((x.ref as any).storageBackend ?? "local") !== "local"]));
      for (const p of pqFail.paths) {
        if (remoteByPath.get(p)) remoteFailed++; else localFailed++;
      }
      if (order) rows = keepTimeExtremes(rows.concat(pq), limit, order, input.idAsc);
      else rows.push(...pq);
      for (const p of paths) {
        try { bytesRead += (await fs.stat(p)).size; } catch {}
      }
    } else {
      // Legacy gzip-NDJSON reader (back-compat).
      for (let k = 0; k < run.length; k++) {
        const unit = run[k];
        if (order ? finalFrom(u - run.length + k) : rows.length >= limit) break;
        const ref = unit.ref as any;
        const refIsRemote = (ref.storageBackend ?? "local") !== "local";
        try {
          const raw = await fs.readFile(unit.readPath);
          bytesRead += raw.length;
          let txt: string;
          // Distinguish a genuinely-plain NDJSON object from a CORRUPT/truncated gzip:
          // the old blanket catch fell back to raw.toString() on any gunzip failure,
          // so a bit-rotted .ndjson.gz became binary garbage → every JSON.parse failed
          // → 0 rows returned with NO error (silent partial data loss on an investigation
          // read). Gate on the gzip magic bytes: magic present but decompress fails =
          // corrupt → surface loudly and skip, not silently empty.
          const isGz = raw.length >= 2 && raw[0] === 0x1f && raw[1] === 0x8b;
          // The declared codec decides, not the bytes alone (OPS-04): an object
          // whose reference says gzip (or whose key says .gz) but whose leading
          // magic was damaged used to fall into the plain-text branch and come
          // back empty with no failure. Plain NDJSON stays supported where the
          // reference says so ("none") or for legacy refs that declare nothing
          // gzip-specific.
          const declaredGzip = ref.compressionFormat === "gzip" || /\.gz$/i.test(String(ref.objectKey ?? ""));
          if (declaredGzip && !isGz) {
            clog.error(`cold object ${ref.objectKey ?? unit.readPath} is declared gzip but lacks the gzip magic (damaged header) — NOT read, results may be incomplete`);
            if (refIsRemote) remoteFailed++; else localFailed++;
            continue;
          }
          if (isGz) {
            try { txt = (await gunzipAsync(raw)).toString("utf-8"); }
            catch (gzErr: any) {
              clog.error(`cold object ${ref.objectKey ?? unit.readPath} has gzip magic but failed to decompress (corrupt/truncated) — SKIPPING, results may be incomplete: ${gzErr?.message ?? String(gzErr)}`);
              // Count the corrupt object as a failed read so the caller marks the
              // answer partial — not a silent short read.
              if (refIsRemote) remoteFailed++; else localFailed++;
              continue;
            }
          } else {
            txt = raw.toString("utf-8"); // legitimately plain (un-gzipped) NDJSON
          }
          // Ordered: an NDJSON object is in write order, not time order — scan it whole.
          const linesToTake = order ? Number.MAX_SAFE_INTEGER : limit - rows.length;
          const scan = { malformed: 0 };
          const matched = scanNdjson(txt, input, linesToTake, scan);
          if (order) rows = keepTimeExtremes(rows.concat(matched), limit, order, input.idAsc);
          else rows.push(...matched);
          if (scan.malformed > 0) {
            // A record that cannot be parsed may be a matching row we cannot
            // see. The readable rows are kept, but the object counts as not
            // fully read so the answer is marked incomplete (OPS-04).
            recordsMalformed += scan.malformed;
            clog.warn(`cold object ${ref.objectKey ?? unit.readPath}: ${scan.malformed} malformed NDJSON record(s) skipped — results may be incomplete`);
            if (refIsRemote) remoteFailed++; else localFailed++;
          }
        } catch (err: any) {
          clog.warn(`ndjson read failed for ${unit.readPath}: ${err?.message ?? String(err)} — results may be incomplete`);
          if (refIsRemote) remoteFailed++; else localFailed++;
        }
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
    filesScanned: parquetCount + ndjsonCount,
    filesEligible: refs.length,
    parquetFiles: parquetCount,
    ndjsonFiles: ndjsonCount,
    bytesRead,
    truncated: rows.length >= limit,
    ms: Date.now() - startedAt,
    remoteFilesFetched: remoteFetched,
    remoteFilesFailed: remoteFailed,
    filesFailed: localFailed,
    recordsMalformed,
    remoteBytesFetched,
    remoteTruncated: remoteSkippedOverCap > 0,
    filesTruncated,
    filesTruncatedCount,
  };
}

// In-process LRU for bucket base paths — the same bucket gets hit
// repeatedly within a single search, and bucket rows almost never change.
// Per-query ceiling on how many REMOTE cold objects a single search will pull
// down (each is a network round-trip + a tmp file). Tunable for installs whose
// cold tier lives entirely in object storage.
const REMOTE_MAX_FILES_DEFAULT = (() => {
  const n = parseInt(process.env.COLD_REMOTE_MAX_FILES ?? "", 10);
  if (Number.isFinite(n) && n > 5_000) {
    // The truncation warning tells operators to raise COLD_REMOTE_MAX_FILES;
    // say out loud that values past the safety ceiling have no effect instead
    // of silently clamping.
    clog.warn(`COLD_REMOTE_MAX_FILES=${n} exceeds the 5000 ceiling — using 5000`);
  }
  return Number.isFinite(n) && n > 0 ? n : 200;
})();

// Per-object byte ceiling for remote cold objects (COLD_REMOTE_MAX_FILES caps
// COUNT only — without a byte cap one huge object could still OOM a search
// worker). Checked against the ref row's recorded size before the download;
// logStorageService enforces the same env against backend metadata + the
// actual streamed bytes as defense-in-depth.
const REMOTE_MAX_OBJECT_BYTES = (() => {
  const n = parseInt(process.env.COLD_REMOTE_MAX_OBJECT_BYTES ?? "", 10);
  return Number.isFinite(n) && n > 0 ? n : 268_435_456; // 256 MB
})();

// Per-query TOTAL transfer budget across all remote objects for one search.
const REMOTE_MAX_TOTAL_BYTES = (() => {
  const n = parseInt(process.env.COLD_REMOTE_MAX_TOTAL_BYTES ?? "", 10);
  return Number.isFinite(n) && n > 0 ? n : 2_147_483_648; // 2 GB
})();

/**
 * Stage a buffer (a decrypted blob, or a downloaded remote object) into a
 * per-query tmp dir and return its path — the decoders take paths, not buffers.
 * The dir is registered for teardown in the caller's `finally`, so plaintext
 * never outlives the query. Exported for tests.
 */
export async function writeQueryTmp(tmpDirs: string[], objectKey: string, data: Buffer): Promise<string> {
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "exsiem-cold-"));
  tmpDirs.push(tmpDir);
  // basename() only — an objectKey is a remote key, never a local path segment
  // we want to honour (defense-in-depth against a traversal-shaped key).
  const p = path.join(tmpDir, path.basename(objectKey) || "object.bin");
  await fs.writeFile(p, data);
  return p;
}

/**
 * Sweep query-tmp dirs (`exsiem-cold-*` under os.tmpdir()) that a crashed or
 * OOM-killed process orphaned: the per-query `finally` teardown never ran, so
 * decrypted plaintext of encrypted-at-rest cold data (and downloaded remote
 * objects) would otherwise persist in /tmp indefinitely and accrete across
 * crashes. Only dirs older than `olderThanMs` are removed so a concurrent
 * live query's staging dirs are never yanked out from under its decoders.
 * Called on storage-engine startup. Exported for tests.
 */
export async function sweepStaleQueryTmp(olderThanMs = 60 * 60_000): Promise<number> {
  const base = os.tmpdir();
  let removed = 0;
  try {
    const entries = await fs.readdir(base);
    const cutoff = Date.now() - olderThanMs;
    for (const name of entries) {
      if (!name.startsWith("exsiem-cold-")) continue;
      const dir = path.join(base, name);
      try {
        const st = await fs.stat(dir);
        if (!st.isDirectory() || st.mtimeMs > cutoff) continue;
        await fs.rm(dir, { recursive: true, force: true });
        removed++;
      } catch { /* raced with a concurrent cleanup — fine */ }
    }
  } catch { /* tmpdir unreadable — nothing to sweep */ }
  if (removed > 0) clog.warn(`cold-tier query-tmp sweep removed ${removed} orphaned staging dir(s) (crash residue with decrypted plaintext)`);
  return removed;
}

// Caches the WHOLE bucket row, not just basePath: a remote (S3/GCS/MinIO) read
// needs the bucket's backend/name/endpoint/region/credentials to fetch an object.
// TTL'd (including negative entries): rotated credentials, a changed basePath,
// or a bucket row created after a first miss must be observed without a process
// restart — a stale forever-cache kept using old credentials (every remote read
// failing) or kept counting a since-created bucket's refs as failures.
const BUCKET_CACHE_TTL_MS = 5 * 60_000;
const bucketCache = new Map<string, { v: any | null; at: number }>();
export async function resolveBucketRow(bucketId: string | null): Promise<any | null> {
  if (!bucketId) return null;
  const hit = bucketCache.get(bucketId);
  if (hit && Date.now() - hit.at < BUCKET_CACHE_TTL_MS) return hit.v;
  try {
    const { logStorageBuckets } = await import("@shared/schema");
    const [b] = await db.select().from(logStorageBuckets)
      .where(eq(logStorageBuckets.id, bucketId))
      .limit(1);
    const v = b ?? null;
    bucketCache.set(bucketId, { v, at: Date.now() });
    return v;
  } catch (err: any) {
    clog.warn(`bucket lookup failed for ${bucketId}: ${err?.message ?? String(err)}`);
    // On a lookup ERROR, fall back to the stale entry if we have one — a DB
    // blip mid-query shouldn't fail every remote object in the scan.
    return hit ? hit.v : null;
  }
}

export function scanNdjson(text: string, q: ColdSearchInput, max: number, stats?: { malformed: number }): ColdRow[] {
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
    if (!line.trim()) continue;
    let row: any;
    try { row = JSON.parse(line); } catch { if (stats) stats.malformed++; continue; }
    if (row === null || typeof row !== "object" || Array.isArray(row)) { if (stats) stats.malformed++; continue; }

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
      // Compared as text, like the Parquet reader: the archive may hold a value
      // as a number where the query has it as a string.
      const have = row[kCamel] ?? row[k];
      if (have == null || String(have) !== String(v)) { skip = true; break; }
    }
    if (skip) continue;

    if (needle) {
      const m = (row.message ?? "").toLowerCase();
      if (!m.includes(needle)) continue;
    }
    if (q.keywords?.length && !coldRowHasKeywords(row, q.keywords)) continue;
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
