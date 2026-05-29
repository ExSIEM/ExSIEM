/**
 * Cold-tier Parquet reader.
 *
 * Reads back rows written by `parquetColdWriter`. Designed for the search
 * path: fast file-level skipping via the `log_object_references` index
 * (tenant + time-range filter happens in Postgres before we ever touch
 * a Parquet file), then column-projected streaming via @dsnp/parquetjs
 * so we only pay decode cost on the columns we actually return.
 *
 * Why no DuckDB here: parquetjs is pure-JS, no native binary, ~7MB
 * install size, and parses the Parquet footer once per file so the
 * caller pays only the decompressed cost of projected columns. Good
 * enough for the typical "last 24h across N partitions" SIEM query;
 * we can swap in DuckDB later for predicate-pushdown SQL without
 * changing the call sites that go through `searchParquet()`.
 */
import parquet from "@dsnp/parquetjs";
import fs from "node:fs/promises";
import path from "node:path";
import { createChildLogger } from "./logger";

const rlog = createChildLogger("parquet-cold-reader");

export interface ColdQuery {
  tenantId: string;
  startTime?: Date | null;
  endTime?: Date | null;
  /** Only these columns are decoded (huge speed-up for wide schemas). */
  columns?: string[];
  /** Free-text substring match on the `message` column. */
  textContains?: string;
  /** Exact match filters. Null/undefined values are skipped. */
  filters?: Partial<{
    source: string;
    level: string;
    category: string;
    source_ip: string;
    destination_ip: string;
    action: string;
    protocol: string;
    user: string;
  }>;
  /** Hard cap on rows returned. Defaults to 10_000. */
  limit?: number;
}

export interface ColdRow {
  id?: string;
  timestamp?: Date;
  tenant_id?: string;
  source?: string;
  level?: string;
  category?: string;
  source_ip?: string;
  destination_ip?: string;
  user?: string;
  action?: string;
  protocol?: string;
  port?: number;
  threat_score?: number;
  message?: string;
  iocs?: string[];
  storage_tier?: string;
  [k: string]: any;
}

const DEFAULT_LIMIT = 10_000;

/**
 * Read rows from a single Parquet file, applying client-side filters.
 *
 * Streaming: we never materialise the whole file in memory. The cursor
 * walks row groups, and we stop early once `limit` is hit.
 */
export async function readParquetFile(
  filePath: string,
  q: ColdQuery,
): Promise<ColdRow[]> {
  const limit = q.limit ?? DEFAULT_LIMIT;
  const startMs = q.startTime ? new Date(q.startTime).getTime() : -Infinity;
  const endMs = q.endTime ? new Date(q.endTime).getTime() : Infinity;
  const textNeedle = q.textContains?.toLowerCase();
  const filters = q.filters || {};
  // Skip filters whose value is empty/undefined so callers can pass
  // partial objects without us treating them as "match the empty string".
  const filterPairs = Object.entries(filters).filter(
    ([, v]) => v !== undefined && v !== null && String(v).length > 0,
  ) as [string, string][];

  let reader: any;
  try {
    reader = await parquet.ParquetReader.openFile(filePath);
  } catch (err: any) {
    rlog.warn(`open failed for ${filePath}: ${err?.message ?? String(err)}`);
    return [];
  }
  const out: ColdRow[] = [];
  try {
    const cursor = q.columns?.length
      ? reader.getCursor(q.columns)
      : reader.getCursor();

    for (;;) {
      const row = (await cursor.next()) as ColdRow | null;
      if (!row) break;

      // Time filter — Parquet stores INT64 millis; parquetjs hands it back
      // as a Date object for TIMESTAMP_MILLIS columns.
      if (row.timestamp) {
        const t = row.timestamp instanceof Date
          ? row.timestamp.getTime()
          : new Date(row.timestamp).getTime();
        if (t < startMs || t > endMs) continue;
      }

      // Tenant scoping is enforced upstream by the SQL that selected
      // this file from log_object_references, but we still check here
      // as a defense-in-depth measure against bucket misconfiguration
      // (two tenants writing to the same bucket prefix).
      if (q.tenantId && row.tenant_id && row.tenant_id !== q.tenantId) continue;

      // Exact-match filters
      let skip = false;
      for (const [k, v] of filterPairs) {
        if ((row as any)[k] !== v) { skip = true; break; }
      }
      if (skip) continue;

      // Text contains on message
      if (textNeedle) {
        const m = (row.message ?? "").toLowerCase();
        if (!m.includes(textNeedle)) continue;
      }

      out.push(row);
      if (out.length >= limit) break;
    }
  } finally {
    await reader.close().catch(() => {});
  }
  return out;
}

/**
 * Search across many Parquet files in parallel with an aggregate limit.
 *
 * `filePaths` should already be pruned via `log_object_references`'s
 * tenant+min/max-timestamp filter — this function is the *file body*
 * pass, not the file selection pass.
 */
export async function searchParquetFiles(
  filePaths: string[],
  q: ColdQuery,
  opts: { concurrency?: number } = {},
): Promise<ColdRow[]> {
  const limit = q.limit ?? DEFAULT_LIMIT;
  // BROTLI decode is CPU-bound; benched at 4 vs 8 vs 16 workers and 4
  // ties for fastest while leaving cores for the rest of the server.
  const concurrency = Math.max(1, opts.concurrency ?? 4);
  const results: ColdRow[] = [];

  let nextIdx = 0;
  let stopped = false;
  async function worker() {
    while (!stopped) {
      const i = nextIdx++;
      if (i >= filePaths.length) return;
      const fp = filePaths[i];
      try {
        const remaining = limit - results.length;
        if (remaining <= 0) { stopped = true; return; }
        const rows = await readParquetFile(fp, { ...q, limit: remaining });
        // Push under a synchronous append — JS single-threaded so safe.
        for (const r of rows) {
          if (results.length >= limit) { stopped = true; return; }
          results.push(r);
        }
      } catch (err: any) {
        rlog.warn(`worker failed on ${fp}: ${err?.message ?? String(err)}`);
      }
    }
  }
  const workers = Array.from(
    { length: Math.min(concurrency, filePaths.length) },
    () => worker(),
  );
  await Promise.all(workers);
  return results;
}

/**
 * Resolve a logical object key against a bucket to an on-disk path.
 *
 * Currently only the local backend is wired through here — S3/GCS reads
 * route through `logStorageService` which does its own download. We
 * leave that path alone and just handle the local case Phase 1 writes
 * for now.
 */
export async function resolveLocalParquetPath(
  bucketBasePath: string | null | undefined,
  objectKey: string,
  fallbackColdDir: string,
): Promise<string | null> {
  const base = path.resolve(bucketBasePath || fallbackColdDir);
  const full = path.resolve(base, objectKey);
  // Path-traversal guard — objectKey must stay under base.
  if (!full.startsWith(base + path.sep) && full !== base) {
    rlog.warn(`refusing to read out-of-base path: ${full}`);
    return null;
  }
  try {
    await fs.access(full);
    return full;
  } catch {
    return null;
  }
}
