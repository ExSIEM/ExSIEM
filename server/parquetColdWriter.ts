/**
 * Parquet cold-tier writer — LogsDB-style log compression.
 *
 * The cold-tier transition (server/storageTieringEngine.ts) historically
 * exports warm logs as gzip-compressed NDJSON. That's row-oriented and
 * can't exploit the fact that SIEM logs are dominated by low-cardinality
 * repeating fields (level, category, source, action, protocol).
 *
 * This module writes the same warm logs as Parquet — columnar, dictionary-
 * encoded, page-compressed per column. On a representative 100k-row
 * security_logs sample with realistic cardinality the file is ~4.6x
 * smaller than gzip NDJSON, which directly maps to a 4-5x reduction in
 * object-storage cost for cold retention.
 *
 * The writer is invoked when a tenant's cold bucket has
 * `storageFormat = 'parquet'`. Other bucket formats keep the existing
 * NDJSON path unchanged (opt-in migration, no flag day).
 *
 * Pre-sort: rows are sorted by (source, source_ip, timestamp) before
 * being handed to parquetjs. Runs of identical low-cardinality values
 * then cluster in the same Parquet pages → dictionary + run-length
 * encoding squeeze them harder.
 *
 * #StumpIndustriesLLC;)
 */
import { ParquetSchema, ParquetWriter } from "@dsnp/parquetjs";
import * as fs from "node:fs";
import * as path from "node:path";
import { Writable } from "node:stream";
import { createChildLogger } from "./logger";
import { buildBloom } from "./messageBloom";

const log = createChildLogger("parquet-cold-writer");

/**
 * A Writable that sinks parquet bytes to a file descriptor but NEVER lets an
 * underlying write/close error reach its caller as a callback error.
 *
 * Why this exists: @dsnp/parquetjs issues several writes it does NOT await —
 * `ParquetWriter`'s constructor calls `writeHeader()` fire-and-forget, and
 * `writeBloomFilters()`/`writeIndex()` call `writeSection()` without awaiting.
 * Each of those is an `oswrite` promise (`stream.write(buf, cb)`), so when the
 * disk is full (ENOSPC), the pipe is broken (EPIPE), or a quota trips (EDQUOT)
 * and the write callback receives an error, the un-awaited promise REJECTS with
 * no handler. That unhandled rejection escapes `writeParquet`'s own try/catch
 * and, via the process-level handler, crashes the tiering worker — even though
 * the caller (storageTieringEngine) wraps the call in a per-tenant try/catch and
 * relies on a *catchable throw* to skip deleting the warm source rows.
 *
 * The stream therefore ALWAYS calls parquetjs's write/end callbacks with success
 * (so no internal promise can reject), records the FIRST real error in
 * `capturedError`, and no-ops every write once it has errored. `writeParquet`
 * reads `capturedError` after `writer.close()` and throws it — turning a
 * process-killing unhandled rejection into an ordinary, catchable failure whose
 * on-disk file is discarded and whose source rows survive for the next cycle.
 */
class CapturingFileSink extends Writable {
  capturedError: Error | null = null;
  private fd: number | null;
  constructor(fd: number) {
    super();
    this.fd = fd;
  }
  _write(chunk: Buffer, _enc: BufferEncoding, cb: (err?: Error | null) => void): void {
    if (this.fd === null || this.capturedError) { cb(); return; } // swallow after first error
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    fs.write(this.fd, buf, 0, buf.length, null, (err) => {
      if (err && !this.capturedError) this.capturedError = err;
      cb(); // ALWAYS succeed — never surface the error to parquetjs's un-awaited promise
    });
  }
  _final(cb: (err?: Error | null) => void): void {
    const fd = this.fd;
    this.fd = null;
    if (fd === null) { cb(); return; }
    fs.close(fd, (err) => {
      if (err && !this.capturedError) this.capturedError = err;
      cb();
    });
  }
}

/** Open `outputPath` for writing and wrap it in a CapturingFileSink. */
async function openCapturingSink(outputPath: string): Promise<CapturingFileSink> {
  const fd: number = await new Promise((resolve, reject) => {
    fs.open(outputPath, "w", 0o600, (err, f) => (err ? reject(err) : resolve(f)));
  });
  return new CapturingFileSink(fd);
}

export type ParquetCompression = "GZIP" | "BROTLI" | "SNAPPY" | "UNCOMPRESSED";

export interface ParquetWriteResult {
  /** Path on local disk where the .parquet file was written. The
   *  storage-tiering engine then uploads / moves it as needed. */
  path: string;
  /** Number of rows actually written. */
  rowCount: number;
  /** Size of the serialised JSON we *would* have written (before any
   *  compression) — used to compute the per-bucket compression ratio
   *  shown in the UI. */
  uncompressedBytes: number;
  /** Size of the resulting Parquet file on disk. */
  compressedBytes: number;
  /** Codec that was actually used. */
  compression: ParquetCompression;
  /**
   * Per-column distinct-value set for the low-cardinality columns we
   * stat. The reader uses these to skip whole files when a SIEM filter
   * value can't appear (file pruning in SQL via JSONB containment).
   * Only emitted for columns whose cardinality stayed within
   * STATS_MAX_CARDINALITY — high-card columns aren't useful for set
   * pruning and would balloon the sidecar.
   */
  columnStats: ColumnStats;
}

export type ColumnStats = Partial<Record<
  "source" | "level" | "category" | "action" | "protocol",
  string[]
>>;

/**
 * If a column has more distinct values than this in the batch, we drop
 * its stats — the set wouldn't prune anything in practice and would
 * just bloat the sidecar / the JSONB column. SIEM low-card fields like
 * level, source, action almost always stay well under this; it acts as
 * a safety belt for noisy partitions.
 */
const STATS_MAX_CARDINALITY = 64;

// One schema for the whole writer — matches the columns the cold tier
// historically dumped. New columns can be appended (Parquet is forward-
// compatible). Removing a column requires a back-fill or a schema bump.
function buildSchema(compression: ParquetCompression) {
  const c = compression;
  return new ParquetSchema({
    id:               { type: "UTF8",             optional: true, compression: c },
    timestamp:        { type: "TIMESTAMP_MILLIS", optional: true, compression: c },
    tenant_id:        { type: "UTF8",             optional: true, compression: c },
    source:           { type: "UTF8",             optional: true, compression: c },
    level:            { type: "UTF8",             optional: true, compression: c },
    category:         { type: "UTF8",             optional: true, compression: c },
    source_ip:        { type: "UTF8",             optional: true, compression: c },
    destination_ip:   { type: "UTF8",             optional: true, compression: c },
    user:             { type: "UTF8",             optional: true, compression: c },
    action:           { type: "UTF8",             optional: true, compression: c },
    protocol:         { type: "UTF8",             optional: true, compression: c },
    port:             { type: "INT64",            optional: true, compression: c },
    threat_score:     { type: "INT64",            optional: true, compression: c },
    message:          { type: "UTF8",             optional: true, compression: c },
    // Optional enrichment fields
    iocs:             { type: "UTF8",             optional: true, compression: c },
    storage_tier:     { type: "UTF8",             optional: true, compression: c },
    // Original unparsed line + parser ECS tree, stored as JSON text. Appending
    // columns is forward-compatible (readers of older files just see them
    // absent), and these two are what make a cold-tier hit an actual piece of
    // evidence rather than the parser's summary of one. Both are highly
    // repetitive within a batch, so the dictionary/RLE encoding this writer
    // pre-sorts for absorbs them cheaply.
    raw_payload:        { type: "UTF8",           optional: true, compression: c },
    normalized_payload: { type: "UTF8",           optional: true, compression: c },
  });
}

// Coerce a row from the warm-tier select into the column types Parquet
// expects. Anything that's null/undefined is dropped (parquetjs's optional
// fields can't take undefined directly).
function coerceRow(r: any): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  const put = (k: string, v: unknown) => { if (v !== null && v !== undefined && v !== "") out[k] = v; };
  put("id", r.id ? String(r.id) : undefined);
  if (r.timestamp) {
    const d = r.timestamp instanceof Date ? r.timestamp : new Date(r.timestamp);
    if (!Number.isNaN(d.getTime())) out.timestamp = d;
  }
  put("tenant_id", r.tenantId ?? r.tenant_id);
  put("source",    r.source);
  put("level",     r.level);
  put("category",  r.category);
  put("source_ip", r.sourceIp      ?? r.source_ip);
  put("destination_ip", r.destinationIp ?? r.destination_ip);
  put("user",      r.user);
  put("action",    r.action);
  put("protocol",  r.protocol);
  if (r.port != null)         { const n = Number(r.port);          if (Number.isFinite(n)) out.port         = Math.floor(n); }
  if (r.threatScore != null || r.threat_score != null) {
    const n = Number(r.threatScore ?? r.threat_score);
    if (Number.isFinite(n))   { out.threat_score = Math.floor(n); }
  }
  put("message",   r.message);
  // Serialise the IOC array as a single string column. Splitting it into
  // a Parquet LIST<UTF8> would be cleaner but adds non-trivial schema
  // complexity for a column that's almost always empty in real corpora.
  if (Array.isArray(r.iocs) && r.iocs.length > 0) out.iocs = r.iocs.join(",");
  put("storage_tier", r.storageTier ?? r.storage_tier);
  // jsonb arrives as an object from pg and as a string from a re-read file;
  // normalise to text either way so the column round-trips identically.
  const asJsonText = (v: unknown): string | undefined => {
    if (v == null) return undefined;
    if (typeof v === "string") return v;
    try { return JSON.stringify(v); } catch { return undefined; }
  };
  put("raw_payload",        asJsonText(r.rawPayload        ?? r.raw_payload));
  put("normalized_payload", asJsonText(r.normalizedPayload ?? r.normalized_payload));
  return out;
}

/**
 * Sort + write a batch of warm-tier rows as a single Parquet file.
 *
 * Pre-sorting by (source, source_ip, timestamp) lets Parquet's
 * page-level dictionary + RLE encoding cluster identical values into
 * the same pages, which is where most of the compression win comes
 * from on SIEM-shaped data.
 */
export async function writeParquet(
  rows: any[],
  opts: {
    outputPath: string;
    compression?: ParquetCompression;
    rowGroupSize?: number;
  },
): Promise<ParquetWriteResult> {
  const compression = opts.compression ?? "BROTLI";
  const rowGroupSize = opts.rowGroupSize ?? 128_000;

  // Pre-sort a COPY: source → source_ip → timestamp. Clusters low-cardinality
  // values into the same Parquet pages so dictionary encoding wins. Sorting the
  // caller's array in place is a side effect the tiering engine can't see — it
  // passes its timestamp-ordered warmLogs and, after this call, reads
  // warmLogs[0]/[last] as the min/max timestamps for log_object_references. A
  // source-sort would make those the source-extreme rows (often an inverted
  // [min,max]), which cold-tier query pruning and the retention purge then trust,
  // silently skipping files that actually contain matching data.
  rows = rows.slice();
  rows.sort((a: any, b: any) => {
    const sa = String(a.source ?? "");
    const sb = String(b.source ?? "");
    if (sa !== sb) return sa < sb ? -1 : 1;
    const ia = String(a.sourceIp ?? a.source_ip ?? "");
    const ib = String(b.sourceIp ?? b.source_ip ?? "");
    if (ia !== ib) return ia < ib ? -1 : 1;
    const ta = a.timestamp instanceof Date ? a.timestamp.getTime() : new Date(a.timestamp ?? 0).getTime();
    const tb = b.timestamp instanceof Date ? b.timestamp.getTime() : new Date(b.timestamp ?? 0).getTime();
    return ta - tb;
  });

  // Approximate "what would NDJSON have been" for compression-ratio
  // telemetry, and accumulate distinct-value sets for the SIEM low-card
  // columns so the reader can skip whole files in SQL. Single pass over
  // the rows we already have in memory.
  let uncompressedBytes = 0;
  const statSets: Record<string, Set<string>> = {
    source: new Set(), level: new Set(), category: new Set(),
    action: new Set(), protocol: new Set(),
  };
  const statKeysCamel: Record<string, string> = {
    source: "source", level: "level", category: "category",
    action: "action", protocol: "protocol",
  };
  const droppedHighCard = new Set<string>();
  // Bloom filter over the message column — 4-gram tokenisation so the
  // reader can probe any ≥4-char substring search and skip files that
  // cannot contain a match. Built in the same loop to share the L1
  // cache with the JSON.stringify pass.
  const bloomMessages: string[] = [];
  for (const r of rows) {
    uncompressedBytes += JSON.stringify(r).length + 1; // +1 for the newline
    const m = (r as any).message;
    if (typeof m === "string" && m.length > 0) bloomMessages.push(m);
    for (const k of Object.keys(statKeysCamel)) {
      if (droppedHighCard.has(k)) continue;
      const v = (r as any)[k] ?? (r as any)[statKeysCamel[k]];
      if (v === null || v === undefined || v === "") continue;
      const s = statSets[k];
      s.add(String(v));
      if (s.size > STATS_MAX_CARDINALITY) {
        // High-card column — drop its stats, it won't prune anything.
        droppedHighCard.add(k);
        statSets[k] = new Set();
      }
    }
  }
  const columnStats: ColumnStats = {};
  for (const k of Object.keys(statSets)) {
    if (!droppedHighCard.has(k) && statSets[k].size > 0) {
      (columnStats as any)[k] = Array.from(statSets[k]).sort();
    }
  }
  // Build the message bloom and attach to column_stats so we can reuse
  // the same JSONB column + GIN-indexed row. Base64 keeps it text-safe
  // for JSON serialisation. ~16 KB per file is a fixed cost.
  const { base64: msgBloomB64 } = buildBloom(bloomMessages);
  (columnStats as any)._msg_bloom = msgBloomB64;

  // Make sure the destination directory exists. The bucket-driven path
  // can be deep (e.g. /var/lib/exsiem-cold/<bucket>/<tenant>/2026/05/29/).
  await fs.promises.mkdir(path.dirname(opts.outputPath), { recursive: true });

  const schema = buildSchema(compression);
  // Write through a CapturingFileSink instead of ParquetWriter.openFile so a
  // disk-full/broken-pipe write error can't escape as an unhandled rejection
  // (see CapturingFileSink) — the tiering engine depends on this call THROWING,
  // not crashing the worker, so it keeps the warm source rows on failure.
  const sink = await openCapturingSink(opts.outputPath);
  const writer = await ParquetWriter.openStream(schema, sink as any, { rowGroupSize });
  let written = 0;
  try {
    for (const r of rows) {
      const coerced = coerceRow(r);
      if (Object.keys(coerced).length === 0) continue;
      await writer.appendRow(coerced);
      written++;
    }
  } finally {
    await writer.close();
  }

  // The sink swallowed any write/close error to keep parquetjs's un-awaited
  // internal writes from rejecting unhandled; surface it now as a catchable
  // throw. A non-null capturedError means the on-disk file is incomplete, so we
  // must NOT return a success result the caller would trust (and then delete the
  // source rows for).
  if (sink.capturedError) throw sink.capturedError;

  const compressedBytes = (await fs.promises.stat(opts.outputPath)).size;

  log.info(
    `Parquet cold write: ${written} rows  uncompressed=${uncompressedBytes}B  compressed=${compressedBytes}B  ratio=${(uncompressedBytes / compressedBytes).toFixed(1)}x  codec=${compression}`,
  );

  return {
    path: opts.outputPath,
    rowCount: written,
    uncompressedBytes,
    compressedBytes,
    compression,
    columnStats,
  };
}
