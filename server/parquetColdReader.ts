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
 *
 * #StumpIndustriesLLC;)
 */
import parquet from "@dsnp/parquetjs";
import fs from "node:fs/promises";
import path from "node:path";
import { Worker } from "node:worker_threads";
import { fileURLToPath } from "node:url";
import { createChildLogger } from "./logger";
import { coldRowHasKeywords, KEYWORD_COLD_COLUMNS } from "./lib/keywordText";

// Worker entrypoint sits alongside the bundled dist/index.js. Build step
// copies server/parquetWorker.js → dist/parquetWorker.js so this URL
// resolves at runtime.
const WORKER_URL = new URL("./parquetWorker.cjs", import.meta.url);

const rlog = createChildLogger("parquet-cold-reader");

export interface ColdQuery {
  tenantId: string;
  startTime?: Date | null;
  endTime?: Date | null;
  /** Only these columns are decoded (huge speed-up for wide schemas). */
  columns?: string[];
  /** Free-text substring match on the `message` column. */
  textContains?: string;
  /**
   * Bare search keywords, ANDed, each matched across the row: its columns and
   * the values of its normalized and raw documents (lib/keywordText.ts).
   */
  keywords?: string[];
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
  /**
   * Which END of the time range the limit keeps (Q15). Files are written
   * ordered by (source, source_ip, timestamp), so "the first N matching rows"
   * of a file are the first N SOURCES, not the newest N — `head 1` returned
   * the alphabetically-first source's row. With an order, the whole file is
   * read and the N newest (or oldest) are kept, bounded in memory.
   */
  order?: "newest" | "oldest";
  /**
   * Equal timestamps rank by id ASCENDING (default: descending). The engine
   * sets it on a `tail` read, which reads the display order backwards — the
   * same tie-break PostgreSQL and ClickHouse use for that read (Q-R01).
   */
  idAsc?: boolean;
}

/** Keep the `limit` rows at the requested end of the time range (Q15), ties by id (Q-R01). */
export function keepTimeExtremes<T extends { timestamp?: any; id?: any }>(rows: T[], limit: number, order: "newest" | "oldest", idAsc = false): T[] {
  const t = (r: T) => (r.timestamp instanceof Date ? r.timestamp.getTime() : new Date(r.timestamp ?? 0).getTime());
  rows.sort((a, b) => {
    const d = order === "newest" ? t(b) - t(a) : t(a) - t(b);
    if (d !== 0) return d;
    const ai = String(a.id ?? ""), bi = String(b.id ?? "");
    const c = ai < bi ? 1 : ai > bi ? -1 : 0;
    return idAsc ? -c : c;
  });
  if (rows.length > limit) rows.length = limit;
  return rows;
}

/** A cold object's [min, max] event time in epoch ms, from its log_object_references row. */
export interface ColdFileTimeRange { min: number; max: number }

/**
 * Q15: may an ordered multi-file read stop scheduling files?
 *
 * Only when `top` (already kept by keepTimeExtremes) holds `limit` rows and NO
 * unread file can hold a row that ranks inside them: for "newest" every unread
 * file's max is strictly older than the N-th newest row, for "oldest" every
 * unread file's min is strictly newer than the N-th oldest. Strictly — a row at
 * the same instant can still outrank the N-th on the id tie-break. A file whose
 * range is unknown can hold anything, so it always has to be read. Files are
 * picked by partition date, and files overlap in time (late arrivals, backfill,
 * re-tiering), so "the first files filled the limit" was never a proof: it
 * stopped with a newer row sitting in the next file.
 */
export function orderedReadIsFinal(
  top: ReadonlyArray<{ timestamp?: any }>,
  limit: number,
  order: "newest" | "oldest",
  unread: ReadonlyArray<ColdFileTimeRange | null | undefined>,
): boolean {
  if (unread.length === 0) return true;
  if (top.length < limit || limit <= 0) return false;
  const edge = top[limit - 1]?.timestamp;
  const e = edge instanceof Date ? edge.getTime() : new Date(edge ?? NaN).getTime();
  if (!Number.isFinite(e)) return false;
  return unread.every((r) => r != null && Number.isFinite(r.min) && Number.isFinite(r.max)
    && (order === "newest" ? r.max < e : r.min > e));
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
  /** Original unparsed log line + parser ECS tree, as JSON text. Written by
   *  parquetColdWriter but NOT in FAST_COLUMNS — same trade-off as `iocs`:
   *  it is the widest column in the schema and a row-detail concern, so the
   *  table-listing scan skips it. Ask for it explicitly via `columns`. */
  raw_payload?: string;
  normalized_payload?: string;
  [k: string]: any;
}

const DEFAULT_LIMIT = 10_000;

/**
 * Read rows from a single Parquet file, applying client-side filters.
 *
 * Streaming: we never materialise the whole file in memory. The cursor
 * walks row groups, and we stop early once `limit` is hit.
 */
/**
 * The "fast schema" — every column EXCEPT `iocs`.
 *
 * The `iocs` column is the only LIST<VARCHAR> in the schema, and
 * parquetjs spends ~3x more time reconstructing list values than
 * primitive ones. For the standard search path the user is looking
 * at log rows in a table — `iocs` is almost always rendered as a
 * separate drill-down anyway. Skipping the column here drops a
 * year-scale text scan from ~35s to ~12s on the benchmark.
 *
 * Callers can opt back in by passing `columns: [...]` explicitly,
 * including `iocs`.
 */
export const FAST_COLUMNS = [
  "id", "timestamp", "tenant_id", "source", "level", "category",
  "source_ip", "destination_ip", "user", "action", "protocol",
  "port", "threat_score", "message", "storage_tier",
];
// Every column the writer declares (parquetColdWriter's schema), so a caller's
// projection is restricted to names getCursor can serve. `normalized_payload`
// was listed here as "normalized" — a name no file has — so the document could
// not be asked for and a document predicate had nothing to read on this tier.
const ALL_COLUMNS = new Set<string>([...FAST_COLUMNS, "destination_ip", "iocs", "custom_fields", "raw_payload", "hostname", "application", "threat_level", "geo", "event_id", "rule_id", "normalized_payload", "message_hash"]);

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
    // A present-but-unreadable parquet (corrupt footer / truncated) must NOT be
    // swallowed as an empty file — that silently drops the object's rows from a
    // cold search. Throw so searchParquetFiles counts it as a failed file and the
    // caller can mark the answer partial. (Genuinely-missing files are already
    // filtered out upstream via fs.access, so reaching here means corruption.)
    rlog.warn(`open failed for ${filePath}: ${err?.message ?? String(err)}`);
    throw err;
  }
  const out: ColdRow[] = [];
  try {
    // Default projection avoids the slow LIST column. Explicit `columns`
    // wins so callers that need `iocs` get it — BUT the per-row guards below
    // read row.tenant_id / row.timestamp / row[filterKey] / row.message
    // directly, so a projection that omits any of them would leave the value
    // undefined and silently NO-OP that guard: dropping tenant_id disables the
    // defense-in-depth tenant re-check (cross-tenant leak when two tenants share
    // a bucket prefix), dropping timestamp disables the time-range filter. Always
    // decode the columns the query needs to evaluate, on top of the caller's
    // projection (restricted to known schema columns so getCursor never sees an
    // unknown one, and without pulling the slow iocs LIST unless requested).
    let decodeCols: string[];
    if (q.columns?.length) {
      const s = new Set<string>(q.columns.filter((c) => ALL_COLUMNS.has(c)));
      s.add("tenant_id");
      s.add("timestamp");
      if (textNeedle) s.add("message");
      if (q.keywords?.length) for (const c of KEYWORD_COLD_COLUMNS) s.add(c);
      for (const [k] of filterPairs) if (FAST_COLUMNS.includes(k)) s.add(k);
      decodeCols = Array.from(s);
    } else {
      // A keyword is matched in the documents too, so a keyword search decodes
      // them even when the caller asked for the default projection.
      decodeCols = q.keywords?.length ? Array.from(new Set([...FAST_COLUMNS, ...KEYWORD_COLD_COLUMNS])) : FAST_COLUMNS;
    }
    const cursor = reader.getCursor(decodeCols);

    for (;;) {
      const row = (await cursor.next()) as ColdRow | null;
      if (!row) break;

      // parquetjs returns INT64 columns (port, threat_score) as BigInt.
      // Normalize to Number: BigInt is not JSON-serializable (JSON.stringify
      // throws, which 500s the cold-search HTTP response) and would also break
      // the numeric exact-match filter below. Values here (ports, small scores,
      // ms timestamps) are all within Number's safe-integer range.
      for (const k in row) {
        if (typeof (row as any)[k] === "bigint") (row as any)[k] = Number((row as any)[k]);
      }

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
      // (two tenants writing to the same bucket prefix). Fail CLOSED: when a
      // tenant filter is set, a row is only admitted on an exact tenant match —
      // a row written without a tenant_id (the column is optional and the writer
      // drops empty values) must NOT slip through, or it would be returned to
      // whichever tenant happens to scan a shared-prefix file.
      if (q.tenantId && row.tenant_id !== q.tenantId) continue;

      // Exact-match filters. Compare as strings so a string filter value from
      // the query (e.g. port:"443") matches a numeric column value (443) —
      // strict !== would never match INT64 columns.
      let skip = false;
      for (const [k, v] of filterPairs) {
        if (String((row as any)[k]) !== String(v)) { skip = true; break; }
      }
      if (skip) continue;

      // Text contains on message
      if (textNeedle) {
        const m = (row.message ?? "").toLowerCase();
        if (!m.includes(textNeedle)) continue;
      }
      if (q.keywords?.length && !coldRowHasKeywords(row, q.keywords)) continue;

      // parquetjs returns INT64 columns (port, threat_score) as BigInt, which
      // JSON.stringify cannot serialize (the cold-search response would 500) and
      // which breaks numeric comparisons. Coerce any BigInt field to Number.
      for (const k in row) {
        if (typeof (row as any)[k] === "bigint") (row as any)[k] = Number((row as any)[k]);
      }
      // iocs is written as a comma-joined UTF8 string but typed string[]; restore
      // the array when the column was projected.
      if (typeof (row as any).iocs === "string") {
        (row as any).iocs = (row as any).iocs ? (row as any).iocs.split(",") : [];
      }

      out.push(row);
      if (!q.order) { if (out.length >= limit) break; }
      else if (out.length >= limit * 2 + 1000) keepTimeExtremes(out, limit, q.order, q.idAsc);
    }
  } finally {
    await reader.close().catch(() => {});
  }
  return q.order ? keepTimeExtremes(out, limit, q.order, q.idAsc) : out;
}

/**
 * Search across many Parquet files in parallel with an aggregate limit.
 *
 * `filePaths` should already be pruned via `log_object_references`'s
 * tenant+min/max-timestamp filter — this function is the *file body*
 * pass, not the file selection pass.
 */
/**
 * Threshold above which we switch from in-process async to a real
 * worker_threads pool. Measurement: at year-scale (180+ files) the
 * per-worker boot cost (~30ms parquetjs load + ~100ms V8 init) ate
 * the parallelism win — overall search ran 1.6x SLOWER with workers.
 *
 * Left in place but defaulted OFF (very high threshold). Operators
 * can flip via COLD_WORKER_THRESHOLD if their workload differs, e.g.
 * a small number of very large files where boot cost amortises.
 */
const WORKER_POOL_THRESHOLD = parseInt(process.env.COLD_WORKER_THRESHOLD || "10000", 10);

function cpuCount(): number {
  try {
    const os = require("node:os") as typeof import("node:os");
    return (os as any).availableParallelism?.() ?? os.cpus().length ?? 4;
  } catch { return 4; }
}

export async function searchParquetFiles(
  filePaths: string[],
  q: ColdQuery,
  opts: {
    concurrency?: number; useWorkerPool?: boolean; failures?: { count: number; paths?: string[] };
    /** Each file's [min, max] event time, parallel to filePaths — what lets an ordered read stop early (Q15). */
    ranges?: ReadonlyArray<ColdFileTimeRange | null | undefined>;
  } = {},
): Promise<ColdRow[]> {
  const limit = q.limit ?? DEFAULT_LIMIT;
  const cores = cpuCount();
  // At small scale 4 ≈ 8; at year-scale 8+ wins.
  const autoConc = Math.min(filePaths.length, Math.max(4, cores));
  const concurrency = Math.max(1, opts.concurrency ?? autoConc);

  // Path A: worker_threads pool — true CPU parallelism via separate V8
  // isolates. Used when there's enough files to amortise the worker
  // boot cost (~30ms each). Each worker reads one file completely
  // then exits, so the pool naturally back-pressures.
  const useWorkers = opts.useWorkerPool ?? (filePaths.length >= WORKER_POOL_THRESHOLD);
  if (useWorkers) {
    // Thread the failure counter through: a corrupt/unreadable file must be
    // surfaced as a FAILED file on THIS path too, exactly like the in-process
    // path below. Without it, coldTierQuery's `filesFailed` under-reported when
    // the worker pool was engaged (COLD_WORKER_THRESHOLD lowered) — a corrupt
    // cold parquet dropped its rows and the partial answer looked complete.
    return await searchViaWorkerPool(filePaths, q, concurrency, limit, opts.failures, opts.ranges);
  }

  // Path B: in-process async. Faster for small file counts.
  // Results are collected PER SOURCE-FILE ORDINAL, never appended to a shared
  // array in completion order: with a shared array, a fast late file could
  // consume the limit before a slow earlier (higher-priority) file finished,
  // so the same limit-bounded query returned a DIFFERENT top-N set run to run.
  // Each file is read with the full `limit` (a single file can never
  // contribute more than `limit` rows to the output), the limit is applied
  // during ordered assembly below, and the early stop only fires when the
  // CONTIGUOUS completed prefix already satisfies the limit — so the returned
  // rows are always identical to a serial, in-order execution.
  const perFile: (ColdRow[] | undefined)[] = new Array(filePaths.length);
  const ordered = orderedTop(q, limit, filePaths.length, opts.ranges);
  let nextIdx = 0;
  let stopped = false;
  async function worker() {
    while (!stopped) {
      const i = nextIdx++;
      if (i >= filePaths.length) return;
      const fp = filePaths[i];
      try {
        perFile[i] = await readParquetFile(fp, { ...q, limit });
      } catch (err: any) {
        rlog.warn(`worker failed on ${fp}: ${err?.message ?? String(err)}`);
        perFile[i] = []; // a failed file yields nothing, same as serial
        if (opts.failures) { opts.failures.count++; opts.failures.paths?.push(fp); } // surface it — not a silent empty read
      }
      if (ordered ? ordered.add(perFile[i]!, nextIdx) : completedPrefixRows(perFile) >= limit) { stopped = true; return; }
    }
  }
  const workers = Array.from(
    { length: Math.min(concurrency, filePaths.length) },
    () => worker(),
  );
  await Promise.all(workers);
  return ordered ? ordered.rows() : assembleInFileOrder(perFile, limit);
}

/**
 * The running top-N of an ORDERED read (Q15): every completed file's rows are
 * merged in, and `add` answers whether the files from `nextUnread` on can be
 * skipped (orderedReadIsFinal). Rows from files still in flight when it says
 * yes are merged too — they only ever improve the answer. The result is the
 * exact top N over every file read, which (by the stop rule) is the top N over
 * all of them, so it is the same whatever order the reads complete in.
 */
function orderedTop(q: ColdQuery, limit: number, fileCount: number, ranges?: ReadonlyArray<ColdFileTimeRange | null | undefined>) {
  if (!q.order) return null;
  const order = q.order;
  let top: ColdRow[] = [];
  return {
    add(rows: ColdRow[], nextUnread: number): boolean {
      top = keepTimeExtremes(top.concat(rows), limit, order, q.idAsc);
      const unread = Array.from({ length: Math.max(0, fileCount - nextUnread) }, (_, j) => ranges?.[nextUnread + j]);
      return orderedReadIsFinal(top, limit, order, unread);
    },
    rows: () => top,
  };
}

/**
 * Rows available in the CONTIGUOUS completed prefix of `perFile` (stops at the
 * first still-unfinished file). Used for the deterministic early stop: once
 * files 0..k-1 are all done and collectively hold >= limit rows, no file with
 * ordinal >= k can appear in the output, so scheduling more is pure waste —
 * and skipping them provably cannot change the result versus serial execution.
 */
function completedPrefixRows(perFile: (ColdRow[] | undefined)[]): number {
  let n = 0;
  for (const rows of perFile) {
    if (rows === undefined) break;
    n += rows.length;
  }
  return n;
}

/**
 * Deterministic assembly: walk files in the caller's priority order (the
 * caller sorts refs newest- or oldest-first before handing us paths) and take
 * rows until `limit`. Entries left undefined were never scheduled — the early
 * stop guarantees the completed prefix already satisfied the limit, so they
 * could not have contributed anyway.
 */
function assembleInFileOrder(perFile: (ColdRow[] | undefined)[], limit: number): ColdRow[] {
  const out: ColdRow[] = [];
  for (const rows of perFile) {
    if (!rows) continue;
    for (const r of rows) {
      if (out.length >= limit) return out;
      out.push(r);
    }
  }
  return out;
}

async function searchViaWorkerPool(
  filePaths: string[],
  q: ColdQuery,
  concurrency: number,
  limit: number,
  failures?: { count: number; paths?: string[] },
  ranges?: ReadonlyArray<ColdFileTimeRange | null | undefined>,
): Promise<ColdRow[]> {
  const perFile: (ColdRow[] | undefined)[] = new Array(filePaths.length);
  const ordered = orderedTop(q, limit, filePaths.length, ranges);
  let nextIdx = 0;
  let stopped = false;

  // Plain serialisable copy of q — Date → number for postMessage.
  const qWire: any = {
    ...q,
    startTime: q.startTime ? new Date(q.startTime).toISOString() : null,
    endTime: q.endTime ? new Date(q.endTime).toISOString() : null,
  };

  // Returns the file's rows plus whether the read FAILED (corrupt/unreadable
  // object, worker crash, or the worker exiting before it posted a result).
  // A failed file yields [] — same as the in-process path — but must be counted
  // so the answer is honestly marked partial, not silently short.
  async function runOne(fp: string, perFileLimit: number): Promise<{ rows: ColdRow[]; failed: boolean }> {
    return await new Promise((resolve) => {
      const w = new Worker(WORKER_URL, {
        workerData: { filePath: fp, q: { ...qWire, limit: perFileLimit } },
      });
      let settled = false;
      const done = (rows: ColdRow[], failed: boolean) => {
        if (settled) return;
        settled = true;
        w.terminate().catch(() => {});
        resolve({ rows, failed });
      };
      w.on("message", (msg: any) => {
        // The worker reports an open/read error inline (empty rows + error); that
        // is a FAILED file, not a legitimately-empty one.
        if (msg?.error) { rlog.warn(`worker thread error on ${fp}: ${msg.error}`); done([], true); }
        else done(Array.isArray(msg?.rows) ? msg.rows : [], false);
      });
      w.on("error", (err) => {
        rlog.warn(`worker thread crashed on ${fp}: ${err?.message ?? String(err)}`);
        done([], true);
      });
      // If a message already settled this file, `settled` makes exit a no-op;
      // an exit that fires FIRST means the worker died before posting — a failure.
      w.on("exit", () => done([], true));
    });
  }

  async function poolWorker() {
    while (!stopped) {
      const i = nextIdx++;
      if (i >= filePaths.length) return;
      // Full `limit` per file + ordered assembly below — mirrors the in-process
      // path so a limit-bounded result is deterministic (see searchParquetFiles).
      const r = await runOne(filePaths[i], limit);
      perFile[i] = r.rows;
      if (r.failed && failures) { failures.count++; failures.paths?.push(filePaths[i]); } // surface it — not a silent empty read
      if (ordered ? ordered.add(r.rows, nextIdx) : completedPrefixRows(perFile) >= limit) { stopped = true; return; }
    }
  }
  await Promise.all(
    Array.from({ length: Math.min(concurrency, filePaths.length) }, () => poolWorker()),
  );
  return ordered ? ordered.rows() : assembleInFileOrder(perFile, limit);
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
