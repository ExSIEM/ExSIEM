/**
 * The persistent local copy of the NVD data the installed-software matcher reads.
 *
 * server/nvdFeed.ts matches Windows and macOS software to CVEs through a curated
 * CPE map, reading every CVE NVD holds for one product. Its only cache was an
 * in-memory map: every restart emptied it, so a first scan of a large estate
 * re-read NVD at 5 requests per 30 seconds, and when NVD was unreachable — or
 * EXSIEM_OFFLINE=true — the scanner had nothing and software findings were skipped.
 *
 * This module is the table behind that map: one row per product in the curated
 * map (`vendor:product`), holding the merged NVD 2.0 document and when it was
 * read. It is deliberately NOT a mirror of NVD. The matcher never looks up
 * anything outside the map, so nothing outside the map is stored — importNvdProductDocs
 * refuses a product the map does not name, and the refresher only walks the map.
 *
 *   • nvdFeed.ts reads a fresh row before it goes to the network, writes the row
 *     after a successful read, and falls back to an old row — labelled
 *     "stale-store" with the time it was read — when NVD cannot be asked.
 *   • refreshNvdStore() walks the products whose row is older than the TTL, oldest
 *     first, at NVD's published pace, a bounded number per run. startNvdStoreRefresher()
 *     runs it on an interval; the scheduler that owns the interval lives elsewhere.
 *   • importNvdProductDocs() / exportNvdProductDocs() carry the same documents as
 *     JSON files, so an air-gapped manager can be seeded from a machine that can
 *     reach NVD. The file format is documented at NVD_PRODUCT_DOC_FORMAT below.
 *
 * Global, not tenant data: NVD is public and every tenant matches against the same
 * documents, so the table has no tenant_id.
 *
 * The store is a cache and is never allowed to fail a scan: every read and write
 * here swallows its error (logged), and after a database failure the default store
 * stands down for a minute instead of paying a failed round trip per product.
 *
 * nvdFeed.ts and this module import each other. Both only use the other's exports
 * inside functions, never while loading, so the cycle is safe in either import order.
 *
 * #StumpIndustriesLLC;)
 */
import { readFile, readdir, stat, writeFile, rename, mkdir, rm } from "node:fs/promises";
import { join, resolve } from "node:path";
import { sql } from "drizzle-orm";
import { createChildLogger } from "./logger";
import {
  curatedProducts, fetchProductFromNetwork, invalidateProductCache, nvdMatchingEnabled, nvdOffline, productKeyOf,
  NVD_MAX_CVES_PER_PRODUCT, NVD_MAX_PAGES, type CpeProduct, type NvdFetchLike,
} from "./nvdFeed";

const storeLog = createChildLogger("nvd-store");

// ── Settings ─────────────────────────────────────────────────────────────────

const DEFAULT_TTL_HOURS = 24;
const MIN_TTL_HOURS = 1;
const MAX_TTL_HOURS = 720;
const DEFAULT_REFRESH_MAX_PRODUCTS = 40;
const MIN_REFRESH_MAX_PRODUCTS = 1;
const MAX_REFRESH_MAX_PRODUCTS = 200;
/** A row stamped further ahead than this is a clock fault, and is never trusted as fresh. */
const CLOCK_SKEW_MS = 5 * 60 * 1000;
/** After a database failure the default store stands down this long. */
const DB_BACKOFF_MS = 60 * 1000;
/** A run that fails this many products in a row stops: NVD is down or limiting, and the rest would only fail too. */
const MAX_CONSECUTIVE_FAILURES = 3;

function boundedInt(raw: string | undefined, fallback: number, min: number, max: number): number {
  const text = (raw ?? "").trim();
  if (!text) return fallback;
  const n = Number(text);
  if (!Number.isFinite(n)) return fallback;
  return Math.min(max, Math.max(min, Math.floor(n)));
}

/** NVD_STORE_ENABLED (default true): false leaves nvdFeed.ts on its in-memory cache alone. */
export function nvdStoreEnabled(): boolean {
  return process.env.NVD_STORE_ENABLED !== "false";
}
/** NVD_STORE_TTL_HOURS (default 24, bounded 1..720), in milliseconds: how long a persisted row counts as fresh. */
export function nvdStoreTtlMs(): number {
  return boundedInt(process.env.NVD_STORE_TTL_HOURS, DEFAULT_TTL_HOURS, MIN_TTL_HOURS, MAX_TTL_HOURS) * 3_600_000;
}
/** NVD_STORE_REFRESH_MAX_PRODUCTS (default 40, bounded 1..200): the most products one refresh run reads. */
export function nvdStoreRefreshMaxProducts(): number {
  return boundedInt(process.env.NVD_STORE_REFRESH_MAX_PRODUCTS, DEFAULT_REFRESH_MAX_PRODUCTS, MIN_REFRESH_MAX_PRODUCTS, MAX_REFRESH_MAX_PRODUCTS);
}

// ── Types ────────────────────────────────────────────────────────────────────

/** Where data a scan used came from. "stale-store" is a persisted row past its TTL, served because NVD could not be asked. */
export type NvdSource = "network" | "store" | "stale-store";
/** How a persisted row got there. */
export type NvdRowSource = "network" | "import";

/** The merged NVD 2.0 response for one product. */
export interface NvdProductDoc { totalResults: number; vulnerabilities: unknown[] }

/** All times are epoch milliseconds. */
export interface NvdProductRow {
  productKey: string;
  doc: NvdProductDoc;
  /** When the DATA was read from NVD — an import keeps the time its source machine read it. */
  fetchedAt: number;
  cveCount: number;
  pages: number;
  source: NvdRowSource;
}
export type NvdProductMeta = Omit<NvdProductRow, "doc">;

export interface NvdProductStore {
  get(productKey: string): Promise<NvdProductRow | null>;
  /** Insert or replace; a row older than the one already held never replaces it. */
  put(row: NvdProductRow): Promise<void>;
  /** Every row without its document, oldest first. */
  meta(): Promise<NvdProductMeta[]>;
}

/** Is a row read at `fetchedAt` still inside the TTL at `now`? A time ahead of the clock is a fault, not freshness. */
export function isRowFresh(fetchedAt: number, now: number, ttlMs: number): boolean {
  const age = now - fetchedAt;
  return age >= -CLOCK_SKEW_MS && age < ttlMs;
}

const errMsg = (e: unknown): string => (e instanceof Error ? e.message : String(e)).slice(0, 200);

// ── In-memory store (tests, and anything that wants a store with no database) ─

export function createMemoryNvdStore(): NvdProductStore {
  const rows = new Map<string, NvdProductRow>();
  return {
    async get(key) { const r = rows.get(key); return r ? { ...r } : null; },
    async put(row) {
      const held = rows.get(row.productKey);
      if (held && held.fetchedAt > row.fetchedAt) return;
      rows.set(row.productKey, { ...row });
    },
    async meta() {
      return [...rows.values()]
        .map((r) => ({ productKey: r.productKey, fetchedAt: r.fetchedAt, cveCount: r.cveCount, pages: r.pages, source: r.source }))
        .sort((a, b) => a.fetchedAt - b.fetchedAt || a.productKey.localeCompare(b.productKey));
    },
  };
}

// ── Database store ───────────────────────────────────────────────────────────

let schemaReady: Promise<void> | null = null;

/**
 * The same DDL as migrations/0039_nvd_product_cache.sql and shared/schema.ts,
 * with the same column and constraint names, so a worker that restarts onto this
 * code before db:push or the migration has run still has the table, and a later
 * db:push finds nothing to add or drop. Memoised: one DDL round trip per process,
 * under the startup DDL lock like the other boot-created tables.
 */
export function ensureNvdProductCacheSchema(): Promise<void> {
  if (!schemaReady) {
    schemaReady = (async () => {
      const { db, withStartupDdlLock } = await import("./db");
      await withStartupDdlLock(async () => {
        await db.execute(sql`
          CREATE TABLE IF NOT EXISTS nvd_product_cache (
            product_key text PRIMARY KEY,
            doc         jsonb NOT NULL,
            fetched_at  timestamp NOT NULL,
            cve_count   integer NOT NULL,
            pages       integer NOT NULL,
            source      text NOT NULL
          )
        `);
      });
    })().catch((err) => {
      schemaReady = null; // let the next caller retry rather than caching a failure
      throw err;
    });
  }
  return schemaReady;
}

interface DbRow {
  product_key: string;
  doc?: unknown;
  fetched_ms: number | string;
  cve_count: number | string;
  pages: number | string;
  source: string;
}
const rowsOf = (result: unknown): DbRow[] => {
  const r = result as { rows?: DbRow[] } | DbRow[];
  return Array.isArray(r) ? r : (r.rows ?? []);
};

function metaFromDb(r: DbRow): NvdProductMeta {
  return {
    productKey: r.product_key,
    fetchedAt: Number(r.fetched_ms),
    cveCount: Number(r.cve_count),
    pages: Number(r.pages),
    source: r.source === "import" ? "import" : "network",
  };
}

/**
 * The table behind nvdFeed's memory cache. fetched_at is a `timestamp` without a
 * zone, so it is written and read as UTC wall time through to_timestamp() and
 * extract(epoch): a cluster whose nodes disagree about their local zone still
 * agrees about when a row was read.
 */
export function createDbNvdStore(): NvdProductStore {
  return {
    async get(key) {
      const { db } = await import("./db");
      await ensureNvdProductCacheSchema();
      const result = await db.execute(sql`
        SELECT product_key, doc, (extract(epoch FROM fetched_at) * 1000)::float8 AS fetched_ms, cve_count, pages, source
          FROM nvd_product_cache WHERE product_key = ${key}
      `);
      const r = rowsOf(result)[0];
      if (!r) return null;
      const doc = r.doc as NvdProductDoc | null;
      if (!doc || !Array.isArray(doc.vulnerabilities)) {
        storeLog.warn(`NVD store: the row for ${key} does not hold an NVD document; ignoring it`);
        return null;
      }
      return { ...metaFromDb(r), doc };
    },
    async put(row) {
      const { db } = await import("./db");
      await ensureNvdProductCacheSchema();
      await db.execute(sql`
        INSERT INTO nvd_product_cache (product_key, doc, fetched_at, cve_count, pages, source)
        VALUES (${row.productKey}, ${JSON.stringify(row.doc)}::jsonb, to_timestamp(${row.fetchedAt}::float8 / 1000.0) AT TIME ZONE 'UTC', ${row.cveCount}, ${row.pages}, ${row.source})
        ON CONFLICT (product_key) DO UPDATE SET
          doc = EXCLUDED.doc, fetched_at = EXCLUDED.fetched_at, cve_count = EXCLUDED.cve_count,
          pages = EXCLUDED.pages, source = EXCLUDED.source
        WHERE nvd_product_cache.fetched_at <= EXCLUDED.fetched_at
      `);
    },
    async meta() {
      const { db } = await import("./db");
      await ensureNvdProductCacheSchema();
      const result = await db.execute(sql`
        SELECT product_key, (extract(epoch FROM fetched_at) * 1000)::float8 AS fetched_ms, cve_count, pages, source
          FROM nvd_product_cache ORDER BY fetched_at ASC, product_key ASC
      `);
      return rowsOf(result).map(metaFromDb);
    },
  };
}

// ── Never-throwing access (what nvdFeed.ts calls) ────────────────────────────

let defaultStore: NvdProductStore | null = null;
let dbDownUntil = 0;
const resolveStore = (store?: NvdProductStore): NvdProductStore => store ?? (defaultStore ??= createDbNvdStore());

/** Forget the default store's database back-off. clearNvdCache() calls this so tests start clean. */
export function resetNvdStoreState(): void { dbDownUntil = 0; }

function noteFailure(what: string, err: unknown, isDefault: boolean): void {
  if (isDefault) {
    const wasDown = Date.now() < dbDownUntil;
    dbDownUntil = Date.now() + DB_BACKOFF_MS;
    if (wasDown) return;
  }
  storeLog.warn(`NVD store: ${what} failed (${errMsg(err)})${isDefault ? `; not trying the database again for ${DB_BACKOFF_MS / 1000}s` : ""}`);
}

/** The persisted row for a product, or null — absent, corrupt or the database unavailable. Never throws. */
export async function readStoredProduct(productKey: string, store?: NvdProductStore): Promise<NvdProductRow | null> {
  const isDefault = !store;
  if (isDefault && Date.now() < dbDownUntil) return null;
  try { return await resolveStore(store).get(productKey); }
  catch (e) { noteFailure(`reading ${productKey}`, e, isDefault); return null; }
}

/** Persist a product's document. False when it could not be written. Never throws. */
export async function writeStoredProduct(row: NvdProductRow, store?: NvdProductStore): Promise<boolean> {
  const isDefault = !store;
  if (isDefault && Date.now() < dbDownUntil) return false;
  try { await resolveStore(store).put(row); return true; }
  catch (e) { noteFailure(`writing ${row.productKey}`, e, isDefault); return false; }
}

// ── Status ───────────────────────────────────────────────────────────────────

export interface NvdStoreProductStatus {
  key: string;
  label: string;
  fetchedAt: number;
  fetchedAtIso: string;
  cveCount: number;
  source: NvdRowSource;
  ageHours: number;
  /** Past NVD_STORE_TTL_HOURS: served only when NVD cannot be asked, and next in line for the refresher. */
  stale: boolean;
}
export interface NvdStoreStatus {
  enabled: boolean;
  ttlHours: number;
  refreshMaxProducts: number;
  offline: boolean;
  /** One row per curated product that holds a document, oldest first. */
  products: NvdStoreProductStatus[];
  /** Curated products with no row at all. */
  missing: string[];
  totals: { curated: number; cached: number; missing: number; stale: number; cveCount: number; oldestAsOf: number | null; newestAsOf: number | null };
  /** Set when the store could not be read; the rows above are then empty, not "nothing is cached". */
  error?: string;
}

/** What the store holds, for a status page. Never throws. */
export async function getNvdStoreStatus(opts: { store?: NvdProductStore; now?: () => number } = {}): Promise<NvdStoreStatus> {
  const t = (opts.now ?? Date.now)();
  const ttl = nvdStoreTtlMs();
  const curated = curatedProducts();
  const status: NvdStoreStatus = {
    enabled: nvdStoreEnabled(), ttlHours: ttl / 3_600_000, refreshMaxProducts: nvdStoreRefreshMaxProducts(), offline: nvdOffline(),
    products: [], missing: [],
    totals: { curated: curated.length, cached: 0, missing: 0, stale: 0, cveCount: 0, oldestAsOf: null, newestAsOf: null },
  };
  let metas: NvdProductMeta[];
  try { metas = await resolveStore(opts.store).meta(); }
  catch (e) { status.error = errMsg(e); return status; }
  const byKey = new Map(metas.map((m) => [m.productKey, m]));
  for (const p of curated) {
    const key = productKeyOf(p);
    const m = byKey.get(key);
    if (!m) { status.missing.push(key); continue; }
    const stale = !isRowFresh(m.fetchedAt, t, ttl);
    status.products.push({
      key, label: p.label, fetchedAt: m.fetchedAt, fetchedAtIso: new Date(m.fetchedAt).toISOString(), cveCount: m.cveCount,
      source: m.source, ageHours: Math.round(Math.max(0, t - m.fetchedAt) / 360_000) / 10, stale,
    });
    if (stale) status.totals.stale++;
    status.totals.cveCount += m.cveCount;
    if (status.totals.oldestAsOf === null || m.fetchedAt < status.totals.oldestAsOf) status.totals.oldestAsOf = m.fetchedAt;
    if (status.totals.newestAsOf === null || m.fetchedAt > status.totals.newestAsOf) status.totals.newestAsOf = m.fetchedAt;
  }
  status.products.sort((a, b) => a.fetchedAt - b.fetchedAt || a.key.localeCompare(b.key));
  status.totals.cached = status.products.length;
  status.totals.missing = status.missing.length;
  return status;
}

// ── Refresher ────────────────────────────────────────────────────────────────

export interface NvdRefreshOptions {
  fetchFn?: NvdFetchLike;
  now?: () => number;
  sleep?: (ms: number) => Promise<void>;
  /** Restrict the run to these products (a CpeProduct or its `vendor:product` key). Anything the curated map does not name is ignored. */
  products?: Array<CpeProduct | string>;
  store?: NvdProductStore;
  /** Overrides NVD_STORE_REFRESH_MAX_PRODUCTS for this run. */
  maxProducts?: number;
}
export interface NvdRefreshReport {
  /** False when nothing was attempted; `reason` says why. */
  ran: boolean;
  reason?: string;
  refreshed: number;
  /** Rows already fresh, left alone. */
  skipped: number;
  failed: number;
  /** Due but not refreshed by this run: past the per-run bound, or the run stopped after repeated failures. */
  remaining: number;
  /** The oldest time (epoch ms) any considered product's data was read from NVD, after this run. Null when none holds a row. */
  oldestAsOf: number | null;
  refreshedKeys: string[];
  failedKeys: string[];
  /** Requested products the curated map does not name. */
  ignored: string[];
}

const emptyReport = (): NvdRefreshReport => ({
  ran: false, refreshed: 0, skipped: 0, failed: 0, remaining: 0, oldestAsOf: null, refreshedKeys: [], failedKeys: [], ignored: [],
});

let refreshInFlight: Promise<NvdRefreshReport> | null = null;

/**
 * Re-read from NVD the curated products whose row is older than the TTL (or
 * absent), oldest first, at most NVD_STORE_REFRESH_MAX_PRODUCTS per run, paced by
 * nvdMinRequestGapMs() through the same request clock a scan uses. Single-flight:
 * a call made while a run is in progress returns that run's report. Never throws,
 * and never touches the network when EXSIEM_OFFLINE=true.
 */
export function refreshNvdStore(opts: NvdRefreshOptions = {}): Promise<NvdRefreshReport> {
  if (refreshInFlight) return refreshInFlight;
  const run: Promise<NvdRefreshReport> = runRefresh(opts)
    .catch((e: unknown) => ({ ...emptyReport(), reason: `refresh failed: ${errMsg(e)}` }))
    .finally(() => { if (refreshInFlight === run) refreshInFlight = null; });
  refreshInFlight = run;
  return run;
}

async function runRefresh(opts: NvdRefreshOptions): Promise<NvdRefreshReport> {
  const report = emptyReport();
  // The two switches that mean "leave NVD data alone" come before any store access.
  if (!nvdMatchingEnabled()) { report.reason = "NVD_MATCHING_ENABLED=false"; return report; }
  if (!nvdStoreEnabled()) { report.reason = "NVD_STORE_ENABLED=false"; return report; }
  const now = opts.now ?? (() => Date.now());
  const t = now();
  const ttl = nvdStoreTtlMs();
  const store = resolveStore(opts.store);

  let candidates = curatedProducts();
  if (opts.products) {
    const wanted = new Set(opts.products.map((p) => (typeof p === "string" ? p : productKeyOf(p))));
    const known = new Set(candidates.map(productKeyOf));
    report.ignored = [...wanted].filter((k) => !known.has(k));
    candidates = candidates.filter((p) => wanted.has(productKeyOf(p)));
  }

  let metas: NvdProductMeta[];
  try { metas = await store.meta(); }
  catch (e) { report.reason = `store unavailable: ${errMsg(e)}`; return report; }
  const fetchedAtByKey = new Map(metas.map((m) => [m.productKey, m.fetchedAt]));

  const due: Array<{ product: CpeProduct; key: string; fetchedAt: number }> = [];
  for (const product of candidates) {
    const key = productKeyOf(product);
    const at = fetchedAtByKey.get(key);
    if (at !== undefined && isRowFresh(at, t, ttl)) { report.skipped++; continue; }
    // No row, or one stamped in the future, goes first: there is nothing trustworthy to fall back on.
    due.push({ product, key, fetchedAt: at !== undefined && at <= t + CLOCK_SKEW_MS ? at : Number.NEGATIVE_INFINITY });
  }
  due.sort((a, b) => (a.fetchedAt === b.fetchedAt ? a.key.localeCompare(b.key) : a.fetchedAt < b.fetchedAt ? -1 : 1));
  const oldestOf = (): number | null => {
    const times = candidates.map((p) => fetchedAtByKey.get(productKeyOf(p))).filter((x): x is number => x !== undefined);
    return times.length ? Math.min(...times) : null;
  };

  if (nvdOffline()) {
    report.reason = "EXSIEM_OFFLINE=true: NVD is not contacted";
    report.remaining = due.length;
    report.oldestAsOf = oldestOf();
    return report;
  }

  report.ran = true;
  const bound = Math.min(MAX_REFRESH_MAX_PRODUCTS, Math.max(MIN_REFRESH_MAX_PRODUCTS, Math.floor(opts.maxProducts ?? nvdStoreRefreshMaxProducts())));
  let consecutiveFailures = 0;
  for (const { product, key } of due.slice(0, bound)) {
    // Stamped when the read STARTS, as a scan does: a product read over several
    // paced pages is never reported newer than its first page.
    const readAt = now();
    const net = await fetchProductFromNetwork(product, opts.fetchFn, opts.now, opts.sleep);
    const persisted = net !== null && await writeStoredProduct(
      { productKey: key, doc: net.doc, fetchedAt: readAt, cveCount: net.doc.vulnerabilities.length, pages: net.pages, source: "network" }, opts.store);
    if (net && persisted) {
      report.refreshed++;
      report.refreshedKeys.push(key);
      fetchedAtByKey.set(key, readAt);
      consecutiveFailures = 0;
      continue;
    }
    report.failed++;
    report.failedKeys.push(key);
    if (++consecutiveFailures >= MAX_CONSECUTIVE_FAILURES) {
      storeLog.warn(`NVD store refresh stopped after ${consecutiveFailures} products in a row failed; the rest wait for the next run`);
      break;
    }
  }
  invalidateProductCache(report.refreshedKeys);
  report.remaining = due.length - report.refreshed - report.failed;
  report.oldestAsOf = oldestOf();
  if (report.refreshed || report.failed) {
    storeLog.info(`NVD store refresh: ${report.refreshed} refreshed, ${report.failed} failed, ${report.skipped} already fresh, ${report.remaining} still due`);
  }
  return report;
}

const MIN_REFRESH_INTERVAL_MS = 1_000;
const MAX_REFRESH_INTERVAL_MS = 24 * 3_600_000;

/**
 * Run refreshNvdStore() every `intervalMs` (clamped to 1 s .. 24 h). The timer is
 * unref'd so it never keeps the process alive, a tick that arrives while the last
 * run is still going is dropped rather than queued, and nothing a run does can
 * escape the timer. Returns the function that stops it. `run` replaces the
 * refresher, for tests.
 */
export function startNvdStoreRefresher(intervalMs: number, run: () => Promise<unknown> = () => refreshNvdStore()): () => void {
  const every = Number.isFinite(intervalMs)
    ? Math.min(MAX_REFRESH_INTERVAL_MS, Math.max(MIN_REFRESH_INTERVAL_MS, Math.floor(intervalMs)))
    : MAX_REFRESH_INTERVAL_MS;
  let stopped = false;
  let running = false;
  const timer = setInterval(() => {
    if (stopped || running) return;
    running = true;
    void (async () => {
      try { await run(); }
      catch (e) { storeLog.warn(`NVD store refresher tick failed (${errMsg(e)})`); }
      finally { running = false; }
    })();
  }, every);
  timer.unref();
  return () => { stopped = true; clearInterval(timer); };
}

// ── Import and export ────────────────────────────────────────────────────────

/**
 * The file format an air-gapped manager is seeded from. One file per product,
 * UTF-8 JSON, written by exportNvdProductDocs():
 *
 *   {
 *     "format": "exsiem-nvd-product/1",      optional; when present it must be this value
 *     "productKey": "google:chrome",         `vendor:product` — must be a product in nvdFeed.ts's curated CPE map
 *     "fetchedAt": "2026-10-01T04:30:00Z",   ISO 8601 with a zone: when the data was read from NVD, not when the file was written
 *     "pages": 2,                            optional; 1..NVD_MAX_PAGES. Defaults to what the CVE count implies
 *     "doc": { "totalResults": 2413, "vulnerabilities": [ { "cve": { "id": "CVE-…", … } }, … ] }
 *   }
 *
 * `doc` is the NVD CVE API 2.0 response merged across pages. Anything else at the
 * top level is refused, every vulnerability must carry a well-formed `cve.id`, and
 * nothing outside the curated map is accepted, so a file can add no product the
 * matcher would not have looked up itself.
 */
export const NVD_PRODUCT_DOC_FORMAT = "exsiem-nvd-product/1";

export const NVD_IMPORT_MAX_FILE_BYTES = 128 * 1024 * 1024;
export const NVD_IMPORT_MAX_FILES = 500;
const CVE_ID = /^CVE-\d{4}-\d{4,19}$/;
const ISO_TIME = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})$/;
const ALLOWED_TOP_LEVEL = new Set(["format", "productKey", "fetchedAt", "pages", "doc"]);

const isRecord = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);
/** A value from a file, made safe to put in a report: bounded and free of control characters. */
const shown = (v: unknown): string => String(v).replace(/[^\x20-\x7e]/g, "?").slice(0, 80);

/** The `vendor:product` keys the curated map can look up — the only keys the store accepts. */
export function curatedProductKeys(): Set<string> {
  return new Set(curatedProducts().map(productKeyOf));
}

export type NvdDocValidation = { ok: true; row: NvdProductRow } | { ok: false; reason: string; productKey?: string };

/** Check one parsed file against the format above. Pure: the importer and the tests share it. */
export function validateNvdProductDoc(value: unknown, now: number): NvdDocValidation {
  if (!isRecord(value)) return { ok: false, reason: "the file is not a JSON object" };
  for (const k of Object.keys(value)) {
    if (!ALLOWED_TOP_LEVEL.has(k)) return { ok: false, reason: `unexpected field "${shown(k)}"` };
  }
  if (value.format !== undefined && value.format !== NVD_PRODUCT_DOC_FORMAT) {
    return { ok: false, reason: `unsupported format "${shown(value.format)}" (this build reads ${NVD_PRODUCT_DOC_FORMAT})` };
  }
  const productKey = value.productKey;
  if (typeof productKey !== "string" || !productKey) return { ok: false, reason: "productKey is missing" };
  if (!curatedProductKeys().has(productKey)) {
    return { ok: false, productKey: shown(productKey), reason: `"${shown(productKey)}" is not a product in the curated CPE map; the store holds only products the matcher can look up` };
  }
  const fail = (reason: string): NvdDocValidation => ({ ok: false, productKey, reason });

  if (typeof value.fetchedAt !== "string" || !ISO_TIME.test(value.fetchedAt) || !Number.isFinite(Date.parse(value.fetchedAt))) {
    return fail("fetchedAt must be an ISO 8601 timestamp with a zone");
  }
  const fetchedAt = Date.parse(value.fetchedAt);
  if (fetchedAt > now + CLOCK_SKEW_MS) return fail("fetchedAt is in the future");

  const doc = value.doc;
  if (!isRecord(doc)) return fail("doc is missing or not an object");
  if (!Array.isArray(doc.vulnerabilities)) return fail("doc.vulnerabilities must be an array");
  if (doc.vulnerabilities.length > NVD_MAX_CVES_PER_PRODUCT) {
    return fail(`doc.vulnerabilities holds ${doc.vulnerabilities.length} entries; the most one product can have is ${NVD_MAX_CVES_PER_PRODUCT}`);
  }
  for (const v of doc.vulnerabilities) {
    const id = isRecord(v) && isRecord(v.cve) ? v.cve.id : undefined;
    if (typeof id !== "string" || !CVE_ID.test(id)) return fail("every vulnerability needs a cve.id like CVE-2026-12345");
  }
  let totalResults = doc.vulnerabilities.length;
  if (doc.totalResults !== undefined) {
    if (typeof doc.totalResults !== "number" || !Number.isInteger(doc.totalResults) || doc.totalResults < 0) return fail("doc.totalResults must be a non-negative integer");
    totalResults = doc.totalResults;
  }
  let pages = Math.max(1, Math.ceil(doc.vulnerabilities.length / 2000));
  if (value.pages !== undefined) {
    if (typeof value.pages !== "number" || !Number.isInteger(value.pages) || value.pages < 1 || value.pages > NVD_MAX_PAGES) return fail(`pages must be an integer from 1 to ${NVD_MAX_PAGES}`);
    pages = value.pages;
  }
  return {
    ok: true,
    row: { productKey, doc: { totalResults, vulnerabilities: doc.vulnerabilities }, fetchedAt, cveCount: doc.vulnerabilities.length, pages, source: "import" },
  };
}

export interface NvdImportReport {
  /** Files looked at. */
  files: number;
  imported: string[];
  /** Valid, but the store already holds a copy at least as new. */
  skipped: Array<{ file: string; productKey: string; reason: string }>;
  rejected: Array<{ file: string; productKey?: string; reason: string }>;
  /** Set when nothing could be attempted (path missing, store disabled). */
  error?: string;
}

/** Import one file or every `*.json` in a directory (not recursive). Never throws; every refusal carries its reason. */
export async function importNvdProductDocs(
  dirOrFile: string,
  opts: { store?: NvdProductStore; now?: () => number; maxFileBytes?: number } = {},
): Promise<NvdImportReport> {
  const report: NvdImportReport = { files: 0, imported: [], skipped: [], rejected: [] };
  if (!nvdStoreEnabled()) { report.error = "NVD_STORE_ENABLED=false: there is no store to import into"; return report; }
  const maxBytes = opts.maxFileBytes ?? NVD_IMPORT_MAX_FILE_BYTES;
  const now = (opts.now ?? Date.now)();
  const store = resolveStore(opts.store);

  let paths: string[];
  try {
    const root = resolve(dirOrFile);
    const st = await stat(root);
    if (st.isDirectory()) {
      // A symbolic link inside the directory is named and refused, never followed out of it.
      const entries = (await readdir(root, { withFileTypes: true }))
        .filter((e) => e.name.toLowerCase().endsWith(".json"))
        .sort((a, b) => a.name.localeCompare(b.name));
      for (const e of entries) if (e.isSymbolicLink()) { report.files++; report.rejected.push({ file: e.name, reason: "symbolic links are not followed" }); }
      const regular = entries.filter((e) => e.isFile());
      paths = regular.slice(0, NVD_IMPORT_MAX_FILES).map((e) => join(root, e.name));
      if (regular.length > NVD_IMPORT_MAX_FILES) report.rejected.push({ file: "(directory)", reason: `${regular.length - NVD_IMPORT_MAX_FILES} files beyond the ${NVD_IMPORT_MAX_FILES}-file limit were not read` });
    } else paths = [root];
  } catch (e) { report.error = `cannot read ${shown(dirOrFile)}: ${errMsg(e)}`; return report; }

  const touched: string[] = [];
  for (const path of paths) {
    report.files++;
    const file = path.split(/[\\/]/).pop() ?? path;
    try {
      const st = await stat(path);
      if (!st.isFile()) { report.rejected.push({ file, reason: "not a regular file" }); continue; }
      if (st.size > maxBytes) { report.rejected.push({ file, reason: `the file is ${st.size} bytes, over the ${maxBytes}-byte limit` }); continue; }
      let parsed: unknown;
      try { parsed = JSON.parse(await readFile(path, "utf8")); }
      catch { report.rejected.push({ file, reason: "not valid JSON" }); continue; }
      const checked = validateNvdProductDoc(parsed, now);
      if (!checked.ok) { report.rejected.push({ file, productKey: checked.productKey, reason: checked.reason }); continue; }
      const held = await store.get(checked.row.productKey);
      if (held && held.fetchedAt >= checked.row.fetchedAt) {
        report.skipped.push({ file, productKey: checked.row.productKey, reason: "the store already holds a copy at least as new" });
        continue;
      }
      await store.put(checked.row);
      report.imported.push(checked.row.productKey);
      touched.push(checked.row.productKey);
    } catch (e) {
      report.rejected.push({ file, reason: `store unavailable: ${errMsg(e)}` });
    }
  }
  invalidateProductCache(touched);
  return report;
}

export interface NvdExportReport {
  dir: string;
  written: Array<{ productKey: string; file: string; cveCount: number; fetchedAt: number }>;
  /** Curated products the store holds nothing for. */
  missing: string[];
  failed: Array<{ productKey: string; reason: string }>;
}

/** The file a product is exported to: its key with anything outside a safe set replaced. Distinct for every curated product. */
export function exportFileName(productKey: string): string {
  return `${productKey.replace(/[^a-zA-Z0-9._+-]/g, "_")}.json`;
}

/** Write every row the store holds, in the import format, one file per product, owner-only. Never throws. */
export async function exportNvdProductDocs(dir: string, opts: { store?: NvdProductStore } = {}): Promise<NvdExportReport> {
  const out = resolve(dir);
  const report: NvdExportReport = { dir: out, written: [], missing: [], failed: [] };
  const store = resolveStore(opts.store);
  try { await mkdir(out, { recursive: true, mode: 0o700 }); }
  catch (e) { report.failed.push({ productKey: "(directory)", reason: errMsg(e) }); return report; }
  for (const product of curatedProducts()) {
    const productKey = productKeyOf(product);
    try {
      const row = await store.get(productKey);
      if (!row) { report.missing.push(productKey); continue; }
      const file = exportFileName(productKey);
      const body = JSON.stringify({
        format: NVD_PRODUCT_DOC_FORMAT, productKey, fetchedAt: new Date(row.fetchedAt).toISOString(), pages: row.pages, doc: row.doc,
      });
      // Written beside the target and renamed over it: a reader never sees half a file.
      const tmp = join(out, `.${file}.${process.pid}.tmp`);
      try { await writeFile(tmp, body, { mode: 0o600 }); await rename(tmp, join(out, file)); }
      catch (e) { await rm(tmp, { force: true }).catch(() => undefined); throw e; }
      report.written.push({ productKey, file, cveCount: row.cveCount, fetchedAt: row.fetchedAt });
    } catch (e) {
      report.failed.push({ productKey, reason: errMsg(e) });
    }
  }
  return report;
}
