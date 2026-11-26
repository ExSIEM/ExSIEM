/**
 * Keeping the local OSV mirror current: download, delta, and air-gapped import.
 *
 * THREE WAYS DATA ARRIVES, one ingest path under all of them (trimAdvisory →
 * applyAdvisoryBatch, server/osvMirrorStore.ts):
 *
 *   FULL    `<base>/<Archive>/all.zip` — the whole archive for one OSV ecosystem
 *           ("Ubuntu", "Debian", "Alpine", "Red Hat", …), streamed to a temp file
 *           (its MD5 checked against the one the storage service publishes), read
 *           entry by entry (server/lib/zipArchive.ts), deleted afterwards. The
 *           first sync of an archive, and any sync where a release was added to
 *           the mirrored set — a delta cannot supply old advisories for a release
 *           it has never held.
 *   DELTA   `<base>/<Archive>/modified_id.csv` lists every advisory with the time
 *           it last changed; the ones newer than the stored watermark are fetched
 *           one by one. A day's change is a few hundred small files, not 770 MB.
 *           More than DELTA_FALLBACK_LIMIT changes falls back to FULL.
 *   IMPORT  `*.zip` files dropped in OSV_MIRROR_IMPORT_DIR — the air-gapped path:
 *           fetch the archives on a machine that has a route out, carry them
 *           across, and the manager ingests them on its next tick. Works with
 *           EXSIEM_OFFLINE=true, where the two network paths are skipped.
 *
 * WHAT "AS OF" MEANS. A network sync stamps the archive with the moment it
 * checked, because the data it just read is current. An IMPORT stamps it with the
 * newest advisory in the file, because the operator may have carried a six-month-
 * old archive across and the mirror must not claim to be fresh for it: a stale
 * mirror stops answering a connected manager (it asks online instead) and answers
 * an offline one with its age shown.
 *
 * EXACTLY ONE SYNC AT A TIME across the cluster: a Postgres advisory lock held on
 * a dedicated connection for the run, plus an in-process single-flight. Either
 * refusing is reported as "already running", not as a failure.
 *
 * Gate: tests/osv-mirror-sync.test.ts (against a real database; the network is
 * an injected fetch, so what is proven is OUR handling of OSV's file layout, not
 * the availability of the storage bucket).
 *
 * #StumpIndustriesLLC;)
 */
import { cycleWatch, LONG_CYCLE_LIMIT_MS } from "./cycleWatch";
import { createHash } from "node:crypto";
import { createWriteStream } from "node:fs";
import { lstat, mkdtemp, readdir, rm, stat, statfs } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { Readable, Transform } from "node:stream";
import { pipeline } from "node:stream/promises";
import { sql } from "drizzle-orm";
import { db, pool } from "./db";
import { createChildLogger } from "./logger";
import { openZip, type ZipArchive } from "./lib/zipArchive";
import {
  applyAdvisoryBatch, classifyAdvisory, ensureOsvMirrorSchema, pruneArchive, readMirrorStates, recountArchive, writeMirrorState, trimRevisionFor,
  type MirrorStateRow, type TrimmedAdvisory,
} from "./osvMirrorStore";
import {
  archiveForEcosystem, effectivePrefixes, FIRST_TICK_MS, matchesAnyPrefix, orderArchives, readOsvMirrorConfig, RETRY_BACKOFF_MS, type OsvMirrorConfig,
} from "./osvMirrorConfig";
import { clearMirrorStateMemo } from "./osvMirrorLookup";
import { APP_DEP_ECOSYSTEMS, mapOsToEcosystem } from "./vulnScanner";

const log = createChildLogger("osv-mirror");

const LOCK_NAME = "exsiem:osv-mirror-sync";
/** Beyond this many changed advisories one archive download is cheaper than as many GETs. */
export const DELTA_FALLBACK_LIMIT = 20_000;
const DELTA_CONCURRENCY = 8;
const RECORD_TIMEOUT_MS = 30_000;
const RECORD_MAX_BYTES = 32 * 1024 * 1024;
const DOWNLOAD_TIMEOUT_MS = 60 * 60_000;
const DOWNLOAD_MAX_BYTES = 6 * 1024 * 1024 * 1024;
const BATCH_ADVISORIES = 300;
const SCHEDULER_TICK_MS = 15 * 60_000;

export type SyncMode = "full" | "delta" | "import";
export type FetchFn = (url: string, init?: RequestInit) => Promise<Response>;

export interface ArchiveReport {
  archive: string;
  outcome: "synced" | "fresh" | "failed" | "skipped";
  mode?: SyncMode;
  /** Why it was skipped or what failed. */
  detail?: string;
  records?: number;
  stored?: number;
  removed?: number;
  /**
   * Records this archive carried that could not be READ (EXSIEM-106-003). Not
   * the same thing as `removed`: a skipped record is never deleted, because we
   * do not know what it said. Reported so an operator sees upstream damage
   * under the fail-closed threshold, instead of only when it trips.
   */
  skipped?: number;
  asOf?: string;
}

export interface SyncReport {
  trigger: "schedule" | "manual" | "boot";
  startedAt: string;
  finishedAt: string;
  prefixes: string[];
  archives: ArchiveReport[];
  /** The whole run did not happen: disabled, already running, no ecosystems yet. */
  notRun?: string;
}

export interface SyncDeps {
  fetchFn?: FetchFn;
  now?: () => Date;
  config?: OsvMirrorConfig;
  /** Ecosystems the fleet's hosts map to; defaults to reading agents and assets. */
  fleetEcosystems?: () => Promise<string[]>;
  /** Skip the cluster advisory lock (tests that run several syncs in one process). */
  skipClusterLock?: boolean;
  /** Free bytes on the volume a directory is on; defaults to statfs. */
  freeBytes?: (dir: string) => Promise<number>;
}

async function statfsFree(dir: string): Promise<number> {
  const s = await statfs(dir);
  return Number(s.bavail) * Number(s.bsize);
}

// ── Fleet ──────────────────────────────────────────────────────────────────────

export async function fleetEcosystemsFromDb(): Promise<string[]> {
  const res: any = await db.execute(sql`
    SELECT DISTINCT operating_system FROM (
      SELECT operating_system FROM agents WHERE operating_system IS NOT NULL
      UNION ALL
      SELECT operating_system FROM network_assets WHERE operating_system IS NOT NULL
    ) t LIMIT 5000
  `);
  const out = new Set<string>();
  for (const r of res.rows ?? []) {
    const eco = mapOsToEcosystem(String(r.operating_system ?? ""));
    if (eco) out.add(eco);
  }
  // The application ecosystems the fleet's dependency scans report (npm, PyPI,
  // …): auto mode mirrors them too, so a manager that cannot reach api.osv.dev
  // still assesses the lockfiles its agents send.
  const deps: any = await db.execute(sql`
    SELECT DISTINCT d->>'ecosystem' AS ecosystem
    FROM network_assets na,
         jsonb_array_elements(CASE WHEN jsonb_typeof(na.metadata->'dependencies') = 'array' THEN na.metadata->'dependencies' ELSE '[]'::jsonb END) d
    WHERE na.metadata ? 'dependencies'
    LIMIT 50
  `);
  for (const r of deps.rows ?? []) {
    const eco = String(r.ecosystem ?? "");
    if (APP_DEP_ECOSYSTEMS.has(eco)) out.add(eco);
  }
  return [...out];
}

// ── Live progress (for the status screen) ──────────────────────────────────────

export interface SyncProgress { archive: string; phase: string; records: number; since: string }
let progress: SyncProgress | null = null;
let lastReport: SyncReport | null = null;
let running = false;

export function currentProgress(): SyncProgress | null { return progress; }
export function lastSyncReport(): SyncReport | null { return lastReport; }
export function syncRunning(): boolean { return running; }

function setProgress(archive: string, phase: string, records = 0): void {
  progress = { archive, phase, records, since: new Date().toISOString() };
}

// ── Ingest ─────────────────────────────────────────────────────────────────────

interface IngestOutcome { records: number; stored: number; removed: number; skipped: number; watermarkMs: number }

/**
 * HOW MUCH OF AN ARCHIVE MAY BE UNREADABLE BEFORE THE SYNC IS A FAILURE
 * (EXSIEM-106-003).
 *
 * There was no answer to this question. An entry that would not JSON-parse was
 * `log.warn`'d and skipped, uncounted; a record that parsed but could not be
 * read was turned into a DELETE. Either way the archive was then stamped
 * `syncedAt: now`, so a mirror that had read a tenth of Ubuntu's advisories
 * reported itself current and complete, and a connected manager stopped asking
 * api.osv.dev because its local copy looked fresh.
 *
 * Two numbers, because neither alone is right: a handful of bad records in a
 * 90,000-entry archive is upstream noise and must not stop an upgrade, while
 * "1%" of a 200-record archive is two records and would stop on noise. Both
 * must be exceeded.
 */
const SKIP_FAIL_FLOOR = Math.max(1, Number(process.env.OSV_MIRROR_MAX_SKIPPED ?? 50));
const SKIP_FAIL_FRACTION = Math.min(1, Math.max(0, Number(process.env.OSV_MIRROR_MAX_SKIPPED_FRACTION ?? 0.01)));

/** Thrown so the archive keeps its previous `syncedAt` instead of claiming to be current. */
export class IncompleteArchiveError extends Error {
  constructor(readonly archive: string, readonly skipped: number, readonly records: number, readonly examples: readonly string[]) {
    super(`${archive}: ${skipped} of ${skipped + records} records could not be read `
      + `(over the ${SKIP_FAIL_FLOOR}-record / ${(SKIP_FAIL_FRACTION * 100).toFixed(1)}% limit) — `
      + `nothing is stamped as current. First reasons: ${examples.join("; ")}`);
    this.name = "IncompleteArchiveError";
  }
}

function tooIncomplete(skipped: number, records: number): boolean {
  const seen = skipped + records;
  return skipped >= SKIP_FAIL_FLOOR && seen > 0 && skipped / seen > SKIP_FAIL_FRACTION;
}

export class Ingestor {
  private upserts: TrimmedAdvisory[] = [];
  private deletes: string[] = [];
  /**
   * Flushes run one at a time, in order, each on buffers it took for itself
   * (OPS-14). The delta path runs eight workers into one Ingestor: a flush used
   * to await applyAdvisoryBatch and THEN clear the shared buffers, discarding
   * whatever another worker had added meanwhile — and the watermark still moved
   * past those records.
   */
  private flushChain: Promise<void> = Promise.resolve();
  private flushError: Error | null = null;
  records = 0;
  stored = 0;
  removed = 0;
  /** Records we could not read. Never deleted, always counted (EXSIEM-106-003). */
  skipped = 0;
  readonly skipReasons: string[] = [];
  watermarkMs = 0;

  constructor(
    private readonly archive: string,
    private readonly prefixes: readonly string[],
    /** Ids that cannot already be stored (first sync): skip the delete round trips. */
    private readonly emptyArchive: boolean,
  ) {}

  /**
   * The advisory is GONE upstream — a delta listed it and the file answered 404.
   *
   * This used to be spelled by handing `add()` a synthesised `{ id, modified }`
   * with no `affected` array and relying on trimAdvisory's null to become a
   * delete. That is the same null a damaged record produced, which is why the
   * two could not be told apart (EXSIEM-106-003). A removal the upstream asked
   * for is said here, in one word, and nothing has to infer it.
   */
  async remove(id: string, modifiedMs: number): Promise<void> {
    this.records++;
    if (Number.isFinite(modifiedMs) && modifiedMs > this.watermarkMs) this.watermarkMs = modifiedMs;
    if (!this.emptyArchive) this.deletes.push(id);
    if (this.upserts.length + this.deletes.length >= BATCH_ADVISORIES) await this.flush();
  }

  /** Counts a record this archive could not be read at all (bad JSON, before classify). */
  noteUnreadable(reason: string): void {
    this.skipped++;
    if (this.skipReasons.length < 5) this.skipReasons.push(reason);
  }

  async add(raw: unknown, fallbackId: string): Promise<void> {
    const rec = raw !== null && typeof raw === "object" ? raw as Record<string, unknown> : {};
    const verdict = classifyAdvisory(raw, this.prefixes, this.archive);
    // EXSIEM-106-003: a record we could not READ is not a record that says
    // "remove this advisory". It used to be: every non-keep verdict became a
    // delete, so a damaged entry removed real coverage and the mirror then
    // answered "no known vulnerability" for that package. It is counted here
    // and nowhere near `deletes`, and it does not advance `records` or the
    // watermark either — a record we cannot read tells us nothing about how
    // current this archive is.
    if (verdict.kind === "malformed") {
      this.noteUnreadable(`${fallbackId}: ${verdict.reason}`);
      return;
    }
    this.records++;
    const modified = Date.parse(String(rec.modified ?? ""));
    if (Number.isFinite(modified) && modified > this.watermarkMs) this.watermarkMs = modified;
    if (verdict.kind === "keep") this.upserts.push(verdict.advisory);
    // Withdrawn upstream, or naming no package in a mirrored ecosystem: both are
    // a real "stop holding this", which is what a delete means.
    else if (!this.emptyArchive) this.deletes.push(typeof rec.id === "string" && rec.id ? rec.id : fallbackId);
    if (this.upserts.length + this.deletes.length >= BATCH_ADVISORIES) await this.flush();
  }

  async flush(): Promise<void> {
    if (this.flushError) throw this.flushError;
    if (this.upserts.length === 0 && this.deletes.length === 0) return this.flushChain;
    // Take the buffers BEFORE any await, so records added while this batch is
    // in flight land in fresh buffers and are flushed by a later call.
    const ups = this.upserts;
    const dels = this.deletes;
    this.upserts = [];
    this.deletes = [];
    const run = this.flushChain.then(async () => {
      if (this.flushError) throw this.flushError;
      try {
        const r = await applyAdvisoryBatch(this.archive, ups, dels);
        this.stored += r.advisories;
        this.removed += r.deleted;
        if (progress) progress.records = this.records;
      } catch (err: unknown) {
        // Fail the archive: done() rethrows, so no watermark moves past a batch
        // that was not applied.
        this.flushError = err instanceof Error ? err : new Error(String(err));
        throw this.flushError;
      }
    });
    this.flushChain = run.catch(() => {});
    return run;
  }

  async done(): Promise<IngestOutcome> {
    await this.flush();
    await this.flushChain;
    if (this.flushError) throw this.flushError;
    if (this.skipped > 0) {
      log.warn(`osv mirror: ${this.archive}: ${this.skipped} of ${this.skipped + this.records} records could not be read`,
        { examples: this.skipReasons });
    }
    if (tooIncomplete(this.skipped, this.records)) {
      throw new IncompleteArchiveError(this.archive, this.skipped, this.records, this.skipReasons);
    }
    return { records: this.records, stored: this.stored, removed: this.removed, skipped: this.skipped, watermarkMs: this.watermarkMs };
  }
}

async function archiveIsEmpty(archive: string): Promise<boolean> {
  const res: any = await db.execute(sql`SELECT 1 FROM osv_mirror_advisories WHERE archive = ${archive} LIMIT 1`);
  return (res.rows?.length ?? 0) === 0;
}

async function ingestZip(zip: ZipArchive, archive: string, prefixes: readonly string[]): Promise<IngestOutcome> {
  const ing = new Ingestor(archive, prefixes, await archiveIsEmpty(archive));
  for (const entry of zip.entries) {
    if (!entry.name.toLowerCase().endsWith(".json")) continue;
    let parsed: unknown;
    try {
      parsed = JSON.parse((await zip.read(entry)).toString("utf8"));
    } catch (err: unknown) {
      // One unreadable record is reported and skipped; a damaged ARCHIVE (CRC,
      // truncation) is a ZipFormatError and does throw, because the rest of the
      // file is then not trustworthy either.
      // EXSIEM-106-003: counted, not just logged. It used to `continue` with no
      // record of it anywhere, so an archive whose entries were mostly
      // unreadable still stamped itself current.
      if (err instanceof SyntaxError) { ing.noteUnreadable(`${entry.name}: not valid JSON`); continue; }
      throw err;
    }
    await ing.add(parsed, entry.name.replace(/^.*\//, "").replace(/\.json$/i, ""));
  }
  return ing.done();
}

// ── Network ────────────────────────────────────────────────────────────────────

function md5Of(headers: Headers): string | null {
  const m = /md5=([A-Za-z0-9+/=]+)/.exec(headers.get("x-goog-hash") ?? "");
  return m ? m[1] : null;
}

interface Downloaded { path: string; bytes: number; lastModified: string | null }

async function downloadTo(url: string, dest: string, fetchFn: FetchFn, freeBytes: (dir: string) => Promise<number>): Promise<Downloaded> {
  const res = await fetchFn(url, { signal: AbortSignal.timeout(DOWNLOAD_TIMEOUT_MS) });
  if (!res.ok || !res.body) throw new Error(`${url} answered HTTP ${res.status}`);
  const declared = Number(res.headers.get("content-length") ?? "0");
  if (declared > DOWNLOAD_MAX_BYTES) throw new Error(`${url} is ${declared} bytes, over the ${DOWNLOAD_MAX_BYTES} limit`);
  // An archive is read from a temp file, so a full disk is the commonest way a first
  // sync fails — say so before downloading a gigabyte, not as ENOSPC at the end.
  if (declared > 0) {
    const free = await freeBytes(dirname(dest)).catch(() => Number.POSITIVE_INFINITY);
    if (free < declared * 1.2) {
      const mb = (n: number) => Math.round(n / 1_048_576);
      throw new Error(`not enough free space in ${dirname(dest)} for this ${mb(declared)} MB archive (${mb(free)} MB free) — point TMPDIR at a larger volume`);
    }
  }
  const hash = createHash("md5");
  let bytes = 0;
  const tap = new Transform({
    transform(chunk: Buffer, _enc, cb) {
      bytes += chunk.length;
      if (bytes > DOWNLOAD_MAX_BYTES) return cb(new Error(`download exceeded ${DOWNLOAD_MAX_BYTES} bytes`));
      hash.update(chunk);
      cb(null, chunk);
    },
  });
  await pipeline(Readable.fromWeb(res.body as import("node:stream/web").ReadableStream), tap, createWriteStream(dest, { mode: 0o600 }));
  if (declared > 0 && bytes !== declared) throw new Error(`download of ${url} was cut short (${bytes} of ${declared} bytes)`);
  const expected = md5Of(res.headers);
  if (expected && hash.digest("base64") !== expected) throw new Error(`download of ${url} does not match the checksum the server published`);
  return { path: dest, bytes, lastModified: res.headers.get("last-modified") };
}

async function fetchText(url: string, fetchFn: FetchFn, maxBytes: number): Promise<string> {
  const res = await fetchFn(url, { signal: AbortSignal.timeout(RECORD_TIMEOUT_MS * 4) });
  if (!res.ok) throw new Error(`${url} answered HTTP ${res.status}`);
  const text = await res.text();
  if (text.length > maxBytes) throw new Error(`${url} is larger than ${maxBytes} bytes`);
  return text;
}

/** `modified_id.csv`: `<iso modified>,<id>` per line, newest first. */
export function parseModifiedCsv(text: string): Array<{ modifiedMs: number; id: string }> {
  const out: Array<{ modifiedMs: number; id: string }> = [];
  for (const line of text.split("\n")) {
    const cut = line.indexOf(",");
    if (cut <= 0) continue;
    const modifiedMs = Date.parse(line.slice(0, cut).trim());
    const id = line.slice(cut + 1).trim().replace(/^.*\//, "");
    if (Number.isFinite(modifiedMs) && id) out.push({ modifiedMs, id });
  }
  return out;
}

async function syncFull(archive: string, prefixes: string[], cfg: OsvMirrorConfig, fetchFn: FetchFn, freeBytes: (dir: string) => Promise<number>): Promise<{ out: IngestOutcome; upstream: string | null }> {
  const dir = await mkdtemp(join(tmpdir(), "exsiem-osv-"));
  try {
    setProgress(archive, "downloading");
    const dl = await downloadTo(`${cfg.baseUrl}/${encodeURIComponent(archive)}/all.zip`, join(dir, "all.zip"), fetchFn, freeBytes);
    setProgress(archive, "reading");
    const zip = await openZip(dl.path);
    try {
      return { out: await ingestZip(zip, archive, prefixes), upstream: dl.lastModified };
    } finally {
      await zip.close();
    }
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}

/** null: nothing to do beyond moving the clock. A thrown error leaves the watermark where it was. */
async function syncDelta(archive: string, prefixes: string[], watermark: Date, cfg: OsvMirrorConfig, fetchFn: FetchFn): Promise<IngestOutcome | "too-many"> {
  setProgress(archive, "listing changes");
  const rows = parseModifiedCsv(await fetchText(`${cfg.baseUrl}/${encodeURIComponent(archive)}/modified_id.csv`, fetchFn, 256 * 1024 * 1024));
  // >= so an advisory sharing the watermark's millisecond is re-read (idempotent).
  const changed = rows.filter((r) => r.modifiedMs >= watermark.getTime());
  if (changed.length > DELTA_FALLBACK_LIMIT) return "too-many";
  const ing = new Ingestor(archive, prefixes, false);
  let cursor = 0;
  let failure: Error | null = null;
  setProgress(archive, "fetching changed advisories");
  const worker = async (): Promise<void> => {
    while (cursor < changed.length && !failure) {
      const row = changed[cursor++];
      try {
        const res = await fetchFn(`${cfg.baseUrl}/${encodeURIComponent(archive)}/${encodeURIComponent(row.id)}.json`, { signal: AbortSignal.timeout(RECORD_TIMEOUT_MS) });
        // Gone upstream. Said outright rather than encoded as a record with no
        // `affected` array, which used to be indistinguishable from a damaged
        // one (EXSIEM-106-003).
        if (res.status === 404) { await ing.remove(row.id, row.modifiedMs); continue; }
        if (!res.ok) throw new Error(`${row.id} answered HTTP ${res.status}`);
        const body = await res.text();
        if (body.length > RECORD_MAX_BYTES) throw new Error(`${row.id} is larger than ${RECORD_MAX_BYTES} bytes`);
        await ing.add(JSON.parse(body), row.id);
      } catch (err: unknown) {
        failure = err instanceof Error ? err : new Error(String(err));
      }
    }
  };
  await Promise.all(Array.from({ length: Math.min(DELTA_CONCURRENCY, Math.max(1, changed.length)) }, worker));
  const out = await ing.done();
  // Applying what WAS read is safe (every write is an idempotent replace); what
  // is not safe is advancing the watermark past a record that was not.
  if (failure) throw failure;
  // The listed times, not the bodies', set the watermark: a body that was
  // withdrawn carries no usable `modified` of its own.
  for (const r of changed) if (r.modifiedMs > out.watermarkMs) out.watermarkMs = r.modifiedMs;
  return out;
}

// ── One archive ────────────────────────────────────────────────────────────────

function prefixesGrew(stored: readonly string[], wanted: readonly string[]): boolean {
  return wanted.some((w) => !matchesAnyPrefix(w, stored));
}

function prefixesShrank(stored: readonly string[], wanted: readonly string[]): boolean {
  return stored.some((s) => !matchesAnyPrefix(s, wanted));
}

export async function syncArchive(
  archive: string,
  prefixes: string[],
  state: MirrorStateRow | undefined,
  cfg: OsvMirrorConfig,
  fetchFn: FetchFn,
  now: Date,
  force: boolean,
  freeBytes: (dir: string) => Promise<number> = statfsFree,
): Promise<ArchiveReport> {
  // Rows trimmed under older rules are read again in full, once (trimRevisionFor).
  const retrim = !!state && (state.trimRevision ?? 0) < trimRevisionFor(archive);
  const due = !state || !state.syncedAt || force || retrim
    || now.getTime() - state.syncedAt.getTime() >= cfg.syncIntervalHours * 3_600_000
    || prefixesGrew(state.prefixes, prefixes);
  if (!due) return { archive, outcome: "fresh", asOf: state?.syncedAt?.toISOString() };
  if (!force && state?.lastError && state.attemptedAt && now.getTime() - state.attemptedAt.getTime() < RETRY_BACKOFF_MS) {
    return { archive, outcome: "skipped", detail: `the last attempt failed (${state.lastError.slice(0, 120)}); retrying after ${Math.round(RETRY_BACKOFF_MS / 60_000)} minutes` };
  }
  if (cfg.offline) return { archive, outcome: "skipped", detail: "EXSIEM_OFFLINE is set: only the import directory can supply this archive" };

  await writeMirrorState(archive, { attemptedAt: now });
  try {
    let mode: SyncMode = "full";
    let out: IngestOutcome | null = null;
    let upstream: string | null = null;
    if (state?.watermark && !prefixesGrew(state.prefixes, prefixes) && !retrim) {
      const delta = await syncDelta(archive, prefixes, state.watermark, cfg, fetchFn);
      if (delta !== "too-many") { out = delta; mode = "delta"; }
    }
    if (!out) {
      const full = await syncFull(archive, prefixes, cfg, fetchFn, freeBytes);
      out = full.out;
      upstream = full.upstream;
    }
    if (state && prefixesShrank(state.prefixes, prefixes)) await pruneArchive(archive, prefixes);
    setProgress(archive, "counting");
    const counts = await recountArchive(archive);
    const watermark = out.watermarkMs > 0 ? new Date(Math.max(out.watermarkMs, state?.watermark?.getTime() ?? 0)) : (state?.watermark ?? null);
    await writeMirrorState(archive, {
      syncedAt: now, watermark, mode, prefixes, lastError: null, trimRevision: trimRevisionFor(archive),
      advisoryCount: counts.advisories, affectedCount: counts.affected,
      ...(upstream ? { upstreamModified: upstream } : {}),
    });
    return { archive, outcome: "synced", mode, records: out.records, stored: out.stored, removed: out.removed, skipped: out.skipped, asOf: now.toISOString() };
  } catch (err: unknown) {
    const message = err instanceof Error ? err.message : String(err);
    log.warn(`osv mirror: ${archive} sync failed: ${message}`);
    // The previous `syncedAt` stays, so the archive does not claim to be current
    // over a run that did not finish, and the data it already holds keeps
    // answering until it ages out.
    //
    // EXSIEM-106-003: the COUNTS are re-read, which they were not. A full sync
    // writes into the live tables as it reads the archive, so a run that fails
    // part-way has changed what is stored — and the state row went on reporting
    // the previous run's advisory_count. The mirror's own description of how much
    // it holds has to be the amount it actually holds, or the status screen and
    // every freshness decision are reading a number about a different database.
    const counts = await recountArchive(archive).catch(() => null);
    await writeMirrorState(archive, {
      lastError: message.slice(0, 500),
      ...(counts ? { advisoryCount: counts.advisories, affectedCount: counts.affected } : {}),
    }).catch(() => undefined);
    return { archive, outcome: "failed", detail: message };
  }
}

// ── Import directory ───────────────────────────────────────────────────────────

/** The archive an OSV zip belongs to: the most common ecosystem base across a sample of its records. */
/** How many records are read to decide which bucket a file is: spread over the whole archive, not its first entries. */
const INFER_SAMPLE = 400;

/**
 * Which OSV bucket a zip is. Nothing inside a file names it, and the bucket is the
 * unit of sync state, so this has to be decided from the records — and the obvious
 * way (the ecosystem most entries carry) is wrong on real data: OSV's `openSUSE`
 * bucket holds 14,703 records that all carry `openSUSE:*` entries, 4,104 of which
 * ALSO carry `SUSE:*` entries (and the `SUSE` bucket holds those same 4,104), and a
 * count over the first entries sorts the shared advisories first, so the openSUSE
 * file read as `SUSE`. It was then stamped as the SUSE archive's sync, and every tick
 * the two files would have displaced each other's state. What identifies a bucket is
 * the archive that is in (nearly) EVERY record: counted per record, over a sample
 * spread across the whole file. Two archives present in every sampled record is the
 * one case content cannot settle; there the file's own name (`openSUSE.zip`) does,
 * and without it the file is refused with the reason instead of guessed at.
 */
export async function inferArchive(zip: ZipArchive, fileName = ""): Promise<{ archive: string } | { error: string }> {
  const none = { error: "no OSV advisory records found in this file" };
  const jsons = zip.entries.filter((e) => e.name.toLowerCase().endsWith(".json"));
  if (jsons.length === 0) return none;
  const stride = Math.max(1, Math.ceil(jsons.length / INFER_SAMPLE));
  const records = new Map<string, number>();
  for (let i = 0; i < jsons.length; i += stride) {
    let rec: any;
    try { rec = JSON.parse((await zip.read(jsons[i])).toString("utf8")); } catch { continue; }
    const here = new Set<string>();
    for (const a of Array.isArray(rec?.affected) ? rec.affected : []) {
      const eco = typeof a?.package?.ecosystem === "string" ? archiveForEcosystem(a.package.ecosystem) : "";
      if (eco) here.add(eco);
    }
    for (const eco of here) records.set(eco, (records.get(eco) ?? 0) + 1);
  }
  if (records.size === 0) return none;
  const ranked = [...records].sort((x, y) => y[1] - x[1] || x[0].localeCompare(y[0]));
  const top = ranked[0][1];
  const tied = ranked.filter(([, n]) => n === top).map(([k]) => k);
  if (tied.length === 1) return { archive: tied[0] };
  const stem = fileName.replace(/\.zip$/i, "").replace(/[_-]+/g, " ").trim().toLowerCase();
  const named = tied.find((k) => k.toLowerCase() === stem);
  return named
    ? { archive: named }
    : { error: `this file holds ${tied.join(" and ")} records in equal measure; name it after the archive it came from (${tied[0]}.zip) so it is attributed correctly` };
}

export async function importDirectory(cfg: OsvMirrorConfig, prefixes: string[], now: Date): Promise<ArchiveReport[]> {
  const reports: ArchiveReport[] = [];
  let names: string[];
  try {
    names = (await readdir(cfg.importDir)).filter((n) => n.toLowerCase().endsWith(".zip")).sort();
  } catch {
    return reports; // no directory means no air-gapped import in use
  }
  const states = await readMirrorStates();
  for (const name of names) {
    const path = join(cfg.importDir, name);
    // A symlink could point anywhere on the host; only regular files are read.
    const info = await lstat(path).catch(() => null);
    if (!info || !info.isFile()) { reports.push({ archive: name, outcome: "skipped", detail: "not a regular file" }); continue; }
    let zip: ZipArchive | null = null;
    // Hoisted so the catch below knows WHICH archive a part-way import touched
    // (EXSIEM-106-003); null until the file's bucket is settled.
    let archiveOfFile: string | null = null;
    try {
      zip = await openZip(path);
      const inferred = await inferArchive(zip, name);
      if ("error" in inferred) { reports.push({ archive: name, outcome: "failed", detail: inferred.error }); continue; }
      const archive = inferred.archive;
      archiveOfFile = archive;
      const mine = prefixes.filter((p) => archiveForEcosystem(p).toLowerCase() === archive.toLowerCase());
      if (mine.length === 0) {
        reports.push({ archive, outcome: "skipped", detail: `${name}: no ${archive} ecosystem is mirrored (set OSV_MIRROR_ECOSYSTEMS, or register a host that runs it)` });
        continue;
      }
      const signature = `import:${info.size}:${Math.floor(info.mtimeMs)}`;
      const prior = states.find((s) => s.archive.toLowerCase() === archive.toLowerCase());
      if (prior?.upstreamModified === signature && !prefixesGrew(prior.prefixes, mine) && (prior.trimRevision ?? 0) >= trimRevisionFor(archive)) {
        reports.push({ archive, outcome: "fresh", detail: `${name} was already imported` });
        continue;
      }
      await writeMirrorState(archive, { attemptedAt: now });
      setProgress(archive, "importing");
      const out = await ingestZip(zip, archive, mine);
      if (prior && prefixesShrank(prior.prefixes, mine)) await pruneArchive(archive, mine);
      const counts = await recountArchive(archive);
      // As of the newest advisory in the file, never later than now (see header).
      const asOfMs = out.watermarkMs > 0 ? Math.min(out.watermarkMs, now.getTime()) : 0;
      await writeMirrorState(archive, {
        syncedAt: asOfMs > 0 ? new Date(asOfMs) : null, watermark: asOfMs > 0 ? new Date(out.watermarkMs) : null,
        mode: "import", prefixes: mine, lastError: null, upstreamModified: signature, trimRevision: trimRevisionFor(archive),
        advisoryCount: counts.advisories, affectedCount: counts.affected,
      });
      reports.push({ archive, outcome: "synced", mode: "import", records: out.records, stored: out.stored, removed: out.removed, skipped: out.skipped, asOf: asOfMs > 0 ? new Date(asOfMs).toISOString() : undefined, detail: name });
    } catch (err: unknown) {
      const message = err instanceof Error ? err.message : String(err);
      log.warn(`osv mirror: import of ${name} failed: ${message}`);
      // EXSIEM-106-003: an import that ingested part of a file before failing —
      // including on the unreadable-records threshold — has changed the live
      // tables, so the state's counts are re-read here as they are on the
      // network path. `syncedAt` is untouched, so the archive keeps whatever
      // age it had and does not claim this run.
      const counts = archiveOfFile ? await recountArchive(archiveOfFile).catch(() => null) : null;
      if (archiveOfFile && counts) {
        await writeMirrorState(archiveOfFile, {
          lastError: message.slice(0, 500), advisoryCount: counts.advisories, affectedCount: counts.affected,
        }).catch(() => undefined);
      }
      reports.push({ archive: archiveOfFile ?? name, outcome: "failed", detail: message });
    } finally {
      await zip?.close().catch(() => undefined);
    }
  }
  return reports;
}

// ── The run ────────────────────────────────────────────────────────────────────

async function withClusterLock<T>(fn: () => Promise<T>): Promise<{ ran: true; value: T } | { ran: false }> {
  const client = await pool.connect();
  try {
    const res = await client.query("SELECT pg_try_advisory_lock(hashtext($1)) AS ok", [LOCK_NAME]);
    if (!res.rows?.[0]?.ok) return { ran: false };
    try {
      return { ran: true, value: await fn() };
    } finally {
      await client.query("SELECT pg_advisory_unlock(hashtext($1))", [LOCK_NAME]).catch(() => undefined);
    }
  } finally {
    client.release();
  }
}

/** The prefixes a sync would mirror right now, and the ecosystems the fleet runs. */
export async function selectPrefixes(cfg: OsvMirrorConfig, fleet?: () => Promise<string[]>): Promise<{ prefixes: string[]; fleet: string[] }> {
  const eco = cfg.auto ? await (fleet ?? fleetEcosystemsFromDb)().catch(() => [] as string[]) : [];
  return { prefixes: effectivePrefixes(cfg, eco), fleet: eco };
}

export async function currentPrefixes(cfg: OsvMirrorConfig, fleet?: () => Promise<string[]>): Promise<string[]> {
  return (await selectPrefixes(cfg, fleet)).prefixes;
}

/** Notices this job if a run never finishes, and lets the next tick run it (server/cycleWatch.ts). */
const _watch_osv_mirror_sync = cycleWatch("osv-mirror-sync", { limitMs: LONG_CYCLE_LIMIT_MS });
export async function syncMirror(trigger: SyncReport["trigger"], deps: SyncDeps = {}): Promise<SyncReport> {
  const startedAt = new Date();
  const cfg = deps.config ?? readOsvMirrorConfig();
  const report: SyncReport = { trigger, startedAt: startedAt.toISOString(), finishedAt: startedAt.toISOString(), prefixes: [], archives: [] };
  const finish = (r: SyncReport): SyncReport => { r.finishedAt = new Date().toISOString(); lastReport = r; return r; };

  if (!cfg.enabled) return finish({ ...report, notRun: "the mirror is switched off (OSV_MIRROR_ENABLED=false)" });
  if (_watch_osv_mirror_sync.busy(running)) return finish({ ...report, notRun: "a sync is already running on this node" });
  running = true;
  try {
    await ensureOsvMirrorSchema();
    const body = async (): Promise<SyncReport> => {
      const { prefixes, fleet } = await selectPrefixes(cfg, deps.fleetEcosystems);
      report.prefixes = prefixes;
      const now = (deps.now ?? (() => new Date()))();
      // The import directory first: it is the only source an offline manager has.
      report.archives.push(...await importDirectory(cfg, prefixes, now));
      if (prefixes.length === 0) {
        report.notRun = report.archives.length > 0 ? undefined : "no ecosystem is selected yet: register a Linux host, or set OSV_MIRROR_ECOSYSTEMS";
        return report;
      }
      const states = await readMirrorStates();
      const fetchFn: FetchFn = deps.fetchFn ?? ((url, init) => fetch(url, init));
      const byArchive = new Map<string, string[]>();
      for (const p of prefixes) {
        const a = archiveForEcosystem(p);
        byArchive.set(a, [...(byArchive.get(a) ?? []), p]);
      }
      const importedNow = new Set(report.archives.filter((r) => r.outcome === "synced").map((r) => r.archive.toLowerCase()));
      const fleetArchives = new Set(fleet.map((e) => archiveForEcosystem(e).toLowerCase()));
      for (const archive of orderArchives([...byArchive.keys()], fleetArchives)) {
        const mine = byArchive.get(archive) ?? [];
        if (importedNow.has(archive.toLowerCase())) continue;
        const state = states.find((s) => s.archive.toLowerCase() === archive.toLowerCase());
        report.archives.push(await syncArchive(archive, mine, state, cfg, fetchFn, now, trigger === "manual", deps.freeBytes ?? statfsFree));
      }
      return report;
    };
    if (deps.skipClusterLock) return finish(await body());
    const locked = await withClusterLock(body);
    if (!locked.ran) return finish({ ...report, notRun: "a sync is already running on another node" });
    return finish(locked.value);
  } catch (err: unknown) {
    const message = err instanceof Error ? err.message : String(err);
    log.warn(`osv mirror: sync run failed: ${message}`);
    return finish({ ...report, notRun: `the sync could not start: ${message}` });
  } finally {
    running = false;
    progress = null;
    clearMirrorStateMemo();
  }
}

// ── Scheduler ──────────────────────────────────────────────────────────────────

/**
 * Check, every 15 minutes, whether any archive is due, and sync it. Cheap when
 * nothing is: one small read of the state table and a directory listing. The
 * caller owns leader election (a cluster-wide singleton, like the report
 * scheduler); the advisory lock is the second line, not the first.
 */
export function startOsvMirrorScheduler(opts: { tickMs?: number; firstTickMs?: number } = {}): () => void {
  let stopped = false;
  const tick = (trigger: SyncReport["trigger"]) => {
    if (stopped) return;
    syncMirror(trigger).then((r) => {
      const synced = r.archives.filter((a) => a.outcome === "synced").length;
      const failed = r.archives.filter((a) => a.outcome === "failed").length;
      if (synced > 0 || failed > 0) log.info(`osv mirror: ${synced} archive(s) synced, ${failed} failed`);
    }).catch((err) => log.warn(`osv mirror: scheduled sync threw: ${err instanceof Error ? err.message : String(err)}`));
  };
  const first = setTimeout(() => tick("boot"), opts.firstTickMs ?? FIRST_TICK_MS);
  const timer = setInterval(() => tick("schedule"), opts.tickMs ?? SCHEDULER_TICK_MS);
  first.unref();
  timer.unref();
  return () => { stopped = true; clearTimeout(first); clearInterval(timer); };
}

export async function importDirectoryExists(cfg: OsvMirrorConfig): Promise<boolean> {
  try { return (await stat(cfg.importDir)).isDirectory(); } catch { return false; }
}
