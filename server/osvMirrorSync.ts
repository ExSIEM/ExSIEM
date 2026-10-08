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
  applyAdvisoryBatch, ensureOsvMirrorSchema, pruneArchive, readMirrorStates, recountArchive, trimAdvisory, writeMirrorState,
  type MirrorStateRow, type TrimmedAdvisory,
} from "./osvMirrorStore";
import {
  archiveForEcosystem, effectivePrefixes, FIRST_TICK_MS, matchesAnyPrefix, orderArchives, readOsvMirrorConfig, RETRY_BACKOFF_MS, type OsvMirrorConfig,
} from "./osvMirrorConfig";
import { clearMirrorStateMemo } from "./osvMirrorLookup";
import { mapOsToEcosystem } from "./vulnScanner";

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

interface IngestOutcome { records: number; stored: number; removed: number; watermarkMs: number }

class Ingestor {
  private upserts: TrimmedAdvisory[] = [];
  private deletes: string[] = [];
  records = 0;
  stored = 0;
  removed = 0;
  watermarkMs = 0;

  constructor(
    private readonly archive: string,
    private readonly prefixes: readonly string[],
    /** Ids that cannot already be stored (first sync): skip the delete round trips. */
    private readonly emptyArchive: boolean,
  ) {}

  async add(raw: unknown, fallbackId: string): Promise<void> {
    this.records++;
    const rec = raw !== null && typeof raw === "object" ? raw as Record<string, unknown> : {};
    const modified = Date.parse(String(rec.modified ?? ""));
    if (Number.isFinite(modified) && modified > this.watermarkMs) this.watermarkMs = modified;
    const trimmed = trimAdvisory(raw, this.prefixes, this.archive);
    if (trimmed) this.upserts.push(trimmed);
    else if (!this.emptyArchive) this.deletes.push(typeof rec.id === "string" && rec.id ? rec.id : fallbackId);
    if (this.upserts.length + this.deletes.length >= BATCH_ADVISORIES) await this.flush();
  }

  async flush(): Promise<void> {
    if (this.upserts.length === 0 && this.deletes.length === 0) return;
    const r = await applyAdvisoryBatch(this.archive, this.upserts, this.deletes);
    this.stored += r.advisories;
    this.removed += r.deleted;
    this.upserts = [];
    this.deletes = [];
    if (progress) progress.records = this.records;
  }

  async done(): Promise<IngestOutcome> {
    await this.flush();
    return { records: this.records, stored: this.stored, removed: this.removed, watermarkMs: this.watermarkMs };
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
      if (err instanceof SyntaxError) { log.warn(`osv mirror: ${entry.name} is not valid JSON; skipped`); continue; }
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
        if (res.status === 404) { await ing.add({ id: row.id, modified: new Date(row.modifiedMs).toISOString() }, row.id); continue; }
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
  const due = !state || !state.syncedAt || force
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
    if (state?.watermark && !prefixesGrew(state.prefixes, prefixes)) {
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
      syncedAt: now, watermark, mode, prefixes, lastError: null,
      advisoryCount: counts.advisories, affectedCount: counts.affected,
      ...(upstream ? { upstreamModified: upstream } : {}),
    });
    return { archive, outcome: "synced", mode, records: out.records, stored: out.stored, removed: out.removed, asOf: now.toISOString() };
  } catch (err: unknown) {
    const message = err instanceof Error ? err.message : String(err);
    log.warn(`osv mirror: ${archive} sync failed: ${message}`);
    // The previous data stays in place and keeps answering until it ages out.
    await writeMirrorState(archive, { lastError: message.slice(0, 500) }).catch(() => undefined);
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
    try {
      zip = await openZip(path);
      const inferred = await inferArchive(zip, name);
      if ("error" in inferred) { reports.push({ archive: name, outcome: "failed", detail: inferred.error }); continue; }
      const archive = inferred.archive;
      const mine = prefixes.filter((p) => archiveForEcosystem(p).toLowerCase() === archive.toLowerCase());
      if (mine.length === 0) {
        reports.push({ archive, outcome: "skipped", detail: `${name}: no ${archive} ecosystem is mirrored (set OSV_MIRROR_ECOSYSTEMS, or register a host that runs it)` });
        continue;
      }
      const signature = `import:${info.size}:${Math.floor(info.mtimeMs)}`;
      const prior = states.find((s) => s.archive.toLowerCase() === archive.toLowerCase());
      if (prior?.upstreamModified === signature && !prefixesGrew(prior.prefixes, mine)) {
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
        mode: "import", prefixes: mine, lastError: null, upstreamModified: signature,
        advisoryCount: counts.advisories, affectedCount: counts.affected,
      });
      reports.push({ archive, outcome: "synced", mode: "import", records: out.records, stored: out.stored, removed: out.removed, asOf: asOfMs > 0 ? new Date(asOfMs).toISOString() : undefined, detail: name });
    } catch (err: unknown) {
      const message = err instanceof Error ? err.message : String(err);
      log.warn(`osv mirror: import of ${name} failed: ${message}`);
      reports.push({ archive: name, outcome: "failed", detail: message });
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

export async function syncMirror(trigger: SyncReport["trigger"], deps: SyncDeps = {}): Promise<SyncReport> {
  const startedAt = new Date();
  const cfg = deps.config ?? readOsvMirrorConfig();
  const report: SyncReport = { trigger, startedAt: startedAt.toISOString(), finishedAt: startedAt.toISOString(), prefixes: [], archives: [] };
  const finish = (r: SyncReport): SyncReport => { r.finishedAt = new Date().toISOString(); lastReport = r; return r; };

  if (!cfg.enabled) return finish({ ...report, notRun: "the mirror is switched off (OSV_MIRROR_ENABLED=false)" });
  if (running) return finish({ ...report, notRun: "a sync is already running on this node" });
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
