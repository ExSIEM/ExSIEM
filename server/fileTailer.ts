/**
 * Server-side file tailer — the `file_watch` log source, actually implemented.
 *
 * `file_watch` has been a declared source type (shared/schema.ts) and an EPS
 * accounting key (batchLogWriter.ts) since the beginning, but nothing in the tree
 * ever opened a file. On an appliance / all-in-one install — where the SIEM box
 * IS the box the logs land on (nginx access logs, an app's rotating JSON log, a
 * device's SCP/rsync drop directory) — the only advertised path to ingest them
 * was a label in a dropdown. This module makes it real.
 *
 * What separates this from a `fs.watch` + `readFile` toy:
 *
 *  1. IDENTITY IS (dev, inode), NOT PATH. logrotate renames `app.log` →
 *     `app.log.1` and creates a fresh `app.log`. A path-keyed tailer either
 *     re-reads the whole new file (duplicates) or keeps its old offset into a
 *     file that is now 0 bytes (silently skips everything until the new file
 *     passes the old size). We compare (dev, ino) every cycle. On a change we
 *     first try to FINISH THE ROTATED FILE — resolving it by scanning the
 *     directory for our tracked inode — so the tail written between our last read
 *     and the rename is not lost. When it can't be resolved (logrotate
 *     `compress` without `delaycompress` gzips it immediately, which creates a
 *     new inode) we count and log the exact number of unrecoverable bytes rather
 *     than pretending nothing happened.
 *
 *  2. TRUNCATION IS A DISTINCT CASE. `copytruncate` keeps the inode and resets
 *     the size to 0. size < offset ⇒ truncated ⇒ restart at 0.
 *
 *  3. OFFSETS SURVIVE RESTART. The registry is persisted to disk as JSON
 *     (atomic tmp+rename). Without it, every restart either re-ingests whole
 *     files (duplicate events, wrecked baselines) or jumps to EOF (a permanent
 *     hole across the restart window).
 *
 *  4. NO PARTIAL LINES. Lines are split on the RAW BYTE stream at 0x0A, so a
 *     multi-byte UTF-8 character can never be cut in half by a chunk boundary,
 *     and a trailing line with no newline is held in a per-file remainder buffer
 *     until its terminator arrives. Crucially the PERSISTED offset excludes the
 *     held remainder — otherwise a restart while a line is half-written silently
 *     drops that line forever.
 *
 *  5. BOUNDED WORK PER CYCLE. Reads are chunked and yield to the event loop with
 *     setImmediate between chunks (the same courtesy the HTTP ingest path pays),
 *     so a 2 GB append from a `cat` into a watched file cannot stall the API.
 *
 *  6. THE OFFSET IS A WATERMARK, SO IT NEVER ADVANCES PAST AN EVENT THAT DID NOT
 *     LAND. Reading bytes and ingesting them are separate steps: readRange()
 *     moves the offset, flushEvents() does the ingesting, and a failure in
 *     between (Postgres down, ingest lane saturated) would otherwise leave the
 *     watermark past lines that were never stored — a hole that persists to disk
 *     five seconds later and survives every restart. Every file touched since the
 *     last successful flush keeps a FlushAnchor; a failed flush rewinds to it and
 *     re-reads. Duplicates on retry are the acceptable half of at-least-once.
 *
 *  7. THE PATH ALLOWLIST IS A SECURITY CONTROL, NOT A CONVENIENCE. A tenant admin
 *     who can set `path_glob` would otherwise be able to make the SIEM read
 *     /etc/shadow, ~/.ssh/id_rsa, or the SIEM's own .env — and then read the
 *     contents back out of the log search UI. That is arbitrary file disclosure
 *     as a feature. Every candidate path is resolved (realpath, so a symlink
 *     planted inside an allowed directory cannot escape) and re-checked against
 *     FILE_WATCH_ALLOWED_ROOTS (default /var/log) before it is ever opened.
 *
 * Config lives in the runtime-created `file_watch_sources` table (see
 * CREATE_TABLE_SQL). Multiline joining accepts an operator regex, which is gated
 * through isSafeRegex() from customParserEngine — the same ReDoS guard this
 * project already applies to every user-supplied pattern.
 *
 * CLUSTERING: this is a SINGLETON. Two workers tailing the same file both read
 * the same bytes and both ingest them. Start it on one node/worker only (the
 * orchestrator gates it the way startEdrCollectors() is gated).
 *
 * Env:
 *   FILE_WATCH_ENABLED=false            disable entirely (default: enabled)
 *   FILE_WATCH_ALLOWED_ROOTS=/var/log:/opt/app/logs   ':'-separated allowlist
 *                                       ('*' disables the guard — do not)
 *   FILE_WATCH_STATE_PATH               offset registry file
 *   FILE_WATCH_MAX_BYTES_PER_CYCLE      per-file read budget per cycle (default 4 MiB)
 *   FILE_WATCH_DISCOVERY_MS             glob re-scan interval (default 30s)
 *
 * #StumpIndustriesLLC;)
 */

import { promises as fsp, watch as fsWatch, type FSWatcher } from "fs";
import path from "path";
import os from "os";
import { randomUUID, createHash } from "crypto";
import { constants as fsConstants } from "fs";
import { db } from "./db";
import { sql } from "drizzle-orm";
import { createChildLogger } from "./logger";
import { batchLogWriter } from "./batchLogWriter";
import { isSafeRegex } from "./customParserEngine";
import { processIngestedLogs, type IngestableLog } from "./routes";

const log = createChildLogger("file-tailer");

const HOSTNAME = os.hostname();

// ── Tunables / bounds ────────────────────────────────────────────────────────

const ENABLED = process.env.FILE_WATCH_ENABLED !== "false";
/** Per-file, per-cycle read budget. One huge append is spread over cycles rather
 *  than read in a single burst that would pin the loop and the batch writer. */
const MAX_BYTES_PER_CYCLE = Math.max(
  64 * 1024,
  parseInt(process.env.FILE_WATCH_MAX_BYTES_PER_CYCLE ?? "", 10) || 4 * 1024 * 1024,
);
/** Single pread size. Between chunks we setImmediate. */
const READ_CHUNK = 256 * 1024;
/** A "line" longer than this is emitted truncated rather than buffered forever —
 *  a binary file (or a file with no newlines at all) would otherwise grow the
 *  remainder buffer until the process dies. */
const MAX_LINE_BYTES = 1024 * 1024;
/** Events handed to processIngestedLogs per call. */
const FLUSH_BATCH = 1_000;
const DISCOVERY_MS = Math.max(5_000, parseInt(process.env.FILE_WATCH_DISCOVERY_MS ?? "", 10) || 30_000);
const DEFAULT_POLL_MS = 2_000;
const MIN_POLL_MS = 250;
const MAX_POLL_MS = 300_000;
/** Bounded directory walk — a glob rooted too high must not turn into a full
 *  filesystem crawl on every discovery tick. */
const MAX_GLOB_DEPTH = 12;
const MAX_GLOB_ENTRIES = 50_000;
const MAX_FILES_PER_SOURCE = 1_000;
const MAX_GLOB_LENGTH = 512;
const MAX_GLOB_WILDCARDS = 16;
/** Registry hygiene: forget files not seen for this long, and hard-cap the map. */
const REGISTRY_TTL_MS = 7 * 24 * 60 * 60 * 1000;
const MAX_REGISTRY_ENTRIES = 20_000;
/** fs.watch handles are a finite kernel resource (inotify watches). */
const MAX_WATCHED_DIRS = 256;
/** A held multiline event is emitted after this much quiet so the last stack
 *  trace in a file isn't stranded until the next unrelated write. */
const MULTILINE_IDLE_FLUSH_MS = 2_000;
const MULTILINE_DEFAULT_MAX_LINES = 500;
const MULTILINE_DEFAULT_MAX_BYTES = 64 * 1024;
/** Debounce for fs.watch storms (an active log file fires per write). */
const WATCH_DEBOUNCE_MS = 120;
const STATE_PERSIST_MS = 5_000;
/**
 * Bytes of the file HEAD kept as a content fingerprint. `size < offset` only
 * catches a truncation the poll happens to observe while the file is still
 * short; an app that writes more than the old size between two polls regrows
 * it PAST the offset, the inode is unchanged, and the tailer resumes at the old
 * position inside brand-new content. Measured with copytruncate + a 600-byte
 * rewrite of a 20-byte file: the first line's opening 20 bytes were never
 * ingested and its tail landed as a bare "xxxxxxxx…" event — 0 drops, 0 errors.
 * Comparing the first bytes to what was there at the last reset catches it.
 *
 * WHAT IT CANNOT CATCH, stated so nobody assumes otherwise: a rewrite whose
 * first 256 bytes are byte-identical to the previous content — a log that
 * always opens with the same banner line, or a file rewritten with the same
 * leading records. No prefix fingerprint can see that; only hashing the entire
 * consumed region would, at a cost that scales with every active file's size on
 * every poll. Filebeat's file-identity fingerprint has the same blind spot.
 */
const HEAD_FINGERPRINT_BYTES = 256;

const ALLOWED_ROOTS_RAW = process.env.FILE_WATCH_ALLOWED_ROOTS ?? "/var/log";
/** Directories the process writes its OWN logs to (see server/logger.ts); excluded unconditionally. */
const OWN_LOG_DIRS = Array.from(new Set([
  "/var/log/exsiem",
  path.join(process.cwd(), "logs"),
  (process.env.EXSIEM_LOG_DIR ?? "").trim(),
].filter(Boolean).map((d) => path.resolve(d))));
const ALLOW_ANY_PATH = ALLOWED_ROOTS_RAW.trim() === "*";
const ALLOWED_ROOTS = ALLOW_ANY_PATH
  ? []
  : ALLOWED_ROOTS_RAW.split(":").map((r) => r.trim()).filter(Boolean).map((r) => path.resolve(r));

/** Read-only open that refuses a symlinked final component where the platform
 *  supports it (see the open() call in readRange for why that matters). */
const READ_OPEN_FLAGS = fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW ?? 0);

const STATE_PATH =
  process.env.FILE_WATCH_STATE_PATH ?? path.join(process.cwd(), ".exsiem-state", "file-tailer-offsets.json");

/**
 * Encodings this tailer can actually read CORRECTLY — not the set Buffer knows.
 *
 * Lines are split on the raw byte stream at 0x0A (see extractLines), which is
 * only sound for encodings where 0x0A cannot appear as a byte of a multi-byte
 * character and where a line terminator is a single 0x0A byte. That is true of
 * UTF-8 (continuation bytes are all ≥ 0x80), latin1 and ascii — and FALSE of
 * utf16le/ucs2, where "\n" is the two bytes 0A 00 and where a lone 0x0A is one
 * half of any character in U+0A00–U+0AFF. Offering utf16le would split lines in
 * the middle of characters and leave a stray NUL on every line: a silently
 * corrupted feed that still reports as healthy. Refuse the encoding instead
 * (validateFileWatchConfig returns the reason) rather than accept a config we
 * cannot honor.
 */
const VALID_ENCODINGS = new Set<BufferEncoding>(["utf8", "utf-8" as BufferEncoding, "latin1", "ascii"]);

// ── Stats ────────────────────────────────────────────────────────────────────

export const fileTailerStats = {
  running: false,
  sourcesLoaded: 0,
  filesTracked: 0,
  registryEntries: 0,
  cyclesRun: 0,
  bytesRead: 0,
  linesEmitted: 0,
  eventsAccepted: 0,
  eventsDropped: 0,
  rotationsDetected: 0,
  truncationsDetected: 0,
  rotatedTailsRecovered: 0,
  /** Bytes we KNOW we could not read after a rotation (the rotated file was gone
   *  or already compressed). Surfaced, never hidden — a tailer that quietly loses
   *  the tail of every rotated file is worse than no tailer at all. */
  rotatedTailBytesLost: 0,
  /** Bytes rewound because the events read from them never reached the pipeline.
   *  They are re-read on the next cycle (at-least-once), so this is a duplicate
   *  risk, not a loss — the opposite trade from rotatedTailBytesLost. */
  bytesRewoundAfterFlushFailure: 0,
  /** Reads whose offset could NOT be rewound after a flush failure because the
   *  file rotated underneath us in the same cycle. THIS is real loss, and it is
   *  the number an operator must see. */
  eventsLostOnFlushFailure: 0,
  /** Events the batch writer refused to hold (ingest lane full, durable spool
   *  off). Triggers a rewind — the file is the durable buffer, so re-reading is
   *  the correct recovery. Persistently non-zero means INGEST_SPOOL_ENABLED=true
   *  or more ingest capacity is needed. */
  eventsLostToBackpressure: 0,
  oversizedLinesTruncated: 0,
  multilineJoins: 0,
  multilineCapHits: 0,
  pathRejections: 0,
  readErrors: 0,
  watchErrors: 0,
  flushFailures: 0,
  lastCycleAt: null as string | null,
  lastError: null as string | null,
};

export function getFileTailerStats() {
  return { ...fileTailerStats, allowedRoots: ALLOW_ANY_PATH ? ["*"] : ALLOWED_ROOTS, statePath: STATE_PATH };
}

// ── Schema (runtime-ensured; shared/schema.ts is not ours to edit) ───────────

const CREATE_TABLE_SQL = `
  CREATE TABLE IF NOT EXISTS file_watch_sources (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id           TEXT NOT NULL,
    name                TEXT NOT NULL,
    path_glob           TEXT NOT NULL,
    source_label        TEXT,
    multiline_pattern   TEXT,
    multiline_max_lines INT DEFAULT 500,
    multiline_max_bytes INT DEFAULT 65536,
    enabled             BOOLEAN DEFAULT true,
    encoding            TEXT DEFAULT 'utf8',
    start_at            TEXT DEFAULT 'end',
    exclude_glob        TEXT,
    poll_interval_ms    INT DEFAULT 2000,
    last_error          TEXT,
    last_read_at        TIMESTAMPTZ,
    events_read         BIGINT DEFAULT 0,
    files_tracked       INT DEFAULT 0,
    created_at          TIMESTAMPTZ DEFAULT now(),
    updated_at          TIMESTAMPTZ DEFAULT now()
  );
`;

let _schemaReady: Promise<void> | null = null;

/** Lazy, idempotent, and memoized — mirrors edrCollectors.ensureSchema(). */
export function ensureFileWatchSchema(): Promise<void> {
  if (_schemaReady) return _schemaReady;
  _schemaReady = (async () => {
    try {
      await db.execute(sql.raw(CREATE_TABLE_SQL));
      await db.execute(
        sql.raw("CREATE INDEX IF NOT EXISTS idx_file_watch_sources_tenant ON file_watch_sources (tenant_id)"),
      );
      // Additive columns for installs created by an earlier revision of this
      // module. IF NOT EXISTS keeps it a no-op on a current schema.
      for (const col of [
        "multiline_max_lines INT DEFAULT 500",
        "multiline_max_bytes INT DEFAULT 65536",
        "start_at TEXT DEFAULT 'end'",
        "exclude_glob TEXT",
        "poll_interval_ms INT DEFAULT 2000",
        "last_error TEXT",
        "last_read_at TIMESTAMPTZ",
        "events_read BIGINT DEFAULT 0",
        "files_tracked INT DEFAULT 0",
        "events_dropped BIGINT DEFAULT 0",
      ]) {
        await db.execute(sql.raw(`ALTER TABLE file_watch_sources ADD COLUMN IF NOT EXISTS ${col}`));
      }
    } catch (err: any) {
      log.warn(`file_watch_sources table setup warning: ${err?.message ?? String(err)}`, { stack: err?.stack });
    }
  })();
  return _schemaReady;
}

// ── Source model + CRUD (tenant-scoped, always) ──────────────────────────────

export interface FileWatchSource {
  id: string;
  tenantId: string;
  name: string;
  pathGlob: string;
  sourceLabel: string | null;
  multilinePattern: string | null;
  multilineMaxLines: number;
  multilineMaxBytes: number;
  enabled: boolean;
  encoding: string;
  startAt: "end" | "beginning";
  excludeGlob: string | null;
  pollIntervalMs: number;
  lastError: string | null;
  lastReadAt: Date | null;
  eventsRead: number;
  /** Lines read from disk that the ingest gate then discarded (noise pattern,
   *  tenant drop rule, duplicate, EPS block). The offset moved past them, so
   *  they are gone; this is the only place that says so. */
  eventsDropped: number;
  filesTracked: number;
  createdAt: Date | null;
}

function rows(result: unknown): Record<string, unknown>[] {
  const r = result as any;
  return Array.isArray(r) ? r : (r?.rows ?? []);
}

function rowToSource(row: Record<string, unknown>): FileWatchSource {
  return {
    id: row.id as string,
    tenantId: row.tenant_id as string,
    name: row.name as string,
    pathGlob: row.path_glob as string,
    sourceLabel: (row.source_label as string | null) ?? null,
    multilinePattern: (row.multiline_pattern as string | null) ?? null,
    multilineMaxLines: Number(row.multiline_max_lines ?? MULTILINE_DEFAULT_MAX_LINES) || MULTILINE_DEFAULT_MAX_LINES,
    multilineMaxBytes: Number(row.multiline_max_bytes ?? MULTILINE_DEFAULT_MAX_BYTES) || MULTILINE_DEFAULT_MAX_BYTES,
    enabled: Boolean(row.enabled),
    encoding: (row.encoding as string | null) ?? "utf8",
    startAt: (row.start_at as string) === "beginning" ? "beginning" : "end",
    excludeGlob: (row.exclude_glob as string | null) ?? null,
    pollIntervalMs: Number(row.poll_interval_ms ?? DEFAULT_POLL_MS) || DEFAULT_POLL_MS,
    lastError: (row.last_error as string | null) ?? null,
    lastReadAt: row.last_read_at ? new Date(row.last_read_at as string) : null,
    eventsRead: Number(row.events_read ?? 0),
    eventsDropped: Number(row.events_dropped ?? 0),
    filesTracked: Number(row.files_tracked ?? 0),
    createdAt: row.created_at ? new Date(row.created_at as string) : null,
  };
}

export async function listFileWatchSources(tenantId: string): Promise<FileWatchSource[]> {
  await ensureFileWatchSchema();
  const r = await db.execute(
    sql`SELECT * FROM file_watch_sources WHERE tenant_id = ${tenantId} ORDER BY created_at DESC`,
  );
  return rows(r).map(rowToSource);
}

export async function getFileWatchSource(id: string, tenantId: string): Promise<FileWatchSource | null> {
  await ensureFileWatchSchema();
  const r = await db.execute(
    sql`SELECT * FROM file_watch_sources WHERE id = ${id} AND tenant_id = ${tenantId}`,
  );
  const list = rows(r);
  return list.length ? rowToSource(list[0]) : null;
}

export interface FileWatchSourceInput {
  tenantId: string;
  name: string;
  pathGlob: string;
  sourceLabel?: string | null;
  multilinePattern?: string | null;
  multilineMaxLines?: number | null;
  multilineMaxBytes?: number | null;
  enabled?: boolean;
  encoding?: string | null;
  startAt?: "end" | "beginning" | null;
  excludeGlob?: string | null;
  pollIntervalMs?: number | null;
}

/**
 * Validate a proposed watch config WITHOUT persisting it.
 *
 * Exposed so an operator can see, before enabling anything, exactly which files
 * a glob resolves to and whether their multiline regex was accepted. A watcher
 * that silently matches zero files (typo, wrong root, permissions) is the single
 * most common "the SIEM isn't collecting" support case, and the product should
 * answer it up front instead of leaving a green "enabled" toggle over nothing.
 */
export async function validateFileWatchConfig(input: {
  pathGlob: string;
  excludeGlob?: string | null;
  multilinePattern?: string | null;
  encoding?: string | null;
}): Promise<{ ok: boolean; errors: string[]; warnings: string[]; matchedFiles: string[]; truncated: boolean }> {
  const errors: string[] = [];
  const warnings: string[] = [];

  const globErr = validateGlobShape(input.pathGlob);
  if (globErr) errors.push(globErr);

  if (input.excludeGlob) {
    const exErr = validateGlobShape(input.excludeGlob);
    if (exErr) errors.push(`exclude_glob: ${exErr}`);
  }

  if (input.multilinePattern) {
    const mlErr = validateMultilinePattern(input.multilinePattern);
    if (mlErr) errors.push(mlErr);
  }

  if (input.encoding && !VALID_ENCODINGS.has(input.encoding as BufferEncoding)) {
    errors.push(`Unsupported encoding '${input.encoding}'. Supported: ${[...VALID_ENCODINGS].join(", ")}`);
  }

  if (!ALLOW_ANY_PATH) {
    const base = globStaticBase(input.pathGlob);
    if (!isWithinAllowedRoots(base)) {
      errors.push(
        `Path '${input.pathGlob}' resolves outside the allowed roots (${ALLOWED_ROOTS.join(", ")}). ` +
          `Set FILE_WATCH_ALLOWED_ROOTS on the SIEM host to widen it.`,
      );
    }
  } else {
    warnings.push(
      "FILE_WATCH_ALLOWED_ROOTS is '*' — this SIEM will read ANY path a tenant admin configures. " +
        "Narrow it to the directories that actually hold logs.",
    );
  }

  let matchedFiles: string[] = [];
  let truncated = false;
  if (errors.length === 0) {
    try {
      const found = await expandGlob(input.pathGlob, input.excludeGlob ?? null);
      matchedFiles = found.slice(0, 50);
      truncated = found.length > matchedFiles.length;
      if (found.length === 0) {
        warnings.push("This pattern currently matches no readable files. It will start collecting if/when files appear.");
      }
    } catch (err: any) {
      errors.push(`Could not scan for matching files: ${err?.message ?? String(err)}`);
    }
  }

  return { ok: errors.length === 0, errors, warnings, matchedFiles, truncated };
}

export async function createFileWatchSource(input: FileWatchSourceInput): Promise<FileWatchSource> {
  await ensureFileWatchSchema();
  const v = await validateFileWatchConfig({
    pathGlob: input.pathGlob,
    excludeGlob: input.excludeGlob,
    multilinePattern: input.multilinePattern,
    encoding: input.encoding,
  });
  // Reject rather than accept-and-silently-never-collect. A stored-but-broken
  // watcher renders as "enabled" in the UI and collects nothing forever.
  if (!v.ok) throw new Error(v.errors.join(" "));

  const r = await db.execute(sql`
    INSERT INTO file_watch_sources
      (tenant_id, name, path_glob, source_label, multiline_pattern, multiline_max_lines,
       multiline_max_bytes, enabled, encoding, start_at, exclude_glob, poll_interval_ms)
    VALUES
      (${input.tenantId}, ${input.name}, ${input.pathGlob}, ${input.sourceLabel ?? null},
       ${input.multilinePattern ?? null},
       ${clampInt(input.multilineMaxLines, 2, 5_000, MULTILINE_DEFAULT_MAX_LINES)},
       ${clampInt(input.multilineMaxBytes, 1_024, 1_048_576, MULTILINE_DEFAULT_MAX_BYTES)},
       ${input.enabled ?? true}, ${normalizeEncoding(input.encoding)},
       ${input.startAt === "beginning" ? "beginning" : "end"}, ${input.excludeGlob ?? null},
       ${clampInt(input.pollIntervalMs, MIN_POLL_MS, MAX_POLL_MS, DEFAULT_POLL_MS)})
    RETURNING *
  `);
  const created = rowToSource(rows(r)[0]);
  if (_running) void reloadSources();
  return created;
}

export async function updateFileWatchSource(
  id: string,
  tenantId: string,
  patch: Partial<FileWatchSourceInput>,
): Promise<FileWatchSource | null> {
  await ensureFileWatchSchema();
  const existing = await getFileWatchSource(id, tenantId);
  if (!existing) return null;

  const next = {
    pathGlob: patch.pathGlob ?? existing.pathGlob,
    excludeGlob: patch.excludeGlob !== undefined ? patch.excludeGlob : existing.excludeGlob,
    multilinePattern: patch.multilinePattern !== undefined ? patch.multilinePattern : existing.multilinePattern,
    encoding: patch.encoding ?? existing.encoding,
  };
  const v = await validateFileWatchConfig(next);
  if (!v.ok) throw new Error(v.errors.join(" "));

  const r = await db.execute(sql`
    UPDATE file_watch_sources SET
      name                = ${patch.name ?? existing.name},
      path_glob           = ${next.pathGlob},
      source_label        = ${patch.sourceLabel !== undefined ? patch.sourceLabel : existing.sourceLabel},
      multiline_pattern   = ${next.multilinePattern},
      multiline_max_lines = ${clampInt(patch.multilineMaxLines, 2, 5_000, existing.multilineMaxLines)},
      multiline_max_bytes = ${clampInt(patch.multilineMaxBytes, 1_024, 1_048_576, existing.multilineMaxBytes)},
      enabled             = ${patch.enabled ?? existing.enabled},
      encoding            = ${normalizeEncoding(next.encoding)},
      start_at            = ${patch.startAt ?? existing.startAt},
      exclude_glob        = ${next.excludeGlob},
      poll_interval_ms    = ${clampInt(patch.pollIntervalMs, MIN_POLL_MS, MAX_POLL_MS, existing.pollIntervalMs)},
      last_error          = NULL,
      updated_at          = now()
    WHERE id = ${id} AND tenant_id = ${tenantId}
    RETURNING *
  `);
  const list = rows(r);
  if (!list.length) return null;
  // `start_at` only ever applies at a file's FIRST sighting (tailFile seeds the
  // offset then and never looks at it again). So an operator who saved a source
  // with 'end', saw nothing arrive, and switched it to 'beginning' expecting a
  // backfill got nothing — the offset was already at EOF. Measured: the change
  // was written to the row and collected 0 lines. A changed start_at means
  // "start over under the new rule", so forget the offsets exactly as delete does.
  if (patch.startAt !== undefined && patch.startAt !== existing.startAt) {
    forgetSourceOffsets(id);
  }
  if (_running) void reloadSources();
  return rowToSource(list[0]);
}

/** Drop every offset (and its in-memory state) recorded for a source. */
function forgetSourceOffsets(sourceId: string): void {
  for (const key of Array.from(_registry.keys())) {
    if (_registry.get(key)?.sourceId !== sourceId) continue;
    _registry.delete(key);
    _live.delete(key);
    _inFlightAnchors.delete(key);
  }
  _registryDirty = true;
}

export async function deleteFileWatchSource(id: string, tenantId: string): Promise<boolean> {
  await ensureFileWatchSchema();
  const r = await db.execute(
    sql`DELETE FROM file_watch_sources WHERE id = ${id} AND tenant_id = ${tenantId} RETURNING id`,
  );
  const deleted = rows(r).length > 0;
  if (deleted) {
    // Drop this source's offset entries so re-creating it later starts clean
    // instead of resuming from a stale offset into an unrelated file.
    forgetSourceOffsets(id);
    if (_running) void reloadSources();
  }
  return deleted;
}

function clampInt(v: number | null | undefined, min: number, max: number, dflt: number): number {
  const n = typeof v === "number" ? v : NaN;
  if (!Number.isFinite(n)) return dflt;
  return Math.min(max, Math.max(min, Math.floor(n)));
}

function normalizeEncoding(enc: string | null | undefined): string {
  const e = (enc ?? "utf8").toLowerCase();
  return VALID_ENCODINGS.has(e as BufferEncoding) ? e : "utf8";
}

// ── Path safety ──────────────────────────────────────────────────────────────

/**
 * Is `p` inside one of the configured roots?
 *
 * The `root + sep` test matters: a plain `startsWith(root)` would accept
 * `/var/logGGG/../../etc/shadow`'s resolved form `/var/logGGG` as being under
 * `/var/log`. Resolve first, then require an exact match or a true path-segment
 * prefix.
 */
function isWithinAllowedRoots(p: string): boolean {
  const norm = path.resolve(p);
  // The SIEM's own log directory is never a tenant-ingestible source, whatever
  // the roots say. ExSIEM-audit-*.log / ExSIEM-security-*.log there are
  // process-wide — every tenant's audit events in one file — and the default
  // root (/var/log) contains /var/log/exsiem, so a tenant admin creating a
  // source with pathGlob /var/log/exsiem/ExSIEM-audit-*.log indexed every other
  // tenant's user ids, IPs and config changes into their own search.
  if (OWN_LOG_DIRS.some((d) => norm === d || norm.startsWith(d + path.sep))) return false;
  if (ALLOW_ANY_PATH) return true;
  return ALLOWED_ROOTS.some((root) => norm === root || norm.startsWith(root.endsWith(path.sep) ? root : root + path.sep));
}

/**
 * Final gate before any open(): resolve symlinks and re-check.
 *
 * Checking the pre-realpath path alone is not enough — anyone who can create a
 * file inside a watched directory (often the whole point of a log drop dir) can
 * plant `/var/log/drop/innocent.log -> /etc/shadow` and have the SIEM read it
 * into a searchable index. Re-checking the RESOLVED path closes that.
 */
async function resolveSafePath(p: string): Promise<string | null> {
  if (!isWithinAllowedRoots(p)) {
    fileTailerStats.pathRejections++;
    return null;
  }
  try {
    const real = await fsp.realpath(p);
    if (!isWithinAllowedRoots(real)) {
      fileTailerStats.pathRejections++;
      log.warn(`[FileWatch] refusing '${p}': it resolves to '${real}', outside the allowed roots (symlink escape)`);
      return null;
    }
    return real;
  } catch {
    return null; // vanished between discovery and open — normal for rotating logs
  }
}

// ── Glob ─────────────────────────────────────────────────────────────────────

function validateGlobShape(glob: string): string | null {
  if (!glob || typeof glob !== "string") return "path_glob is required.";
  if (glob.length > MAX_GLOB_LENGTH) return `path_glob exceeds ${MAX_GLOB_LENGTH} characters.`;
  if (!path.isAbsolute(glob)) return "path_glob must be an absolute path (e.g. /var/log/**/*.log).";
  if (glob.split("").filter((c) => c === "*" || c === "?").length > MAX_GLOB_WILDCARDS) {
    return `path_glob uses more than ${MAX_GLOB_WILDCARDS} wildcards.`;
  }
  if (glob.includes("\0")) return "path_glob contains a NUL byte.";
  // `..` is rejected outright rather than normalized: normalization would let a
  // glob whose STATIC base looks allowed expand into a parent directory.
  if (glob.split("/").includes("..")) return "path_glob must not contain '..'.";
  return null;
}

/** The longest leading directory that contains no wildcard — where the walk starts. */
function globStaticBase(glob: string): string {
  const segs = glob.split("/");
  const out: string[] = [];
  for (const seg of segs) {
    if (seg.includes("*") || seg.includes("?") || seg.includes("[") || seg.includes("{")) break;
    out.push(seg);
  }
  const base = out.join("/") || "/";
  // If the glob itself is a plain file path, the base is its directory.
  return base === glob ? path.dirname(glob) : base || "/";
}

/**
 * Translate a shell-style glob to an anchored RegExp.
 *
 * Hand-rolled because package.json is frozen (no minimatch/globby) — and because
 * the alternative, `RegExp(userString)`, would hand a tenant admin direct control
 * of a regex the tailer runs against every filesystem entry it walks. Here the
 * operator controls only which SHAPES appear; every atom emitted is a bounded
 * `[^/]`-class or a literal, and the input is a filesystem path, so there is no
 * catastrophic-backtracking surface. Supported: `**`, `*`, `?`, `[...]`, `{a,b}`.
 */
function globToRegExp(glob: string): RegExp {
  let re = "";
  let braceDepth = 0;
  let i = 0;
  while (i < glob.length) {
    const c = glob[i];
    if (c === "*") {
      if (glob[i + 1] === "*") {
        i += 2;
        if (glob[i] === "/") {
          // `a/**/b` must also match `a/b` — the optional group is what makes a
          // recursive glob match a file sitting directly in the base directory.
          re += "(?:[^/]+/)*";
          i++;
        } else {
          re += "[^\\0]*";
        }
        continue;
      }
      re += "[^/]*";
      i++;
      continue;
    }
    if (c === "?") { re += "[^/]"; i++; continue; }
    if (c === "[") {
      let j = i + 1;
      let cls = "";
      if (glob[j] === "!" || glob[j] === "^") { cls += "^"; j++; }
      for (; j < glob.length && glob[j] !== "]"; j++) {
        cls += /[\\\]^]/.test(glob[j]) ? "\\" + glob[j] : glob[j];
      }
      if (j >= glob.length || cls === "" || cls === "^") { re += "\\["; i++; continue; } // unterminated/empty → literal
      re += `[${cls}]`;
      i = j + 1;
      continue;
    }
    if (c === "{") { re += "(?:"; braceDepth++; i++; continue; }
    if (c === "}" && braceDepth > 0) { re += ")"; braceDepth--; i++; continue; }
    if (c === "," && braceDepth > 0) { re += "|"; i++; continue; }
    re += c.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    i++;
  }
  while (braceDepth-- > 0) re += ")"; // tolerate an unclosed '{'
  return new RegExp(`^${re}$`);
}

/**
 * The glob as a matcher that runs in time linear in the path.
 *
 * globToRegExp above is the reference for WHAT a glob means, but V8's regex
 * engine backtracks: every `*` becomes `[^/]*`, so a glob with k stars in one
 * segment is a degree-k polynomial in the name's length. A tenant admin's
 * `/var/log/journal/*0*0*0*0*0*0*0*x` against the hex-heavy journal file names
 * stalls the server's event loop for minutes — for every tenant — at the next
 * 30-second discovery tick (Semgrep detect-non-literal-regexp triage,
 * docs/SEMGREP_TRIAGE.md). This compiles the same grammar (`**`, `*`, `?`,
 * `[...]`, `{a,b}`, everything else literal) to a Thompson NFA and simulates
 * it: O(path length × glob length), no backtracking, whatever the glob.
 * tests/file-tailer-glob-linear-time.test.ts checks it against globToRegExp on
 * thousands of generated globs and paths.
 */
type GlobState =
  | { t: "char"; test: (c: string) => boolean; next: number }
  | { t: "split"; out: number[] }
  | { t: "match" };

function globMatcher(glob: string): { test(p: string): boolean } {
  const states: GlobState[] = [];
  const add = (st: GlobState): number => { states.push(st); return states.length - 1; };
  // Fragments are built back to front: each builder receives the state index
  // its fragment continues into and returns the fragment's entry state.
  type Builder = (next: number) => number;
  const notSlash = (c: string) => c !== "/";
  const notNul = (c: string) => c !== "\0";
  const star = (pred: (c: string) => boolean): Builder => (next) => {
    const loop = add({ t: "split", out: [] });
    const eat = add({ t: "char", test: pred, next: loop });
    (states[loop] as { out: number[] }).out.push(eat, next);
    return loop;
  };
  // (?:[^/]+/)* — zero or more whole directory segments.
  const segments: Builder = (next) => {
    const a = add({ t: "split", out: [] });
    const b = add({ t: "split", out: [] });
    const first = add({ t: "char", test: notSlash, next: b });
    const more = add({ t: "char", test: notSlash, next: b });
    const slash = add({ t: "char", test: (c) => c === "/", next: a });
    (states[a] as { out: number[] }).out.push(first, next);
    (states[b] as { out: number[] }).out.push(more, slash);
    return a;
  };
  const one = (test: (c: string) => boolean): Builder => (next) => add({ t: "char", test, next });
  const seq = (parts: Builder[]): Builder => (next) => {
    let at = next;
    for (let k = parts.length - 1; k >= 0; k--) at = parts[k](at);
    return at;
  };
  const alt = (branches: Builder[][]): Builder => (next) =>
    add({ t: "split", out: branches.map((b) => seq(b)(next)) });

  // Parse exactly as globToRegExp does, producing builders instead of regex text.
  const stack: Builder[][][] = [[[]]]; // groups → branches → parts
  const cur = () => { const g = stack[stack.length - 1]; return g[g.length - 1]; };
  let i = 0;
  while (i < glob.length) {
    const c = glob[i];
    if (c === "*") {
      if (glob[i + 1] === "*") {
        i += 2;
        if (glob[i] === "/") { cur().push(segments); i++; }
        else cur().push(star(notNul));
        continue;
      }
      cur().push(star(notSlash)); i++; continue;
    }
    if (c === "?") { cur().push(one(notSlash)); i++; continue; }
    if (c === "[") {
      let j = i + 1;
      let cls = "";
      if (glob[j] === "!" || glob[j] === "^") { cls += "^"; j++; }
      for (; j < glob.length && glob[j] !== "]"; j++) {
        cls += /[\\\]^]/.test(glob[j]) ? "\\" + glob[j] : glob[j];
      }
      if (j >= glob.length || cls === "" || cls === "^") { cur().push(one((x) => x === "[")); i++; continue; }
      // One character against a one-character class: no repetition, no backtracking.
      const re1 = new RegExp(`^[${cls}]$`);
      cur().push(one((x) => re1.test(x)));
      i = j + 1;
      continue;
    }
    if (c === "{") { stack.push([[]]); i++; continue; }
    if (c === "}" && stack.length > 1) { const g = stack.pop()!; cur().push(alt(g)); i++; continue; }
    if (c === "," && stack.length > 1) { stack[stack.length - 1].push([]); i++; continue; }
    cur().push(one((x) => x === c));
    i++;
  }
  while (stack.length > 1) { const g = stack.pop()!; cur().push(alt(g)); } // tolerate an unclosed '{'
  const accept = add({ t: "match" });
  const start = seq(stack[0][0])(accept);

  const closure = (set: Set<number>, from: number): void => {
    const todo = [from];
    while (todo.length) {
      const k = todo.pop()!;
      if (set.has(k)) continue;
      set.add(k);
      const st = states[k];
      if (st.t === "split") for (const o of st.out) todo.push(o);
    }
  };
  return {
    test(p: string): boolean {
      let now = new Set<number>();
      closure(now, start);
      // UTF-16 code units, as the (non-`u`) reference regex consumes them.
      for (let k = 0; k < p.length; k++) {
        const ch = p[k];
        const next = new Set<number>();
        for (const k of now) {
          const st = states[k];
          if (st.t === "char" && st.test(ch)) closure(next, st.next);
        }
        if (next.size === 0) return false;
        now = next;
      }
      return now.has(accept);
    },
  };
}

/**
 * Expand a glob into concrete, allowlist-approved file paths.
 *
 * Bounded on every axis (depth, entries scanned, results) so a pattern rooted at
 * `/` cannot turn the 30-second discovery tick into a full filesystem crawl.
 * Symlinked DIRECTORIES are never descended — that is both a loop guard and the
 * cheapest way to keep a walk from wandering outside the allowed roots.
 */
async function expandGlob(glob: string, excludeGlob: string | null): Promise<string[]> {
  const shapeErr = validateGlobShape(glob);
  if (shapeErr) throw new Error(shapeErr);

  const re = globMatcher(glob);
  const excludeRe = excludeGlob ? globMatcher(excludeGlob) : null;
  const base = globStaticBase(glob);
  if (!isWithinAllowedRoots(base)) {
    fileTailerStats.pathRejections++;
    return [];
  }

  const out: string[] = [];
  let scanned = 0;

  const walk = async (dir: string, depth: number): Promise<void> => {
    if (depth > MAX_GLOB_DEPTH || out.length >= MAX_FILES_PER_SOURCE || scanned >= MAX_GLOB_ENTRIES) return;
    let entries;
    try {
      entries = await fsp.readdir(dir, { withFileTypes: true });
    } catch {
      return; // unreadable/absent directory is not an error — it may appear later
    }
    for (const ent of entries) {
      if (out.length >= MAX_FILES_PER_SOURCE || ++scanned >= MAX_GLOB_ENTRIES) return;
      const full = path.join(dir, ent.name);
      if (ent.isDirectory()) {
        await walk(full, depth + 1);
      } else if (ent.isFile() || ent.isSymbolicLink()) {
        if (!re.test(full)) continue;
        if (excludeRe?.test(full)) continue;
        out.push(full);
      }
      // Symlinked directories are intentionally skipped (see doc comment).
    }
  };

  // A wildcard-free glob is just a path; stat it directly rather than walking.
  if (!/[*?[{]/.test(glob)) {
    try {
      const st = await fsp.stat(glob);
      if (st.isFile()) out.push(glob);
    } catch { /* not present yet */ }
    return out;
  }
  await walk(base, 0);
  return out;
}

// ── Multiline ────────────────────────────────────────────────────────────────

function validateMultilinePattern(pattern: string): string | null {
  // The project gates EVERY user-supplied regex through isSafeRegex; a multiline
  // start-pattern runs against every single line of every watched file, so an
  // accepted catastrophic pattern here is an ingest-wide denial of service, not
  // a slow query.
  if (!isSafeRegex(pattern)) {
    return `multiline_pattern rejected by the ReDoS guard (nested/overlapping unbounded quantifiers, or too many quantifiers): ${pattern.slice(0, 80)}`;
  }
  try {
    new RegExp(pattern);
  } catch (err: any) {
    return `multiline_pattern is not a valid regular expression: ${err?.message ?? String(err)}`;
  }
  return null;
}

// ── Offset registry ──────────────────────────────────────────────────────────

interface RegistryEntry {
  sourceId: string;
  path: string;
  dev: number;
  ino: number;
  /** Raw read position in the file (INCLUDES bytes held in the remainder). */
  offset: number;
  size: number;
  lastSeenMs: number;
  /** sha1 of the first `headLen` bytes as of the last offset reset; see
   *  HEAD_FINGERPRINT_BYTES. Absent for entries persisted before this existed. */
  head?: string;
  headLen?: number;
}

/** In-memory-only per-file state; deliberately NOT persisted (a remainder is by
 *  definition an unterminated line, and the persisted offset is rewound past it
 *  so a restart re-reads it from the file itself). */
interface LiveFileState {
  remainder: Buffer;
  mlLines: string[];
  mlBytes: number;
  mlUpdatedAt: number;
}

const _registry = new Map<string, RegistryEntry>();
const _live = new Map<string, LiveFileState>();
let _registryDirty = false;

/**
 * Where a file's read position stood at the last point its events were known to
 * be in the pipeline.
 *
 * A tailer's offset is a watermark, and the rule this repo has had to relearn
 * three times is that a watermark must not advance past records that were never
 * ingested. readRange() advances entry.offset as it consumes bytes, but the
 * events only reach the pipeline later, in flushEvents(). If that flush throws —
 * Postgres down, ingest queue unavailable — the offset is already past the lines
 * and the 5-second persist timer writes it to disk, so the very next cycle starts
 * AFTER data that was never stored. The file still holds those bytes; nothing but
 * the advanced watermark stops us from reading them again. So every file touched
 * since the last successful flush keeps an anchor, and a failed flush rewinds to
 * it. Duplicates on retry are the acceptable half of at-least-once; a hole is not.
 */
interface FlushAnchor {
  /** Offset of the byte after the last COMPLETE line already handed downstream. */
  offset: number;
  /** Identity at anchor time — a rewind into a different inode would be a rewind
   *  into a different FILE, which is worse than admitting the loss. */
  dev: number;
  ino: number;
  /** Multiline lines held at anchor time (consumed but not yet emitted). */
  mlLines: string[];
  mlBytes: number;
}

/**
 * Rewind-safe offset for every file with a read in flight, keyed the same way as
 * _registry.
 *
 * persistRegistry() runs on its own 5-second timer and does not know a cycle is
 * mid-flight, so without this it can capture entry.offset AFTER readRange
 * advanced it but BEFORE the flush that would make it true — and if the process
 * dies in that window, the next boot resumes past events that were never stored.
 * A key present here has a provisional offset; the value is the last one actually
 * backed by a completed flush, and that is what goes to disk.
 */
const _inFlightAnchors = new Map<string, { offset: number; dev: number; ino: number }>();

/** Record a file's pre-read state once per flush window (first touch wins — a
 *  file read twice before a flush must rewind to where the window began, not to
 *  where its second read started). */
function anchorFile(anchors: Map<string, FlushAnchor>, key: string, entry: RegistryEntry, live: LiveFileState): void {
  if (anchors.has(key)) return;
  // The remainder is an unterminated line: read, but not emitted. The rewind
  // target is BEFORE it, exactly like the persisted offset.
  const offset = Math.max(0, entry.offset - live.remainder.length);
  anchors.set(key, {
    offset,
    dev: entry.dev,
    ino: entry.ino,
    mlLines: live.mlLines.slice(),
    mlBytes: live.mlBytes,
  });
  _inFlightAnchors.set(key, { offset, dev: entry.dev, ino: entry.ino });
}

/** Release a flush window's anchors after the events they cover are in the
 *  pipeline. Nothing before this point may be rewound or under-persisted. */
function releaseAnchors(anchors: Map<string, FlushAnchor>): void {
  for (const key of anchors.keys()) _inFlightAnchors.delete(key);
  anchors.clear();
}

/** Undo every read since the last successful flush. */
function rewindToAnchors(anchors: Map<string, FlushAnchor>, sourceName: string): void {
  for (const [key, a] of anchors) {
    _inFlightAnchors.delete(key);
    const entry = _registry.get(key);
    const live = _live.get(key);
    if (!entry || !live) continue;
    if (entry.dev !== a.dev || entry.ino !== a.ino) {
      // The file rotated between the read and the failed flush. Rewinding would
      // seek into the NEW inode at an offset that means nothing there. Say what
      // was lost instead of quietly re-reading the wrong file.
      const lost = Math.max(0, entry.offset - a.offset);
      fileTailerStats.eventsLostOnFlushFailure++;
      log.error(
        `[FileWatch] source '${sourceName}': ${entry.path} rotated between reading and a FAILED flush — ` +
          `~${lost} byte(s) read from the previous inode could not be re-read and were NOT ingested.`,
      );
      continue;
    }
    fileTailerStats.bytesRewoundAfterFlushFailure += Math.max(0, entry.offset - a.offset);
    entry.offset = a.offset;
    live.remainder = Buffer.alloc(0);
    live.mlLines = a.mlLines.slice();
    live.mlBytes = a.mlBytes;
    _registryDirty = true;
  }
  anchors.clear();
}

/**
 * Events the batch writer has irrecoverably lost so far on this worker.
 *
 * processIngestedLogs' `dropped` count merges gate POLICY drops (intended — the
 * operator configured that filter) with batch-writer SATURATION drops (the lane
 * was full and INGEST_SPOOL_ENABLED is off, so the event was never held).
 * Sampling this counter across the call is the only way to tell them apart, and
 * the difference matters: a policy drop must advance the offset, a saturation
 * drop must not.
 */
function writerLossCounter(): number {
  try {
    const s = batchLogWriter.getStats();
    return (s.totalDropped ?? 0) + (s.spoolDroppedDiskFull ?? 0);
  } catch {
    return 0;
  }
}

function regKey(sourceId: string, filePath: string): string {
  return `${sourceId}::${filePath}`;
}

function liveFor(key: string): LiveFileState {
  let l = _live.get(key);
  if (!l) {
    l = { remainder: Buffer.alloc(0), mlLines: [], mlBytes: 0, mlUpdatedAt: 0 };
    _live.set(key, l);
  }
  return l;
}

async function loadRegistry(): Promise<void> {
  try {
    const raw = await fsp.readFile(STATE_PATH, "utf8");
    const parsed = JSON.parse(raw);
    const files = parsed?.files;
    if (files && typeof files === "object") {
      const now = Date.now();
      for (const [key, v] of Object.entries(files as Record<string, any>)) {
        if (_registry.size >= MAX_REGISTRY_ENTRIES) break;
        if (typeof v?.path !== "string" || typeof v?.sourceId !== "string") continue;
        if (now - Number(v.lastSeenMs ?? 0) > REGISTRY_TTL_MS) continue;
        // Never clobber a live entry. startFileTailer() flips _running before
        // awaiting loadRegistry(), so an API-triggered reloadSources() can start
        // a cycle first; overwriting the entry that cycle just created with a
        // stale on-disk offset re-reads (or skips) whatever lies between them.
        if (_registry.has(key)) continue;
        _registry.set(key, {
          sourceId: v.sourceId,
          path: v.path,
          dev: Number(v.dev ?? 0),
          ino: Number(v.ino ?? 0),
          offset: Math.max(0, Number(v.offset ?? 0)),
          size: Math.max(0, Number(v.size ?? 0)),
          lastSeenMs: Number(v.lastSeenMs ?? now),
          ...(typeof v.head === "string" && Number(v.headLen) > 0 ? { head: v.head, headLen: Number(v.headLen) } : {}),
        });
      }
    }
    log.info(`[FileWatch] resumed ${_registry.size} file offset(s) from ${STATE_PATH}`);
  } catch (err: any) {
    if (err?.code !== "ENOENT") {
      // A corrupt registry is reported, not silently discarded — the operator
      // needs to know that this restart will re-tail from the configured
      // start_at rather than from the previous offsets.
      log.warn(
        `[FileWatch] could not read the offset registry at ${STATE_PATH} (${err?.message ?? String(err)}). ` +
          `Files will resume from their configured start_at instead of their saved offsets.`,
      );
    }
  }
}

/**
 * Persist offsets atomically (tmp + rename). The value written is
 * `offset - remainder.length`: the byte after the last COMPLETE line we emitted.
 * Persisting the raw read position instead would mean a restart mid-line drops
 * that line permanently — the classic tailer data-loss bug.
 */
async function persistRegistry(): Promise<void> {
  if (!_registryDirty) return;
  _registryDirty = false;
  const now = Date.now();
  const files: Record<string, unknown> = {};
  for (const [key, e] of _registry) {
    if (now - e.lastSeenMs > REGISTRY_TTL_MS) continue;
    const held = _live.get(key)?.remainder.length ?? 0;
    // Never persist past a read whose events are still in flight: entry.offset
    // moves as bytes are consumed, but only a completed flush makes that offset
    // true. _inFlightAnchors holds the last offset that IS true (see its doc);
    // taking the minimum means a crash mid-flush re-reads rather than skips.
    const provisional = Math.max(0, e.offset - held);
    const anchor = _inFlightAnchors.get(key);
    let persisted = provisional;
    if (anchor) {
      // The anchor is only a floor for the SAME file. After a rotation the entry
      // already points at the new inode while the anchor still holds the old
      // inode's offset; taking min() then wrote e.g. 900 against a file whose
      // first 900 bytes were never flushed, and a crash resumed past them. In
      // the new inode nothing has been confirmed flushed yet, so its floor is 0
      // — re-reading on restart is the acceptable half of at-least-once.
      const sameFile = anchor.dev === e.dev && anchor.ino === e.ino;
      persisted = sameFile ? Math.min(provisional, anchor.offset) : 0;
    }
    files[key] = { ...e, offset: persisted };
  }
  fileTailerStats.registryEntries = Object.keys(files).length;
  const payload = JSON.stringify({ version: 1, updatedAt: new Date(now).toISOString(), files });
  const tmp = `${STATE_PATH}.tmp`;
  try {
    await fsp.mkdir(path.dirname(STATE_PATH), { recursive: true });
    await fsp.writeFile(tmp, payload, { mode: 0o600 });
    await fsp.rename(tmp, STATE_PATH);
  } catch (err: any) {
    _registryDirty = true; // retry on the next tick rather than losing the update
    log.warn(`[FileWatch] could not persist the offset registry to ${STATE_PATH}: ${err?.message ?? String(err)}`);
  }
}

/** Evict the least-recently-seen entries when the registry hits its ceiling. */
function pruneRegistry(): void {
  const now = Date.now();
  for (const [key, e] of Array.from(_registry)) {
    if (now - e.lastSeenMs > REGISTRY_TTL_MS) {
      _registry.delete(key);
      _live.delete(key);
      _registryDirty = true;
    }
  }
  // Per-file in-memory state whose registry entry is gone (source deleted, entry
  // evicted, or a path that vanished mid-cycle) is unreachable but never freed by
  // the loop above, which only walks _registry. On a churning drop directory that
  // is an unbounded map of stale remainder buffers.
  for (const key of Array.from(_live.keys())) {
    if (!_registry.has(key) && !_inFlightAnchors.has(key)) _live.delete(key);
  }

  if (_registry.size <= MAX_REGISTRY_ENTRIES) return;
  const sorted = Array.from(_registry.entries()).sort((a, b) => a[1].lastSeenMs - b[1].lastSeenMs);
  const excess = _registry.size - MAX_REGISTRY_ENTRIES;
  for (let i = 0; i < excess; i++) {
    _registry.delete(sorted[i][0]);
    _live.delete(sorted[i][0]);
  }
  _registryDirty = true;
  log.warn(`[FileWatch] offset registry exceeded ${MAX_REGISTRY_ENTRIES} entries — evicted ${excess} least-recently-seen file(s)`);
}

// ── Line extraction ──────────────────────────────────────────────────────────

/**
 * Split on the RAW BYTE stream (0x0A), never on a decoded string.
 *
 * Two bugs this avoids: (1) decoding per chunk splits multi-byte UTF-8 across a
 * read boundary and emits U+FFFD, silently corrupting non-ASCII log content;
 * (2) string-level buffering loses the byte↔character mapping the persisted
 * offset depends on. A newline byte can never occur inside a UTF-8 (or latin1)
 * multi-byte sequence, so a complete line is always safe to decode whole.
 */
function extractLines(live: LiveFileState, chunk: Buffer, encoding: BufferEncoding, filePath: string): string[] {
  const combined = live.remainder.length === 0 ? chunk : Buffer.concat([live.remainder, chunk]);
  const lines: string[] = [];
  let start = 0;
  for (let i = 0; i < combined.length; i++) {
    if (combined[i] !== 0x0a) continue;
    let end = i;
    if (end > start && combined[end - 1] === 0x0d) end--; // CRLF
    lines.push(combined.toString(encoding, start, end));
    start = i + 1;
  }
  let rest = start >= combined.length ? Buffer.alloc(0) : Buffer.from(combined.subarray(start));

  if (rest.length > MAX_LINE_BYTES) {
    // No newline in a megabyte: either a binary file was matched by the glob or
    // something is writing an enormous single record. Emit what we have (marked)
    // and drop the buffer, rather than growing it until the process dies.
    fileTailerStats.oversizedLinesTruncated++;
    log.warn(
      `[FileWatch] ${filePath}: no newline within ${MAX_LINE_BYTES} bytes — emitting a truncated line and resetting the ` +
        `partial-line buffer (is this a binary file? tighten the glob).`,
    );
    lines.push(rest.toString(encoding, 0, MAX_LINE_BYTES) + " …[truncated: no line terminator]");
    rest = Buffer.alloc(0);
  }
  live.remainder = rest;
  return lines;
}

/**
 * Fold continuation lines into the event started by the most recent line that
 * matched `startRe` (Java stack traces, Python tracebacks, multi-line XML).
 *
 * Caps are mandatory, not optional: without maxLines/maxBytes a file whose FIRST
 * line never matches the start pattern accumulates the entire file in memory as
 * one "event".
 */
function feedMultiline(
  live: LiveFileState,
  line: string,
  startRe: RegExp,
  maxLines: number,
  maxBytes: number,
  out: string[],
): void {
  live.mlUpdatedAt = Date.now();
  if (startRe.test(line)) {
    if (live.mlLines.length > 0) {
      out.push(live.mlLines.join("\n"));
      if (live.mlLines.length > 1) fileTailerStats.multilineJoins++;
    }
    live.mlLines = [line];
    live.mlBytes = line.length;
    return;
  }
  if (live.mlLines.length === 0) {
    // A continuation with no start line yet — we opened the file in the middle
    // of an event. Emit it standalone instead of discarding it.
    out.push(line);
    return;
  }
  live.mlLines.push(line);
  live.mlBytes += line.length + 1;
  if (live.mlLines.length >= maxLines || live.mlBytes >= maxBytes) {
    fileTailerStats.multilineCapHits++;
    fileTailerStats.multilineJoins++;
    out.push(live.mlLines.join("\n") + " …[multiline cap reached]");
    live.mlLines = [];
    live.mlBytes = 0;
  }
}

/** Emit a held multiline event once the file has been quiet long enough. */
function flushIdleMultiline(live: LiveFileState, out: string[]): void {
  if (live.mlLines.length === 0) return;
  if (Date.now() - live.mlUpdatedAt < MULTILINE_IDLE_FLUSH_MS) return;
  out.push(live.mlLines.join("\n"));
  if (live.mlLines.length > 1) fileTailerStats.multilineJoins++;
  live.mlLines = [];
  live.mlBytes = 0;
}

// ── Line → IngestableLog ─────────────────────────────────────────────────────

// Deliberately a single anchored alternation over word-boundary tokens: linear,
// no backtracking surface, and it only front-runs the real parsers. The gate and
// logNormalizer downstream do the authoritative severity/field extraction.
const LEVEL_RE = /\b(?:EMERG|ALERT|CRIT|CRITICAL|FATAL|ERROR|SEVERE)\b|\b(?:WARN|WARNING)\b|\b(?:DEBUG|TRACE)\b/i;

function guessLevel(line: string): "error" | "warn" | "info" | "debug" {
  const m = LEVEL_RE.exec(line.length > 512 ? line.slice(0, 512) : line);
  if (!m) return "info";
  const t = m[0].toUpperCase();
  if (t === "WARN" || t === "WARNING") return "warn";
  if (t === "DEBUG" || t === "TRACE") return "debug";
  return "error";
}

function lineToLog(src: FileWatchSource, filePath: string, line: string, offset: number, at: Date): IngestableLog {
  const label = src.sourceLabel || path.basename(filePath);
  return {
    timestamp: at,
    source: label,
    level: guessLevel(line),
    category: "file",
    message: line,
    // ECS-shaped so a file_watch event and a Filebeat event describing the SAME
    // file are queryable with the SAME field names (log.file.path). Migrating
    // from the built-in tailer to a real Beats agent then costs nothing.
    rawPayload: {
      "@timestamp": at.toISOString(),
      message: line,
      log: { file: { path: filePath }, offset },
      host: { name: HOSTNAME },
      input: { type: "file_watch" },
      event: { module: "file_watch", dataset: label },
      agent: { type: "exsiem-file-tailer", name: HOSTNAME },
      // Honesty marker: this timestamp is ARRIVAL time at the tailer, not the
      // time embedded in the line. The gate/normalizer extracts the embedded
      // timestamp where the format is recognized; this field records what the
      // tailer itself knew.
      exsiem: { timestamp_source: "tail_arrival", watch_source_id: src.id },
    },
  } as IngestableLog;
}

// ── Per-file read cycle ──────────────────────────────────────────────────────

interface EmitBuffer {
  logs: IngestableLog[];
}

/**
 * Read newly appended bytes of one file into `emit`, honoring the per-cycle
 * budget. Returns the number of bytes read.
 *
 * Chunked with a setImmediate yield between chunks so a large append cannot
 * block the event loop — the same pattern the HTTP ingest path uses.
 */
async function readRange(
  src: FileWatchSource,
  entry: RegistryEntry,
  live: LiveFileState,
  filePath: string,
  from: number,
  to: number,
  emit: EmitBuffer,
  startRe: RegExp | null,
): Promise<number> {
  if (to <= from) return 0;
  const encoding = normalizeEncoding(src.encoding) as BufferEncoding;
  let pos = from;
  let total = 0;
  let fh;
  try {
    // O_NOFOLLOW on the FINAL component closes the TOCTOU left open by checking
    // the path in resolveSafePath() and opening it here: `filePath` is already a
    // realpath, so it must not be a symlink — if it has become one between the
    // two calls, someone with write access to a watched directory swapped it,
    // and the whole point of the allowlist is that such a swap must not be able
    // to redirect us at /etc/shadow. ELOOP here means exactly that; anything
    // else (Windows, a platform without the flag) falls back to a plain read.
    fh = await fsp.open(filePath, READ_OPEN_FLAGS);
  } catch (err: any) {
    if (err?.code === "ELOOP") {
      fileTailerStats.pathRejections++;
      log.warn(
        `[FileWatch] refusing ${filePath}: it became a symbolic link between the allowlist check and the open ` +
          `(symlink swap). Not reading it.`,
      );
      return 0;
    }
    if (err?.code !== "ENOENT") {
      fileTailerStats.readErrors++;
      log.warn(`[FileWatch] cannot open ${filePath}: ${err?.message ?? String(err)}`);
    }
    return 0;
  }
  try {
    const buf = Buffer.allocUnsafe(READ_CHUNK);
    while (pos < to) {
      const want = Math.min(READ_CHUNK, to - pos);
      const { bytesRead } = await fh.read(buf, 0, want, pos);
      if (bytesRead <= 0) break;
      const chunk = buf.subarray(0, bytesRead);
      const lines = extractLines(live, chunk, encoding, filePath);
      const at = new Date();
      if (startRe) {
        const joined: string[] = [];
        for (const l of lines) feedMultiline(live, l, startRe, src.multilineMaxLines, src.multilineMaxBytes, joined);
        for (const l of joined) emit.logs.push(lineToLog(src, filePath, l, pos, at));
        fileTailerStats.linesEmitted += joined.length;
      } else {
        for (const l of lines) emit.logs.push(lineToLog(src, filePath, l, pos, at));
        fileTailerStats.linesEmitted += lines.length;
      }
      pos += bytesRead;
      total += bytesRead;
      entry.offset = pos;
      if (pos < to) await new Promise<void>((resolve) => setImmediate(resolve));
    }
  } catch (err: any) {
    fileTailerStats.readErrors++;
    log.warn(`[FileWatch] read error on ${filePath} at offset ${pos}: ${err?.message ?? String(err)}`);
  } finally {
    await fh.close().catch(() => {});
  }
  fileTailerStats.bytesRead += total;
  return total;
}

/** sha1 of up to `n` leading bytes of a file, opened the same guarded way as readRange. */
async function readHeadFingerprint(filePath: string, n: number): Promise<{ head: string; headLen: number } | null> {
  let fh;
  try {
    fh = await fsp.open(filePath, READ_OPEN_FLAGS);
  } catch {
    return null;
  }
  try {
    const buf = Buffer.allocUnsafe(n);
    const { bytesRead } = await fh.read(buf, 0, n, 0);
    if (bytesRead <= 0) return { head: "", headLen: 0 };
    return { head: createHash("sha1").update(buf.subarray(0, bytesRead)).digest("hex"), headLen: bytesRead };
  } catch {
    return null;
  } finally {
    await fh.close().catch(() => {});
  }
}

/** Record the file's current head as the fingerprint the next cycles compare against. */
async function stampHead(entry: RegistryEntry, filePath: string): Promise<void> {
  const fp = await readHeadFingerprint(filePath, HEAD_FINGERPRINT_BYTES);
  if (!fp) return;
  entry.head = fp.head;
  entry.headLen = fp.headLen;
}

/**
 * Has the content under our offset been replaced while the inode stayed the
 * same? Only meaningful when a fingerprint exists AND covers bytes we have
 * already consumed (headLen ≤ offset): those bytes cannot legitimately change
 * under append-only writing, so a different head means the file was rewritten
 * (copytruncate, `> file`, an editor save) and regrown past our position.
 */
async function headChanged(entry: RegistryEntry, filePath: string): Promise<boolean> {
  if (!entry.head || !entry.headLen || entry.headLen > entry.offset) return false;
  const fp = await readHeadFingerprint(filePath, entry.headLen);
  if (!fp) return false;
  return fp.headLen === entry.headLen && fp.head !== entry.head;
}

/**
 * Locate a rotated file by the inode we were tracking.
 *
 * logrotate's default (`create`) renames `app.log` → `app.log.1`, which PRESERVES
 * the inode — so scanning the directory for our tracked inode finds the exact
 * bytes we hadn't read yet. With `compress` (and no `delaycompress`) the rotated
 * file is gzipped into a NEW inode and the original is unlinked; then this
 * returns null and the caller reports precisely how many bytes are unrecoverable
 * instead of silently moving on.
 */
async function findRotatedFile(dir: string, dev: number, ino: number, excludePath: string): Promise<string | null> {
  let entries;
  try {
    entries = await fsp.readdir(dir, { withFileTypes: true });
  } catch {
    return null;
  }
  let scanned = 0;
  for (const ent of entries) {
    if (++scanned > 2_000) break; // bounded: a rotation dir with 100k files must not stall the cycle
    if (!ent.isFile()) continue;
    const full = path.join(dir, ent.name);
    if (full === excludePath) continue;
    try {
      const st = await fsp.stat(full);
      if (st.ino === ino && st.dev === dev) return full;
    } catch { /* raced with another rotation */ }
  }
  return null;
}

/**
 * Emit everything still held for a file that is about to become unreachable.
 *
 * Called on rotation and on truncation — the two moments where the bytes we hold
 * in memory stop existing anywhere else.
 *
 * Two things are held after a read:
 *   - `mlLines`: COMPLETE lines already consumed, waiting for the next multiline
 *     start pattern. The offset is past them, so clearing them at a rotation
 *     deletes the last stack trace of every rotated file, permanently.
 *   - `remainder`: bytes after the last 0x0A. Mid-file that is an unterminated
 *     line and holding it is correct; at a rotation it is the final line of a
 *     file that will never get a terminator (a logrotate'd file usually ends
 *     without one), and holding it means dropping it. Emit it, marked, so an
 *     analyst can tell a genuinely-final line from a truncated one.
 *
 * The alternative — the previous behavior — is a tailer that quietly loses one
 * line and one held event per rotation forever, which is precisely the class of
 * loss the rotation handling above exists to prevent.
 */
function drainHeldState(
  src: FileWatchSource,
  filePath: string,
  live: LiveFileState,
  offset: number,
  emit: EmitBuffer,
  reason: "rotation" | "truncation",
): void {
  const at = new Date();
  let emitted = 0;

  if (live.mlLines.length > 0) {
    emit.logs.push(lineToLog(src, filePath, live.mlLines.join("\n"), offset, at));
    if (live.mlLines.length > 1) fileTailerStats.multilineJoins++;
    live.mlLines = [];
    live.mlBytes = 0;
    emitted++;
  }

  if (live.remainder.length > 0) {
    const enc = normalizeEncoding(src.encoding) as BufferEncoding;
    let tail = live.remainder.toString(enc);
    if (tail.endsWith("\r")) tail = tail.slice(0, -1);
    if (tail.length > 0) {
      emit.logs.push(
        lineToLog(src, filePath, `${tail} …[final line, no terminator before ${reason}]`, offset, at),
      );
      emitted++;
    }
    live.remainder = Buffer.alloc(0);
  }

  if (emitted > 0) {
    fileTailerStats.linesEmitted += emitted;
    log.debug(`[FileWatch] ${filePath}: flushed ${emitted} held event(s) at ${reason}`);
  }
}

async function tailFile(
  src: FileWatchSource,
  filePath: string,
  emit: EmitBuffer,
  startRe: RegExp | null,
  anchors: Map<string, FlushAnchor>,
): Promise<void> {
  const safe = await resolveSafePath(filePath);
  if (!safe) return;

  const key = regKey(src.id, safe);

  let st;
  try {
    st = await fsp.stat(safe);
  } catch {
    return; // vanished between discovery and stat
  }
  if (!st.isFile()) return;

  // liveFor() only AFTER the file is known to exist and be a regular file.
  // Creating the entry earlier leaks one _live record per path that vanished
  // between discovery and stat — and since pruneRegistry() only evicts _live
  // keys that have a _registry entry, those orphans are never reclaimed. On a
  // drop directory with high file churn that is an unbounded map.
  const live = liveFor(key);

  let entry = _registry.get(key);

  if (!entry) {
    // First sighting. start_at defaults to 'end' on purpose: replaying a 10 GB
    // /var/log/messages the instant an operator saves a watcher would blow the
    // EPS budget, backdate the SIEM with weeks of history in one burst, and
    // trigger detections for events long since handled. 'beginning' is available
    // and honest about what it does.
    const startOffset = src.startAt === "beginning" ? 0 : st.size;
    entry = { sourceId: src.id, path: safe, dev: st.dev, ino: st.ino, offset: startOffset, size: st.size, lastSeenMs: Date.now() };
    await stampHead(entry, safe);
    _registry.set(key, entry);
    _registryDirty = true;
    log.info(
      `[FileWatch] now tailing ${safe} (source '${src.name}') from offset ${startOffset} of ${st.size} ` +
        `(start_at=${src.startAt})`,
    );
    anchorFile(anchors, key, entry, live);
  } else if (entry.ino !== st.ino || entry.dev !== st.dev) {
    // Anchor against the OLD inode before anything about this file changes: the
    // rotated-tail recovery below reads real bytes and produces real events, and
    // if the flush of those events fails they have to be recoverable too.
    anchorFile(anchors, key, entry, live);
    // ── ROTATION ──────────────────────────────────────────────────────────
    fileTailerStats.rotationsDetected++;
    const unread = Math.max(0, entry.size - entry.offset);
    const rotated = await findRotatedFile(path.dirname(safe), entry.dev, entry.ino, safe);
    if (rotated) {
      // Finish the OLD file first so the lines written between our last read and
      // the rename are not lost. Ordering matters: these events precede anything
      // in the new file.
      let rst;
      try {
        rst = await fsp.stat(rotated);
      } catch {
        rst = null;
      }
      if (rst && rst.size > entry.offset) {
        const budget = Math.min(rst.size, entry.offset + MAX_BYTES_PER_CYCLE);
        const got = await readRange(src, entry, live, rotated, entry.offset, budget, emit, startRe);
        fileTailerStats.rotatedTailsRecovered++;
        log.info(`[FileWatch] rotation of ${safe}: recovered ${got} trailing byte(s) from ${rotated}`);
        if (budget < rst.size) {
          // The old file still has more than one cycle's worth. Keep the OLD
          // inode for another pass rather than jumping to the new file and
          // losing the rest.
          entry.size = rst.size;
          entry.lastSeenMs = Date.now();
          _registryDirty = true;
          return;
        }
      }
    } else if (unread > 0) {
      fileTailerStats.rotatedTailBytesLost += unread;
      log.warn(
        `[FileWatch] ${safe} rotated and the previous file (inode ${entry.ino}) is no longer resolvable — ` +
          `${unread} byte(s) written before the rotation could NOT be read. ` +
          `Use logrotate 'delaycompress' (or shorten poll_interval_ms) to close this window.`,
      );
    }
    // The old file is finished — emit whatever is still held for it BEFORE the
    // state is reset (see drainHeldState); otherwise the last line of every
    // rotated file and every in-progress stack trace disappears at each rotation.
    drainHeldState(src, entry.path, live, entry.offset, emit, "rotation");
    // Switch to the new file, from the top.
    entry.dev = st.dev;
    entry.ino = st.ino;
    entry.offset = 0;
    live.remainder = Buffer.alloc(0);
    live.mlLines = [];
    live.mlBytes = 0;
    await stampHead(entry, safe);
    _registryDirty = true;
  } else if (st.size < entry.offset || (st.size > entry.offset && await headChanged(entry, safe))) {
    // ── TRUNCATION (logrotate copytruncate, or `> file`) ─────────────────
    // Two ways to see it: the file is shorter than our offset (caught the
    // truncation itself), or it is the same inode, at or past our offset, but
    // the bytes we already consumed at its head are no longer what they were
    // (caught the REWRITE after a truncation we missed — see HEAD_FINGERPRINT_BYTES).
    fileTailerStats.truncationsDetected++;
    log.info(
      `[FileWatch] ${safe} truncated (${st.size < entry.offset ? `size ${st.size} < offset ${entry.offset}` : `head rewritten under offset ${entry.offset}`}) — resuming from 0`,
    );
    anchorFile(anchors, key, entry, live);
    // Same reasoning as rotation: these bytes were really read from the file and
    // the file no longer holds them. Dropping them here is unrecoverable loss.
    drainHeldState(src, safe, live, entry.offset, emit, "truncation");
    entry.offset = 0;
    live.remainder = Buffer.alloc(0);
    live.mlLines = [];
    live.mlBytes = 0;
    await stampHead(entry, safe);
    _registryDirty = true;
  }

  entry.path = safe;
  entry.size = st.size;
  entry.lastSeenMs = Date.now();

  if (st.size > entry.offset) {
    anchorFile(anchors, key, entry, live);
    const budget = Math.min(st.size, entry.offset + MAX_BYTES_PER_CYCLE);
    await readRange(src, entry, live, safe, entry.offset, budget, emit, startRe);
    // A file first seen at 20 bytes has a 20-byte fingerprint. Now that more of
    // its head has been consumed, widen the fingerprint to the full window —
    // consumed bytes are exactly the ones a legitimate append can never change.
    if ((entry.headLen ?? 0) < HEAD_FINGERPRINT_BYTES && entry.offset > (entry.headLen ?? 0)) {
      await stampHead(entry, safe);
    }
    _registryDirty = true;
  }

  if (startRe && live.mlLines.length > 0) {
    // Anchor even when nothing was read this cycle: the idle flush below emits
    // lines that were consumed in an EARLIER cycle, so the offset is already past
    // them and only the anchor's mlLines snapshot can bring them back if the
    // flush fails.
    anchorFile(anchors, key, entry, live);
    const idle: string[] = [];
    flushIdleMultiline(live, idle);
    const at = new Date();
    for (const l of idle) emit.logs.push(lineToLog(src, safe, l, entry.offset, at));
    fileTailerStats.linesEmitted += idle.length;
  }
}

// ── Source cycle ─────────────────────────────────────────────────────────────

interface RuntimeSource {
  cfg: FileWatchSource;
  startRe: RegExp | null;
  timer: NodeJS.Timeout | null;
  files: string[];
  lastDiscovery: number;
  inCycle: boolean;
  eventsSinceReport: number;
  droppedSinceReport: number;
}

const _sources = new Map<string, RuntimeSource>();
const _watchers = new Map<string, FSWatcher>();
const _watchDebounce = new Map<string, NodeJS.Timeout>();
let _running = false;
let _reloadTimer: NodeJS.Timeout | null = null;
let _persistTimer: NodeJS.Timeout | null = null;

/** Hand buffered lines to the pipeline. Returns how many were accepted (gate
 *  drops are policy, not loss, and are counted separately). Throws on a pipeline
 *  failure so the caller reports it instead of a cycle that looks healthy. */
async function flushEvents(src: FileWatchSource, emit: EmitBuffer): Promise<{ accepted: number; dropped: number }> {
  if (emit.logs.length === 0) return { accepted: 0, dropped: 0 };
  const all = emit.logs;
  emit.logs = [];
  let accepted = 0;
  let dropped = 0;
  for (let i = 0; i < all.length; i += FLUSH_BATCH) {
    const chunk = all.slice(i, i + FLUSH_BATCH);
    const before = writerLossCounter();
    const r = await processIngestedLogs(chunk, src.tenantId, randomUUID(), "file_watch");
    const writerLost = writerLossCounter() - before;
    accepted += r.accepted;
    dropped += r.policyDropped;
    fileTailerStats.eventsAccepted += r.accepted;
    fileTailerStats.eventsDropped += r.dropped;
    // Our chunk reported drops AND the writer's irrecoverable-loss counter moved:
    // at least some of these events were NOT held. Throwing rewinds the offsets
    // (see rewindToAnchors) so the lines are re-read once the lane drains —
    // unlike a network source, a file is its own durable buffer, which is exactly
    // what makes re-reading the right answer here instead of a silent hole.
    if (r.dropped > 0 && writerLost > 0) {
      const lost = Math.min(r.dropped, writerLost);
      fileTailerStats.eventsLostToBackpressure += lost;
      throw new Error(
        `ingest lane saturated: ${lost} of ${chunk.length} event(s) were not held by the batch writer ` +
          `(INGEST_SPOOL_ENABLED is not on). Rewinding to re-read them.`,
      );
    }
    if (i + FLUSH_BATCH < all.length) await new Promise<void>((resolve) => setImmediate(resolve));
  }
  return { accepted, dropped };
}

/** Fold a flush's outcome into the per-source counters the row reports. */
function recordFlush(rt: RuntimeSource, r: { accepted: number; dropped: number }): void {
  rt.eventsSinceReport += r.accepted;
  rt.droppedSinceReport += r.dropped;
}

async function runCycle(rt: RuntimeSource): Promise<void> {
  if (rt.inCycle || !_running) return;
  rt.inCycle = true;
  const src = rt.cfg;
  // Files read since the last successful flush, with the position to return to
  // if that flush never happens. Cleared on every successful flush, replayed on
  // failure — see FlushAnchor.
  const anchors = new Map<string, FlushAnchor>();
  try {
    const now = Date.now();
    // Re-globbing is a bounded but real directory walk (up to MAX_GLOB_ENTRIES
    // stat-less entries). `rt.files.length === 0` used to force one on EVERY
    // cycle, so a source whose glob currently matches nothing — a typo, a
    // not-yet-created drop directory, a disabled app — walked the tree up to four
    // times a second (MIN_POLL_MS is 250 ms) forever. Keep the fast retry that
    // makes a newly-appearing file get picked up quickly, but floor it.
    const dueIn = rt.files.length === 0 ? Math.min(DISCOVERY_MS, 5_000) : DISCOVERY_MS;
    if (now - rt.lastDiscovery > dueIn) {
      try {
        rt.files = await expandGlob(src.pathGlob, src.excludeGlob);
        rt.lastDiscovery = now;
        syncWatchers(rt);
      } catch (err: any) {
        rt.lastDiscovery = now; // don't hot-loop on a permanently failing glob
        await recordSourceError(src, `glob expansion failed: ${err?.message ?? String(err)}`);
      }
    }

    const emit: EmitBuffer = { logs: [] };
    for (const f of rt.files) {
      if (!_running) break;
      await tailFile(src, f, emit, rt.startRe, anchors);
      // Flush incrementally so a directory of many active files doesn't build a
      // single unbounded array before anything reaches the pipeline.
      if (emit.logs.length >= FLUSH_BATCH) {
        recordFlush(rt, await flushEvents(src, emit));
        // Those events are in the pipeline: this is a new durability boundary,
        // so nothing before it may be rewound. (Keeping the old anchors would
        // re-read — and re-ingest — data that landed successfully.)
        releaseAnchors(anchors);
      }
    }
    recordFlush(rt, await flushEvents(src, emit));
    releaseAnchors(anchors);

    fileTailerStats.cyclesRun++;
    fileTailerStats.lastCycleAt = new Date().toISOString();
    fileTailerStats.filesTracked = _registry.size;
    fileTailerStats.registryEntries = _registry.size;
  } catch (err: any) {
    fileTailerStats.flushFailures++;
    fileTailerStats.lastError = err?.message ?? String(err);
    // The events did NOT land. readRange() already advanced entry.offset past
    // them in memory, and the 5-second persist timer would write that advanced
    // offset to disk — so without this rewind the next cycle (and every cycle
    // after a restart) resumes AFTER data that was never stored. The bytes are
    // still in the file; put the watermark back and read them again.
    rewindToAnchors(anchors, src.name);
    log.error(
      `[FileWatch] cycle failed for source '${src.name}' (${src.id}): ${err?.message ?? String(err)} — ` +
        `read offsets were rewound; the affected lines will be re-read on the next cycle`,
      { stack: err?.stack },
    );
    await recordSourceError(src, err?.message ?? String(err));
  } finally {
    // Belt and braces: an anchor left behind would pin the persisted offset of
    // that file forever, so it would be re-read from that point on every restart.
    releaseAnchors(anchors);
    rt.inCycle = false;
  }
}

async function recordSourceError(src: FileWatchSource, message: string): Promise<void> {
  try {
    await db.execute(
      sql`UPDATE file_watch_sources SET last_error = ${message.slice(0, 500)}, updated_at = now()
          WHERE id = ${src.id} AND tenant_id = ${src.tenantId}`,
    );
  } catch { /* the error is already logged; don't cascade */ }
}

/**
 * Roll the per-source counters into the row so the Log Sources UI shows a live
 * watcher rather than a permanently-zero one. Batched onto the reload tick
 * instead of written per cycle — a 250 ms poll would otherwise mean four UPDATEs
 * per second per source purely for telemetry.
 */
async function reportSourceProgress(): Promise<void> {
  for (const rt of _sources.values()) {
    const tracked = Array.from(_registry.values()).filter((e) => e.sourceId === rt.cfg.id).length;
    const delta = rt.eventsSinceReport;
    const droppedDelta = rt.droppedSinceReport;
    if (delta === 0 && droppedDelta === 0 && tracked === rt.cfg.filesTracked) continue;
    try {
      // events_dropped is reported alongside events_read on purpose: a source
      // whose lines are all discarded by the gate used to show "0 events, no
      // error" — indistinguishable from an empty file or a glob matching
      // nothing. Now it shows what was read AND what was thrown away.
      await db.execute(
        sql`UPDATE file_watch_sources
            SET files_tracked  = ${tracked},
                events_read    = COALESCE(events_read, 0) + ${delta},
                events_dropped = COALESCE(events_dropped, 0) + ${droppedDelta},
                last_read_at   = CASE WHEN ${delta + droppedDelta} > 0 THEN now() ELSE last_read_at END,
                updated_at     = now()
            WHERE id = ${rt.cfg.id} AND tenant_id = ${rt.cfg.tenantId}`,
      );
      rt.cfg.filesTracked = tracked;
      rt.eventsSinceReport -= delta;
      rt.droppedSinceReport -= droppedDelta;
    } catch { /* non-fatal telemetry */ }
  }
}

// ── fs.watch integration ─────────────────────────────────────────────────────

/**
 * Watch the directories that currently hold matched files (plus the glob's
 * static base, so a file CREATED later triggers discovery immediately instead of
 * waiting a full discovery interval).
 *
 * fs.watch is an optimization layered on top of the stat-based poll, never a
 * replacement: inotify watches are a finite kernel resource (ENOSPC once
 * max_user_watches is hit), they don't work on NFS/CIFS or inside some
 * containers, and they can miss events under load. The poll interval is the
 * correctness guarantee; the watcher only makes it feel instant.
 */
function syncWatchers(rt: RuntimeSource): void {
  const wanted = new Set<string>();
  wanted.add(globStaticBase(rt.cfg.pathGlob));
  for (const f of rt.files) wanted.add(path.dirname(f));

  for (const dir of wanted) {
    if (_watchers.has(dir)) continue;
    if (_watchers.size >= MAX_WATCHED_DIRS) {
      log.debug(`[FileWatch] watcher cap ${MAX_WATCHED_DIRS} reached — ${dir} relies on the ${rt.cfg.pollIntervalMs}ms poll`);
      break;
    }
    if (!isWithinAllowedRoots(dir)) continue;
    try {
      const w = fsWatch(dir, { persistent: false }, () => {
        const existing = _watchDebounce.get(dir);
        if (existing) clearTimeout(existing);
        const t = setTimeout(() => {
          _watchDebounce.delete(dir);
          for (const r of _sources.values()) {
            if (r.files.some((f) => path.dirname(f) === dir) || globStaticBase(r.cfg.pathGlob) === dir) {
              void runCycle(r);
            }
          }
        }, WATCH_DEBOUNCE_MS);
        t.unref?.();
        _watchDebounce.set(dir, t);
      });
      w.on("error", (err: any) => {
        fileTailerStats.watchErrors++;
        log.debug(`[FileWatch] watcher error on ${dir} (falling back to polling): ${err?.message ?? String(err)}`);
        try { w.close(); } catch { /* already closed */ }
        _watchers.delete(dir);
      });
      _watchers.set(dir, w);
    } catch (err: any) {
      fileTailerStats.watchErrors++;
      // ENOSPC here means the host's inotify limit is exhausted. Polling still
      // works, so this is a latency note, not an outage — say which it is.
      log.debug(
        `[FileWatch] cannot fs.watch ${dir} (${err?.code ?? ""} ${err?.message ?? String(err)}) — ` +
          `polling every ${rt.cfg.pollIntervalMs}ms instead`,
      );
    }
  }
}

// ── Source loading / scheduling ──────────────────────────────────────────────

async function loadEnabledSources(): Promise<FileWatchSource[]> {
  await ensureFileWatchSchema();
  const r = await db.execute(sql.raw("SELECT * FROM file_watch_sources WHERE enabled = true"));
  return rows(r).map(rowToSource);
}

/**
 * A row saved before an encoding was withdrawn (or edited straight in the DB)
 * can still name one this tailer cannot read correctly. normalizeEncoding()
 * silently substitutes utf8, which is the safe read — but the operator asked for
 * something else and would otherwise never learn we ignored them.
 */
function warnUnsupportedEncoding(src: FileWatchSource): void {
  const raw = (src.encoding ?? "").toLowerCase();
  if (!raw || VALID_ENCODINGS.has(raw as BufferEncoding)) return;
  const msg =
    `encoding '${src.encoding}' is not supported by the file tailer (lines are split on the raw 0x0A byte, ` +
    `which is only correct for ${[...VALID_ENCODINGS].join("/")}). Reading this source as utf8 instead.`;
  log.warn(`[FileWatch] source '${src.name}' (${src.id}): ${msg}`);
  void recordSourceError(src, msg);
}

function compileStartRe(src: FileWatchSource): RegExp | null {
  if (!src.multilinePattern) return null;
  const err = validateMultilinePattern(src.multilinePattern);
  if (err) {
    // Do NOT fall back to "no multiline" quietly: the operator configured a
    // behavior they will believe is active. Record it on the row so the UI shows
    // why their stack traces are arriving one line at a time.
    log.error(`[FileWatch] source '${src.name}' (${src.id}): ${err} — multiline joining is DISABLED for this source`);
    void recordSourceError(src, err);
    return null;
  }
  try {
    return new RegExp(src.multilinePattern);
  } catch {
    return null;
  }
}

async function reloadSources(): Promise<void> {
  if (!_running) return;
  let list: FileWatchSource[];
  try {
    list = await loadEnabledSources();
  } catch (err: any) {
    fileTailerStats.lastError = err?.message ?? String(err);
    log.warn(`[FileWatch] could not load file_watch_sources: ${err?.message ?? String(err)}`);
    return;
  }

  const seen = new Set<string>();
  for (const cfg of list) {
    seen.add(cfg.id);
    const existing = _sources.get(cfg.id);
    const interval = clampInt(cfg.pollIntervalMs, MIN_POLL_MS, MAX_POLL_MS, DEFAULT_POLL_MS);
    if (existing) {
      const patternChanged = existing.cfg.multilinePattern !== cfg.multilinePattern;
      const globChanged = existing.cfg.pathGlob !== cfg.pathGlob || existing.cfg.excludeGlob !== cfg.excludeGlob;
      const intervalChanged = existing.cfg.pollIntervalMs !== cfg.pollIntervalMs;
      const encodingChanged = existing.cfg.encoding !== cfg.encoding;
      existing.cfg = cfg;
      if (encodingChanged) warnUnsupportedEncoding(cfg);
      if (patternChanged) existing.startRe = compileStartRe(cfg);
      if (globChanged) { existing.files = []; existing.lastDiscovery = 0; }
      if (intervalChanged) {
        if (existing.timer) clearInterval(existing.timer);
        existing.timer = setInterval(() => void runCycle(existing), interval);
        existing.timer.unref?.();
      }
      continue;
    }
    warnUnsupportedEncoding(cfg);
    const rt: RuntimeSource = {
      cfg,
      startRe: compileStartRe(cfg),
      timer: null,
      files: [],
      lastDiscovery: 0,
      inCycle: false,
      eventsSinceReport: 0,
      droppedSinceReport: 0,
    };
    rt.timer = setInterval(() => void runCycle(rt), interval);
    rt.timer.unref?.();
    _sources.set(cfg.id, rt);
    void runCycle(rt); // don't wait a full interval to start collecting
    log.info(`[FileWatch] source '${cfg.name}' (${cfg.id}) watching '${cfg.pathGlob}' every ${interval}ms for tenant ${cfg.tenantId}`);
  }

  // Stop sources that were disabled or deleted.
  for (const [id, rt] of Array.from(_sources)) {
    if (seen.has(id)) continue;
    if (rt.timer) clearInterval(rt.timer);
    _sources.delete(id);
    log.info(`[FileWatch] source '${rt.cfg.name}' (${id}) stopped (disabled or deleted)`);
  }

  fileTailerStats.sourcesLoaded = _sources.size;
  pruneRegistry();
}

// ── Lifecycle ────────────────────────────────────────────────────────────────

export function startFileTailer(): void {
  if (_running) return; // idempotent; two schedulers would double-read every file
  if (!ENABLED) {
    log.info("[FileWatch] file tailer disabled (FILE_WATCH_ENABLED=false)");
    return;
  }
  _running = true;
  fileTailerStats.running = true;

  if (ALLOW_ANY_PATH) {
    log.warn(
      "[FileWatch] FILE_WATCH_ALLOWED_ROOTS='*' — any tenant admin who can create a file_watch source can make this " +
        "SIEM read ANY file the service user can open (credentials, keys, /etc/shadow) and expose it in log search. " +
        "Set FILE_WATCH_ALLOWED_ROOTS to the specific log directories instead.",
    );
  }

  void (async () => {
    await loadRegistry();
    await reloadSources();
  })().catch((err: any) => {
    log.error(`[FileWatch] startup failed: ${err?.message ?? String(err)}`, { stack: err?.stack });
  });

  // Pick up config changes made on another node (or directly in the DB).
  _reloadTimer = setInterval(() => {
    void reloadSources();
    void reportSourceProgress();
  }, DISCOVERY_MS);
  _reloadTimer.unref?.();

  _persistTimer = setInterval(() => {
    void persistRegistry();
  }, STATE_PERSIST_MS);
  _persistTimer.unref?.();

  log.info(
    `[FileWatch] file tailer started (allowed roots: ${ALLOW_ANY_PATH ? "*" : ALLOWED_ROOTS.join(", ")}; ` +
      `state: ${STATE_PATH}). NOTE: run this on ONE node only — a second tailer re-reads the same bytes.`,
  );
}

/**
 * Emit multiline events that are still being assembled, before in-memory state
 * is dropped.
 *
 * These are COMPLETE lines that we already consumed — the persisted offset is
 * past them (only an unterminated remainder is rewound). Clearing them on
 * shutdown would therefore delete a whole held stack trace on every restart,
 * with nothing on disk left to re-read it from. So we flush them, and if the
 * flush itself fails we say plainly that the event was lost rather than exiting
 * quietly.
 */
async function flushHeldMultilineOnStop(): Promise<void> {
  for (const [key, live] of _live) {
    if (live.mlLines.length === 0) continue;
    const joined = live.mlLines.join("\n");
    live.mlLines = [];
    live.mlBytes = 0;
    const entry = _registry.get(key);
    const rt = entry ? _sources.get(entry.sourceId) : undefined;
    if (!entry || !rt) {
      log.warn(`[FileWatch] a held multiline event for '${key}' could not be attributed to a live source at shutdown — it was NOT ingested`);
      continue;
    }
    try {
      await processIngestedLogs(
        [lineToLog(rt.cfg, entry.path, joined, entry.offset, new Date())],
        rt.cfg.tenantId,
        randomUUID(),
        "file_watch",
      );
      fileTailerStats.linesEmitted++;
    } catch (err: any) {
      log.error(
        `[FileWatch] could not flush a held multiline event from ${entry.path} during shutdown ` +
          `(${err?.message ?? String(err)}) — that event is LOST (its lines are already past the saved offset)`,
      );
    }
  }
}

export async function stopFileTailer(): Promise<void> {
  if (!_running) return;
  _running = false;
  fileTailerStats.running = false;

  if (_reloadTimer) { clearInterval(_reloadTimer); _reloadTimer = null; }
  if (_persistTimer) { clearInterval(_persistTimer); _persistTimer = null; }
  for (const rt of _sources.values()) if (rt.timer) clearInterval(rt.timer);

  for (const t of _watchDebounce.values()) clearTimeout(t);
  _watchDebounce.clear();
  for (const w of _watchers.values()) {
    try { w.close(); } catch { /* already closed */ }
  }
  _watchers.clear();

  // Held multiline events first — this still needs _sources for tenant/label.
  await flushHeldMultilineOnStop();
  _sources.clear();

  // Persist unconditionally on the way out: this is the write that makes the
  // next boot resume where we stopped instead of re-reading (or skipping) up to
  // STATE_PERSIST_MS worth of every watched file. persistRegistry() rewinds each
  // offset by the held remainder, so it MUST run before _live is cleared.
  _registryDirty = true;
  await persistRegistry();

  // Make the IN-MEMORY registry agree with what was just written. The disk copy
  // holds `offset - remainder` (the byte after the last complete line); the
  // entry still holds the raw read position, past the held partial line. On a
  // stop/start in the same process (leader demotion → re-promotion) the entry
  // survives, loadRegistry() rightly refuses to clobber a live entry with the
  // disk copy, and _live is cleared below — so the next read started AFTER the
  // partial line's prefix with nothing holding it. Measured: "PART" + "IAL-x\n"
  // came back as a bare "IAL-x"; the line was lost, not doubled. Rewinding here
  // means both copies say the same thing and the partial line is re-read whole.
  for (const [key, e] of _registry) {
    const held = _live.get(key)?.remainder.length ?? 0;
    if (held > 0) e.offset = Math.max(0, e.offset - held);
  }

  // Drop in-memory per-file state LAST. Keeping stale remainders across a
  // stop/start in the same process would double-count the partial line: its
  // bytes are now before the offset, so they are read from the file again AND
  // would still be sitting in the remainder buffer.
  _live.clear();
  // Anchors are per-cycle; any still present belong to a cycle that lost its race
  // with shutdown. Clearing them AFTER persistRegistry (which used them as the
  // floor) keeps a stale one from pinning a file's offset across a restart.
  _inFlightAnchors.clear();
  log.info("[FileWatch] file tailer stopped (offsets persisted)");
}

// ── Test hooks ───────────────────────────────────────────────────────────────

export function _globToRegExpForTest(glob: string): RegExp {
  return globToRegExp(glob);
}

export function _globMatcherForTest(glob: string): { test(p: string): boolean } {
  return globMatcher(glob);
}

export function _extractLinesForTest(
  remainder: Buffer,
  chunk: Buffer,
  encoding: BufferEncoding = "utf8",
): { lines: string[]; remainder: Buffer } {
  const live: LiveFileState = { remainder, mlLines: [], mlBytes: 0, mlUpdatedAt: 0 };
  const lines = extractLines(live, chunk, encoding, "<test>");
  return { lines, remainder: live.remainder };
}

export function _resetRegistryForTest(): void {
  _registry.clear();
  _live.clear();
  _inFlightAnchors.clear();
  _registryDirty = false;
}

/** The row update normally rides the discovery timer; a test needs it now. */
export function _reportSourceProgressForTest(): Promise<void> {
  return reportSourceProgress();
}

/**
 * Stage one file's state exactly as a cycle would leave it mid-flush, then
 * persist. Lets a test pin persistRegistry()'s floor rule without racing the
 * 5-second timer: the registry entry (current inode + read position), the held
 * remainder, and the in-flight anchor (offset + the inode it was taken on).
 */
export async function _persistScenarioForTest(scenario: {
  key: string;
  entry: { sourceId: string; path: string; dev: number; ino: number; offset: number; size: number };
  remainderBytes?: number;
  anchor?: { offset: number; dev: number; ino: number };
}): Promise<{ offset: number } | undefined> {
  _registry.set(scenario.key, { ...scenario.entry, lastSeenMs: Date.now() });
  _live.set(scenario.key, {
    remainder: Buffer.alloc(scenario.remainderBytes ?? 0),
    mlLines: [], mlBytes: 0, mlUpdatedAt: 0,
  });
  if (scenario.anchor) _inFlightAnchors.set(scenario.key, { ...scenario.anchor });
  else _inFlightAnchors.delete(scenario.key);
  _registryDirty = true;
  await persistRegistry();
  const raw = JSON.parse(await fsp.readFile(STATE_PATH, "utf8"));
  const e = raw?.files?.[scenario.key];
  return e ? { offset: Number(e.offset) } : undefined;
}
