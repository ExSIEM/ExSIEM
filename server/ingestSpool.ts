/**
 * ExSIEM server-side durable ingest spool.
 *
 * The zero-drop safety net: when a log cannot be written to the DB right now
 * (lanes saturated, DB briefly unreachable, or graceful shutdown), the event is
 * appended to an NDJSON segment file on disk instead of being dropped. On the
 * next opportunity it is replayed into storage. Nothing valid is ever lost for
 * performance — it just backs up on disk until capacity frees.
 *
 * This is a TypeScript/ESM port of the proven agent spool (agent/exsiem-spool.js)
 * with the same guarantees:
 *  - Segments (spool-<ts>-<seq>.ndjson, one JSON event per line) capped in size,
 *    so enforcing the disk bound only deletes whole oldest-first files.
 *  - Replay is oldest-first and at-least-once: a segment is deleted only after
 *    every event in it is ack()'d, so a crash mid-replay re-sends rather than
 *    loses. Corrupt/partial lines (crash mid-write) are skipped, never fatal.
 *  - Disk-bounded: at the cap, whole oldest segments are dropped (the ONLY
 *    sanctioned loss — physically out of disk — and it is counted + surfaced).
 *
 * Dependency-free (node fs/path only) so it is unit-testable without a DB.
 *
 * #StumpIndustriesLLC;)
 */

import fs from "fs";
import path from "path";

export const DEFAULT_SEGMENT_MAX_BYTES = 5 * 1024 * 1024; // ~5 MB per segment
const SEGMENT_RE = /^spool-\d+-\d+\.ndjson$/;

/** fsync policy: "os" = rely on the OS page cache (survives a process crash,
 *  not a power loss); "always" = fsync every append (survives power loss, slower). */
export type FsyncPolicy = "os" | "always";

export interface IngestSpoolOptions {
  dir: string;
  maxDiskMb?: number;
  segmentMaxBytes?: number;
  fsync?: FsyncPolicy;
}

export interface SpoolAppendResult { appended: number; dropped: number; }
export interface SpoolBatch<T = unknown> { events: T[]; ack: () => void; }

export interface IngestSpool<T = unknown> {
  enabled(): boolean;
  hasData(): boolean;
  sizeBytes(): number;
  segmentCount(): number;
  append(events: T[]): SpoolAppendResult;
  nextBatch(limit?: number): SpoolBatch<T> | null;
  setMaxDiskMb(mb: number): number;
}

function mbToBytes(mb: number | undefined): number {
  const n = Number(mb);
  if (!Number.isFinite(n) || n <= 0) return 0;
  return Math.round(n * 1024 * 1024);
}

/**
 * Per-worker spool directory. In a cluster (SO_REUSEPORT) every worker runs its
 * own writer; giving each a subdir avoids two processes racing the same segment
 * files. `workerId` is 0 for a single-process deployment.
 */
export function workerSpoolDir(baseDir: string, workerId: number): string {
  return path.join(baseDir, `w${Math.max(0, Math.floor(workerId || 0))}`);
}

export function createIngestSpool<T = unknown>(options: IngestSpoolOptions): IngestSpool<T> {
  if (!options.dir) throw new Error("createIngestSpool: options.dir is required");
  const dir = options.dir;
  const segmentMaxBytes = options.segmentMaxBytes && options.segmentMaxBytes > 0
    ? options.segmentMaxBytes : DEFAULT_SEGMENT_MAX_BYTES;
  const fsyncMode: FsyncPolicy = options.fsync === "always" ? "always" : "os";
  let maxDiskBytes = mbToBytes(options.maxDiskMb !== undefined ? options.maxDiskMb : 50);

  // Cached, oldest-first view of on-disk segments (names embed a timestamp so
  // lexicographic order is chronological) + sizes, kept current on every
  // mutation so hasData()/sizeBytes() never touch the filesystem.
  let segments: string[] = [];
  const sizes = new Map<string, number>();
  let activeSegment: string | null = null;
  let seq = 0;
  let cursor: { file: string; events: T[]; offset: number } | null = null;

  function scan(): void {
    segments = [];
    sizes.clear();
    let names: string[] = [];
    try { names = fs.readdirSync(dir); } catch { return; }
    for (const name of names.filter((n) => SEGMENT_RE.test(n)).sort()) {
      try {
        sizes.set(name, fs.statSync(path.join(dir, name)).size);
        segments.push(name);
      } catch { /* vanished between readdir and stat */ }
    }
  }

  function totalBytes(): number {
    let total = 0;
    for (const bytes of sizes.values()) total += bytes;
    return total;
  }

  function countEvents(file: string): number {
    try {
      const text = fs.readFileSync(path.join(dir, file), "utf8");
      let count = 0;
      for (const line of text.split("\n")) if (line.trim()) count++;
      return count;
    } catch { return 0; }
  }

  function removeSegment(file: string): void {
    try { fs.unlinkSync(path.join(dir, file)); } catch { /* already gone */ }
    sizes.delete(file);
    segments = segments.filter((s) => s !== file);
    if (cursor && cursor.file === file) cursor = null;
    if (activeSegment === file) activeSegment = null;
  }

  function rollSegment(): void {
    activeSegment = `spool-${Date.now()}-${String(seq++).padStart(6, "0")}.ndjson`;
    segments.push(activeSegment);
    sizes.set(activeSegment, 0);
  }

  // Delete whole oldest segments until back under the disk cap. Returns how many
  // events were dropped (the only sanctioned loss — physically out of disk).
  function enforceBound(): number {
    let dropped = 0;
    while (segments.length > 0 && totalBytes() > maxDiskBytes) {
      const oldest = segments[0];
      dropped += countEvents(oldest);
      removeSegment(oldest);
    }
    return dropped;
  }

  function writeChunk(segPath: string, chunk: string): void {
    if (fsyncMode === "always") {
      const fd = fs.openSync(segPath, "a", 0o600);
      try {
        fs.writeSync(fd, chunk, null, "utf8");
        fs.fsyncSync(fd);
      } finally {
        fs.closeSync(fd);
      }
    } else {
      fs.appendFileSync(segPath, chunk, { encoding: "utf8", mode: 0o600 });
    }
  }

  scan();

  return {
    enabled() { return maxDiskBytes > 0; },
    hasData() { return segments.length > 0; },
    sizeBytes() { return totalBytes(); },
    segmentCount() { return segments.length; },

    append(events: T[]): SpoolAppendResult {
      if (maxDiskBytes <= 0 || !Array.isArray(events) || events.length === 0) {
        return { appended: 0, dropped: 0 };
      }
      const lines: string[] = [];
      for (const event of events) {
        try { lines.push(JSON.stringify(event)); } catch { /* unserializable — skip */ }
      }
      if (lines.length === 0) return { appended: 0, dropped: 0 };
      const chunk = lines.join("\n") + "\n";
      const chunkBytes = Buffer.byteLength(chunk);

      // append() is a TOTAL function — it must NEVER throw. A physically full or
      // read-only disk (ENOSPC/EROFS/EDQUOT/EACCES) makes mkdir/write throw, and
      // an escaping throw propagates straight into the ingest hot path: spill()
      // (batchLogWriter) calls this from enqueue()/drainAllToSpool(), and its own
      // contract is "returns false only when the spool is off or the append
      // itself failed" — a false, not an exception. A throw there aborts the
      // enqueueMany() batch loop mid-flight and turns a graceful, counted
      // disk-full into a crash. So catch the write failure and report appended:0:
      // NOTHING was durably accepted, and — unlike the enforceBound() drop of
      // OLD segments — these NEW events are not counted as `dropped` here, because
      // the caller still holds them and decides their fate (keep in the in-memory
      // lane for a later flush, or count a genuine drop).
      let rolledThisCall = false;
      try {
        // 0o700 dir / 0o600 files: spooled events can contain secrets (raw syslog,
        // auth logs, detection payloads) — never world-readable on a multi-user host.
        fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
        const cap = Math.min(segmentMaxBytes, maxDiskBytes);
        if (!activeSegment || ((sizes.get(activeSegment) || 0) > 0 && (sizes.get(activeSegment) || 0) + chunkBytes > cap)) {
          rollSegment();
          rolledThisCall = true;
        }
        const segPath = path.join(dir, activeSegment as string);
        const existedBefore = fs.existsSync(segPath);
        writeChunk(segPath, chunk);
        if (!existedBefore) { try { fs.chmodSync(segPath, 0o600); } catch { /* best effort */ } }
        sizes.set(activeSegment as string, (sizes.get(activeSegment as string) || 0) + chunkBytes);
        return { appended: lines.length, dropped: enforceBound() };
      } catch {
        // Roll back a segment we opened this call but never wrote to, so it does
        // not linger as a phantom 0-byte entry in the in-memory view.
        if (rolledThisCall && activeSegment && !fs.existsSync(path.join(dir, activeSegment))) {
          removeSegment(activeSegment);
        }
        return { appended: 0, dropped: 0 };
      }
    },

    nextBatch(limit?: number): SpoolBatch<T> | null {
      const max = limit && limit > 0 ? limit : 100;
      while (!cursor) {
        if (segments.length === 0) return null;
        const oldest = segments[0];
        // Seal the segment we're about to replay so later appends open a new file
        // instead of racing the read below.
        if (activeSegment === oldest) activeSegment = null;
        let text = "";
        try { text = fs.readFileSync(path.join(dir, oldest), "utf8"); } catch { /* vanished */ }
        const events: T[] = [];
        for (const line of text.split("\n")) {
          if (!line.trim()) continue;
          try { events.push(JSON.parse(line) as T); } catch { /* corrupt/partial — skip */ }
        }
        if (events.length === 0) { removeSegment(oldest); continue; }
        cursor = { file: oldest, events, offset: 0 };
      }

      const active = cursor;
      const slice = active.events.slice(active.offset, active.offset + max);
      const file = active.file;
      let acked = false;
      return {
        events: slice,
        ack: () => {
          if (acked || !cursor || cursor.file !== file) return;
          acked = true;
          cursor.offset += slice.length;
          if (cursor.offset >= cursor.events.length) removeSegment(file);
        },
      };
    },

    setMaxDiskMb(mb: number): number {
      maxDiskBytes = mbToBytes(mb);
      return maxDiskBytes > 0 ? enforceBound() : 0;
    },
  };
}
