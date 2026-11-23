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

/** fsync policy:
 *   "interval" — the default. Appended segments are fsynced on a timer (once a
 *                second unless fsyncIntervalMs says otherwise), so a power cut
 *                costs at most that interval of spooled events, at almost no
 *                throughput cost.
 *   "always"   — fsync every append: nothing acknowledged is lost to a power cut,
 *                slower.
 *   "os"       — never fsync; the kernel's writeback decides. Survives a process
 *                crash, and loses up to its writeback window (tens of seconds) to
 *                a power cut. */
export type FsyncPolicy = "os" | "always" | "interval";

/** The policy an operator's INGEST_SPOOL_FSYNC names; anything else is the default. */
export function fsyncPolicyFromEnv(v: string | undefined = process.env.INGEST_SPOOL_FSYNC): FsyncPolicy {
  return v === "always" || v === "os" ? v : "interval";
}

/** How often "interval" fsyncs (INGEST_SPOOL_FSYNC_MS, default 1000, 100–60000). */
export function fsyncIntervalFromEnv(v: string | undefined = process.env.INGEST_SPOOL_FSYNC_MS): number {
  const n = parseInt(v ?? "", 10);
  return Number.isFinite(n) ? Math.min(60_000, Math.max(100, n)) : 1000;
}

export interface IngestSpoolOptions {
  dir: string;
  maxDiskMb?: number;
  segmentMaxBytes?: number;
  fsync?: FsyncPolicy;
  /** Period of the "interval" policy's fsync pass. */
  fsyncIntervalMs?: number;
}

export interface SpoolAppendResult {
  /** Events written to disk and durably held. */
  appended: number;
  /** Events lost because the disk cap evicted whole OLD segments. The only
   *  sanctioned loss, and counted so it can be surfaced. */
  dropped: number;
  /**
   * Events this call could not serialize, and therefore never wrote. (EX63-009)
   *
   * These used to vanish: `JSON.stringify` threw, the catch skipped the event,
   * and the result reported `appended: lines.length` with `dropped: 0` — so a
   * 3-event batch containing one unserializable value returned {appended:2,
   * dropped:0} and replayed two events, while every caller that read
   * `appended > 0` as "the batch is durable" cleared its buffer.
   *
   * `appended + dropped + unserializable` is not necessarily the input length —
   * `dropped` counts evictions of OLDER events, not these — but
   * `appended + unserializable === events.length` always holds for a call that
   * reached the disk, and `unserializable` alone is the number this call lost.
   */
  unserializable: number;
  /**
   * How many INPUT events, counting from index 0, this call finished with —
   * whether by writing them or by determining they can never be written.
   *
   * Callers that re-buffer a remainder need a prefix, not a count. `appended`
   * is not one: skipped-unserializable events are removed before the write, so
   * with a mixed batch `events.slice(appended)` keeps an event that was already
   * spooled and silently discards the one that was not. `events.slice(consumed)`
   * is exactly what remains to be retried. (EX63-009)
   *
   * `consumed === events.length` means the whole batch is accounted for.
   */
  consumed: number;
}
export interface SpoolBatch<T = unknown> { events: T[]; ack: () => void; }

export interface IngestSpool<T = unknown> {
  enabled(): boolean;
  hasData(): boolean;
  sizeBytes(): number;
  segmentCount(): number;
  append(events: T[]): SpoolAppendResult;
  nextBatch(limit?: number): SpoolBatch<T> | null;
  setMaxDiskMb(mb: number): number;
  /** What the disk has refused to do, so it can be surfaced instead of hidden. */
  health(): SpoolHealth;
  /** Retry unreadable segments now instead of waiting out their backoff. */
  retryNow(): void;
  /** Whether `bytes` more would fit under the disk bound without evicting anything. */
  /** Run the "interval" policy's fsync pass now (a clean stop, or a test). */
  sync(): void;
  /** Passes run, files fsynced and failures, for the "interval" policy. */
  syncStats(): { passes: number; files: number; errors: number };
  hasRoomFor(bytes: number): boolean;
  /**
   * Take over a segment file another spool wrote: move it into this spool's
   * directory, to be replayed with the rest, oldest first. Refuses — and leaves
   * the file exactly where it is — when it is not a segment, or when taking it
   * would push this spool over its disk bound (adopting must never be the
   * reason anything is evicted). Returns whether the segment is now this spool's.
   */
  adoptSegment(srcPath: string): boolean;
}

export interface SpoolHealth {
  /** Segments whose last read failed. They are kept and retried; nothing is deleted. */
  unreadableSegments: number;
  /** Delivered (or empty) segments whose file could not be removed. Still counted in sizeBytes(). */
  undeletedSegments: number;
  undeletedBytes: number;
  /** The most recent I/O error, or null. */
  lastError: string | null;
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
  const fsyncMode: FsyncPolicy = options.fsync === "always" || options.fsync === "interval" ? options.fsync : "os";
  // "interval": segments appended to since the last pass, fsynced together on a
  // timer. The directory is fsynced too when a segment was created, or a power
  // cut could keep the bytes and lose the name.
  const dirty = new Set<string>();
  let dirDirty = false;
  const syncStats = { passes: 0, files: 0, errors: 0 };
  function syncDirty(): void {
    if (dirty.size === 0 && !dirDirty) return;
    syncStats.passes++;
    for (const segPath of [...dirty]) {
      dirty.delete(segPath);
      let fd: number | null = null;
      try { fd = fs.openSync(segPath, "r"); fs.fsyncSync(fd); syncStats.files++; }
      catch (e: any) { if (e?.code !== "ENOENT") syncStats.errors++; }   // replayed and deleted meanwhile: nothing to keep
      finally { if (fd !== null) try { fs.closeSync(fd); } catch { /* closed */ } }
    }
    if (dirDirty) {
      dirDirty = false;
      let fd: number | null = null;
      try { fd = fs.openSync(dir, "r"); fs.fsyncSync(fd); }
      catch { /* some filesystems refuse a directory fsync; the file fsync above still holds the bytes */ }
      finally { if (fd !== null) try { fs.closeSync(fd); } catch { /* closed */ } }
    }
  }
  if (fsyncMode === "interval") {
    const every = options.fsyncIntervalMs && options.fsyncIntervalMs > 0 ? options.fsyncIntervalMs : 1000;
    setInterval(syncDirty, every).unref();
  }
  let maxDiskBytes = mbToBytes(options.maxDiskMb !== undefined ? options.maxDiskMb : 50);

  // Cached, oldest-first view of on-disk segments (names embed a timestamp so
  // lexicographic order is chronological) + sizes, kept current on every
  // mutation so hasData()/sizeBytes() never touch the filesystem.
  let segments: string[] = [];
  const sizes = new Map<string, number>();
  let activeSegment: string | null = null;
  let seq = 0;
  let cursor: { file: string; events: T[]; offset: number } | null = null;

  // ── What the disk refused to do (security review 2026-11-21: P4, P8) ──────
  // Every one of these used to be a bare `catch {}` that then treated the
  // segment as gone. A read that fails is not an empty file, and a delete that
  // fails has not happened.
  //
  // unreadable: the last read threw something other than ENOENT. The segment
  //   stays exactly where it is and is retried with a backoff; the ones behind
  //   it are not held up.
  // undeleted: the segment was fully delivered (or held nothing usable) and its
  //   file would not go away. It is never replayed again by this process, its
  //   bytes stay in sizeBytes(), and every later operation retries the delete.
  const unreadable = new Map<string, { error: string; failures: number; retryAt: number }>();
  const undeleted = new Map<string, string>();
  let lastError: string | null = null;
  const errText = (e: unknown): string => {
    const x = e as { code?: string; message?: string };
    return x?.code ? `${x.code}${x.message && !String(x.message).startsWith(x.code) ? `: ${x.message}` : ""}` : String(x?.message ?? e);
  };
  const isGone = (e: unknown): boolean => (e as { code?: string })?.code === "ENOENT";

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

  /** Drop a segment from every in-memory view. The file is not touched. */
  function forget(file: string): void {
    sizes.delete(file);
    unreadable.delete(file);
    undeleted.delete(file);
    segments = segments.filter((s) => s !== file);
    if (cursor && cursor.file === file) cursor = null;
    if (activeSegment === file) activeSegment = null;
  }

  /**
   * Delete a segment's file. Returns whether it is gone.
   *
   * `finished` says the segment has nothing left to replay — every event in it
   * was acknowledged, or it held none. If its file will not go away it is
   * emptied if possible (so a restart cannot replay delivered events), kept in
   * the byte accounting, and never offered for replay again.
   *
   * Not `finished` means an eviction: the segment still holds undelivered
   * events. If it cannot be deleted it is simply left as it was — still
   * replayable — because nothing was freed and nothing should be lost for it.
   */
  function removeSegment(file: string, finished: boolean): boolean {
    const p = path.join(dir, file);
    try { fs.unlinkSync(p); forget(file); return true; }
    catch (e) {
      if (isGone(e)) { forget(file); return true; }
      lastError = `delete ${file}: ${errText(e)}`;
      if (!finished) return false;
      let emptied = false;
      try { fs.truncateSync(p, 0); emptied = true; } catch { /* reported above; retried below */ }
      undeleted.set(file, errText(e));
      if (emptied) sizes.set(file, 0);
      unreadable.delete(file);
      segments = segments.filter((s) => s !== file);
      if (cursor && cursor.file === file) cursor = null;
      if (activeSegment === file) activeSegment = null;
      return false;
    }
  }

  /** Try again to remove files an earlier delete left behind. */
  function retryDeletes(): void {
    if (undeleted.size === 0) return;
    for (const file of [...undeleted.keys()]) {
      try { fs.unlinkSync(path.join(dir, file)); forget(file); }
      catch (e) { if (isGone(e)) forget(file); else lastError = `delete ${file}: ${errText(e)}`; }
    }
  }

  /** Bytes in segments that can still be replayed or evicted — what the disk bound governs. */
  function replayableBytes(): number {
    let total = 0;
    for (const s of segments) total += sizes.get(s) || 0;
    return total;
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
    retryDeletes();
    // The bound is on what eviction can actually free. A delivered segment
    // whose file is stuck is not something evicting VALID events can fix, and
    // if a delete fails here the loop stops: it used to carry on, "evicting"
    // segment after segment from its own view while freeing nothing.
    while (segments.length > 0 && replayableBytes() > maxDiskBytes) {
      const oldest = segments[0];
      const held = countEvents(oldest);
      if (!removeSegment(oldest, false)) break;
      dropped += held;
    }
    return dropped;
  }

  /**
   * Append one run of whole records to a segment — all of it, or none of it.
   *
   * writeSync may write FEWER bytes than it was given and say so in its return
   * value. That value used to be ignored (review P5): a 9-byte write of a
   * 27-byte batch was reported as three events spooled, and one replayed. The
   * loop below writes until every byte is down. If a write fails part-way the
   * file is cut back to the length it had before this run, so no torn record
   * is left behind the events already there, and the error reaches append(),
   * which reports the run as not written.
   */
  function writeChunk(segPath: string, chunk: string, lengthBefore: number): void {
    const buf = Buffer.from(chunk, "utf8");
    const fd = fs.openSync(segPath, "a", 0o600);
    try {
      let off = 0;
      while (off < buf.length) {
        const n = fs.writeSync(fd, buf, off, buf.length - off);
        if (!(n > 0)) throw Object.assign(new Error("write returned 0 bytes"), { code: "EIO" });
        off += n;
      }
      if (fsyncMode === "always") fs.fsyncSync(fd);
      else if (fsyncMode === "interval") { dirty.add(segPath); if (lengthBefore === 0) dirDirty = true; }
    } catch (e) {
      try { fs.ftruncateSync(fd, lengthBefore); } catch { /* best effort: a torn tail line is skipped on replay */ }
      throw e;
    } finally {
      fs.closeSync(fd);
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
        return { appended: 0, dropped: 0, unserializable: 0, consumed: 0 };
      }
      // `srcIndex[k]` is the input position of `lines[k]`, so a partial write can
      // be reported as a prefix of the INPUT rather than of the serialized list.
      const lines: string[] = [];
      const srcIndex: number[] = [];
      let unserializable = 0;
      for (let e = 0; e < events.length; e++) {
        const event = events[e];
        // A value JSON cannot represent (BigInt, a circular reference) is
        // genuinely lost — but it is COUNTED, so the caller can decide what that
        // means instead of being told the whole batch is durable. (EX63-009)
        try {
          const line = JSON.stringify(event);
          if (typeof line !== "string") { unserializable++; continue; } // undefined / a function
          lines.push(line);
          srcIndex.push(e);
        } catch { unserializable++; }
      }
      // Nothing serializable: the whole input is accounted for (all of it was
      // unserializable), so there is no remainder to retry.
      if (lines.length === 0) return { appended: 0, dropped: 0, unserializable, consumed: events.length };
      retryDeletes();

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
      const openedThisCall: string[] = [];
      let written = 0;
      try {
        // 0o700 dir / 0o600 files: spooled events can contain secrets (raw syslog,
        // auth logs, detection payloads) — never world-readable on a multi-user host.
        fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
        const cap = Math.min(segmentMaxBytes, maxDiskBytes);

        // Write in cap-aware runs, splitting at EVENT boundaries. (EX63-010)
        //
        // This used to serialize the whole array into one chunk, roll to a new
        // segment once, and then write that chunk whole regardless of size — so
        // a single append larger than the cap produced a single segment larger
        // than the cap. Measured: segmentMaxBytes=256 with ten ~90-byte events
        // produced one 980-byte segment. The "segments capped in size" invariant
        // at the top of this file is what the disk bound is enforced against
        // (enforceBound deletes WHOLE segments), and replay readFileSync()s a
        // segment entirely into memory before slicing events out of it, so an
        // unbounded segment is an unbounded read.
        let i = 0;
        while (i < lines.length) {
          const nextBytes = Buffer.byteLength(lines[i]) + 1; // + "\n"
          const used = activeSegment ? (sizes.get(activeSegment) || 0) : 0;
          // Roll when there is no segment, or when this event will not fit in
          // the one we have. `used > 0` so a freshly rolled segment is never
          // rolled again for an event larger than the cap — that event gets a
          // segment to itself instead of an endless roll loop.
          if (!activeSegment || (used > 0 && used + nextBytes > cap)) {
            rollSegment();
            openedThisCall.push(activeSegment as string);
          }
          const room = cap - (sizes.get(activeSegment as string) || 0);

          // Take as many WHOLE events as fit in the remaining room. At least one
          // is always taken: an event that alone exceeds the cap gets its own
          // oversize segment rather than being split (splitting would corrupt
          // the NDJSON) or dropped (it is valid, and losing it is not a
          // sanctioned loss).
          const run: string[] = [];
          let runBytes = 0;
          while (i < lines.length) {
            const lineBytes = Buffer.byteLength(lines[i]) + 1;
            if (run.length > 0 && runBytes + lineBytes > room) break;
            run.push(lines[i]);
            runBytes += lineBytes;
            i++;
          }

          const runChunk = run.join("\n") + "\n";
          const runBytesActual = Buffer.byteLength(runChunk);
          const segPath = path.join(dir, activeSegment as string);
          const existedBefore = fs.existsSync(segPath);
          writeChunk(segPath, runChunk, sizes.get(activeSegment as string) || 0);
          if (!existedBefore) { try { fs.chmodSync(segPath, 0o600); } catch { /* best effort */ } }
          sizes.set(activeSegment as string, (sizes.get(activeSegment as string) || 0) + runBytesActual);
          written += run.length;
        }

        return { appended: written, dropped: enforceBound(), unserializable, consumed: events.length };
      } catch {
        // Roll back any segment we opened this call but never wrote to, so it
        // does not linger as a phantom 0-byte entry in the in-memory view.
        for (const seg of openedThisCall) {
          if (!fs.existsSync(path.join(dir, seg))) forget(seg);
        }
        // A partial write is still durable for what reached the disk: report it
        // honestly rather than claiming nothing was accepted, which would make
        // the caller re-queue events that are already spooled. `consumed` is the
        // input prefix that is finished with — everything up to and including
        // the last written event, so the caller retries exactly the rest.
        const consumed = written > 0 ? srcIndex[written - 1] + 1 : 0;
        // When NOTHING was written, nothing is resolved: the caller still holds
        // the whole batch and will re-attempt it, so reporting `unserializable`
        // here would count the same loss again on the next try. Report it only
        // for the prefix this call actually finished with.
        const unserializableInPrefix = written === 0
          ? 0
          : consumed - written; // input events in [0, consumed) that were not written
        return { appended: written, dropped: 0, unserializable: unserializableInPrefix, consumed };
      }
    },

    nextBatch(limit?: number): SpoolBatch<T> | null {
      const max = limit && limit > 0 ? limit : 100;
      retryDeletes();
      while (!cursor) {
        // Oldest first — but a segment whose last read failed waits out its
        // backoff, and does not hold up the ones behind it.
        const now = Date.now();
        const next = segments.find((s) => { const u = unreadable.get(s); return !u || u.retryAt <= now; });
        if (next === undefined) return null;
        // Seal the segment we're about to replay so later appends open a new file
        // instead of racing the read below.
        if (activeSegment === next) activeSegment = null;
        let text: string;
        try { text = fs.readFileSync(path.join(dir, next), "utf8"); }
        catch (e) {
          // Gone is gone. Anything else (EIO, EACCES, EMFILE, a stale handle) is
          // the disk failing to answer, NOT an empty segment: this used to fall
          // through with "" and delete a valid segment for holding "no events"
          // (review P4). Keep it; try again later.
          if (isGone(e)) { forget(next); continue; }
          const failures = (unreadable.get(next)?.failures ?? 0) + 1;
          unreadable.set(next, { error: errText(e), failures, retryAt: now + Math.min(60_000, 1_000 * 2 ** Math.min(failures - 1, 6)) });
          lastError = `read ${next}: ${errText(e)}`;
          continue;
        }
        unreadable.delete(next);
        const events: T[] = [];
        for (const line of text.split("\n")) {
          if (!line.trim()) continue;
          try { events.push(JSON.parse(line) as T); } catch { /* corrupt/partial — skip */ }
        }
        if (events.length === 0) { removeSegment(next, true); continue; }
        cursor = { file: next, events, offset: 0 };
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
          if (cursor.offset >= cursor.events.length) removeSegment(file, true);
        },
      };
    },

    setMaxDiskMb(mb: number): number {
      maxDiskBytes = mbToBytes(mb);
      return maxDiskBytes > 0 ? enforceBound() : 0;
    },

    health(): SpoolHealth {
      let undeletedBytes = 0;
      for (const f of undeleted.keys()) undeletedBytes += sizes.get(f) || 0;
      return { unreadableSegments: unreadable.size, undeletedSegments: undeleted.size, undeletedBytes, lastError };
    },

    retryNow(): void {
      for (const u of unreadable.values()) u.retryAt = 0;
      retryDeletes();
    },

    sync(): void { syncDirty(); },
    syncStats() { return { ...syncStats }; },
    hasRoomFor(bytes: number): boolean {
      return maxDiskBytes > 0 && replayableBytes() + Math.max(0, Number(bytes) || 0) <= maxDiskBytes;
    },

    adoptSegment(srcPath: string): boolean {
      const base = path.basename(srcPath);
      if (maxDiskBytes <= 0 || !SEGMENT_RE.test(base)) return false;
      try {
        const size = fs.statSync(srcPath).size;
        if (replayableBytes() + size > maxDiskBytes) return false;
        fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
        // Two spools can have rolled a segment in the same millisecond with the
        // same sequence number. The adopted one keeps its timestamp (so it
        // still replays in order) and takes extra digits to make the name free.
        let name = base;
        for (let tries = 0; sizes.has(name) || fs.existsSync(path.join(dir, name)); tries++) {
          if (tries >= 20) return false;
          name = base.replace(/\.ndjson$/, `${String(Math.floor(Math.random() * 1e6)).padStart(6, "0")}.ndjson`);
        }
        fs.renameSync(srcPath, path.join(dir, name));
        sizes.set(name, size);
        segments.push(name);
        segments.sort();
        return true;
      } catch (e) {
        // Gone: another process took it first, which is the outcome wanted.
        if (!isGone(e)) lastError = `adopt ${base}: ${errText(e)}`;
        return false;
      }
    },
  };
}
