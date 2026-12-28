/**
 * A write-ahead journal for events that are in memory.
 *
 * WHY. An event ExSIEM has accepted sits in memory twice on its way to storage:
 * as a raw line waiting to be parsed, and as a parsed entry waiting in the
 * writer's lane for the next insert. The durable spool only receives what
 * OVERFLOWS those buffers, and a clean stop drains them — but a process that is
 * killed (SIGKILL, the kernel's out-of-memory killer, a crash that skips the
 * handlers) takes them with it. For syslog there is no retry to fall back on:
 * the sender was told nothing, and believes the line delivered.
 *
 * WHAT. Every item is appended to a segment file as it is accepted, and marked
 * done once it is somewhere durable (stored, or in the spool) or has been
 * deliberately not kept. A segment whose items are all done is deleted. What is
 * left on disk is, exactly, what was accepted and never made durable:
 *
 *   - after a kill, the next start finds the segments and replays them;
 *   - in a running process, items still not done after a while (an error path
 *     that gave up on a batch, load shedding) are handed back for another try.
 *
 * Delivery is at-least-once: a kill between "stored" and "marked done" replays
 * an item that was already stored. Entries carry a stable id and the insert
 * ignores a repeated id, so that costs nothing; a raw line replayed twice is a
 * duplicate row, which is the right side to err on.
 *
 * WHAT IT DOES NOT COVER. Writes are batched to the end of the current event
 * loop turn, so a kill loses at most the items accepted in that one turn. And a
 * kill is not a power cut: a segment is fsynced when it rolls (every quarter to
 * half second in use), so a power cut can cost the open segment — that much and
 * no more. INGEST_SPOOL_FSYNC=always fsyncs every write instead.
 *
 * Segments use the spool's file naming and line format (one JSON value per
 * line), so a journal of writer entries can be handed to the spool as it is.
 */
import fs from "node:fs";
import path from "node:path";

export interface IngestJournalOptions {
  dir: string;
  /** Roll to a new segment at this size. Default 8 MiB. */
  segmentMaxBytes?: number;
  /**
   * …or once the open segment is this old. Default 500 ms. Only a CLOSED
   * segment can be deleted, and what is done is remembered in memory, not on
   * disk — so after a kill, every item in the segments still on disk is
   * replayed, including the ones that had been stored. Rolling often keeps
   * that to the items of the last moment.
   */
  segmentMaxAgeMs?: number;
  /** Stop journaling (and say so) past this much on disk. Never deletes to make room. Default 2048. */
  maxDiskMb?: number;
  fsync?: "os" | "always";
}

export interface IngestJournalStats {
  enabled: boolean;
  appended: number;
  done: number;
  /** Items that could not be journaled (disk bound reached, or a write failed). They are still processed. */
  unjournaled: number;
  segments: number;
  bytes: number;
  /** Segments found from a previous process and not yet taken for replay. */
  leftover: number;
  lastError: string | null;
}

export interface IngestJournal<T> {
  /** Journal items; returns one token per item (-1 when that item could not be journaled). */
  append(items: T[]): number[];
  /** The item behind this token is durable elsewhere, or was deliberately not kept. */
  done(token: number): void;
  doneMany(tokens: ArrayLike<number>): void;
  /** Write what is buffered now (also happens at the end of every event-loop turn). */
  flush(): boolean;
  /** Segment files left by a previous process, oldest first. Each is returned once; the caller replays it and deletes it. */
  takeLeftovers(): string[];
  /**
   * Items of closed segments that are still not done after `olderThanMs`. They
   * are moved into a new file (returned) and their old segment is deleted; the
   * caller replays the file and deletes it. A segment is offered again later
   * with a growing delay, so an item that keeps failing is retried without
   * spinning.
   *
   * `busy` names items the caller still has in hand — a batch that is slow, not
   * one that failed. A segment with such an item is left alone this time: its
   * outcome is not known yet, and replaying it would store the item twice if
   * the batch then succeeds.
   */
  takeStale(olderThanMs: number, busy?: (token: number) => boolean): string[];
  stats(): IngestJournalStats;
  /**
   * Write what is buffered and close the open segment, deleting it if all of
   * it is done. The journal stays usable. Called on a clean stop, so a process
   * that stored everything leaves nothing for the next start to replay.
   */
  checkpoint(): void;
  /**
   * For a clean stop, after checkpoint(): every closed segment that is only
   * partly done is rewritten to hold just what is not done. A segment is
   * replayed whole by the next start, so one left as it was would have its
   * done items stored a second time. Returns how many segments were rewritten.
   */
  compact(): number;
  /** Checkpoint and stop the background roll. */
  close(): void;
}

const SEGMENT_RE = /^spool-\d+-\d+\.ndjson$/;
const IDX_BITS = 21;                         // up to 2,097,152 items per segment
const IDX_MAX = 2 ** IDX_BITS;

interface Segment {
  seq: number;
  file: string;
  count: number;                             // items appended
  doneCount: number;
  doneBits: Uint8Array;
  bytes: number;
  openedAt: number;
  closed: boolean;
  /** A write to this segment failed: the file no longer holds item i on line i, so "done" cannot be matched to lines. */
  holed?: boolean;
}

/** What reading a segment file gave: its items, or the reason it could not be read. */
export type SegmentRead<T> = { ok: true; items: T[]; /** lines that were not whole JSON */ torn: number } | { ok: false; error: string };

/**
 * Read every item in a journal (or spool) segment file, and say whether the
 * read worked.
 *
 * "Could not be read" and "holds nothing" used to be the same answer — an
 * empty array — and a caller that deletes an empty segment then deleted one it
 * had merely failed to read: a single EIO during compaction removed the only
 * copy of an unfinished line, with no error recorded (EXSIEM-SYSLOG-122-02).
 * A line that is not whole JSON is counted in `torn`, not hidden: at the end of
 * a file a kill left behind that is expected; anywhere else it is damage.
 */
export function readJournalSegmentChecked<T>(file: string): SegmentRead<T> {
  let text: string;
  try { text = fs.readFileSync(file, "utf8"); }
  catch (e: any) { return { ok: false, error: String(e?.code ?? e?.message ?? e) }; }
  const items: T[] = [];
  let torn = 0;
  for (const line of text.split("\n")) {
    if (!line) continue;
    try { items.push(JSON.parse(line) as T); } catch { torn++; }
  }
  return { ok: true, items, torn };
}

/**
 * Read every item in a segment file; a torn last line is skipped. THROWS when
 * the file cannot be read — a caller that goes on to delete the file must not
 * mistake that for an empty one.
 */
export function readJournalSegment<T>(file: string): T[] {
  const r = readJournalSegmentChecked<T>(file);
  if (!r.ok) throw Object.assign(new Error(`cannot read ${path.basename(file)}: ${r.error}`), { code: r.error });
  return r.items;
}

export function createIngestJournal<T>(options: IngestJournalOptions): IngestJournal<T> {
  const dir = options.dir;
  const segmentMaxBytes = Math.max(64 * 1024, options.segmentMaxBytes ?? 8 * 1024 * 1024);
  const segmentMaxAgeMs = Math.max(100, options.segmentMaxAgeMs ?? 500);
  const maxDiskBytes = Math.max(0, (options.maxDiskMb ?? 2048) * 1024 * 1024);
  const always = options.fsync === "always";

  const segments = new Map<number, Segment>();
  const leftovers: string[] = [];
  let leftoverBytes = 0;
  let current: Segment | null = null;
  let fd: number | null = null;
  let seq = 0;
  let pending: string[] = [];
  let pendingBytes = 0;
  let scheduled = false;
  let enabled = maxDiskBytes > 0;
  const st = { appended: 0, done: 0, unjournaled: 0, lastError: null as string | null };
  // Stale-retry delay per item generation: a retried item lands in a fresh
  // segment, so the delay is carried by the journal, not the segment.
  let staleBackoffMs = 0;
  let staleNotBefore = 0;

  try {
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    // Whatever is here was written by a process that is gone.
    for (const name of fs.readdirSync(dir).filter((n) => SEGMENT_RE.test(n)).sort()) {
      const f = path.join(dir, name);
      try { const size = fs.statSync(f).size; if (size > 0) { leftovers.push(f); leftoverBytes += size; } else fs.unlinkSync(f); } catch { /* raced away */ }
    }
  } catch (e: any) {
    enabled = false;
    st.lastError = `journal directory unusable: ${e?.code ?? e?.message}`;
  }

  const liveBytes = (): number => { let b = pendingBytes; for (const s of segments.values()) b += s.bytes; return b; };

  function closeCurrent(): void {
    if (!current) return;
    writePending();
    if (fd !== null) {
      try { if (!always) fs.fsyncSync(fd); } catch { /* best effort */ }
      try { fs.closeSync(fd); } catch { /* already closed */ }
      fd = null;
    }
    current.closed = true;
    const s = current;
    current = null;
    removeIfComplete(s);
  }

  function removeIfComplete(s: Segment): void {
    if (!s.closed || s.doneCount < s.count) return;
    segments.delete(s.seq);
    try { fs.unlinkSync(s.file); } catch (e: any) { if (e?.code !== "ENOENT") st.lastError = `delete ${path.basename(s.file)}: ${e?.code ?? e?.message}`; }
  }

  function openSegment(): Segment | null {
    try {
      fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
      const s: Segment = {
        seq: ++seq,
        file: path.join(dir, `spool-${Date.now()}-${String(seq).padStart(6, "0")}.ndjson`),
        count: 0, doneCount: 0, doneBits: new Uint8Array(1024), bytes: 0, openedAt: Date.now(), closed: false,
      };
      fd = fs.openSync(s.file, "a", 0o600);
      segments.set(s.seq, s);
      current = s;
      return s;
    } catch (e: any) {
      st.lastError = `open segment: ${e?.code ?? e?.message}`;
      fd = null; current = null;
      return null;
    }
  }

  /** Write what has been appended and not yet written. False when any of it did not reach the file. */
  function writePending(): boolean {
    scheduled = false;
    if (pending.length === 0) return true;
    if (fd === null) {
      st.lastError = `write: no open segment for ${pending.length} appended item(s)`;
      pending = []; pendingBytes = 0;
      return false;
    }
    const buf = Buffer.from(pending.join(""), "utf8");
    pending = []; pendingBytes = 0;
    try {
      let off = 0;
      while (off < buf.length) off += fs.writeSync(fd, buf, off, buf.length - off);
      if (always) fs.fsyncSync(fd);
      return true;
    } catch (e: any) {
      // The items stay in the pipeline and are processed as usual; only the
      // safety net under them is missing, and that is reported.
      st.lastError = `write: ${e?.code ?? e?.message}`;
      // What follows goes to a new segment: this one's lines no longer line up
      // with its item numbers.
      if (current) { current.holed = true; closeCurrent(); }
      return false;
    }
  }

  function schedule(): void {
    if (scheduled) return;
    scheduled = true;
    setImmediate(writePending);
  }

  /**
   * Keep only what is not done of a closed segment, in a file of its own; then
   * the old segment goes. Returns the new file, or null when nothing was left
   * (or the rewrite failed and the original stays).
   */
  function extractUndone(s: Segment, now: number, inPlace = false): string | null {
    // The segment is rewritten from what is READ back. A read that failed, or
    // came back short of what was appended, says nothing about what is in the
    // file — the file stays, the segment stays tracked, and it is tried again.
    const read = readJournalSegmentChecked<unknown>(s.file);
    if (!read.ok) { st.lastError = `read ${path.basename(s.file)}: ${read.error} — the segment is kept as it is`; return null; }
    const items = read.items;
    if (s.holed) {
      // Which line is which item is not known: everything readable is kept for
      // the retry. Some of it may be stored twice; none of it is dropped.
      if (items.length === 0) { segments.delete(s.seq); try { fs.unlinkSync(s.file); } catch { /* gone */ } return null; }
      for (let i = 0; i < 8 * s.doneBits.length; i++) s.doneBits[i >> 3] = 0;
      s.count = items.length;
    } else if (items.length < s.count || read.torn > 0) {
      st.lastError = `read ${path.basename(s.file)}: ${items.length} whole item(s) of ${s.count} appended${read.torn ? `, ${read.torn} damaged line(s)` : ""} — the segment is kept as it is`;
      return null;
    }
    const undone: string[] = [];
    for (let i = 0; i < items.length && i < s.count; i++) {
      if (!(s.doneBits[i >> 3] & (1 << (i & 7)))) undone.push(JSON.stringify(items[i]) + "\n");
    }
    if (undone.length === 0) { segments.delete(s.seq); try { fs.unlinkSync(s.file); } catch { /* gone */ } return null; }
    // Named like a segment, so the next start finds it as a leftover.
    // A retry is new work and is stamped now. A compaction keeps the segment's
    // own stamp, so the next start replays it where it was: before the segments
    // that came after it.
    const retry = inPlace
      ? s.file.replace(/\.ndjson$/, "9.ndjson")
      : path.join(dir, `spool-${now}-${String(s.seq).padStart(6, "0")}9.ndjson`);
    try {
      // The new file is whole and on disk before the old one goes.
      const out = fs.openSync(retry, "w", 0o600);
      try { fs.writeSync(out, undone.join("")); fs.fsyncSync(out); } finally { fs.closeSync(out); }
      fs.unlinkSync(s.file);
      segments.delete(s.seq);
      return retry;
    } catch (e: any) {
      // Could not rewrite it: leave the original where it is. It is found
      // as a leftover by the next start, so nothing is lost by stopping here.
      st.lastError = `stale rewrite: ${e?.code ?? e?.message}`;
      try { fs.unlinkSync(retry); } catch { /* never created */ }
      return null;
    }
  }

  function markDone(token: number): void {
    if (!(token >= 0)) return;
    const s = segments.get(Math.floor(token / IDX_MAX));
    if (!s) return;                           // its segment is already gone (retried, or completed)
    const idx = token % IDX_MAX;
    if (idx >= s.count) return;
    const byte = idx >> 3, bit = 1 << (idx & 7);
    if (s.doneBits[byte] & bit) return;
    s.doneBits[byte] |= bit;
    s.doneCount++;
    st.done++;
    removeIfComplete(s);
  }

  const roller = setInterval(() => {
    if (current && Date.now() - current.openedAt >= segmentMaxAgeMs && current.count > 0) closeCurrent();
  }, Math.min(1_000, segmentMaxAgeMs));
  roller.unref?.();

  return {
    append(items: T[]): number[] {
      const tokens: number[] = new Array(items.length);
      if (!enabled) { tokens.fill(-1); st.unjournaled += items.length; return tokens; }
      for (let i = 0; i < items.length; i++) {
        let line: string;
        try { line = JSON.stringify(items[i]) + "\n"; }
        catch { tokens[i] = -1; st.unjournaled++; continue; }
        if (current && (current.bytes + line.length > segmentMaxBytes || current.count >= IDX_MAX)) closeCurrent();
        if (!current) {
          // Never past the bound, and never by deleting what is not done.
          if (liveBytes() + leftoverBytes + line.length > maxDiskBytes) {
            if (!st.lastError?.startsWith("journal full")) st.lastError = `journal full (${Math.round(maxDiskBytes / 1048576)} MiB): new events are not journaled until earlier ones are stored`;
            tokens[i] = -1; st.unjournaled++; continue;
          }
          if (!openSegment()) { tokens[i] = -1; st.unjournaled++; continue; }
        }
        const s = current!;
        const idx = s.count++;
        if ((idx >> 3) >= s.doneBits.length) { const grown = new Uint8Array(s.doneBits.length * 2); grown.set(s.doneBits); s.doneBits = grown; }
        s.bytes += line.length;
        pending.push(line);
        pendingBytes += line.length;
        tokens[i] = s.seq * IDX_MAX + idx;
        st.appended++;
      }
      if (pendingBytes >= 256 * 1024) writePending(); else if (pending.length) schedule();
      return tokens;
    },

    done: markDone,
    doneMany(tokens: ArrayLike<number>): void { for (let i = 0; i < tokens.length; i++) markDone(tokens[i]); },
    flush: writePending,

    takeLeftovers(): string[] {
      const out = leftovers.splice(0, leftovers.length);
      leftoverBytes = 0;
      return out;
    },

    takeStale(olderThanMs: number, busy?: (token: number) => boolean): string[] {
      const now = Date.now();
      if (now < staleNotBefore) return [];
      const out: string[] = [];
      for (const s of [...segments.values()]) {
        if (!s.closed || s.doneCount >= s.count || now - s.openedAt < olderThanMs) continue;
        if (busy) {
          let inHand = false;
          for (let i = 0; i < s.count && !inHand; i++) {
            if (!(s.doneBits[i >> 3] & (1 << (i & 7))) && busy(s.seq * IDX_MAX + i)) inHand = true;
          }
          if (inHand) continue;
        }
        const retry = extractUndone(s, now);
        if (retry) out.push(retry);
      }
      if (out.length) {
        staleBackoffMs = Math.min(600_000, Math.max(olderThanMs, staleBackoffMs * 2));
        staleNotBefore = now + staleBackoffMs;
      } else {
        staleBackoffMs = 0;
      }
      return out;
    },

    stats(): IngestJournalStats {
      return { enabled, appended: st.appended, done: st.done, unjournaled: st.unjournaled, segments: segments.size, bytes: liveBytes(), leftover: leftovers.length, lastError: st.lastError };
    },

    checkpoint(): void { closeCurrent(); },

    compact(): number {
      const now = Date.now();
      let n = 0;
      for (const s of [...segments.values()]) {
        if (!s.closed || s.doneCount === 0 || s.doneCount >= s.count) continue;
        if (extractUndone(s, now, true)) n++;
      }
      return n;
    },

    close(): void {
      clearInterval(roller);
      closeCurrent();
    },
  };
}
