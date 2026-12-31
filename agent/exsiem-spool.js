/**
 * ExSIEM Endpoint Agent — durable on-disk log spool
 *
 * When log delivery to the SIEM fails, batches are appended to NDJSON
 * segment files (spool-<timestamp>-<seq>.ndjson, one JSON event per line)
 * inside a spool directory. Segments are capped in size so enforcing the
 * disk bound only ever means deleting whole oldest-first files — never
 * rewriting a large journal in place.
 *
 * Replay is oldest-first and at-least-once: a segment file is deleted only
 * after every event in it has been acknowledged, so a crash mid-replay
 * re-sends that segment rather than losing it. Corrupt or partial lines
 * (e.g. from a crash mid-write) are skipped, never fatal.
 *
 * Zero dependencies — same constraint as exsiem-agent.js, which requires
 * this file from the same directory.
 *
 * #StumpIndustriesLLC;)
 */

"use strict";

const fs = require("fs");
const path = require("path");

const DEFAULT_SEGMENT_MAX_BYTES = 5 * 1024 * 1024; // ~5MB per segment
const SEGMENT_RE = /^spool-\d+-\d+\.ndjson$/;

function mbToBytes(mb) {
  const n = Number(mb);
  if (!Number.isFinite(n) || n <= 0) return 0;
  return Math.round(n * 1024 * 1024);
}

/**
 * @param {{ dir: string, maxDiskMb?: number, segmentMaxBytes?: number }} options
 */
function createSpool(options = {}) {
  if (!options.dir) throw new Error("createSpool: options.dir is required");
  const dir = options.dir;
  const segmentMaxBytes = options.segmentMaxBytes > 0 ? options.segmentMaxBytes : DEFAULT_SEGMENT_MAX_BYTES;
  let maxDiskBytes = mbToBytes(options.maxDiskMb !== undefined ? options.maxDiskMb : 50);

  // Cached view of on-disk segments (sorted oldest-first, names embed a
  // timestamp so lexicographic order is chronological order) and their
  // sizes, kept current on every mutation so hasData()/sizeBytes() never
  // touch the filesystem.
  let segments = [];
  const sizes = new Map(); // segment name -> bytes
  let activeSegment = null; // newest segment, still accepting appends
  let seq = 0;
  let cursor = null; // { file, events, offset } — oldest segment mid-replay

  // What the disk refused to do. Each of these used to be an empty `catch {}`
  // followed by treating the segment as gone — a read that fails is not an
  // empty file, and a delete that fails has not happened.
  //   unreadable: the last read threw something other than ENOENT. The segment
  //     stays where it is and is retried with a backoff.
  //   undeleted: fully delivered (or held nothing usable) but the file would
  //     not go away. Never replayed again by this process, still counted in
  //     sizeBytes(), and every later operation retries the delete.
  const unreadable = new Map(); // name -> { error, failures, retryAt }
  const undeleted = new Map();  // name -> error
  let lastError = null;
  const errText = (e) => (e && e.code ? (e.message && !String(e.message).startsWith(e.code) ? `${e.code}: ${e.message}` : String(e.message || e.code)) : String((e && e.message) || e));
  const isGone = (e) => !!e && e.code === "ENOENT";

  function scan() {
    segments = [];
    sizes.clear();
    let names;
    try {
      names = fs.readdirSync(dir);
    } catch {
      return; // spool dir doesn't exist yet — nothing persisted
    }
    for (const name of names.filter((n) => SEGMENT_RE.test(n)).sort()) {
      try {
        sizes.set(name, fs.statSync(path.join(dir, name)).size);
        segments.push(name);
      } catch {
        // Vanished between readdir and stat — ignore
      }
    }
  }

  function totalBytes() {
    let total = 0;
    for (const bytes of sizes.values()) total += bytes;
    return total;
  }

  // How many events a segment holds — only needed when a whole segment is
  // about to be dropped, so the (bounded-size) read is off the hot path.
  function countEvents(file) {
    try {
      const text = fs.readFileSync(path.join(dir, file), "utf8");
      let count = 0;
      for (const line of text.split("\n")) if (line.trim()) count++;
      return count;
    } catch {
      return 0;
    }
  }

  // Drop a segment from every in-memory view. The file is not touched.
  function forget(file) {
    sizes.delete(file);
    unreadable.delete(file);
    undeleted.delete(file);
    segments = segments.filter((s) => s !== file);
    if (cursor && cursor.file === file) cursor = null;
    if (activeSegment === file) activeSegment = null;
  }

  // Delete a segment's file; returns whether it is gone.
  //
  // `finished` = nothing left to replay (every event acknowledged, or none
  // usable). If the file will not go away it is emptied if possible, so a
  // restart cannot replay delivered events; its bytes stay counted and it is
  // never offered for replay again.
  //
  // Not finished = an eviction of undelivered events. If that delete fails the
  // segment is left exactly as it was: nothing was freed, so nothing is lost.
  function removeSegment(file, finished) {
    const p = path.join(dir, file);
    try { fs.unlinkSync(p); forget(file); return true; } catch (e) {
      if (isGone(e)) { forget(file); return true; }
      lastError = `delete ${file}: ${errText(e)}`;
      if (!finished) return false;
      let emptied = false;
      try { fs.truncateSync(p, 0); emptied = true; } catch {}
      undeleted.set(file, errText(e));
      if (emptied) sizes.set(file, 0);
      unreadable.delete(file);
      segments = segments.filter((s) => s !== file);
      if (cursor && cursor.file === file) cursor = null;
      if (activeSegment === file) activeSegment = null;
      return false;
    }
  }

  function retryDeletes() {
    if (undeleted.size === 0) return;
    for (const file of [...undeleted.keys()]) {
      try { fs.unlinkSync(path.join(dir, file)); forget(file); } catch (e) {
        if (isGone(e)) forget(file); else lastError = `delete ${file}: ${errText(e)}`;
      }
    }
  }

  // Bytes in segments that can still be replayed or evicted.
  function replayableBytes() {
    let total = 0;
    for (const s of segments) total += sizes.get(s) || 0;
    return total;
  }

  function rollSegment() {
    activeSegment = `spool-${Date.now()}-${String(seq++).padStart(6, "0")}.ndjson`;
    segments.push(activeSegment);
    sizes.set(activeSegment, 0);
  }

  // Append whole records to a segment, or leave it as it was.
  //
  // fs.appendFileSync can write PART of its data and then throw (a disk that
  // fills mid-write). The partial line stayed in the active segment with no
  // newline, so the NEXT append — reported accepted — continued that same line:
  // one unparseable line holding half an old event and a whole new one, which
  // replay skipped. An accepted event was lost, and the cached size no longer
  // matched the file. Now a failed write is cut back to the last whole record;
  // if even that fails the segment is sealed, so the damage is its own last
  // line and never the next event's. Sizes are read back from the file.
  function appendRecords(name, text) {
    const segPath = path.join(dir, name);
    const buf = Buffer.from(text, "utf8");
    const fd = fs.openSync(segPath, "a", 0o600);
    let start;
    try {
      // appendFile's mode applies only on creation; tighten an older segment.
      try { fs.fchmodSync(fd, 0o600); } catch {}
      start = fs.fstatSync(fd).size;
      let off = 0;
      while (off < buf.length) {
        const n = fs.writeSync(fd, buf, off, buf.length - off);
        if (!(n > 0)) throw Object.assign(new Error("the disk accepted no more of the record"), { code: "EIO" });
        off += n;
      }
      sizes.set(name, start + buf.length);
    } catch (e) {
      let whole = false;
      try { if (start !== undefined) { fs.ftruncateSync(fd, start); whole = true; } } catch {}
      if (!whole && activeSegment === name) activeSegment = null; // sealed: later events start a new file
      try { sizes.set(name, fs.fstatSync(fd).size); } catch {}
      lastError = `append ${name}: ${errText(e)}`;
      throw e;
    } finally {
      try { fs.closeSync(fd); } catch {}
    }
  }

  // Delete whole oldest segments until back under the disk cap. Returns how
  // many events were dropped in the process.
  function enforceBound() {
    let dropped = 0;
    retryDeletes();
    // Bounded on what eviction can free; stops if a delete fails instead of
    // "evicting" segment after segment from its own view while freeing nothing.
    while (segments.length > 0 && replayableBytes() > maxDiskBytes) {
      const oldest = segments[0];
      const held = countEvents(oldest);
      if (!removeSegment(oldest, false)) break;
      dropped += held;
    }
    return dropped;
  }

  scan();

  return {
    /** Whether appends are accepted (a cap of 0 disables spooling). */
    enabled() { return maxDiskBytes > 0; },

    /** Whether any spooled events are waiting to be replayed. */
    hasData() { return segments.length > 0; },

    /** Total bytes currently spooled on disk. */
    sizeBytes() { return totalBytes(); },

    /** Number of segment files currently on disk. */
    segmentCount() { return segments.length; },

    /**
     * Append events (one JSON line each) to the newest segment, rolling to a
     * fresh segment at the size cap, then enforce the disk bound by dropping
     * whole oldest segments. Returns { appended, dropped }.
     */
    append(events) {
      if (maxDiskBytes <= 0 || !Array.isArray(events) || events.length === 0) {
        return { appended: 0, dropped: 0 };
      }
      const lines = [];
      for (const event of events) {
        try { lines.push(JSON.stringify(event)); } catch {} // unserializable — skip
      }
      if (lines.length === 0) return { appended: 0, dropped: 0 };
      retryDeletes();
      // 0o700 dir / 0o600 files: spool segments hold raw buffered events (syslog,
      // tailed files, auth logs, detection payloads) that can contain secrets —
      // they must not be world-readable on a multi-user host (matches the mTLS
      // key's 0o600). Default umask would leave 0755/0644.
      fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
      // Segments never grow past min(segment cap, disk cap): keeping every
      // segment at or under the disk bound keeps drop-oldest granular.
      const cap = Math.min(segmentMaxBytes, maxDiskBytes);

      // Write in cap-sized runs, split at EVENT boundaries — the server spool's
      // rule. This used to write the whole batch as ONE segment whatever its
      // size and then evict whole segments: a batch larger than the disk cap
      // was written, found to be over the cap, and evicted together with
      // everything older, leaving the spool empty (one buffered event plus a
      // batch of 15 → 16 dropped, 0 bytes kept). Split, the oldest runs are
      // evicted and the newest that fit are kept.
      let i = 0;
      while (i < lines.length) {
        const nextBytes = Buffer.byteLength(lines[i]) + 1;
        const used = activeSegment ? (sizes.get(activeSegment) || 0) : 0;
        if (!activeSegment || (used > 0 && used + nextBytes > cap)) rollSegment();
        const room = cap - (sizes.get(activeSegment) || 0);
        const run = [];
        let runBytes = 0;
        while (i < lines.length) {
          const lineBytes = Buffer.byteLength(lines[i]) + 1;
          if (run.length > 0 && runBytes + lineBytes > room) break; // always at least one: an oversize event gets its own segment
          run.push(lines[i]);
          runBytes += lineBytes;
          i++;
        }
        appendRecords(activeSegment, run.join("\n") + "\n");
      }
      return { appended: lines.length, dropped: enforceBound() };
    },

    /**
     * Oldest-first replay. Returns { events, ack } or null when the spool is
     * empty. Calling ack() marks the batch delivered; the segment file is
     * deleted only once every event in it has been acked. Not calling ack()
     * (delivery failed) makes the next call return the same events again.
     * Corrupt/partial lines are skipped.
     */
    nextBatch(limit) {
      const max = limit > 0 ? limit : 100;
      retryDeletes();
      while (!cursor) {
        // Oldest first — but a segment whose last read failed waits out its
        // backoff and does not hold up the ones behind it.
        const now = Date.now();
        const next = segments.find((s) => { const u = unreadable.get(s); return !u || u.retryAt <= now; });
        if (next === undefined) return null;
        // Seal the segment we're about to replay so later appends open a new
        // file instead of racing the read below.
        if (activeSegment === next) activeSegment = null;
        let text;
        try { text = fs.readFileSync(path.join(dir, next), "utf8"); } catch (e) {
          // Gone is gone. Anything else is the disk failing to answer, NOT an
          // empty segment: this used to continue with "" and delete a valid
          // segment for holding "no events". Keep it; try again later.
          if (isGone(e)) { forget(next); continue; }
          const failures = ((unreadable.get(next) || {}).failures || 0) + 1;
          unreadable.set(next, { error: errText(e), failures, retryAt: now + Math.min(60000, 1000 * 2 ** Math.min(failures - 1, 6)) });
          lastError = `read ${next}: ${errText(e)}`;
          continue;
        }
        unreadable.delete(next);
        const events = [];
        for (const line of text.split("\n")) {
          if (!line.trim()) continue;
          try { events.push(JSON.parse(line)); } catch {} // corrupt/partial — skip
        }
        if (events.length === 0) {
          removeSegment(next, true); // nothing usable in it — move on
          continue;
        }
        cursor = { file: next, events, offset: 0 };
      }

      const slice = cursor.events.slice(cursor.offset, cursor.offset + max);
      const file = cursor.file;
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

    /**
     * Apply a new disk cap (e.g. from a centrally-pushed config change) and
     * immediately evict oldest segments if the cap shrank. A cap of 0
     * disables new appends but leaves existing segments replayable so
     * already-spooled events still get delivered. Returns events dropped.
     */
    setMaxDiskMb(mb) {
      maxDiskBytes = mbToBytes(mb);
      return maxDiskBytes > 0 ? enforceBound() : 0;
    },

    /** What the disk has refused to do, so it can be reported instead of hidden. */
    health() {
      let undeletedBytes = 0;
      for (const f of undeleted.keys()) undeletedBytes += sizes.get(f) || 0;
      return { unreadableSegments: unreadable.size, undeletedSegments: undeleted.size, undeletedBytes, lastError };
    },

    /** Retry unreadable segments now instead of waiting out their backoff. */
    retryNow() {
      for (const u of unreadable.values()) u.retryAt = 0;
      retryDeletes();
    },
  };
}

module.exports = { createSpool, DEFAULT_SEGMENT_MAX_BYTES };
