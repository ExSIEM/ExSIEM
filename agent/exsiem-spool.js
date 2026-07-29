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

  function scan() {
    segments = [];
    sizes.clear();
    let names = [];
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

  function removeSegment(file) {
    try { fs.unlinkSync(path.join(dir, file)); } catch {}
    sizes.delete(file);
    segments = segments.filter((s) => s !== file);
    if (cursor && cursor.file === file) cursor = null;
    if (activeSegment === file) activeSegment = null;
  }

  function rollSegment() {
    activeSegment = `spool-${Date.now()}-${String(seq++).padStart(6, "0")}.ndjson`;
    segments.push(activeSegment);
    sizes.set(activeSegment, 0);
  }

  // Delete whole oldest segments until back under the disk cap. Returns how
  // many events were dropped in the process.
  function enforceBound() {
    let dropped = 0;
    while (segments.length > 0 && totalBytes() > maxDiskBytes) {
      const oldest = segments[0];
      dropped += countEvents(oldest);
      removeSegment(oldest);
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
      const chunk = lines.join("\n") + "\n";
      const chunkBytes = Buffer.byteLength(chunk);

      // 0o700 dir / 0o600 files: spool segments hold raw buffered events (syslog,
      // tailed files, auth logs, detection payloads) that can contain secrets —
      // they must not be world-readable on a multi-user host (matches the mTLS
      // key's 0o600). Default umask would leave 0755/0644.
      fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
      // Segments never grow past min(segment cap, disk cap): keeping every
      // segment at or under the disk bound keeps drop-oldest granular.
      const cap = Math.min(segmentMaxBytes, maxDiskBytes);
      if (!activeSegment || ((sizes.get(activeSegment) || 0) > 0 && (sizes.get(activeSegment) || 0) + chunkBytes > cap)) {
        rollSegment();
      }
      const segPath = path.join(dir, activeSegment);
      const existedBefore = fs.existsSync(segPath);
      fs.appendFileSync(segPath, chunk, { encoding: "utf8", mode: 0o600 });
      // appendFileSync's mode only applies on creation; ensure perms on a segment
      // created before this fix (or under a permissive umask) are tightened.
      if (!existedBefore) { try { fs.chmodSync(segPath, 0o600); } catch {} }
      sizes.set(activeSegment, (sizes.get(activeSegment) || 0) + chunkBytes);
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
      while (!cursor) {
        if (segments.length === 0) return null;
        const oldest = segments[0];
        // Seal the segment we're about to replay so later appends open a new
        // file instead of racing the read below.
        if (activeSegment === oldest) activeSegment = null;
        let text = "";
        try { text = fs.readFileSync(path.join(dir, oldest), "utf8"); } catch {}
        const events = [];
        for (const line of text.split("\n")) {
          if (!line.trim()) continue;
          try { events.push(JSON.parse(line)); } catch {} // corrupt/partial — skip
        }
        if (events.length === 0) {
          removeSegment(oldest); // nothing usable in it — move on
          continue;
        }
        cursor = { file: oldest, events, offset: 0 };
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
          if (cursor.offset >= cursor.events.length) removeSegment(file);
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
  };
}

module.exports = { createSpool, DEFAULT_SEGMENT_MAX_BYTES };
