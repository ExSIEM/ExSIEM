/**
 * ExSIEM agent — where each tailed log file was read up to, kept across restarts.
 *
 * The file tail began at the END of every file each time the agent started,
 * and remembered nothing. Whatever was written to auth.log or an application
 * log while the agent was stopped — a restart, an upgrade, a reboot, a crash,
 * someone stopping the service on purpose — was never read. The lines the
 * tail had not yet polled when it stopped (up to two seconds) went the same
 * way. A log path that did not exist yet when the agent started was not
 * watched at all, even after the file appeared.
 *
 * Now the offset of the last whole line read, and the inode it was read from,
 * are saved (agent-tail-state.json) and the next start resumes there:
 *   - same inode, file at least that long → resume at the saved offset;
 *   - a different inode, or a shorter file (rotated or truncated while the
 *     agent was down) → the file there now is read from its beginning;
 *   - a file never seen before → from its end, as before (history is not
 *     shipped on first sight), unless it appeared while the agent was waiting
 *     for it, in which case all of it is new;
 *   - never more than maxCatchUpBytes behind: a longer gap resumes that far
 *     from the end and says how much was skipped.
 * Delivery is at-least-once: after a crash up to one save interval is read
 * again.
 */
"use strict";

const nodeFs = require("fs");

const DEFAULT_MAX_CATCH_UP_BYTES = 32 * 1024 * 1024;
const FORGET_AFTER_MS = 30 * 24 * 60 * 60 * 1000;

/**
 * Where to start reading. `saved` is { ino, position } or undefined; `st` is
 * the open file's { ino, size }. Returns { position, skipped, reason }.
 */
function resumeAt(saved, st, { fromStart = false, maxCatchUpBytes = DEFAULT_MAX_CATCH_UP_BYTES } = {}) {
  const size = Number(st.size) || 0;
  let position, reason;
  if (saved && String(saved.ino) === String(st.ino) && Number(saved.position) >= 0 && Number(saved.position) <= size) {
    position = Number(saved.position); reason = "resumed";
  } else if (saved) {
    position = 0; reason = "replaced-while-stopped";
  } else if (fromStart) {
    position = 0; reason = "appeared";
  } else {
    return { position: size, skipped: 0, reason: "first-sight" };
  }
  let skipped = 0;
  if (size - position > maxCatchUpBytes) { skipped = size - position - maxCatchUpBytes; position = size - maxCatchUpBytes; }
  return { position, skipped, reason };
}

/** The saved offsets. write(file, text) must replace the file whole (writeFileAtomic). */
function createTailState({ file, write, fs = nodeFs, now = Date.now, log = () => {} }) {
  const entries = {};
  let dirty = false;
  try {
    const doc = JSON.parse(fs.readFileSync(file, "utf8"));
    if (doc && doc.version === 1 && doc.files && typeof doc.files === "object") {
      for (const [p, e] of Object.entries(doc.files)) {
        if (e && typeof e === "object" && now() - (Number(e.at) || 0) < FORGET_AFTER_MS) entries[p] = e;
      }
    }
  } catch (e) {
    if (e && e.code !== "ENOENT") log(`tail positions in ${file} could not be read (${e.message}); files are read from their end this once`);
  }
  let writeWarned = false;
  return {
    get(p) { return entries[p]; },
    /** Record that `p` (inode `ino`) has been read up to `position`. */
    set(p, ino, position) {
      const prev = entries[p];
      if (prev && String(prev.ino) === String(ino) && prev.position === position) return;
      entries[p] = { ino: String(ino), position, at: now() };
      dirty = true;
    },
    forget(p) { if (entries[p]) { delete entries[p]; dirty = true; } },
    /** Write the offsets if any changed. Never throws. */
    save() {
      if (!dirty) return true;
      try { write(file, JSON.stringify({ version: 1, files: entries })); dirty = false; writeWarned = false; return true; }
      catch (e) {
        if (!writeWarned) { writeWarned = true; log(`tail positions could not be saved to ${file} (${e.message}); after a restart those files are read from their end`); }
        return false;
      }
    },
  };
}

module.exports = { resumeAt, createTailState, DEFAULT_MAX_CATCH_UP_BYTES };
