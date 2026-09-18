/**
 * ExSIEM realtime file-integrity watching.
 *
 * File integrity was a periodic walk: every five minutes by default, list every
 * watched file, hash each one, compare. That is a five-minute window in which a
 * web shell can be dropped, used and deleted with nothing recorded but a
 * deletion — and on a large tree the walk is also the agent's most expensive
 * loop, so shortening the interval is not the answer.
 *
 * This watches instead. The OS tells us which path changed, the change is
 * debounced (an editor writes a file three times in a second; a package manager
 * rewrites a directory), and the path is handed to the SAME per-file processing
 * the walk uses — one code path, one baseline, one event shape.
 *
 * The walk stays. It is the reconciliation pass: it catches deletions, anything
 * that happened while the agent was down, and anything the watcher missed
 * because the kernel dropped it under load. Realtime is an addition, never a
 * replacement, and the comments say so because that distinction is the
 * difference between "faster" and "wrong".
 *
 * Honest limits, all of them enforced:
 *   - Recursive watching is not available on every platform and Node version.
 *     Where it is not, each directory is watched individually, up to a cap; a
 *     tree bigger than the cap is watched partially and SAYS so, rather than
 *     silently covering a subset.
 *   - inotify watches are a finite kernel resource (fs.inotify.max_user_watches).
 *     Running out is reported as the configuration problem it is, not as a
 *     crash.
 *   - Events are coalesced per path and the pending set is bounded, so a
 *     `rm -rf` of a watched tree cannot turn into unbounded memory.
 *
 * Pure and fully injectable (watch factory, fs, clock, timers) so the gate
 * drives it with no real filesystem and no real time.
 *
 * #StumpIndustriesLLC;)
 */
"use strict";

const fsDefault = require("fs");
const pathDefault = require("path");

const DEFAULT_DEBOUNCE_MS = 1000;
const DEFAULT_MAX_DIRS = 2000;
const DEFAULT_MAX_PENDING = 5000;
// Directories that are churn with no security value; watching them burns the
// kernel's watch budget and produces nothing anyone reads.
const SKIP_DIRS = new Set([".git", "node_modules", "__pycache__", ".cache", "proc", "sys", "dev"]);

/**
 * @param {{
 *   platform?: string, paths?: string[], debounceMs?: number, maxDirs?: number,
 *   maxPending?: number, onChange?: (path: string) => void, log?: (m: string) => void,
 *   fs?: any, path?: any, now?: () => number,
 *   setTimeout?: Function, clearTimeout?: Function,
 * }} options
 */
function createFimWatch(options = {}) {
  const fs = options.fs || fsDefault;
  const path = options.path || pathDefault;
  const platform = options.platform || process.platform;
  const debounceMs = Math.max(50, Math.min(60_000, parseInt(options.debounceMs, 10) || DEFAULT_DEBOUNCE_MS));
  const maxDirs = Math.max(1, Math.min(100_000, parseInt(options.maxDirs, 10) || DEFAULT_MAX_DIRS));
  const maxPending = Math.max(1, Math.min(1_000_000, parseInt(options.maxPending, 10) || DEFAULT_MAX_PENDING));
  const onChange = typeof options.onChange === "function" ? options.onChange : () => {};
  const log = options.log || ((m) => console.warn("[fim-watch] " + m));
  const now = typeof options.now === "function" ? options.now : () => Date.now();
  const setT = options.setTimeout || setTimeout;
  const clearT = options.clearTimeout || clearTimeout;

  const watchers = [];
  const watchedDirs = new Set();
  const pending = new Map();      // absolute path → first-seen ms
  let timer = null;
  let active = false;
  let recursive = false;
  let truncated = false;
  let dropped = 0;
  let delivered = 0;
  let watchErrors = 0;

  function schedule() {
    if (timer) return;
    timer = setT(() => { timer = null; flush(); }, debounceMs);
    // A debounce timer must never be the reason the process stays alive.
    if (timer && typeof timer.unref === "function") timer.unref();
  }

  /** Hand every settled path to the walk's own per-file processing. */
  function flush() {
    if (pending.size === 0) return 0;
    const cutoff = now() - debounceMs + 1;
    const ready = [];
    for (const [p, firstSeen] of pending) if (firstSeen <= cutoff) ready.push(p);
    for (const p of ready) pending.delete(p);
    for (const p of ready) {
      try { onChange(p); delivered++; }
      catch (e) { log(`handler failed for ${p} (${e && e.message})`); }
    }
    if (pending.size > 0) schedule();
    return ready.length;
  }

  function note(filePath) {
    if (!filePath) return;
    if (pending.has(filePath)) return;         // already queued: one event per settle
    if (pending.size >= maxPending) {
      // A mass change (an upgrade, an rm -rf) must not become unbounded memory.
      // The periodic walk is what reconciles what is dropped here, which is
      // exactly why it is kept.
      dropped++;
      return;
    }
    pending.set(filePath, now());
    schedule();
  }

  function watchDir(dir, isRecursive) {
    if (watchedDirs.has(dir)) return true;
    if (watchedDirs.size >= maxDirs) { truncated = true; return false; }
    try {
      const w = fs.watch(dir, { recursive: !!isRecursive, persistent: false }, (_event, filename) => {
        if (!filename) { note(dir); return; }
        note(path.join(dir, String(filename)));
      });
      if (w && typeof w.on === "function") {
        w.on("error", (e) => {
          watchErrors++;
          log(`watch on ${dir} failed (${e && e.message}) — the periodic walk still covers it`);
        });
      }
      if (w && typeof w.unref === "function") w.unref();
      watchers.push(w);
      watchedDirs.add(dir);
      return true;
    } catch (e) {
      watchErrors++;
      if (e && (e.code === "ENOSPC" || /ENOSPC/.test(String(e.message)))) {
        log(`out of inotify watches at ${watchedDirs.size} directories — raise fs.inotify.max_user_watches or narrow FIM_PATHS; the periodic walk still covers everything`);
        truncated = true;
        return false;
      }
      if (e && e.code === "ERR_FEATURE_UNAVAILABLE_ON_PLATFORM") throw e;  // caller falls back
      return false;
    }
  }

  /** Walk a tree, watching each directory, bounded by maxDirs. */
  function watchTreeIndividually(root, depth = 0) {
    if (depth > 24) return;
    if (!watchDir(root, false)) return;
    let entries = [];
    try { entries = fs.readdirSync(root, { withFileTypes: true }); } catch { return; }
    for (const ent of entries) {
      if (!ent.isDirectory || !ent.isDirectory()) continue;
      if (SKIP_DIRS.has(ent.name)) continue;
      if (watchedDirs.size >= maxDirs) { truncated = true; return; }
      watchTreeIndividually(path.join(root, ent.name), depth + 1);
    }
  }

  function start(paths) {
    if (active) return true;
    const roots = (Array.isArray(paths) ? paths : options.paths ?? []).filter((p) => typeof p === "string" && p.trim());
    if (roots.length === 0) return false;
    for (const raw of roots) {
      const target = path.isAbsolute(raw) ? raw : path.join(process.cwd(), raw);
      let stat = null;
      try { stat = fs.statSync(target); } catch { log(`not watching ${target}: it does not exist yet — the periodic walk picks it up when it appears`); continue; }
      if (stat.isFile && stat.isFile()) {
        // A watched FILE is watched through its directory: editors replace files
        // rather than writing them in place, which invalidates a watch on the
        // inode but not on the directory entry.
        watchDir(path.dirname(target), false);
        continue;
      }
      // Recursive first: one watch for a whole tree, where the platform has it.
      try {
        if (watchDir(target, true)) { recursive = true; continue; }
      } catch {
        // Linux before Node 20 has no recursive watch. Fall through.
      }
      watchTreeIndividually(target);
    }
    active = watchedDirs.size > 0;
    if (active && truncated) {
      log(`watching ${watchedDirs.size} directories, which is the configured maximum — the rest of the tree is covered by the periodic walk only`);
    }
    return active;
  }

  function stop() {
    for (const w of watchers) { try { w.close(); } catch { /* already closed */ } }
    watchers.length = 0;
    watchedDirs.clear();
    pending.clear();
    if (timer) { clearT(timer); timer = null; }
    active = false;
  }

  return {
    start, stop, flush,
    isActive: () => active,
    isRecursive: () => recursive,
    isTruncated: () => truncated,
    watchedDirCount: () => watchedDirs.size,
    pendingCount: () => pending.size,
    stats: () => ({ watchedDirs: watchedDirs.size, pending: pending.size, delivered, dropped, watchErrors, recursive, truncated }),
    // Test hook: deliver a synthetic event the way the OS would.
    _emit: (p) => note(p),
  };
}

module.exports = { createFimWatch, DEFAULT_DEBOUNCE_MS, DEFAULT_MAX_DIRS, DEFAULT_MAX_PENDING, SKIP_DIRS };
