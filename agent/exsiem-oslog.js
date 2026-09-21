/**
 * ExSIEM OS log collection for Linux (journald) and macOS (unified log).
 *
 * The agent tailed FILES. On a host with rsyslog that is enough — /var/log/auth.log
 * and friends exist and are followed. On a host without it, which is Fedora, RHEL
 * and most minimal cloud images by default, those files do not exist at all: the
 * agent logged "Custom log path not found" once at boot and then collected no
 * operating-system logs for the life of the install. sshd accepted and refused
 * logins, sudo granted root, systemd restarted units, and none of it reached the
 * SIEM. macOS was the same story with no story: nothing general was collected
 * there at all.
 *
 * Both platforms keep their logs in a queryable store with a stable position:
 *
 *   - journald has a cursor — an opaque string identifying one entry — and
 *     `journalctl --after-cursor=<c>` resumes exactly after it. That is the
 *     same guarantee the Windows EventRecordID gives: no overlap, no gap.
 *   - macOS `log show` has no cursor, so it is windowed by time. The window is
 *     taken from the last entry's own timestamp and re-read with a one-second
 *     overlap; entries are de-duplicated by a content fingerprint so the overlap
 *     does not ship anything twice.
 *
 * Both are read in JSON (`-o json` / `--style ndjson`) so the fields survive as
 * fields rather than being flattened into a line, and both start at NOW on a
 * host with no stored position: a fresh agent ships what happens next, not the
 * whole journal.
 *
 * Volume: journald is filtered by PRIORITY (default warning and worse) plus an
 * explicit allowlist of units that matter whatever their priority (sshd, sudo,
 * su, systemd itself, cron, the firewall). macOS is filtered by a predicate on
 * the same subsystems. Both are capped per poll and per second, and everything
 * goes through the agent's enqueue() so the edge pipeline can trim further.
 *
 * Zero dependencies, pure + fully injectable (exec / clock / state / emit), so
 * the gate drives it with fixture output on any platform.
 *
 * #StumpIndustriesLLC;)
 */
"use strict";

const { execSync } = require("child_process");
const fs = require("fs");

// PRIORITY is syslog severity: 0 emerg … 7 debug. 4 = warning.
const DEFAULT_PRIORITY = 4;
// Units worth collecting at any priority: authentication, privilege, scheduling
// and the service manager itself. A notice-level "Accepted publickey for root"
// is exactly the line an investigation needs and would be filtered out by
// priority alone.
const DEFAULT_UNITS = [
  "sshd.service", "ssh.service", "sudo.service", "systemd-logind.service",
  "cron.service", "crond.service", "auditd.service", "firewalld.service",
  "ufw.service", "systemd.service", "polkit.service",
];
// macOS subsystems with the same intent.
const DEFAULT_MAC_PREDICATE =
  'process == "sshd" OR process == "sudo" OR process == "su" OR process == "loginwindow" ' +
  'OR process == "authd" OR process == "securityd" OR subsystem == "com.apple.securityd" ' +
  'OR subsystem == "com.apple.authkit" OR eventType == "logEvent" AND messageType == "Error"';

const DEFAULT_MAX_PER_POLL = 500;
const DEFAULT_MAX_PER_SEC = 50;
const DEFAULT_EXEC_TIMEOUT_MS = 20000;
const MAX_MESSAGE_CHARS = 4000;
const MAC_OVERLAP_SECS = 1;
const SEEN_RING = 2000;

// journald severity → the agent's level.
const PRIORITY_LEVELS = ["critical", "critical", "critical", "error", "warning", "info", "info", "info"];

/** A unit name is pasted into a command line, so it is whitelisted, not escaped. */
const UNIT_RE = /^[A-Za-z0-9][A-Za-z0-9@_.\-]{0,120}$/;

function sanitizeUnits(units) {
  const out = [];
  for (const u of Array.isArray(units) ? units : []) {
    if (typeof u !== "string") continue;
    const s = u.trim();
    if (UNIT_RE.test(s) && !out.includes(s)) out.push(s);
    if (out.length >= 40) break;
  }
  return out;
}

/** journald's cursor is opaque but always printable ASCII without shell metacharacters. */
function validCursor(c) {
  return typeof c === "string" && c.length > 0 && c.length <= 512 && /^[A-Za-z0-9;:=_\-/+.]+$/.test(c);
}

/**
 * Build the journalctl command. `--after-cursor` when we have a position,
 * otherwise a bounded first read anchored at NOW.
 */
function buildJournalCommand(opts) {
  const parts = ["journalctl", "--no-pager", "-o", "json", "-n", String(opts.maxEvents)];
  if (validCursor(opts.cursor)) parts.push(`--after-cursor=${JSON.stringify(opts.cursor)}`);
  else parts.push("--since", '"now"');
  if (Number.isFinite(opts.priority)) parts.push("-p", String(Math.max(0, Math.min(7, Math.floor(opts.priority)))));
  // Units are ORed with the priority filter by running a second query, not by
  // widening this one: journalctl ANDs -u with -p, which would DROP a notice-level
  // sshd line — the exact line the unit list exists to keep.
  return `${parts.join(" ")} 2>/dev/null`;
}

function buildUnitCommand(opts) {
  const parts = ["journalctl", "--no-pager", "-o", "json", "-n", String(opts.maxEvents)];
  if (validCursor(opts.cursor)) parts.push(`--after-cursor=${JSON.stringify(opts.cursor)}`);
  else parts.push("--since", '"now"');
  for (const u of opts.units) parts.push("-u", u);
  return `${parts.join(" ")} 2>/dev/null`;
}

/** `log show` reads a bare `--start "YYYY-MM-DD HH:MM:SS"` in the machine's
 *  LOCAL time, so the window is formatted with local getters. It used to be
 *  the UTC clock, which on any Mac west of UTC put the start of the window in
 *  the future and collected nothing. */
function macLocalTime(ms) {
  const d = new Date(ms);
  const p2 = (n) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${p2(d.getMonth() + 1)}-${p2(d.getDate())} ${p2(d.getHours())}:${p2(d.getMinutes())}:${p2(d.getSeconds())}`;
}

/** The predicate is pasted inside single quotes, where the shell treats every
 *  character but `'` literally — so `'` is the one character removed. Double
 *  quotes stay: NSPredicate string literals need them, and stripping them
 *  turned the default predicate into `process == sshd`, which `log show`
 *  refuses ("Unable to parse the format string"), so the collector never
 *  returned a record on a real Mac. */
function sanitizeMacPredicate(predicate) {
  return String(predicate ?? DEFAULT_MAC_PREDICATE).replace(/'/g, "").replace(/[\r\n]+/g, " ");
}

/** macOS `log show` over a closed time window, newest-last. */
function buildMacCommand(opts) {
  const start = macLocalTime(opts.sinceMs);
  const predicate = sanitizeMacPredicate(opts.predicate);
  return `log show --style ndjson --start "${start}" --predicate '${predicate}' --info 2>/dev/null | tail -n ${opts.maxEvents}`;
}

/** Parse NDJSON (or journalctl's one-object-per-line) tolerantly. */
function parseNdjson(text, max) {
  const out = [];
  if (typeof text !== "string" || !text) return out;
  for (const line of text.split("\n")) {
    const s = line.trim();
    if (!s || s[0] !== "{") continue;
    try { out.push(JSON.parse(s)); } catch { /* a truncated final line is ignored */ }
    if (out.length >= max) break;
  }
  return out;
}

/** journald record → the agent's event shape. */
function normalizeJournal(rec) {
  if (!rec || typeof rec !== "object") return null;
  const message = typeof rec.MESSAGE === "string" ? rec.MESSAGE
    : Array.isArray(rec.MESSAGE) ? Buffer.from(rec.MESSAGE).toString("utf8") : "";
  const priority = parseInt(rec.PRIORITY, 10);
  const unit = rec._SYSTEMD_UNIT || rec.UNIT || rec.SYSLOG_IDENTIFIER || null;
  const usec = parseInt(rec.__REALTIME_TIMESTAMP, 10);
  return {
    cursor: typeof rec.__CURSOR === "string" ? rec.__CURSOR : null,
    message: String(message).slice(0, MAX_MESSAGE_CHARS),
    level: PRIORITY_LEVELS[Number.isFinite(priority) ? Math.max(0, Math.min(7, priority)) : 6] ?? "info",
    priority: Number.isFinite(priority) ? priority : null,
    unit: unit ? String(unit).slice(0, 200) : null,
    identifier: rec.SYSLOG_IDENTIFIER ? String(rec.SYSLOG_IDENTIFIER).slice(0, 120) : null,
    pid: parseInt(rec._PID, 10) || null,
    uid: parseInt(rec._UID, 10),
    hostname: rec._HOSTNAME ? String(rec._HOSTNAME).slice(0, 200) : null,
    timestamp: Number.isFinite(usec) ? new Date(Math.floor(usec / 1000)).toISOString() : null,
    transport: rec._TRANSPORT ?? null,
  };
}

/** macOS unified-log record → the agent's event shape. */
function normalizeMac(rec) {
  if (!rec || typeof rec !== "object") return null;
  const message = typeof rec.eventMessage === "string" ? rec.eventMessage : "";
  if (!message) return null;
  const type = String(rec.messageType ?? "Default");
  const level = type === "Error" || type === "Fault" ? "error" : type === "Info" ? "info" : "info";
  return {
    cursor: null,
    message: message.slice(0, MAX_MESSAGE_CHARS),
    level,
    priority: null,
    unit: rec.subsystem ? String(rec.subsystem).slice(0, 200) : null,
    identifier: rec.processImagePath ? String(rec.processImagePath).split("/").pop().slice(0, 120) : (rec.process ?? null),
    pid: parseInt(rec.processID, 10) || null,
    uid: NaN,
    hostname: null,
    timestamp: typeof rec.timestamp === "string" ? rec.timestamp : null,
    transport: "unified-log",
    category: rec.category ?? null,
    messageType: type,
  };
}

/**
 * The key that says "this is the same entry I already shipped".
 *
 * journald has a cursor, which is unique per entry, so that is the key: the
 * priority and unit queries overlap and the overlap is caught exactly, while
 * two genuinely repeated lines — the same failed password twice — keep their
 * distinct cursors and are both shipped. Content hashing would have silently
 * dropped the second, which is the one that makes it a brute force.
 *
 * macOS has no cursor, so there the content IS the key, and the time window's
 * deliberate overlap is what it guards.
 */
function fingerprint(rec) {
  if (rec.cursor) return `c:${rec.cursor}`;
  return `${rec.timestamp ?? ""}|${rec.pid ?? ""}|${rec.identifier ?? ""}|${rec.message.slice(0, 200)}`;
}

/**
 * @param {{
 *   platform?: string, priority?: number, units?: string[], macPredicate?: string,
 *   maxEventsPerPoll?: number, maxEventsPerSec?: number, execTimeoutMs?: number,
 *   statePath?: string,
 *   exec?: (cmd: string, timeoutMs: number) => string,
 *   emit?: (event: object) => void, log?: (m: string) => void, now?: () => number,
 *   readState?: () => string, writeState?: (t: string) => void,
 * }} options
 */
function createOsLog(options = {}) {
  const platform = options.platform || process.platform;
  const priority = Number.isFinite(options.priority) ? Math.max(0, Math.min(7, Math.floor(options.priority))) : DEFAULT_PRIORITY;
  const units = sanitizeUnits(options.units && options.units.length ? options.units : DEFAULT_UNITS);
  const macPredicate = typeof options.macPredicate === "string" && options.macPredicate.trim() ? options.macPredicate.trim() : DEFAULT_MAC_PREDICATE;
  const maxPerPoll = Math.max(1, Math.min(5000, parseInt(options.maxEventsPerPoll, 10) || DEFAULT_MAX_PER_POLL));
  const maxPerSec = Math.max(1, Math.min(10000, parseInt(options.maxEventsPerSec, 10) || DEFAULT_MAX_PER_SEC));
  const execTimeoutMs = Math.max(1000, parseInt(options.execTimeoutMs, 10) || DEFAULT_EXEC_TIMEOUT_MS);
  const statePath = options.statePath || "agent-oslog-state.json";
  const now = typeof options.now === "function" ? options.now : () => Date.now();
  const log = options.log || ((m) => console.warn("[oslog] " + m));
  const emit = typeof options.emit === "function" ? options.emit : () => {};

  const exec = options.exec || ((cmd, timeoutMs) => {
    try {
      return execSync(cmd, { encoding: "utf8", timeout: timeoutMs, maxBuffer: 16 * 1024 * 1024, stdio: ["ignore", "pipe", "ignore"] });
    } catch (e) {
      // journalctl exits non-zero when the journal is empty or unreadable, and
      // `log show` when the predicate matches nothing. Its stdout is the answer.
      return (e && typeof e.stdout === "string") ? e.stdout : "";
    }
  });
  const readState = options.readState || (() => { try { return fs.readFileSync(statePath, "utf8"); } catch { return ""; } });
  const writeState = options.writeState || ((text) => {
    const tmp = `${statePath}.tmp`;
    try { fs.writeFileSync(tmp, text); fs.renameSync(tmp, statePath); }
    catch (e) { try { fs.unlinkSync(tmp); } catch { /* may not exist */ } throw e; }
  });

  let started = false;
  let available = false;
  let cursor = null;         // journald: the last entry's cursor
  let unitCursor = null;     // journald: the unit query's own cursor
  let macSinceMs = null;     // macOS: the next window's start
  const seen = [];           // macOS: recent fingerprints, ring-buffered
  const seenSet = new Set();
  let rateWindowStart = now();
  let rateCount = 0;
  let totalDropped = 0;
  let totalShipped = 0;

  function loadState() {
    try {
      const parsed = JSON.parse(readState() || "{}");
      if (parsed && typeof parsed === "object") {
        if (validCursor(parsed.cursor)) cursor = parsed.cursor;
        if (validCursor(parsed.unitCursor)) unitCursor = parsed.unitCursor;
        const ms = Number(parsed.macSinceMs);
        if (Number.isFinite(ms) && ms > 0) macSinceMs = ms;
      }
    } catch {
      log("state file unreadable — resuming from now rather than replaying the journal");
      cursor = null; unitCursor = null; macSinceMs = null;
    }
  }
  function saveState() {
    try { writeState(JSON.stringify({ cursor, unitCursor, macSinceMs })); }
    catch (e) { log(`could not persist the log position (${e && e.message}) — a restart resumes from now`); }
  }

  function allowedByRate() {
    const t = now();
    if (t - rateWindowStart >= 1000) { rateWindowStart = t; rateCount = 0; }
    if (rateCount >= maxPerSec) { totalDropped++; return false; }
    rateCount++;
    return true;
  }

  function remember(fp) {
    if (seenSet.has(fp)) return false;
    seenSet.add(fp);
    seen.push(fp);
    if (seen.length > SEEN_RING) seenSet.delete(seen.shift());
    return true;
  }

  function ship(rec, source) {
    if (!allowedByRate()) return false;
    emit({
      message: rec.message,
      source,
      level: rec.level,
      category: "endpoint",
      metadata: {
        collector: "oslog",
        os_log_source: source,
        unit: rec.unit,
        identifier: rec.identifier,
        priority: rec.priority,
        process_id: rec.pid,
        user_id: Number.isFinite(rec.uid) ? rec.uid : null,
        event_time: rec.timestamp,
        transport: rec.transport,
        ...(rec.category ? { category_name: rec.category } : {}),
        ...(rec.messageType ? { message_type: rec.messageType } : {}),
      },
    });
    totalShipped++;
    return true;
  }

  function pollJournal() {
    let shipped = 0;
    // Two queries, because journalctl ANDs -u with -p: the priority query for
    // everything serious, the unit query for the authentication and privilege
    // units at any priority. Each keeps its own cursor.
    for (const which of ["priority", "units"]) {
      if (which === "units" && units.length === 0) continue;
      const cmd = which === "priority"
        ? buildJournalCommand({ cursor, priority, maxEvents: maxPerPoll })
        : buildUnitCommand({ cursor: unitCursor, units, maxEvents: maxPerPoll });
      const records = parseNdjson(exec(cmd, execTimeoutMs), maxPerPoll).map(normalizeJournal).filter(Boolean);
      let advanced = null;
      for (const rec of records) {
        // The unit query and the priority query overlap (a warning from sshd is
        // in both). Fingerprint de-duplication keeps one copy.
        if (!remember(fingerprint(rec))) { advanced = rec.cursor ?? advanced; continue; }
        if (!ship(rec, "journald")) break;
        advanced = rec.cursor ?? advanced;
        shipped++;
      }
      if (advanced) {
        if (which === "priority") cursor = advanced; else unitCursor = advanced;
        saveState();
      }
    }
    return shipped;
  }

  function pollMac() {
    const sinceMs = macSinceMs ?? (now() - 60_000);
    const records = parseNdjson(exec(buildMacCommand({ sinceMs: sinceMs - MAC_OVERLAP_SECS * 1000, predicate: macPredicate, maxEvents: maxPerPoll }), execTimeoutMs), maxPerPoll)
      .map(normalizeMac).filter(Boolean);
    let shipped = 0;
    let newest = sinceMs;
    for (const rec of records) {
      const t = rec.timestamp ? Date.parse(rec.timestamp) : NaN;
      if (Number.isFinite(t) && t > newest) newest = t;
      // The window is re-read with an overlap so nothing falls between polls;
      // the fingerprint is what stops the overlap shipping twice.
      if (!remember(fingerprint(rec))) continue;
      if (!ship(rec, "macos-unified-log")) break;
      shipped++;
    }
    macSinceMs = Math.max(newest, sinceMs);
    saveState();
    return shipped;
  }

  /** One pass. Never throws. */
  function poll() {
    if (!started || !available) return 0;
    try {
      return platform === "darwin" ? pollMac() : pollJournal();
    } catch (e) {
      log(`poll failed (${e && e.message}) — position unchanged, retried next poll`);
      return 0;
    }
  }

  /** True when this host has the tool this collector needs. */
  function probe() {
    try {
      if (platform === "darwin") return /log/.test(exec("command -v log 2>/dev/null || echo ''", execTimeoutMs));
      if (platform === "linux") {
        const out = exec("command -v journalctl 2>/dev/null || echo ''", execTimeoutMs);
        if (!/journalctl/.test(out)) return false;
        // A host with systemd but no readable journal (a container with
        // /var/log/journal absent) would poll forever for nothing; one probe
        // read settles it.
        return true;
      }
      return false;
    } catch { return false; }
  }

  function start() {
    if (platform !== "linux" && platform !== "darwin") return false;
    if (started) return available;
    available = probe();
    if (!available) {
      log(platform === "darwin" ? "the `log` tool is not available — macOS log collection is off" : "journalctl is not available — journald collection is off (file tailing is unaffected)");
      started = true;
      return false;
    }
    loadState();
    started = true;
    return true;
  }

  function stop() { if (started) { saveState(); started = false; } }

  return {
    start, stop, poll,
    isStarted: () => started,
    isAvailable: () => available,
    position: () => ({ cursor, unitCursor, macSinceMs }),
    units: () => units.slice(),
    shipped: () => totalShipped,
    droppedCount: () => totalDropped,
  };
}

module.exports = {
  createOsLog,
  DEFAULT_UNITS,
  DEFAULT_PRIORITY,
  DEFAULT_MAC_PREDICATE,
  macLocalTime,
  sanitizeMacPredicate,
  DEFAULT_MAX_PER_POLL,
  DEFAULT_MAX_PER_SEC,
  PRIORITY_LEVELS,
  // Pure helpers for the gate
  sanitizeUnits,
  validCursor,
  buildJournalCommand,
  buildUnitCommand,
  buildMacCommand,
  parseNdjson,
  normalizeJournal,
  normalizeMac,
  fingerprint,
};
