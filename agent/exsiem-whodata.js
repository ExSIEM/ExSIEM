/**
 * ExSIEM FIM who-data (attribution) via Linux auditd.
 *
 * Answers "WHO changed that file?" for the agent's file integrity monitor.
 * When auditd is present, the agent installs one audit watch rule per FIM
 * path (`auditctl -w <path> -p wa -k exsiem_fim`), tails
 * /var/log/audit/audit.log (rotation-aware), correlates SYSCALL/CWD/PATH
 * record groups by audit event id, and keeps a short ring buffer of
 * path -> recent who-records. When the FIM scan later reports an
 * added/modified/deleted path, the agent joins the freshest matching record
 * (within a ~5 minute window) into the event's metadata as `who`.
 *
 * Honest limits, stated up front:
 *  - Linux + auditd only. If `auditctl` is missing or unresponsive the whole
 *    feature disables itself with ONE console line and FIM continues exactly
 *    as before — no attribution, no errors, no retry storm.
 *  - Attribution is best-effort join-by-path-and-time, not a kernel-level
 *    guarantee: if several actors touch the same file inside one FIM
 *    interval, the newest actor wins; if the audit event aged out of the
 *    window (default 5 min) the FIM event ships without `who`, unchanged.
 *  - Rule hygiene: only rules WE added (tracked per path, with our key) are
 *    removed on shutdown via `auditctl -W`. The audit ruleset is never
 *    flushed (`auditctl -D` is never issued). A leftover rule with our key
 *    from a crashed previous run is adopted as ours so it still gets cleaned
 *    up.
 *
 * Zero dependencies; all I/O (exec, fs, clock) is injectable through
 * createWhodata() options so the parse/join/bookkeeping logic is fully
 * unit-testable without a live auditd (same pattern as exsiem-rootcheck.js).
 *
 * #StumpIndustriesLLC;)
 */

"use strict";

const fs = require("fs");
const { execSync } = require("child_process");

// Audit key attached to every rule we add — and the filter for which audit
// record groups we consume.
const AUDIT_KEY = "exsiem_fim";

// auditd reports an unset login uid (daemons, pre-login) as 2^32-1.
const AUID_UNSET = 4294967295;

// How long a who-record stays joinable after the syscall happened. FIM scans
// default to every 300s, so 5 minutes covers a full interval.
const WHO_WINDOW_MS = 5 * 60 * 1000;

// A record group (SYSCALL + CWD + PATH... lines sharing one event id) is
// finalized when its EOE record arrives or this long after its last line.
const GROUP_LINGER_MS = 1500;

// Ring buffer bounds: total distinct paths tracked, and records kept per path.
const MAX_PATHS_TRACKED = 512;
const MAX_RECORDS_PER_PATH = 8;
const MAX_OPEN_GROUPS = 256;

const DEFAULT_AUDIT_LOG = "/var/log/audit/audit.log";
const MAX_TAIL_READ_BYTES = 512 * 1024; // per tick, so a flood can't stall us

// x86_64 syscall numbers for the file-mutation calls a `-p wa` watch can
// produce. Anything unknown falls back to "syscall-<n>"; enriched logs that
// already carry a name pass through untouched.
const SYSCALL_NAMES_X86_64 = {
  1: "write", 2: "open", 76: "truncate", 77: "ftruncate", 82: "rename",
  85: "creat", 86: "link", 87: "unlink", 88: "symlink", 90: "chmod",
  92: "chown", 94: "lchown", 133: "mknod", 165: "mount", 166: "umount2",
  188: "setxattr", 189: "lsetxattr", 257: "openat", 259: "mknodat",
  260: "fchownat", 263: "unlinkat", 264: "renameat", 265: "linkat",
  266: "symlinkat", 268: "fchmodat", 316: "renameat2", 437: "openat2",
};

// ── Pure parsing helpers (exported for tests) ────────────────────────────────

/** Map a numeric syscall field to a name; pass through already-named values. */
function syscallName(value) {
  if (value === undefined || value === null || value === "") return null;
  const s = String(value).trim();
  if (/^\d+$/.test(s)) {
    const n = parseInt(s, 10);
    return SYSCALL_NAMES_X86_64[n] || `syscall-${n}`;
  }
  return s;
}

/**
 * Decode a single audit field value. auditd quotes plain strings
 * (name="/etc/passwd"), hex-encodes values containing special characters
 * WITHOUT quotes (name=2F6574632F7061737377642031), and uses (null)/(none)
 * for absent values. Bare tokens (pids, uids) pass through as-is; a
 * hex-looking token is only decoded when the result is printable text.
 */
function decodeAuditField(raw) {
  if (raw === undefined || raw === null) return null;
  const s = String(raw);
  if (s === "(null)" || s === "(none)" || s === "") return null;
  if (s.startsWith('"')) return s.replace(/^"/, "").replace(/"$/, "");
  if (/^[0-9A-Fa-f]+$/.test(s) && s.length >= 4 && s.length % 2 === 0) {
    try {
      const decoded = Buffer.from(s, "hex").toString("utf8");
      // \x01 is auditd's separator for multi-key rules — treat as a space.
      const stripped = decoded.replace(/\0+$/, "").replace(/\x01/g, " ");
      // Reject decodes that yield control or replacement characters — that
      // was a bare number/id or non-UTF-8 bytes, not a hex-encoded string.
      if (stripped.length > 0 && !/[\x00-\x08\x0b\x0c\x0e-\x1f�]/.test(stripped)) {
        return stripped.replace(/\0/g, " ").trim();
      }
    } catch { /* fall through to raw */ }
  }
  return s;
}

/**
 * Parse one raw audit.log line into { type, eventId, ts, fields } or null.
 * Field values are left RAW (still quoted / hex) — decode per field with
 * decodeAuditField() so numeric fields are never mangled.
 */
function parseAuditLine(line) {
  const m = String(line || "").match(/^type=(\S+)\s+msg=audit\((\d+)\.(\d{1,3}):(\d+)\):\s*(.*)$/);
  if (!m) return null;
  const fields = {};
  const re = /([A-Za-z0-9_-]+)=("[^"]*"|\S*)/g;
  let t;
  while ((t = re.exec(m[5])) !== null) fields[t[1]] = t[2];
  return {
    type: m[1],
    eventId: m[4],
    ts: parseInt(m[2], 10) * 1000 + parseInt(m[3].padEnd(3, "0"), 10),
    fields,
  };
}

/** Parse /etc/passwd text into a { uid: username } map. */
function parsePasswdUsers(text) {
  const users = {};
  for (const line of String(text || "").split("\n")) {
    const parts = line.split(":");
    if (parts.length < 3 || !parts[0]) continue;
    const uid = parseInt(parts[2], 10);
    if (Number.isFinite(uid)) users[uid] = parts[0];
  }
  return users;
}

// ── Factory ───────────────────────────────────────────────────────────────────

/**
 * @param {{
 *   platform?: string,           // override process.platform
 *   auditKey?: string,           // audit rule key (default "exsiem_fim")
 *   auditLogPath?: string,       // default /var/log/audit/audit.log
 *                                // (env EXSIEM_AUDIT_LOG also honored)
 *   windowMs?: number,           // attribution join window (default 5 min)
 *   tailIntervalMs?: number,     // tail poll period (default 2000)
 *   now?: () => number,          // injectable clock
 *   log?: (msg: string) => void,
 *   exec?: (cmd: string) => string,          // throws on failure
 *   readFile?: (p: string) => string,
 *   statSync?, openSync?, readSync?, closeSync?,
 * }} options
 */
function createWhodata(options = {}) {
  const platform = options.platform || process.platform;
  const auditKey = options.auditKey || AUDIT_KEY;
  const auditLogPath = options.auditLogPath || process.env.EXSIEM_AUDIT_LOG || DEFAULT_AUDIT_LOG;
  const windowMs = options.windowMs > 0 ? options.windowMs : WHO_WINDOW_MS;
  const tailIntervalMs = options.tailIntervalMs > 0 ? options.tailIntervalMs : 2000;
  const now = options.now || (() => Date.now());
  const log = options.log || ((msg) => console.log(msg));

  const deps = {
    exec: options.exec || ((cmd) => execSync(cmd, {
      encoding: "utf8",
      timeout: 5000,
      stdio: ["ignore", "pipe", "pipe"],
    })),
    readFile: options.readFile || ((p) => fs.readFileSync(p, "utf8")),
    statSync: options.statSync || ((p) => fs.statSync(p)),
    openSync: options.openSync || ((p, flags) => fs.openSync(p, flags)),
    readSync: options.readSync || ((fd, buf, off, len, pos) => fs.readSync(fd, buf, off, len, pos)),
    closeSync: options.closeSync || ((fd) => fs.closeSync(fd)),
    fstatSync: options.fstatSync || ((fd) => fs.fstatSync(fd)),
  };

  // ── State ──
  let available = null;            // null = not probed yet
  let announcedUnavailable = false;
  const ourRules = new Set();      // paths whose watch rule WE added (or adopted)
  const groups = new Map();        // eventId -> { ts, lastTouched, syscall, cwd, paths[] }
  const buffer = new Map();        // path -> [{ ts, who }] newest-first
  let tailTimer = null;
  let tailPos = 0;
  let tailIno = null;
  let tailCarry = "";
  let tailFd = null;            // held fd bound to the inode being drained (rotation-safe)
  let passwdCache = null;
  let passwdCacheAt = 0;

  const warned = new Set();
  function warnOnce(name, err) {
    if (warned.has(name)) return;
    warned.add(name);
    log(`[whodata] ${name} failed (continuing): ${err && err.message ? err.message : err}`);
  }

  const shq = (p) => `'${String(p).replace(/'/g, "'\\''")}'`;

  // ── Availability ──
  function checkAvailable() {
    try {
      const out = String(deps.exec("auditctl -s"));
      return out.trim().length > 0;
    } catch {
      return false;
    }
  }

  // ── Rule bookkeeping (add/remove ONLY our rules; never `auditctl -D`) ──
  function addRule(p) {
    try {
      deps.exec(`auditctl -w ${shq(p)} -p wa -k ${auditKey}`);
      ourRules.add(p);
    } catch (e) {
      const msg = String((e && (e.stderr || e.message)) || e);
      // "Rule exists" with our key = leftover from a previous (crashed) run
      // of this agent. Adopt it so shutdown still removes it.
      if (/exist/i.test(msg)) {
        ourRules.add(p);
        return;
      }
      warnOnce(`rule-add ${p}`, e);
    }
  }

  function removeRule(p) {
    try {
      deps.exec(`auditctl -W ${shq(p)} -p wa -k ${auditKey}`);
    } catch (e) {
      warnOnce(`rule-remove ${p}`, e);
    }
    ourRules.delete(p);
  }

  // ── Passwd resolution (auid/uid -> username), cached 60s ──
  function resolveUid(uid) {
    if (uid === null || uid === undefined || !Number.isFinite(uid)) return null;
    try {
      if (!passwdCache || now() - passwdCacheAt > 60_000) {
        passwdCache = parsePasswdUsers(String(deps.readFile("/etc/passwd")));
        passwdCacheAt = now();
      }
      return passwdCache[uid] !== undefined ? passwdCache[uid] : null;
    } catch {
      return null;
    }
  }

  // ── Record-group correlation ──
  function ingestLine(line) {
    try {
      const rec = parseAuditLine(line);
      if (!rec) return;
      if (rec.type === "EOE") {
        const done = groups.get(rec.eventId);
        if (done) {
          groups.delete(rec.eventId);
          finalizeGroup(done);
        }
        return;
      }
      let g = groups.get(rec.eventId);
      if (!g) {
        if (groups.size >= MAX_OPEN_GROUPS) finalizeStale(true);
        g = { ts: rec.ts, lastTouched: now(), syscall: null, cwd: null, paths: [] };
        groups.set(rec.eventId, g);
      }
      g.lastTouched = now();
      if (rec.type === "SYSCALL") {
        g.syscall = rec.fields;
      } else if (rec.type === "CWD") {
        g.cwd = decodeAuditField(rec.fields.cwd);
      } else if (rec.type === "PATH") {
        const name = decodeAuditField(rec.fields.name);
        const nametype = String(rec.fields.nametype || "").toUpperCase();
        // PARENT entries name the containing directory, not the target.
        if (name && nametype !== "PARENT" && g.paths.length < 16) {
          g.paths.push(name);
        }
      }
    } catch (e) {
      warnOnce("ingest", e);
    }
  }

  function finalizeGroup(g) {
    try {
      if (!g || !g.syscall || g.paths.length === 0) return;
      const key = decodeAuditField(g.syscall.key);
      if (!key || key.indexOf(auditKey) === -1) return; // not our watch

      const auidRaw = parseInt(g.syscall.auid, 10);
      const auid = Number.isFinite(auidRaw) && auidRaw !== AUID_UNSET ? auidRaw : null;
      const uidRaw = parseInt(g.syscall.uid, 10);
      const uid = Number.isFinite(uidRaw) ? uidRaw : null;
      const pidRaw = parseInt(g.syscall.pid, 10);
      const who = {
        // Prefer the login uid (who actually logged in, survives su/sudo);
        // fall back to the effective uid for auid-unset daemons.
        user: resolveUid(auid !== null ? auid : uid),
        auid,
        uid,
        pid: Number.isFinite(pidRaw) ? pidRaw : null,
        exe: decodeAuditField(g.syscall.exe),
        comm: decodeAuditField(g.syscall.comm),
        syscall: syscallName(decodeAuditField(g.syscall.syscall)),
        timestamp: new Date(g.ts).toISOString(),
      };

      const seen = new Set();
      for (let name of g.paths) {
        if (!name.startsWith("/")) {
          if (!g.cwd) continue; // relative name with no CWD record — can't resolve
          name = `${g.cwd.replace(/\/+$/, "")}/${name}`;
        }
        name = name.replace(/\/{2,}/g, "/");
        if (name.length > 1) name = name.replace(/\/+$/, "");
        if (seen.has(name)) continue;
        seen.add(name);
        recordWho(name, who, g.ts);
      }
    } catch (e) {
      warnOnce("finalize", e);
    }
  }

  function finalizeStale(force) {
    const cutoff = now() - GROUP_LINGER_MS;
    for (const [id, g] of groups) {
      if (force || g.lastTouched <= cutoff) {
        groups.delete(id);
        finalizeGroup(g);
      }
    }
  }

  // ── Ring buffer ──
  function recordWho(filePath, who, ts) {
    let list = buffer.get(filePath);
    if (!list) {
      if (buffer.size >= MAX_PATHS_TRACKED) pruneBuffer(true);
      list = [];
      buffer.set(filePath, list);
    }
    list.unshift({ ts, who });
    if (list.length > MAX_RECORDS_PER_PATH) list.length = MAX_RECORDS_PER_PATH;
  }

  function pruneBuffer(evictOldest) {
    const cutoff = now() - windowMs;
    for (const [p, list] of buffer) {
      const kept = list.filter((r) => r.ts >= cutoff);
      if (kept.length === 0) buffer.delete(p);
      else if (kept.length !== list.length) buffer.set(p, kept);
    }
    // Still over the cap after expiry: drop the paths with the oldest
    // newest-record first.
    if (evictOldest && buffer.size >= MAX_PATHS_TRACKED) {
      const entries = Array.from(buffer.entries()).sort((a, b) => a[1][0].ts - b[1][0].ts);
      for (const [p] of entries.slice(0, Math.max(1, buffer.size - MAX_PATHS_TRACKED + 1))) {
        buffer.delete(p);
      }
    }
  }

  /**
   * The join the FIM scan calls: freshest who-record for this exact path
   * within the window, or null (in which case the FIM event ships unchanged).
   * Never throws.
   */
  function attributionFor(filePath) {
    try {
      finalizeStale(false); // pick up groups whose EOE never arrived
      const list = buffer.get(String(filePath));
      if (!list || list.length === 0) return null;
      const cutoff = now() - windowMs;
      const hit = list.find((r) => r.ts >= cutoff); // newest-first order
      return hit ? { ...hit.who } : null;
    } catch {
      return null;
    }
  }

  function closeTailFd() {
    if (tailFd !== null) { try { deps.closeSync(tailFd); } catch {} tailFd = null; }
  }

  // ── Rotation-aware audit.log tail (callback into ingestLine) ──
  // HOLDS an fd across ticks and drains the HELD inode via fstat(fd) — after a
  // rename-rotation (auditd's default max_log_file_action=ROTATE renames
  // audit.log→audit.log.1 and creates a new-inode audit.log) the held fd still
  // points at the OLD file, so its un-read tail — SYSCALL/PATH who-records for
  // file changes written just before rotation — is recovered before switching.
  // The old code re-opened the PATH each tick and reset tailPos=0 on inode
  // change, silently dropping the rotated-away inode's tail (the exact R333/R363
  // class, see exsiem-proctree.js / exsiem-credguard.js / exsiem-agent.js). The
  // MAX_TAIL_READ_BYTES per-tick cap is preserved: the switch to a rotated inode
  // happens ONLY once the held inode is fully drained, so a burst just delays the
  // switch — it never abandons bytes. Feeds a parser callback instead of the log
  // queue, and carries partial lines across reads.
  function pollTail() {
    try {
      if (tailFd === null) {
        let st0;
        try { st0 = deps.statSync(auditLogPath); } catch { return; } // rotation gap — retry next tick
        try { tailFd = deps.openSync(auditLogPath, "r"); } catch { return; }
        tailIno = st0.ino;
      }
      let heldSize;
      try { heldSize = deps.fstatSync(tailFd).size; } catch { closeTailFd(); return; }
      if (heldSize < tailPos) { tailPos = 0; tailCarry = ""; } // in-place truncation
      if (heldSize > tailPos) {
        const want = Math.min(heldSize - tailPos, MAX_TAIL_READ_BYTES);
        const buf = Buffer.alloc(want);
        const n = deps.readSync(tailFd, buf, 0, want, tailPos);
        if (n > 0) {
          tailPos += n;
          const text = tailCarry + buf.slice(0, n).toString("utf8");
          const lines = text.split("\n");
          tailCarry = lines.pop() || "";
          for (const line of lines) ingestLine(line);
        }
      }
      // Switch to a rename-rotated new inode ONLY after the held inode is drained.
      if (tailPos >= heldSize) {
        let st;
        try { st = deps.statSync(auditLogPath); } catch { st = null; }
        if (st && st.ino !== tailIno) {
          closeTailFd();
          try { tailFd = deps.openSync(auditLogPath, "r"); } catch { tailFd = null; return; }
          tailIno = st.ino; tailPos = 0; tailCarry = "";
        }
      }
      finalizeStale(false);
      pruneBuffer(false);
    } catch (e) {
      warnOnce("tail", e);
    }
  }

  function startTail() {
    if (tailTimer) return;
    try {
      const st = deps.statSync(auditLogPath);
      tailPos = st.size; // start from the end — history isn't attribution
      tailIno = st.ino;
    } catch {
      tailPos = 0;
      tailIno = null;
    }
    tailTimer = setInterval(pollTail, tailIntervalMs);
    if (tailTimer.unref) tailTimer.unref();
  }

  // ── Lifecycle ──
  /**
   * Install/refresh watch rules for `paths` and start the tail. Idempotent:
   * re-calling with a changed path list adds the new watches and removes
   * only OUR now-unwanted ones. Returns true when who-data is running,
   * false when auditd is unavailable (logged once, honestly).
   */
  function start(paths) {
    try {
      if (platform !== "linux") return false;
      if (available === null) available = checkAvailable();
      if (!available) {
        if (!announcedUnavailable) {
          announcedUnavailable = true;
          log("[whodata] auditd not available (auditctl missing or unresponsive) — FIM who-data disabled; FIM continues without attribution");
        }
        return false;
      }
      const desired = new Set(
        (Array.isArray(paths) ? paths : []).filter((p) => typeof p === "string" && p.startsWith("/")),
      );
      for (const p of Array.from(ourRules)) {
        if (!desired.has(p)) removeRule(p);
      }
      for (const p of desired) {
        if (!ourRules.has(p)) addRule(p);
      }
      startTail();
      return true;
    } catch (e) {
      warnOnce("start", e);
      return false;
    }
  }

  /** Stop the tail and remove ONLY the rules we added. Never flushes. */
  function stop() {
    try {
      if (tailTimer) {
        clearInterval(tailTimer);
        tailTimer = null;
      }
      closeTailFd();
      for (const p of Array.from(ourRules)) removeRule(p);
    } catch (e) {
      warnOnce("stop", e);
    }
  }

  return {
    start,
    stop,
    attributionFor,
    isAvailable: () => available === true,
    installedRules: () => Array.from(ourRules),
    // Test/simulation hooks (also used internally by the tail)
    ingestLine,
    flush: () => finalizeStale(true),
    pollTail,
  };
}

module.exports = {
  createWhodata,
  AUDIT_KEY,
  AUID_UNSET,
  WHO_WINDOW_MS,
  // Pure helpers exported for unit tests
  parseAuditLine,
  decodeAuditField,
  parsePasswdUsers,
  syscallName,
};
