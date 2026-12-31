/**
 * ExSIEM process-execution telemetry & process-tree lineage.
 *
 * The agent's existing process monitor (checkProcesses) only SAMPLES the live
 * process list every metrics interval: it misses short-lived processes entirely
 * and carries no parent→child lineage. Real EDR needs an execution EVENT stream
 * — every new process exec, with its parent chain, command line and user — so a
 * lineage rule like `parentName == 'winword.exe' AND cmd contains powershell`
 * can fire. This module produces exactly that stream, normalized across OSes.
 *
 * Sources, best-first per platform (chosen at start(), reported honestly):
 *   Linux + auditd  → an execve audit rule (`-a always,exit -S execve
 *     -F key=exsiem_exec`, b64 + b32). We tail /var/log/audit/audit.log,
 *     correlate SYSCALL+EXECVE+CWD+PATH record groups by event id (REUSING the
 *     exact parse machinery of exsiem-whodata.js), reconstruct the command line
 *     from the EXECVE argv (a0..aN, hex-decoded), resolve auid/uid→username via
 *     /etc/passwd, and resolve the parent (parentName/parentCmd) from
 *     /proc/<ppid>. This is the ONLY source that reliably catches sub-interval
 *     processes. Coexists with whodata's FIM rules — distinct key (exsiem_exec
 *     vs exsiem_fim); each module removes ONLY its own rules on stop; the
 *     ruleset is never flushed (`auditctl -D` is never issued).
 *   Linux, no auditd → a lightweight /proc poller: diff the pid set between
 *     ticks, and for each NEW pid read /proc/<pid>/{stat(ppid),comm,cmdline,
 *     status(Uid),loginuid,exe}. HONEST LIMIT: this misses processes that live
 *     and die inside one poll interval — auditd is strictly better.
 *   Windows → Security EventID 4688 (process creation; New Process Name,
 *     Creator Process = parent, and Command Line WHEN the "Include command line
 *     in process creation events" audit policy is enabled) via the same
 *     wevtutil polling the agent already uses, PLUS Sysmon EventID 1 (richer:
 *     full cmdline, ParentImage, hashes, user) when the Sysmon channel exists.
 *   macOS → best-effort periodic `ps` diff (pid,ppid,user,comm,command) for new
 *     pids with ppid lineage. No cheap kernel exec stream without ESF/native.
 *
 * Each exec is emitted as a `source:'process-exec'` / `category:'process'` /
 * `level:'info'` event whose metadata is the full normalized record incl.
 * lineage, and is ALSO fed through the injected pre-detection evalProcess so
 * process + lineage rules fire on the richer stream (matches ride the durable
 * spool, offline-capable). A fork-bomb / build server can't flood the SIEM: the
 * emit path is rate-limited (events/sec cap) with a periodic dropped-count
 * summary event.
 *
 * Zero dependencies (Node core + the pure helpers already in exsiem-whodata.js).
 * All impurity (exec, fs, /proc reads, clock, emit, predetect) is injectable via
 * createProcTree() so the parse / correlation / lineage / rate-limit logic is
 * fully unit-testable without a live auditd, /proc, Windows or ps — same pattern
 * as exsiem-whodata.js / exsiem-netmon.js.
 *
 * #StumpIndustriesLLC;)
 */

"use strict";

const fs = require("fs");
const { execSync } = require("child_process");
// REUSE the robust audit.log parse machinery instead of re-implementing it.
const { parseAuditLine, decodeAuditField, parsePasswdUsers } = require("./exsiem-whodata.js");

// Audit key on every execve rule we add — and the filter for which record
// groups we consume. DISTINCT from whodata's exsiem_fim so the two coexist.
const AUDIT_KEY = "exsiem_exec";

// auditd reports an unset login uid (daemons, pre-login) as 2^32-1.
const AUID_UNSET = 4294967295;

const DEFAULT_AUDIT_LOG = "/var/log/audit/audit.log";
const MAX_TAIL_READ_BYTES = 512 * 1024; // per tick, so an exec flood can't stall us
const GROUP_LINGER_MS = 1500;           // finalize a record group this long after its last line
const MAX_OPEN_GROUPS = 512;
const MAX_ARGV = 512;                   // cap argv reconstruction
const MAX_CMDLINE_LEN = 4096;

// Rate limiting: a fork-bomb / build server must not flood the SIEM.
const DEFAULT_MAX_EVENTS_PER_SEC = 50;
// How many seconds of the sustained rate a burst may spend at once. A host
// that starts a few hundred processes in one second (a patch install, a logon
// storm, a build) is shipped whole; only a burst that LASTS is held to the rate.
const DEFAULT_BURST_SECONDS = 20;
// Windows: events per wevtutil read, and reads per poll when each comes back full.
const WIN_BATCH = 200;
const WIN_MAX_BATCHES = 10;
const RATE_SUMMARY_MIN_INTERVAL_MS = 10_000; // at most one drop-summary per 10s

// /proc-poll bounds
const MAX_NEW_PIDS_PER_TICK = 4096; // cap events produced by a single diff

// x86_64 / arm64 execve syscall numbers (for enrichment; our-rule filtering is
// by key, not number, so an unknown arch still works).
const EXECVE_SYSCALLS = new Set([59, 322, 221, 281, 11]);

// ── Pure helpers (exported for tests) ─────────────────────────────────────────

/**
 * Reconstruct a command line from a parsed EXECVE record's fields.
 * auditd emits argc=N and a0..a(N-1); each value is quoted or hex-encoded, and
 * decodeAuditField() handles both. Args are joined with a single space.
 */
function reconstructCmdline(execveFields) {
  if (!execveFields) return null;
  let argc = parseInt(execveFields.argc, 10);
  if (!Number.isFinite(argc) || argc < 0) {
    // No argc — count the a<N> fields present.
    argc = 0;
    while (execveFields[`a${argc}`] !== undefined && argc < MAX_ARGV) argc++;
  }
  argc = Math.min(argc, MAX_ARGV);
  const parts = [];
  for (let i = 0; i < argc; i++) {
    const raw = execveFields[`a${i}`];
    if (raw === undefined) continue;
    const v = decodeAuditField(raw);
    parts.push(v == null ? "" : v);
  }
  const cmd = parts.join(" ").trim();
  if (!cmd) return null;
  return cmd.length > MAX_CMDLINE_LEN ? cmd.slice(0, MAX_CMDLINE_LEN) : cmd;
}

/**
 * Parse /proc/<pid>/stat contents → { comm, ppid } (or null). The comm field is
 * wrapped in parens and may itself contain spaces AND parens, so we split on the
 * LAST ')' — the canonical robust parse.
 */
function parseProcStat(text) {
  const s = String(text || "");
  const open = s.indexOf("(");
  const close = s.lastIndexOf(")");
  if (open === -1 || close === -1 || close < open) return null;
  const comm = s.slice(open + 1, close);
  const rest = s.slice(close + 1).trim().split(/\s+/);
  // rest[0] = state, rest[1] = ppid
  const ppid = parseInt(rest[1], 10);
  return { comm, ppid: Number.isFinite(ppid) ? ppid : null };
}

/** Parse the real uid out of /proc/<pid>/status ("Uid:\treal\teff\t..."). */
function parseProcStatusUid(text) {
  const m = String(text || "").match(/^Uid:\s*(\d+)/m);
  return m ? parseInt(m[1], 10) : null;
}

/** NUL-separated /proc/<pid>/cmdline → space-joined string (or null). */
function decodeProcCmdline(raw) {
  if (raw == null) return null;
  const s = Buffer.isBuffer(raw) ? raw.toString("utf8") : String(raw);
  const cmd = s.replace(/\0+$/g, "").split("\0").filter((x) => x.length > 0).join(" ").trim();
  if (!cmd) return null;
  return cmd.length > MAX_CMDLINE_LEN ? cmd.slice(0, MAX_CMDLINE_LEN) : cmd;
}

/**
 * Parse a Windows Security EventID 4688 (process creation) text block into a
 * normalized exec record, or null. Fields as rendered by `wevtutil ... /f:text`.
 * Command line is present ONLY when the "Include command line in process
 * creation events" audit policy is enabled.
 */
// Undo the five predefined XML entities wevtutil /f:xml emits inside <Data>
// values (command lines routinely contain & < > " '). Replace &amp; LAST so a
// "&" already decoded from another entity isn't re-processed.
function unescapeXml(s) {
  if (s == null) return s;
  return String(s)
    .replace(/&lt;/g, "<").replace(/&gt;/g, ">")
    .replace(/&quot;/g, '"').replace(/&apos;/g, "'")
    .replace(/&amp;/g, "&");
}

function parseWindows4688(text) {
  const t = String(text || "");
  if (!/\b4688\b/.test(t)) return null;
  // Accept BOTH wevtutil render formats: /f:xml `<Data Name='X'>v</Data>` and the
  // legacy /f:text `Label : v`. The Windows pollers request /f:xml (Round 342 —
  // the /f:text `Date:` is machine-local and can't serve as a UTC cursor), so the
  // XML branch is the live path; the text branch stays for any text-format input.
  const field = (label, xmlName) => {
    if (xmlName) {
      const xm = t.match(new RegExp("<Data Name=['\"]" + xmlName + "['\"]\\s*>([^<]*)</Data>"));
      if (xm) { const v = unescapeXml(xm[1]).trim(); return v ? v : null; }
    }
    const m = t.match(new RegExp(label.replace(/[.*+?^${}()|[\]\\]/g, "\\$&") + "\\s*:\\s*(.+)"));
    return m ? m[1].trim() : null;
  };
  const newProc = field("New Process Name", "NewProcessName");
  const newPidHex = field("New Process ID", "NewProcessId");
  const parentProc = field("Creator Process Name", "ParentProcessName");
  const parentPidHex = field("Creator Process ID", "ProcessId");
  const cmdline = field("Process Command Line", "CommandLine");
  const user = field("Account Name", "SubjectUserName");
  const hexToInt = (h) => {
    if (!h) return null;
    const n = parseInt(String(h).replace(/^0x/i, ""), 16);
    return Number.isFinite(n) ? n : null;
  };
  if (!newProc && !newPidHex) return null;
  return {
    pid: hexToInt(newPidHex),
    ppid: hexToInt(parentPidHex),
    uid: null,
    user: user && user !== "-" ? user : null,
    exe: newProc || null,
    comm: newProc ? newProc.replace(/^.*[\\/]/, "") : null,
    cmdline: cmdline && cmdline !== "-" ? cmdline : (newProc || null),
    cwd: null,
    parentName: parentProc ? parentProc.replace(/^.*[\\/]/, "") : null,
    parentCmd: parentProc || null,
    source: "eventlog",
  };
}

/**
 * Parse a Sysmon EventID 1 (process create) text block into a normalized exec
 * record, or null. Richer than 4688: full CommandLine, ParentImage,
 * ParentCommandLine, hashes, resolved User.
 */
function parseSysmon1(text) {
  const t = String(text || "");
  if (!/Microsoft-Windows-Sysmon/i.test(t) && !/\bSysmon\b/i.test(t)) {
    // Still accept an explicit EventID 1 Sysmon-shaped block.
    if (!/ProcessGuid|\bImage\s*:/.test(t)) return null;
  }
  // Sysmon EventData field names equal the rendered text labels, so the default
  // xmlName = label works for both /f:xml `<Data Name='X'>v</Data>` and /f:text
  // `Label : v`. See parseWindows4688 for why the pollers now request /f:xml.
  const field = (label, xmlName = label) => {
    const xm = t.match(new RegExp("<Data Name=['\"]" + xmlName + "['\"]\\s*>([^<]*)</Data>"));
    if (xm) { const v = unescapeXml(xm[1]).trim(); return v ? v : null; }
    const m = t.match(new RegExp("\\b" + label.replace(/[.*+?^${}()|[\]\\]/g, "\\$&") + "\\s*:\\s*(.+)"));
    return m ? m[1].trim() : null;
  };
  const image = field("Image");
  if (!image) return null;
  const pid = parseInt(field("ProcessId"), 10);
  const ppid = parseInt(field("ParentProcessId"), 10);
  const parentImage = field("ParentImage");
  return {
    pid: Number.isFinite(pid) ? pid : null,
    ppid: Number.isFinite(ppid) ? ppid : null,
    uid: null,
    user: field("User") || null,
    exe: image,
    comm: image.replace(/^.*[\\/]/, ""),
    cmdline: field("CommandLine") || image,
    cwd: field("CurrentDirectory") || null,
    parentName: parentImage ? parentImage.replace(/^.*[\\/]/, "") : null,
    parentCmd: field("ParentCommandLine") || parentImage || null,
    hashes: field("Hashes") || undefined,
    source: "sysmon",
  };
}

/**
 * Parse `ps -o pid=,ppid=,user=,comm=,command=` output into rows
 * [{ pid, ppid, user, comm, cmdline }]. macOS best-effort exec source.
 */
function parsePsOutput(text) {
  const rows = [];
  for (const line of String(text || "").split("\n")) {
    const s = line.trim();
    if (!s) continue;
    const m = s.match(/^(\d+)\s+(\d+)\s+(\S+)\s+(\S+)\s+(.*)$/);
    if (!m) continue;
    rows.push({
      pid: parseInt(m[1], 10),
      ppid: parseInt(m[2], 10),
      user: m[3],
      comm: m[4].replace(/^.*[\\/]/, ""),
      cmdline: (m[5] || m[4]).trim(),
    });
  }
  return rows;
}

// ── Factory ───────────────────────────────────────────────────────────────────

/**
 * @param {{
 *   platform?: string,
 *   auditKey?: string,
 *   auditLogPath?: string,
 *   maxEventsPerSec?: number,
 *   pollSecs?: number,               // informational (agent drives poll cadence)
 *   now?: () => number,
 *   log?: (msg: string) => void,
 *   emit?: (event: object) => void,  // the agent wires this to enqueue()
 *   evalProcess?: (rec: object) => object[], // pre-detection (returns events)
 *   exec?, readFile?, readdir?, readlink?, statSync?, openSync?, readSync?, closeSync?,
 * }} options
 */
function createProcTree(options = {}) {
  const platform = options.platform || process.platform;
  const auditKey = options.auditKey || AUDIT_KEY;
  const auditLogPath = options.auditLogPath || process.env.EXSIEM_AUDIT_LOG || DEFAULT_AUDIT_LOG;
  // The Windows event-log read follows procExecPollSecs, between 10 s and 30 s
  // (it was a fixed 30 s): each read starts wevtutil, so not faster than that.
  const winPollMs = () => Math.min(30, Math.max(10, Number(options.pollSecs) || 30)) * 1000;
  const maxEventsPerSec = options.maxEventsPerSec > 0 ? options.maxEventsPerSec : DEFAULT_MAX_EVENTS_PER_SEC;
  const maxBurst = options.maxBurst > 0 ? options.maxBurst : maxEventsPerSec * DEFAULT_BURST_SECONDS;
  // The agent's own helpers (PowerShell, reg, wevtutil, schtasks it starts to
  // collect) are its own work, not the host's: they are checked by
  // pre-detection like any process, but not shipped one by one or counted
  // against the cap — a busy collection cycle crowded out the host's own
  // process starts.
  const selfPid = options.selfPid === undefined ? process.pid : options.selfPid;
  const tailIntervalMs = options.tailIntervalMs > 0 ? options.tailIntervalMs : 2000;
  const now = options.now || (() => Date.now());
  const log = options.log || ((m) => console.warn("[process-exec] " + m));
  const emitRaw = typeof options.emit === "function" ? options.emit : () => {};
  const evalProcess = typeof options.evalProcess === "function" ? options.evalProcess : () => [];

  const deps = {
    // maxBuffer 16MB: wevtutil pulling a batch of Sysmon events with large
    // CommandLine fields can exceed Node's 1MB default, and without this
    // execSync throws ENOBUFS — the whole batch (and its detections) is dropped
    // for that poll. Matches netmon/persist/identity.
    exec: options.exec || ((cmd) => execSync(cmd, { encoding: "utf8", timeout: 5000, maxBuffer: 16 * 1024 * 1024, stdio: ["ignore", "pipe", "pipe"] })),
    readFile: options.readFile || ((p) => fs.readFileSync(p, "utf8")),
    readFileBuf: options.readFileBuf || ((p) => fs.readFileSync(p)),
    readdir: options.readdir || ((p) => fs.readdirSync(p)),
    readlink: options.readlink || ((p) => fs.readlinkSync(p)),
    statSync: options.statSync || ((p) => fs.statSync(p)),
    openSync: options.openSync || ((p, flags) => fs.openSync(p, flags)),
    readSync: options.readSync || ((fd, buf, off, len, pos) => fs.readSync(fd, buf, off, len, pos)),
    closeSync: options.closeSync || ((fd) => fs.closeSync(fd)),
    fstatSync: options.fstatSync || ((fd) => fs.fstatSync(fd)),
  };

  // ── State ──
  let source = null;            // 'auditd' | 'proc-poll' | 'eventlog' | 'ps' | 'none' | null
  let ourRule = false;          // whether WE installed the execve audit rule
  let tailTimer = null;
  let winTimer = null;
  let tailPos = 0;
  let tailIno = null;
  let tailCarry = "";
  let tailFd = null;            // held fd bound to the inode being drained (rotation-safe)
  const groups = new Map();     // eventId -> record group
  let knownPids = null;         // Set of pids seen last diff (null = unseeded)
  let passwdCache = null;
  let passwdCacheAt = 0;
  const winCursors = new Map(); // per channel+query → newest SystemTime processed

  // Rate-limit state: a token bucket on event time (rateAllows).
  let tokens = maxBurst;
  let tokensAt = null;
  let dropped = 0;
  let selfSkipped = 0;
  let lastDropSummaryAt = 0;

  const warned = new Set();
  function warnOnce(name, err) {
    if (warned.has(name)) return;
    warned.add(name);
    log(`${name} failed (continuing): ${err && err.message ? err.message : err}`);
  }

  // ── auid/uid → username (cached 60s) ──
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

  // ── Parent lineage from /proc (best-effort; parent may have exited) ──
  function resolveParent(ppid) {
    const out = { parentName: null, parentCmd: null };
    if (!Number.isFinite(ppid) || ppid <= 0) return out;
    try {
      const comm = String(deps.readFile(`/proc/${ppid}/comm`)).trim();
      if (comm) out.parentName = comm;
    } catch { /* parent exited or unreadable */ }
    try {
      const cmd = decodeProcCmdline(deps.readFileBuf(`/proc/${ppid}/cmdline`));
      if (cmd) {
        out.parentCmd = cmd;
        if (!out.parentName) out.parentName = cmd.split(/\s+/)[0].replace(/^.*[\\/]/, "");
      }
    } catch { /* best-effort */ }
    return out;
  }

  // ── Rate-limited emit + pre-detection fan-out ──
  // `atMs` is when the exec HAPPENED, where the source says (the Windows event
  // log). A 30-second poll hands over up to 30 seconds of execs at once; counted
  // against the clock of the poll they all fell in one second and everything
  // past the first maxEventsPerSec was dropped — on a busy Windows host, most
  // of them. Counted by their own time, only a real burst is capped.
  //
  // A token bucket: maxEventsPerSec refill it, up to maxBurst. A second with a
  // few hundred execs (patching, a logon storm) is shipped whole; a flood that
  // lasts is held to the rate. Execs a poll hands over out of order do not
  // refill it.
  function rateAllows(atMs) {
    const t = Number.isFinite(atMs) ? atMs : now();
    if (tokensAt === null) tokensAt = t;
    if (t > tokensAt) {
      tokens = Math.min(maxBurst, tokens + ((t - tokensAt) * maxEventsPerSec) / 1000);
      tokensAt = t;
    }
    if (tokens < 1) return false;
    tokens -= 1;
    return true;
  }

  function maybeEmitDropSummary() {
    const t = now();
    if (dropped > 0 && t - lastDropSummaryAt >= RATE_SUMMARY_MIN_INTERVAL_MS) {
      const n = dropped;
      dropped = 0;
      lastDropSummaryAt = t;
      try {
        emitRaw({
          message: `process-exec: rate limit exceeded — dropped ${n} exec event${n === 1 ? "" : "s"} (cap ${maxEventsPerSec}/s, bursts of ${maxBurst}; each was still checked by on-host detection)`,
          source: "process-exec",
          level: "warn",
          category: "process",
          metadata: { droppedCount: n, capPerSec: maxEventsPerSec, burst: maxBurst },
        });
      } catch (e) { warnOnce("drop-summary", e); }
    }
  }

  // Pre-detection for one exec: always, whether or not the exec itself is
  // shipped. A process the cap held back used to skip detection entirely, so a
  // malicious start inside a burst was never even looked at.
  function detect(rec) {
    let detections;
    try {
      detections = evalProcess({
        pid: rec.pid,
        cmd: rec.cmdline || rec.exe || rec.comm || "",
        user: rec.user || undefined,
        ppid: rec.ppid,
        parentName: rec.parentName || undefined,
        exe: rec.exe || undefined,
        cwd: rec.cwd || undefined,
      }) || [];
    } catch (e) { warnOnce("predetect", e); return; }
    for (const ev of detections) {
      try { emitRaw(ev); } catch (e) { warnOnce("emit-detection", e); }
    }
  }

  function emitExec(rec, atMs) {
    try {
      if (!rec) return;
      if (selfPid && rec.ppid === selfPid) {
        selfSkipped++;
        detect(rec);
        return;
      }
      if (!rateAllows(atMs)) {
        dropped++;
        detect(rec);
        maybeEmitDropSummary();
        return;
      }
      const label = rec.comm || rec.exe || `pid ${rec.pid}`;
      const parentLabel = rec.parentName || (rec.ppid != null ? `ppid ${rec.ppid}` : "?");
      const metadata = {
        pid: rec.pid,
        ppid: rec.ppid,
        uid: rec.uid,
        user: rec.user || null,
        exe: rec.exe || null,
        comm: rec.comm || null,
        cmdline: rec.cmdline || null,
        cwd: rec.cwd || null,
        parentName: rec.parentName || null,
        parentCmd: rec.parentCmd || null,
        execSource: rec.source || source,
      };
      if (rec.hashes) metadata.hashes = rec.hashes;
      emitRaw({
        message: `exec: ${label} [pid ${rec.pid != null ? rec.pid : "?"} ← ${parentLabel}]${rec.cmdline ? ` — ${rec.cmdline.slice(0, 200)}` : ""}`,
        source: "process-exec",
        level: "info",
        category: "process",
        metadata,
      });
      // Feed the richer exec record through pre-detection so process + lineage
      // rules fire; detections ride the durable spool (offline-capable).
      detect(rec);
    } catch (e) {
      warnOnce("emit-exec", e);
    }
  }

  // ── auditd execve: record-group correlation (reuses whodata parse) ──
  function ingestLine(line) {
    try {
      const rec = parseAuditLine(line);
      if (!rec) return;
      if (rec.type === "EOE") {
        const g = groups.get(rec.eventId);
        if (g) { groups.delete(rec.eventId); finalizeGroup(g); }
        return;
      }
      let g = groups.get(rec.eventId);
      if (!g) {
        if (groups.size >= MAX_OPEN_GROUPS) finalizeStale(true);
        g = { ts: rec.ts, lastTouched: now(), syscall: null, execve: null, cwd: null, path: null };
        groups.set(rec.eventId, g);
      }
      g.lastTouched = now();
      if (rec.type === "SYSCALL") g.syscall = rec.fields;
      else if (rec.type === "EXECVE") g.execve = rec.fields;
      else if (rec.type === "CWD") g.cwd = decodeAuditField(rec.fields.cwd);
      else if (rec.type === "PATH") {
        // The item=0 / non-PARENT PATH names the executed file.
        const name = decodeAuditField(rec.fields.name);
        const nametype = String(rec.fields.nametype || "").toUpperCase();
        if (name && nametype !== "PARENT" && !g.path) g.path = name;
      }
    } catch (e) {
      warnOnce("ingest", e);
    }
  }

  function finalizeGroup(g) {
    try {
      if (!g || !g.syscall) return;
      const key = decodeAuditField(g.syscall.key);
      // Only our execve rule. (Also accept an execve syscall number as a guard.)
      const syscallNum = parseInt(g.syscall.syscall, 10);
      const isOurs = (key && key.indexOf(auditKey) !== -1) || EXECVE_SYSCALLS.has(syscallNum);
      if (!isOurs) return;
      if (!g.execve && !g.path) return; // not an exec we can describe

      const auidRaw = parseInt(g.syscall.auid, 10);
      const auid = Number.isFinite(auidRaw) && auidRaw !== AUID_UNSET ? auidRaw : null;
      const uidRaw = parseInt(g.syscall.uid, 10);
      const uid = Number.isFinite(uidRaw) ? uidRaw : null;
      const pid = parseInt(g.syscall.pid, 10);
      const ppid = parseInt(g.syscall.ppid, 10);
      const exe = decodeAuditField(g.syscall.exe) || g.path || null;
      const comm = decodeAuditField(g.syscall.comm) || (exe ? String(exe).replace(/^.*[\\/]/, "") : null);
      const cmdline = reconstructCmdline(g.execve) || exe;
      const parent = resolveParent(ppid);
      emitExec({
        pid: Number.isFinite(pid) ? pid : null,
        ppid: Number.isFinite(ppid) ? ppid : null,
        uid,
        user: resolveUid(auid !== null ? auid : uid),
        exe,
        comm,
        cmdline,
        cwd: g.cwd || null,
        parentName: parent.parentName,
        parentCmd: parent.parentCmd,
        source: "auditd",
      });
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

  // ── auditd availability + rule bookkeeping ──
  // auditd is the exec source only when its DAEMON runs. `auditctl -s` answers
  // whenever the tools are installed — "pid 0" when no daemon is there to
  // write audit.log — and an agent that tailed that missing log reported no
  // process at all, without a word. The pid field reads "pid 123" (audit
  // 3.x) or "pid=123" (2.x); output with no pid field keeps the old reading.
  function auditctlAvailable() {
    try {
      const out = String(deps.exec("auditctl -s")).trim();
      if (!out) return false;
      const m = /\bpid[=\s]+(\d+)/.exec(out);
      return m ? parseInt(m[1], 10) > 0 : true;
    } catch {
      return false;
    }
  }

  function addExecRule() {
    // b64 (x86_64/arm64) + b32 execve. Track that WE added it for clean removal.
    for (const arch of ["b64", "b32"]) {
      try {
        deps.exec(`auditctl -a always,exit -F arch=${arch} -S execve -F key=${auditKey}`);
      } catch (e) {
        const msg = String((e && (e.stderr || e.message)) || e);
        if (!/exist/i.test(msg)) warnOnce(`rule-add ${arch}`, e);
      }
    }
    ourRule = true;
  }

  function removeExecRule() {
    if (!ourRule) return;
    for (const arch of ["b64", "b32"]) {
      try {
        deps.exec(`auditctl -d always,exit -F arch=${arch} -S execve -F key=${auditKey}`);
      } catch (e) {
        warnOnce(`rule-remove ${arch}`, e);
      }
    }
    ourRule = false;
  }

  function closeTailFd() {
    if (tailFd !== null) { try { deps.closeSync(tailFd); } catch {} tailFd = null; }
  }

  // ── Rotation-aware audit.log tail (feeds ingestLine) ──
  // HOLDS an fd across ticks and drains the HELD inode via fstat(fd) — after a
  // rename-rotation (auditd's default max_log_file_action=ROTATE renames audit.log→
  // audit.log.1 and creates a new-inode audit.log) the held fd still points at the
  // OLD file, so its un-read tail is recovered before switching. The old code opened
  // the PATH fresh each tick and reset tailPos=0 on inode change, silently dropping
  // the rotated-away file's tail — the exact R333 class (see exsiem-agent.js
  // startFileTail). The MAX_TAIL_READ_BYTES per-tick cap is preserved: the switch to
  // a rotated inode happens ONLY once the held inode is fully drained, so a burst
  // just delays the switch — it never abandons bytes.
  function pollTail() {
    try {
      if (tailFd === null) {
        let st0;
        try { st0 = deps.statSync(auditLogPath); } catch { return; }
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
      maybeEmitDropSummary();
    } catch (e) {
      warnOnce("tail", e);
    }
  }

  function startTail() {
    if (tailTimer) return;
    try {
      const st = deps.statSync(auditLogPath);
      tailPos = st.size; // start from the end — history isn't a live exec
      tailIno = st.ino;
    } catch {
      tailPos = 0; tailIno = null;
    }
    tailTimer = setInterval(pollTail, tailIntervalMs);
    if (tailTimer.unref) tailTimer.unref();
  }

  // ── /proc poll fallback (Linux, no auditd) ──
  function listProcPids() {
    const pids = [];
    let entries;
    try { entries = deps.readdir("/proc"); } catch { return pids; }
    for (const e of entries) {
      if (/^\d+$/.test(e)) pids.push(parseInt(e, 10));
    }
    return pids;
  }

  function readProcExec(pid) {
    const rec = { pid, ppid: null, uid: null, user: null, exe: null, comm: null, cmdline: null, cwd: null, source: "proc-poll" };
    try {
      const stat = parseProcStat(deps.readFile(`/proc/${pid}/stat`));
      if (stat) { rec.comm = stat.comm; rec.ppid = stat.ppid; }
    } catch { /* pid already gone */ }
    try {
      const c = String(deps.readFile(`/proc/${pid}/comm`)).trim();
      if (c) rec.comm = c;
    } catch { /* keep stat comm */ }
    try {
      rec.cmdline = decodeProcCmdline(deps.readFileBuf(`/proc/${pid}/cmdline`)) || rec.comm;
    } catch { rec.cmdline = rec.comm; }
    try {
      rec.uid = parseProcStatusUid(deps.readFile(`/proc/${pid}/status`));
    } catch { /* no status */ }
    let auid = null;
    try {
      const a = parseInt(String(deps.readFile(`/proc/${pid}/loginuid`)).trim(), 10);
      if (Number.isFinite(a) && a !== AUID_UNSET) auid = a;
    } catch { /* no loginuid */ }
    rec.user = resolveUid(auid !== null ? auid : rec.uid);
    try {
      const link = deps.readlink(`/proc/${pid}/exe`);
      if (link) rec.exe = link;
    } catch { /* permission or gone */ }
    const parent = resolveParent(rec.ppid);
    rec.parentName = parent.parentName;
    rec.parentCmd = parent.parentCmd;
    return rec;
  }

  function pollProc() {
    const pids = listProcPids();
    const current = new Set(pids);
    if (knownPids === null) { knownPids = current; return; } // seed silently
    let produced = 0;
    for (const pid of pids) {
      if (knownPids.has(pid)) continue;
      if (produced >= MAX_NEW_PIDS_PER_TICK) break;
      produced++;
      const rec = readProcExec(pid);
      // Skip our own pid churn noise? No — report all new execs honestly.
      emitExec(rec);
    }
    knownPids = current;
    maybeEmitDropSummary();
  }

  // ── macOS ps-diff fallback ──
  function pollPs() {
    let out;
    try {
      out = deps.exec("ps -ax -o pid=,ppid=,user=,comm=,command= 2>/dev/null");
    } catch (e) { warnOnce("ps", e); return; }
    const rows = parsePsOutput(out);
    const byPid = new Map(rows.map((r) => [r.pid, r]));
    const current = new Set(rows.map((r) => r.pid));
    if (knownPids === null) { knownPids = current; return; }
    let produced = 0;
    for (const r of rows) {
      if (knownPids.has(r.pid)) continue;
      if (produced >= MAX_NEW_PIDS_PER_TICK) break;
      produced++;
      const parent = byPid.get(r.ppid);
      emitExec({
        pid: r.pid, ppid: r.ppid, uid: null, user: r.user,
        exe: null, comm: r.comm, cmdline: r.cmdline, cwd: null,
        parentName: parent ? parent.comm : null,
        parentCmd: parent ? parent.cmdline : null,
        source: "ps",
      });
    }
    knownPids = current;
    maybeEmitDropSummary();
  }

  // ── Windows 4688 / Sysmon 1 poll ──
  function handleWindowsEvent(text, atMs) {
    try {
      const rec = parseSysmon1(text) || parseWindows4688(text);
      if (rec) emitExec(rec, atMs);
    } catch (e) {
      warnOnce("win-event", e);
    }
  }

  function pollWindows() {
    // A full batch means more is waiting: read on, up to WIN_MAX_BATCHES per
    // poll. One 200-event batch per 30 s is 6.7 execs/s, and a host that starts
    // more than that — any build agent, any CI runner — fell further behind on
    // every poll and never reported what it started now.
    const scan = (channel, query) => {
      for (let batch = 0; batch < WIN_MAX_BATCHES; batch++) {
        if (scanOnce(channel, query) < WIN_BATCH) return;
      }
    };
    const scanOnce = (channel, query) => {
      try {
        const scanKey = `${channel}|${query}`;
        const cursor = winCursors.get(scanKey);
        // Seed silently on first sighting of a channel: record the cursor and
        // process nothing. The old empty time filter shipped up to /c
        // arbitrarily-old historical events on startup as if they had just
        // occurred.
        if (cursor === undefined) {
          winCursors.set(scanKey, new Date(now()).toISOString());
          return 0;
        }
        // Strict `>` (was `>=`) so the event sitting exactly on the cursor
        // boundary isn't re-fetched and re-emitted each poll.
        const timeFilter = ` and TimeCreated[@SystemTime > '${cursor}']`;
        // Oldest-first (/rd:false) + XML (/f:xml) — mirrors the Round 327
        // startWindowsEventWatcher fix. Two properties matter:
        //   1. /rd:false — the /c cap keeps the OLDEST events in the window. With
        //      /rd:true a burst larger than /c (a process-spawn storm producing
        //      >/c 4688/Sysmon-1 events in one 30s poll) returned only the newest
        //      /c, and the cursor then jumped to wall-clock now(), PERMANENTLY
        //      dropping the START of the burst. Oldest-first leaves the remainder
        //      in `(cursor, now]` to drain on the following polls.
        //   2. /f:xml — the rendered text `Date:` is machine-LOCAL, but the
        //      cursor compares UTC `@SystemTime`. The XML
        //      `<TimeCreated SystemTime='…Z'/>` attribute is UTC ISO-8601, safe
        //      to feed straight back into the `> cursor` filter.
        const cmd = `wevtutil qe ${channel} "/q:*[System[(${query})${timeFilter}]]" /f:xml /rd:false /c:200 2>nul`;  // 200 = WIN_BATCH
        const out = String(deps.exec(cmd) || "");
        if (!out.trim()) return 0;
        // Each record is a self-contained `<Event …>…</Event>` element (no XML
        // prolog, no wrapping root). `\b` after `<Event` avoids splitting on
        // `<EventID>`, `<EventData>`, `<EventRecordID>`.
        const blocks = out.split(/(?=<Event\b)/).filter((b) => b.includes("</Event>"));
        // Advance the cursor to the newest event ACTUALLY returned, not wall-clock
        // now(). A capped burst leaves its newest-returned event older than now(),
        // so the next poll resumes mid-burst and drains the tail — no silent loss.
        // Per-channel cursor (keyed by channel+query) so a busier channel's higher
        // watermark can't skip an un-returned tail on a quieter one.
        let maxSystemTime = null;
        for (const block of blocks) {
          const tsMatch = block.match(/SystemTime=['"]([^'"]+)['"]/);
          handleWindowsEvent(block, tsMatch ? Date.parse(tsMatch[1]) : undefined);
          if (tsMatch && (maxSystemTime === null || tsMatch[1] > maxSystemTime)) {
            maxSystemTime = tsMatch[1];
          }
        }
        // Only advance on a parseable timestamp; otherwise keep the cursor and
        // re-fetch next poll (bounded duplicates) rather than risk skipping.
        if (maxSystemTime) winCursors.set(scanKey, maxSystemTime);
        // Nothing to advance on means the same batch would come back: stop reading.
        return maxSystemTime ? blocks.length : 0;
      } catch (e) { warnOnce(`win-scan ${channel}`, e); return 0; }
    };
    scan("Security", "EventID=4688");
    // Sysmon operational channel — present only if Sysmon is installed.
    // Only where Sysmon is installed (start() found its channel): elsewhere each
    // poll started a wevtutil that could only fail, on the agent's event loop.
    if (source === "eventlog+sysmon") scan("Microsoft-Windows-Sysmon/Operational", "EventID=1");
    maybeEmitDropSummary();
  }

  function sysmonChannelPresent() {
    try {
      const out = String(deps.exec('wevtutil gli "Microsoft-Windows-Sysmon/Operational" 2>nul') || "");
      return out.trim().length > 0;
    } catch {
      return false;
    }
  }

  // ── Lifecycle ──
  /**
   * Probe the best exec source for this platform and arm it. For auditd/eventlog
   * the module runs its own internal tail/poll timer; for proc-poll/ps the agent
   * drives poll() on a managed interval. Returns the chosen source string.
   */
  function start() {
    try {
      if (platform === "linux") {
        if (auditctlAvailable()) {
          addExecRule();
          startTail();
          source = "auditd";
        } else {
          knownPids = null; // seed on first poll
          source = "proc-poll";
        }
      } else if (platform === "win32") {
        source = "eventlog"; // 4688 (+ Sysmon 1 if the channel exists)
        try { if (sysmonChannelPresent()) source = "eventlog+sysmon"; } catch {}
        if (!winTimer) {
          winTimer = setInterval(() => { try { pollWindows(); } catch (e) { warnOnce("win-timer", e); } }, winPollMs());
          if (winTimer.unref) winTimer.unref();
        }
      } else if (platform === "darwin") {
        knownPids = null;
        source = "ps";
      } else {
        source = "none";
      }
    } catch (e) {
      warnOnce("start", e);
      source = source || "none";
    }
    return source;
  }

  /** One poll cycle for poll-driven sources (proc-poll / ps). Safe no-op otherwise. */
  function poll() {
    try {
      if (source === "proc-poll") pollProc();
      else if (source === "ps") pollPs();
      // auditd/eventlog run their own timers; nothing to do here.
    } catch (e) {
      warnOnce("poll", e);
    }
  }

  /** True when this source needs the agent to drive poll() on an interval. */
  function isPollDriven() {
    return source === "proc-poll" || source === "ps";
  }

  /** Stop timers and remove ONLY our execve audit rule. Never flushes. */
  function stop() {
    try {
      if (tailTimer) { clearInterval(tailTimer); tailTimer = null; }
      if (winTimer) { clearInterval(winTimer); winTimer = null; }
      closeTailFd();
      removeExecRule();
      groups.clear();
      knownPids = null;
    } catch (e) {
      warnOnce("stop", e);
    }
  }

  return {
    start,
    stop,
    poll,
    isPollDriven,
    getSource: () => source,
    ruleInstalled: () => ourRule,
    /** Execs held back by the cap, and the agent's own helpers not shipped (both still detected). */
    stats: () => ({ dropped, selfSkipped, tokens: Math.floor(tokens), maxBurst }),
    // Test / simulation hooks (also used internally)
    ingestLine,
    handleWindowsEvent,
    pollProc,
    pollWindows,
    pollPs,
    pollTail,
    flush: () => finalizeStale(true),
    resolveParent,
    readProcExec,
  };
}

module.exports = {
  createProcTree,
  AUDIT_KEY,
  AUID_UNSET,
  DEFAULT_MAX_EVENTS_PER_SEC,
  DEFAULT_BURST_SECONDS,
  // Pure helpers exported for unit tests
  reconstructCmdline,
  parseProcStat,
  parseProcStatusUid,
  decodeProcCmdline,
  parseWindows4688,
  parseSysmon1,
  parsePsOutput,
};
