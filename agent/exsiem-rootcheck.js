/**
 * ExSIEM rootkit & anomaly checks.
 *
 * Cross-view detection with native OS interfaces only — no kernel modules,
 * no bundled binaries, no npm dependencies — so this ships alongside
 * exsiem-agent.js with nothing extra to install:
 *
 *  - hidden-process (Linux):  /proc/[pid] enumeration diffed against `ps`.
 *    A userland rootkit that hooks ps/readdir shows up as a PID visible in
 *    /proc but absent from ps. Kernel threads (empty cmdline) are excluded,
 *    and every suspect is double-checked (still in /proc AND still missing
 *    from a fresh ps) so short-lived processes don't false-positive.
 *  - hidden-port (Linux):     /proc/net/{tcp,tcp6,udp,udp6} listening
 *    sockets diffed against `ss -lntu` (fallback `netstat -lntu`). A socket
 *    the kernel knows about but the userland tool doesn't report suggests
 *    kernel-level hiding. Suspects are re-checked against fresh snapshots,
 *    and the owning PID is resolved via /proc/[pid]/fd socket inodes when
 *    possible. Skipped honestly when neither ss nor netstat is usable.
 *  - suid-new (Linux/macOS):  `find -perm -4000/-2000` over a configurable
 *    path list, diffed against a persisted baseline (state-dir JSON, same
 *    pattern as the FIM baseline). The first run establishes the baseline
 *    silently; later runs report NEW SUID/SGID binaries (level "error" when
 *    they appear in /tmp, /var/tmp, /dev/shm, or under a user home).
 *  - world-writable (Linux):  configured directories that are world-writable
 *    without the sticky bit.
 *  - unowned (Linux):         files under /usr/local owned by a nonexistent
 *    uid/gid (leftovers from deleted accounts, or dropped by an attacker).
 *  - Windows (win32):         hidden-process only — `wmic`/`Get-Process`
 *    PIDs diffed against `tasklist`. The port/SUID/ownership checks are
 *    deliberately not attempted on Windows: there is no /proc/net second
 *    view to diff against and NTFS ACLs don't map to the SUID model, so
 *    faking them would only produce noise. Scope kept honest and small.
 *
 * Every collector is wrapped: on failure it warns to the console once and
 * the scan continues — a broken tool never throws out of scan().
 *
 * All I/O (exec, fs reads, baseline writes) is injectable through the
 * createRootcheck() options so the logic is unit-testable without a live
 * system (same testability pattern as exsiem-spool.js).
 *
 * #StumpIndustriesLLC;)
 */

"use strict";

const fs = require("fs");
const { execSync } = require("child_process");

// Default SUID/world-writable audit path list (also used by the agent when
// no rootcheckPaths are configured).
const DEFAULT_ROOTCHECK_PATHS = [
  "/usr/bin", "/usr/sbin", "/usr/local/bin", "/usr/local/sbin",
  "/bin", "/sbin", "/tmp", "/var/tmp", "/dev/shm",
];

// New SUID binaries in these locations are escalated to level "error":
// scratch dirs any user can write to, and user home directories.
const HIGH_RISK_DIR_RE = /^(?:\/tmp|\/var\/tmp|\/dev\/shm|\/home|\/Users|\/root)(?:\/|$)/;

// Per-check cap on individual finding events so a pathological host (or a
// wiped baseline) can't flood the log pipeline; counts stay accurate.
const MAX_FINDINGS_PER_CHECK = 25;

// Where the cheap unowned-file spot-check looks (locally-installed software
// is where stale/attacker-dropped ownership most often hides).
const UNOWNED_SCAN_DIRS = ["/usr/local"];
const MAX_UNOWNED_FINDINGS = 20;

// ── Pure parsing helpers (exported for tests) ────────────────────────────────

/**
 * Decode a /proc/net hex address. IPv4 is one little-endian 32-bit word
 * ("0100007F" -> "127.0.0.1"); IPv6 is four little-endian 32-bit words
 * ("...01000000" -> "0:0:0:0:0:0:0:1"). Unknown widths pass through.
 */
function decodeHexAddress(hex) {
  const h = String(hex || "");
  if (h.length === 8) {
    const bytes = [];
    for (let i = 6; i >= 0; i -= 2) bytes.push(parseInt(h.slice(i, i + 2), 16));
    return bytes.join(".");
  }
  if (h.length === 32) {
    const groups = [];
    for (let w = 0; w < 4; w++) {
      const word = h.slice(w * 8, w * 8 + 8);
      const be = word.slice(6, 8) + word.slice(4, 6) + word.slice(2, 4) + word.slice(0, 2);
      groups.push(be.slice(0, 4), be.slice(4, 8));
    }
    return groups.map((g) => g.replace(/^0+(?=.)/, "").toLowerCase()).join(":");
  }
  return h;
}

/**
 * Parse /proc/net/tcp|tcp6|udp|udp6 text into listening-socket entries.
 * TCP listeners have state 0A (LISTEN); bound UDP sockets sit in state 07.
 * Returns [{ proto: "tcp"|"udp", address, port, inode, uid }].
 */
function parseProcNetEntries(text, file) {
  const proto = String(file || "").startsWith("udp") ? "udp" : "tcp";
  const wantState = proto === "udp" ? "07" : "0A";
  const entries = [];
  for (const line of String(text || "").split("\n").slice(1)) {
    const f = line.trim().split(/\s+/);
    if (f.length < 10) continue;
    const local = (f[1] || "").split(":");
    if (local.length !== 2) continue;
    if ((f[3] || "").toUpperCase() !== wantState) continue;
    const port = parseInt(local[1], 16);
    if (!Number.isFinite(port) || port <= 0) continue;
    entries.push({
      proto,
      address: decodeHexAddress(local[0]),
      port,
      inode: f[9],
      uid: parseInt(f[7], 10),
    });
  }
  return entries;
}

/**
 * Parse `ss -lntu` or `netstat -lntu` output into a Set of "proto:port"
 * keys ("tcp:22", "udp:53"). Both tools put the local address as the first
 * whitespace token that ends in ":<port>" (the peer column ends in ":*").
 */
function parseToolPorts(output) {
  const set = new Set();
  for (const line of String(output || "").split("\n")) {
    const tokens = line.trim().split(/\s+/);
    if (tokens.length < 4) continue;
    const m = tokens[0].toLowerCase().match(/^(tcp|udp)6?$/);
    if (!m) continue;
    for (let i = 1; i < tokens.length; i++) {
      const pm = tokens[i].match(/:(\d+)$/);
      if (pm) {
        const port = parseInt(pm[1], 10);
        if (port > 0 && port <= 65535) set.add(`${m[1]}:${port}`);
        break;
      }
    }
  }
  return set;
}

/** Parse newline-separated PID output (ps -eo pid=, wmic) into a Set. */
function parsePidList(output) {
  const pids = new Set();
  for (const line of String(output || "").split("\n")) {
    const m = line.trim().match(/^(\d+)$/);
    if (m) pids.add(parseInt(m[1], 10));
  }
  return pids;
}

/** Parse `tasklist /fo csv /nh` output into a Set of PIDs (second column). */
function parseTasklistPids(output) {
  const pids = new Set();
  for (const line of String(output || "").split("\n")) {
    const m = line.match(/^"[^"]*","(\d+)"/);
    if (m) pids.add(parseInt(m[1], 10));
  }
  return pids;
}

// ── Factory ───────────────────────────────────────────────────────────────────

/**
 * @param {{
 *   platform?: string,          // override process.platform
 *   baselinePath?: string,      // SUID baseline JSON file (state dir)
 *   exec?: (cmd: string, timeoutMs: number) => string, // "" on failure
 *   readFile?: (p: string) => string,
 *   writeFile?: (p: string, data: string) => void,
 *   readdir?: (p: string) => string[],
 *   readlink?: (p: string) => string,
 *   statSync?: (p: string) => { isDirectory(): boolean, mode: number },
 *   existsSync?: (p: string) => boolean,
 *   log?: (msg: string) => void,
 *   execTimeoutMs?: number,     // per-command cap (default 10s)
 *   findTimeoutMs?: number,     // cap for the SUID/unowned find (default 30s)
 * }} options
 */
function createRootcheck(options = {}) {
  const platform = options.platform || process.platform;
  const baselinePath = options.baselinePath || null;
  const execTimeoutMs = options.execTimeoutMs > 0 ? options.execTimeoutMs : 10_000;
  const findTimeoutMs = options.findTimeoutMs > 0 ? options.findTimeoutMs : 30_000;
  const log = options.log || ((msg) => console.warn(msg));

  const deps = {
    exec: options.exec || ((cmd, timeoutMs) => {
      try {
        return execSync(cmd, {
          encoding: "utf8",
          timeout: timeoutMs,
          maxBuffer: 8 * 1024 * 1024,
          stdio: ["ignore", "pipe", "ignore"],
        });
      } catch (e) {
        // find/netstat exit non-zero on partial results — keep their stdout.
        return (e && typeof e.stdout === "string") ? e.stdout : "";
      }
    }),
    readFile: options.readFile || ((p) => fs.readFileSync(p, "utf8")),
    writeFile: options.writeFile || ((p, data) => fs.writeFileSync(p, data, "utf8")),
    readdir: options.readdir || ((p) => fs.readdirSync(p)),
    readlink: options.readlink || ((p) => fs.readlinkSync(p)),
    statSync: options.statSync || ((p) => fs.statSync(p)),
    existsSync: options.existsSync || ((p) => fs.existsSync(p)),
  };

  // Collector failures are logged once per collector per process, not per
  // scan — a permanently broken tool shouldn't spam the console every hour.
  const warned = new Set();
  function warnOnce(name, err) {
    if (warned.has(name)) return;
    warned.add(name);
    log(`[rootcheck] ${name} check failed (continuing): ${err && err.message ? err.message : err}`);
  }

  // ── SUID baseline persistence (same shape/pattern as the FIM baseline) ──
  let memoryBaseline = null; // used when no baselinePath is configured
  function loadBaseline() {
    if (!baselinePath) return memoryBaseline;
    try {
      const parsed = JSON.parse(deps.readFile(baselinePath));
      return parsed && typeof parsed === "object" ? parsed : null;
    } catch {
      return null; // missing or corrupt — treated as first run
    }
  }
  function saveBaseline(baseline) {
    memoryBaseline = baseline;
    if (!baselinePath) return;
    try {
      deps.writeFile(baselinePath, JSON.stringify(baseline));
    } catch (e) {
      warnOnce("baseline-save", e);
    }
  }

  // ── Hidden processes (Linux): /proc vs ps ────────────────────────────────
  function listProcPids() {
    return deps.readdir("/proc").filter((n) => /^\d+$/.test(n)).map(Number);
  }
  function listPsPids() {
    return parsePidList(deps.exec("ps -eo pid=", execTimeoutMs));
  }

  function checkHiddenProcessesLinux() {
    const findings = [];
    const procPids = listProcPids();
    const psPids = listPsPids();
    // ps unavailable/empty — nothing to diff against, skip rather than
    // declare every process on the box hidden.
    if (procPids.length === 0 || psPids.size === 0) return findings;

    const suspects = [];
    for (const pid of procPids) {
      if (psPids.has(pid)) continue;
      // Kernel threads have an empty cmdline; a PID whose cmdline is gone
      // has already exited. Either way, not a suspect.
      let cmdline = "";
      try {
        cmdline = String(deps.readFile(`/proc/${pid}/cmdline`)).replace(/\0/g, " ").trim();
      } catch {
        continue;
      }
      if (!cmdline) continue;
      suspects.push({ pid, cmdline });
    }
    if (suspects.length === 0) return findings;

    // TOCTOU double-check: the readdir("/proc") snapshot predates the ps
    // run, so a process that exited in between looks "hidden". Require the
    // suspect to still exist in /proc AND still be missing from a FRESH ps.
    const freshPs = listPsPids();
    if (freshPs.size === 0) return findings;
    for (const s of suspects) {
      if (freshPs.has(s.pid)) continue;
      if (!deps.existsSync(`/proc/${s.pid}`)) continue;
      let exe = null;
      try { exe = deps.readlink(`/proc/${s.pid}/exe`); } catch {}
      findings.push({
        check: "hidden-process",
        level: "error",
        message: `Rootcheck: process PID ${s.pid} visible in /proc but hidden from ps — possible rootkit`,
        // T1014 so the server escalates this to CRITICAL. Without a technique id
        // the promotion path derives severity from level alone and a confirmed
        // rootkit arrives as "high" — the escalation list names T1014 "Rootkit"
        // and never got to fire, because nothing here ever set it.
        metadata: { pid: s.pid, cmdline: s.cmdline.slice(0, 500), exe, mitre: "T1014", mitreName: "Rootkit" },
      });
    }
    return findings;
  }

  // ── Hidden processes (Windows): wmic/Get-Process vs tasklist ────────────
  function listWindowsApiPids() {
    let pids = parsePidList(deps.exec("wmic process get processid 2>nul", execTimeoutMs));
    if (pids.size === 0) {
      pids = parsePidList(deps.exec(
        'powershell -NoProfile -Command "Get-Process | ForEach-Object { $_.Id }"',
        Math.max(execTimeoutMs, 15_000),
      ));
    }
    return pids;
  }
  function listTasklistPids() {
    return parseTasklistPids(deps.exec("tasklist /fo csv /nh 2>nul", execTimeoutMs));
  }

  function checkHiddenProcessesWindows() {
    const findings = [];
    const apiPids = listWindowsApiPids();
    const tasklistPids = listTasklistPids();
    if (apiPids.size === 0 || tasklistPids.size === 0) return findings; // tool missing — skip

    const suspects = [];
    for (const pid of apiPids) {
      if (pid === 0 || tasklistPids.has(pid)) continue; // 0 = System Idle
      suspects.push(pid);
    }
    if (suspects.length === 0) return findings;

    // Double-check against fresh snapshots of both views (short-lived
    // processes exit between the two listings all the time).
    const freshApi = listWindowsApiPids();
    const freshTasklist = listTasklistPids();
    if (freshApi.size === 0 || freshTasklist.size === 0) return findings;
    for (const pid of suspects) {
      if (!freshApi.has(pid) || freshTasklist.has(pid)) continue;
      findings.push({
        check: "hidden-process",
        level: "error",
        message: `Rootcheck: process PID ${pid} visible to the process API but hidden from tasklist — possible rootkit`,
        metadata: { pid, mitre: "T1014", mitreName: "Rootkit" },
      });
    }
    return findings;
  }

  // ── Hidden listening ports (Linux): /proc/net vs ss/netstat ─────────────
  function collectProcNetListeners() {
    const entries = [];
    for (const file of ["tcp", "tcp6", "udp", "udp6"]) {
      let text = "";
      try { text = String(deps.readFile(`/proc/net/${file}`)); } catch { continue; }
      entries.push(...parseProcNetEntries(text, file));
    }
    return entries;
  }
  function getToolPorts() {
    let ports = parseToolPorts(deps.exec("ss -lntu 2>/dev/null", execTimeoutMs));
    if (ports.size > 0) return { tool: "ss", ports };
    ports = parseToolPorts(deps.exec("netstat -lntu 2>/dev/null", execTimeoutMs));
    if (ports.size > 0) return { tool: "netstat", ports };
    return { tool: null, ports };
  }
  function pidForSocketInode(inode) {
    const target = `socket:[${inode}]`;
    let names = [];
    try { names = deps.readdir("/proc"); } catch { return null; }
    for (const name of names) {
      if (!/^\d+$/.test(name)) continue;
      let fds = [];
      try { fds = deps.readdir(`/proc/${name}/fd`); } catch { continue; }
      for (const fd of fds) {
        try {
          if (deps.readlink(`/proc/${name}/fd/${fd}`) === target) return parseInt(name, 10);
        } catch {}
      }
    }
    return null;
  }

  function checkHiddenPorts() {
    const findings = [];
    const procEntries = collectProcNetListeners();
    if (procEntries.length === 0) return findings;

    const first = getToolPorts();
    // Neither ss nor netstat produced anything usable — we can't diff, and
    // pretending we can would report every socket on the box as hidden.
    if (!first.tool) {
      warnOnce("hidden-port-tool", new Error("neither ss nor netstat produced usable output — check skipped"));
      return findings;
    }

    const suspects = procEntries.filter((e) => !first.ports.has(`${e.proto}:${e.port}`));
    if (suspects.length === 0) return findings;

    // Double-check: the socket may simply have closed between the /proc/net
    // read and the tool run. It must still be in a fresh /proc/net snapshot
    // AND still missing from a fresh tool listing.
    const freshProc = collectProcNetListeners();
    const freshKeys = new Set(freshProc.map((e) => `${e.proto}:${e.port}:${e.inode}`));
    const second = getToolPorts();
    if (!second.tool) return findings;

    const seen = new Set(); // dedupe proto:port:address
    for (const s of suspects) {
      if (!freshKeys.has(`${s.proto}:${s.port}:${s.inode}`)) continue;
      if (second.ports.has(`${s.proto}:${s.port}`)) continue;
      const key = `${s.proto}:${s.port}:${s.address}`;
      if (seen.has(key)) continue;
      seen.add(key);
      const pid = pidForSocketInode(s.inode);
      findings.push({
        check: "hidden-port",
        level: "error",
        message: `Rootcheck: listening socket ${s.proto}/${s.port} (${s.address}) present in /proc/net but hidden from ${first.tool} — possible kernel-level hiding`,
        metadata: { proto: s.proto, port: s.port, address: s.address, inode: s.inode, pid, tool: first.tool, mitre: "T1014", mitreName: "Rootkit" },
      });
    }
    return findings;
  }

  // ── SUID/SGID audit with persisted baseline (Linux + macOS) ─────────────
  function checkSuid(paths) {
    const result = { findings: [], total: 0, firstRun: false, skipped: false };
    const dirs = [];
    for (const p of paths) {
      try { if (deps.statSync(p).isDirectory()) dirs.push(p); } catch {} // missing dir — skip
    }
    if (dirs.length === 0) { result.skipped = true; return result; }

    const quoted = dirs.map((d) => `'${String(d).replace(/'/g, "'\\''")}'`).join(" ");
    // -perm -4000 / -perm -2000 (not GNU-only -perm /6000) so the same
    // command works with both GNU and BSD (macOS) find. -xdev keeps the walk
    // on one filesystem; /proc and /sys are pruned in case a configured path
    // ever reaches them. Runtime is capped by findTimeoutMs.
    const cmd = `find ${quoted} -xdev \\( -path /proc -o -path /sys \\) -prune -o -type f \\( -perm -4000 -o -perm -2000 \\) -print 2>/dev/null`;
    const out = deps.exec(cmd, findTimeoutMs);
    const current = new Set(
      String(out || "").split("\n").map((l) => l.trim()).filter((l) => l.startsWith("/")),
    );

    const baseline = loadBaseline();
    const known = baseline && Array.isArray(baseline.suid) ? new Set(baseline.suid) : null;
    result.total = current.size;

    // A host with any SUID baseline suddenly reporting zero SUID files means
    // find failed/timed out, not that su/sudo/passwd all vanished. Don't
    // wipe the baseline (which would replay everything as "new" later).
    if (current.size === 0 && known && known.size > 0) {
      warnOnce("suid-find", new Error("find returned no SUID files while the baseline has some — treating as a failed run"));
      result.skipped = true;
      return result;
    }

    if (!known) {
      // First run: establish the baseline silently (same as the FIM code).
      result.firstRun = true;
    } else {
      for (const file of current) {
        if (known.has(file)) continue;
        const highRisk = HIGH_RISK_DIR_RE.test(file);
        result.findings.push({
          check: "suid-new",
          level: highRisk ? "error" : "warn",
          message: `Rootcheck: new SUID/SGID binary since baseline — ${file}`,
          metadata: { path: file, highRisk },
        });
      }
    }

    // Persist the current view; binaries that disappeared are pruned so a
    // reinstall doesn't re-report them forever.
    saveBaseline({
      ...(baseline && typeof baseline === "object" ? baseline : {}),
      suid: Array.from(current).sort(),
      suidUpdatedAt: new Date().toISOString(),
    });
    return result;
  }

  // ── World-writable dirs without sticky bit (cheap stat spot-check) ──────
  function checkWorldWritable(paths) {
    const findings = [];
    for (const p of paths) {
      let st;
      try { st = deps.statSync(p); } catch { continue; }
      if (!st.isDirectory()) continue;
      const mode = st.mode & 0o7777;
      if ((mode & 0o002) !== 0 && (mode & 0o1000) === 0) {
        findings.push({
          check: "world-writable",
          level: "warn",
          message: `Rootcheck: world-writable directory without sticky bit — ${p}`,
          metadata: { path: p, mode: mode.toString(8) },
        });
      }
    }
    return findings;
  }

  // ── Unowned files (nonexistent uid/gid) under /usr/local, capped ────────
  function checkUnowned() {
    const findings = [];
    const dirs = [];
    for (const p of UNOWNED_SCAN_DIRS) {
      try { if (deps.statSync(p).isDirectory()) dirs.push(p); } catch {}
    }
    if (dirs.length === 0) return findings;
    const quoted = dirs.map((d) => `'${String(d).replace(/'/g, "'\\''")}'`).join(" ");
    const cmd = `find ${quoted} -xdev \\( -nouser -o -nogroup \\) -print 2>/dev/null`;
    const lines = String(deps.exec(cmd, findTimeoutMs) || "")
      .split("\n").map((l) => l.trim()).filter((l) => l.startsWith("/"));
    for (const file of lines.slice(0, MAX_UNOWNED_FINDINGS)) {
      findings.push({
        check: "unowned",
        level: "warn",
        message: `Rootcheck: file owned by nonexistent uid/gid — ${file}`,
        metadata: { path: file },
      });
    }
    return findings;
  }

  // ── Scan orchestration ───────────────────────────────────────────────────
  /**
   * Run every check applicable to this platform. Never throws: each
   * collector is individually wrapped, failures are console-warned once and
   * counted in `errors`. Returns:
   * { findings, counts, suidTotal, firstRun, truncated, errors, durationMs, platform }
   */
  function scan(opts = {}) {
    const started = Date.now();
    const paths = Array.isArray(opts.paths) && opts.paths.length > 0
      ? opts.paths
      : DEFAULT_ROOTCHECK_PATHS;

    const findings = [];
    const counts = { "hidden-process": 0, "hidden-port": 0, "suid-new": 0, "world-writable": 0, "unowned": 0 };
    let truncated = 0;
    let errors = 0;
    let suidTotal = 0;
    let firstRun = false;

    const add = (list) => {
      for (const f of (Array.isArray(list) ? list : [])) {
        if (!f || !f.check) continue;
        counts[f.check] = (counts[f.check] || 0) + 1;
        if (counts[f.check] > MAX_FINDINGS_PER_CHECK) { truncated++; continue; }
        findings.push(f);
      }
    };
    const run = (name, fn) => {
      try { return fn(); } catch (e) { errors++; warnOnce(name, e); return null; }
    };

    if (platform === "linux") {
      add(run("hidden-process", checkHiddenProcessesLinux));
      add(run("hidden-port", checkHiddenPorts));
      const suid = run("suid", () => checkSuid(paths));
      if (suid) { add(suid.findings); suidTotal = suid.total; firstRun = suid.firstRun; }
      add(run("world-writable", () => checkWorldWritable(paths)));
      add(run("unowned", checkUnowned));
    } else if (platform === "darwin") {
      // macOS: cross-view /proc-style checks don't exist (no procfs), and a
      // ps-vs-sysctl diff isn't worth the noise — only the SUID audit runs.
      const suid = run("suid", () => checkSuid(paths));
      if (suid) { add(suid.findings); suidTotal = suid.total; firstRun = suid.firstRun; }
    } else if (platform === "win32") {
      // Windows: hidden-process cross-view only (see module header for why
      // the other checks are intentionally not faked here).
      add(run("hidden-process", checkHiddenProcessesWindows));
    }

    return {
      findings,
      counts,
      suidTotal,
      firstRun,
      truncated,
      errors,
      durationMs: Date.now() - started,
      platform,
    };
  }

  return { scan };
}

module.exports = {
  createRootcheck,
  DEFAULT_ROOTCHECK_PATHS,
  MAX_FINDINGS_PER_CHECK,
  // Pure helpers exported for unit tests
  decodeHexAddress,
  parseProcNetEntries,
  parseToolPorts,
  parsePidList,
  parseTasklistPids,
};
