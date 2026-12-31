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
 *  - ld-preload (Linux):      dynamic-linker hijacking (T1574.006). Any entry
 *    in /etc/ld.so.preload; LD_PRELOAD= set in /etc/environment, /etc/profile,
 *    /etc/profile.d/*, /etc/bash.bashrc; Environment=/EnvironmentFile= of a
 *    systemd unit or drop-in (parsed with exsiem-persist's directive parser);
 *    and LD_PRELOAD in the environment of a RUNNING process (/proc/<pid>/
 *    environ, readable for other users' processes only as root). Each finding
 *    names the library and whether it exists on disk / is world-writable.
 *  - fileless (Linux):        a process whose /proc/<pid>/exe resolves to a
 *    memfd or a deleted file (T1620), or which has EXECUTABLE mappings in
 *    /proc/<pid>/maps backed by a memfd or a deleted file (T1055) — code no
 *    file on disk accounts for. A binary or library replaced on disk by a
 *    package upgrade looks the same, so a deleted target under a system
 *    path is reported at info level with no technique (a restart reminder,
 *    not an alert), and known runtime memfds (.NET's doublemapper, libffi's
 *    closure trampolines) are allowlisted.
 *  - ptrace (Linux):          /proc/<pid>/status TracerPid != 0 where the
 *    tracer's comm is not a known debugger (T1055.008); the allowlist is
 *    short and configurable. Plus ptrace-scope, a configuration finding when
 *    kernel.yama.ptrace_scope is 0 (any same-uid process may attach).
 *    The three /proc checks share ONE walk, capped at MAX_PROC_SCAN
 *    processes, read each per-process file at most once and never past
 *    MAX_PROC_FILE_BYTES, and treat a vanished pid or EACCES as "skip".
 *    Their findings are deduped against the persisted baseline: a finding
 *    is reported the first time it is seen (including on the very first
 *    scan — an ld.so.preload entry that predates the agent is still worth
 *    knowing about), remembered while it persists, and forgotten once it
 *    disappears so a recurrence is reported again.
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
// Environment=/EnvironmentFile= parsing is the persistence monitor's; a unit
// that sets LD_PRELOAD is read with the same parser rather than a second one.
const { parseSystemdEnvironment } = require("./exsiem-persist");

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

// ── Injection / fileless checks (one shared /proc walk) ─────────────────────
// Processes examined per scan. A box with more is scanned in pid order up to
// the cap and the remainder is counted, not silently skipped.
const MAX_PROC_SCAN = 2048;
// Ceiling on any single per-process or attacker-influenced file read
// (/proc/<pid>/maps of a browser is hundreds of KB; an EnvironmentFile= may be
// anything). Past this the tail is not read — a partial view, never a stall.
const MAX_PROC_FILE_BYTES = 256 * 1024;
// Tracers that are debuggers/tracers by trade. Anything else attached to a
// process is reported. Overridable per agent (rootcheck option / scan option).
const DEFAULT_PTRACE_ALLOW = ["gdb", "gdbserver", "lldb", "lldb-server", "strace", "ltrace", "rr", "perf", "valgrind"];
// memfd names runtimes create for their OWN executable code: the .NET runtime
// double-maps its JIT output through memfd_create("doublemapper"); libffi >= 3.4
// builds closure trampolines in memfd_create("libffi") on hardened kernels
// (Python ctypes, GObject introspection, most of a GNOME session).
const DEFAULT_MEMFD_ALLOW = ["doublemapper", "libffi"];
// A deleted executable under one of the CORE OS dirs is what a package upgrade
// leaves behind in every long-running daemon: reported for the operator (a
// restart is due) at info level with no technique, so it never promotes. Kept
// deliberately narrow — /opt, /snap, /nix and other third-party trees are NOT
// here, so a deleted binary running from one of those is reported, not dismissed
// as upgrade noise.
const SYSTEM_PATH_RE = /^\/(?:usr|lib|lib32|lib64|libx32|bin|sbin)(?:\/|$)/;
// Where LD_PRELOAD is set persistently, besides /etc/ld.so.preload itself.
const LD_PRELOAD_ENV_FILES = ["/etc/environment", "/etc/profile", "/etc/bash.bashrc"];
const LD_PRELOAD_PROFILE_DIR = "/etc/profile.d";
const SYSTEMD_UNIT_DIRS = ["/etc/systemd/system", "/run/systemd/system", "/lib/systemd/system", "/usr/lib/systemd/system"];
const MAX_UNIT_FILES = 4096;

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

/** TracerPid from /proc/<pid>/status text, or null when the line is absent. */
function parseTracerPid(statusText) {
  const m = /^TracerPid:\s*(\d+)/m.exec(String(statusText || ""));
  return m ? parseInt(m[1], 10) : null;
}

/**
 * Executable mappings in /proc/<pid>/maps backed by a memfd or a deleted file:
 * [{ path, memfd, deleted, name }], deduped by path. Anonymous executable
 * mappings (every JIT) have no path and are ignored; a mapping that is not
 * executable is data, however it is backed. Never throws.
 */
function findFilelessMappings(mapsText) {
  const text = String(mapsText || "");
  const out = [];
  if (!text.includes("memfd:") && !text.includes("(deleted)")) return out;
  const seen = new Set();
  for (const line of text.split("\n")) {
    // address perms offset dev inode [path]
    const m = /^\S+\s+(\S{4})\s+\S+\s+\S+\s+\S+\s+(.+)$/.exec(line.trim());
    if (!m || m[1][2] !== "x") continue;
    const path = m[2].trim();
    const memfd = /^\/?memfd:/.test(path);
    const deleted = / \(deleted\)$/.test(path);
    if (!memfd && !deleted) continue;
    if (seen.has(path)) continue;
    seen.add(path);
    out.push({ path, memfd, deleted, name: memfd ? path.replace(/^\/?memfd:/, "").replace(/ \(deleted\)$/, "") : null });
  }
  return out;
}

/** Library paths listed in /etc/ld.so.preload (whitespace- or colon-separated, # comments). */
function parseLdSoPreload(text) {
  const libs = [];
  for (const raw of String(text || "").split("\n")) {
    const line = raw.replace(/#.*$/, "").trim();
    if (!line) continue;
    for (const lib of line.split(/[\s:]+/)) if (lib) libs.push(lib);
  }
  return libs;
}

/**
 * Every LD_PRELOAD value assigned in shell-style text (/etc/environment,
 * /etc/profile, profile.d, an EnvironmentFile): `LD_PRELOAD=…`,
 * `export LD_PRELOAD=…`, quoted or not, after `;` or at line start. Comment
 * lines are skipped. Returns the raw values; the caller splits libraries.
 */
function findLdPreloadAssignments(text) {
  const values = [];
  for (const raw of String(text || "").split("\n")) {
    const line = raw.trim();
    if (!line || line.startsWith("#")) continue;
    const re = /(?:^|[;\s])(?:export\s+)?LD_PRELOAD=("([^"]*)"|'([^']*)'|([^\s;]*))/g;
    let m;
    while ((m = re.exec(line)) !== null) {
      const v = m[2] != null ? m[2] : (m[3] != null ? m[3] : m[4]);
      if (v) values.push(v);
    }
  }
  return values;
}

/** The LD_PRELOAD value in a NUL-separated /proc/<pid>/environ, or null. */
function findEnvironLdPreload(environText) {
  for (const entry of String(environText || "").split("\0")) {
    if (entry.startsWith("LD_PRELOAD=")) { const v = entry.slice("LD_PRELOAD=".length).trim(); return v || null; }
  }
  return null;
}

/** One LD_PRELOAD value → its individual libraries (colon or space separated). */
function splitPreloadLibs(value) {
  return String(value || "").split(/[\s:]+/).map((v) => v.trim()).filter(Boolean);
}

/** A read refused by permissions, as opposed to a file that is simply gone. */
function isAccessError(e) {
  return !!(e && (e.code === "EACCES" || e.code === "EPERM"));
}

/**
 * Bounded, non-blocking read of a file whose size or nature is not ours to
 * trust: /proc files (size 0 until read), an EnvironmentFile= an attacker may
 * have pointed at a FIFO. O_NONBLOCK so a FIFO with no writer returns instead
 * of freezing the agent's single event loop; O_NOFOLLOW so a symlinked final
 * component is refused; anything that is not a regular file is refused; and
 * never more than maxBytes come back. Throws on refusal (callers catch and
 * classify with isAccessError).
 */
function boundedReadSync(p, maxBytes) {
  let fd = null;
  try {
    fd = fs.openSync(p, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK);
    const st = fs.fstatSync(fd);
    if (!st.isFile()) { const e = new Error(`not a regular file: ${p}`); e.code = "ENOTREG"; throw e; }
    const chunks = [];
    let total = 0;
    const buf = Buffer.alloc(64 * 1024);
    while (total < maxBytes) {
      const n = fs.readSync(fd, buf, 0, Math.min(buf.length, maxBytes - total), null);
      if (n <= 0) break;
      chunks.push(Buffer.from(buf.subarray(0, n)));
      total += n;
    }
    return Buffer.concat(chunks, total).toString("utf8");
  } finally {
    if (fd !== null) { try { fs.closeSync(fd); } catch { /* already gone */ } }
  }
}

// ── Factory ───────────────────────────────────────────────────────────────────

/**
 * @param {{
 *   platform?: string,          // override process.platform
 *   baselinePath?: string,      // SUID baseline JSON file (state dir)
 *   exec?: (cmd: string, timeoutMs: number) => string, // "" on failure
 *   execWalk?: (cmd: string, timeoutMs: number) => { out: string, complete: boolean },
 *                               // a filesystem walk; complete=false when it was
 *                               // killed at its timeout or overran the buffer
 *   readFile?: (p: string) => string,
 *   writeFile?: (p: string, data: string) => void,
 *   readdir?: (p: string) => string[],
 *   readlink?: (p: string) => string,
 *   statSync?: (p: string) => { isDirectory(): boolean, mode: number },
 *   existsSync?: (p: string) => boolean,
 *   log?: (msg: string) => void,
 *   execTimeoutMs?: number,     // per-command cap (default 10s)
 *   findTimeoutMs?: number,     // cap for the SUID/unowned find (default 30s)
 *   procRoot?: string,          // "/proc" — a recorded tree in tests
 *   readFileCapped?: (p: string, maxBytes: number) => string, // bounded read (throws)
 *   ptraceAllow?: string[],     // tracer comms that are not reported (default DEFAULT_PTRACE_ALLOW)
 *   memfdAllow?: string[],      // memfd names that are a runtime's own code (default DEFAULT_MEMFD_ALLOW)
 * }} options
 */
function createRootcheck(options = {}) {
  const platform = options.platform || process.platform;
  const baselinePath = options.baselinePath || null;
  const procRoot = String(options.procRoot || "/proc").replace(/\/+$/, "") || "/proc";
  const ptraceAllowDefault = Array.isArray(options.ptraceAllow) && options.ptraceAllow.length ? options.ptraceAllow : DEFAULT_PTRACE_ALLOW;
  const memfdAllow = new Set((Array.isArray(options.memfdAllow) ? options.memfdAllow : DEFAULT_MEMFD_ALLOW).map((n) => String(n).toLowerCase()));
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
    // A walk whose listing is compared with a baseline must know whether it
    // FINISHED. find exits non-zero on an unreadable directory and its list is
    // still whole; killed at its timeout (a cold disk cache on a first scan
    // easily takes longer than 30 s) or past maxBuffer, the list is cut, and a
    // cut list is neither a baseline nor something to compare one against.
    execWalk: options.execWalk || (options.exec
      ? ((cmd, timeoutMs) => ({ out: String(options.exec(cmd, timeoutMs) || ""), complete: true }))
      : ((cmd, timeoutMs) => {
        try {
          return { out: execSync(cmd, { encoding: "utf8", timeout: timeoutMs, maxBuffer: 8 * 1024 * 1024, stdio: ["ignore", "pipe", "ignore"] }), complete: true };
        } catch (e) {
          const out = (e && typeof e.stdout === "string") ? e.stdout : "";
          const cut = !!e && (e.code === "ETIMEDOUT" || e.code === "ENOBUFS" || e.signal === "SIGTERM" || e.signal === "SIGKILL"
            || /maxBuffer/i.test(String(e.message || "")));
          return { out, complete: !cut && typeof e.status === "number" };
        }
      })),
    readFile: options.readFile || ((p) => fs.readFileSync(p, "utf8")),
    // An injected readFile (tests) serves the bounded reads too, sliced; the
    // default is the hardened bounded reader above.
    readFileCapped: options.readFileCapped
      || (options.readFile ? ((p, n) => String(options.readFile(p)).slice(0, n)) : boundedReadSync),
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
    return deps.readdir(procRoot).filter((n) => /^\d+$/.test(n)).map(Number);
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
      let cmdline;
      try {
        cmdline = String(deps.readFile(`${procRoot}/${pid}/cmdline`)).replace(/\0/g, " ").trim();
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
      if (!deps.existsSync(`${procRoot}/${s.pid}`)) continue;
      let exe = null;
      try { exe = deps.readlink(`${procRoot}/${s.pid}/exe`); } catch {}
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
      let text;
      try { text = String(deps.readFile(`${procRoot}/net/${file}`)); } catch { continue; }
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
    let names;
    try { names = deps.readdir(procRoot); } catch { return null; }
    for (const name of names) {
      if (!/^\d+$/.test(name)) continue;
      let fds;
      try { fds = deps.readdir(`${procRoot}/${name}/fd`); } catch { continue; }
      for (const fd of fds) {
        try {
          if (deps.readlink(`${procRoot}/${name}/fd/${fd}`) === target) return parseInt(name, 10);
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
    const result = { findings: [], total: 0, firstRun: false, skipped: false, cut: false };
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
    const walk = deps.execWalk(cmd, findTimeoutMs);
    if (!walk.complete) {
      // A cut walk lists only part of the SUID files. As a first baseline it
      // makes every file it missed "new" on the next scan; compared with a
      // baseline it prunes what it missed, which then comes back as "new".
      // Compare nothing and keep the baseline as it is.
      warnOnce("suid-cut", new Error(`the SUID walk did not finish within ${Math.round(findTimeoutMs / 1000)} s — nothing compared, baseline unchanged`));
      result.skipped = true;
      result.cut = true;
      return result;
    }
    const current = new Set(
      String(walk.out || "").split("\n").map((l) => l.trim()).filter((l) => l.startsWith("/")),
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

  // ── Injection & fileless tradecraft: one /proc walk, three checks ───────
  function readCapped(p, maxBytes, stats) {
    try { return String(deps.readFileCapped(p, maxBytes)); }
    catch (e) { if (stats && isAccessError(e)) stats.unreadable++; return null; }
  }
  function describeLib(lib) {
    const info = { lib, exists: null, worldWritable: null, highRisk: HIGH_RISK_DIR_RE.test(lib) };
    if (!lib.startsWith("/")) return info; // $VAR or a bare soname: resolved by the loader, not statable here
    try {
      const st = deps.statSync(lib);
      info.exists = true;
      info.worldWritable = (st.mode & 0o002) !== 0;
    } catch { info.exists = false; }
    return info;
  }
  function preloadLevel(info, where) {
    if (where === "ld.so.preload") return "error"; // its use in the wild is rootkits; legitimate entries are rare and reported once
    return (info.highRisk || info.worldWritable || info.exists === false) ? "error" : "warn";
  }
  function preloadFinding(lib, where, source, extra) {
    const info = describeLib(lib);
    // Worded in the agent's own register: this finding PROMOTES to an alert on
    // its category, so it must not also read like the auditd line the shipped
    // "Linux LD_PRELOAD Injection" rule keys on (that would be two alerts for
    // one finding). The exact file and variable are in metadata.
    const via = where === "process"
      ? `the environment of ${extra.comm} (pid ${extra.pid})`
      : where === "ld.so.preload"
        ? "the system preload list (ld.so.preload)"
        : `${where} ${source}`;
    return {
      check: "ld-preload",
      key: `${where}|${source}|${lib}`,
      level: preloadLevel(info, where),
      message: `Rootcheck: preload library ${lib} configured in ${via} — the dynamic linker loads it into every process that starts under it (hijack, T1574.006)`,
      metadata: {
        where, source, library: lib, libraryExists: info.exists, libraryWorldWritable: info.worldWritable,
        highRisk: info.highRisk, ...(extra || {}), mitre: "T1574.006", mitreName: "Hijack Execution Flow: Dynamic Linker Hijacking",
      },
    };
  }

  /** LD_PRELOAD set persistently in files: ld.so.preload, env/profile files, systemd units. */
  function collectPreloadFromFiles(stats) {
    const out = [];
    const preload = readCapped("/etc/ld.so.preload", MAX_PROC_FILE_BYTES, stats);
    for (const lib of parseLdSoPreload(preload)) out.push(preloadFinding(lib, "ld.so.preload", "/etc/ld.so.preload"));

    const envFiles = LD_PRELOAD_ENV_FILES.slice();
    let profileD = [];
    try { profileD = deps.readdir(LD_PRELOAD_PROFILE_DIR); } catch { /* absent */ }
    for (const name of profileD) envFiles.push(`${LD_PRELOAD_PROFILE_DIR}/${name}`);
    for (const file of envFiles) {
      const text = readCapped(file, MAX_PROC_FILE_BYTES, stats);
      if (text === null) continue;
      for (const value of findLdPreloadAssignments(text)) {
        for (const lib of splitPreloadLibs(value)) out.push(preloadFinding(lib, "env-file", file));
      }
    }

    // systemd: unit files and their drop-ins, Environment= inline and via EnvironmentFile=.
    let unitFiles = 0;
    const seenEnvFiles = new Set();
    for (const dir of SYSTEMD_UNIT_DIRS) {
      let names;
      try { names = deps.readdir(dir); } catch { continue; }
      for (const name of names) {
        if (unitFiles >= MAX_UNIT_FILES) break;
        const candidates = [];
        if (/\.(service|socket|mount|swap)$/i.test(name)) candidates.push(`${dir}/${name}`);
        else if (/\.(service|socket|mount|swap)\.d$/i.test(name)) {
          let confs = [];
          try { confs = deps.readdir(`${dir}/${name}`); } catch { /* not a dir */ }
          for (const c of confs) if (/\.conf$/i.test(c)) candidates.push(`${dir}/${name}/${c}`);
        }
        for (const unitPath of candidates) {
          unitFiles++;
          const text = readCapped(unitPath, MAX_PROC_FILE_BYTES, stats);
          if (text === null) continue;
          const parsed = parseSystemdEnvironment(text);
          for (const { key, value } of parsed.env) {
            if (key !== "LD_PRELOAD") continue;
            for (const lib of splitPreloadLibs(value)) out.push(preloadFinding(lib, "systemd-unit", unitPath));
          }
          for (const { path: envPath } of parsed.envFiles) {
            if (!envPath.startsWith("/") || seenEnvFiles.has(envPath)) continue;
            seenEnvFiles.add(envPath);
            const envText = readCapped(envPath, MAX_PROC_FILE_BYTES, stats);
            if (envText === null) continue;
            for (const value of findLdPreloadAssignments(envText)) {
              for (const lib of splitPreloadLibs(value)) {
                out.push(preloadFinding(lib, "systemd-env-file", envPath, { unit: unitPath }));
              }
            }
          }
        }
      }
    }
    return out;
  }

  /**
   * The shared walk: LD_PRELOAD in process environments, fileless executables
   * and mappings, and ptrace attachments, from one pass over /proc/<pid>.
   * Every per-process read is optional — a pid that exits mid-walk, or a
   * process the agent may not read, contributes nothing and throws nothing.
   */
  function walkProcesses(ptraceAllow, stats) {
    const out = [];
    let names;
    try { names = deps.readdir(procRoot); } catch (e) { warnOnce("proc-walk", e); return out; }
    const pids = [...new Set(names.filter((n) => /^\d+$/.test(n)).map(Number))].sort((a, b) => a - b);
    if (pids.length > MAX_PROC_SCAN) { stats.capped = pids.length - MAX_PROC_SCAN; pids.length = MAX_PROC_SCAN; }
    const allow = new Set(ptraceAllow.map((n) => String(n).toLowerCase()));
    const commOf = (pid) => {
      const c = readCapped(`${procRoot}/${pid}/comm`, 256, null);
      return c === null ? null : c.trim();
    };

    for (const pid of pids) {
      const dir = `${procRoot}/${pid}`;
      const comm = commOf(pid);
      if (comm === null) continue; // vanished between readdir and now
      stats.scanned++;
      const cmdlineRaw = readCapped(`${dir}/cmdline`, 4096, null);
      const cmdline = cmdlineRaw === null ? "" : cmdlineRaw.replace(/\0/g, " ").trim().slice(0, 500);
      const who = { pid, comm, cmdline };

      // exe → memfd / deleted
      let exe = null;
      try { exe = deps.readlink(`${dir}/exe`); }
      catch (e) { if (isAccessError(e)) stats.unreadable++; } // kernel threads: ENOENT
      if (exe) {
        const memfd = /^\/?memfd:/.test(exe);
        const deleted = / \(deleted\)$/.test(exe);
        const target = exe.replace(/ \(deleted\)$/, "");
        const name = memfd ? target.replace(/^\/?memfd:/, "") : null;
        if (memfd && !memfdAllow.has(String(name).toLowerCase())) {
          out.push({
            check: "fileless", key: `exe|${target}|${comm}`, level: "error",
            message: `Rootcheck: process ${comm} (pid ${pid}) runs from an anonymous memfd — executable ${exe}, no file on disk backs it`,
            metadata: { kind: "exe", ...who, exe, target, memfd: true, deleted, mitre: "T1620", mitreName: "Reflective Code Loading" },
          });
        } else if (deleted && !memfd) {
          if (SYSTEM_PATH_RE.test(target)) {
            out.push({
              check: "fileless", key: `replaced|${target}|${comm}`, level: "info",
              message: `Rootcheck: process ${comm} (pid ${pid}) runs a binary replaced on disk since it started — ${target} (a package upgrade; restart it to run the new one)`,
              metadata: { kind: "replaced", ...who, exe, target, memfd: false, deleted: true, likelyUpgrade: true },
            });
          } else {
            out.push({
              check: "fileless", key: `exe|${target}|${comm}`, level: HIGH_RISK_DIR_RE.test(target) ? "error" : "warn",
              message: `Rootcheck: process ${comm} (pid ${pid}) runs from a deleted file — executable ${exe}, no file on disk backs it`,
              metadata: { kind: "exe", ...who, exe, target, memfd: false, deleted: true, highRisk: HIGH_RISK_DIR_RE.test(target), mitre: "T1620", mitreName: "Reflective Code Loading" },
            });
          }
        }
      }

      // maps → executable memfd / deleted mappings
      const maps = readCapped(`${dir}/maps`, MAX_PROC_FILE_BYTES, stats);
      if (maps !== null) {
        for (const m of findFilelessMappings(maps)) {
          const target = m.path.replace(/ \(deleted\)$/, "");
          if (m.memfd && memfdAllow.has(String(m.name).toLowerCase())) continue;
          if (!m.memfd && SYSTEM_PATH_RE.test(target)) continue; // an upgraded library, in every process that loaded it
          if (exe && target === exe.replace(/ \(deleted\)$/, "")) continue; // the exe itself, already reported above
          out.push({
            check: "fileless", key: `map|${target}|${comm}`,
            level: (m.memfd || HIGH_RISK_DIR_RE.test(target)) ? "error" : "warn",
            message: `Rootcheck: process ${comm} (pid ${pid}) has executable code mapped from ${m.path} — memfd-backed or deleted, no file on disk accounts for it (possible in-memory injection)`,
            metadata: { kind: "map", ...who, exe, target, memfd: m.memfd, deleted: m.deleted, mitre: "T1055", mitreName: "Process Injection" },
          });
        }
      }

      // environ → LD_PRELOAD
      const environ = readCapped(`${dir}/environ`, MAX_PROC_FILE_BYTES, stats);
      const preload = environ === null ? null : findEnvironLdPreload(environ);
      if (preload) {
        for (const lib of splitPreloadLibs(preload)) {
          const f = preloadFinding(lib, "process", exe || comm, { ...who, exe });
          f.key = `process|${exe || comm}|${lib}`;
          out.push(f);
        }
      }

      // status → TracerPid
      const status = readCapped(`${dir}/status`, 8192, stats);
      const tracer = status === null ? null : parseTracerPid(status);
      if (tracer && tracer !== pid) {
        const tracerComm = commOf(tracer) || "";
        if (!allow.has(tracerComm.toLowerCase())) {
          const tracerCmd = readCapped(`${procRoot}/${tracer}/cmdline`, 4096, null);
          let tracerExe = null;
          try { tracerExe = deps.readlink(`${procRoot}/${tracer}/exe`); } catch { /* gone or unreadable */ }
          out.push({
            check: "ptrace", key: `${comm}|${tracerComm || tracer}`, level: "error",
            message: `Rootcheck: process ${comm} (pid ${pid}) is being traced by ${tracerComm || "an unknown process"} (pid ${tracer}), which is not a known debugger — possible ptrace injection or credential scraping`,
            metadata: {
              ...who, exe, tracerPid: tracer, tracerComm: tracerComm || null,
              tracerCmdline: tracerCmd === null ? null : tracerCmd.replace(/\0/g, " ").trim().slice(0, 500), tracerExe,
              mitre: "T1055.008", mitreName: "Process Injection: Ptrace System Calls",
            },
          });
        }
      }
    }
    return out;
  }

  function checkPtraceScope(stats) {
    const text = readCapped(`${procRoot}/sys/kernel/yama/ptrace_scope`, 64, stats);
    if (text === null) return []; // no Yama on this kernel — nothing to say
    if (text.trim() !== "0") return [];
    return [{
      check: "ptrace-scope", key: "0", level: "info",
      message: "Rootcheck: kernel.yama.ptrace_scope is 0 — any process may ptrace any other process of the same user, so credentials in memory are one attach away; set it to 1 (or higher) in sysctl",
      metadata: { sysctl: "kernel.yama.ptrace_scope", value: 0, recommended: 1 },
    }];
  }

  /**
   * Run the ld-preload / fileless / ptrace / ptrace-scope checks and dedupe
   * against the baseline's `seen` map: a finding is emitted the first time its
   * key appears, kept quiet while it persists, and pruned when it goes away.
   * Returns { findings, stats } where stats counts the walk.
   */
  function checkInjection(ptraceAllow) {
    const stats = { scanned: 0, capped: 0, unreadable: 0 };
    const raw = [];
    const run = (name, fn) => { try { raw.push(...fn()); } catch (e) { warnOnce(name, e); } };
    run("ld-preload-files", () => collectPreloadFromFiles(stats));
    run("proc-walk", () => walkProcesses(ptraceAllow, stats));
    run("ptrace-scope", () => checkPtraceScope(stats));

    const baseline = loadBaseline();
    const known = baseline && baseline.seen && typeof baseline.seen === "object" ? baseline.seen : {};
    const nowIso = new Date().toISOString();
    const seen = {};
    const findings = [];
    for (const f of raw) {
      const key = `${f.check}|${f.key}`;
      if (seen[key]) continue; // the same thing in two processes: one finding
      seen[key] = known[key] || nowIso;
      if (known[key]) continue; // already reported while it persists
      const { key: _k, ...finding } = f;
      finding.metadata = { ...finding.metadata, firstSeen: nowIso };
      findings.push(finding);
    }
    // Write only when the set of live keys moved (something appeared or went
    // away): an hourly scan that finds nothing new must not touch the file —
    // and must not resurrect a baseline the SUID check just declined to write.
    const knownKeys = Object.keys(known).sort().join("\n");
    const seenKeys = Object.keys(seen).sort().join("\n");
    if (knownKeys !== seenKeys) {
      saveBaseline({ ...(baseline && typeof baseline === "object" ? baseline : {}), seen, seenUpdatedAt: nowIso });
    }
    return { findings, stats };
  }

  // ── Scan orchestration ───────────────────────────────────────────────────
  /**
   * Run every check applicable to this platform. Never throws: each
   * collector is individually wrapped, failures are console-warned once and
   * counted in `errors`. opts.ptraceAllow overrides the tracer allowlist.
   * Returns:
   * { findings, counts, suidTotal, firstRun, truncated, errors, procScan, durationMs, platform }
   * where procScan = { scanned, capped, unreadable } describes the /proc walk.
   */
  function scan(opts = {}) {
    const started = Date.now();
    const paths = Array.isArray(opts.paths) && opts.paths.length > 0
      ? opts.paths
      : DEFAULT_ROOTCHECK_PATHS;

    const ptraceAllow = Array.isArray(opts.ptraceAllow) && opts.ptraceAllow.length ? opts.ptraceAllow : ptraceAllowDefault;

    const findings = [];
    const counts = {
      "hidden-process": 0, "hidden-port": 0, "suid-new": 0, "world-writable": 0, "unowned": 0,
      "ld-preload": 0, "fileless": 0, "ptrace": 0, "ptrace-scope": 0,
    };
    let truncated = 0;
    let errors = 0;
    let suidTotal = 0;
    let firstRun = false;
    let suidCut = false;
    let procScan = { scanned: 0, capped: 0, unreadable: 0 };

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
      if (suid) { add(suid.findings); suidTotal = suid.total; firstRun = suid.firstRun; suidCut = suid.cut; }
      add(run("world-writable", () => checkWorldWritable(paths)));
      add(run("unowned", checkUnowned));
      const inj = run("injection", () => checkInjection(ptraceAllow));
      if (inj) { add(inj.findings); procScan = inj.stats; }
    } else if (platform === "darwin") {
      // macOS: cross-view /proc-style checks don't exist (no procfs), and a
      // ps-vs-sysctl diff isn't worth the noise — only the SUID audit runs.
      const suid = run("suid", () => checkSuid(paths));
      if (suid) { add(suid.findings); suidTotal = suid.total; firstRun = suid.firstRun; suidCut = suid.cut; }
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
      suidCut,
      truncated,
      errors,
      procScan,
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
  MAX_PROC_SCAN,
  MAX_PROC_FILE_BYTES,
  DEFAULT_PTRACE_ALLOW,
  DEFAULT_MEMFD_ALLOW,
  // Pure helpers exported for unit tests
  decodeHexAddress,
  parseProcNetEntries,
  parseToolPorts,
  parsePidList,
  parseTasklistPids,
  parseTracerPid,
  findFilelessMappings,
  parseLdSoPreload,
  findLdPreloadAssignments,
  findEnvironLdPreload,
  boundedReadSync,
};
