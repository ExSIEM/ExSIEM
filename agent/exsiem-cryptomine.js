/**
 * ExSIEM cryptomining / resource-hijacking monitor (MITRE Resource Hijacking —
 * T1496).
 *
 * Cryptojacking is the quietest way to monetize a compromised host: an attacker
 * drops a coin miner (or hijacks an existing process) and burns the victim's CPU/
 * GPU for Monero/Ethereum/etc. It leaves no exfiltrated data and no dropped user
 * document — just a process pinned at ~100% CPU, often a fileless binary running
 * from /tmp, /dev/shm or a `(deleted)` inode. The platform's ExQL hunt library
 * just shipped cryptominer hunts with NO agent-side producer; this module is that
 * producer — the first ExSIEM capability that ties "a process is mining" into one
 * cross-OS, MITRE-tagged stream.
 *
 * The single hardest requirement here is LOW FALSE POSITIVES. A compiler, a
 * database under load, a video encoder or a build server legitimately sit at 100%
 * CPU for minutes — none of those may raise an alert. So the detection is
 * deliberately narrow and emits ONLY on a real signal:
 *
 *   1. Miner SIGNATURE match — the process name or cmdline matches a curated
 *      miner-behavior signature (xmrig / cpuminer / a `--donate-level` / a
 *      `stratum+tcp://` pool URL, …). This is the primary, confident detection and
 *      fires REGARDLESS of CPU. → warning, T1496.
 *   2. SUSTAINED high CPU from a SUSPICIOUS exe path — a process that has held
 *      ≥ cpuThreshold% for ≥ sustainedSamples consecutive polls AND whose
 *      executable lives under /tmp, /dev/shm, /var/tmp, a hidden directory, or is a
 *      `(deleted)` inode (the fileless / dropped-miner shape). → warning, T1496.
 *   3. Sustained high CPU on a BENIGN path with no signature → NO EVENT. This is
 *      the FP-avoidance rule: a busy compiler/db/encoder is tracked internally but
 *      never alerted on.
 *
 * The same offending pid is de-duped (emit once per pid per detection); if it drops
 * out of the detected state and returns, it re-arms.
 *
 * Sources per platform (each collector is best-effort and independently wrapped — a
 * broken/absent surface warns once and yields nothing):
 *   Linux: enumerate /proc/<pid> (readdirSync '/proc', numeric entries). Per pid
 *     read /proc/<pid>/stat (utime = field 14, stime = field 15, in clock ticks —
 *     parseProcStat) and /proc/<pid>/cmdline (NUL-separated). %CPU across the poll
 *     interval is computeCpuPercent(prevTicks, curTicks, elapsedSec, CLK_TCK). The
 *     exe path (+ `(deleted)`) is resolved best-effort via `readlink /proc/<pid>/exe`
 *     and ONLY for the few processes that are already sustained-high-CPU candidates,
 *     so a busy host is not hammered with a readlink per pid. CLK_TCK is ASSUMED 100
 *     (the near-universal Linux default) and the percentage is per SINGLE core.
 *   Windows: `powershell -NoProfile -Command "Get-CimInstance
 *     Win32_PerfFormattedData_PerfProc_Process | Where-Object { $_.Name -ne '_Total'
 *     -and $_.Name -ne 'Idle' } | Select-Object Name,IDProcess,PercentProcessorTime
 *     | ConvertTo-Csv -NoTypeInformation"` → parseWinPerfCsv (PercentProcessorTime
 *     is already a percentage — no delta needed). Signature-match is on Name only;
 *     getting a full per-process cmdline on Windows is expensive, so the deep
 *     cmdline-flag signatures are a documented limitation there.
 *   macOS: `ps -A -o pid=,pcpu=,comm=,command=` → parsePsCpu (pcpu is %CPU
 *     directly). Signature-match on comm + command.
 *
 * Poll-driven only (isPollDriven() === true): the agent drives poll() on a managed
 * interval, exactly like exsiem-dnsmon.js / exsiem-kmod.js. The FIRST poll SEEDS the
 * per-pid CPU snapshot SILENTLY (emits nothing — a %CPU delta needs a previous
 * sample). It is strictly READ-ONLY: it only observes processes; it NEVER kills,
 * renices or otherwise touches one. Emits are rate-limited with a periodic
 * dropped-count summary.
 *
 * NOTE: a mining verdict is a normalized detection, not a live exec record, so — as
 * with the DNS / USB / firewall / kernel monitors — this module does NOT feed the
 * pre-detection evalProcess. It only emits cryptominer-detection events. OFF BY
 * DEFAULT.
 *
 * Zero dependencies (Node core only). All impurity (exec, fs reads, clock, emit) is
 * injectable via createCryptoMine() so the enumeration / parse / %CPU / classify /
 * dedupe logic is fully unit-testable without a live OS — same testability pattern
 * as exsiem-dnsmon.js / exsiem-kmod.js.
 *
 * #StumpIndustriesLLC;)
 */

"use strict";

const fs = require("fs");
const { execSync } = require("child_process");

// ── Bounds / defaults ─────────────────────────────────────────────────────────
const DEFAULT_EXEC_TIMEOUT_MS = 8_000;
const DEFAULT_POLL_SECS = 60;
const DEFAULT_CPU_THRESHOLD = 85;       // percent of ONE core
const DEFAULT_SUSTAINED_SAMPLES = 3;    // consecutive high-CPU polls required
const DEFAULT_MAX_RECORDS = 16_384;     // processes enumerated per cycle
const DEFAULT_MAX_EVENTS_PER_SEC = 20;  // emit cap; excess is summarized
const RATE_SUMMARY_MIN_INTERVAL_MS = 10_000;
const MAX_FIELD_LEN = 512;              // per-field string cap
// The Linux CLK_TCK (USER_HZ). We ASSUME the near-universal default of 100 rather
// than shelling out to `getconf CLK_TCK` on every host; a non-100 kernel only
// scales the computed %CPU, and the threshold is generous enough to absorb that.
const CLK_TCK = 100;

// The single MITRE technique this module surfaces.
const TECHNIQUE_ID = "T1496";
const TECHNIQUE_NAME = "Resource Hijacking";

// ── Curated built-in miner-behavior signatures ────────────────────────────────
// These are malware / mining-tool INDICATORS — matching a host process by these
// names/flags is exactly the intent. The config `signatures` list is merged in
// AFTER these (built-ins always present). Matching is pure + case-insensitive.
//
// Miner binary NAMES — a hit on any of these (in the process name OR cmdline) is a
// confident detection on its own.
const MINER_NAME_SIGNATURES = [
  "xmrig", "minerd", "cpuminer", "ethminer", "nheqminer", "xmr-stak",
  "cgminer", "bfgminer", "phoenixminer", "lolminer", "nbminer",
];
// Explicit mining cmdline FLAGS — definitive even when the binary was renamed.
const MINER_FLAG_SIGNATURES = [
  "--stratum", "stratum+tcp://", "--donate-level", "--coin ",
  "--cpu-priority", "--nicehash",
];
// Weak POOL markers — a pool host / classic mining port. On their OWN these are
// too noisy (a browser can visit a page containing "pool"; a legit service can
// bind :3333), so a pool marker only counts when PAIRED with a mining flag.
const POOL_MARKERS = ["pool.", ":3333", ":14444", ":5555"];

/** Clamp a string field to MAX_FIELD_LEN, collapsing whitespace. Null-safe. */
function clampField(s) {
  if (s == null) return null;
  const t = String(s).replace(/\s+/g, " ").trim();
  if (!t) return null;
  return t.length > MAX_FIELD_LEN ? t.slice(0, MAX_FIELD_LEN) : t;
}

// ── Pure parsing helpers (exported for tests) ─────────────────────────────────

/**
 * Parse /proc/<pid>/stat contents → { comm, ppid, utime, stime } (or null). The
 * comm field is wrapped in parens and may itself contain spaces AND parens, so we
 * split on the LAST ')' — the canonical robust parse. After the closing paren the
 * whitespace-separated fields are 3,4,5,…; utime is field 14 (index 11 here) and
 * stime is field 15 (index 12), both in clock ticks. Never throws.
 */
function parseProcStat(text) {
  const s = String(text || "");
  const open = s.indexOf("(");
  const close = s.lastIndexOf(")");
  if (open === -1 || close === -1 || close < open) return null;
  const comm = s.slice(open + 1, close);
  const rest = s.slice(close + 1).trim().split(/\s+/);
  // rest[0] = state (field 3), rest[1] = ppid (field 4).
  const ppid = parseInt(rest[1], 10);
  const utime = parseInt(rest[11], 10); // field 14
  const stime = parseInt(rest[12], 10); // field 15
  return {
    comm,
    ppid: Number.isFinite(ppid) ? ppid : null,
    utime: Number.isFinite(utime) ? utime : 0,
    stime: Number.isFinite(stime) ? stime : 0,
  };
}

/**
 * %CPU (of a single core) across a poll interval:
 *   (deltaTicks / (elapsedSec * clkTck)) * 100
 * where deltaTicks = curTicks - prevTicks (utime+stime in clock ticks) and clkTck
 * defaults to CLK_TCK (100). Guards a non-positive interval, a counter reset and
 * garbage into 0. Never throws.
 */
function computeCpuPercent(prevTicks, curTicks, elapsedSec, clkTck) {
  const clk = Number.isFinite(clkTck) && clkTck > 0 ? clkTck : CLK_TCK;
  if (!Number.isFinite(prevTicks) || !Number.isFinite(curTicks)) return 0;
  if (!Number.isFinite(elapsedSec) || elapsedSec <= 0) return 0;
  const delta = curTicks - prevTicks;
  if (delta <= 0) return 0;
  const pct = (delta / (elapsedSec * clk)) * 100;
  return pct > 0 ? pct : 0;
}

/**
 * Match a process name/cmdline string against the curated miner signatures merged
 * with a config-supplied list. Pure + case-insensitive. Precedence:
 *   1. a known miner binary NAME       → the strongest indicator
 *   2. a config-supplied substring     → admin-extensible
 *   3. an explicit mining FLAG         → definitive even on a renamed binary
 *   4. a POOL marker PAIRED with a flag → conservative (a lone pool marker never
 *      matches, so a browser visiting a page that merely contains "pool" is safe)
 * Returns the matched signature string, or null. Never throws.
 */
function matchMinerSignature(text, extraSignatures) {
  if (text == null) return null;
  const hay = String(text).toLowerCase();
  if (!hay) return null;

  // 1. Known miner binary names.
  for (const sig of MINER_NAME_SIGNATURES) {
    if (hay.indexOf(sig) !== -1) return sig;
  }
  // 2. Config-supplied signatures (plain case-insensitive substrings).
  if (Array.isArray(extraSignatures)) {
    for (const sig of extraSignatures) {
      if (typeof sig !== "string") continue;
      const needle = sig.trim().toLowerCase();
      if (needle && hay.indexOf(needle) !== -1) return sig;
    }
  }
  // 3/4. Mining flags (definitive) and pool markers (only WITH a flag).
  let flagHit = null;
  for (const f of MINER_FLAG_SIGNATURES) {
    if (hay.indexOf(f) !== -1) { flagHit = f.trim(); break; }
  }
  if (flagHit) {
    for (const m of POOL_MARKERS) {
      // A pool marker + a mining flag is the most specific pool detection.
      if (hay.indexOf(m) !== -1) return `${m} (with ${flagHit})`;
    }
    return flagHit;
  }
  return null;
}

/**
 * True when an executable path is "suspicious" for a dropped / fileless miner:
 * under /tmp, /dev/shm or /var/tmp; inside a hidden directory (a path segment that
 * starts with '.'); or a `(deleted)` inode (the exe was unlinked while running).
 * A benign system path (/usr/bin, /opt, C:\Program Files) is NOT suspicious, which
 * is what keeps a busy-but-legitimate process from ever raising rule 2. Never
 * throws.
 */
function isSuspiciousExePath(exe) {
  if (!exe || typeof exe !== "string") return false;
  const p = exe.trim();
  if (!p) return false;
  // Deleted-on-disk executable — a very common fileless-miner tell.
  if (/\(deleted\)\s*$/i.test(p)) return true;
  // World-writable temp dirs commonly used to stage miners.
  if (/^\/tmp(\/|$)/.test(p)) return true;
  if (/(^|\/)var\/tmp(\/|$)/.test(p)) return true;
  if (/(^|\/)dev\/shm(\/|$)/.test(p)) return true;
  // Windows staging dirs (backslash paths): %TEMP% (…\AppData\Local\Temp\,
  // C:\Windows\Temp\) and the public profile. Legit installed software runs from
  // Program Files / System32, which these patterns don't match. The hidden-dir
  // scan below is POSIX-only (splits on '/'), so Windows needs these explicitly.
  if (/\\Temp\\/i.test(p)) return true;
  if (/\\Users\\Public\\/i.test(p)) return true;
  // A hidden directory / hidden executable anywhere in the path — BUT skip the
  // well-known interpreter/toolchain dot-dirs. nvm/cargo/pyenv/asdf/etc. install
  // busy, legitimate binaries under ~/.<tool>, and flagging any dotted segment
  // made a compiler/test run from ~/.nvm/.../node a "suspicious exe path" miner —
  // exactly the low-false-positive requirement this module is built around.
  for (const seg of p.split("/")) {
    if (seg.startsWith(".") && seg !== "." && seg !== ".." && !TOOLCHAIN_DOTDIRS.has(seg)) return true;
  }
  return false;
}
// Legitimate hidden interpreter / version-manager / toolchain BIN directories
// (they hold busy real executables). Deliberately excludes general caches like
// ~/.cache and ~/.npm — those are common miner staging dirs, so they must stay
// suspicious.
const TOOLCHAIN_DOTDIRS = new Set([
  ".nvm", ".cargo", ".rustup", ".pyenv", ".rbenv", ".nodenv", ".goenv",
  ".asdf", ".sdkman", ".volta", ".local", ".dotnet",
]);

// The leading absolute-path token of a command line (the executable path). Used
// on macOS, where `ps command=` already gives the full invocation — so the exe
// path for the suspicious-path rule is in hand with no extra exec. Returns null
// when the first token isn't an absolute path (avoids treating an arg as a path).
function firstAbsPath(cmd) {
  if (!cmd || typeof cmd !== "string") return null;
  const first = cmd.trim().split(/\s+/)[0];
  return first && first.startsWith("/") ? first : null;
}

/**
 * Classify one process record for cryptomining. `proc`: { name, cmd, exe,
 * cpuPercent, streak }. `opts`: { signatures, cpuThreshold, sustainedSamples }.
 * Precedence (KEEP FP LOW):
 *   1. signature match (name/cmd) → { reason:'signature', matchedSignature } —
 *      fires regardless of CPU.
 *   2. sustained high CPU from a suspicious exe path → { reason:
 *      'sustained-cpu-suspicious-path' }.
 *   3. everything else (incl. sustained high CPU on a BENIGN path) → null (NO
 *      EVENT).
 * Pure; never throws. The streak counter is maintained by the factory.
 */
function classifyProcess(proc, opts) {
  if (!proc) return null;
  const o = opts || {};
  const cpuThreshold = Number.isFinite(o.cpuThreshold) ? o.cpuThreshold : DEFAULT_CPU_THRESHOLD;
  const sustainedSamples = Number.isFinite(o.sustainedSamples) ? o.sustainedSamples : DEFAULT_SUSTAINED_SAMPLES;

  // 1. Signature — the primary, confident detection (CPU-independent).
  const sigText = [proc.name, proc.cmd].filter(Boolean).join(" ");
  const matched = matchMinerSignature(sigText, o.signatures);
  if (matched) return { level: "warning", reason: "signature", matchedSignature: matched };

  // 2. Sustained high CPU AND a suspicious exe path (fileless / dropped miner).
  const cpu = Number.isFinite(proc.cpuPercent) ? proc.cpuPercent : 0;
  const streak = Number.isFinite(proc.streak) ? proc.streak : 0;
  if (cpu >= cpuThreshold && streak >= sustainedSamples && isSuspiciousExePath(proc.exe)) {
    return { level: "warning", reason: "sustained-cpu-suspicious-path", matchedSignature: null };
  }

  // 3. Benign high CPU (no signature, benign path) → NO EVENT (FP avoidance).
  return null;
}

/** Minimal CSV line splitter (double-quoted fields, "" escape). Never throws. */
function parseCsvLine(line) {
  const out = [];
  let cur = "";
  let inQ = false;
  const s = String(line || "");
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (inQ) {
      if (c === '"') {
        if (s[i + 1] === '"') { cur += '"'; i++; }
        else inQ = false;
      } else cur += c;
    } else if (c === '"') inQ = true;
    else if (c === ",") { out.push(cur); cur = ""; }
    else cur += c;
  }
  out.push(cur);
  return out.map((f) => f.trim());
}

/**
 * Parse the CSV emitted by the Windows PerfFormattedData query into
 * [{ name, pid, cpuPercent }]. The header row locates columns (order-independent):
 * Name, IDProcess, PercentProcessorTime. PercentProcessorTime is ALREADY a
 * percentage (no delta needed). Rows with neither a name nor a pid are skipped.
 * Never throws.
 */
function parseWinPerfCsv(csv) {
  const lines = String(csv || "").split("\n").map((l) => l.replace(/\r$/, "")).filter((l) => l.trim() !== "");
  if (!lines.length) return [];
  const header = parseCsvLine(lines[0]).map((h) => h.toLowerCase());
  const iName = header.indexOf("name");
  const iPid = header.indexOf("idprocess");
  const iCpu = header.indexOf("percentprocessortime");
  const headed = iName !== -1 || iPid !== -1 || iCpu !== -1;
  const out = [];
  for (let i = headed ? 1 : 0; i < lines.length; i++) {
    const cols = parseCsvLine(lines[i]);
    const nameRaw = iName !== -1 ? cols[iName] : cols[0];
    const pidRaw = iPid !== -1 ? cols[iPid] : cols[1];
    const cpuRaw = iCpu !== -1 ? cols[iCpu] : cols[2];
    const pid = parseInt(pidRaw, 10);
    const cpu = parseFloat(cpuRaw);
    const name = clampField(nameRaw);
    if (!name && !Number.isFinite(pid)) continue;
    out.push({
      name: name || null,
      pid: Number.isFinite(pid) ? pid : null,
      cpuPercent: Number.isFinite(cpu) ? cpu : 0,
    });
  }
  return out;
}

/**
 * Parse `ps -A -o pid=,pcpu=,comm=,command=` output into
 * [{ pid, cpuPercent, comm, command }]. pcpu is %CPU directly. comm is basenamed;
 * command is the full argv (falls back to comm). Never throws.
 */
function parsePsCpu(text) {
  const out = [];
  for (const raw of String(text || "").split("\n")) {
    const s = raw.replace(/\r$/, "").trim();
    if (!s) continue;
    const m = s.match(/^(\d+)\s+([\d.]+)\s+(\S+)(?:\s+(.*))?$/);
    if (!m) continue;
    const pid = parseInt(m[1], 10);
    const cpu = parseFloat(m[2]);
    const comm = m[3].replace(/^.*[\\/]/, "");
    const command = (m[4] != null && m[4].trim() ? m[4] : m[3]).trim();
    out.push({
      pid: Number.isFinite(pid) ? pid : null,
      cpuPercent: Number.isFinite(cpu) ? cpu : 0,
      comm: comm || null,
      command: command || null,
    });
  }
  return out;
}

/** NUL-separated /proc/<pid>/cmdline → space-joined string (or null). Internal. */
function decodeCmdline(raw) {
  if (raw == null) return null;
  const s = Buffer.isBuffer(raw) ? raw.toString("utf8") : String(raw);
  const cmd = s.replace(/\0+$/g, "").split("\0").filter((x) => x.length > 0).join(" ").trim();
  if (!cmd) return null;
  return cmd.length > MAX_FIELD_LEN ? cmd.slice(0, MAX_FIELD_LEN) : cmd;
}

// ── Factory ───────────────────────────────────────────────────────────────────
/**
 * @param {{
 *   platform?: string,
 *   pollSecs?: number,
 *   log?: (msg: string) => void,
 *   emit?: (event: object) => void,
 *   exec?: (cmd: string, timeoutMs: number) => string,
 *   readFileSync?: (p: string, opts?: any) => string|Buffer,
 *   readdirSync?: (p: string) => string[],
 *   existsSync?: (p: string) => boolean,
 *   now?: () => number,
 *   signatures?: string[],
 *   cpuThreshold?: number,
 *   sustainedSamples?: number,
 *   maxEventsPerSec?: number,
 *   maxRecords?: number,
 * }} options
 */
function createCryptoMine(options = {}) {
  const platform = options.platform || process.platform;
  const pollSecs = options.pollSecs > 0 ? options.pollSecs : DEFAULT_POLL_SECS;
  const cpuThreshold = Number.isFinite(options.cpuThreshold) && options.cpuThreshold > 0
    ? options.cpuThreshold : DEFAULT_CPU_THRESHOLD;
  const sustainedSamples = Number.isFinite(options.sustainedSamples) && options.sustainedSamples >= 1
    ? Math.floor(options.sustainedSamples) : DEFAULT_SUSTAINED_SAMPLES;
  const maxEventsPerSec = options.maxEventsPerSec > 0 ? options.maxEventsPerSec : DEFAULT_MAX_EVENTS_PER_SEC;
  const maxRecords = options.maxRecords > 0 ? options.maxRecords : DEFAULT_MAX_RECORDS;
  const execTimeoutMs = options.execTimeoutMs > 0 ? options.execTimeoutMs : DEFAULT_EXEC_TIMEOUT_MS;
  const now = typeof options.now === "function" ? options.now : () => Date.now();
  const log = options.log || ((m) => console.warn("[cryptominer] " + m));
  const emitRaw = typeof options.emit === "function" ? options.emit : () => {};
  // Config-supplied signatures, merged with the built-ins inside matchMinerSignature.
  const configSignatures = Array.isArray(options.signatures)
    ? options.signatures.filter((s) => typeof s === "string" && s.trim()) : [];

  const deps = {
    exec: options.exec || ((cmd, timeoutMs) => {
      try {
        return execSync(cmd, {
          encoding: "utf8",
          timeout: timeoutMs,
          maxBuffer: 16 * 1024 * 1024,
          stdio: ["ignore", "pipe", "ignore"],
        });
      } catch (e) {
        return (e && typeof e.stdout === "string") ? e.stdout : "";
      }
    }),
    readFileSync: options.readFileSync || ((p, opts) => fs.readFileSync(p, opts)),
    readdirSync: options.readdirSync || ((p) => fs.readdirSync(p)),
    existsSync: options.existsSync || ((p) => fs.existsSync(p)),
  };

  // ── State ──
  let source = null;
  let started = false;
  let seeded = false;                 // has the first (silent) CPU-snapshot happened?
  let prevTs = now();                 // timestamp of the previous snapshot
  const prevTicks = new Map();        // pid -> utime+stime ticks (Linux %CPU delta)
  const streaks = new Map();          // pid -> consecutive high-CPU poll count
  const alerted = new Map();          // pid -> reason currently alerted on (dedupe)

  // Rate-limit state (same shape as the sibling modules).
  let rateWindowStart = now();
  let rateCount = 0;
  let dropped = 0;
  let lastDropSummaryAt = 0;

  const warned = new Set();
  function warnOnce(name, err) {
    if (warned.has(name)) return;
    warned.add(name);
    log(`${name} failed (continuing): ${err && err.message ? err.message : err}`);
  }

  function safeExec(cmd, name) {
    try { return String(deps.exec(cmd, execTimeoutMs) || ""); }
    catch (e) { warnOnce(name, e); return ""; }
  }
  function readText(p) {
    try { return String(deps.readFileSync(p, "utf8")); } catch { return null; }
  }

  // ── Rate limiting ──
  function rateAllows() {
    const t = now();
    if (t - rateWindowStart >= 1000) { rateWindowStart = t; rateCount = 0; }
    if (rateCount >= maxEventsPerSec) return false;
    rateCount++;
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
          message: `cryptominer: rate limit exceeded — dropped ${n} detection${n === 1 ? "" : "s"} (cap ${maxEventsPerSec}/s)`,
          source: "cryptominer",
          level: "warning",
          category: "cryptominer",
          timestamp: new Date(t).toISOString(),
          metadata: { droppedCount: n, capPerSec: maxEventsPerSec },
        });
      } catch (e) { warnOnce("drop-summary", e); }
    }
  }

  // ── Best-effort exe resolution (Linux, sustained candidates only) ───────────
  function resolveExe(pid) {
    const out = safeExec(`readlink /proc/${pid}/exe`, "readlink-exe");
    const line = String(out || "").split("\n")[0].trim();
    return line || null;
  }

  // ── Best-effort exe resolution (Windows, sustained candidates only) ─────────
  // The bulk perf enumeration deliberately skips per-process paths for speed, so
  // resolve the ExecutablePath only for a sustained-high-CPU candidate (rare), a
  // targeted Get-Process by pid. pid is an integer from the perf CSV, so it's safe
  // to interpolate. Best-effort: missing/exited process → null.
  function resolveExeWindows(pid) {
    if (!Number.isInteger(pid)) return null;
    const out = safeExec(`powershell -NoProfile -Command "(Get-Process -Id ${pid} -ErrorAction SilentlyContinue).Path"`, "win-exe-path");
    const line = String(out || "").split("\n")[0].trim();
    return line || null;
  }

  // ── Per-platform enumeration ─────────────────────────────────────────────────
  function enumerateLinux() {
    const out = [];
    let entries;
    try { entries = deps.readdirSync("/proc"); } catch (e) { warnOnce("readdir-proc", e); return out; }
    for (const e of Array.isArray(entries) ? entries : []) {
      if (!/^\d+$/.test(e)) continue;
      const pid = parseInt(e, 10);
      const statText = readText(`/proc/${pid}/stat`);
      if (statText == null) continue;           // pid already gone
      const st = parseProcStat(statText);
      if (!st) continue;
      let cmd = null;
      try { cmd = decodeCmdline(deps.readFileSync(`/proc/${pid}/cmdline`)); } catch { /* best-effort */ }
      const name = st.comm || (cmd ? cmd.split(/\s+/)[0].replace(/^.*[\\/]/, "") : null);
      out.push({ pid, name: clampField(name), cmd, ticks: (st.utime || 0) + (st.stime || 0) });
      if (out.length >= maxRecords) break;
    }
    return out;
  }

  function enumerateWindows() {
    const cmd = 'powershell -NoProfile -Command "Get-CimInstance Win32_PerfFormattedData_PerfProc_Process | Where-Object { $_.Name -ne \'_Total\' -and $_.Name -ne \'Idle\' } | Select-Object Name,IDProcess,PercentProcessorTime | ConvertTo-Csv -NoTypeInformation"';
    const csv = safeExec(cmd, "win-perf");
    const out = [];
    for (const r of parseWinPerfCsv(csv)) {
      if (r.pid == null && !r.name) continue;
      // No cheap per-process cmdline on Windows — signature-match is on Name only.
      out.push({ pid: r.pid, name: r.name, cmd: null, cpuPercent: r.cpuPercent, ticks: 0 });
      if (out.length >= maxRecords) break;
    }
    return out;
  }

  function enumerateMac() {
    const text = safeExec("ps -A -o pid=,pcpu=,comm=,command=", "ps-cpu");
    const out = [];
    for (const r of parsePsCpu(text)) {
      if (r.pid == null) continue;
      out.push({
        pid: r.pid,
        name: clampField(r.comm),
        cmd: r.command,
        cpuPercent: r.cpuPercent,
        ticks: 0,
      });
      if (out.length >= maxRecords) break;
    }
    return out;
  }

  /**
   * Enumerate every visible process into a flat list of { pid, name, cmd, ticks?,
   * cpuPercent? }. Never throws: each collector is wrapped; a failure warns once
   * and yields []. Linux returns raw `ticks` (the caller computes %CPU across the
   * interval); Windows/macOS return `cpuPercent` directly.
   */
  function enumerate() {
    try {
      if (platform === "linux") return enumerateLinux();
      if (platform === "win32") return enumerateWindows();
      if (platform === "darwin") return enumerateMac();
      return [];
    } catch (e) {
      warnOnce("enumerate", e);
      return [];
    }
  }

  // ── Event emit ──────────────────────────────────────────────────────────────
  function emitDetection(proc, verdict) {
    if (!rateAllows()) { dropped++; maybeEmitDropSummary(); return; }
    const cpuPercent = Number.isFinite(proc.cpuPercent) ? Math.round(proc.cpuPercent * 10) / 10 : null;
    const streak = Number.isFinite(proc.streak) ? proc.streak : null;
    const metadata = {
      pid: proc.pid,
      name: proc.name || null,
      cmd: proc.cmd || null,
      exe: proc.exe || null,
      cpuPercent,
      sustainedSamples: streak,
      reason: verdict.reason,
      mitre: { techniqueId: TECHNIQUE_ID, techniqueName: TECHNIQUE_NAME },
    };
    if (verdict.matchedSignature) metadata.matchedSignature = verdict.matchedSignature;
    const label = proc.name || `pid ${proc.pid}`;
    const how = verdict.reason === "signature"
      ? `matches miner signature '${verdict.matchedSignature}'`
      : `sustained >=${cpuThreshold}% CPU from a suspicious exe path (${proc.exe || "?"})`;
    try {
      emitRaw({
        message: `Possible cryptomining / resource hijacking [${TECHNIQUE_ID} ${TECHNIQUE_NAME}]: ${label} — ${how}`,
        source: "cryptominer",
        level: "warning",
        category: "cryptominer",
        timestamp: new Date(now()).toISOString(),
        metadata,
      });
    } catch (e) { warnOnce("emit", e); }
  }

  // Drop state for pids that no longer exist so a reused pid re-arms cleanly.
  function pruneState(curPids) {
    for (const pid of prevTicks.keys()) if (!curPids.has(pid)) prevTicks.delete(pid);
    for (const pid of streaks.keys()) if (!curPids.has(pid)) streaks.delete(pid);
    for (const pid of alerted.keys()) if (!curPids.has(pid)) alerted.delete(pid);
  }

  // ── Lifecycle ─────────────────────────────────────────────────────────────
  /** Arm the module. Cryptomining monitoring is always poll-driven; returns
   *  "cryptomine-poll". Reports the chosen source per platform. */
  function start() {
    started = true;
    source = "cryptomine-poll";
    if (platform === "linux") {
      log("source: /proc/<pid> stat+cmdline (%CPU delta, CLK_TCK assumed 100)");
    } else if (platform === "win32") {
      log("source: Win32_PerfFormattedData_PerfProc_Process (Name match only)");
    } else if (platform === "darwin") {
      log("source: ps -A -o pid=,pcpu=,comm=,command=");
    } else {
      log(`cryptominer sourcing unavailable on platform '${platform}' — emitting nothing`);
    }
    log(`thresholds: >=${cpuThreshold}% CPU for >=${sustainedSamples} consecutive polls (suspicious path); signature match is CPU-independent`);
    return source;
  }

  /**
   * One enumerate → %CPU → streak → classify cycle. The FIRST call SEEDS the
   * per-pid CPU snapshot SILENTLY (emits nothing — a %CPU delta needs a previous
   * sample); later calls compute %CPU, maintain the high-CPU streak, and emit
   * (de-duped) on a signature match or a sustained-high-CPU-from-a-suspicious-path.
   * Never throws out.
   */
  function poll() {
    try {
      const curTs = now();
      let records;
      try { records = enumerate(); } catch (e) { warnOnce("enumerate", e); return; }
      if (!Array.isArray(records)) records = [];

      const procs = [];
      const curPids = new Set();
      for (const r of records) {
        if (!r || r.pid == null) continue;
        curPids.add(r.pid);
        let cpuPercent;
        if (platform === "linux") {
          const prev = prevTicks.get(r.pid);
          cpuPercent = (prev !== undefined && curTs > prevTs)
            ? computeCpuPercent(prev, r.ticks, (curTs - prevTs) / 1000, CLK_TCK)
            : 0; // new pid or no elapsed interval — seed this sample, score 0
          prevTicks.set(r.pid, r.ticks);
        } else {
          cpuPercent = Number.isFinite(r.cpuPercent) ? r.cpuPercent : 0;
        }
        procs.push({ pid: r.pid, name: r.name, cmd: r.cmd, cpuPercent });
      }
      prevTs = curTs;

      // First poll: seed silently (we need a previous sample for a %CPU delta).
      if (!seeded) {
        seeded = true;
        log(`baseline established: ${procs.length} process${procs.length === 1 ? "" : "es"} snapshotted`);
        pruneState(curPids);
        return;
      }

      for (const proc of procs) {
        // Maintain the consecutive high-CPU streak for every process.
        const prevStreak = streaks.get(proc.pid) || 0;
        const streak = proc.cpuPercent >= cpuThreshold ? prevStreak + 1 : 0;
        streaks.set(proc.pid, streak);
        proc.streak = streak;

        // Resolve the exe path ONLY for sustained-high-CPU candidates — signature
        // detection never needs it, so a busy host is not hammered. Per platform:
        // Linux reads the /proc/<pid>/exe symlink; macOS reuses the `ps command=`
        // path already in hand (no extra exec); Windows does a targeted
        // Get-Process lookup. Previously this ran only on Linux, so the
        // suspicious-path rule (#2) was dead on macOS and Windows.
        proc.exe = null;
        if (streak >= sustainedSamples && proc.cpuPercent >= cpuThreshold) {
          if (platform === "linux") proc.exe = resolveExe(proc.pid);
          else if (platform === "darwin") proc.exe = firstAbsPath(proc.cmd);
          else if (platform === "win32") proc.exe = resolveExeWindows(proc.pid);
        }

        const verdict = classifyProcess(proc, { signatures: configSignatures, cpuThreshold, sustainedSamples });
        if (verdict) {
          // Dedupe: emit once per pid per detection; re-arm handled below.
          if (alerted.get(proc.pid) !== verdict.reason) {
            alerted.set(proc.pid, verdict.reason);
            emitDetection(proc, verdict);
          }
        } else if (alerted.has(proc.pid)) {
          // Dropped out of the detected state — re-arm for a future return.
          alerted.delete(proc.pid);
        }
      }

      pruneState(curPids);
      maybeEmitDropSummary();
    } catch (e) {
      warnOnce("poll", e);
    }
  }

  /** Cryptomining monitoring is always agent-driven on a managed interval. */
  function isPollDriven() { return true; }

  /** Stop the module. No timers/rules are owned, so this only clears state. */
  function stop() {
    started = false;
    seeded = false;
    prevTicks.clear();
    streaks.clear();
    alerted.clear();
  }

  return {
    start,
    stop,
    poll,
    isPollDriven,
    getSource: () => source,
    isStarted: () => started,
    isSeeded: () => seeded,
    pollSecs: () => pollSecs,
    cpuThreshold: () => cpuThreshold,
    sustainedSamples: () => sustainedSamples,
    trackedPids: () => prevTicks.size,
    alertedPids: () => alerted.size,
    // Test / introspection hooks
    enumerate,
  };
}

module.exports = {
  createCryptoMine,
  TECHNIQUE_ID,
  TECHNIQUE_NAME,
  DEFAULT_CPU_THRESHOLD,
  DEFAULT_SUSTAINED_SAMPLES,
  DEFAULT_MAX_EVENTS_PER_SEC,
  CLK_TCK,
  MINER_NAME_SIGNATURES,
  MINER_FLAG_SIGNATURES,
  POOL_MARKERS,
  // Pure helpers exported for unit tests
  parseProcStat,
  parseWinPerfCsv,
  parsePsCpu,
  matchMinerSignature,
  isSuspiciousExePath,
  firstAbsPath,
  classifyProcess,
  computeCpuPercent,
  parseCsvLine,
};
