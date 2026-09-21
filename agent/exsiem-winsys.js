/**
 * Windows system facts without wmic.
 *
 * wmic has been deprecated since Windows 10 21H1 and is absent from Windows 11
 * 24H2 and Windows Server 2025 (a Feature on Demand, off by default). The agent
 * core read three facts from it — CPU load, disk usage and the process list —
 * and when the command was missing each caller caught the error and answered
 * 0%, 0% and "no processes", with nothing logged. On a current Windows build
 * that meant the process monitor and the SCA `p:` rules saw an empty host, a
 * live `processes` query returned no rows, and the heartbeat carried metrics
 * that were simply wrong. The Windows lane runs on such a build, which is
 * where this surfaced.
 *
 * ORDER. PowerShell's Get-CimInstance first: it ships on every supported
 * Windows, works under Constrained Language Mode, and the execution policy
 * does not apply to -EncodedCommand. wmic second, for an older build where
 * PowerShell is blocked by an application-control policy. Then the fact is
 * reported as unknown (0 / an empty list — the values the callers always
 * carried) and ONE warning per fact per boot names both failures, so an
 * operator reading the agent's stderr knows the metric is not a measurement.
 *
 * SHAPE. Every script goes out through -EncodedCommand, so no quoting rule of
 * cmd.exe or of PowerShell can rewrite it, and it prints one record per line,
 * tab-separated, with the pid or the drive letter first: a command line that
 * carries commas or quotes needs no CSV parser, and one that carries a tab or
 * a newline has them replaced before it is printed. CPU needs no process at
 * all: os.cpus() carries the per-CPU tick counters on Windows too, so the load
 * is the busy fraction between two calls, the way the Linux path reads
 * /proc/stat twice.
 *
 * The parsers are pure and exported; createWinSys takes an injectable exec so
 * the fallback order is a unit test, and the Windows lane runs the real thing.
 *
 * #StumpIndustriesLLC;)
 */
"use strict";

const os = require("os");
const path = require("path");
const { execFileSync } = require("child_process");

// ── The scripts ──────────────────────────────────────────────────────────────
// [Console]::OutputEncoding is set first: a redirected Windows PowerShell
// prints in the OEM code page by default, which would mangle a non-ASCII path
// in a command line before Node ever saw it.

const PS_PROCESSES = [
  "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8",
  "$ErrorActionPreference = 'SilentlyContinue'",
  "Get-CimInstance -ClassName Win32_Process | ForEach-Object {",
  "  $c = $_.CommandLine",
  "  if (-not $c) { $c = $_.ExecutablePath }",
  "  if (-not $c) { $c = $_.Name }",
  "  [string]$_.ProcessId + \"`t\" + ([string]$c -replace '[\\r\\n\\t]', ' ')",
  "}",
].join("\n");

// DriveType=3 is a local fixed disk: the spool lives on one of those, and a
// mapped network drive or an empty optical drive says nothing about it.
const PS_DISKS = [
  "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8",
  "$ErrorActionPreference = 'SilentlyContinue'",
  "Get-CimInstance -ClassName Win32_LogicalDisk -Filter 'DriveType=3' | ForEach-Object {",
  "  [string]$_.DeviceID + \"`t\" + [string]$_.FreeSpace + \"`t\" + [string]$_.Size",
  "}",
].join("\n");

const WMIC_PROCESSES_ARGS = ["process", "get", "processid,commandline", "/format:csv"];
const WMIC_DISKS_ARGS = ["logicaldisk", "get", "size,freespace,caption", "/format:csv"];

function encodePowerShell(script) {
  return Buffer.from(script, "utf16le").toString("base64");
}

function powerShellArgs(script) {
  return ["-NoProfile", "-NonInteractive", "-EncodedCommand", encodePowerShell(script)];
}

function powerShellPath() {
  const root = process.env.SystemRoot;
  return root ? path.join(root, "System32", "WindowsPowerShell", "v1.0", "powershell.exe") : "powershell.exe";
}

// ── Parsers (pure) ───────────────────────────────────────────────────────────
// Each returns null when the text carries no record at all, which is what
// sends the caller to the next source: a Windows host always has processes
// and a fixed disk, so "nothing" is a failed source, not a measurement.

function lines(text) {
  return String(text || "").split(/\r*\n/).map((l) => l.replace(/\r+$/, "")).filter((l) => l.trim() !== "");
}

/** `<pid>\t<command line>` per line → [{ pid, cmd }], or null when empty. */
function parseProcessLines(text) {
  const out = [];
  for (const line of lines(text)) {
    const m = /^(\d+)\t(.*)$/.exec(line);
    if (!m) continue;
    const pid = parseInt(m[1], 10);
    if (pid > 0) out.push({ pid, cmd: m[2].trim() });
  }
  return out.length ? out : null;
}

/** `<drive>\t<free>\t<size>` per line → { free, size } totals, or null. */
function parseDiskLines(text) {
  let size = 0, free = 0, rows = 0;
  for (const line of lines(text)) {
    const parts = line.split("\t");
    if (parts.length < 3) continue;
    const f = Number(parts[1]), s = Number(parts[2]);
    if (!Number.isFinite(f) || !Number.isFinite(s) || s <= 0) continue;
    free += f; size += s; rows++;
  }
  return rows ? { free, size } : null;
}

/**
 * `wmic process get processid,commandline /format:csv`: a Node column first,
 * then the properties ALPHABETICALLY (CommandLine, ProcessId), so the pid is
 * the last field and the command line is everything between, commas included.
 */
function parseWmicProcessCsv(text) {
  const out = [];
  for (const line of lines(text).slice(1)) {
    const parts = line.split(",");
    if (parts.length < 3) continue;
    const pid = parseInt(parts[parts.length - 1], 10);
    if (pid > 0) out.push({ pid, cmd: parts.slice(1, -1).join(",").trim() });
  }
  return out.length ? out : null;
}

/**
 * `wmic logicaldisk get size,freespace,caption /format:csv`: alphabetical
 * again (Node, Caption, FreeSpace, Size). The columns are located by the header
 * row's names — reading FreeSpace from the Caption column once made every
 * Windows agent report a full disk.
 */
function parseWmicDiskCsv(text) {
  let freeIdx = 2, sizeIdx = 3, size = 0, free = 0, rows = 0;
  for (const line of lines(text)) {
    if (!line.includes(",")) continue;
    const parts = line.split(",").map((s) => s.trim());
    const fi = parts.indexOf("FreeSpace"), si = parts.indexOf("Size");
    if (fi >= 0 && si >= 0) { freeIdx = fi; sizeIdx = si; continue; }
    if (parts.length <= Math.max(freeIdx, sizeIdx)) continue;
    const f = parseInt(parts[freeIdx], 10), s = parseInt(parts[sizeIdx], 10);
    if (!Number.isFinite(f) || !Number.isFinite(s) || s <= 0) continue;
    free += f; size += s; rows++;
  }
  return rows ? { free, size } : null;
}

function percentUsed(totals) {
  if (!totals || !(totals.size > 0)) return 0;
  return Math.max(0, Math.min(100, Math.round(((totals.size - totals.free) / totals.size) * 100)));
}

// ── CPU from os.cpus() ───────────────────────────────────────────────────────

/** Sum the tick counters over every CPU: { idle, total }. */
function cpuSample(cpus) {
  let idle = 0, total = 0;
  for (const c of cpus || []) {
    const t = c && c.times ? c.times : {};
    for (const k of ["user", "nice", "sys", "idle", "irq"]) total += Number(t[k]) || 0;
    idle += Number(t.idle) || 0;
  }
  return { idle, total };
}

/** Busy percentage between two samples; 0 when no time has passed. */
function cpuPercentBetween(prev, cur) {
  if (!prev || !cur) return 0;
  const total = cur.total - prev.total, idle = cur.idle - prev.idle;
  if (!(total > 0)) return 0;
  return Math.max(0, Math.min(100, Math.round(100 * (1 - idle / total))));
}

// ── The facts, with the fallback order ───────────────────────────────────────

function defaultExec(file, args, timeoutMs) {
  return execFileSync(file, args, {
    encoding: "utf8", timeout: timeoutMs, windowsHide: true,
    stdio: ["ignore", "pipe", "ignore"], maxBuffer: 16 * 1024 * 1024,
  });
}

function describe(e) {
  if (!e) return "failed";
  if (e.code === "ETIMEDOUT") return "timed out";
  if (e.code === "ENOENT") return "not found";
  if (typeof e.status === "number") return `exit ${e.status}`;
  return e.code || e.message || String(e);
}

/**
 * deps.exec(file, args, timeoutMs) → stdout (throws on failure)
 * deps.cpus() → os.cpus()          deps.warn(message)
 * deps.timeoutMs (15 s)            deps.diskCacheMs (5 min)
 */
function createWinSys(deps) {
  deps = deps || {};
  const exec = deps.exec || defaultExec;
  const cpus = deps.cpus || (() => os.cpus());
  const warn = deps.warn || ((m) => console.error(`[winsys] ${m}`));
  const now = deps.now || Date.now;
  const timeoutMs = deps.timeoutMs || 15_000;
  const diskCacheMs = deps.diskCacheMs === undefined ? 5 * 60_000 : deps.diskCacheMs;
  const warned = new Set();
  let cpuPrev = null;
  let diskCache = null;

  function fact(name, script, wmicArgs, parsePs, parseWmic) {
    let why;
    try {
      const parsed = parsePs(exec(powerShellPath(), powerShellArgs(script), timeoutMs));
      if (parsed !== null) return parsed;
      why = "PowerShell printed no record";
    } catch (e) {
      why = `PowerShell ${describe(e)}`;
    }
    try {
      const parsed = parseWmic(exec("wmic", wmicArgs, timeoutMs));
      if (parsed !== null) return parsed;
      why += "; wmic printed no record";
    } catch (e) {
      why += `; wmic ${describe(e)}`;
    }
    if (!warned.has(name)) {
      warned.add(name);
      warn(`${name}: neither Get-CimInstance nor wmic answered (${why}); reported as unknown until one does`);
    }
    return null;
  }

  return {
    /** [{ pid, cmd }] — an empty list when no source answered. */
    listProcesses() {
      return fact("processes", PS_PROCESSES, WMIC_PROCESSES_ARGS, parseProcessLines, parseWmicProcessCsv) || [];
    },
    /** Used percentage over the fixed disks — 0 when no source answered. */
    diskPercent() {
      const t = now();
      if (diskCache && t - diskCache.at < diskCacheMs) return diskCache.value;
      const totals = fact("disks", PS_DISKS, WMIC_DISKS_ARGS, parseDiskLines, parseWmicDiskCsv);
      const value = percentUsed(totals);
      if (totals) diskCache = { at: t, value };
      return value;
    },
    /** Busy percentage since the previous call; 0 on the first. */
    cpuPercent() {
      const cur = cpuSample(cpus());
      const value = cpuPercentBetween(cpuPrev, cur);
      cpuPrev = cur;
      return value;
    },
  };
}

module.exports = {
  createWinSys,
  // Pure, exported for the gate.
  PS_PROCESSES, PS_DISKS, WMIC_PROCESSES_ARGS, WMIC_DISKS_ARGS,
  encodePowerShell, powerShellArgs, powerShellPath,
  parseProcessLines, parseDiskLines, parseWmicProcessCsv, parseWmicDiskCsv,
  percentUsed, cpuSample, cpuPercentBetween,
};
