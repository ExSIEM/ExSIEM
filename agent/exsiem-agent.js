#!/usr/bin/env node
/**
 * ExSIEM Endpoint Agent v1.1.0
 *
 * Lightweight Node.js agent for Windows, Linux, and macOS.
 * Collects system metrics, watches log files, forwards syslog,
 * monitors processes, tracks file integrity (FIM), and ships
 * everything to ExSIEM.
 *
 * Requirements: Node.js 18+
 * Usage: node exsiem-agent.js
 */

"use strict";

const os = require("os");
const fs = require("fs");
const path = require("path");
const http = require("http");
const https = require("https");
const crypto = require("crypto");
const { execSync, exec } = require("child_process");
const dgram = require("dgram");
const readline = require("readline");

// ── Version ───────────────────────────────────────────────────────────────────
const AGENT_VERSION = "1.1.0";
const PLATFORM = process.platform; // "linux" | "win32" | "darwin"

// ── Config ────────────────────────────────────────────────────────────────────
function loadConfig() {
  let fileConfig = {};
  const configPath = path.join(process.cwd(), "agent-config.json");
  if (fs.existsSync(configPath)) {
    try {
      fileConfig = JSON.parse(fs.readFileSync(configPath, "utf8"));
    } catch (e) {
      console.warn("[config] Failed to parse agent-config.json:", e.message);
    }
  }

  const get = (envKey, fileKey, defaultVal) => {
    if (process.env[envKey] !== undefined) return process.env[envKey];
    if (fileConfig[fileKey] !== undefined) return fileConfig[fileKey];
    return defaultVal;
  };

  const exsiemUrl = get("EXSIEM_URL", "url", null);
  if (!exsiemUrl) {
    console.error("[config] EXSIEM_URL is required. Set it via env or agent-config.json.");
    process.exit(1);
  }

  const apiKey = get("EXSIEM_API_KEY", "apiKey", null);
  if (!apiKey) {
    console.error("[config] EXSIEM_API_KEY is required. Set it via env or agent-config.json.");
    process.exit(1);
  }

  let logSources = [];
  const logSourcesRaw = get("LOG_SOURCES", "logSources", null);
  if (logSourcesRaw) {
    try {
      logSources = typeof logSourcesRaw === "string" ? JSON.parse(logSourcesRaw) : logSourcesRaw;
    } catch (e) {
      console.warn("[config] Failed to parse LOG_SOURCES:", e.message);
    }
  }

  let fimPaths = null;
  const fimPathsRaw = get("FIM_PATHS", "fimPaths", null);
  if (fimPathsRaw) {
    try {
      fimPaths = typeof fimPathsRaw === "string" ? JSON.parse(fimPathsRaw) : fimPathsRaw;
    } catch (e) {
      console.warn("[config] Failed to parse FIM_PATHS:", e.message);
    }
  }
  if (!Array.isArray(fimPaths)) fimPaths = DEFAULT_FIM_PATHS[PLATFORM] || [];

  return {
    url: exsiemUrl.replace(/\/$/, ""),
    apiKey,
    tenantId: get("EXSIEM_TENANT_ID", "tenantId", null),
    intervalSecs: parseInt(get("AGENT_INTERVAL", "intervalSecs", "30"), 10),
    hostname: get("AGENT_HOSTNAME", "hostname", os.hostname()),
    logSources: Array.isArray(logSources) ? logSources : [],
    syslogPort: parseInt(get("SYSLOG_PORT", "syslogPort", "514"), 10),
    enableSyslog: get("ENABLE_SYSLOG", "enableSyslog", "false") === "true",
    enableProcessMonitor: get("ENABLE_PROCESS_MONITOR", "enableProcessMonitor", "true") !== "false",
    fimPaths,
    fimIntervalSecs: parseInt(get("FIM_INTERVAL_SECS", "fimIntervalSecs", "300"), 10),
    enableFim: get("ENABLE_FIM", "enableFim", "true") !== "false",
  };
}

// Default watch list of high-value config/auth files per platform — mirrors
// the kind of paths host-based FIM tools commonly track (e.g. Wazuh's
// syscheck defaults); only paths that exist on the host are ever baselined.
const DEFAULT_FIM_PATHS = {
  linux: [
    "/etc/passwd", "/etc/shadow", "/etc/sudoers", "/etc/group",
    "/etc/hosts", "/etc/crontab", "/etc/ssh/sshd_config",
  ],
  darwin: [
    "/etc/passwd", "/etc/sudoers", "/etc/hosts", "/etc/ssh/sshd_config",
  ],
  win32: [
    "C:\\Windows\\System32\\drivers\\etc\\hosts",
  ],
};

const config = loadConfig();

// ── HTTP helpers ──────────────────────────────────────────────────────────────
const MAX_RETRY = 3;
const RETRY_BASE_MS = 1000;

function pickModule(url) {
  return url.startsWith("https://") ? https : http;
}

function doRequest(url, method, body, timeoutMs = 10000) {
  return new Promise((resolve, reject) => {
    const parsed = new URL(url);
    const data = JSON.stringify(body);
    const options = {
      hostname: parsed.hostname,
      port: parsed.port || (parsed.protocol === "https:" ? 443 : 80),
      path: parsed.pathname + parsed.search,
      method,
      headers: {
        "Content-Type": "application/json",
        "Content-Length": Buffer.byteLength(data),
        "X-Api-Key": config.apiKey,
        "X-Agent-Version": AGENT_VERSION,
        "X-Agent-Hostname": config.hostname,
        ...(config.tenantId ? { "X-Tenant-Id": config.tenantId } : {}),
      },
      timeout: timeoutMs,
      rejectUnauthorized: false, // Allow self-signed certs in enterprise environments
    };

    const mod = pickModule(url);
    const req = mod.request(options, (res) => {
      let responseData = "";
      res.on("data", (chunk) => (responseData += chunk));
      res.on("end", () => {
        if (res.statusCode >= 200 && res.statusCode < 300) {
          resolve({ status: res.statusCode, body: responseData });
        } else {
          reject(new Error(`HTTP ${res.statusCode}: ${responseData.slice(0, 200)}`));
        }
      });
    });

    req.on("timeout", () => {
      req.destroy();
      reject(new Error("Request timeout"));
    });
    req.on("error", reject);
    req.write(data);
    req.end();
  });
}

async function sendWithRetry(url, method, body, attempt = 1) {
  try {
    return await doRequest(url, method, body);
  } catch (err) {
    if (attempt >= MAX_RETRY) throw err;
    const delay = RETRY_BASE_MS * Math.pow(2, attempt - 1);
    await sleep(delay);
    return sendWithRetry(url, method, body, attempt + 1);
  }
}

function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

// ── Log queue ─────────────────────────────────────────────────────────────────
let logQueue = [];
const BATCH_SIZE = 100;

function enqueue(logEntry) {
  logQueue.push({
    message: logEntry.message || "",
    source: logEntry.source || "exsiem-agent",
    level: logEntry.level || "info",
    category: logEntry.category || "endpoint",
    hostname: config.hostname,
    metadata: logEntry.metadata || {},
    timestamp: new Date().toISOString(),
  });
}

async function flushQueue() {
  if (logQueue.length === 0) return;

  const batch = logQueue.splice(0, BATCH_SIZE);
  try {
    await sendWithRetry(
      `${config.url}/api/logs/ingest/batch`,
      "POST",
      { logs: batch },
    );
    stats.totalSent += batch.length;
  } catch (err) {
    // Put failed entries back if queue isn't too full
    if (logQueue.length < 5000) {
      logQueue = batch.concat(logQueue);
    } else {
      stats.totalDropped += batch.length;
    }
    stats.lastError = err.message;
  }
}

// ── Stats ─────────────────────────────────────────────────────────────────────
const stats = {
  startedAt: new Date(),
  totalSent: 0,
  totalDropped: 0,
  lastError: null,
  cycleCount: 0,
};

// ── System metrics ────────────────────────────────────────────────────────────
function getCpuPercent() {
  try {
    if (PLATFORM === "win32") {
      const out = execSync(
        "wmic cpu get loadpercentage /value",
        { encoding: "utf8", timeout: 3000 },
      );
      const m = out.match(/LoadPercentage=(\d+)/);
      return m ? parseInt(m[1], 10) : 0;
    } else if (PLATFORM === "linux") {
      // Read /proc/stat twice with 500ms gap for accurate CPU %
      const read = () => {
        const stat = fs.readFileSync("/proc/stat", "utf8").split("\n")[0].split(/\s+/).slice(1).map(Number);
        const idle = stat[3] + stat[4];
        const total = stat.reduce((a, b) => a + b, 0);
        return { idle, total };
      };
      const a = read();
      // Use cached value if available (non-blocking)
      if (cpuCacheA) {
        const diff = { total: a.total - cpuCacheA.total, idle: a.idle - cpuCacheA.idle };
        cpuCacheA = a;
        return diff.total === 0 ? 0 : Math.round(100 * (1 - diff.idle / diff.total));
      }
      cpuCacheA = a;
      return 0;
    } else {
      // macOS: use vm_stat approximation
      try {
        const out = execSync("ps -A -o %cpu | awk '{s+=$1} END {print s}'", { encoding: "utf8", timeout: 3000 });
        return Math.min(100, Math.round(parseFloat(out.trim())));
      } catch {
        return 0;
      }
    }
  } catch {
    return 0;
  }
}
let cpuCacheA = null;

function getRamPercent() {
  const total = os.totalmem();
  const free = os.freemem();
  return Math.round(((total - free) / total) * 100);
}

function getDiskPercent() {
  try {
    if (PLATFORM === "win32") {
      const out = execSync(
        "wmic logicaldisk get size,freespace,caption /format:csv",
        { encoding: "utf8", timeout: 3000 },
      );
      const lines = out.trim().split("\n").filter((l) => l.includes(","));
      let totalSize = 0, totalFree = 0;
      for (const line of lines) {
        const parts = line.split(",");
        if (parts.length >= 4) {
          totalFree += parseInt(parts[1], 10) || 0;
          totalSize += parseInt(parts[3], 10) || 0;
        }
      }
      return totalSize > 0 ? Math.round(((totalSize - totalFree) / totalSize) * 100) : 0;
    } else {
      const out = execSync("df / --output=pcent 2>/dev/null || df / | tail -1", {
        encoding: "utf8",
        timeout: 3000,
      });
      const m = out.match(/(\d+)%/);
      return m ? parseInt(m[1], 10) : 0;
    }
  } catch {
    return 0;
  }
}

function getProcessCount() {
  try {
    if (PLATFORM === "win32") {
      const out = execSync("tasklist /NH", { encoding: "utf8", timeout: 3000 });
      return out.trim().split("\n").length;
    } else {
      const out = execSync("ps -e --no-headers 2>/dev/null | wc -l", {
        encoding: "utf8",
        timeout: 3000,
      });
      return parseInt(out.trim(), 10) || 0;
    }
  } catch {
    return 0;
  }
}

async function collectMetrics() {
  try {
    const metrics = {
      cpu_percent: getCpuPercent(),
      ram_percent: getRamPercent(),
      disk_percent: getDiskPercent(),
      process_count: getProcessCount(),
      uptime_seconds: Math.round(os.uptime()),
      load_average: PLATFORM !== "win32" ? os.loadavg() : [0, 0, 0],
      total_ram_mb: Math.round(os.totalmem() / 1024 / 1024),
      free_ram_mb: Math.round(os.freemem() / 1024 / 1024),
    };

    enqueue({
      message: `System metrics: CPU ${metrics.cpu_percent}%, RAM ${metrics.ram_percent}%, Disk ${metrics.disk_percent}%`,
      source: "system-metrics",
      level: metrics.cpu_percent > 90 || metrics.ram_percent > 90 ? "warn" : "info",
      category: "performance",
      metadata: metrics,
    });
  } catch (err) {
    console.warn("[metrics] Error collecting metrics:", err.message);
  }
}

// ── Auth log watching ─────────────────────────────────────────────────────────
const fileWatchers = new Map(); // path -> { fd, position, stat }

function watchAuthLogs() {
  const authLogPaths = [];

  if (PLATFORM === "linux") {
    authLogPaths.push("/var/log/auth.log", "/var/log/secure");
  } else if (PLATFORM === "darwin") {
    authLogPaths.push("/var/log/system.log");
  } else if (PLATFORM === "win32") {
    // Windows: use wmic to get security events
    startWindowsEventWatcher();
    return;
  }

  for (const logPath of authLogPaths) {
    if (fs.existsSync(logPath)) {
      startFileTail(logPath, "auth", "security");
    }
  }
}

let winEventInterval = null;
let lastWinEventTime = null;

function startWindowsEventWatcher() {
  if (winEventInterval) return;

  async function pollWindowsEvents() {
    try {
      const timeFilter = lastWinEventTime
        ? `and TimeCreated[@SystemTime >= '${lastWinEventTime}']`
        : "";
      const cmd = `wevtutil qe Security "/q:*[System[(EventID=4624 or EventID=4625 or EventID=4634) ${timeFilter}]]" /f:text /rd:true /c:20 2>nul`;
      exec(cmd, { encoding: "utf8", timeout: 8000 }, (err, stdout) => {
        if (err || !stdout) return;
        lastWinEventTime = new Date().toISOString();
        const lines = stdout.split("\n").filter((l) => l.trim());
        let current = [];
        for (const line of lines) {
          if (line.startsWith("Event[")) {
            if (current.length > 0) {
              processWindowsEvent(current.join("\n"));
              current = [];
            }
          }
          current.push(line);
        }
        if (current.length > 0) processWindowsEvent(current.join("\n"));
      });
    } catch (err) {
      // Non-fatal — Windows may not have wevtutil
    }
  }

  winEventInterval = setInterval(pollWindowsEvents, 30_000);
  pollWindowsEvents();
}

function processWindowsEvent(eventText) {
  const isFailure = eventText.includes("4625");
  const isLogon = eventText.includes("4624");
  const userMatch = eventText.match(/Account Name:\s*(\S+)/);
  const username = userMatch ? userMatch[1] : "unknown";

  enqueue({
    message: isFailure
      ? `Windows: Failed login attempt for ${username}`
      : `Windows: ${isLogon ? "Successful" : ""} logon for ${username}`,
    source: "windows-security",
    level: isFailure ? "warn" : "info",
    category: "authentication",
    metadata: { raw: eventText.slice(0, 500) },
  });
}

// ── File tail (log rotation-aware) ───────────────────────────────────────────
function startFileTail(filePath, source, category) {
  if (fileWatchers.has(filePath)) return;

  let position = 0;
  let inode = null;

  try {
    const stat = fs.statSync(filePath);
    position = stat.size; // start from end
    inode = stat.ino;
  } catch {
    return;
  }

  console.log(`[tail] Watching: ${filePath}`);

  const interval = setInterval(() => {
    try {
      const stat = fs.statSync(filePath);

      // Detect log rotation: inode changed or file shrank
      if (stat.ino !== inode || stat.size < position) {
        console.log(`[tail] Log rotation detected: ${filePath}`);
        position = 0;
        inode = stat.ino;
      }

      if (stat.size === position) return;

      const fd = fs.openSync(filePath, "r");
      const readSize = stat.size - position;
      const buf = Buffer.alloc(Math.min(readSize, 64 * 1024)); // read up to 64KB at once
      const bytesRead = fs.readSync(fd, buf, 0, buf.length, position);
      fs.closeSync(fd);
      position += bytesRead;

      const text = buf.slice(0, bytesRead).toString("utf8");
      const lines = text.split("\n").filter((l) => l.trim());

      for (const line of lines) {
        const level = detectLogLevel(line);
        enqueue({
          message: line.slice(0, 2048),
          source,
          level,
          category,
          metadata: { file: filePath },
        });
      }
    } catch (err) {
      // File may have been deleted during rotation — retry next cycle
    }
  }, 2000);

  fileWatchers.set(filePath, { interval, get position() { return position; } });
}

function detectLogLevel(line) {
  const l = line.toLowerCase();
  if (l.includes("crit") || l.includes("emerg") || l.includes("alert")) return "error";
  if (l.includes("error") || l.includes("err") || l.includes("fail") || l.includes("denied")) return "error";
  if (l.includes("warn")) return "warn";
  if (l.includes("debug")) return "debug";
  return "info";
}

// ── Syslog UDP listener ───────────────────────────────────────────────────────
let syslogServer = null;

function startSyslogForwarder() {
  if (!config.enableSyslog) return;

  syslogServer = dgram.createSocket("udp4");

  syslogServer.on("error", (err) => {
    console.error("[syslog] UDP server error:", err.message);
    syslogServer.close();
    syslogServer = null;
  });

  syslogServer.on("message", (msg, rinfo) => {
    const raw = msg.toString("utf8");
    enqueue({
      message: parseSyslogMessage(raw),
      source: `syslog:${rinfo.address}`,
      level: detectLogLevel(raw),
      category: "syslog",
      metadata: { raw: raw.slice(0, 1024), remote: rinfo.address, port: rinfo.port },
    });
  });

  syslogServer.bind(config.syslogPort, "127.0.0.1", () => {
    console.log(`[syslog] UDP listener on localhost:${config.syslogPort}`);
  });
}

function parseSyslogMessage(raw) {
  // Strip RFC 3164 / 5424 priority <N>
  return raw.replace(/^<\d+>/, "").trim().slice(0, 2048);
}

// ── Custom log file watching ──────────────────────────────────────────────────
function startCustomLogWatchers() {
  for (const logPath of config.logSources) {
    if (typeof logPath !== "string") continue;
    const resolved = path.isAbsolute(logPath) ? logPath : path.join(process.cwd(), logPath);
    if (fs.existsSync(resolved)) {
      startFileTail(resolved, path.basename(resolved), "custom");
    } else {
      console.warn(`[watch] Custom log path not found: ${resolved}`);
    }
  }
}

// ── Process monitor ───────────────────────────────────────────────────────────
let knownPids = new Set();

const SUSPICIOUS_PATTERNS = [
  /powershell.*-enc(odedcommand)?\s+[a-zA-Z0-9+/]{50,}/i,    // PowerShell encoded command
  /powershell.*-w\s+hidden/i,                                   // Hidden window
  /powershell.*downloadstring/i,                               // Download & exec
  /curl.*\|\s*sh/i,                                            // curl pipe sh
  /wget.*-O\s*-.*\|\s*sh/i,                                    // wget pipe sh
  /bash\s+-i\s+>&\s*\/dev\/tcp/i,                             // Reverse shell
  /nc\s+-e\s+\/bin/i,                                          // Netcat bind shell
  /python.*-c.*import.*socket/i,                               // Python socket exec
  /\/tmp\/[a-zA-Z0-9]{8,}\s/,                                  // Execute from /tmp
  /mshta\s+http/i,                                             // mshta remote exec
  /regsvr32.*\/s.*\/u.*http/i,                                  // Squiblydoo
];

function isProcessSuspicious(cmdline) {
  if (!cmdline) return false;
  return SUSPICIOUS_PATTERNS.some((p) => p.test(cmdline));
}

async function checkProcesses() {
  if (!config.enableProcessMonitor) return;

  try {
    let processList = [];

    if (PLATFORM === "win32") {
      const out = execSync(
        "wmic process get processid,commandline /format:csv 2>nul",
        { encoding: "utf8", timeout: 5000 },
      );
      const lines = out.trim().split("\n").slice(1);
      for (const line of lines) {
        const parts = line.split(",");
        if (parts.length >= 3) {
          const pid = parseInt(parts[parts.length - 1], 10);
          const cmd = parts.slice(1, -1).join(",").trim();
          if (pid) processList.push({ pid, cmd });
        }
      }
    } else {
      const out = execSync("ps -e -o pid=,cmd= --no-headers 2>/dev/null || ps -eo pid,command", {
        encoding: "utf8",
        timeout: 5000,
      });
      const lines = out.trim().split("\n");
      for (const line of lines) {
        const m = line.trim().match(/^(\d+)\s+(.+)$/);
        if (m) processList.push({ pid: parseInt(m[1], 10), cmd: m[2] });
      }
    }

    const currentPids = new Set(processList.map((p) => p.pid));

    // Check new processes
    for (const proc of processList) {
      if (!knownPids.has(proc.pid)) {
        if (isProcessSuspicious(proc.cmd)) {
          enqueue({
            message: `Suspicious process detected: PID ${proc.pid} - ${proc.cmd.slice(0, 200)}`,
            source: "process-monitor",
            level: "error",
            category: "endpoint-security",
            metadata: { pid: proc.pid, command: proc.cmd.slice(0, 500) },
          });
        }
      }
    }

    knownPids = currentPids;
  } catch (err) {
    // Non-fatal — ps may not be available in restricted environments
  }
}

// ── File Integrity Monitoring (FIM) ──────────────────────────────────────────
// Hash-based change tracking for a fixed list of high-value files. The first
// scan only establishes the baseline (no events); later scans diff against it
// and emit added/modified/deleted events through the normal log pipeline.
const FIM_BASELINE_PATH = path.join(process.cwd(), "agent-fim-baseline.json");
let fimBaseline = {};

// Paths whose modification is treated as higher severity (auth/access control
// surfaces) vs. general config files.
const FIM_HIGH_SEVERITY = /passwd|shadow|sudoers|sshd_config|drivers.etc.hosts/i;

function loadFimBaseline() {
  try {
    if (fs.existsSync(FIM_BASELINE_PATH)) {
      fimBaseline = JSON.parse(fs.readFileSync(FIM_BASELINE_PATH, "utf8"));
    }
  } catch (e) {
    console.warn("[fim] Failed to load baseline, starting fresh:", e.message);
    fimBaseline = {};
  }
}

function saveFimBaseline() {
  try {
    fs.writeFileSync(FIM_BASELINE_PATH, JSON.stringify(fimBaseline), "utf8");
  } catch (e) {
    console.warn("[fim] Failed to persist baseline:", e.message);
  }
}

function hashFile(filePath) {
  const buf = fs.readFileSync(filePath);
  return crypto.createHash("sha256").update(buf).digest("hex");
}

async function scanFim(isInitial) {
  if (!config.enableFim || config.fimPaths.length === 0) return;

  const seen = new Set();

  for (const rawPath of config.fimPaths) {
    const filePath = path.isAbsolute(rawPath) ? rawPath : path.join(process.cwd(), rawPath);
    seen.add(filePath);

    let stat;
    try {
      stat = fs.statSync(filePath);
    } catch {
      // File doesn't exist (or isn't readable). If it used to, that's a deletion.
      if (fimBaseline[filePath]) {
        enqueue({
          message: `File integrity: watched file removed — ${filePath}`,
          source: "file-integrity",
          level: "error",
          category: "file-integrity",
          metadata: { path: filePath, action: "deleted", previousHash: fimBaseline[filePath].hash },
        });
        delete fimBaseline[filePath];
      }
      continue;
    }

    if (!stat.isFile()) continue;

    let hash;
    try {
      hash = hashFile(filePath);
    } catch {
      continue; // Unreadable (permissions) — skip rather than spam errors
    }

    const prior = fimBaseline[filePath];
    const severity = FIM_HIGH_SEVERITY.test(filePath) ? "error" : "warn";

    if (!prior) {
      if (!isInitial) {
        enqueue({
          message: `File integrity: new file now being tracked — ${filePath}`,
          source: "file-integrity",
          level: severity,
          category: "file-integrity",
          metadata: { path: filePath, action: "added", hash, size: stat.size },
        });
      }
    } else if (prior.hash !== hash) {
      enqueue({
        message: `File integrity: watched file modified — ${filePath}`,
        source: "file-integrity",
        level: severity,
        category: "file-integrity",
        metadata: {
          path: filePath, action: "modified",
          previousHash: prior.hash, hash, size: stat.size,
        },
      });
    }

    fimBaseline[filePath] = { hash, size: stat.size, mtimeMs: stat.mtimeMs };
  }

  // Drop baseline entries for paths no longer configured (e.g. config reload)
  for (const knownPath of Object.keys(fimBaseline)) {
    if (!seen.has(knownPath)) delete fimBaseline[knownPath];
  }

  saveFimBaseline();
}

// ── Self-registration ─────────────────────────────────────────────────────────
async function register() {
  try {
    const capabilities = ["metrics", "auth-logs", "process-monitor"];
    if (config.enableSyslog) capabilities.push("syslog-forward");
    if (config.logSources.length > 0) capabilities.push("custom-logs");
    if (config.enableFim && config.fimPaths.length > 0) capabilities.push("file-integrity");

    await sendWithRetry(
      `${config.url}/api/agents/register`,
      "POST",
      {
        hostname: config.hostname,
        platform: PLATFORM,
        version: AGENT_VERSION,
        capabilities,
        nodeVersion: process.version,
        tenantId: config.tenantId || undefined,
        agentType: "exsiem-lightweight",
        intervalSeconds: config.intervalSecs,
      },
    );
    console.log("[agent] Registered with ExSIEM");
  } catch (err) {
    console.warn("[agent] Registration failed (will retry on next start):", err.message);
  }
}

// ── Heartbeat ─────────────────────────────────────────────────────────────────
async function sendHeartbeat() {
  try {
    await sendWithRetry(
      `${config.url}/api/agents/heartbeat`,
      "POST",
      {
        hostname: config.hostname,
        version: AGENT_VERSION,
        queueDepth: logQueue.length,
        totalSent: stats.totalSent,
        uptime: Math.round(process.uptime()),
      },
    );
  } catch {
    // Non-fatal
  }
}

// ── Status logging ────────────────────────────────────────────────────────────
function logStatus() {
  const uptime = Math.round((Date.now() - stats.startedAt.getTime()) / 1000);
  const uptimeStr = `${Math.floor(uptime / 3600)}h ${Math.floor((uptime % 3600) / 60)}m ${uptime % 60}s`;
  console.log(
    `[status] uptime=${uptimeStr} sent=${stats.totalSent} dropped=${stats.totalDropped}` +
    ` queue=${logQueue.length} cycles=${stats.cycleCount}` +
    (stats.lastError ? ` lastError="${stats.lastError}"` : ""),
  );
}

// ── Shutdown ──────────────────────────────────────────────────────────────────
let shuttingDown = false;

async function shutdown(signal) {
  if (shuttingDown) return;
  shuttingDown = true;
  console.log(`\n[agent] ${signal} received — flushing and shutting down...`);

  // Stop file watchers
  for (const [, watcher] of fileWatchers) {
    clearInterval(watcher.interval);
  }

  // Stop Windows event watcher
  if (winEventInterval) clearInterval(winEventInterval);

  // Close syslog server
  if (syslogServer) {
    try { syslogServer.close(); } catch {}
  }

  // Flush remaining logs
  try {
    await flushQueue();
  } catch {}

  console.log("[agent] Shutdown complete.");
  process.exit(0);
}

process.on("SIGTERM", () => shutdown("SIGTERM"));
process.on("SIGINT",  () => shutdown("SIGINT"));

// ── Main loop ─────────────────────────────────────────────────────────────────
async function main() {
  console.log(`ExSIEM Endpoint Agent v${AGENT_VERSION}`);
  console.log(`  Platform : ${PLATFORM}`);
  console.log(`  Hostname : ${config.hostname}`);
  console.log(`  Server   : ${config.url}`);
  console.log(`  Interval : ${config.intervalSecs}s`);
  console.log(`  Syslog   : ${config.enableSyslog ? `enabled (UDP :${config.syslogPort})` : "disabled"}`);
  console.log(`  Log files: ${config.logSources.length > 0 ? config.logSources.join(", ") : "none"}`);
  console.log(`  FIM      : ${config.enableFim && config.fimPaths.length > 0 ? `enabled (${config.fimPaths.length} paths, every ${config.fimIntervalSecs}s)` : "disabled"}`);
  console.log("");

  // Register with ExSIEM
  await register();

  // Start long-running watchers
  watchAuthLogs();
  startCustomLogWatchers();
  startSyslogForwarder();

  // Establish FIM baseline (no events on the very first scan)
  loadFimBaseline();
  await scanFim(Object.keys(fimBaseline).length === 0);

  // Run first cycle immediately
  await collectMetrics();
  await checkProcesses();
  await flushQueue();
  stats.cycleCount++;

  // Periodic metric collection + flush
  const collectionInterval = setInterval(async () => {
    if (shuttingDown) return;
    try {
      await collectMetrics();
      await checkProcesses();
      await flushQueue();
      stats.cycleCount++;
    } catch (err) {
      stats.lastError = err.message;
    }
  }, config.intervalSecs * 1000);

  // Flush queued file-watch logs every 5 seconds
  const flushInterval = setInterval(async () => {
    if (shuttingDown || logQueue.length === 0) return;
    try {
      await flushQueue();
    } catch {}
  }, 5000);

  // Heartbeat every 60 seconds
  const heartbeatInterval = setInterval(async () => {
    if (shuttingDown) return;
    await sendHeartbeat();
  }, 60_000);

  // Status to stdout every 60 seconds
  const statusInterval = setInterval(() => {
    if (!shuttingDown) logStatus();
  }, 60_000);

  // Periodic FIM scan
  const fimInterval = setInterval(async () => {
    if (shuttingDown) return;
    try {
      await scanFim(false);
      await flushQueue();
    } catch (err) {
      stats.lastError = err.message;
    }
  }, config.fimIntervalSecs * 1000);

  // Keep process alive
  process.on("exit", () => {
    clearInterval(collectionInterval);
    clearInterval(flushInterval);
    clearInterval(heartbeatInterval);
    clearInterval(statusInterval);
    clearInterval(fimInterval);
  });
}

main().catch((err) => {
  console.error("[agent] Fatal startup error:", err.message);
  process.exit(1);
});
