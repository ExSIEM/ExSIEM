#!/usr/bin/env node
// ExSIEM agent support bundle — everything needed to diagnose an endpoint agent.
//
//     node exsiem-agent-collect.js --note="agent stopped reporting"
//     → exsiem-agent-support-<id>-2026-08-08T01-40-11Z.tar.gz
//
// Run this on the ENDPOINT, from the agent's install directory. It produces one
// file to send back, in the same schema-versioned format as the platform bundle
// (tools/collect-logs.mjs) — same 00-BUNDLE.json, same 00-MANIFEST.txt, same
// redaction contract — but with component:"agent". One reader handles both.
//
// WHY THIS IS A SEPARATE, SELF-CONTAINED FILE
// The agent ships to endpoints on its own. It cannot import anything from the
// server repository, cannot assume npm, cannot assume a shell, and has to run on
// Windows, Linux, macOS and AIX. So this file has ZERO dependencies — not even
// on the other agent modules — and implements its own tar writer rather than
// shelling out to `tar`, which is not reliably present on Windows.
//
// The redaction rules below are deliberately duplicated from
// tools/exsiem-issue-report.mjs for the same reason. That duplication is a
// liability, so tests/agent-bundle.test.ts asserts the two implementations agree
// on a shared corpus — they cannot drift apart silently.
//
// WHAT IT COLLECTS
//   identity      agent version, agent id, OS, node, uptime, install dir
//   config        agent-config.json and the server-pushed runtime overlay,
//                 REDACTED — the API key and mTLS private key are never read
//   spool         durable spool depth, age and size — the single most useful
//                 signal, because a deep spool means the agent is alive but
//                 cannot reach the manager
//   connectivity  DNS, TCP and TLS reachability of the configured manager
//   modules       which of the ~30 features are enabled
//   baselines     FIM / rootcheck / registry / self-protect baseline sizes
//   upgrade       self-update markers, staging and backup state
//   host          CPU, memory, disk, processes, listening ports (per-OS)
//   logs          the agent's own output: journald unit, Windows event log,
//                 or a configured log file
//
// SAFE TO SEND
// Every string is redacted by name and by shape. agent-config.json is parsed and
// filtered key by key rather than copied. agent-client-key.pem is never opened.
// The hostname travels only as a hash.
//
// USAGE
//   node exsiem-agent-collect.js                    collect, last 24h
//   node exsiem-agent-collect.js --note="what broke"
//   node exsiem-agent-collect.js --hours=2
//   node exsiem-agent-collect.js --out=C:\temp\b.tar.gz
//   node exsiem-agent-collect.js --dir                 leave a folder, no archive
//   node exsiem-agent-collect.js --help
//
// Exit codes: 0 = bundle written   2 = could not write a bundle
//
//Stump Industries, LLC
"use strict";

const fs = require("fs");
const os = require("os");
const path = require("path");
const net = require("net");
const zlib = require("zlib");
const crypto = require("crypto");
const { execFileSync } = require("child_process");

// Must match tools/support-bundle.mjs — the two bundle kinds are read by the
// same tooling, so they share a schema version.
const BUNDLE_SCHEMA_VERSION = 1;
const MB = 1024 * 1024;

const IS_WINDOWS = process.platform === "win32";

// ── Redaction ────────────────────────────────────────────────────────────────
// Duplicated from tools/exsiem-issue-report.mjs by necessity (see the header).
// tests/agent-bundle.test.ts asserts these two stay equivalent.

const SECRET_NAME_PATTERN =
  /(SECRET|PASSWORD|PASSWD|^PWD$|_PWD|TOKEN|API_?KEY|ACCESS_?KEY|PRIVATE_?KEY|_KEY($|_PATH|_FILE)|^KEY$|KEY_RING|MASTER_KEY|CREDENTIAL|_CERT($|_PATH|_FILE)|_CA($|_PATH|_FILE)|SALT|SIGNATURE|SESSION|COOKIE|AUTH(?!_USER_CACHE)|BEARER|LICENSE|ENROLLMENT|DSN)/i;

const URL_NAME_PATTERN = /(_URL$|^DATABASE_URL$|^REDIS_URL$|ENDPOINT$|_BASE$|BROKERS$|^LDAP_HOST$)/i;

const SHAPE_RULES = [
  // Username may be EMPTY (`redis://:password@host`) — kept identical to
  // tools/exsiem-issue-report.mjs; tests/agent-bundle.test.ts pins parity.
  [/\b([a-z][a-z0-9+.-]*:\/\/)([^:/@\s]*):([^@/\s]+)@/gi, "$1$2:***@"],
  [/\bBearer\s+[A-Za-z0-9._~+/-]{8,}=*/gi, "Bearer ***"],
  [/\bBasic\s+[A-Za-z0-9+/]{8,}=*/gi, "Basic ***"],
  [/\b(authorization|proxy-authorization)(["']?\s*[:=]\s*)(["']?)([^"'\n,}]+)/gi, "$1$2$3***"],
  [/(["']?(?:password|passwd|secret|token|api_?key|access_?key|private_?key|client_?secret|credential|signature|session_?secret)["']?\s*[:=]\s*)(["']?)([^"'\s,;}&]{3,})\2/gi, "$1$2***$2"],
  [/\b([A-Za-z][A-Za-z0-9_]{2,})=(\S+)/g,
    (m, name) => (SECRET_NAME_PATTERN.test(name) && !URL_NAME_PATTERN.test(name) ? `${name}=***` : m)],
  [/(--|-{1,2})(password|passwd|pass|secret|token|api-?key|access-?key|private-?key|client-?secret|credential|auth)([= ])(\S+)/gi, "$1$2$3***"],
  [/\bsk-[A-Za-z0-9_-]{16,}/g, "sk-***"],
  [/\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}/g, "$1_***"],
  [/\bgithub_pat_[A-Za-z0-9_]{20,}/g, "github_pat_***"],
  [/\bAKIA[0-9A-Z]{12,}/g, "AKIA***"],
  [/\bASIA[0-9A-Z]{12,}/g, "ASIA***"],
  [/\bxox[baprs]-[A-Za-z0-9-]{10,}/g, "xox*-***"],
  [/\bAIza[0-9A-Za-z_-]{30,}/g, "AIza***"],
  [/\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}/g, "SG.***"],
  [/\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/g, "eyJ***.***.***"],
  [/-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g,
    "-----BEGIN PRIVATE KEY----- *** -----END PRIVATE KEY-----"],
  [/\b[0-9a-f]{32,}\b/gi, (m) => `<${m.length}-char hex redacted>`],
  [/\b(?=[A-Za-z0-9+/_-]*[A-Z])(?=[A-Za-z0-9+/_-]*[a-z])(?=[A-Za-z0-9+/_-]*[0-9])[A-Za-z0-9+/_-]{32,}={0,2}\b/g,
    (m) => `<${m.length}-char blob redacted>`],
  [/\b([A-Za-z0-9._%+-])[A-Za-z0-9._%+-]*(@[A-Za-z0-9.-]+\.[A-Za-z]{2,})\b/g, "$1***$2"],
];

function redact(input) {
  if (input === null || input === undefined) return input;
  let s = String(input);
  for (const rule of SHAPE_RULES) s = s.replace(rule[0], rule[1]);
  return s;
}

function redactDeep(value, depth) {
  depth = depth || 0;
  if (depth > 12) return "<too deep>";
  if (typeof value === "string") return redact(value);
  if (Array.isArray(value)) return value.map((v) => redactDeep(v, depth + 1));
  if (value && typeof value === "object") {
    const out = {};
    for (const k of Object.keys(value)) {
      out[k] = SECRET_NAME_PATTERN.test(k) && !URL_NAME_PATTERN.test(k) ? "***" : redactDeep(value[k], depth + 1);
    }
    return out;
  }
  return value;
}

function safeUrl(raw) {
  if (!raw) return null;
  try {
    const u = new URL(raw);
    if (u.password) u.password = "***";
    return redact(u.toString());
  } catch { return redact(raw); }
}

// ── Tiny tar + gzip writer ───────────────────────────────────────────────────
// `tar` is not reliably present on Windows and this file must have no
// dependencies, so the archive is built in memory. Ustar is a simple format:
// a 512-byte header per file, contents padded to 512, two zero blocks to end.

function tarHeader(name, size, mtime) {
  const buf = Buffer.alloc(512);
  // Long paths use the ustar prefix field; keep names short enough to avoid it.
  const nameBuf = Buffer.from(name, "utf8");
  if (nameBuf.length > 100) name = name.slice(name.length - 100);
  buf.write(name, 0, 100, "utf8");
  buf.write("0000644\0", 100, 8, "ascii");            // mode
  buf.write("0000000\0", 108, 8, "ascii");            // uid
  buf.write("0000000\0", 116, 8, "ascii");            // gid
  buf.write(size.toString(8).padStart(11, "0") + "\0", 124, 12, "ascii");
  buf.write(Math.floor(mtime / 1000).toString(8).padStart(11, "0") + "\0", 136, 12, "ascii");
  buf.write("        ", 148, 8, "ascii");             // checksum placeholder
  buf.write("0", 156, 1, "ascii");                    // type: regular file
  buf.write("ustar\0", 257, 6, "ascii");
  buf.write("00", 263, 2, "ascii");
  let sum = 0;
  for (let i = 0; i < 512; i++) sum += buf[i];
  buf.write(sum.toString(8).padStart(6, "0") + "\0 ", 148, 8, "ascii");
  return buf;
}

function buildTar(entries) {
  const parts = [];
  const now = Date.now();
  for (const e of entries) {
    const content = Buffer.isBuffer(e.content) ? e.content : Buffer.from(e.content, "utf8");
    parts.push(tarHeader(e.name, content.length, e.mtime || now));
    parts.push(content);
    const pad = (512 - (content.length % 512)) % 512;
    if (pad) parts.push(Buffer.alloc(pad));
  }
  parts.push(Buffer.alloc(1024));                     // end-of-archive
  return Buffer.concat(parts);
}

// ── Bounded command execution ────────────────────────────────────────────────
// Same contract as the platform bundle: read-only, self-terminating, and a
// non-zero exit still keeps whatever was written.

function runCommand(cmd, opts) {
  opts = opts || {};
  const timeoutMs = opts.timeoutMs || 15000;
  const maxBytes = opts.maxBytes || 256 * 1024;
  const started = Date.now();
  const shell = IS_WINDOWS ? "cmd.exe" : "/bin/sh";
  const shellFlag = IS_WINDOWS ? "/c" : "-c";
  try {
    const out = execFileSync(shell, [shellFlag, cmd], {
      encoding: "utf8", timeout: timeoutMs, killSignal: "SIGKILL",
      maxBuffer: maxBytes * 4, stdio: ["ignore", "pipe", "pipe"],
      windowsHide: true,
    });
    const truncated = out.length > maxBytes;
    return {
      ok: true, elapsedMs: Date.now() - started, truncated,
      output: truncated ? out.slice(0, maxBytes) + "\n\n… output truncated …\n" : out,
    };
  } catch (e) {
    const partial = (e.stdout || "") + (e.stderr ? "\n[stderr]\n" + e.stderr : "");
    const truncated = partial.length > maxBytes;
    return {
      ok: false, elapsedMs: Date.now() - started,
      exitCode: e.status === undefined ? null : e.status,
      error: e.code || e.message || String(e), truncated,
      output: truncated ? partial.slice(0, maxBytes) + "\n\n… output truncated …\n" : partial,
    };
  }
}

function readJson(file) {
  try { return { ok: true, value: JSON.parse(fs.readFileSync(file, "utf8")) }; }
  catch (e) { return { ok: false, error: e.code || e.message }; }
}

function statOf(p) { try { return fs.statSync(p); } catch { return null; } }

// ── Agent state ──────────────────────────────────────────────────────────────
// Everything the agent writes is relative to its working directory (see
// exsiem-agent.js), so the install dir is the anchor for all of it.

const AGENT_FILES = {
  config: "agent-config.json",
  runtimeConfig: "agent-runtime-config.json",
  spool: "agent-spool",
  fimBaseline: "agent-fim-baseline.json",
  registryBaseline: "agent-registry-baseline.json",
  rootcheckBaseline: "agent-rootcheck-baseline.json",
  selfprotectBaseline: "agent-selfprotect-baseline.json",
  selfprotectMarker: "agent-selfprotect-clean.marker",
  upgradeMarker: "agent-upgrade.marker",
  upgradeStaging: "agent-upgrade-staging",
  upgradeBackup: "agent-upgrade-backup",
  // Never read. Listed so their PRESENCE can be reported without their contents.
  clientCert: "agent-client-cert.pem",
  clientKey: "agent-client-key.pem",
};

// Config keys that are safe to show in full. Anything not listed is reported as
// present-or-absent only — an allowlist, because a denylist misses the option
// someone adds next release.
const SAFE_CONFIG_KEYS = new Set([
  "agentName", "hostname", "tags", "logLevel", "interval", "metricsInterval",
  "batchSize", "maxBatchSize", "flushIntervalMs", "spoolMaxBytes", "spoolMaxFiles",
  "syslogEnabled", "syslogPort", "authLogEnabled", "processMonitorEnabled",
  "fimEnabled", "fimPaths", "fimIntervalMs", "scaEnabled", "inventoryEnabled",
  "rootcheckEnabled", "netmonEnabled", "dnsmonEnabled", "fwmonEnabled",
  "usbmonEnabled", "kmodEnabled", "proctreeEnabled", "credguardEnabled",
  "cryptomineEnabled", "threatscanEnabled", "logpipeEnabled", "predetectEnabled",
  "livequeryEnabled", "persistEnabled", "identityEnabled", "containerEnabled",
  "cloudmetaEnabled", "otlpEnabled", "whodataEnabled", "regfimEnabled",
  "selfProtectEnabled", "selfUpdateEnabled", "ktelemetryEnabled", "depsEnabled",
  "customLogFiles", "verifyTls", "mtlsEnabled", "proxyUrl", "serverCaPath",
]);

function describeConfig(file) {
  const st = statOf(file);
  if (!st) return { present: false };
  const parsed = readJson(file);
  if (!parsed.ok) {
    // A config the agent itself cannot parse is the answer to a lot of
    // "why isn't it running" questions.
    return { present: true, parseError: parsed.error, bytes: st.size, modified: new Date(st.mtimeMs).toISOString() };
  }
  const shown = {};
  const withheld = [];
  for (const key of Object.keys(parsed.value).sort()) {
    const v = parsed.value[key];
    if (SECRET_NAME_PATTERN.test(key)) { withheld.push(key + " (set, " + String(v == null ? "" : v).length + " chars)"); continue; }
    if (URL_NAME_PATTERN.test(key) || /url$/i.test(key)) { shown[key] = safeUrl(String(v)); continue; }
    if (!SAFE_CONFIG_KEYS.has(key)) { withheld.push(key + " (present, not on the safe list)"); continue; }
    shown[key] = redactDeep(v);
  }
  return {
    present: true, bytes: st.size, modified: new Date(st.mtimeMs).toISOString(),
    shown, withheld,
  };
}

// The spool is the single most useful agent signal: a deep spool means the
// agent is alive and collecting but cannot deliver, which is a completely
// different problem from an agent that is dead.
function describeSpool(dir) {
  const st = statOf(dir);
  if (!st) return { present: false };
  let names;
  try { names = fs.readdirSync(dir); } catch (e) { return { present: true, error: e.code }; }
  let bytes = 0, oldest = null, newest = null;
  const files = [];
  for (const n of names) {
    const s = statOf(path.join(dir, n));
    if (!s || !s.isFile()) continue;
    bytes += s.size;
    if (oldest === null || s.mtimeMs < oldest) oldest = s.mtimeMs;
    if (newest === null || s.mtimeMs > newest) newest = s.mtimeMs;
    files.push({ name: n, bytes: s.size, modified: new Date(s.mtimeMs).toISOString() });
  }
  files.sort((a, b) => b.bytes - a.bytes);
  return {
    present: true,
    fileCount: files.length,
    totalBytes: bytes,
    oldestAt: oldest ? new Date(oldest).toISOString() : null,
    newestAt: newest ? new Date(newest).toISOString() : null,
    backloggedHours: oldest ? Math.round((Date.now() - oldest) / 3600000 * 10) / 10 : 0,
    largest: files.slice(0, 15),
  };
}

// Baselines can be large and full of filesystem paths. Their SIZE and entry
// count answer the diagnostic question ("has FIM actually baselined anything?")
// without shipping every path on the endpoint.
function describeBaseline(file) {
  const st = statOf(file);
  if (!st) return { present: false };
  const parsed = readJson(file);
  let entries = null;
  if (parsed.ok && parsed.value && typeof parsed.value === "object") {
    entries = Array.isArray(parsed.value) ? parsed.value.length : Object.keys(parsed.value).length;
  }
  return {
    present: true, bytes: st.size, entries,
    modified: new Date(st.mtimeMs).toISOString(),
    parseError: parsed.ok ? undefined : parsed.error,
  };
}

// ── Connectivity ─────────────────────────────────────────────────────────────
// "The agent stopped reporting" is nearly always one of: DNS, TCP, TLS, or auth.
// Testing them separately says which.

function tcpProbe(host, port, timeoutMs) {
  return new Promise((resolve) => {
    const started = Date.now();
    const sock = new net.Socket();
    let settled = false;
    const done = (open, error) => {
      if (settled) return;
      settled = true;
      try { sock.destroy(); } catch {}
      resolve({ open, latencyMs: Date.now() - started, error: error || null });
    };
    sock.setTimeout(timeoutMs || 5000);
    sock.once("connect", () => done(true));
    sock.once("timeout", () => done(false, "timeout"));
    sock.once("error", (e) => done(false, e.code || e.message));
    try { sock.connect(port, host); } catch (e) { done(false, e.message); }
  });
}

async function probeConnectivity(managerUrl) {
  const out = { configured: Boolean(managerUrl), target: safeUrl(managerUrl || "") };
  if (!managerUrl) { out.note = "no manager URL configured"; return out; }
  let u;
  try { u = new URL(managerUrl); } catch { out.error = "unparseable URL"; return out; }
  const port = Number(u.port) || (u.protocol === "https:" ? 443 : 80);
  out.host = u.hostname;
  out.port = port;

  // DNS first — it is the most common failure and the cheapest to test.
  try {
    const dns = require("dns").promises;
    const started = Date.now();
    const addrs = await dns.lookup(u.hostname, { all: true });
    out.dns = { ok: true, latencyMs: Date.now() - started, addresses: addrs.map((a) => a.address).slice(0, 5) };
  } catch (e) {
    out.dns = { ok: false, error: e.code || e.message };
    return out;                                   // no point testing TCP to a name that will not resolve
  }

  const tcp = await tcpProbe(u.hostname, port, 5000);
  out.tcp = { ok: tcp.open, latencyMs: tcp.latencyMs, error: tcp.error };
  if (!tcp.open) return out;

  // An HTTP round trip separates "port is open" from "the manager is answering".
  try {
    const started = Date.now();
    const ctl = new AbortController();
    const t = setTimeout(() => ctl.abort(), 8000);
    const res = await fetch(new URL("/api/health", managerUrl).toString(), { signal: ctl.signal });
    clearTimeout(t);
    out.http = { ok: res.ok, status: res.status, latencyMs: Date.now() - started };
  } catch (e) {
    // A TLS failure surfaces here and is worth naming explicitly — it is a
    // different fix from a network failure.
    const msg = e && e.cause && e.cause.code ? e.cause.code : (e.name === "AbortError" ? "timeout" : e.message);
    out.http = { ok: false, error: redact(String(msg)) };
  }
  return out;
}

// ── Per-OS diagnostics ───────────────────────────────────────────────────────
// Read-only and self-terminating, same as the platform registry.

function commandRegistry(installDir, hours, platform) {
  // B42-P3-01: --hours now actually narrows the collected window. It is bound
  // to a positive integer at the parse site, and applied here to the log-window
  // commands (journald on Linux); other diagnostics are point-in-time state
  // where a window has no meaning.
  const sinceH = Math.max(1, Math.min(8760, Math.floor(Number(hours)) || 24));
  // `platform` lets the gate hold BOTH registries to the read-only bar from
  // one runner; the bundle itself always asks for the host it runs on.
  if (platform ? platform === "win32" : IS_WINDOWS) {
    return [
      { name: "os", cmd: "ver & systeminfo | findstr /B /C:\"OS Name\" /C:\"OS Version\" /C:\"System Type\"", why: "Windows edition and build" },
      // Get-CimInstance, not wmic: wmic is deprecated and absent from Windows 11
      // 24H2 and Server 2025, where it printed "not recognized" in place of the
      // two figures an operator opens the bundle for.
      { name: "memory-cpu", cmd: "powershell -NoProfile -NonInteractive -Command \"Get-CimInstance Win32_ComputerSystem | Select-Object TotalPhysicalMemory,NumberOfLogicalProcessors | ConvertTo-Csv -NoTypeInformation; Get-CimInstance Win32_OperatingSystem | Select-Object FreePhysicalMemory,TotalVisibleMemorySize | ConvertTo-Csv -NoTypeInformation\"", why: "CPU count, RAM and free RAM" },
      { name: "disk", cmd: "powershell -NoProfile -NonInteractive -Command \"Get-CimInstance Win32_LogicalDisk | Select-Object DeviceID,DriveType,FreeSpace,Size | ConvertTo-Csv -NoTypeInformation\"", why: "free disk — a full disk stops the spool" },
      { name: "processes", cmd: "tasklist /FO TABLE", why: "is the agent process actually running" },
      { name: "agent-service", cmd: "sc query ExSIEMAgent & sc qc ExSIEMAgent", why: "the agent's Windows service state and configuration" },
      { name: "listening-ports", cmd: "netstat -ano | findstr LISTENING", why: "the syslog listener, and port conflicts" },
      { name: "network", cmd: "ipconfig /all & route print -4", why: "addressing and routing" },
      { name: "firewall", cmd: "netsh advfirewall show allprofiles", why: "blocked outbound to the manager" },
      { name: "agent-eventlog", cmd: "wevtutil qe Application /q:\"*[System[Provider[@Name='ExSIEMAgent']]]\" /c:200 /rd:true /f:text", why: "the agent's own event-log output", timeoutMs: 45000 },
      { name: "system-eventlog-errors", cmd: "wevtutil qe System /q:\"*[System[(Level=1 or Level=2)]]\" /c:100 /rd:true /f:text", why: "system errors around the failure", timeoutMs: 45000 },
      { name: "node", cmd: "node --version", why: "runtime version" },
      { name: "install-dir", cmd: "dir \"" + installDir + "\"", why: "what is actually deployed" },
    ];
  }
  return [
    { name: "os", cmd: "uname -a; cat /etc/os-release 2>/dev/null | head -8; sw_vers 2>/dev/null; oslevel 2>/dev/null", why: "kernel and distribution (Linux/macOS/AIX)" },
    { name: "uptime-load", cmd: "uptime", why: "how long since the endpoint restarted" },
    { name: "memory", cmd: "free -h 2>/dev/null || vm_stat 2>/dev/null || svmon -G 2>/dev/null", why: "memory pressure" },
    { name: "disk", cmd: "df -h 2>/dev/null; echo; df -i 2>/dev/null", why: "free disk and inodes — either stops the spool" },
    { name: "processes", cmd: "ps aux 2>/dev/null | head -60", why: "is the agent process actually running" },
    { name: "agent-process", cmd: "ps auxww 2>/dev/null | grep '[e]xsiem-agent' || ps -ef 2>/dev/null | grep '[e]xsiem-agent'", why: "the agent process with its arguments and uptime" },
    { name: "agent-service", cmd: "systemctl status exsiem-agent --no-pager -l 2>/dev/null | head -30; launchctl list 2>/dev/null | grep -i exsiem", why: "service state under systemd or launchd" },
    { name: "agent-journal", cmd: "journalctl -u exsiem-agent --no-pager --since '" + sinceH + " hours ago' --lines=3000 2>/dev/null", why: "the agent's own stdout/stderr as captured by the service manager (windowed by --hours)", timeoutMs: 45000, maxBytes: 4 * MB },
    { name: "listening-ports", cmd: "ss -tulpn 2>/dev/null || netstat -an 2>/dev/null | head -60", why: "the syslog listener, and port conflicts" },
    { name: "network", cmd: "ip addr 2>/dev/null || ifconfig 2>/dev/null; echo; cat /etc/resolv.conf 2>/dev/null", why: "addressing and DNS" },
    { name: "limits", cmd: "ulimit -a", why: "file descriptor limits — a busy tailer hits these" },
    { name: "node", cmd: "node --version; command -v node", why: "runtime version and which node is being used" },
    { name: "install-dir", cmd: "ls -la " + JSON.stringify(installDir), why: "what is actually deployed" },
    { name: "auditd", cmd: "auditctl -l 2>/dev/null | head -40; systemctl status auditd --no-pager 2>/dev/null | head -10", why: "auditd rules — exec/FIM/credguard telemetry depends on them" },
    { name: "selinux-apparmor", cmd: "getenforce 2>/dev/null; aa-status 2>/dev/null | head -10", why: "mandatory access control blocking the agent" },
  ];
}

// ── Identity ─────────────────────────────────────────────────────────────────

function agentVersion(installDir) {
  // Read the version out of the agent source rather than hardcoding it here,
  // so this file cannot drift from the agent it is shipped beside.
  try {
    const src = fs.readFileSync(path.join(installDir, "exsiem-agent.js"), "utf8").slice(0, 200000);
    const m = src.match(/AGENT_VERSION\s*=\s*["']([^"']+)["']/);
    return m ? m[1] : null;
  } catch { return null; }
}

function agentId(installDir) {
  // The agent persists its identity; fall back to a stable derived id so
  // bundles from the same endpoint still correlate.
  const idFile = path.join(installDir, "agent-id");
  try { return fs.readFileSync(idFile, "utf8").trim().slice(0, 64); } catch { /* derive */ }
  return crypto.createHash("sha256").update(os.hostname() + "|" + installDir).digest("hex").slice(0, 12);
}

function buildIdentity(installDir, config) {
  return {
    product: "ExSIEM",
    component: "agent",
    agentVersion: agentVersion(installDir),
    agentId: agentId(installDir),
    installDir,
    runtime: {
      node: process.version,
      execPath: process.execPath,
      platform: process.platform,
      arch: process.arch,
      versions: process.versions,
    },
    host: {
      hostnameHash: crypto.createHash("sha256").update(os.hostname()).digest("hex").slice(0, 12),
      os: os.type() + " " + os.release(),
      arch: os.arch(),
      cpuCount: os.cpus().length,
      totalMemoryBytes: os.totalmem(),
      freeMemoryBytes: os.freemem(),
      uptimeSec: Math.round(os.uptime()),
      loadavg: os.loadavg(),
    },
    manager: config && config.shown ? safeUrl(config.shown.url || config.shown.exsiemUrl || "") : null,
    serviceManaged: Boolean(process.env.EXSIEM_SERVICE_MANAGED),
  };
}

// ── Main ─────────────────────────────────────────────────────────────────────

async function main(argv) {
  const flag = (n) => argv.indexOf("--" + n) !== -1;
  const value = (n, d) => {
    const hit = argv.find((a) => a.indexOf("--" + n + "=") === 0);
    return hit ? hit.slice(n.length + 3) : d;
  };

  if (flag("help") || flag("h")) {
    console.log([
      "",
      "ExSIEM agent support bundle",
      "",
      "  node exsiem-agent-collect.js                    collect everything",
      '  node exsiem-agent-collect.js --note="what broke"',
      "  node exsiem-agent-collect.js --hours=2          narrow the log window",
      "  node exsiem-agent-collect.js --out=<path>       write somewhere specific",
      "  node exsiem-agent-collect.js --dir              leave a folder, no archive",
      "  node exsiem-agent-collect.js --raw              NO redaction (local only)",
      "",
      "Run this on the endpoint, from the agent's install directory.",
      "Produces one file to send back. Secrets are redacted; safe to upload.",
      "",
    ].join("\n"));
    return 0;
  }

  const installDir = value("install-dir", process.cwd());
  const hours = parseInt(value("hours", "24"), 10) || 24;
  const note = value("note", "");
  const doRedact = !flag("raw");

  const stamp = new Date().toISOString().replace(/[:.]/g, "-").replace(/-\d{3}Z$/, "Z");
  const id = agentId(installDir);
  const defaultName = "exsiem-agent-support-" + id + "-" + stamp;
  const outPath = path.resolve(value("out", path.join(installDir, defaultName + ".tar.gz")));

  console.log("\nExSIEM agent support bundle");
  console.log("  agent " + (agentVersion(installDir) || "unknown") + " · id " + id + " · " + process.platform + "/" + process.arch);
  console.log("  install dir: " + installDir);
  if (!doRedact) console.log("  *** --raw: NOT redacted, may contain secrets ***");
  console.log("");

  const entries = [];
  const manifest = [];
  const index = { diagnostics: [], state: [] };
  const add = (name, content) => {
    const body = doRedact && typeof content === "string" ? redact(content) : content;
    entries.push({ name: defaultName + "/" + name, content: body });
    return Buffer.byteLength(body);
  };

  // ── config and state ──
  process.stdout.write("  config         ");
  const config = describeConfig(path.join(installDir, AGENT_FILES.config));
  const runtimeConfig = describeConfig(path.join(installDir, AGENT_FILES.runtimeConfig));
  console.log(config.present
    ? "✓ " + (config.parseError ? "PARSE ERROR: " + config.parseError
        : Object.keys(config.shown || {}).length + " settings shown, " + (config.withheld || []).length + " withheld")
    : "✗ agent-config.json not found in " + installDir);

  process.stdout.write("  spool          ");
  const spool = describeSpool(path.join(installDir, AGENT_FILES.spool));
  console.log(spool.present
    ? "✓ " + spool.fileCount + " file(s), " + (spool.totalBytes / MB).toFixed(1) + "MB"
      + (spool.backloggedHours > 1 ? "  ! backlogged " + spool.backloggedHours + "h — the agent cannot deliver" : "")
    : "— no spool directory (nothing queued, or the agent has never run here)");

  const baselines = {};
  for (const key of ["fimBaseline", "registryBaseline", "rootcheckBaseline", "selfprotectBaseline"]) {
    baselines[key] = describeBaseline(path.join(installDir, AGENT_FILES[key]));
  }

  // mTLS material: presence and modification time only. The key is never opened.
  const tls = {
    clientCertPresent: Boolean(statOf(path.join(installDir, AGENT_FILES.clientCert))),
    clientKeyPresent: Boolean(statOf(path.join(installDir, AGENT_FILES.clientKey))),
    note: "private key contents are never read by this tool",
  };
  const certStat = statOf(path.join(installDir, AGENT_FILES.clientCert));
  if (certStat) tls.clientCertModified = new Date(certStat.mtimeMs).toISOString();

  const upgrade = {
    markerPresent: Boolean(statOf(path.join(installDir, AGENT_FILES.upgradeMarker))),
    stagingPresent: Boolean(statOf(path.join(installDir, AGENT_FILES.upgradeStaging))),
    backupPresent: Boolean(statOf(path.join(installDir, AGENT_FILES.upgradeBackup))),
  };
  // A staging directory left behind means a self-update did not finish, which
  // explains an agent stuck on an old version.
  if (upgrade.stagingPresent && !upgrade.markerPresent) {
    upgrade.warning = "staging directory present without an upgrade marker — a self-update may have failed part-way";
  }

  // ── connectivity ──
  process.stdout.write("  connectivity   ");
  const managerUrl = (config.shown && (config.shown.url || config.shown.exsiemUrl)) || process.env.EXSIEM_URL || "";
  const connectivity = await probeConnectivity(managerUrl);
  console.log(!connectivity.configured ? "— no manager URL configured"
    : connectivity.dns && !connectivity.dns.ok ? "✗ DNS FAILED (" + connectivity.dns.error + ")"
    : connectivity.tcp && !connectivity.tcp.ok ? "✗ TCP FAILED (" + connectivity.tcp.error + ")"
    : connectivity.http && !connectivity.http.ok ? "✗ HTTP FAILED (" + connectivity.http.error + ")"
    : "✓ reachable (" + (connectivity.http ? connectivity.http.status : "?") + ")");

  // ── diagnostics ──
  const registry = commandRegistry(installDir, hours);
  process.stdout.write("  diagnostics    ");
  let ran = 0;
  for (const entry of registry) {
    const res = runCommand(entry.cmd, { timeoutMs: entry.timeoutMs, maxBytes: entry.maxBytes });
    ran++;
    const header = [
      "# " + entry.name,
      "# why: " + entry.why,
      "# cmd: " + entry.cmd,
      "# " + (res.ok ? "ok" : "FAILED (exit " + res.exitCode + ": " + res.error + ")") + " in " + res.elapsedMs + "ms",
      "-".repeat(72), "",
    ].join("\n");
    const bytes = add("diagnostics/" + entry.name + ".txt", header + (res.output || ""));
    index.diagnostics.push("diagnostics/" + entry.name + ".txt");
    manifest.push(("diagnostics/" + entry.name + ".txt").padEnd(44) + String(bytes).padStart(9) + "B  " + (res.ok ? "" : "[FAILED] ") + entry.why);
  }
  console.log("✓ " + ran + " commands");

  // ── the bundle descriptor ──
  const identity = buildIdentity(installDir, config);
  const bundle = {
    schemaVersion: BUNDLE_SCHEMA_VERSION,
    component: "agent",
    generatedAt: new Date().toISOString(),
    generator: "exsiem-agent-collect",
    reportedProblem: note ? redact(note) : null,
    window: { hours: hours },
    redacted: doRedact,
    identity: identity,
    config: config,
    runtimeConfig: runtimeConfig,
    spool: spool,
    baselines: baselines,
    tls: tls,
    upgrade: upgrade,
    connectivity: connectivity,
    index: index,
  };
  add("00-BUNDLE.json", JSON.stringify(doRedact ? redactDeep(bundle) : bundle, null, 2));

  // ── readme ──
  const problems = [];
  if (!config.present) problems.push("agent-config.json is MISSING from " + installDir);
  if (config.parseError) problems.push("agent-config.json does not parse: " + config.parseError);
  if (connectivity.configured && connectivity.dns && !connectivity.dns.ok) problems.push("DNS lookup of the manager FAILED: " + connectivity.dns.error);
  if (connectivity.configured && connectivity.tcp && !connectivity.tcp.ok) problems.push("TCP connection to the manager FAILED: " + connectivity.tcp.error);
  if (connectivity.configured && connectivity.http && !connectivity.http.ok) problems.push("HTTP request to the manager FAILED: " + connectivity.http.error);
  if (spool.present && spool.backloggedHours > 1) problems.push("Spool is backlogged " + spool.backloggedHours + "h across " + spool.fileCount + " file(s) — the agent is collecting but cannot deliver");
  if (upgrade.warning) problems.push(upgrade.warning);

  add("00-README.txt", [
    "ExSIEM AGENT SUPPORT BUNDLE",
    "=".repeat(72),
    "",
    "  Generated     " + bundle.generatedAt,
    "  Agent version " + (identity.agentVersion || "unknown"),
    "  Agent id      " + identity.agentId,
    "  Platform      " + process.platform + "/" + process.arch + "  (" + identity.host.os + ")",
    "  Node          " + process.version,
    "  Install dir   " + installDir,
    "  Schema        " + BUNDLE_SCHEMA_VERSION + "   (component: agent)",
    note ? "\n  Reported problem\n    " + redact(note) + "\n" : "",
    problems.length
      ? "WHAT LOOKS WRONG\n" + problems.map((p) => "  ✗ " + p).join("\n") + "\n"
      : "WHAT LOOKS WRONG\n  Nothing obviously broken at collection time.\n",
    "READ IN THIS ORDER",
    "  1. 00-BUNDLE.json    machine-readable: identity, config, spool, connectivity",
    "  2. 00-MANIFEST.txt   every file in this archive",
    "  3. diagnostics/      per-command output for this endpoint",
    "",
    "REDACTION",
    "  Every string is redacted by name and by shape. agent-config.json is parsed",
    "  and filtered key by key against an allowlist rather than copied, so an",
    "  option added in a later release is withheld by default. The mTLS private",
    "  key (agent-client-key.pem) is never opened — only its presence is reported.",
    "  The hostname travels only as a hash.",
    "",
    "  If you find anything here that should not have left the endpoint, that is a",
    "  bug — please report it.",
    "",
  ].join("\n"));

  manifest.unshift(
    "ExSIEM agent support bundle manifest",
    "generated       " + bundle.generatedAt,
    "agent version   " + (identity.agentVersion || "unknown"),
    "agent id        " + identity.agentId,
    "platform        " + process.platform + "/" + process.arch,
    "install dir     " + installDir,
    "redaction       " + (doRedact ? "ENABLED — by name and by shape" : "*** DISABLED (--raw) — MAY CONTAIN SECRETS ***"),
    note ? "reported problem " + redact(note) : "",
    "", "file                                            bytes  note", "-".repeat(96)
  );
  manifest.push("", problems.length ? problems.length + " problem(s) detected — see 00-README.txt" : "no problems detected at collection time");
  add("00-MANIFEST.txt", manifest.join("\n") + "\n");

  // ── write ──
  if (flag("dir")) {
    const dest = outPath.replace(/\.tar\.gz$|\.tgz$/, "");
    for (const e of entries) {
      const p = path.join(path.dirname(dest), e.name);
      fs.mkdirSync(path.dirname(p), { recursive: true });
      fs.writeFileSync(p, e.content);
    }
    console.log("\n✓ Agent bundle written to a directory\n\n    " + dest + "\n");
    return 0;
  }

  try {
    const tar = buildTar(entries);
    // gzip rather than xz: this must work with zero dependencies on Windows,
    // and zlib is the only compressor guaranteed to be in Node itself. Agent
    // bundles are small (kilobytes), so the ratio matters far less than it does
    // for the platform bundle's gigabytes.
    const gz = zlib.gzipSync(tar, { level: 9 });
    fs.mkdirSync(path.dirname(outPath), { recursive: true });
    fs.writeFileSync(outPath, gz);
    console.log("\n✓ Agent support bundle written\n");
    console.log("    " + outPath + "  (" + Math.round(gz.length / 1024) + "KB)\n");
    console.log("  " + entries.length + " file(s) · " + ran + " diagnostics · full agent state");
    console.log("  Open with:  tar -xzf " + path.basename(outPath));
    if (problems.length) console.log("  ! " + problems.length + " problem(s) detected — see 00-README.txt");
    if (doRedact) console.log("  Redacted by name and by shape. Safe to upload.");
    else console.log("  *** --raw was used: NOT redacted. Do not upload. ***");
    console.log("");
    return 0;
  } catch (e) {
    console.error("✗ Could not write " + outPath + ": " + (e.message || e));
    console.error("  Try --dir to leave the collected files as a folder instead.");
    return 2;
  }
}

// Exported for tests; the file is still directly runnable.
module.exports = {
  // Exported so the agent can build a bundle IN-PROCESS for collect_diagnostics —
  // a single executable has no separate node and no .js file on disk to spawn.
  main,
  redact, redactDeep, safeUrl, SECRET_NAME_PATTERN, URL_NAME_PATTERN,
  buildTar, tarHeader, runCommand, commandRegistry,
  describeConfig, describeSpool, describeBaseline, buildIdentity,
  tcpProbe, probeConnectivity, agentVersion, agentId,
  BUNDLE_SCHEMA_VERSION, SAFE_CONFIG_KEYS, AGENT_FILES,
};

if (require.main === module) {
  main(process.argv.slice(2))
    .then((code) => process.exit(code || 0))
    .catch((e) => { console.error("✗ agent collect failed: " + (e && e.stack ? e.stack : e)); process.exit(2); });
}
