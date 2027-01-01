#!/usr/bin/env node
/**
 * ExSIEM Endpoint Agent v1.1.0
 *
 * Lightweight Node.js agent for Windows, Linux, macOS, and AIX.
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
// execFileSync is what removeSelfFromEndpoint() and watchdogRun() use: it was
// called here for months without being imported, and under "use strict" every
// call threw ReferenceError — swallowed into stats.lastError, so the on-by-default
// watchdog never once checked the service. tests/agent-no-undef.test.ts lints
// for exactly this class of defect.
const { execSync, exec, execFileSync } = require("child_process");
const dgram = require("dgram");
const { StringDecoder } = require("string_decoder");
const sca = require("./exsiem-sca");
const inventory = require("./exsiem-inventory");
const depsLib = require("./exsiem-deps");
const { scheduleCatchUp } = require("./exsiem-schedule");
const { createSpool } = require("./exsiem-spool");
const { createRootcheck } = require("./exsiem-rootcheck");
const { createWhodata } = require("./exsiem-whodata");
const { createRegistryFim, DEFAULT_REGISTRY_PATHS } = require("./exsiem-regfim");
const { createActions, verifyActionEd25519, verifyConfigEd25519, createCommandLedger } = require("./exsiem-actions");
const { createThreatScan, withBuiltinRules, BUILTIN_THREAT_RULES } = require("./exsiem-threatscan");
const { createPreDetect } = require("./exsiem-predetect");
const { createNetMon } = require("./exsiem-netmon");
const { createContainerMonitor } = require("./exsiem-container");
const { createLiveQuery, verifyQueryEd25519 } = require("./exsiem-livequery");
const { createSelfUpdate, adoptBootstrap, isSupervised, isEd25519PublicKey, signingKeyIdOf, describeEd25519Failure } = require("./exsiem-selfupdate");
const { evaluateOfferedKey } = require("./exsiem-keypin");
const { createWinSys } = require("./exsiem-winsys");
const { applyProxy, describeProxy } = require("./exsiem-proxy");
const { watchdogTick } = require("./exsiem-watchdog");
const { collectFile, quarantineFile, restoreFile, quarantineDir } = require("./exsiem-files");
const { removePersistence, restartHost } = require("./exsiem-persist-remove");
const { scheduleLinuxRemoval, reportRemovalOutcome, claimPrivateRuntime, writeFileAtomic, readJsonForRewrite } = require("./exsiem-hostfiles");
const { createSidecarProvisioner } = require("./exsiem-ktelfetch");
const { createSelfProtect } = require("./exsiem-selfprotect");
const { createMtls } = require("./exsiem-mtls");
const { createLogPipeline, isAgentOwnEvent } = require("./exsiem-logpipe");
const { createCloudMeta } = require("./exsiem-cloudmeta");
const { createProcTree } = require("./exsiem-proctree");
const { createCredGuard } = require("./exsiem-credguard");
const { createPersist } = require("./exsiem-persist");
const { createIdentity } = require("./exsiem-identity");
const { createWinLog } = require("./exsiem-winlog");
const { createOsLog } = require("./exsiem-oslog");
const { createBudget, applyNiceness } = require("./exsiem-budget");
const { createFimWatch } = require("./exsiem-fimwatch");
const { createUsbMon } = require("./exsiem-usbmon");
const { createAiClientCollector } = require("./exsiem-aiclient");
const { createFwMon } = require("./exsiem-fwmon");
const { createDecoy } = require("./exsiem-decoy");
const { createStatusFile, contactVerdict } = require("./exsiem-statusfile");
const { createKmod } = require("./exsiem-kmod");
const { createDnsMon } = require("./exsiem-dnsmon");
const { createCryptoMine } = require("./exsiem-cryptomine");
const { createKTelemetry } = require("./exsiem-ktelemetry");
const { createOtlpReceiver } = require("./exsiem-otlp");
const { createLocalConsole, createLogRing, createDebugSwitch, SECRET_KEY: CONSOLE_SECRET_KEY } = require("./exsiem-console");
const dns = require("dns");

// ── Version ───────────────────────────────────────────────────────────────────
// MUST match server/agentInstaller.ts AGENT_VERSION — the signed self-upgrade
// version endpoint advertises the server's and this value is semver-compared.
const AGENT_VERSION = "1.29.10";
const PLATFORM = process.platform; // "linux" | "win32" | "darwin" | "aix"

// The agent's recent log lines, for the local console (exsiem-console.js).
// Hooked before anything is logged, so the startup banner is kept too; every
// secret value in the configuration is scrubbed from a line before it is kept.
const consoleLogRing = createLogRing(1000, () => configSecretValues());
consoleLogRing.hook(console);
function configSecretValues() {
  try {
    if (typeof config === "undefined" || !config) return [];
    return Object.keys(config).filter((k) => CONSOLE_SECRET_KEY.test(k) && typeof config[k] === "string").map((k) => config[k]);
  } catch { return []; }
}

// ── Config ────────────────────────────────────────────────────────────────────
// Where each setting's value came from, for the local console's Settings view:
// "environment", "agent-config.json" or "default" here, and "ExSIEM" once a
// central push or its persisted overlay sets it (CENTRAL_KEYS below).
const CONFIG_SOURCES = Object.create(null);
function loadConfig() {
  let fileConfig = {};
  const configPath = path.join(process.cwd(), "agent-config.json");
  if (fs.existsSync(configPath)) {
    try {
      // Tolerate a UTF-8 BOM: Windows PowerShell 5.1's `Set-Content -Encoding
      // UTF8` writes one, JSON.parse refuses it, and the agent then exited
      // "EXSIEM_URL is required" on every Windows host the installer set up.
      fileConfig = JSON.parse(fs.readFileSync(configPath, "utf8").replace(/^\uFEFF/, ""));
    } catch (e) {
      console.warn("[config] Failed to parse agent-config.json:", e.message);
    }
  }

  const get = (envKey, fileKey, defaultVal) => {
    if (process.env[envKey] !== undefined) { CONFIG_SOURCES[fileKey] = "environment"; return process.env[envKey]; }
    if (fileConfig[fileKey] !== undefined) { CONFIG_SOURCES[fileKey] = "agent-config.json"; return fileConfig[fileKey]; }
    if (!(fileKey in CONFIG_SOURCES)) CONFIG_SOURCES[fileKey] = "default";
    return defaultVal;
  };

  // Booleans need their own helper: env vars only ever arrive as strings
  // ("true"/"false"), but agent-config.json (and a centrally-pushed config)
  // naturally use real JSON booleans — comparing a JSON `false` against the
  // string `"false"` is always false, which silently ignored the setting.
  const getBool = (envKey, fileKey, defaultBool) => {
    const v = get(envKey, fileKey, defaultBool);
    return typeof v === "boolean" ? v : String(v) === "true";
  };

  const getList = (envKey, fileKey) => {
    const raw = get(envKey, fileKey, null);
    if (!raw) return [];
    try {
      const parsed = typeof raw === "string" ? JSON.parse(raw) : raw;
      return Array.isArray(parsed) ? parsed : [];
    } catch (e) {
      console.warn(`[config] Failed to parse ${envKey}:`, e.message);
      return [];
    }
  };

  const exsiemUrl = get("EXSIEM_URL", "url", null);
  if (!exsiemUrl) {
    console.error("[config] EXSIEM_URL is required. Set it via env or agent-config.json.");
    process.exit(1);
  }

  // A per-agent key OR a fleet enrollment token is required — one of the two,
  // never neither.
  //
  // The enrollment token is how a single deployment artifact (one MSI pushed by
  // GPO/Intune/SCCM to a whole OU) onboards many machines: with no apiKey but a
  // token present, the agent calls POST /api/agents/enroll once on first boot,
  // is issued its OWN unique key, and persists it to agent-config.json. Every
  // boot after that finds the key and never enrols again — which is what stops
  // a reboot from draining a token's maxUses.
  const apiKey = get("EXSIEM_API_KEY", "apiKey", null);
  const enrollToken = get("EXSIEM_ENROLL_TOKEN", "enrollToken", null);
  if (!apiKey && !enrollToken) {
    console.error("[config] EXSIEM_API_KEY or EXSIEM_ENROLL_TOKEN is required. Set one via env or agent-config.json.");
    process.exit(1);
  }

  const logSources = getList("LOG_SOURCES", "logSources");
  const fimPathsConfigured = getList("FIM_PATHS", "fimPaths");
  const fimPaths = fimPathsConfigured.length > 0 ? fimPathsConfigured : (DEFAULT_FIM_PATHS[PLATFORM] || []);

  // Registry key paths are full of backslashes, so the env form is
  // SEMICOLON-separated (registry paths never contain semicolons) rather
  // than JSON: REGISTRY_PATHS="HKLM\...\Run;HKCU\...\Run".
  // agent-config.json and remote config use a real JSON string array.
  // Unset means the built-in persistence-key defaults; explicitly empty
  // ([] in JSON, or REGISTRY_PATHS="") disables registry FIM.
  const getRegistryPaths = () => {
    const raw = get("REGISTRY_PATHS", "registryPaths", undefined);
    if (raw === undefined || raw === null) return DEFAULT_REGISTRY_PATHS.slice();
    if (Array.isArray(raw)) {
      return raw.filter((p) => typeof p === "string" && p.trim()).map((p) => p.trim());
    }
    return String(raw).split(";").map((s) => s.trim()).filter(Boolean);
  };

  return {
    url: exsiemUrl.replace(/\/$/, ""),
    apiKey,
    // Consumed once by ensureEnrolled() at startup and then irrelevant. Never
    // sent anywhere except the enrollment call itself.
    enrollToken,
    tenantId: get("EXSIEM_TENANT_ID", "tenantId", null),
    intervalSecs: parseInt(get("AGENT_INTERVAL", "intervalSecs", "30"), 10),
    hostname: get("AGENT_HOSTNAME", "hostname", os.hostname()),
    logSources,
    syslogPort: parseInt(get("SYSLOG_PORT", "syslogPort", "514"), 10),
    enableSyslog: getBool("ENABLE_SYSLOG", "enableSyslog", false),
    // Windows Event Log CHANNEL collection (see exsiem-winlog.js). Distinct from
    // the Security-log polls the identity/credguard/proctree modules run: this
    // tails whole channels — System and Application at Warning and worse,
    // PowerShell, Defender, Task Scheduler and WinRM in full — against a
    // persisted per-channel EventRecordID cursor. Windows-only; a no-op
    // elsewhere. ON by default: the channels it ships are the ones a Windows
    // analyst asks for after an alert, and the level floor keeps the volume
    // honest. WINLOG_CHANNELS replaces the list ("Name" or "Name|<XPath>").
    enableWinEventLog: getBool("ENABLE_WIN_EVENTLOG", "enableWinEventLog", true),
    winlogChannels: getList("WINLOG_CHANNELS", "winlogChannels"),
    winlogPollSecs: parseInt(get("WINLOG_POLL_SECS", "winlogPollSecs", "60"), 10),
    winlogMaxEventsPerPoll: parseInt(get("WINLOG_MAX_EVENTS_PER_POLL", "winlogMaxEventsPerPoll", "400"), 10),
    winlogMaxEventsPerSec: parseInt(get("WINLOG_MAX_EVENTS_PER_SEC", "winlogMaxEventsPerSec", "50"), 10),
    // Linux journald / macOS unified-log collection (see exsiem-oslog.js). The
    // agent tails FILES, and a host without rsyslog — Fedora, RHEL, most minimal
    // cloud images — has none of the files to tail, so it shipped no OS logs at
    // all. ON by default, at warning-and-worse plus an allowlist of units where
    // any priority matters (sshd, sudo, systemd, cron, the firewall). A no-op on
    // Windows, and on a host with no journalctl.
    enableOsLog: getBool("ENABLE_OS_LOG", "enableOsLog", true),
    osLogPriority: parseInt(get("OS_LOG_PRIORITY", "osLogPriority", "4"), 10),
    osLogUnits: getList("OS_LOG_UNITS", "osLogUnits"),
    osLogPollSecs: parseInt(get("OS_LOG_POLL_SECS", "osLogPollSecs", "60"), 10),
    osLogMaxEventsPerPoll: parseInt(get("OS_LOG_MAX_EVENTS_PER_POLL", "osLogMaxEventsPerPoll", "500"), 10),
    osLogMaxEventsPerSec: parseInt(get("OS_LOG_MAX_EVENTS_PER_SEC", "osLogMaxEventsPerSec", "50"), 10),
    // Resource budget (see exsiem-budget.js). Only the disk spool was capped:
    // a file-integrity walk over a large tree, an inventory enumeration or a
    // configuration assessment ran flat out, which on a busy host is a core
    // pinned for a minute. agentCpuPercent paces those scans against MEASURED
    // CPU time (100 = no pacing); agentMaxMemoryMb skips a heavy scan rather
    // than have it killed halfway, which would read as a set of deletions;
    // agentNiceness lowers scheduling priority (0 = leave it alone, and only
    // LOWERING is possible without privilege).
    agentCpuPercent: parseInt(get("AGENT_CPU_PERCENT", "agentCpuPercent", "40"), 10),
    agentMaxMemoryMb: parseInt(get("AGENT_MAX_MEMORY_MB", "agentMaxMemoryMb", "512"), 10),
    agentNiceness: parseInt(get("AGENT_NICENESS", "agentNiceness", "0"), 10),
    // Realtime file integrity (see exsiem-fimwatch.js). The walk is a five-minute
    // window in which a web shell can be dropped, used and deleted leaving only a
    // deletion behind. The watcher closes that window; the walk STAYS as the
    // reconciliation pass (deletions, anything missed while the agent was down,
    // anything the kernel dropped under load).
    enableFimRealtime: getBool("ENABLE_FIM_REALTIME", "enableFimRealtime", true),
    fimDebounceMs: parseInt(get("FIM_DEBOUNCE_MS", "fimDebounceMs", "1000"), 10),
    fimMaxWatchedDirs: parseInt(get("FIM_MAX_WATCHED_DIRS", "fimMaxWatchedDirs", "2000"), 10),
    // Embedded OpenTelemetry (OTLP/HTTP) receiver (see exsiem-otlp.js). Turns the
    // agent into a local OTLP collector: apps/SDKs on this host POST native OTLP
    // (JSON or protobuf) to /v1/{logs,metrics,traces} and it rides the agent's
    // durable spool → /api/agents/logs like every other collected event. OFF BY
    // DEFAULT — opt-in. Binds LOOPBACK by default (otlpBind); a non-loopback bind
    // exposes the port off-host and is warned at boot. otlpPort floors at 1 and
    // the default 4318 is the OTLP/HTTP standard. otlpMaxBodyMb caps a single
    // request (matches the server's 16 MB OTLP limit).
    enableOtlp: getBool("ENABLE_OTLP", "enableOtlp", false),
    otlpPort: Math.max(1, parseInt(get("OTLP_PORT", "otlpPort", "4318"), 10) || 4318),
    otlpBind: get("OTLP_BIND", "otlpBind", "127.0.0.1"),
    otlpMaxBodyMb: Math.max(1, parseInt(get("OTLP_MAX_BODY_MB", "otlpMaxBodyMb", "16"), 10) || 16),
    // Credential for the local OTLP receiver. Local-only (never a REMOTE_CONFIG_KEY):
    // it is the control that makes an off-host bind safe, so the server must not set it.
    otlpAuthToken: get("OTLP_AUTH_TOKEN", "otlpAuthToken", null),
    enableProcessMonitor: getBool("ENABLE_PROCESS_MONITOR", "enableProcessMonitor", true),
    // Process-EXECUTION telemetry + process-tree lineage (see exsiem-proctree.js).
    // Unlike enableProcessMonitor (which SAMPLES the live process list on the
    // metrics interval and misses short-lived processes), this streams every new
    // process exec with its parent chain / command line / user. Source per OS:
    // Linux+auditd (execve rule, catches sub-interval procs) → else /proc poll;
    // Windows 4688 (+ Sysmon 1); macOS ps-diff (best-effort). OFF BY DEFAULT —
    // opt-in. procExecPollSecs drives the /proc + ps poll fallbacks (auditd/
    // eventlog use their own tail); it floors at 2s so a config can't hot-spin it.
    enableProcessExec: getBool("ENABLE_PROCESS_EXEC", "enableProcessExec", false),
    procExecPollSecs: Math.max(2, parseInt(get("PROC_EXEC_POLL_SECS", "procExecPollSecs", "5"), 10) || 5),
    // Credential-theft / memory-access detection (MITRE T1003; see
    // exsiem-credguard.js). Detects LSASS memory reads (Windows Sysmon EventID 10
    // ProcessAccess / Security 4656+4663, and SAM/reg-save/procdump/tool cmdlines
    // via 4688+Sysmon 1), and on Linux ptrace/process_vm_readv + /etc/shadow reads
    // via an auditd rule set (key exsiem_cred, coexists with exsiem_fim/exsiem_exec)
    // plus /proc-mem & tool cmdline heuristics; macOS is cmdline-heuristics only.
    // Each finding maps to a T1003 sub-technique and is fed through pre-detection.
    // OFF BY DEFAULT — opt-in. credGuardPollSecs drives the Linux/macOS cmdline
    // ps-diff poll (Windows/auditd self-drive their own tail/poll); it floors at
    // 10s so a config can't hot-spin it. credSignatures ADD to the built-in
    // cmdline signatures; credLsassWhitelist ADDS benign LSASS accessors to the
    // built-in whitelist (both merged, never replacing the built-ins).
    enableCredentialGuard: getBool("ENABLE_CREDENTIAL_GUARD", "enableCredentialGuard", false),
    credGuardPollSecs: Math.max(10, parseInt(get("CRED_GUARD_POLL_SECS", "credGuardPollSecs", "30"), 10) || 30),
    credSignatures: getList("CRED_SIGNATURES", "credSignatures"),
    credLsassWhitelist: getList("CRED_LSASS_WHITELIST", "credLsassWhitelist"),
    // Persistence / autoruns change monitoring (MITRE Persistence TA0003; see
    // exsiem-persist.js). Enumerates the OS autostart surfaces every poll and
    // reports NEW/CHANGED (warning) or REMOVED (info) autorun entries against a
    // FIM-style baseline: Linux crontabs + cron.d/run-parts (T1053.003), systemd
    // services (T1543.002) + timers (T1053.006), rc.local (T1037.004) and shell
    // init profiles (T1546.004); Windows Run/RunOnce keys + Startup folder
    // (T1547.001), scheduled tasks (T1053.005), services (T1543.003) and
    // Winlogon/IFEO (T1546.012); macOS LaunchAgents/LaunchDaemons (T1543.001) +
    // login items (T1547.015). Each change maps to a MITRE (sub-)technique and is
    // fed through pre-detection. Read-only enumeration, poll-driven. OFF BY
    // DEFAULT — opt-in. persistPollSecs floors at 30s so a config can't hot-spin it.
    enablePersistence: getBool("ENABLE_PERSISTENCE", "enablePersistence", false),
    persistPollSecs: Math.max(30, parseInt(get("PERSIST_POLL_SECS", "persistPollSecs", "300"), 10) || 300),
    // Identity / local-account & logon-activity monitoring (MITRE T1136 Create
    // Account / T1098 Account Manipulation / T1078 Valid Accounts / T1548 Sudo;
    // see exsiem-identity.js). Enumerates the identity surfaces every poll and
    // reports NEW/CHANGED (warning; error for the highest-signal cases) or
    // REMOVED (info) accounts/keys/grants against a FIM-style baseline: Linux
    // /etc/passwd users (T1136.001), UID→0 & nologin→shell escalations
    // (T1078.003), privileged-group membership (T1098), sudoers NOPASSWD grants
    // (T1548.003) and SSH authorized_keys (T1098.004); Windows net user +
    // Administrators diff (T1136.001/T1098) plus a Security event-log poll (4720/
    // 4722/4724/4728/4732/4672); macOS dscl users + admin group (T1136.001/
    // T1098). Each change maps to a MITRE (sub-)technique and is fed through
    // pre-detection. Read-only enumeration, poll-driven. OFF BY DEFAULT — opt-in.
    // identityPollSecs floors at 30s so a config can't hot-spin it.
    enableIdentity: getBool("ENABLE_IDENTITY", "enableIdentity", false),
    identityPollSecs: Math.max(30, parseInt(get("IDENTITY_POLL_SECS", "identityPollSecs", "300"), 10) || 300),
    // Removable-media / USB storage monitoring (MITRE T1091 Replication Through
    // Removable Media / T1200 Hardware Additions / T1025 Data from Removable
    // Media / T1052.001 Exfiltration over USB; see exsiem-usbmon.js). Enumerates
    // the removable-storage surfaces every poll and reports ATTACHED (warning) or
    // REMOVED (info) devices against a FIM-style baseline: Linux /sys/block
    // removable devices cross-referenced with /proc/mounts; Windows removable
    // logical disks via Get-CimInstance (DriveType=2); macOS /Volumes + diskutil.
    // Each device maps to a MITRE technique (T1091 default). This is an insider-
    // threat / DLP / malware-via-USB dimension no other module covers. Read-only
    // enumeration, poll-driven. OFF BY DEFAULT — opt-in. usbMonPollSecs floors at
    // 15s so a config can't hot-spin it.
    enableUsbMonitor: getBool("ENABLE_USB_MONITOR", "enableUsbMonitor", false),
    usbMonPollSecs: Math.max(15, parseInt(get("USB_MON_POLL_SECS", "usbMonPollSecs", "60"), 10) || 60),
    // AI desktop/CLI client telemetry (exsiem-aiclient.js): the local session
    // transcripts, MCP stdio logs and MCP trust lists that AI clients write.
    // syncAiClient()/createAiClientCollector read these three keys, but until
    // this they were defined NOWHERE — not here, not in a push — so the collector
    // could never be enabled. OFF BY DEFAULT: reading a user's AI session
    // directory is an operator's decision. aiClientPollSecs floors at 30s;
    // aiClientCaptureToolInput opts in to raw tool arguments (prompt/response text
    // is never collected at any setting — see the module header).
    enableAiClientMonitor: getBool("ENABLE_AI_CLIENT_MONITOR", "enableAiClientMonitor", false),
    aiClientPollSecs: Math.max(30, parseInt(get("AI_CLIENT_POLL_SECS", "aiClientPollSecs", "120"), 10) || 120),
    aiClientCaptureToolInput: getBool("AI_CLIENT_CAPTURE_TOOL_INPUT", "aiClientCaptureToolInput", false),
    // Endpoint deception (exsiem-decoy.js): decoy TCP listeners on ports nothing
    // legitimate serves ("port=persona" list; personas telnet/ssh/http/redis/
    // generic) plus watched canary bait files. Any touch emits a critical
    // source:'decoy' event the server routes into the deception engine (the trap
    // auto-registers as a honeypot and fires the same alert path as server-side
    // traps). Connections to these ports have no benign explanation, so this is
    // the highest-signal module in the agent — and still OFF BY DEFAULT, because
    // opening listeners and planting files on a host is an operator's decision.
    enableDecoy: getBool("ENABLE_DECOY", "enableDecoy", false),
    decoyPorts: get("DECOY_PORTS", "decoyPorts", "2323=telnet,8087=http"),
    decoyFiles: get("DECOY_FILES", "decoyFiles", ""),
    decoyMaxEventsPerMin: Math.max(1, parseInt(get("DECOY_MAX_EVENTS_PER_MIN", "decoyMaxEventsPerMin", "30"), 10) || 30),
    // Host-firewall change monitoring (MITRE T1562.004 Impair Defenses: Disable or
    // Modify System Firewall; see exsiem-fwmon.js). Snapshots the firewall posture
    // every poll and reports against a FIM-style baseline: the firewall DISABLED
    // (error) or RE-ENABLED (info) per profile/backend, and inbound ALLOW rules
    // ADDED / REMOVED (warning/info). Backends: Linux ufw / iptables / firewalld;
    // Windows netsh advfirewall (per-profile state + inbound rules); macOS
    // socketfilterfw + pfctl (best-effort). Disabling the host firewall or opening
    // an inbound hole is a classic defense-evasion / backdoor-exposure move no
    // other module covers. Read-only enumeration, poll-driven, does NOT feed
    // pre-detection. OFF BY DEFAULT — opt-in. fwMonPollSecs floors at 30s so a
    // config can't hot-spin it.
    enableFirewallMonitor: getBool("ENABLE_FIREWALL_MONITOR", "enableFirewallMonitor", false),
    fwMonPollSecs: Math.max(30, parseInt(get("FIREWALL_MON_POLL_SECS", "fwMonPollSecs", "120"), 10) || 120),
    // Loaded kernel-module / driver monitoring (MITRE T1547.006 Boot or Logon
    // Autostart Execution: Kernel Modules and Extensions; T1014 Rootkit; T1068
    // Exploitation for Privilege Escalation; see exsiem-kmod.js). Enumerates the
    // loaded ring-0 module surface every poll and reports against a FIM-style
    // baseline: a module/driver newly LOADED (warning, escalated to error when it
    // is unsigned / out-of-tree / tainted — the rootkit / BYOVD shape) or UNLOADED
    // (info). Sources: Linux /proc/modules (+ /sys/module/<name>/taint); Windows
    // driverquery /v /fo csv (kernel-type drivers); macOS kextstat (best-effort).
    // A loaded module is not a process, so — like the USB / firewall monitors — it
    // does NOT feed pre-detection. Read-only enumeration, poll-driven. OFF BY
    // DEFAULT — opt-in. kernelMonPollSecs floors at 30s so a config can't hot-spin
    // it.
    enableKernelMonitor: getBool("ENABLE_KERNEL_MONITOR", "enableKernelMonitor", false),
    kernelMonPollSecs: Math.max(30, parseInt(get("KERNEL_MON_POLL_SECS", "kernelMonPollSecs", "120"), 10) || 120),
    // DNS-activity monitoring (MITRE T1568.002 Domain Generation Algorithms;
    // T1048.003 Exfiltration Over Unencrypted Non-C2 Protocol; T1071.004
    // Application Layer Protocol: DNS; see exsiem-dnsmon.js). Observes the domains
    // the host resolves and emits ONLY the ones a pure heuristic flags as DGA /
    // DNS-tunneling / DNS-exfil / DNS-C2 — a benign lookup produces no event, so
    // the SIEM is never flooded. Sources: Windows `ipconfig /displaydns`; Linux a
    // configurable dnsmasq-style query log (dnsQueryLogPath — honest note: Linux
    // has NO usable source and emits nothing until an admin points this at a DNS
    // query log); macOS dscacheutil (best-effort). dnsBlocklist merges an
    // admin/server-pushed list of known-bad domains (highest signal). A resolved
    // domain is not a process, so — like the USB / firewall / kernel monitors — it
    // does NOT feed pre-detection. Read-only, poll-driven. OFF BY DEFAULT — opt-in.
    // dnsMonPollSecs floors at 15s so a config can't hot-spin it.
    enableDnsMonitor: getBool("ENABLE_DNS_MONITOR", "enableDnsMonitor", false),
    dnsMonPollSecs: Math.max(15, parseInt(get("DNS_MON_POLL_SECS", "dnsMonPollSecs", "60"), 10) || 60),
    dnsQueryLogPath: get("DNS_QUERY_LOG_PATH", "dnsQueryLogPath", null),
    dnsBlocklist: getList("DNS_BLOCKLIST", "dnsBlocklist"),
    // Cryptominer / resource-hijacking monitoring (MITRE T1496 Resource Hijacking;
    // see exsiem-cryptomine.js). Enumerates processes with their %CPU and emits ONLY
    // on a real signal — a curated miner-behavior signature (name/cmdline: xmrig,
    // cpuminer, a stratum+tcp:// pool URL, a --donate-level flag, …) which fires
    // regardless of CPU, OR a process sustained above cryptoCpuThreshold% for
    // cryptoMonPollSecs polls FROM a suspicious exe path (/tmp, /dev/shm, /var/tmp,
    // a hidden dir, a `(deleted)` inode — the fileless miner shape). Sustained high
    // CPU on a BENIGN path NEVER emits, so a busy compiler/db/encoder is not flagged
    // (deliberately LOW false positives). Sources: Linux /proc/<pid> stat+cmdline
    // %CPU delta; Windows Win32_PerfFormattedData_PerfProc_Process (Name match only);
    // macOS ps pcpu. minerSignatures merges an admin/server-pushed list of extra
    // name/cmdline substrings with the built-ins. A mining verdict is not a process/
    // connection, so — like the USB / firewall / kernel / DNS monitors — it does NOT
    // feed pre-detection. Read-only, poll-driven. OFF BY DEFAULT — opt-in.
    // cryptoMonPollSecs floors at 30s so a config can't hot-spin it.
    // The local agent console (exsiem-console.js): a page on 127.0.0.1, at a
    // port the kernel chooses unless localConsolePort names one, usable only
    // with the key in the root-only console.json. Local-only (never pushed): it
    // is about this machine's own listeners.
    enableLocalConsole: getBool("ENABLE_LOCAL_CONSOLE", "enableLocalConsole", true),
    localConsolePort: Math.min(65535, Math.max(0, parseInt(get("LOCAL_CONSOLE_PORT", "localConsolePort", "0"), 10) || 0)),
    enableCryptominerMonitor: getBool("ENABLE_CRYPTOMINER_MONITOR", "enableCryptominerMonitor", false),
    cryptoMonPollSecs: Math.max(30, parseInt(get("CRYPTO_MON_POLL_SECS", "cryptoMonPollSecs", "60"), 10) || 60),
    cryptoCpuThreshold: Math.min(100, Math.max(1, parseInt(get("CRYPTO_CPU_THRESHOLD", "cryptoCpuThreshold", "85"), 10) || 85)),
    minerSignatures: getList("MINER_SIGNATURES", "minerSignatures"),
    // Kernel-level telemetry (Wave K-0 — GATED, OFF BY DEFAULT). This consumes an
    // OPTIONAL native kernel-telemetry SIDECAR (Go CO-RE eBPF on Linux, .NET-AOT
    // ETW on Windows) that streams normalized NDJSON kernel events into the agent's
    // existing enqueue() + pre-detection path — closing proctree's between-poll gap
    // in real time. The Node core stays pure-JS/zero-dep; the compiled sidecars are
    // a documented FUTURE phase and are NOT bundled. With no sidecar configured or
    // present this is a SILENT, SAFE NO-OP — the agent stays on userland polling
    // (graceful degradation). kernelTelemetrySidecarPath points at the verified
    // sidecar binary; kernelTelemetryEvents optionally restricts which event `t`
    // types are consumed. See docs/KERNEL_TELEMETRY_SCOPING.md.
    enableKernelTelemetry: getBool("ENABLE_KERNEL_TELEMETRY", "enableKernelTelemetry", false),
    kernelTelemetrySidecarPath: get("KERNEL_TELEMETRY_SIDECAR_PATH", "kernelTelemetrySidecarPath", null),
    kernelTelemetryEvents: getList("KERNEL_TELEMETRY_EVENTS", "kernelTelemetryEvents"),
    // Optional integrity pin (hex sha256) the sidecar binary must match before
    // the agent will execute it — sourced from the server's signed add-ons
    // manifest (GET /api/agents/addons). Empty = no pin (spawns unverified).
    kernelTelemetrySidecarSha256: get("KERNEL_TELEMETRY_SIDECAR_SHA256", "kernelTelemetrySidecarSha256", null),
    // Turnkey provisioning: when on (and kernel telemetry is enabled), the agent
    // fetches the signed add-ons manifest, downloads the sidecar matching this
    // host's os/arch into INSTALL_DIR, verifies its sha256, and auto-wires the
    // verified path + pin — no manual binary placement. Off by default.
    kernelTelemetryAutoProvision: getBool("KERNEL_TELEMETRY_AUTO_PROVISION", "kernelTelemetryAutoProvision", false),
    // Explicit, informed waiver of the add-ons manifest signature requirement. Default
    // false = auto-provisioning refuses an unsigned manifest (the binary it names runs as
    // root). Local-only by design — see the REMOTE_CONFIG_KEYS note on updateVerifyToken.
    kernelTelemetryAllowUnsignedManifest: getBool(
      "KERNEL_TELEMETRY_ALLOW_UNSIGNED_MANIFEST", "kernelTelemetryAllowUnsignedManifest", false,
    ),
    fimPaths,
    fimIntervalSecs: parseInt(get("FIM_INTERVAL_SECS", "fimIntervalSecs", "300"), 10),
    enableFim: getBool("ENABLE_FIM", "enableFim", true),
    // Configuration Assessment (SCA) — off by default until an admin opts in
    // centrally; see pullRemoteConfig().
    enableSca: getBool("ENABLE_SCA", "enableSca", false),
    scaIntervalSecs: parseInt(get("SCA_INTERVAL_SECS", "scaIntervalSecs", "86400"), 10),
    // Defaults to the baseline for THIS platform. Without a default, turning
    // "Enable compliance benchmark scanning" on in the UI did nothing at all:
    // scanSca returns immediately on an empty list, so the switch reported
    // itself as on while assessing zero checks. Server/UI config still wins.
    scaPolicies: withDefault(getList("SCA_POLICIES", "scaPolicies"), DEFAULT_SCA_POLICIES[PLATFORM] || DEFAULT_SCA_POLICIES.linux),
    // Asset inventory is ON by default: it is what the server matches against
    // vulnerability data, so with it off an installed agent never found a
    // single vulnerability until someone found the switch. Once a day, native
    // commands only (exsiem-inventory.js); ENABLE_INVENTORY=false or the
    // Configure dialog turns it off.
    enableInventory: getBool("ENABLE_INVENTORY", "enableInventory", true),
    inventoryIntervalSecs: parseInt(get("INVENTORY_INTERVAL_SECS", "inventoryIntervalSecs", "86400"), 10),
    // Application-dependency (SCA) scanning: walk deployed code roots for
    // lockfiles and report {name, version, ecosystem} for OSV CVE matching.
    // Off by default; piggybacks on the inventory scan. depScanPaths empty
    // means the module's per-platform defaults.
    enableDepScan: getBool("ENABLE_DEP_SCAN", "enableDepScan", false),
    depScanPaths: getList("DEP_SCAN_PATHS", "depScanPaths"),
    // Rootkit & anomaly checks (rootcheck) — off by default, same opt-in
    // model as SCA/inventory. Interval floor of 300s (the SUID find walk is
    // not free); rootcheckPaths empty means the module's default path list.
    enableRootcheck: getBool("ENABLE_ROOTCHECK", "enableRootcheck", false),
    rootcheckIntervalSecs: Math.max(300, parseInt(get("ROOTCHECK_INTERVAL_SECS", "rootcheckIntervalSecs", "3600"), 10) || 3600),
    rootcheckPaths: getList("ROOTCHECK_PATHS", "rootcheckPaths"),
    // FIM who-data: Linux-only attribution of FIM changes via auditd watch
    // rules. Off by default; only meaningful with FIM on. Requires auditd —
    // when absent the agent logs once and FIM runs without attribution.
    enableWhodata: getBool("ENABLE_WHODATA", "enableWhodata", false),
    // Windows registry FIM (win32 only; silently inert elsewhere). Polled
    // on the FIM interval and gated by enableFim like the file scan.
    registryPaths: getRegistryPaths(),
    // Active Response — server-commanded privileged actions (block IP, kill
    // process, disable user, isolate host). OFF BY DEFAULT: must be explicitly
    // enabled, and the agent must run as root/Administrator to execute. The
    // poll interval floors at 10s so a compromised config can't hot-spin it.
    enableActiveResponse: getBool("ENABLE_ACTIVE_RESPONSE", "enableActiveResponse", false),
    actionPollSecs: Math.max(10, parseInt(get("ACTION_POLL_SECS", "actionPollSecs", "30"), 10) || 30),
    // Live Query — osquery-style on-demand READ-ONLY interrogation (see
    // exsiem-livequery.js). An analyst asks a live endpoint a one-shot question
    // (processes, connections, a file + its hash, an installed package, …) and
    // gets rows back within one poll interval. OFF BY DEFAULT: must be
    // explicitly enabled. READ-ONLY allowlist only — no arbitrary command exec.
    // The poll interval floors at 10s so a compromised config can't hot-spin it.
    enableLiveQuery: getBool("ENABLE_LIVE_QUERY", "enableLiveQuery", false),
    queryPollSecs: Math.max(10, parseInt(get("QUERY_POLL_SECS", "queryPollSecs", "30"), 10) || 30),
    // On-endpoint threat scanning of FIM-flagged files against known-bad hash
    // lists + a built-in YARA-subset engine (see exsiem-threatscan.js). Off by
    // default; piggybacks the FIM scan (only added/modified watched files).
    // Hash lists and YARA-JSON rules arrive from agent config AND are pulled
    // from the server (GET /api/agents/threat-rules) and merged. The size cap
    // floors at 4 KB so content matching always reads at least a page.
    enableThreatScan: getBool("ENABLE_THREAT_SCAN", "enableThreatScan", false),
    threatScanMaxBytes: Math.max(4096, parseInt(get("THREAT_SCAN_MAX_BYTES", "threatScanMaxBytes", "10485760"), 10) || 10485760),
    threatHashes: getList("THREAT_HASHES", "threatHashes"),
    threatYaraRules: getList("THREAT_YARA_RULES", "threatYaraRules"),
    // Agent-side pre-detection: a local compiled detection engine (see
    // exsiem-predetect.js) that flags high-confidence threats ON THE ENDPOINT —
    // even when the manager is unreachable — by evaluating detection rules
    // against new processes and tailed log lines. ON BY DEFAULT: it replaces the
    // formerly-hardcoded process patterns (shipped now as built-in rules), so
    // out-of-the-box behavior is preserved. Rules come from those built-ins PLUS
    // the server (GET /api/agents/detection-rules) PLUS any inline list here.
    enableLocalDetection: getBool("ENABLE_LOCAL_DETECTION", "enableLocalDetection", true),
    localDetectionRules: getList("LOCAL_DETECTION_RULES", "localDetectionRules"),
    // Inline prevention (Tier 1): "detect" (default — log only, never touch the
    // endpoint) or "enforce" (honor rule `response` block/quarantine/kill). Hard-
    // gated so an operator must consciously arm on-device blocking.
    preventionMode: get("EXSIEM_PREVENTION_MODE", "preventionMode", "detect"),
    // Edge log pipeline (see exsiem-logpipe.js): an ordered drop/sample/redact/
    // enrich rule set that runs INSIDE enqueue() BEFORE events ship, so a noisy
    // host stops flooding the SIEM (cost + bandwidth + storage). OFF BY DEFAULT
    // — disabled means pure passthrough, ZERO behavior change. Rules come from
    // this inline list PLUS the server (GET /api/agents/log-pipeline), merged.
    // The agent's OWN operational/health events always bypass the pipeline.
    enableLogPipeline: getBool("ENABLE_LOG_PIPELINE", "enableLogPipeline", false),
    logPipelineRules: getList("LOG_PIPELINE_RULES", "logPipelineRules"),
    // Network connection monitoring + C2 beaconing detection (see
    // exsiem-netmon.js). Enumerates live connections each cycle, reports NEW
    // external connections, flags possible beaconing, and evaluates every
    // connection against the pre-detection engine's connection-target rules.
    // OFF BY DEFAULT — same opt-in model as rootcheck/inventory. The interval
    // floors at 15s so a compromised config can't hot-spin the enumeration.
    // netMonitorIncludeInternal also reports new connections to RFC1918 /
    // link-local peers (loopback is always skipped).
    enableNetworkMonitor: getBool("ENABLE_NETWORK_MONITOR", "enableNetworkMonitor", false),
    netMonitorIntervalSecs: Math.max(15, parseInt(get("NET_MONITOR_INTERVAL_SECS", "netMonitorIntervalSecs", "60"), 10) || 60),
    netMonitorIncludeInternal: getBool("NET_MONITOR_INCLUDE_INTERNAL", "netMonitorIncludeInternal", false),
    // Container / Docker runtime monitoring (see exsiem-container.js). Each cycle
    // it enumerates running containers from docker/podman/nerdctl, flags risky
    // configurations (--privileged, host net/pid, docker.sock mounted, root user,
    // dangerous capabilities), reports start/stop lifecycle changes, and feeds
    // every container through the pre-detection engine's container-target rules.
    // OFF BY DEFAULT — same opt-in model as rootcheck/netmon. The interval floors
    // at 30s so a compromised config can't hot-spin the enumeration. With no
    // reachable runtime the monitor disables itself honestly (logs once).
    enableContainerMonitor: getBool("ENABLE_CONTAINER_MONITOR", "enableContainerMonitor", false),
    containerMonitorIntervalSecs: Math.max(30, parseInt(get("CONTAINER_MONITOR_INTERVAL_SECS", "containerMonitorIntervalSecs", "120"), 10) || 120),
    // Signed agent self-upgrade (see exsiem-selfupdate.js). OFF BY DEFAULT — it
    // replaces the running agent binaries, so it must be explicitly opted in
    // (per-agent, or fleet-wide via a group template). The check interval floors
    // at 300s. updateVerifyToken is an OPTIONAL pre-shared secret (== the
    // server's HMAC signing key) that enables end-to-end manifest signature
    // verification; the default path is sha256-per-file + TLS.
    enableAutoUpgrade: getBool("ENABLE_AUTO_UPGRADE", "enableAutoUpgrade", false),
    // Whether this agent accepts an operator-issued "Update agent" from the
    // console. ON by default, unlike enableAutoUpgrade: the two answer different
    // questions. enableAutoUpgrade is "may this agent replace itself on a timer,
    // unattended" — a real risk on a locked-down host, so opt-in. This is "may a
    // named admin, over the authenticated channel that can already isolate this
    // host, ask it to upgrade" — which is strictly less powerful than the
    // containment commands the same channel carries, and is the difference
    // between a fleet that can be patched from the console and one that cannot.
    enableRemoteUpgrade: getBool("ENABLE_REMOTE_UPGRADE", "enableRemoteUpgrade", true),
    upgradeCheckSecs: Math.max(300, parseInt(get("UPGRADE_CHECK_SECS", "upgradeCheckSecs", "3600"), 10) || 3600),
    updateVerifyToken: get("UPDATE_VERIFY_TOKEN", "updateVerifyToken", null),
    // Outbound proxy. Left unset the agent uses HTTPS_PROXY/HTTP_PROXY/NO_PROXY
    // like everything else on the box; set here it wins, because a service
    // started by systemd or a scheduled task often has no environment at all and
    // the config file has to be able to say it on its own.
    proxyUrl: get("EXSIEM_PROXY", "proxyUrl", null),
    noProxy: get("NO_PROXY", "noProxy", null),
    // Tamper RESISTANCE, distinct from exsiem-selfprotect.js's tamper EVIDENCE:
    // check that the thing which starts this agent still exists, and put it back.
    // On by default — the attack it closes (`schtasks /delete`, `systemctl
    // disable`) costs one line and leaves the agent running until the next
    // reboot, so nothing looks wrong until the endpoint simply never returns.
    enableWatchdog: getBool("ENABLE_WATCHDOG", "enableWatchdog", true),
    watchdogIntervalSecs: Math.max(60, parseInt(get("WATCHDOG_INTERVAL_SECS", "watchdogIntervalSecs", "300"), 10) || 300),
    // Local-only, like every other secret here: never pushed from the server.
    uninstallToken: get("EXSIEM_UNINSTALL_TOKEN", "uninstallToken", null),
    // Explicit, informed waiver of the upgrade-manifest signature requirement.
    // Default false = self-upgrade REFUSES an unsigned manifest (the files it
    // names replace this runtime and run as root). Local-only by design, like
    // kernelTelemetryAllowUnsignedManifest — see the REMOTE_CONFIG_KEYS note.
    allowUnsignedUpgrade: getBool("ALLOW_UNSIGNED_UPGRADE", "allowUnsignedUpgrade", false),
    // Agent self-protection / anti-tamper (see exsiem-selfprotect.js). Detects
    // and REPORTS tampering with the agent's own runtime files or config, and
    // records deliberate stops / unclean (kill -9) terminations. OFF BY DEFAULT
    // — opt-in (recommended ON in a hardened deployment). The check interval
    // floors at 30s so a compromised config can't hot-spin the re-hashing.
    enableSelfProtection: getBool("ENABLE_SELF_PROTECTION", "enableSelfProtection", false),
    selfProtectionIntervalSecs: Math.max(30, parseInt(get("SELF_PROTECTION_INTERVAL_SECS", "selfProtectionIntervalSecs", "120"), 10) || 120),
    // Certificate-pinned auth (mTLS-style defense-in-depth; see exsiem-mtls.js).
    // OFF BY DEFAULT — opt-in. When on, the agent loads (or, if absent and
    // openssl is installed, generates) a client cert+key, presents it on HTTPS
    // requests, and self-enrolls its SHA-256 fingerprint with the SIEM so the
    // server pins it. Thereafter a stolen Bearer key ALONE is rejected. Cert/key
    // paths default next to the config; if openssl is absent and no cert files
    // exist, the agent logs once and stays Bearer-only (honest degradation).
    enableMtls: getBool("ENABLE_MTLS", "enableMtls", false),
    clientCertPath: get("CLIENT_CERT_PATH", "clientCertPath", path.join(process.cwd(), "agent-client-cert.pem")),
    clientKeyPath: get("CLIENT_KEY_PATH", "clientKeyPath", path.join(process.cwd(), "agent-client-key.pem")),
    // Server-identity verification for the agent→SIEM HTTPS channel. Historically
    // the agent set rejectUnauthorized:false ("accept any cert") to support
    // self-signed enterprise SIEMs — but that lets a network MITM impersonate the
    // SIEM, steal the Bearer key, and push arbitrary active-response actions.
    //   - serverCaPath: PEM CA/chain to trust (enables full verification).
    //   - serverFingerprint: sha256 hex of the server's leaf cert to pin (works
    //     with self-signed certs WITHOUT trusting any CA — recommended default).
    //   - tlsVerify: force verification against the system CA store.
    // If none are set the agent keeps the legacy accept-any behavior but logs a
    // prominent one-time warning so the insecure posture is never silent.
    serverCaPath: get("SERVER_CA_PATH", "serverCaPath", null),
    serverFingerprint: get("SERVER_FINGERPRINT", "serverFingerprint", null),
    tlsVerify: getBool("TLS_VERIFY", "tlsVerify", false),
    // Explicit opt-in to the legacy accept-any-certificate posture. Without this,
    // an https:// URL with no serverCaPath/serverFingerprint/tlsVerify now defaults
    // to full verification against the system CA store (see applyServerTls) instead
    // of silently trusting any cert — closing the manual-config MITM gap where a
    // hand-written config defaulted to rejectUnauthorized:false. Set to true only for
    // lab/self-signed use where pinning a serverFingerprint is not practical.
    tlsInsecure: getBool("TLS_INSECURE_SKIP_VERIFY", "tlsInsecure", false),
    // Multi-line event joining for tailed files (stack traces, wrapped dumps):
    // OFF by default — it changes event counts, so operators opt in per host or
    // via remote config. multilineStartPattern overrides the built-in heuristic
    // (a regex matching lines that START a new event).
    multilineJoin: getBool("MULTILINE_JOIN", "multilineJoin", false),
    multilineStartPattern: get("MULTILINE_START_PATTERN", "multilineStartPattern", null),
    // Cloud metadata / IMDS enrichment (see exsiem-cloudmeta.js). When on, the
    // agent probes the link-local Instance Metadata Service (AWS → GCP → Azure,
    // first responder wins), collects instance identity ONCE, stamps it onto
    // every reported event + the inventory + register/heartbeat, and flags the
    // IMDSv1-enabled misconfig on AWS. OFF BY DEFAULT — opt-in, matching the
    // other modules (it is pure context + fast, recommended ON in any cloud
    // deployment; see agent/README.md). On a non-cloud host it fails fast (the
    // link-local address is unreachable) and stays a pure no-op. The context is
    // refreshed on a long interval (default hourly, floor 300s) since instance
    // identity is stable but the IAM role / tags can rotate.
    enableCloudMetadata: getBool("ENABLE_CLOUD_METADATA", "enableCloudMetadata", false),
    cloudMetadataRefreshSecs: Math.max(300, parseInt(get("CLOUD_METADATA_REFRESH_SECS", "cloudMetadataRefreshSecs", "3600"), 10) || 3600),
    // Disk spool cap for undeliverable logs — 0 disables spooling entirely.
    queueMaxDiskMb: parseInt(get("QUEUE_MAX_DISK_MB", "queueMaxDiskMb", "50"), 10),
    // The server's Ed25519 agent-signing PUBLIC key (base64 SPKI) that upgrade
    // manifests, add-on manifests and actions are verified against on this
    // endpoint. The installer bakes it in; an agent installed without one pins
    // the key the server offers on first contact (see adoptServerIdentity).
    // LOCAL-ONLY, like updateVerifyToken: a server that could push it would be
    // choosing the key its own instructions are checked against. Rotation =
    // edit this file or reinstall; a remote push that carries it is tamper.
    serverSigningKey: get("EXSIEM_SERVER_SIGNING_KEY", "serverSigningKey", null),
    // This agent's server-side id — written to agent-config.json by enrollment,
    // and answered by register()/heartbeat. Actions are signed FOR an agent id,
    // so every signature is bound to this one (no cross-endpoint replay).
    agentId: typeof fileConfig.agentId === "string" && fileConfig.agentId ? fileConfig.agentId : null,
  };
}

// Default watch list of high-value config/auth files per platform — the kind
// of paths host-based file integrity tools commonly track; only paths that
// exist on the host are ever baselined.
// The SCA baseline shipped for each platform. server/agentInstaller.ts makes
// the same per-OS choice when provisioning the file; these two must agree, and
// tests/agent-sca-policy-per-os.test.ts pins that they do.
const DEFAULT_SCA_POLICIES = {
  linux: ["linux-baseline.json"],
  darwin: ["linux-baseline.json"],
  win32: ["windows-baseline.json"],
};

const withDefault = (list, fallback) => (Array.isArray(list) && list.length > 0 ? list : fallback.slice());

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

// Client-certificate handler for mTLS-style pinned auth. Instantiated in main()
// only when config.enableMtls is on; doRequest reads it to attach the client
// cert (over https) and/or the fingerprint header. Null = Bearer-only (default).
let mtls = null;

// ── Remote configuration ─────────────────────────────────────────────────────
// Fields the SIEM is allowed to push centrally (mirrors the server's
// updateAgentConfigSchema). Anything else in agent-config.json/env (url,
// apiKey, tenantId, hostname) stays purely local — never sent or persisted
// from a remote push.
const REMOTE_CONFIG_KEYS = [
  "fimPaths", "fimIntervalSecs", "enableFim", "intervalSecs", "logSources",
  "enableSyslog", "syslogPort", "enableProcessMonitor",
  // otlpBind is deliberately NOT remote-pushable: it is the network-EXPOSURE lever for a
  // listener running on the customer's host, so a server that could set it to 0.0.0.0
  // would be widening that host's attack surface on its own authority (same principle as
  // kernelTelemetryAutoProvision). It must come only from local env / agent-config.json.
  "enableOtlp", "otlpPort", "otlpMaxBodyMb",
  "enableProcessExec", "procExecPollSecs",
  "enableCredentialGuard", "credGuardPollSecs", "credSignatures", "credLsassWhitelist",
  "enablePersistence", "persistPollSecs",
  "enableIdentity", "identityPollSecs",
  "enableUsbMonitor", "usbMonPollSecs",
  "enableAiClientMonitor", "aiClientPollSecs", "aiClientCaptureToolInput",
  "enableDecoy", "decoyPorts", "decoyFiles", "decoyMaxEventsPerMin",
  "enableFirewallMonitor", "fwMonPollSecs",
  "enableKernelMonitor", "kernelMonPollSecs",
  "enableDnsMonitor", "dnsMonPollSecs", "dnsQueryLogPath", "dnsBlocklist",
  "enableCryptominerMonitor", "cryptoMonPollSecs", "cryptoCpuThreshold", "minerSignatures",
  // NOTE: kernelTelemetrySidecarPath and kernelTelemetrySidecarSha256 are
  // deliberately NOT remote-pushable. They are the verify-before-spawn integrity
  // pin for a root-privileged sidecar; accepting the path AND its expected hash
  // from the same server the gate is meant to distrust would let that server
  // re-point the sidecar at an arbitrary on-disk binary and supply a matching
  // hash. They must come only from local env / agent-config.json.
  //
  // kernelTelemetryAutoProvision is NOT remote-pushable for the SAME reason, by
  // proxy: turning it on makes provisionKTelemetry() fetch the addons manifest from
  // that same server and write the manifest's path + sha256 straight into the two
  // fields above (see provisionKTelemetry), then spawn the result as root. Leaving
  // it server-settable therefore handed the server exactly the capability the pin is
  // meant to deny — a stronger version of it, since the binary is fetched too — so a
  // rogue/compromised server could push {enableKernelTelemetry, kernelTelemetryAutoProvision}
  // and serve its own ELF for fleet-wide root RCE, with no operator action. Enabling
  // zero-touch root-binary delivery must be a LOCAL decision (env / agent-config.json);
  // it already defaults to false, so this removes a remote lever, not a local feature.
  // (enableKernelTelemetry stays pushable: on its own it only starts the consumer
  // against the LOCAL pin, and delivers no server-chosen binary.)
  "enableKernelTelemetry", "kernelTelemetryEvents",
  "enableSca", "scaIntervalSecs", "scaPolicies",
  "enableInventory", "inventoryIntervalSecs", "queueMaxDiskMb",
  "enableWinEventLog", "winlogChannels", "winlogPollSecs",
  "winlogMaxEventsPerPoll", "winlogMaxEventsPerSec",
  "enableOsLog", "osLogPriority", "osLogUnits", "osLogPollSecs",
  "osLogMaxEventsPerPoll", "osLogMaxEventsPerSec",
  "agentCpuPercent", "agentMaxMemoryMb",
  "enableFimRealtime", "fimDebounceMs", "fimMaxWatchedDirs",
  "enableDepScan", "depScanPaths",
  "enableRootcheck", "rootcheckIntervalSecs", "rootcheckPaths",
  "enableWhodata", "registryPaths",
  "enableActiveResponse", "actionPollSecs",
  "enableLiveQuery", "queryPollSecs",
  "enableThreatScan", "threatScanMaxBytes", "threatHashes", "threatYaraRules",
  "enableLocalDetection", "localDetectionRules", "preventionMode",
  "enableLogPipeline", "logPipelineRules",
  "enableNetworkMonitor", "netMonitorIntervalSecs", "netMonitorIncludeInternal",
  "enableContainerMonitor", "containerMonitorIntervalSecs",
  // NOTE: updateVerifyToken is deliberately NOT remote-pushable. It is the
  // operator's pre-shared HMAC secret that self-update uses to verify an upgrade
  // manifest was signed by the real SIEM — its whole purpose is to defend against
  // a malicious/impersonating server pushing root-privileged binaries. Accepting
  // it over the very channel it distrusts would let that server overwrite the
  // signing secret and then serve an attacker-signed update → fleet-wide RCE as
  // root. It must come only from local env / agent-config.json, like url/apiKey.
  // allowUnsignedUpgrade is local-only for the same reason. enableAutoUpgrade
  // itself STAYS pushable: with the token local and unsigned delivery refused
  // by default, a pushed enable can only install what the operator's own key
  // signed — the fleet-wide toggle keeps working for an operator who has
  // provisioned the token, and is inert for a server that has not.
  // serverSigningKey — the server's Ed25519 public key that manifests AND
  // actions are verified against — is the strongest form of the same rule: a
  // push that carries it is not ignored but recorded as tamper (pullRemoteConfig).
  "enableAutoUpgrade", "upgradeCheckSecs", "enableRemoteUpgrade",
  "enableWatchdog", "watchdogIntervalSecs",
  // uninstallToken, proxyUrl and noProxy are deliberately NOT here. It decides where this agent's traffic
  // goes, so a server able to push it could point the agent at a host of its
  // choosing — the same reason url/apiKey/updateVerifyToken are local-only.
  // enableSelfProtection is local-only like updateVerifyToken: the anti-tamper
  // loop must not be switchable off over the channel it distrusts. The
  // interval stays pushable.
  "selfProtectionIntervalSecs",
  "enableMtls",
  "enableCloudMetadata", "cloudMetadataRefreshSecs",
];
// enableAiClientMonitor / aiClientPollSecs / aiClientCaptureToolInput are
// remote-pushable: they are listed in REMOTE_CONFIG_KEYS above AND in
// shared/schema.ts updateAgentConfigSchema (strict), which is what
// tests/security-regression.test.ts holds the two lists to. A pushed change
// to the capture flag is read when the collector is built, so it needs a
// restart; the overlay is applied before construction, so the restart honours it.

// Centrally-pushed config is persisted here (separate from the
// operator-authored agent-config.json) so a restart picks up the latest
// known-good push even before the next successful network round trip, and so
// a push never clobbers what an operator hand-edited.
const RUNTIME_CONFIG_PATH = path.join(process.cwd(), "agent-runtime-config.json");
let lastConfigUpdatedAt = null;
// Settings whose value in force came from ExSIEM (the persisted overlay or a
// push): the console shows them as central.
const CENTRAL_KEYS = new Set();

// List-valued config keys, derived from what loadConfig() actually produced
// rather than spelled out: every pushable key whose operator/default value is
// an array is a list key. A push or the persisted overlay assigns values
// VERBATIM (any JSON type), and `for (const p of config.logSources)` on a pushed
// `{}` / null / number threw "is not iterable" out of main() → exit 1 — and
// because the overlay is re-applied on every boot, the agent crash-looped under
// Restart=always until an operator deleted agent-runtime-config.json.
// safeStringList() guarded fimPaths at its use sites only; this normalises at
// LOAD time so every reader (startCustomLogWatchers, register()'s .length, the
// banner's .join) sees an array. Shape only — a non-array becomes []; array
// contents are left to each consumer, since some lists hold objects (rules).
const LIST_CONFIG_KEYS = REMOTE_CONFIG_KEYS.filter((k) => Array.isArray(config[k]));
function coerceListConfig() {
  const coerced = [];
  for (const key of LIST_CONFIG_KEYS) {
    if (!Array.isArray(config[key])) { config[key] = []; coerced.push(key); }
  }
  if (coerced.length) console.warn(`[config] Ignoring non-list value(s) for list setting(s): ${coerced.join(", ")}`);
  return coerced;
}

function loadRuntimeConfigOverlay() {
  try {
    if (!fs.existsSync(RUNTIME_CONFIG_PATH)) return;
    const overlay = JSON.parse(fs.readFileSync(RUNTIME_CONFIG_PATH, "utf8").replace(/^\uFEFF/, ""));
    for (const key of REMOTE_CONFIG_KEYS) {
      if (overlay.config && overlay.config[key] !== undefined) { config[key] = overlay.config[key]; CENTRAL_KEYS.add(key); }
    }
    coerceListConfig();
    lastConfigUpdatedAt = overlay.configUpdatedAt || null;
  } catch (e) {
    console.warn("[config] Failed to load persisted runtime config:", e.message);
  }
}
// Applied HERE, at module level, before a single collector is constructed —
// not inside main(). Every collector below that captures a config value at
// construction (credGuard's signatures, winLog's channels, osLog's units,
// dnsMon's blocklist, cryptoMine's threshold + signatures, preDetect's
// preventionMode, the CPU budget, the AI-client capture flag) was built from
// the operator file config first and only then had the overlay applied, so a
// pushed value silently regressed on every restart and the "requires an agent
// restart to take effect" messages in pullRemoteConfig were false. Nothing the
// overlay carries (REMOTE_CONFIG_KEYS only) depends on enrollment or the network.
loadRuntimeConfigOverlay();

// Security flags a remote disable of is reported as tamper (see pullRemoteConfig).
//
// VALIDATED AGAINST THE REAL KEYS. Four names here were once typed from memory
// (enableRootCheck, enablePersistenceMonitor, enableProcTree, enableCryptoMine)
// and matched no config key at all, so a pushed disable of rootcheck,
// persistence, process-exec or the cryptominer monitor emitted no tamper event.
// A name that is not a pushable boolean setting is now dropped WITH a boot
// warning, and tests/agent-review-core-fixes.test.ts fails on any such name.
const SECURITY_CONTROL_KEYS = [
  "enableFim", "enableLocalDetection", "enableThreatScan", "enableNetworkMonitor",
  "enableCredentialGuard", "enableRootcheck", "enablePersistence", "enableDnsMonitor",
  "enableWhodata", "enableProcessExec", "enableCryptominerMonitor", "enableUsbMonitor",
  "enableFirewallMonitor", "enableDecoy", "enableKernelTelemetry", "enableKernelMonitor",
  "enableWatchdog",
];
const SECURITY_ENABLE_KEYS = new Set(
  SECURITY_CONTROL_KEYS.filter((k) => REMOTE_CONFIG_KEYS.includes(k) && typeof config[k] === "boolean"),
);
for (const k of SECURITY_CONTROL_KEYS) {
  if (!SECURITY_ENABLE_KEYS.has(k)) {
    console.warn(`[config] SECURITY_CONTROL_KEYS names '${k}', which is not a pushable boolean setting — a remote disable of it would go unreported`);
  }
}

function persistRuntimeConfig(configUpdatedAt) {
  try {
    const subset = {};
    for (const key of REMOTE_CONFIG_KEYS) subset[key] = config[key];
    // 0600: the pushed state names the honeytoken files, decoy ports, FIM
    // paths and detection regexes — a local user who could read it could
    // evade all of them. Mode applies on create only, so chmod after.
    writeFileAtomic(RUNTIME_CONFIG_PATH, JSON.stringify({ config: subset, configUpdatedAt }));
  } catch (e) {
    console.warn("[config] Failed to persist runtime config:", e.message);
  }
}

// ── Server signing key (Ed25519): pin once, persist, never change remotely ────
// Every instruction the server sends this endpoint — the upgrade manifest, the
// add-on manifest, each action — carries an Ed25519 signature that is verified
// HERE against config.serverSigningKey. The installer bakes the key into
// agent-config.json; an agent installed without one pins the key the server
// offers in its register/heartbeat response on FIRST CONTACT. That is
// trust-on-first-use over TLS with this agent's API key — the same tradeoff
// the mTLS self-enroll documents: an attacker who could answer that first
// request already held the key, so it is no worse than the status quo, and
// every instruction after it is verified. Once pinned, the key changes only
// when the pinned key itself vouches for a new one (a `continuity` block
// signed by the previous key — see exsiem-keypin.js), by editing
// agent-config.json, or by reinstalling: a bare offer of a DIFFERENT key is
// refused and reported as tamper, because a rotated server and an
// impersonator look identical from here and only the operator, or the
// retiring key, can tell them apart. A remote config push carrying the key
// is tamper too.
let serverAgentId = config.agentId;
const signingKeyMismatchReported = new Set();
let actionsNoPinLogged = false;
let queriesNoPinLogged = false;
// The executed-command ledgers (agent/exsiem-actions.js createCommandLedger):
// an action or query id is claimed before it runs and is never run twice, a
// restart included; a redelivery re-reports the first outcome instead.
const actionLedger = createCommandLedger({
  statePath: path.join(process.cwd(), "agent-executed-actions.json"),
  log: (m) => console.warn(`[active-response] ${m}`),
});
const queryLedger = createCommandLedger({
  statePath: path.join(process.cwd(), "agent-executed-queries.json"),
  log: (m) => console.warn(`[live-query] ${m}`),
});

/**
 * Claim a command's id in its ledger before it runs. Returns null when it may
 * run; otherwise the outcome to report INSTEAD of running it: the first run's
 * outcome for a redelivery, or a refusal. `failedOutcome(message)` builds the
 * channel's failed-result shape.
 */
function claimCommandOnce(ledger, cmd, verdict, noun, failedOutcome) {
  const claim = ledger.claim(cmd, verdict && verdict.expiresAtMs);
  if (claim.ok) return null;
  if (claim.entry && claim.entry.outcome) {
    console.log(`[${noun}] ${cmd.id} was already run by this agent; re-reporting its outcome instead of running it again`);
    return claim.entry.outcome;
  }
  if (claim.entry && claim.entry.outcomeDropped) {
    return failedOutcome(`refused: ${noun} ${cmd.id} already ran on this agent and its outcome was too large to keep for a re-report — issue it again as a new command; the same id is never run twice`);
  }
  return failedOutcome(claim.entry
    ? `refused: ${noun} ${cmd.id} was already started by this agent — the same id is never run twice`
    : `refused: ${claim.reason}`);
}
let configNoPinLogged = false;
// configUpdatedAt values whose document was refused (signature), so the refusal
// is logged and reported ONCE per document, not on every 60 s heartbeat that
// re-serves it. Bounded: an admin re-stamps a document by editing it, not by
// the thousand, and the oldest entry is the least likely to be served again.
const configSignatureRefused = new Set();
const CONFIG_SIGNATURE_REFUSED_MAX = 64;

function pinnedSigningKeyId() {
  return config.serverSigningKey ? signingKeyIdOf(config.serverSigningKey) : null;
}

// Write ONE local-only value into agent-config.json, preserving everything else
// in it — the same read-modify-write, BOM-tolerant, 0600 as persistEnrolledKey.
function persistLocalConfigValue(key, value) {
  const configPath = path.join(process.cwd(), "agent-config.json");
  const existing = readJsonForRewrite(configPath, { log: (m) => console.warn(`[config] ${m}`) });
  existing[key] = value;
  // Whole or not at all (exsiem-hostfiles.js): this file holds the address and
  // the key, and a write cut short left an agent that could not start again.
  writeFileAtomic(configPath, JSON.stringify(existing, null, 2));
}

/**
 * Take what a register/heartbeat response says about this agent: its id, and
 * the signing key the server offers. Pins the key on first contact, refuses to
 * replace a pinned one. Never throws — a malformed answer changes nothing.
 */
function adoptServerIdentity(parsed) {
  try {
    if (!parsed || typeof parsed !== "object") return;
    if (typeof parsed.agentId === "string" && parsed.agentId) serverAgentId = parsed.agentId;
    const offered = parsed.signingKey;
    if (!offered || typeof offered !== "object" || typeof offered.publicKey !== "string" || !offered.publicKey) return;
    const offeredId = signingKeyIdOf(offered.publicKey);
    // pin / keep / rotate / refuse — decided by exsiem-keypin.js, which rotates
    // a pin only when the key already pinned vouches for the offered one.
    const verdict = evaluateOfferedKey({ pinned: config.serverSigningKey, offered });
    if (verdict.action === "keep") return;
    if (verdict.action === "rotate") {
      const previousId = verdict.pinnedKeyId;
      config.serverSigningKey = offered.publicKey;
      try {
        persistLocalConfigValue("serverSigningKey", offered.publicKey);
      } catch (e) {
        console.error(`[signing] Rotated the pinned server signing key from ${previousId} to ${offeredId} for this run but could not persist it to agent-config.json (${e.message}); it will rotate again on the next start.`);
      }
      // A verified rotation is a legitimate change to the file self-protection watches.
      try { if (config.enableSelfProtection) selfProtect.rebaseline("signing-key-rotated"); } catch { /* best-effort */ }
      const msg = `Rotated the pinned server signing key from ${previousId} to ${offeredId}: the server's previous key vouched for the new one (continuity signature verified under the pinned key). ` +
        "Upgrade manifests, add-on manifests, actions, live queries and the config document must now carry a signature that verifies under the new key.";
      console.log(`[signing] ${msg}`);
      enqueue({
        message: msg, source: "agent-health", level: "info", category: "agent-health",
        metadata: { event: "signing-key-rotated", previousKeyId: previousId, keyId: offeredId, reason: verdict.reason },
      });
      return;
    }
    if (config.serverSigningKey) {
      // "refuse" with a key pinned: today's mismatch handling, once per offered key.
      if (signingKeyMismatchReported.has(offeredId)) return;
      signingKeyMismatchReported.add(offeredId);
      const msg = `The server offers signing key ${offeredId}, but this agent pins ${pinnedSigningKeyId()} (${verdict.reason}). Keeping the pin: ` +
        "manifests, actions, live queries and the config document signed by the offered key will be refused. If the server's key was legitimately rotated, " +
        "set AGENT_SIGNING_PREVIOUS_SEED on the server so the previous key vouches for the new one, or update serverSigningKey in agent-config.json or reinstall; " +
        "if it was not, this is an impersonation attempt.";
      console.warn(`[signing] ${msg}`);
      enqueue({
        message: msg, source: "agent-tamper", level: "warning", category: "agent-tamper",
        metadata: { event: "signing-key-mismatch", offeredKeyId: offeredId, pinnedKeyId: pinnedSigningKeyId(), reason: verdict.reason },
      });
      return;
    }
    if (verdict.action !== "pin") {
      console.warn("[signing] The server offered a signing key that is not a valid Ed25519 public key; not pinning it.");
      return;
    }
    config.serverSigningKey = offered.publicKey;
    try {
      persistLocalConfigValue("serverSigningKey", offered.publicKey);
    } catch (e) {
      console.error(`[signing] Pinned the server's signing key ${offeredId} for this run but could not persist it to agent-config.json (${e.message}); it will be pinned again on the next start.`);
    }
    // The pin is a legitimate change to the file self-protection watches.
    try { if (config.enableSelfProtection) selfProtect.rebaseline("signing-key-pinned"); } catch { /* best-effort */ }
    const msg = `Pinned the server's Ed25519 signing key ${offeredId} on first contact (trust-on-first-use over TLS with this agent's API key). ` +
      "Upgrade manifests, add-on manifests, actions, live queries and the config document must now carry a signature that verifies under it; " +
      "the pin rotates only when this key vouches for a new one (AGENT_SIGNING_PREVIOUS_SEED on the server), else edit serverSigningKey in agent-config.json or reinstall.";
    console.log(`[signing] ${msg}`);
    enqueue({
      message: msg, source: "agent-health", level: "info", category: "agent-health",
      metadata: { event: "signing-key-pinned", keyId: offeredId, trustOnFirstUse: true },
    });
  } catch (e) {
    console.warn(`[signing] Could not read the server's identity answer: ${e.message}`);
  }
}

/**
 * The pinned-key verdict for one action before ANYTHING else looks at it.
 * Without a pinned key: today's behaviour (the authenticated channel plus the
 * structural checks), said once. With one: verifyActionEd25519, bound to this
 * agent's own id.
 */
function checkActionSignature(action) {
  if (!config.serverSigningKey) {
    if (!actionsNoPinLogged) {
      actionsNoPinLogged = true;
      console.log("[active-response] no server signing key is pinned yet (serverSigningKey); actions are accepted on the authenticated channel alone until the server's key is pinned");
    }
    return { ok: true };
  }
  return verifyActionEd25519(action, serverAgentId, config.serverSigningKey);
}

/**
 * The same verdict for one live query (liveQueryTick), before any collector
 * runs. Without a pinned key: today's behaviour, said once. With one:
 * verifyQueryEd25519, bound to this agent's own id.
 */
function checkQuerySignature(query) {
  if (!config.serverSigningKey) {
    if (!queriesNoPinLogged) {
      queriesNoPinLogged = true;
      console.log("[live-query] no server signing key is pinned yet (serverSigningKey); queries are accepted on the authenticated channel alone until the server's key is pinned");
    }
    return { ok: true };
  }
  return verifyQueryEd25519(query, serverAgentId, config.serverSigningKey);
}

/**
 * The same verdict for the config document GET /api/agents/config returned,
 * before ANY of it is applied (pullRemoteConfig). Without a pinned key: today's
 * behaviour, said once. With one: verifyConfigEd25519 bound to this agent's own
 * id, and a document that does not verify is NOT applied, logged, and reported
 * as an agent-tamper event — once per configUpdatedAt, because the server
 * re-serves the same document on every heartbeat and a refusal repeated every
 * 60 s is noise the operator learns to ignore. Returns {ok} only; the caller
 * has nothing to add.
 */
function checkConfigSignature(parsed) {
  if (!config.serverSigningKey) {
    if (!configNoPinLogged) {
      configNoPinLogged = true;
      console.log("[config] no server signing key is pinned yet (serverSigningKey); the config document is applied on the authenticated channel alone until the server's key is pinned");
    }
    return { ok: true };
  }
  const verdict = verifyConfigEd25519(parsed, serverAgentId, config.serverSigningKey);
  if (verdict.ok) return { ok: true };
  const stamp = String(parsed && parsed.configUpdatedAt);
  if (configSignatureRefused.has(stamp)) return { ok: false };
  if (configSignatureRefused.size >= CONFIG_SIGNATURE_REFUSED_MAX) {
    configSignatureRefused.delete(configSignatureRefused.values().next().value);
  }
  configSignatureRefused.add(stamp);
  const why = verdict.reason === "no-agent-id"
    ? "this agent does not know its agent id yet (registration has not answered), so the document's signature cannot be bound to it"
    : describeEd25519Failure(verdict, "config document");
  const msg = `Refused the config document (configUpdatedAt ${stamp}): ${why}. Nothing in it was applied; the last applied configuration stays in force.`;
  console.warn(`[config] ${msg}`);
  // A document that cannot be bound to this agent because registration has not
  // answered is a local state, not evidence about the server; it is logged and
  // not applied, but not reported as tamper.
  if (verdict.reason !== "no-agent-id") {
    enqueue({
      message: msg, source: "agent-tamper", level: "warning", category: "agent-tamper",
      metadata: {
        event: "config-signature", reason: verdict.reason, configUpdatedAt: parsed && parsed.configUpdatedAt,
        pinnedKeyId: verdict.keyId, signingKeyId: verdict.signingKeyId === undefined ? null : verdict.signingKeyId,
      },
    });
  }
  return { ok: false };
}

// Interval handles keyed by name so a config push can re-arm a running
// setInterval with a new period instead of requiring a process restart.
const managedIntervals = new Map();
function setManagedInterval(key, fn, ms) {
  if (managedIntervals.has(key)) clearInterval(managedIntervals.get(key));
  managedIntervals.set(key, setInterval(fn, ms));
}
function clearManagedIntervals() {
  for (const handle of managedIntervals.values()) clearInterval(handle);
  managedIntervals.clear();
  for (const schedule of catchUpSchedules.values()) schedule.cancel();
  catchUpSchedules.clear();
}

// The once-a-day scans (inventory, compliance) are NOT bare intervals: a bare
// setInterval runs first one whole period after start, and a restart starts
// that wait again, so a host that never stayed up a day was never scanned.
// They run soon after start when due, and the last completed run is kept on
// disk (agent/exsiem-schedule.js).
const SCHEDULE_STATE_PATH = path.join(process.cwd(), "agent-schedule-state.json");
// The lockfiles of the last finished dependency walk the server received.
const DEPS_STATE_PATH = path.join(process.cwd(), "agent-deps-state.json");
const catchUpSchedules = new Map();
function setCatchUpSchedule(key, fn, ms) {
  cancelCatchUpSchedule(key);
  const schedule = scheduleCatchUp({ key, periodMs: ms, fn, statePath: SCHEDULE_STATE_PATH });
  catchUpSchedules.set(key, schedule);
  return schedule;
}
function cancelCatchUpSchedule(key) {
  const existing = catchUpSchedules.get(key);
  if (existing) existing.cancel();
  catchUpSchedules.delete(key);
}

// Clamped periods for the four core loops (metrics/FIM/SCA/inventory). Every
// other subsystem derives its period through a `Math.max(min, parseInt(...) ||
// default)` helper (procExecPollMs, fwMonPollMs, rootcheckIntervalMs, ...), but
// these four multiplied the config value straight into setInterval
// (`config.X * 1000`). Two paths deliver that value UNPARSED: the remote config
// push assigns `config[key] = remote[key]` verbatim (any JSON type), and the
// persisted agent-runtime-config.json overlay re-applies it verbatim on every
// restart — and even the local env path yields NaN for a typo'd AGENT_INTERVAL.
// Node coerces an invalid/zero/negative setInterval delay to 1ms, so one bad
// value turned a 30s scheduler into a ~1ms tick storm of blocking execSync
// collectors (metrics + process listing, FIM hash walks, SCA policy execs,
// inventory) that pegs the root agent and floods the queue — pushable
// fleet-wide by a compromised server and persistent across restarts. Clamp at
// the use site like every sibling helper.
function metricsIntervalMs() {
  return Math.max(5, parseInt(config.intervalSecs, 10) || 30) * 1000;
}
function fimIntervalMs() {
  return Math.max(30, parseInt(config.fimIntervalSecs, 10) || 300) * 1000;
}
function scaIntervalMs() {
  return Math.max(300, parseInt(config.scaIntervalSecs, 10) || 86400) * 1000;
}
function inventoryIntervalMs() {
  return Math.max(300, parseInt(config.inventoryIntervalSecs, 10) || 86400) * 1000;
}

// One clamp for the remaining loops. The watchdog multiplied
// config.watchdogIntervalSecs straight into setInterval — a pushed "300s" /
// null / {} → NaN → a ~1 ms tick storm of BLOCKING execFileSync service probes
// — and the action/upgrade loops wrapped a raw value in Math.max(), which
// returns NaN for NaN and so protected nothing. Parsed, floored and defaulted
// here; every caller (startup, push re-arm, banner) goes through these.
function clampSecs(value, minSecs, defaultSecs) {
  const n = parseInt(value, 10);
  return Math.max(minSecs, Number.isFinite(n) && n > 0 ? n : defaultSecs);
}
function watchdogIntervalMs() {
  return clampSecs(config.watchdogIntervalSecs, 60, 300) * 1000;
}
function actionPollMs() {
  return clampSecs(config.actionPollSecs, 10, 30) * 1000;
}
function upgradeCheckMs() {
  return clampSecs(config.upgradeCheckSecs, 300, 3600) * 1000;
}

// Ports arrive over the same unvalidated remote-push/overlay paths as the
// intervals above, and the two listeners fail in OPPOSITE, equally bad ways on
// a non-numeric value: http server.listen(NaN) throws ERR_SOCKET_BAD_PORT
// synchronously — at startup that escapes main() and exits(1), a crash-loop
// persisted by agent-runtime-config.json until an operator deletes it — while
// dgram bind(NaN) silently binds an EPHEMERAL port, so the syslog forwarder
// "works" while every datagram sent to 514 is lost. Clamp to a valid port,
// falling back to the shipped default.
function safePort(value, defaultPort) {
  const n = parseInt(value, 10);
  return Number.isInteger(n) && n >= 1 && n <= 65535 ? n : defaultPort;
}

// List-valued keys (logSources, fimPaths, scaPolicies, …) arrive over the same
// unvalidated push/overlay paths. `for (const p of config.logSources)` on a
// pushed `{}` threw "is not iterable" out of main() → exit 1, and because the
// overlay is re-applied on every boot the agent crash-looped until an
// operator deleted agent-runtime-config.json. Coerce at the use site like
// safePort: an array of non-empty strings, or nothing.
function safeStringList(value) {
  if (!Array.isArray(value)) return [];
  return value.filter((v) => typeof v === "string" && v.trim().length > 0);
}

// ── HTTP helpers ──────────────────────────────────────────────────────────────
const MAX_RETRY = 3;
const RETRY_BASE_MS = 1000;

/**
 * The environment proxy resolution sees.
 *
 * config.noProxy is folded in so an operator can write the exception list in
 * agent-config.json — the same reason proxyUrl lives there: a scheduled task or
 * a systemd unit has essentially no environment, and a rule that only exists in
 * a shell is a rule the running agent never sees.
 */
function proxyEnv() {
  return config.noProxy ? { ...process.env, NO_PROXY: config.noProxy } : process.env;
}

function pickModule(url) {
  return url.startsWith("https://") ? https : http;
}

let _tlsInsecureWarned = false;
let _tlsVerifyDefaultNoted = false;
function normalizeFingerprint(fp) {
  return String(fp || "").replace(/^sha256:/i, "").replace(/:/g, "").trim().toLowerCase();
}

// Apply server-identity verification to an https request options object based on
// config. Precedence: CA file → system-CA verify → fingerprint pin → (legacy,
// warned) accept-any. Returns the pin (hex) to enforce on secureConnect, or null.
function applyServerTls(options) {
  if (config.serverCaPath) {
    try {
      options.ca = fs.readFileSync(config.serverCaPath);
      options.rejectUnauthorized = true;
    } catch (e) {
      // Fail closed: an operator asked for CA verification but the CA is
      // unreadable — do NOT silently downgrade to accept-any.
      console.error(`[tls] serverCaPath unreadable (${config.serverCaPath}): ${e.message} — enforcing verification anyway`);
      options.rejectUnauthorized = true;
    }
    return null;
  }
  if (config.tlsVerify) { options.rejectUnauthorized = true; return null; }
  if (config.serverFingerprint) {
    // Pin the leaf cert fingerprint — verifies server identity even for a
    // self-signed cert, without trusting any CA. rejectUnauthorized stays false
    // (self-signed), but the secureConnect handler tears down the socket unless
    // the presented cert matches the pin.
    options.rejectUnauthorized = false;
    return normalizeFingerprint(config.serverFingerprint);
  }
  // No CA, no fingerprint, no explicit tlsVerify. The agent used to fall through
  // to rejectUnauthorized:false ("trust any cert") here, so a hand-written config
  // pointed at an https:// SIEM silently accepted a MITM's certificate. Default to
  // full verification against the system CA store instead; an operator running a
  // self-signed SIEM pins serverFingerprint (recommended) or supplies serverCaPath,
  // or explicitly opts into the insecure lab posture with TLS_INSECURE_SKIP_VERIFY=true.
  if (!config.tlsInsecure) {
    options.rejectUnauthorized = true;
    if (!_tlsVerifyDefaultNoted) {
      _tlsVerifyDefaultNoted = true;
      console.warn(`[tls] server certificate verification is ON by default for ${config.url}. If the SIEM uses a self-signed certificate, set serverFingerprint (recommended) or serverCaPath — or TLS_INSECURE_SKIP_VERIFY=true for lab use — otherwise the TLS handshake will fail with a certificate error.`);
    }
    return null;
  }
  options.rejectUnauthorized = false;
  if (!_tlsInsecureWarned) {
    _tlsInsecureWarned = true;
    console.warn(`[tls] SECURITY: server certificate verification is DISABLED for ${config.url} — TLS_INSECURE_SKIP_VERIFY is set. The agent will trust ANY TLS certificate, letting a network attacker impersonate the SIEM, capture the API key, and push active-response actions. Set serverFingerprint (recommended) or serverCaPath to close this.`);
  }
  return null;
}

// Enforce a leaf-cert fingerprint pin on a request's TLS socket. No-op if pin is null.
function enforceFingerprintPin(req, pin) {
  if (!pin) return;
  const check = (socket) => {
    const cert = socket.getPeerCertificate();
    const got = normalizeFingerprint(cert && cert.fingerprint256);
    if (got !== pin) {
      req.destroy(new Error(`server certificate fingerprint mismatch (pin failed): got ${got || "none"}`));
    }
  };
  req.on("socket", (socket) => {
    if (typeof socket.getPeerCertificate !== "function") return; // plain http
    // THROUGH A PROXY TUNNEL the socket handed to the request is already a
    // TLSSocket, and its handshake may have completed before this listener was
    // attached — in which case waiting for "secureConnect" would mean the pin is
    // never checked at all. Silently unpinning a pinned agent is the worst
    // possible outcome of adding proxy support, so check now if the certificate
    // is already there and fall back to the event if it is not.
    const early = socket.getPeerCertificate();
    if (early && early.fingerprint256) { check(socket); return; }
    socket.on("secureConnect", () => check(socket));
  });
}

// Requests on the wire right now, so shutdown can end them (abortActiveRequests).
const activeRequests = new Set();
function abortActiveRequests(reason) {
  for (const req of [...activeRequests]) { try { req.destroy(new Error(reason)); } catch { /* already gone */ } }
}
// A send during shutdown gets this long, not the usual 10 s.
const SHUTDOWN_SEND_TIMEOUT_MS = 3000;

function doRequest(url, method, body, timeoutMs = 10000, extraHeaders = null) {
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
        // Omitted entirely before enrollment. There is exactly one moment in an
        // agent's life with no key — the enrollment call — and sending the
        // literal string "Bearer null" there would put a nonsense credential in
        // the server's auth path and its logs for no benefit.
        ...(config.apiKey ? { "Authorization": `Bearer ${config.apiKey}` } : {}),
        "X-Agent-Version": AGENT_VERSION,
        "X-Agent-Hostname": config.hostname,
        ...(config.tenantId ? { "X-Tenant-Id": config.tenantId } : {}),
        ...(extraHeaders || {}),
      },
      timeout: timeoutMs,
    };
    // Server-identity verification (CA / fingerprint pin / system-CA), replacing
    // the old unconditional accept-any. Pin is enforced on secureConnect below.
    const _serverPin = parsed.protocol === "https:" ? applyServerTls(options) : null;

    // mTLS-style pinned auth: present the client cert on HTTPS requests (so a
    // requestCert HTTPS server / client-cert-verifying proxy sees the peer
    // cert), and always advertise the fingerprint via header for the
    // proxy-terminated path (server only trusts it when TRUSTED_PROXY_CERT_HEADER
    // is set). Both are no-ops unless mTLS is enabled and the cert is loaded.
    if (mtls && mtls.isReady()) {
      if (parsed.protocol === "https:") {
        const tlsOpts = mtls.getTlsOptions(url);
        if (tlsOpts.cert) { options.cert = tlsOpts.cert; options.key = tlsOpts.key; }
      }
      const fp = mtls.getFingerprint();
      if (fp) options.headers["X-SSL-Client-Fingerprint"] = fp;
    }

    // AFTER applyServerTls and the mTLS block: the tunnel agent carries those
    // options through to the real server, so verification and client certs are
    // unchanged by the proxy. A direct connection leaves options untouched.
    applyProxy(options, url, proxyEnv(), config.proxyUrl);

    const mod = pickModule(url);
    const MAX_RES_BYTES = 16 * 1024 * 1024; // cap the response body — a compromised/MITM
    // server must not be able to stream an unbounded body and OOM the root agent (blinding
    // endpoint monitoring/active-response). 16 MB covers the largest legit config/rule pull.
    const req = mod.request(options, (res) => {
      let responseData = "";
      let total = 0;
      res.on("data", (chunk) => {
        total += chunk.length;
        if (total > MAX_RES_BYTES) { req.destroy(new Error("Response body exceeds 16 MB cap")); return; }
        responseData += chunk;
      });
      res.on("end", () => {
        if (res.statusCode >= 200 && res.statusCode < 300) {
          resolve({ status: res.statusCode, body: responseData });
        } else {
          reject(new Error(`HTTP ${res.statusCode}: ${responseData.slice(0, 200)}`));
        }
      });
    });
    enforceFingerprintPin(req, _serverPin);
    activeRequests.add(req);
    req.on("close", () => activeRequests.delete(req));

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
    return await doRequest(url, method, body, shuttingDown ? SHUTDOWN_SEND_TIMEOUT_MS : undefined);
  } catch (err) {
    // During shutdown, don't sit in exponential backoff (up to ~7s of retries):
    // throw immediately so the caller's catch can spool this in-flight batch to
    // disk before the process exits. Otherwise a flush caught mid-retry at SIGTERM
    // (a delivery outage at shutdown) would be killed before it could spool, and
    // its batch — already spliced out of logQueue — would be lost while a
    // clean-exit marker was still written.
    if (attempt >= MAX_RETRY || shuttingDown) throw err;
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
// The first `urgentHead` entries of logQueue are URGENT events (isUrgentEvent),
// kept ahead of bulk telemetry. On the Windows runner a canary hit sat behind
// ~3,000 Security-log and process events and reached ExSIEM 90+ s late: a
// trap's whole value is that someone hears about it now.
let urgentHead = 0;
// The batch flushQueue has taken out of logQueue and is sending: in neither the
// queue nor the spool until the server answers. Shutdown reads it (see there).
let inFlightBatch = null;
const BATCH_SIZE = 100;
// High-water mark for the in-memory live queue. A burst can enqueue faster than
// a single flush drains, so past this many events we spill the OLDEST batch to
// the durable disk spool (ordered, at-least-once, disk-cap managed) instead of
// growing memory without bound. No-op when spooling is disabled — then the
// failure-path 5000 cap in flushQueue is the only bound.
const QUEUE_MAX_MEM = 50_000;

// Durable spillover: batches that can't be delivered (server unreachable /
// non-2xx after retries) are journaled to NDJSON segment files under
// agent-spool/ (next to the agent, same state-dir convention as
// agent-fim-baseline.json) instead of being dropped, bounded by
// config.queueMaxDiskMb with oldest-first eviction. Replay happens in
// drainSpool() once live delivery works again; leftover segments from a
// previous run (including a crash) are picked up the same way at startup.
const logSpool = createSpool({
  dir: path.join(process.cwd(), "agent-spool"),
  maxDiskMb: config.queueMaxDiskMb,
});
// At most this many spooled batches are replayed per flush cycle so a large
// backlog can't starve live traffic.
const MAX_SPOOL_BATCHES_PER_FLUSH = 3;
// …and live traffic cannot starve the backlog: replay used to wait for the
// live queue to EMPTY, so a source that kept it non-empty kept older, spooled
// events on disk for as long as it ran. After this many live batches in one
// flush, one spooled batch is replayed before the next live one.
const LIVE_BATCHES_PER_SPOOL_REPLAY = 10;
// A leftover backlog from a previous run means we start out in spool mode,
// so fully draining it still reports the "delivery restored" transition.
let spoolMode = logSpool.hasData();

function enqueue(logEntry) {
  const event = {
    message: logEntry.message || "",
    source: logEntry.source || "exsiem-agent",
    level: logEntry.level || "info",
    category: logEntry.category || "endpoint",
    hostname: config.hostname,
    metadata: logEntry.metadata || {},
    timestamp: new Date().toISOString(),
  };
  // Cloud metadata enrichment: stamp the cached IMDS context (cloud/instanceId/
  // region/account/…) onto EVERY event's metadata — agent-own events included,
  // since this is context tagging, not filtering. Cheap shallow set and a no-op
  // when there is no cloud context (module disabled or a non-cloud host). Runs
  // BEFORE the log pipeline so any redact/enrich rule sees a consistent shape.
  if (config.enableCloudMetadata && cloudMeta.isActive()) cloudMeta.enrich(event);
  // Edge log pipeline: drop/sample/redact/enrich collected + tailed events
  // BEFORE they hit the queue/spool. Gated by enableLogPipeline (default off =
  // passthrough). The agent's OWN operational/health signals ALWAYS bypass —
  // the pipeline never touches agent-queue/agent-selfprotect/agent-upgrade/
  // agent-logpipe/live-query/active-response/agent-health events (isAgentOwnEvent
  // is also enforced inside applyPipeline as defense in depth). Fail-open: a bad
  // rule can never lose an event.
  if (config.enableLogPipeline && logPipeline.isActive() && !isAgentOwnEvent(event)) {
    const shaped = logPipeline.applyPipeline(event);
    if (shaped === null) return; // dropped or sampled out at the edge
    pushToQueue(shaped);
    return;
  }
  pushToQueue(event);
}

// Push onto the live queue, spilling the oldest batch to the durable disk spool
// if the queue has grown past QUEUE_MAX_MEM — bounds memory during a burst that
// out-runs the flush cadence without losing events (the spool is ordered,
// at-least-once, and disk-cap managed). Falls back to unbounded growth only when
// spooling is disabled, matching the pre-existing failure-path behavior.
/**
 * Events that must not wait behind bulk telemetry: a decoy or canary hit, a
 * detection this agent raised itself, anything critical. Narrow on purpose —
 * a priority lane everything qualifies for is no lane.
 */
function isUrgentEvent(event) {
  return event.category === "deception" || event.source === "pre-detection" || event.level === "critical";
}

let urgentFlushScheduled = false;
function pushToQueue(event) {
  if (isUrgentEvent(event)) {
    logQueue.splice(urgentHead, 0, event);
    urgentHead++;
    // Send now rather than at the next 5 s tick (flushQueue is single-flight:
    // if a flush is running, it reaches this event in its next batch).
    if (!urgentFlushScheduled) {
      urgentFlushScheduled = true;
      setImmediate(() => { urgentFlushScheduled = false; flushQueue().catch(() => {}); });
    }
  } else {
    logQueue.push(event);
  }
  if (logQueue.length > QUEUE_MAX_MEM && logSpool.enabled()) {
    // Spill the oldest BULK batch, never the urgent head.
    const batch = logQueue.splice(urgentHead, BATCH_SIZE);
    // Honor the spool result. spoolFailedBatch returns false when the disk append
    // itself threw (disk error / read-only FS) — the batch is already spliced out
    // of the queue and can't be journaled, and the queue is over its memory cap so
    // it can't be handed back. Count it as a real drop instead of losing it
    // silently and uncounted (mirrors the flush-path caller, which drops+counts
    // when the in-memory buffer is likewise full). A disk-cap partial drop is
    // already counted inside spoolFailedBatch.
    if (!spoolFailedBatch(batch)) {
      stats.totalDropped += batch.length;
      // COUNTING A DROP IS NOT REPORTING IT. stats.totalDropped only ever reached
      // the agent's own stdout, so the server — and therefore the ingest
      // accounting, the operator and every rule — never learned these events
      // existed. Say it out loud, rate-limited per cause by queueMetaEvent.
      reportEventLoss(
        "drop-spool-unwritable",
        batch.length,
        "the disk spool could not be written (disk full, read-only filesystem, or permissions)",
        { spoolBytes: logSpool.sizeBytes(), queueMaxDiskMb: config.queueMaxDiskMb },
      );
    }
  }
}

// Queue-health meta events flow through the normal pipeline via enqueue(),
// rate-limited per kind so a flapping connection can't produce an event loop.
const QUEUE_META_MIN_INTERVAL_MS = 60_000;
const queueMetaLastSent = new Map(); // kind -> last emit epoch ms

/**
 * Report events the agent DISCARDED and will never send.
 *
 * Every drop path already incremented stats.totalDropped, and three of the four
 * stopped there — the number went to the agent's stdout and nowhere else. The
 * server-side ingest accounting (generated = accepted + refused) cannot see a
 * loss that happens before the POST, so a soak could report a clean run while
 * endpoints quietly discarded events.
 *
 * These fire exactly when delivery is already broken, so the report itself may
 * be queued, spooled, or lost with everything else. That is why the recovery
 * event also states the cumulative total: whatever happens to the per-drop
 * notice, the number survives the outage and arrives when the link comes back.
 */
function reportEventLoss(kind, count, why, metadata) {
  queueMetaEvent(
    kind,
    `Agent event loss: ${count} event${count === 1 ? "" : "s"} discarded and unrecoverable — ${why}`,
    "error",
    { ...metadata, droppedThisEvent: count, totalDropped: stats.totalDropped, reason: kind },
  );
}

function queueMetaEvent(kind, message, level, metadata) {
  const now = Date.now();
  if (now - (queueMetaLastSent.get(kind) || 0) < QUEUE_META_MIN_INTERVAL_MS) return;
  queueMetaLastSent.set(kind, now);
  enqueue({ message, source: "agent-queue", level, category: "agent-health", metadata });
}

// Journal a batch that failed delivery. Returns false when spooling itself
// failed (disk error) so the caller can fall back to in-memory requeueing.
function spoolFailedBatch(batch) {
  let result;
  try {
    result = logSpool.append(batch);
  } catch (e) {
    console.warn("[queue] Failed to spool batch to disk:", e.message);
    return false;
  }
  if (!spoolMode) {
    spoolMode = true;
    console.warn("[queue] Delivery failing — spooling undelivered events to disk.");
    queueMetaEvent(
      "spool-enter",
      `Log delivery failing — spooling undelivered events to disk (${Math.round(logSpool.sizeBytes() / 1024)} KB spooled)`,
      "warn",
      { spoolBytes: logSpool.sizeBytes(), spoolSegments: logSpool.segmentCount(), queueMaxDiskMb: config.queueMaxDiskMb },
    );
  }
  if (result.dropped > 0) {
    stats.totalDropped += result.dropped;
    // Routed through reportEventLoss so all four drop paths say the same thing.
    // One phrase, one rule: an operator should not need four rules to learn that
    // their endpoint is throwing security events away. Severity rises from warn
    // to error with it — this was always unrecoverable loss, not a warning.
    reportEventLoss(
      "spool-drop",
      result.dropped,
      `the disk spool reached its ${config.queueMaxDiskMb} MB cap and the oldest spooled events were discarded`,
      { spoolBytes: logSpool.sizeBytes(), queueMaxDiskMb: config.queueMaxDiskMb },
    );
  }
  return true;
}

// Replay spooled segments oldest-first, a bounded number of batches per
// cycle. Each segment is deleted only after every event in it got a 2xx.
let lastSpoolHealthError = null;
// What the last replay attempt came to: null (none failed since the last
// success) or the error. The console's "Deliver the queue now" reports it.
let lastSpoolReplayError = null;
/** Replay one spooled batch: "sent", "empty" (nothing to replay) or "failed". */
async function replaySpoolBatch() {
  const next = logSpool.nextBatch(BATCH_SIZE);
  if (!next) return "empty";
  try {
    await sendWithRetry(`${config.url}/api/agents/logs`, "POST", next.events);
  } catch (err) {
    stats.lastError = err.message;
    lastSpoolReplayError = err.message;
    return "failed"; // still unreachable — retry on a later cycle
  }
  next.ack();
  lastSpoolReplayError = null;
  stats.totalSent += next.events.length;
  if (debugSwitch.on()) dbg(`replayed ${next.events.length} spooled event(s)`);
  return "sent";
}
async function drainSpool() {
  if (logSpool.hasData()) {
    for (let i = 0; i < MAX_SPOOL_BATCHES_PER_FLUSH && !shuttingDown; i++) {
      const r = await replaySpoolBatch();
      if (r === "failed") return;
      if (r === "empty") break;
    }
  }
  // A segment the disk would not read, or would not delete, is kept and
  // retried — and said out loud, once per distinct error, instead of being
  // counted as "nothing to send".
  const spoolHealth = logSpool.health();
  if (spoolHealth.lastError && spoolHealth.lastError !== lastSpoolHealthError && (spoolHealth.unreadableSegments || spoolHealth.undeletedSegments)) {
    lastSpoolHealthError = spoolHealth.lastError;
    stats.lastError = `spool: ${spoolHealth.lastError}`;
    console.error(`[queue] Disk spool I/O problem — ${spoolHealth.unreadableSegments} segment(s) unreadable (kept, will be retried), ${spoolHealth.undeletedSegments} delivered segment(s) not yet deleted (${spoolHealth.undeletedBytes} bytes): ${spoolHealth.lastError}`);
  }
  if (spoolMode && !logSpool.hasData()) {
    spoolMode = false;
    console.log("[queue] Delivery restored — disk spool fully drained.");
    // The loss total goes in the MESSAGE, not just metadata. This is the one
    // report guaranteed to reach the server — it is sent the moment the link is
    // healthy again — so it has to carry the number in text a rule can match.
    queueMetaEvent(
      "spool-leave",
      "Log delivery restored — disk spool fully drained" +
        (stats.totalDropped > 0
          ? ` — but ${stats.totalDropped} event${stats.totalDropped === 1 ? " was" : "s were"} discarded and unrecoverable during the outage`
          : ""),
      stats.totalDropped > 0 ? "error" : "info",
      { totalSent: stats.totalSent, totalDropped: stats.totalDropped },
    );
  }
}

// Reentrancy guard: flushQueue() is invoked unawaited from ~12 independent
// timers (the 5s flush plus every capability tick). Two overlapping flushes
// both entered drainSpool()/nextBatch() and read the SAME shared spool cursor
// offset, so the same slice was sent twice while the offset advanced by both
// slice lengths — duplicating some events and PERMANENTLY LOSING the segment in
// between (the spool exists precisely to guarantee at-least-once). Serialize.
let flushInProgress = false;
// How long a delivery takes, and how long the event loop goes without a turn.
// On the Windows runner the agent delivered ~5 events/s while the server takes
// ~150 ms a batch elsewhere: these two numbers say which side is slow — a
// slow server shows in deliveryMs, a blocked agent (synchronous wevtutil /
// PowerShell) in loopLagMaxMs. Reported in the [status] line and status.json.
const delivery = { n: 0, sumMs: 0, maxMs: 0, loopLagMaxMs: 0 };
{
  let expected = Date.now() + 500;
  const lagTimer = setInterval(() => {
    const t = Date.now();
    delivery.loopLagMaxMs = Math.max(delivery.loopLagMaxMs, t - expected);
    expected = t + 500;
  }, 500);
  if (lagTimer.unref) lagTimer.unref();
}
function deliverySummary() {
  return { deliveryMsAvg: delivery.n ? Math.round(delivery.sumMs / delivery.n) : 0, deliveryMsMax: delivery.maxMs, loopLagMaxMs: Math.max(0, delivery.loopLagMaxMs) };
}

async function flushQueue() {
  if (flushInProgress) return; // another flush is draining; this tick's data stays queued
  flushInProgress = true;
  try {
    // Drain the live queue in successive batches this tick, not just ONE. A
    // single high-volume source (syslog UDP, file tails) enqueues faster than
    // one BATCH_SIZE per flush, but flushes fire only from the 5s timer and
    // sparse capability ticks — so a one-batch-per-flush drain (~20-40 EPS) let
    // logQueue grow without bound on the HAPPY path (delivery healthy) until the
    // agent OOMed. Loop until the queue empties or a send fails.
    let liveBatches = 0;
    while (logQueue.length > 0) {
      // Older, spooled events get a turn however long the live queue stays
      // busy (LIVE_BATCHES_PER_SPOOL_REPLAY) — but never ahead of an urgent one.
      if (liveBatches >= LIVE_BATCHES_PER_SPOOL_REPLAY && urgentHead === 0 && !shuttingDown && logSpool.hasData()) {
        liveBatches = 0;
        if ((await replaySpoolBatch()) === "failed") return;
        continue;
      }
      liveBatches++;
      const batch = logQueue.splice(0, BATCH_SIZE);
      urgentHead = Math.max(0, urgentHead - batch.length);
      inFlightBatch = batch;
      try {
        const sentAt = Date.now();
        await sendWithRetry(
          `${config.url}/api/agents/logs`,
          "POST",
          batch,
        );
        inFlightBatch = null;
        const took = Date.now() - sentAt;
        delivery.n++; delivery.sumMs += took; delivery.maxMs = Math.max(delivery.maxMs, took);
        stats.totalSent += batch.length;
        if (debugSwitch.on()) dbg(`delivered ${batch.length} event(s) in ${took} ms (${logQueue.length} still queued; sources: ${summariseSources(batch)})`);
      } catch (err) {
        // Delivered, or taken by shutdown and already on disk: not ours to requeue.
        if (inFlightBatch !== batch) return;
        inFlightBatch = null;
        stats.lastError = err.message;
        if (debugSwitch.on()) dbg(`delivery of ${batch.length} event(s) FAILED: ${err.message}`);
        // Journal the failed batch to disk; fall back to the old in-memory
        // requeue when spooling is disabled (queueMaxDiskMb=0) or broken.
        if (!logSpool.enabled() || !spoolFailedBatch(batch)) {
          if (logQueue.length < 5000) {
            // Back in front, urgent events still first.
            const batchUrgent = batch.filter(isUrgentEvent);
            const batchBulk = batch.filter((e) => !isUrgentEvent(e));
            logQueue = batchUrgent.concat(logQueue.slice(0, urgentHead), batchBulk, logQueue.slice(urgentHead));
            urgentHead += batchUrgent.length;
          } else {
            stats.totalDropped += batch.length;
            reportEventLoss(
              "drop-queue-full",
              batch.length,
              "delivery is failing and the in-memory queue is full, with no disk spool to fall back on",
              { queueLength: logQueue.length, spoolEnabled: logSpool.enabled(), lastError: stats.lastError },
            );
          }
        }
        return; // delivery just failed — don't attempt spool replay now
      }
    }
    // Live queue delivered (or empty) — interleave a bounded spool replay.
    await drainSpool();
  } finally {
    flushInProgress = false;
  }
}

// Detailed delivery logging, switched on from the local console for a while
// (exsiem-console.js createDebugSwitch): each delivered batch, heartbeat and
// configuration pull is logged with its timing.
const debugSwitch = createDebugSwitch();
function dbg(message) { console.log(`[debug] ${message}`); }
function summariseSources(batch) {
  const n = new Map();
  for (const e of batch) { const k = (e && (e.source || e.category)) || "?"; n.set(k, (n.get(k) || 0) + 1); }
  return [...n.entries()].sort((a, b) => b[1] - a[1]).slice(0, 6).map(([k, c]) => `${k} ${c}`).join(", ");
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
      // The busy share of os.cpus()'s tick counters since the previous call —
      // no wmic (absent from Windows 11 24H2 / Server 2025), no process at all.
      return winSys().cpuPercent();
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
// Windows system facts (processes, fixed disks, CPU) without wmic; built on
// first use so a Linux agent never touches it.
let winSysInstance = null;
function winSys() { return winSysInstance || (winSysInstance = createWinSys()); }

function getRamPercent() {
  const total = os.totalmem();
  const free = os.freemem();
  return Math.round(((total - free) / total) * 100);
}

function getDiskPercent() {
  try {
    if (PLATFORM === "win32") {
      // The fixed disks through Get-CimInstance (wmic as the fallback, and one
      // warning when neither answers) — see exsiem-winsys.js. wmic's CSV once
      // read free space from the Caption column and reported every Windows
      // host as full; the parser that fixed it lives there now, for the fallback.
      return winSys().diskPercent();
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
  } else if (PLATFORM === "aix") {
    // AIX ships no default auth-log file — syslogd routing is configured per
    // /etc/syslog.conf, so tail the paths auth/authpriv is most commonly sent
    // to. The binary sources (errpt via /var/adm/ras/errlog and the
    // failedlogin database) are shipped through syslog forwarding instead.
    authLogPaths.push("/var/log/syslog", "/var/log/auth.log", "/var/log/messages", "/var/log/secure");
  } else if (PLATFORM === "win32") {
    // Windows: the Event Log watcher (wevtutil), not a file tail
    startWindowsEventWatcher();
    return;
  }

  // A path that is not there yet is watched for (a minimal image, or a syslog
  // daemon installed later): it used to be skipped for the life of the process.
  for (const logPath of authLogPaths) tailWhenPresent(logPath, "auth", "security");
}

let winEventInterval = null;
let lastWinEventTime = null;
// One page of the Security-log query. A 4624 record renders to ~2.5 KB of XML,
// so 500 of them is ~1.25 MB — MORE than exec()'s 1 MiB default maxBuffer,
// which is why the poll below sets its own. The cursor advances through a burst
// larger than a page one page per poll (/rd:false keeps the oldest).
const WIN_EVENT_PAGE = 500;
const WIN_EVENT_MAX_BUFFER = 16 * 1024 * 1024;
let winEventPollFailing = false;

// Pure: the complete `<Event …>…</Event>` blocks in one wevtutil /f:xml batch
// and the newest UTC SystemTime among them. A batch cut short by the exec
// buffer ends in a partial block, which is dropped — /rd:false makes the
// complete ones the OLDEST, so advancing to their newest timestamp is exact and
// the cut tail is re-read on the next poll instead of the feed freezing.
// `\b` prevents matching `<EventID>`, `<EventData>`, `<EventRecordID>` (all
// followed by a word char), so only the real element splits.
function splitWindowsEventBatch(stdout) {
  const blocks = String(stdout || "")
    .split(/(?=<Event\b)/)
    .filter((b) => b.includes("</Event>"));
  let maxSystemTime = null;
  for (const block of blocks) {
    const tsMatch = block.match(/SystemTime=['"]([^'"]+)['"]/);
    if (tsMatch && (maxSystemTime === null || tsMatch[1] > maxSystemTime)) {
      maxSystemTime = tsMatch[1];
    }
  }
  return { blocks, maxSystemTime };
}

function startWindowsEventWatcher() {
  if (winEventInterval) return;

  async function pollWindowsEvents() {
    try {
      // First run: seed the cursor to "now" and collect only NEW events from here
      // on. The old empty time filter shipped up to /c arbitrarily-old historical
      // logon events on startup as if they had just occurred.
      if (lastWinEventTime === null) {
        lastWinEventTime = new Date().toISOString();
        return;
      }
      // Strict `>` (was `>=`) so the event sitting exactly on the cursor boundary
      // isn't re-fetched and re-emitted as a duplicate each poll.
      const timeFilter = `and TimeCreated[@SystemTime > '${lastWinEventTime}']`;
      // Oldest-first (/rd:false) + XML output. Two properties matter here:
      //   1. /rd:false — the /c cap keeps the OLDEST events in the window, not
      //      the newest. With /rd:true a burst larger than /c (e.g. a 4625
      //      password-spray producing thousands of failed logons in one 30s
      //      poll) returned the newest /c and the cursor then jumped past the
      //      rest, permanently dropping the START of the spray — the most
      //      forensically important events. Oldest-first means the remainder
      //      stays in `(cursor, now]` and drains on the following polls.
      //   2. /f:xml — the rendered text `Date:` field is machine-LOCAL time,
      //      but the cursor is compared as UTC `@SystemTime`. Advancing the
      //      cursor from a local-time value would skew it by the TZ offset
      //      (skipping or infinitely re-fetching events). The XML
      //      `<TimeCreated SystemTime='…Z'/>` attribute is UTC ISO-8601, so we
      //      can feed it straight back into the `> cursor` filter.
      const cmd = `wevtutil qe Security "/q:*[System[(EventID=4624 or EventID=4625 or EventID=4634) ${timeFilter}]]" /f:xml /rd:false /c:${WIN_EVENT_PAGE} 2>nul`;
      // maxBuffer: with the 1 MiB default a page of ~400+ records made exec()
      // fail, the callback returned without advancing the cursor, and every
      // later poll re-issued the same growing query — the logon feed was dead
      // until a restart re-seeded the cursor to "now" and discarded the burst.
      exec(cmd, { encoding: "utf8", timeout: 8000, maxBuffer: WIN_EVENT_MAX_BUFFER }, (err, stdout) => {
        // Whatever came back — a full page, or a page truncated by the buffer
        // or a timeout — the COMPLETE blocks are the oldest events and are safe
        // to ship and advance past. Each record is a self-contained
        // `<Event …>…</Event>` element (no XML prolog, no wrapping root).
        const { blocks, maxSystemTime } = splitWindowsEventBatch(stdout);
        if (err && blocks.length === 0) {
          // Hard failure: nothing usable. Keep the cursor (the window is re-read
          // next poll) but SAY SO, once per failure streak — returning silently
          // here is exactly how the feed used to die unnoticed.
          if (!winEventPollFailing) {
            winEventPollFailing = true;
            const why = err.code === "ERR_CHILD_PROCESS_STDIO_MAXBUFFER"
              ? `output exceeded the ${Math.round(WIN_EVENT_MAX_BUFFER / 1024 / 1024)} MB buffer with no complete record`
              : String(err.message || err).replace(/\s+/g, " ").slice(0, 300);
            enqueue({
              message: `Windows Security log poll failed: ${why} — logon events are not being collected; the cursor is held and the poll will retry`,
              source: "agent-health",
              level: "warn",
              category: "agent-health",
              metadata: { event: "windows-security-poll-failed", code: err.code || null, cursor: lastWinEventTime },
            });
          }
          return;
        }
        if (winEventPollFailing) {
          winEventPollFailing = false;
          enqueue({
            message: "Windows Security log poll recovered — logon event collection resumed",
            source: "agent-health",
            level: "info",
            category: "agent-health",
            metadata: { event: "windows-security-poll-recovered", cursor: lastWinEventTime },
          });
        }
        for (const block of blocks) processWindowsEvent(block);
        // Advance the cursor to the newest event ACTUALLY returned, not to
        // wall-clock. When the batch is capped (burst > /c) or truncated, the
        // newest returned event is older than "now", so the next poll resumes
        // mid-burst and drains the tail — no silent loss. Only advance on a
        // parseable timestamp; otherwise keep the cursor and re-fetch next
        // poll (bounded duplicates) rather than risk skipping.
        if (maxSystemTime) lastWinEventTime = maxSystemTime;
      });
    } catch {
      // Non-fatal — Windows may not have wevtutil
    }
  }

  winEventInterval = setInterval(pollWindowsEvents, 30_000);
  pollWindowsEvents();
}

function processWindowsEvent(eventText) {
  // eventText is a single `<Event>…</Event>` XML block from `wevtutil … /f:xml`.
  // Match the EventID element specifically — `includes("4625")` would false-fire
  // on a record ID, SID, or timestamp digit that happens to contain the string.
  const idMatch = eventText.match(/<EventID[^>]*>(\d+)<\/EventID>/);
  const eventId = idMatch ? idMatch[1] : "";
  const isFailure = eventId === "4625";
  const isLogon = eventId === "4624";
  // 4624/4625/4634 carry the account under the TargetUserName EventData field.
  // Fall back to the rendered "Account Name:" line for any text-format input.
  const userMatch =
    eventText.match(/<Data Name=['"]TargetUserName['"]>([^<]*)<\/Data>/) ||
    eventText.match(/Account Name:\s*(\S+)/);
  const username = userMatch && userMatch[1] ? userMatch[1] : "unknown";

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
// Multi-line event joining (opt-in: config.multilineJoin) — see exsiem-multiline.js.
const { createMultilineJoiner } = require("./exsiem-multiline.js");

// Where each tailed file was read up to, kept across restarts — and the paths
// that were not there yet (exsiem-tailstate.js says what was lost without it).
const { resumeAt, createTailState } = require("./exsiem-tailstate.js");
const tailState = createTailState({
  file: path.join(process.cwd(), "agent-tail-state.json"),
  write: writeFileAtomic,
  log: (m) => console.warn(`[tail] ${m}`),
});
const TAIL_STATE_SAVE_MS = 5000;
let tailStateTimer = null;
const awaitedTails = new Map(); // path -> { source, category }
const AWAITED_TAIL_CHECK_MS = 15000;
let awaitedTailTimer = null;
/** Tail `filePath` now if it exists; otherwise as soon as it does. */
function tailWhenPresent(filePath, source, category) {
  if (fs.existsSync(filePath)) { startFileTail(filePath, source, category); return true; }
  awaitedTails.set(filePath, { source, category });
  if (!awaitedTailTimer) {
    awaitedTailTimer = setInterval(() => {
      for (const [p, t] of awaitedTails) {
        if (!fs.existsSync(p)) continue;
        awaitedTails.delete(p);
        console.log(`[tail] ${p} now exists — watching it from its first line`);
        startFileTail(p, t.source, t.category, { fromStart: true });
      }
    }, AWAITED_TAIL_CHECK_MS);
    if (typeof awaitedTailTimer.unref === "function") awaitedTailTimer.unref();
  }
  return false;
}

function startFileTail(filePath, source, category, opts = {}) {
  if (fileWatchers.has(filePath)) return;

  let position = 0;
  let inode = null;
  // Holds a trailing partial line (bytes consumed from the file but not yet
  // terminated by a newline) between reads — see the read handler below.
  let pending = "";

  // Opt-in multi-line joining (stack traces etc.) — see createMultilineJoiner.
  const emitEvent = (text) => {
    const level = detectLogLevel(text);
    enqueue({
      message: text.slice(0, 8192),
      source,
      level,
      category,
      metadata: { file: filePath },
    });
    // Also evaluate against local log-target detection rules (first line carries
    // the signature for line-oriented rules; the joined body preserves context).
    feedDetectionLog(text, source);
  };
  const joiner = config.multilineJoin
    ? createMultilineJoiner(emitEvent, config.multilineStartPattern)
    : null;

  // Hold ONE descriptor open across ticks, bound to the inode we're draining.
  // A poll-by-path tailer that re-opened `filePath` every tick lost data on every
  // rotation: after logrotate renames access.log→access.log.1 and creates a fresh
  // access.log, re-statting the path saw the NEW inode, so the loop reset
  // position=0 and the bytes written to the OLD file since the last read-to-EOF
  // (its trailing ≤ poll-interval of lines) were never read — silent loss on
  // essentially every rotation. Keeping the fd lets us drain the old inode to its
  // real EOF before switching to the rotated file.
  let fd = null;
  const closeFd = () => { if (fd !== null) { try { fs.closeSync(fd); } catch {} fd = null; } };

  try {
    fd = fs.openSync(filePath, "r");
    const st = fs.fstatSync(fd);
    inode = st.ino;
    // From where the last run stopped. A file never seen before starts at its
    // end (history is not shipped on first sight).
    const resume = resumeAt(tailState.get(filePath), st, { fromStart: opts.fromStart === true });
    position = resume.position;
    if (resume.reason === "resumed" && position < st.size) console.log(`[tail] ${filePath}: reading the ${st.size - position} byte(s) written while the agent was stopped`);
    if (resume.reason === "replaced-while-stopped") console.log(`[tail] ${filePath} was rotated or truncated while the agent was stopped — reading the current file from its first line`);
    if (resume.skipped > 0) {
      console.warn(`[tail] ${filePath}: ${resume.skipped} byte(s) written while the agent was stopped are older than the catch-up limit and were NOT read`);
      enqueue({
        message: `Log file ${filePath}: ${resume.skipped} bytes written while the agent was stopped were not collected (more than the catch-up limit behind)`,
        source: "exsiem-agent", level: "warn", category: "agent-health",
        metadata: { file: filePath, skippedBytes: resume.skipped, reason: "tail-catch-up-limit" },
      });
    }
  } catch {
    return;
  }

  console.log(`[tail] Watching: ${filePath}`);
  // The offset of the last WHOLE line: a partial line still held in `pending`
  // is read again from its start after a restart.
  const remember = () => tailState.set(filePath, inode, Math.max(0, position - Buffer.byteLength(pending, "utf8")));
  remember();
  if (!tailStateTimer) {
    tailStateTimer = setInterval(() => tailState.save(), TAIL_STATE_SAVE_MS);
    if (typeof tailStateTimer.unref === "function") tailStateTimer.unref();
  }

  // Read [position, endSize) from the currently-held fd, emitting complete lines
  // and holding a trailing partial line in `pending` until its newline arrives, so
  // a read that lands mid-line (file written mid-poll, or the 64 KB cap splitting a
  // line) can't ship one log line as two events — which would corrupt the message
  // and can defeat downstream regex/threshold detections (feedDetectionLog).
  // Decode across read boundaries with a stateful StringDecoder: a multi-byte
  // UTF-8 character that straddles a 64 KB read (or lands at the poll-cycle
  // EOF while the writer is mid-character) must not be decoded as two invalid
  // halves — bare Buffer.toString() turned each half into U+FFFD replacement
  // chars, corrupting the stored message AND the text feedDetectionLog matches
  // rules against. The decoder buffers the partial character until its
  // remaining bytes arrive. Re-created whenever the tail resets (rotation /
  // truncation), since a partial char from the old inode can never continue.
  let decoder = new StringDecoder("utf8");
  const drainTo = (endSize) => {
    while (position < endSize) {
      const buf = Buffer.alloc(Math.min(endSize - position, 64 * 1024));
      let bytesRead;
      try { bytesRead = fs.readSync(fd, buf, 0, buf.length, position); }
      catch { break; }
      if (bytesRead <= 0) break;
      position += bytesRead;
      const combined = pending + decoder.write(buf.subarray(0, bytesRead));
      const segments = combined.split("\n");
      pending = segments.pop() ?? ""; // (possibly empty) unterminated tail
      // Bound `pending` against a source that never emits a newline / one
      // pathologically long line — flush past 1 MB rather than grow unbounded.
      if (pending.length > 1024 * 1024) { segments.push(pending); pending = ""; }
      for (const line of segments) {
        if (!line.trim()) continue;
        if (joiner) joiner.push(line.slice(0, 8192)); // multi-line fold
        else emitEvent(line.slice(0, 2048));
      }
    }
  };

  const interval = setInterval(() => {
    try {
      if (fd === null) {
        // Re-acquire after a rotation where the replacement path didn't exist yet.
        try {
          fd = fs.openSync(filePath, "r");
          const st = fs.fstatSync(fd);
          position = 0; inode = st.ino; pending = ""; decoder = new StringDecoder("utf8");
        } catch { return; }
      }

      // 1) Drain the inode we currently hold to ITS EOF. After a rename-rotation the
      //    held fd still points at the OLD file, so this recovers the lines written
      //    to it since the last read (previously dropped when the loop jumped to the
      //    new inode). fstat the fd — not the path — to size the inode we hold.
      let heldSize;
      try { heldSize = fs.fstatSync(fd).size; } catch { closeFd(); return; }
      if (heldSize < position) {
        // In-place truncation (copytruncate) of the held inode — the pre-truncate
        // bytes are already gone from this inode; resume from the new start.
        position = 0; pending = ""; decoder = new StringDecoder("utf8");
      }
      drainTo(heldSize);

      // 2) Has the PATH been replaced by a new inode (rename-based rotation)? Switch
      //    only now that the old inode is fully drained.
      let pathStat;
      try { pathStat = fs.statSync(filePath); } catch { return; }
      if (pathStat.ino !== inode) {
        console.log(`[tail] Log rotation detected: ${filePath}`);
        closeFd();
        try {
          fd = fs.openSync(filePath, "r");
          inode = pathStat.ino;
          position = 0;  // new file — read from the beginning
          pending = "";  // the old file's partial tail cannot continue
          decoder = new StringDecoder("utf8"); // nor can its partial character
        } catch { fd = null; return; }
        try { drainTo(fs.fstatSync(fd).size); } catch {}
      }
      if (fd !== null) remember();
    } catch {
      // Transient (file briefly absent mid-rotation) — retry next cycle.
    }
  }, 2000);

  fileWatchers.set(filePath, { interval, close: closeFd, get position() { return position; } });
}

function detectLogLevel(line) {
  const l = line.toLowerCase();
  if (l.includes("crit") || l.includes("emerg") || l.includes("alert")) return "error";
  if (l.includes("error") || l.includes("err") || l.includes("fail") || l.includes("denied")) return "error";
  if (l.includes("warn")) return "warn";
  if (l.includes("debug")) return "debug";
  return "info";
}

// Canonical syslog PRI → level/category mapping, kept in PARITY with the server's
// syslogWorker.ts (SEVERITY_LEVEL / FACILITY_CATEGORY). The direct syslog listener
// derives the level from the PRI severity and the category from the PRI facility. The
// agent forwarder used to strip the PRI and guess the level from keywords while
// forcing category="syslog", so the SAME raw line reached the security gate with a
// different level/category and could be RETAINED via direct syslog but DROPPED via the
// agent relay (SOC audit F-03 — telemetry completeness depended on transport). Deriving
// level/category the same way here restores parity; the original raw line (PRI intact)
// is still forwarded in metadata.raw.
const SYSLOG_SEVERITY_LEVEL = { 0: "error", 1: "error", 2: "error", 3: "error", 4: "warn", 5: "warn", 6: "info", 7: "debug" };
const SYSLOG_FACILITY_CATEGORY = {
  0: "kernel", 1: "user", 2: "mail", 3: "system", 4: "security", 5: "syslog", 6: "printer", 7: "news",
  8: "uucp", 9: "clock", 10: "security", 11: "ftp",
  16: "local0", 17: "local1", 18: "local2", 19: "local3", 20: "local4", 21: "local5", 22: "local6", 23: "local7",
};

// Parse the RFC 3164/5424 priority <N> into { facility, severity }. Returns null when
// there is no valid PRI (the direct listener then falls back to pri=14 → user/info).
function parseSyslogPri(raw) {
  const m = /^<(\d{1,3})>/.exec(raw);
  if (!m) return null;
  const pri = parseInt(m[1], 10);
  if (!Number.isFinite(pri) || pri < 0 || pri > 191) return null;
  return { facility: Math.floor(pri / 8), severity: pri % 8 };
}

// Derive { level, category } for a raw syslog line exactly as the direct listener does:
// from the PRI when present, else the syslogWorker default (pri 14 → facility 1 "user",
// severity 6 "info"). This is the shared normalization the audit asked for.
function normalizeSyslogLevelCategory(raw) {
  const pri = parseSyslogPri(raw) || { facility: 1, severity: 6 };
  return {
    level: SYSLOG_SEVERITY_LEVEL[pri.severity] || "info",
    category: SYSLOG_FACILITY_CATEGORY[pri.facility] || "syslog",
  };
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
    const parsed = parseSyslogMessage(raw);
    // PRI-derived level/category (parity with the direct syslog listener), NOT a
    // keyword guess with a forced category — see normalizeSyslogLevelCategory / F-03.
    const { level, category } = normalizeSyslogLevelCategory(raw);
    enqueue({
      message: parsed,
      source: `syslog:${rinfo.address}`,
      level,
      category,
      // Forward the PRI-intact original line so the server re-derives the SAME
      // canonical parse as the direct listener (F-003). 8 KiB matches RFC5424's
      // typical max so long lines keep transport parity (was 1024, which truncated
      // long lines and lost parser attribution).
      metadata: { raw: raw.slice(0, 8192), remote: rinfo.address, port: rinfo.port },
    });
    feedDetectionLog(parsed, `syslog:${rinfo.address}`);
  });

  // syslogPort is remote-pushable and applied verbatim by the push/overlay
  // paths. dgram.bind() does NOT reject a non-numeric port — bind(NaN) silently
  // binds an EPHEMERAL port, so the forwarder logs "listening" while every
  // datagram sent to the configured port is lost. Clamp to a valid port.
  const syslogPort = safePort(config.syslogPort, 514);
  syslogServer.bind(syslogPort, "127.0.0.1", () => {
    console.log(`[syslog] UDP listener on localhost:${syslogPort}`);
  });
}

// ── Embedded OTLP/HTTP receiver ───────────────────────────────────────────────
// Native OpenTelemetry ingest on the endpoint (see exsiem-otlp.js). Flattened
// records ride the SAME enqueue()/spool path as the syslog forwarder, and OTLP
// log lines are fed to local detection for parity. OFF BY DEFAULT.
let otlpReceiver = null;
function startOtlpReceiver() {
  if (!config.enableOtlp) return;
  // otlpPort/otlpMaxBodyMb are remote-pushable, and the push/overlay paths apply
  // them verbatim (bypassing loadConfig()'s startup clamps). Re-clamp at the use
  // site: listen(NaN) throws synchronously (a startup crash-loop persisted by the
  // runtime overlay), and a NaN maxBodyBytes silently DISABLES the body cap
  // (`size > NaN` is always false) — reopening the unbounded-buffering OOM the cap
  // exists to close.
  otlpReceiver = createOtlpReceiver({
    enqueue,
    feedDetectionLog,
    log: (m) => console.log("[otlp] " + m),
    port: safePort(config.otlpPort, 4318),
    bind: config.otlpBind,
    maxBodyBytes: Math.max(1, parseInt(config.otlpMaxBodyMb, 10) || 16) * 1024 * 1024,
    authToken: config.otlpAuthToken,
  });
  otlpReceiver.start();
}

function parseSyslogMessage(raw) {
  // Strip RFC 3164 / 5424 priority <N>
  return raw.replace(/^<\d+>/, "").trim().slice(0, 2048);
}

// ── Custom log file watching ──────────────────────────────────────────────────
function startCustomLogWatchers() {
  // config.logSources is coerced to an array at load/push time (coerceListConfig);
  // safeStringList here is the same belt-and-braces fimPaths gets.
  for (const logPath of safeStringList(config.logSources)) {
    if (typeof logPath !== "string") continue;
    const resolved = path.isAbsolute(logPath) ? logPath : path.join(process.cwd(), logPath);
    if (!tailWhenPresent(resolved, path.basename(resolved), "custom")) {
      console.warn(`[watch] Custom log path not found: ${resolved} — it will be watched as soon as it exists`);
    }
  }
}

// ── Process monitor ───────────────────────────────────────────────────────────
let knownPids = new Set();

// The former hardcoded SUSPICIOUS_PATTERNS now live as DEFAULT_PROCESS_RULES
// inside exsiem-predetect.js, evaluated by the pre-detection engine below (see
// preDetect / reloadPreDetect). checkProcesses routes each new process through
// the engine so server-pushed + inline rules extend the built-in coverage, and
// the same engine runs offline with its verdicts spooled for later delivery.

// Cross-platform process listing — shared with the SCA interpreter's `p:`
// (process running) rule type so it doesn't need its own ps/tasklist logic.
function listProcesses() {
  const processList = [];
  try {
    if (PLATFORM === "win32") {
      // Win32_Process through Get-CimInstance, wmic as the fallback; when
      // neither answers the list is empty and exsiem-winsys.js has said so
      // once on stderr — it used to be empty silently on any build without wmic.
      for (const p of winSys().listProcesses()) processList.push(p);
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
  } catch {
    // Non-fatal — ps may not be available in restricted environments.
  }
  return processList;
}

async function checkProcesses() {
  if (!config.enableProcessMonitor) return;

  try {
    const processList = listProcesses();
    const currentPids = new Set(processList.map((p) => p.pid));

    // Route every NEW process through the local pre-detection engine (built-in
    // rules + server-pushed + inline). Detections ride the durable spool, so a
    // match made while the manager is offline is buffered and delivered on
    // reconnect. When local detection is disabled the process monitor still
    // tracks PIDs but raises no detections.
    for (const proc of processList) {
      if (!knownPids.has(proc.pid)) {
        if (config.enableLocalDetection) {
          for (const ev of preDetect.evalProcess(proc)) enqueue(ev);
        }
      }
    }

    knownPids = currentPids;
  } catch {
    // Non-fatal — ps may not be available in restricted environments
  }
}

// ── Process-execution telemetry + process-tree lineage ───────────────────────
// exsiem-proctree.js streams EVERY new process exec (not just a periodic list
// diff): Linux via an auditd execve rule (key exsiem_exec, coexists with
// whodata's exsiem_fim FIM rules) or a /proc poll fallback; Windows via 4688 +
// Sysmon 1; macOS via a ps diff. Each exec rides the durable spool as a
// source:'process-exec' event and is ALSO fed through the pre-detection engine
// (with lineage fields ppid/parentName/exe/cwd) so process + lineage rules fire.
// Rate-limited so a fork-bomb / build server can't flood the SIEM. OFF BY
// DEFAULT. For auditd/eventlog the module runs its own tail/poll timer; for the
// /proc + ps fallbacks the agent drives it on a managed interval.
const procTree = createProcTree({
  platform: PLATFORM,
  pollSecs: config.procExecPollSecs,
  log: (m) => console.warn("[process-exec] " + m),
  emit: (ev) => enqueue(ev),
  // Only route execs through pre-detection when local detection is on; the
  // built-in engine holds the compiled process rules (incl. lineage rules).
  evalProcess: (rec) => (config.enableLocalDetection ? preDetect.evalProcess(rec) : []),
});
let procExecStarted = false;

function procExecPollMs() {
  return Math.max(2, parseInt(config.procExecPollSecs, 10) || 5) * 1000;
}

// Bring the process-exec stream in line with the current config — called at
// startup and whenever a remote push touches enableProcessExec/procExecPollSecs.
// Idempotent: starts/stops the source and (re)arms the poll interval only for
// the poll-driven fallbacks (auditd/eventlog self-drive).
function syncProcExec() {
  try {
    if (config.enableProcessExec) {
      if (!procExecStarted) {
        const src = procTree.start();
        procExecStarted = true;
        console.log(`[process-exec] Started (source: ${src})`);
      }
      if (procTree.isPollDriven()) {
        setManagedInterval("procexec", procExecTick, procExecPollMs());
      } else if (managedIntervals.has("procexec")) {
        clearInterval(managedIntervals.get("procexec"));
        managedIntervals.delete("procexec");
      }
    } else {
      if (managedIntervals.has("procexec")) {
        clearInterval(managedIntervals.get("procexec"));
        managedIntervals.delete("procexec");
      }
      if (procExecStarted) {
        try { procTree.stop(); } catch {}
        procExecStarted = false;
      }
    }
  } catch (e) {
    console.warn("[process-exec] sync failed (continuing):", e.message);
  }
}

// One poll cycle for the /proc + ps fallbacks. Never throws into the interval.
async function procExecTick() {
  if (shuttingDown || !config.enableProcessExec) return;
  try { procTree.poll(); } catch (err) { stats.lastError = `procexec: ${err.message}`; }
}

// ── Credential-theft / memory-access detection (MITRE T1003) ─────────────────
// exsiem-credguard.js detects OS credential dumping per platform: Windows LSASS
// memory access (Sysmon EventID 10 dangerous GrantedAccess / Security 4656+4663
// handle-to-lsass) + SAM/reg-save/procdump/tool cmdlines; Linux ptrace /
// process_vm_readv / /etc/shadow reads via an auditd rule set (key exsiem_cred,
// coexists with whodata's exsiem_fim + proctree's exsiem_exec) plus /proc-mem &
// tool cmdline heuristics; macOS cmdline heuristics. Each finding is a
// source:'credential-guard' / level:'error' event mapped to a T1003 sub-technique
// and is ALSO fed through pre-detection. OFF BY DEFAULT. Windows self-drives a
// wevtutil timer and Linux+auditd self-drives an audit tail; the Linux/macOS
// cmdline ps-diff poll is agent-driven on a managed interval.
const credGuard = createCredGuard({
  platform: PLATFORM,
  signatures: config.credSignatures,
  lsassWhitelist: config.credLsassWhitelist,
  log: (m) => console.warn("[credential-guard] " + m),
  emit: (ev) => enqueue(ev),
  // Route findings' offending process/cmdline through pre-detection when local
  // detection is on (so cmdline-based rules fire on top of the built-in checks).
  evalProcess: (rec) => (config.enableLocalDetection ? preDetect.evalProcess(rec) : []),
});
let credGuardStarted = false;

function credGuardPollMs() {
  return Math.max(10, parseInt(config.credGuardPollSecs, 10) || 30) * 1000;
}

// Bring credential-guard in line with the current config — called at startup and
// whenever a remote push touches enableCredentialGuard/credGuardPollSecs.
// Idempotent: starts/stops the source and (re)arms the cmdline ps poll only for
// the poll-driven platforms (Linux/macOS; Windows + auditd self-drive).
function syncCredGuard() {
  try {
    if (config.enableCredentialGuard) {
      if (!credGuardStarted) {
        const src = credGuard.start();
        credGuardStarted = true;
        console.log(`[credential-guard] Started (source: ${src})`);
      }
      if (credGuard.isPollDriven()) {
        setManagedInterval("credguard", credGuardTick, credGuardPollMs());
      } else if (managedIntervals.has("credguard")) {
        clearInterval(managedIntervals.get("credguard"));
        managedIntervals.delete("credguard");
      }
    } else {
      if (managedIntervals.has("credguard")) {
        clearInterval(managedIntervals.get("credguard"));
        managedIntervals.delete("credguard");
      }
      if (credGuardStarted) {
        try { credGuard.stop(); } catch {}
        credGuardStarted = false;
      }
    }
  } catch (e) {
    console.warn("[credential-guard] sync failed (continuing):", e.message);
  }
}

// One poll cycle for the Linux/macOS cmdline ps-diff. Never throws into the interval.
async function credGuardTick() {
  if (shuttingDown || !config.enableCredentialGuard) return;
  try { credGuard.poll(); } catch (err) { stats.lastError = `credguard: ${err.message}`; }
}

// ── Persistence / autoruns change monitoring (MITRE Persistence, TA0003) ─────
// exsiem-persist.js enumerates the OS autostart surfaces (crontabs, systemd
// units + timers, rc.local, shell profiles on Linux; Run keys, Startup folder,
// scheduled tasks, services, Winlogon/IFEO on Windows; LaunchAgents/Daemons +
// login items on macOS), baselines them on the first poll, and thereafter emits
// a source:'persistence' event for every NEW/CHANGED (warning) or REMOVED (info)
// autorun, each mapped to a MITRE (sub-)technique and fed through pre-detection.
// Read-only enumeration; ALWAYS poll-driven, so the agent drives it on a managed
// interval. OFF BY DEFAULT.
const persist = createPersist({
  platform: PLATFORM,
  pollSecs: config.persistPollSecs,
  log: (m) => console.warn("[persistence] " + m),
  emit: (ev) => enqueue(ev),
  // Route the offending autorun record through pre-detection when local
  // detection is on (so cmdline rules fire on top of the change-detection).
  evalProcess: (rec) => (config.enableLocalDetection ? preDetect.evalProcess(rec) : []),
});
let persistStarted = false;

function persistPollMs() {
  return Math.max(30, parseInt(config.persistPollSecs, 10) || 300) * 1000;
}

// Bring the persistence monitor in line with the current config — called at
// startup and whenever a remote push touches enablePersistence/persistPollSecs.
// Persistence is always poll-driven, so when enabled we always arm the managed
// interval; idempotent start/stop otherwise.
function syncPersist() {
  try {
    if (config.enablePersistence) {
      if (!persistStarted) {
        const src = persist.start();
        persistStarted = true;
        console.log(`[persistence] Started (source: ${src})`);
      }
      setManagedInterval("persist", persistTick, persistPollMs());
    } else {
      if (managedIntervals.has("persist")) {
        clearInterval(managedIntervals.get("persist"));
        managedIntervals.delete("persist");
      }
      if (persistStarted) {
        try { persist.stop(); } catch {}
        persistStarted = false;
      }
    }
  } catch (e) {
    console.warn("[persistence] sync failed (continuing):", e.message);
  }
}

// One enumeration + diff cycle. Never throws into the interval.
async function persistTick() {
  if (shuttingDown || !config.enablePersistence) return;
  try { await persist.pollAsync(); } catch (err) { stats.lastError = `persist: ${err.message}`; }
}

// ── Identity / account & logon-activity monitoring (MITRE T1136/T1098/T1078/ ──
// T1548) ─────────────────────────────────────────────────────────────────────
// exsiem-identity.js enumerates the identity surfaces (Linux /etc/passwd users,
// privileged /etc/group membership, sudoers grants and SSH authorized_keys;
// Windows local users + Administrators + a Security event-log poll; macOS dscl
// users + admin group), baselines them on the first poll, and thereafter emits a
// source:'identity' event for every NEW/CHANGED (warning; error for UID→0,
// NOPASSWD sudo and new privileged-group members) or REMOVED (info) account/key/
// grant, each mapped to a MITRE (sub-)technique and fed through pre-detection.
// Read-only enumeration; ALWAYS poll-driven, so the agent drives it on a managed
// interval. OFF BY DEFAULT.
const identity = createIdentity({
  platform: PLATFORM,
  pollSecs: config.identityPollSecs,
  log: (m) => console.warn("[identity] " + m),
  emit: (ev) => enqueue(ev),
  // Route the offending identity record through pre-detection when local
  // detection is on (so subject/cmdline rules fire on top of change-detection).
  evalProcess: (rec) => (config.enableLocalDetection ? preDetect.evalProcess(rec) : []),
});
let identityStarted = false;

function identityPollMs() {
  return Math.max(30, parseInt(config.identityPollSecs, 10) || 300) * 1000;
}

// Bring the identity monitor in line with the current config — called at startup
// and whenever a remote push touches enableIdentity/identityPollSecs. Identity is
// always poll-driven, so when enabled we always arm the managed interval;
// idempotent start/stop otherwise.
function syncIdentity() {
  try {
    if (config.enableIdentity) {
      if (!identityStarted) {
        const src = identity.start();
        identityStarted = true;
        console.log(`[identity] Started (source: ${src})`);
      }
      setManagedInterval("identity", identityTick, identityPollMs());
    } else {
      if (managedIntervals.has("identity")) {
        clearInterval(managedIntervals.get("identity"));
        managedIntervals.delete("identity");
      }
      if (identityStarted) {
        try { identity.stop(); } catch {}
        identityStarted = false;
      }
    }
  } catch (e) {
    console.warn("[identity] sync failed (continuing):", e.message);
  }
}

// One enumeration + diff cycle. Never throws into the interval.
async function identityTick() {
  if (shuttingDown || !config.enableIdentity) return;
  try { identity.poll(); } catch (err) { stats.lastError = `identity: ${err.message}`; }
}

// ── Windows Event Log channels (see exsiem-winlog.js) ─────────────────────────
// Whole-channel collection against a persisted per-channel EventRecordID
// cursor: System and Application at Warning and worse, PowerShell, Defender,
// Task Scheduler and WinRM in full. Windows-only and a no-op elsewhere; the
// Security channel stays with the identity/credguard/proctree collectors, which
// read it for specific event ids with their own lineage and correlation.
function winLogOptions() {
  return {
    platform: PLATFORM,
    channels: config.winlogChannels,
    maxEventsPerPoll: config.winlogMaxEventsPerPoll,
    maxEventsPerSec: config.winlogMaxEventsPerSec,
    statePath: path.join(process.cwd(), "agent-winlog-cursors.json"),
    log: (m) => console.warn("[winlog] " + m),
    emit: (ev) => enqueue(ev),
  };
}
let winLog = createWinLog(winLogOptions());
let winLogStarted = false;

function winLogPollMs() {
  return Math.max(15, parseInt(config.winlogPollSecs, 10) || 60) * 1000;
}

// Bring channel collection in line with the current config — called at startup
// and whenever a push touches one of the winlog keys. Idempotent.
function syncWinLog() {
  try {
    if (PLATFORM !== "win32") return;
    if (config.enableWinEventLog) {
      if (!winLogStarted) {
        winLogStarted = winLog.start();
        if (winLogStarted) console.log(`[winlog] Started (${winLog.channels().length} channel(s))`);
      }
      if (winLogStarted) setManagedInterval("winlog", winLogTick, winLogPollMs());
    } else {
      if (managedIntervals.has("winlog")) {
        clearInterval(managedIntervals.get("winlog"));
        managedIntervals.delete("winlog");
      }
      if (winLogStarted) { try { winLog.stop(); } catch { /* cursors are best-effort */ } winLogStarted = false; }
    }
  } catch (e) {
    console.warn("[winlog] sync failed (continuing):", e.message);
  }
}

// The channel list is resolved once when the collector is built, so a pushed
// change to it needs a NEW collector — re-running sync alone would keep reading
// the old list. Cursors survive: they live in the state file, not the instance.
function rebuildWinLog() {
  try {
    if (PLATFORM !== "win32") return;
    if (winLogStarted) { try { winLog.stop(); } catch { /* cursors are best-effort */ } winLogStarted = false; }
    winLog = createWinLog(winLogOptions());
  } catch (e) {
    console.warn("[winlog] rebuild failed (continuing with the previous channels):", e.message);
  }
  syncWinLog();
}

// One pass over every configured channel. Never throws into the interval.
function winLogTick() {
  if (shuttingDown || !config.enableWinEventLog) return;
  try { winLog.poll(); } catch (err) { stats.lastError = `winlog: ${err.message}`; }
}

// ── Realtime file integrity (see exsiem-fimwatch.js) ─────────────────────────
// The OS says which path changed; the change is debounced and handed to the
// SAME per-file processing the periodic walk uses, so there is one baseline and
// one event shape. The walk is not replaced — it reconciles deletions and
// anything the watcher could not see.
let fimWatch = null;

function syncFimWatch() {
  try {
    if (!config.enableFim || !config.enableFimRealtime) {
      if (fimWatch) { try { fimWatch.stop(); } catch { /* already closed */ } fimWatch = null; }
      return;
    }
    if (fimWatch) { try { fimWatch.stop(); } catch { /* already closed */ } }
    fimWatch = createFimWatch({
      platform: PLATFORM,
      paths: safeStringList(config.fimPaths),
      debounceMs: config.fimDebounceMs,
      maxDirs: config.fimMaxWatchedDirs,
      log: (m) => console.warn("[fim-watch] " + m),
      onChange: (changedPath) => {
        // Exactly what the walk does for one file, including the baseline write
        // and the threat scan. A path that has vanished is left to the walk's
        // deletion sweep, which is the only place that can tell a delete from a
        // race with a rename.
        try {
          if (!config.enableFim) return;
          const st = fs.statSync(changedPath);
          if (!st.isFile()) return;
          processFimFile(changedPath, st, false);
          saveFimBaseline();
        } catch { /* vanished or unreadable — the walk reconciles it */ }
      },
    });
    const started = fimWatch.start();
    if (started) {
      console.log(`[fim-watch] Realtime file integrity on ${fimWatch.watchedDirCount()} director${fimWatch.watchedDirCount() === 1 ? "y" : "ies"}${fimWatch.isRecursive() ? " (recursive)" : ""}`);
    } else {
      fimWatch = null;
    }
  } catch (e) {
    console.warn("[fim-watch] could not start realtime watching (the periodic walk is unaffected):", e.message);
    fimWatch = null;
  }
}

// ── Resource budget (see exsiem-budget.js) ───────────────────────────────────
// Heavy scans pace themselves against measured CPU time and stand down when
// memory is already over budget. Rebuilt when a push changes either number.
let budget = createBudget({
  cpuPercent: config.agentCpuPercent,
  memMb: config.agentMaxMemoryMb,
  log: (m) => console.warn("[budget] " + m),
});
function rebuildBudget() {
  try {
    budget = createBudget({
      cpuPercent: config.agentCpuPercent,
      memMb: config.agentMaxMemoryMb,
      log: (m) => console.warn("[budget] " + m),
    });
    console.log(`[budget] CPU target ${budget.cpuPercent()}%, memory cap ${budget.memMb() || "none"}${budget.memMb() ? "MB" : ""}`);
  } catch (e) {
    console.warn("[budget] rebuild failed (continuing with the previous budget):", e.message);
  }
}

// ── Linux journald / macOS unified log (see exsiem-oslog.js) ─────────────────
// File tailing covers hosts that HAVE the files. journald and the macOS unified
// log are where the rest of the estate keeps the same events, each with a
// position that survives a restart: journald's own cursor, and for macOS a time
// window re-read with a one-second overlap and de-duplicated by content.
function osLogOptions() {
  return {
    platform: PLATFORM,
    priority: config.osLogPriority,
    units: config.osLogUnits,
    maxEventsPerPoll: config.osLogMaxEventsPerPoll,
    maxEventsPerSec: config.osLogMaxEventsPerSec,
    statePath: path.join(process.cwd(), "agent-oslog-state.json"),
    log: (m) => console.warn("[oslog] " + m),
    emit: (ev) => enqueue(ev),
  };
}
let osLog = createOsLog(osLogOptions());
let osLogStarted = false;

function osLogPollMs() {
  return Math.max(15, parseInt(config.osLogPollSecs, 10) || 60) * 1000;
}

function syncOsLog() {
  try {
    if (PLATFORM !== "linux" && PLATFORM !== "darwin") return;
    if (config.enableOsLog) {
      if (!osLogStarted) {
        const ok = osLog.start();
        osLogStarted = true;
        if (ok) console.log(`[oslog] Started (${PLATFORM === "darwin" ? "unified log" : "journald"})`);
      }
      // A host whose tool is missing stays "started" but unavailable: poll() is a
      // no-op, so no interval is armed and nothing retries a tool that is not there.
      if (osLog.isAvailable()) setManagedInterval("oslog", osLogTick, osLogPollMs());
    } else {
      if (managedIntervals.has("oslog")) {
        clearInterval(managedIntervals.get("oslog"));
        managedIntervals.delete("oslog");
      }
      if (osLogStarted) { try { osLog.stop(); } catch { /* position is best-effort */ } osLogStarted = false; }
    }
  } catch (e) {
    console.warn("[oslog] sync failed (continuing):", e.message);
  }
}

// The unit list and priority are resolved when the collector is built, so a
// pushed change needs a new one. The position survives: it lives in the state
// file, not the instance.
function rebuildOsLog() {
  try {
    if (PLATFORM !== "linux" && PLATFORM !== "darwin") return;
    if (osLogStarted) { try { osLog.stop(); } catch { /* best effort */ } osLogStarted = false; }
    osLog = createOsLog(osLogOptions());
  } catch (e) {
    console.warn("[oslog] rebuild failed (continuing with the previous settings):", e.message);
  }
  syncOsLog();
}

function osLogTick() {
  if (shuttingDown || !config.enableOsLog) return;
  try { osLog.poll(); } catch (err) { stats.lastError = `oslog: ${err.message}`; }
}

// ── Removable-media / USB storage monitoring (MITRE T1091/T1200/T1025/ ─────────
// T1052.001) ──────────────────────────────────────────────────────────────────
// exsiem-usbmon.js enumerates the removable-storage devices (Linux /sys/block
// removable devices + /proc/mounts; Windows removable logical disks via
// Get-CimInstance; macOS /Volumes + diskutil), baselines them on the first poll,
// and thereafter emits a source:'usb' event for every ATTACHED (warning) or
// REMOVED (info) device, each mapped to a MITRE technique (T1091 default). A USB
// storage device is not a process/connection, so — unlike identity/persist — it
// does NOT feed pre-detection. Read-only enumeration; ALWAYS poll-driven, so the
// agent drives it on a managed interval. OFF BY DEFAULT.
const usbMon = createUsbMon({
  platform: PLATFORM,
  pollSecs: config.usbMonPollSecs,
  log: (m) => console.warn("[usb-monitor] " + m),
  emit: (ev) => enqueue(ev),
});
let usbMonStarted = false;

// ── Endpoint deception (exsiem-decoy.js) ────────────────────────────────────
// Decoy TCP listeners + canary bait files on THIS host, feeding the platform
// deception engine through the ordinary event pipeline (source 'decoy',
// category 'deception'). Event-driven (sockets + fs.watch), not poll-driven —
// sync (re)arms or tears down the traps when the toggle or trap set changes.
const decoy = createDecoy({
  log: (m) => console.warn("[decoy] " + m),
  emit: (ev) => enqueue(ev),
  maxEventsPerMin: config.decoyMaxEventsPerMin,
});
let decoyStarted = false;

function syncDecoy() {
  try {
    if (config.enableDecoy) {
      // start() is idempotent-by-replacement: it tears down existing traps
      // first, so a decoyPorts/decoyFiles change re-arms with the new set.
      const armed = decoy.start({ decoyPorts: config.decoyPorts, decoyFiles: config.decoyFiles });
      decoyStarted = true;
      console.log(`[decoy] Armed: ${armed.listeners} listener(s), ${armed.canaries} canary file(s)`);
    } else if (decoyStarted) {
      decoy.stop();
      decoyStarted = false;
      console.log("[decoy] Disarmed");
    }
  } catch (e) {
    console.warn("[decoy] sync failed: " + (e && e.message ? e.message : String(e)));
  }
}

// ── AI client telemetry (exsiem-aiclient.js) ────────────────────────────────
// Discovers the local artifacts AI desktop apps and CLIs write — session
// transcripts carrying tool calls, MCP stdio logs, and the config file naming
// every tool server the agent may call — and emits a compact security event per
// action. This is the ONLY observation point for AI used outside the company's
// own cloud tenancy: a desktop client signed in to a personal or team account
// produces no audit feed the SOC can subscribe to.
//
// Metadata only by DEFAULT. Prompt and response text are never collected at any
// setting; `aiClientCaptureToolInput` opts in to raw tool arguments for estates
// that must audit agent actions in full. OFF BY DEFAULT, like the USB monitor —
// reading a user's AI session directory is a decision an operator makes, not one
// the agent makes for them.
const aiClientCollector = createAiClientCollector({
  emit: (ev) => enqueue(ev),
  captureToolInput: config.aiClientCaptureToolInput === true,
});
let aiClientTailsStarted = false;

function aiClientPollMs() {
  return Math.max(30, parseInt(config.aiClientPollSecs, 10) || 120) * 1000;
}

function aiClientTick() {
  try {
    aiClientCollector.tick();
    // Plain text logs (MCP stdio, local inference servers) go through the
    // agent's ordinary file tail so rotation and multi-line joining stay in one
    // place rather than being reimplemented in the collector.
    if (!aiClientTailsStarted) {
      for (const t of aiClientCollector.tailablePaths()) {
        startFileTail(t.path, t.client, "ai-platform");
      }
      aiClientTailsStarted = true;
    }
  } catch (err) {
    console.warn("[ai-client] tick failed: " + (err && err.message ? err.message : String(err)));
  }
}

let aiClientArmed = false;
function syncAiClient() {
  try {
    if (config.enableAiClientMonitor) {
      setManagedInterval("aiclient", aiClientTick, aiClientPollMs());
      if (!aiClientArmed) {
        aiClientArmed = true;
        console.log(`[ai-client] Started (poll every ${Math.round(aiClientPollMs() / 1000)}s, ${config.aiClientCaptureToolInput === true ? "tool input captured" : "metadata only"})`);
      }
    } else if (managedIntervals.has("aiclient")) {
      clearInterval(managedIntervals.get("aiclient"));
      managedIntervals.delete("aiclient");
      if (aiClientArmed) { aiClientArmed = false; console.log("[ai-client] Stopped"); }
    }
  } catch (err) {
    console.warn("[ai-client] sync failed: " + (err && err.message ? err.message : String(err)));
  }
}

function usbMonPollMs() {
  return Math.max(15, parseInt(config.usbMonPollSecs, 10) || 60) * 1000;
}

// Bring the USB monitor in line with the current config — called at startup and
// whenever a remote push touches enableUsbMonitor/usbMonPollSecs. USB monitoring
// is always poll-driven, so when enabled we always arm the managed interval;
// idempotent start/stop otherwise.
function syncUsbMon() {
  try {
    if (config.enableUsbMonitor) {
      if (!usbMonStarted) {
        const src = usbMon.start();
        usbMonStarted = true;
        console.log(`[usb-monitor] Started (source: ${src})`);
      }
      setManagedInterval("usbmon", usbMonTick, usbMonPollMs());
    } else {
      if (managedIntervals.has("usbmon")) {
        clearInterval(managedIntervals.get("usbmon"));
        managedIntervals.delete("usbmon");
      }
      if (usbMonStarted) {
        try { usbMon.stop(); } catch {}
        usbMonStarted = false;
      }
    }
  } catch (e) {
    console.warn("[usb-monitor] sync failed (continuing):", e.message);
  }
}

// One enumeration + diff cycle. Never throws into the interval.
async function usbMonTick() {
  if (shuttingDown || !config.enableUsbMonitor) return;
  try { usbMon.poll(); } catch (err) { stats.lastError = `usbmon: ${err.message}`; }
}

// ── Host-firewall change monitoring (MITRE T1562.004) ─────────────────────────
// exsiem-fwmon.js snapshots the host firewall posture (Linux ufw / iptables /
// firewalld; Windows netsh advfirewall per-profile state + inbound rules; macOS
// socketfilterfw + pfctl), baselines it on the first poll, and thereafter emits a
// source:'firewall' event when the firewall is DISABLED (error) or RE-ENABLED
// (info) per profile/backend, and when an inbound ALLOW rule is ADDED (warning)
// or REMOVED (warning on a flush, else info) — all mapped to T1562.004. Firewall
// state is not a process/connection, so — like the USB monitor — it does NOT feed
// pre-detection. Read-only enumeration; ALWAYS poll-driven, so the agent drives it
// on a managed interval. OFF BY DEFAULT.
const fwMon = createFwMon({
  platform: PLATFORM,
  pollSecs: config.fwMonPollSecs,
  log: (m) => console.warn("[firewall-monitor] " + m),
  emit: (ev) => { enqueue(ev); feedPollDetection(ev, "firewall"); },
});
let fwMonStarted = false;

function fwMonPollMs() {
  return Math.max(30, parseInt(config.fwMonPollSecs, 10) || 120) * 1000;
}

// Bring the firewall monitor in line with the current config — called at startup
// and whenever a remote push touches enableFirewallMonitor/fwMonPollSecs. Firewall
// monitoring is always poll-driven, so when enabled we always arm the managed
// interval; idempotent start/stop otherwise.
function syncFwMon() {
  try {
    if (config.enableFirewallMonitor) {
      if (!fwMonStarted) {
        const src = fwMon.start();
        fwMonStarted = true;
        console.log(`[firewall-monitor] Started (source: ${src})`);
      }
      setManagedInterval("fwmon", fwMonTick, fwMonPollMs());
    } else {
      if (managedIntervals.has("fwmon")) {
        clearInterval(managedIntervals.get("fwmon"));
        managedIntervals.delete("fwmon");
      }
      if (fwMonStarted) {
        try { fwMon.stop(); } catch {}
        fwMonStarted = false;
      }
    }
  } catch (e) {
    console.warn("[firewall-monitor] sync failed (continuing):", e.message);
  }
}

// One snapshot + diff cycle. Never throws into the interval.
async function fwMonTick() {
  if (shuttingDown || !config.enableFirewallMonitor) return;
  try { fwMon.poll(); } catch (err) { stats.lastError = `fwmon: ${err.message}`; }
}

// ── Loaded kernel-module / driver monitoring (MITRE T1547.006 / T1014 / T1068) ─
// exsiem-kmod.js enumerates the loaded ring-0 module surface (Linux /proc/modules
// + /sys/module/<name>/taint; Windows driverquery kernel-type drivers; macOS
// kextstat), baselines it on the first poll, and thereafter emits a source:'kernel'
// event when a module/driver is LOADED (warning, escalated to error + tagged T1014
// when unsigned / out-of-tree / tainted — the rootkit / BYOVD shape) or UNLOADED
// (info), all mapped to T1547.006. A loaded module is not a process/connection, so
// — like the USB / firewall monitors — it does NOT feed pre-detection. Read-only
// enumeration; ALWAYS poll-driven, so the agent drives it on a managed interval.
// OFF BY DEFAULT.
const kmod = createKmod({
  platform: PLATFORM,
  pollSecs: config.kernelMonPollSecs,
  log: (m) => console.warn("[kernel-monitor] " + m),
  emit: (ev) => { enqueue(ev); feedPollDetection(ev, "kernel"); },
});
let kmodStarted = false;

function kmodPollMs() {
  return Math.max(30, parseInt(config.kernelMonPollSecs, 10) || 120) * 1000;
}

// Bring the kernel monitor in line with the current config — called at startup and
// whenever a remote push touches enableKernelMonitor/kernelMonPollSecs. Kernel
// monitoring is always poll-driven, so when enabled we always arm the managed
// interval; idempotent start/stop otherwise.
function syncKmod() {
  try {
    if (config.enableKernelMonitor) {
      if (!kmodStarted) {
        const src = kmod.start();
        kmodStarted = true;
        console.log(`[kernel-monitor] Started (source: ${src})`);
      }
      setManagedInterval("kmod", kmodTick, kmodPollMs());
    } else {
      if (managedIntervals.has("kmod")) {
        clearInterval(managedIntervals.get("kmod"));
        managedIntervals.delete("kmod");
      }
      if (kmodStarted) {
        try { kmod.stop(); } catch {}
        kmodStarted = false;
      }
    }
  } catch (e) {
    console.warn("[kernel-monitor] sync failed (continuing):", e.message);
  }
}

// One enumeration + diff cycle. Never throws into the interval.
async function kmodTick() {
  if (shuttingDown || !config.enableKernelMonitor) return;
  try { kmod.poll(); } catch (err) { stats.lastError = `kmod: ${err.message}`; }
}

// ── DNS-activity monitoring (MITRE T1568.002 / T1048.003 / T1071.004) ──────────
// exsiem-dnsmon.js observes the domains the host resolves (Windows ipconfig
// /displaydns; Linux a configurable dnsmasq-style query log; macOS dscacheutil),
// seeds a baseline on the first poll, and thereafter emits a source:'dns' event
// ONLY for a NEW domain a pure heuristic flags as DGA (T1568.002), DNS tunneling /
// exfil (T1048.003) or a blocklist / DNS-C2 hit (T1071.004) — benign lookups never
// emit. A resolved domain is not a process/connection, so — like the USB /
// firewall / kernel monitors — it does NOT feed pre-detection. Read-only; ALWAYS
// poll-driven. OFF BY DEFAULT. The blocklist is merged into the module at build,
// so a list/path change needs a re-sync (restart of the source) — the push handler
// logs that below.
const dnsMon = createDnsMon({
  platform: PLATFORM,
  pollSecs: config.dnsMonPollSecs,
  queryLogPath: config.dnsQueryLogPath,
  blocklist: config.dnsBlocklist,
  log: (m) => console.warn("[dns-monitor] " + m),
  emit: (ev) => { enqueue(ev); feedPollDetection(ev, "dns"); },
});
let dnsMonStarted = false;

function dnsMonPollMs() {
  return Math.max(15, parseInt(config.dnsMonPollSecs, 10) || 60) * 1000;
}

// Bring the DNS monitor in line with the current config — called at startup and
// whenever a remote push touches enableDnsMonitor/dnsMonPollSecs. DNS monitoring is
// always poll-driven, so when enabled we always arm the managed interval;
// idempotent start/stop otherwise.
function syncDnsMon() {
  try {
    if (config.enableDnsMonitor) {
      if (!dnsMonStarted) {
        const src = dnsMon.start();
        dnsMonStarted = true;
        console.log(`[dns-monitor] Started (source: ${src})`);
      }
      setManagedInterval("dnsmon", dnsMonTick, dnsMonPollMs());
    } else {
      if (managedIntervals.has("dnsmon")) {
        clearInterval(managedIntervals.get("dnsmon"));
        managedIntervals.delete("dnsmon");
      }
      if (dnsMonStarted) {
        try { dnsMon.stop(); } catch {}
        dnsMonStarted = false;
      }
    }
  } catch (e) {
    console.warn("[dns-monitor] sync failed (continuing):", e.message);
  }
}

// One observe + diff cycle. Never throws into the interval.
async function dnsMonTick() {
  if (shuttingDown || !config.enableDnsMonitor) return;
  try { dnsMon.poll(); } catch (err) { stats.lastError = `dnsmon: ${err.message}`; }
}

// ── Cryptominer / resource-hijacking monitor (MITRE T1496) ────────────────────
// Enumerates processes with their %CPU and emits ONLY on a real signal — a curated
// miner-behavior signature (CPU-independent) or sustained high CPU from a suspicious
// exe path (fileless/dropped miner). Sustained high CPU on a benign path NEVER emits
// (deliberately LOW false positives). A mining verdict is not a process/connection,
// so — like the USB / firewall / kernel / DNS monitors — it does NOT feed
// pre-detection. Read-only; ALWAYS poll-driven. OFF BY DEFAULT. The signature list is
// merged into the module at build, so a minerSignatures change needs a re-sync
// (restart of the source) — the push handler logs that below.
const cryptoMine = createCryptoMine({
  platform: PLATFORM,
  pollSecs: config.cryptoMonPollSecs,
  cpuThreshold: config.cryptoCpuThreshold,
  signatures: config.minerSignatures,
  log: (m) => console.warn("[cryptominer] " + m),
  emit: (ev) => { enqueue(ev); feedPollDetection(ev, "cryptominer"); },
});
let cryptoMineStarted = false;

function cryptoMinePollMs() {
  return Math.max(30, parseInt(config.cryptoMonPollSecs, 10) || 60) * 1000;
}

// Bring the cryptominer monitor in line with the current config — called at startup
// and whenever a remote push touches enableCryptominerMonitor/cryptoMonPollSecs.
// Cryptominer monitoring is always poll-driven, so when enabled we always arm the
// managed interval; idempotent start/stop otherwise.
function syncCryptoMine() {
  try {
    if (config.enableCryptominerMonitor) {
      if (!cryptoMineStarted) {
        const src = cryptoMine.start();
        cryptoMineStarted = true;
        console.log(`[cryptominer] Started (source: ${src})`);
      }
      setManagedInterval("cryptomine", cryptoMineTick, cryptoMinePollMs());
    } else {
      if (managedIntervals.has("cryptomine")) {
        clearInterval(managedIntervals.get("cryptomine"));
        managedIntervals.delete("cryptomine");
      }
      if (cryptoMineStarted) {
        try { cryptoMine.stop(); } catch {}
        cryptoMineStarted = false;
      }
    }
  } catch (e) {
    console.warn("[cryptominer] sync failed (continuing):", e.message);
  }
}

// One enumerate + classify cycle. Never throws into the interval.
async function cryptoMineTick() {
  if (shuttingDown || !config.enableCryptominerMonitor) return;
  try { cryptoMine.poll(); } catch (err) { stats.lastError = `cryptomine: ${err.message}`; }
}

// ── Kernel-level telemetry sidecar (Wave K-0 — GATED, OFF BY DEFAULT) ─────────
// exsiem-ktelemetry.js consumes an OPTIONAL native sidecar (Go CO-RE eBPF on
// Linux, .NET-AOT ETW on Windows — a documented FUTURE phase, not bundled) that
// streams normalized NDJSON kernel events into the agent, closing proctree's
// between-poll gap in real time. Each event is emitted (reusing the EXISTING
// process/network/credential-access/kernel/identity categories) and, for process/
// connection-shaped events, ALSO fed through pre-detection so the same rules fire
// on the live kernel stream. It is STREAM-driven (isPollDriven() === false): the
// sidecar self-drives, so there is NO managed poll interval — syncKTelemetry just
// starts/stops the source, modelling proctree's self-driven auditd case. With no
// sidecar configured/present start() is a silent, safe no-op (graceful degradation
// to userland polling). preDetect exposes evalConnection, so we wire it directly.
// Rebuildable so auto-provisioning can swap in the resolved sidecar path + pin
// before start (the consumer captures path/pin at construction time).
function buildKTelemetry() {
  return createKTelemetry({
    platform: PLATFORM,
    sidecarPath: config.kernelTelemetrySidecarPath,
    expectedSha256: config.kernelTelemetrySidecarSha256,
    eventAllowlist: config.kernelTelemetryEvents,
    log: (m) => console.warn("[kernel-telemetry] " + m),
    emit: (ev) => enqueue(ev),
    evalProcess: (rec) => (config.enableLocalDetection ? preDetect.evalProcess(rec) : []),
    evalConnection: (rec) => (config.enableLocalDetection && preDetect.evalConnection ? preDetect.evalConnection(rec) : []),
  });
}
let kTelemetry = buildKTelemetry();
let kTelemetryStarted = false;

// Turnkey sidecar provisioner: fetches the SIGNED add-ons manifest, downloads the
// binary matching this host's os/arch into INSTALL_DIR, verifies its sha256, and
// hands back the verified { path, sha256 }. Injected I/O reuses the agent's own
// authenticated HTTP helpers (identical to the self-upgrade path).
const sidecarProvisioner = createSidecarProvisioner({
  installDir: __dirname, // == INSTALL_DIR (defined later); avoid its TDZ here
  platform: PLATFORM,
  enabled: () => !!(config.enableKernelTelemetry && config.kernelTelemetryAutoProvision),
  verifyToken: () => config.updateVerifyToken,
  serverSigningKey: () => config.serverSigningKey,
  // Local-only (never a REMOTE_CONFIG_KEY, like updateVerifyToken itself): a server that
  // could set this would be waiving the very check that protects against it.
  allowUnsignedManifest: () => config.kernelTelemetryAllowUnsignedManifest,
  fetchAddonsManifest: async () => {
    const res = await sendWithRetry(`${config.url}/api/agents/addons`, "GET", {});
    return JSON.parse(res.body || "{}");
  },
  downloadAddon: (name, destPath) => downloadToFile(`${config.url}/downloads/agent-addons/${name}`, destPath),
  emit: (ev) => enqueue(ev),
  log: (m) => console.log("[kernel-telemetry] " + m),
});

// Provision (if enabled) the sidecar before starting, wiring the verified path +
// pin into config so the consumer's verify-before-spawn gate has the right hash.
// Never throws; on any failure it leaves config as-is and the consumer degrades.
//
// SINGLE-FLIGHT: syncKTelemetry() is invoked UNAWAITED from startup and from
// every remote-config apply, so two provisioning passes could otherwise overlap
// and race on the provisioner's shared `<sidecar>.part` staging file (one run's
// download deleted/renamed out from under another). We memoize the in-flight
// promise so concurrent callers share a single ensure() run; the next call after
// it settles starts fresh.
let provisionInFlight = null;
function provisionKTelemetry() {
  if (provisionInFlight) return provisionInFlight;
  provisionInFlight = (async () => {
    if (!(config.enableKernelTelemetry && config.kernelTelemetryAutoProvision)) return;
    try {
      const r = await sidecarProvisioner.ensure();
      if (r && (r.status === "installed" || r.status === "current") && r.path) {
        const changed = config.kernelTelemetrySidecarPath !== r.path || config.kernelTelemetrySidecarSha256 !== r.sha256;
        config.kernelTelemetrySidecarPath = r.path;
        config.kernelTelemetrySidecarSha256 = r.sha256;
        if (changed) {
          // Rebuild + restart so the consumer picks up the new path/pin.
          if (kTelemetryStarted) { try { kTelemetry.stop(); } catch {} kTelemetryStarted = false; }
          kTelemetry = buildKTelemetry();
          console.log(`[kernel-telemetry] auto-provisioned sidecar (${r.status}): ${r.name} v${r.version}`);
        }
      } else if (r && r.status !== "current" && r.status !== "disabled") {
        console.log(`[kernel-telemetry] auto-provision: ${r.status}${r.reason ? " (" + r.reason + ")" : ""}`);
      }
    } catch (e) {
      console.warn("[kernel-telemetry] auto-provision failed (continuing):", e.message);
    }
  })().finally(() => { provisionInFlight = null; });
  return provisionInFlight;
}

// Bring kernel telemetry in line with the current config — called at startup and
// whenever a remote push touches enableKernelTelemetry / the sidecar path / the
// event allowlist. Because the source is STREAM-driven (not poll-driven) this only
// starts/stops it — it never arms a managed interval (mirrors syncProcExec's
// self-driven auditd branch where isPollDriven() is false). Idempotent. Async so
// it can auto-provision the sidecar first when that is enabled.
async function syncKTelemetry() {
  try {
    if (config.enableKernelTelemetry) {
      await provisionKTelemetry();
      if (!kTelemetryStarted) {
        const src = kTelemetry.start();
        kTelemetryStarted = true;
        console.log(`[kernel-telemetry] Started (source: ${src})`);
      }
    } else if (kTelemetryStarted) {
      try { kTelemetry.stop(); } catch {}
      kTelemetryStarted = false;
    }
  } catch (e) {
    console.warn("[kernel-telemetry] sync failed (continuing):", e.message);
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
    writeFileAtomic(FIM_BASELINE_PATH, JSON.stringify(fimBaseline));
  } catch (e) {
    console.warn("[fim] Failed to persist baseline:", e.message);
  }
}

// Hash in 1 MB chunks through a file descriptor opened O_NOFOLLOW, bounded by
// FIM_MAX_HASH_BYTES. `readFileSync` pulled the whole file into memory: a
// 1.5 GB (sparse) file under a watched directory stalled the event loop for
// ~12 s and grew RSS by 1.5 GB per cycle; one larger than free memory
// OOM-killed the root agent. Above the cap the caller records size/mtime only
// (returns null) and says so once. O_NOFOLLOW closes the walk-then-open race
// where a file is swapped for a symlink to a root-only target between the
// lstat in collectFimTargets and the read here.
const FIM_MAX_HASH_BYTES = Math.max(1, parseInt(process.env.FIM_MAX_HASH_MB || "64", 10) || 64) * 1024 * 1024;
const FIM_HASH_CHUNK = 1024 * 1024;
function hashFile(filePath, knownSize) {
  const flags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0);
  const fd = fs.openSync(filePath, flags);
  try {
    const st = fs.fstatSync(fd);
    if (!st.isFile()) return null;
    if (st.size > FIM_MAX_HASH_BYTES || (knownSize != null && knownSize > FIM_MAX_HASH_BYTES)) return null;
    const hash = crypto.createHash("sha256");
    const buf = Buffer.allocUnsafe(Math.min(FIM_HASH_CHUNK, Math.max(1, st.size)));
    let pos = 0;
    for (;;) {
      const n = fs.readSync(fd, buf, 0, buf.length, pos);
      if (n <= 0) break;
      hash.update(n === buf.length ? buf : buf.subarray(0, n));
      pos += n;
      if (pos > FIM_MAX_HASH_BYTES) return null; // grew under us
    }
    return hash.digest("hex");
  } finally {
    try { fs.closeSync(fd); } catch {}
  }
}

// ── FIM who-data (Linux attribution via auditd) ──────────────────────────────
// exsiem-whodata.js installs one auditd watch rule per FIM path (key
// "exsiem_fim"), tails audit.log, and keeps a short path -> who ring buffer.
// scanFim() joins the freshest record into the event's metadata as `who`;
// with no auditd (or no matching record) the FIM event ships unchanged.
const whodata = createWhodata();

// Bring the whodata rules/tail in line with the current config — called at
// startup and whenever a remote push touches enableWhodata/enableFim/fimPaths.
// start() is idempotent (adds/removes only OUR rule delta) and stop() only
// removes rules we added; the audit ruleset is never flushed.
function syncWhodata() {
  const want = PLATFORM === "linux" && config.enableFim && config.enableWhodata && config.fimPaths.length > 0;
  if (!want) {
    whodata.stop();
    return;
  }
  whodata.start(config.fimPaths.map((p) => (path.isAbsolute(p) ? p : path.join(process.cwd(), p))));
}

// ── On-endpoint threat scanning (FIM piggyback) ───────────────────────────────
// exsiem-threatscan.js scans each FIM-flagged (added/modified) file against
// known-bad hash lists + a YARA-subset engine. Rules come from local config
// AND from the server (GET /api/agents/threat-rules), merged here. A scan
// failure is isolated inside the module and never breaks FIM.
const threatScan = createThreatScan({ log: (m) => console.warn("[threat-scan] " + m) });
// Last rule set pulled from the server, kept so we can re-merge with local
// config whenever either side changes without another network round trip.
let serverThreatRules = { hashes: [], yaraRules: [] };

// Recompile the active rule set from the merge of server-pulled rules and any
// locally-configured threatHashes/threatYaraRules. Cheap and idempotent.
function reloadThreatScan() {
  const summary = threatScan.load({
    threatScanMaxBytes: config.threatScanMaxBytes,
    threatHashes: [...(serverThreatRules.hashes || []), ...(Array.isArray(config.threatHashes) ? config.threatHashes : [])],
    // The built-in rules (EICAR, PHP webshell, reverse shell, XMRig config)
    // load after the tenant's and local rules, so a fresh install scans for
    // something; a tenant rule with a built-in's id replaces it.
    threatYaraRules: withBuiltinRules([...(serverThreatRules.yaraRules || []), ...(Array.isArray(config.threatYaraRules) ? config.threatYaraRules : [])]),
  });
  return summary;
}

// Pull the tenant's enabled hash/YARA rules from the server and re-merge. Only
// runs when threat scanning is enabled; a failure keeps the last-known rules.
async function pullThreatRules() {
  if (!config.enableThreatScan) return;
  try {
    const res = await sendWithRetry(`${config.url}/api/agents/threat-rules`, "GET", {});
    const parsed = JSON.parse(res.body || "{}");
    serverThreatRules = {
      hashes: Array.isArray(parsed.hashes) ? parsed.hashes : [],
      yaraRules: Array.isArray(parsed.yaraRules) ? parsed.yaraRules : [],
    };
    const summary = reloadThreatScan();
    console.log(`[threat-scan] Loaded ${summary.hashCount} hash IOC(s) and ${summary.ruleCount} YARA-subset rule(s), ${BUILTIN_THREAT_RULES.length} of them built in` +
      (summary.warnings.length ? ` (${summary.warnings.length} skipped)` : ""));
  } catch (err) {
    stats.lastError = `threat-rules pull failed: ${err.message}`;
  }
}

// ── Agent-side pre-detection (local offline detection engine) ─────────────────
// exsiem-predetect.js evaluates detection rules ON THE ENDPOINT against new
// processes (checkProcesses) and tailed log lines (feedDetectionLog). Its
// built-in process rules preserve the agent's original hardcoded coverage;
// server-pulled (GET /api/agents/detection-rules) + inline localDetectionRules
// ADD to them. A match rides the durable spool so offline detections deliver on
// reconnect.
const preDetect = createPreDetect({ log: (m) => console.warn("[pre-detect] " + m), preventionMode: config.preventionMode });
// Last rule set pulled from the server, kept so we can re-merge with local
// config whenever either side changes without another network round trip.
let serverDetectionRules = [];

// Recompile the active rule set: built-in defaults (inside the engine) + server-
// pulled + any inline localDetectionRules. Cheap and idempotent.
function reloadPreDetect() {
  return preDetect.load({
    rules: [
      ...(Array.isArray(serverDetectionRules) ? serverDetectionRules : []),
      ...(Array.isArray(config.localDetectionRules) ? config.localDetectionRules : []),
    ],
  });
}

// Feed one tailed log line to the engine. Never re-ingests the engine's own
// 'pre-detection' output (guarded in evalLog), so there is no feedback loop.
function feedDetectionLog(line, source) {
  if (!config.enableLocalDetection) return;
  try {
    for (const ev of preDetect.evalLog({ line, source })) enqueue(ev);
  } catch {
    // Isolated inside the engine already; belt-and-suspenders here.
  }
}

// Route a poll-monitor detection event (kernel-module / firewall / DNS /
// cryptominer) through the on-device pre-detection engine so operator + content-
// pack rules can ALSO fire on these streams — not just each module's built-in
// heuristic. The modules deliberately take no eval hook (a loaded module, a
// firewall change, or a resolved domain is not a live process/connection tuple,
// so evalProcess/evalConnection don't apply), but each IS a log-shaped textual
// observation, so it matches LOG-target rules via the event's message. A
// cryptominer verdict additionally carries a real process (pid/exe/cmdline), so
// it ALSO runs the PROCESS rules. Wiring this at the agent's emit seam — rather
// than inside the modules — keeps each module's "emits only its own source" unit
// contract intact. Gated + isolated exactly like feedDetectionLog; a rule-engine
// hiccup must never break telemetry emit. Detections (source 'pre-detection')
// are enqueued but never re-fed, so there is no feedback loop.
function feedPollDetection(ev, sourceTag) {
  if (!config.enableLocalDetection || !ev) return;
  try {
    if (ev.message) {
      for (const d of preDetect.evalLog({ line: String(ev.message), source: sourceTag })) enqueue(d);
    }
    // Only the cryptominer stream carries a genuine process; the others are
    // module/firewall/domain observations, so we don't misfeed them as processes.
    if (sourceTag === "cryptominer") {
      const md = ev.metadata;
      if (md && (md.exe || md.cmd || md.name)) {
        for (const d of preDetect.evalProcess({
          pid: md.pid,
          cmd: md.cmd || md.name || "",
          exe: md.exe || undefined,
          user: md.user || undefined,
        })) enqueue(d);
      }
    }
  } catch {
    // Isolated; pre-detection must never break the telemetry emit path.
  }
}

// Pull the tenant's enabled detection rules from the server and re-merge. Only
// runs when local detection is enabled; a failure keeps the last-known rules.
async function pullDetectionRules() {
  if (!config.enableLocalDetection) return;
  try {
    const res = await sendWithRetry(`${config.url}/api/agents/detection-rules`, "GET", {});
    const parsed = JSON.parse(res.body || "{}");
    serverDetectionRules = Array.isArray(parsed.rules) ? parsed.rules : [];
    const summary = reloadPreDetect();
    console.log(`[pre-detect] Loaded ${summary.ruleCount} rule(s) (${summary.processRuleCount} process, ${summary.logRuleCount} log, ${summary.connectionRuleCount} connection)` +
      (summary.warnings.length ? ` (${summary.warnings.length} skipped)` : ""));
  } catch (err) {
    stats.lastError = `detection-rules pull failed: ${err.message}`;
  }
}

// ── Edge log pipeline (drop / sample / redact / enrich before ship) ───────────
// exsiem-logpipe.js runs an ordered rule set INSIDE enqueue() (above) so noisy
// hosts stop flooding the SIEM. OFF BY DEFAULT (passthrough). Rules come from
// local config AND from the server (GET /api/agents/log-pipeline), merged here.
// The agent's OWN operational/health events always bypass (see enqueue). A
// failing rule is fail-open — it can never lose an event.
const logPipeline = createLogPipeline({ log: (m) => console.warn("[log-pipe] " + m) });

// ── Cloud metadata / IMDS enrichment (see exsiem-cloudmeta.js) ────────────────
// Detects the cloud (AWS→GCP→Azure) and collects instance identity ONCE, then
// stamps event.metadata.cloud onto every enqueued event (enrich() below) and
// surfaces the context on the inventory + register/heartbeat. OFF BY DEFAULT.
// A non-cloud host fails fast and this stays a no-op. Refreshed on a long
// interval so a rotated IAM role / tags are picked up without a restart.
const cloudMeta = createCloudMeta({ log: (m) => console.warn("[cloud-meta] " + m) });
// Rate-limit re-emission of the same posture finding so a refresh loop can't
// spam the SIEM if the misconfig persists (it's emitted once per boot, then
// only if the finding set actually changes).
let lastCloudFindingKeys = "";
// Last rule set pulled from the server, kept so we can re-merge with local
// config whenever either side changes without another network round trip.
let serverPipelineRules = [];

// Recompile the active rule set from the merge of server-pulled rules and any
// locally-configured logPipelineRules (server rules first, so an inline rule can
// refine after them). Cheap and idempotent.
function reloadLogPipeline() {
  return logPipeline.load({
    logPipelineRules: [
      ...(Array.isArray(serverPipelineRules) ? serverPipelineRules : []),
      ...(Array.isArray(config.logPipelineRules) ? config.logPipelineRules : []),
    ],
  });
}

// Pull the tenant's enabled pipeline rules from the server and re-merge. Only
// runs when the pipeline is enabled; a failure keeps the last-known rules.
async function pullLogPipelineRules() {
  if (!config.enableLogPipeline) return;
  try {
    const res = await sendWithRetry(`${config.url}/api/agents/log-pipeline`, "GET", {});
    const parsed = JSON.parse(res.body || "{}");
    serverPipelineRules = Array.isArray(parsed.rules) ? parsed.rules : [];
    const summary = reloadLogPipeline();
    console.log(`[log-pipe] Loaded ${summary.ruleCount} pipeline rule(s)` +
      (summary.warnings.length ? ` (${summary.warnings.length} skipped)` : ""));
  } catch (err) {
    stats.lastError = `log-pipeline pull failed: ${err.message}`;
  }
}

// Emit a periodic pipeline-stats health event so operators can see what the
// edge pipeline is actually doing (how much it dropped/sampled/redacted). This
// event uses source 'agent-logpipe' and category 'agent-health', so it BYPASSES
// the pipeline itself (never filtered/redacted). Rate-limited by the caller's
// interval. Counters are reset after each emit so each event is a delta window.
function emitLogPipelineStats() {
  if (!config.enableLogPipeline || !logPipeline.isActive()) return;
  const s = logPipeline.getStats();
  // Nothing shaped this window — skip a noise-free heartbeat of zeros.
  if (s.dropped === 0 && s.sampledOut === 0 && s.redacted === 0 && s.enriched === 0 && s.errors === 0) {
    logPipeline.resetStats();
    return;
  }
  enqueue({
    message: `Edge log pipeline: dropped ${s.dropped}, sampled-out ${s.sampledOut}, redacted ${s.redacted}, enriched ${s.enriched} (${s.ruleCount} rules)` +
      (s.errors ? `, ${s.errors} rule error(s)` : ""),
    source: "agent-logpipe",
    level: s.errors ? "warn" : "info",
    category: "agent-health",
    metadata: {
      evaluated: s.evaluated, dropped: s.dropped, sampledOut: s.sampledOut,
      redacted: s.redacted, enriched: s.enriched, passed: s.passed,
      bypassed: s.bypassed, errors: s.errors, ruleCount: s.ruleCount,
    },
  });
  logPipeline.resetStats();
}

// ── Cloud metadata / IMDS collection + posture findings ───────────────────────
// Detect the cloud + (re)collect the instance context, then emit any IMDS
// posture findings (AWS IMDSv1-enabled) through the normal event pipeline. Runs
// once at startup and on a long refresh interval. Never throws — collect()
// resolves cloud=null on a non-cloud host and this becomes a no-op. Findings are
// re-emitted only when the finding set actually changes (so a persistent
// misconfig is reported once per boot, not every refresh).
async function refreshCloudMeta(firstRun) {
  if (!config.enableCloudMetadata) return;
  try {
    const { context, findings } = await cloudMeta.collect();
    if (firstRun) {
      console.log(`[cloud-meta] ${context ? `Detected ${cloudMeta.describe()}` +
        (context.iamRole ? ` (role ${context.iamRole})` : context.serviceAccount ? ` (sa ${context.serviceAccount})` : "")
        : "No cloud metadata service reachable (not a cloud instance) — enrichment disabled"}`);
    }
    const keys = (findings || []).map((f) => f.key).sort().join(",");
    if (keys && keys !== lastCloudFindingKeys) {
      for (const f of findings) {
        enqueue({ message: f.message, source: f.source, level: f.level, category: f.category, metadata: f.metadata });
      }
    }
    lastCloudFindingKeys = keys;
  } catch (err) {
    stats.lastError = `cloud-metadata collect failed: ${err.message}`;
  }
}

// ── Network connection monitoring + C2 detection ──────────────────────────────
// exsiem-netmon.js enumerates the host's live connections each cycle (Linux
// /proc/net + inode→pid, Windows netstat/tasklist, macOS netstat/lsof), reports
// NEW external connections, flags possible beaconing, and feeds EACH connection
// through the pre-detection engine's connection-target rules (so an admin rule
// like remotePort==4444 fires and rides the durable spool). OFF BY DEFAULT.
const netMon = createNetMon({
  platform: PLATFORM,
  log: (m) => console.warn("[net-monitor] " + m),
  // Only route connections through pre-detection when local detection is on; the
  // built-in engine holds the compiled connection rules alongside process/log.
  evalConnection: (conn) => (config.enableLocalDetection ? preDetect.evalConnection(conn) : []),
  // Don't flag the agent's own regular heartbeat to the SIEM as C2 beaconing.
  // Resolved asynchronously after startup, so pass a thunk (evaluated per scan).
  suppressRemoteIps: () => (siemServerIp ? [siemServerIp] : []),
});

function netMonIntervalMs() {
  return Math.max(15, parseInt(config.netMonitorIntervalSecs, 10) || 60) * 1000;
}

// ── Live Query (osquery-style on-demand READ-ONLY interrogation) ──────────────
// exsiem-livequery.js answers one-shot analyst questions using the agent's
// EXISTING collectors — listProcesses(), the netmon connection enumeration,
// inventory (ports/users/packages), and the FIM sha256 hashFile — so nothing is
// duplicated. Every query type is READ-ONLY and allowlisted; there is NO
// arbitrary command execution. OFF BY DEFAULT.
const liveQuery = createLiveQuery({
  platform: PLATFORM,
  log: (m) => console.warn("[live-query] " + m),
  listProcesses,
  enumerateConnections: () => {
    const res = netMon.scan({});
    return Array.isArray(res.rows) ? res.rows : [];
  },
  collectListeningPorts: inventory.collectListeningPorts,
  collectUsers: inventory.collectUsers,
  collectPackages: inventory.collectPackages,
  hashFile, // REUSE FIM's sha256 helper
});

function queryPollIntervalMs() {
  return Math.max(10, parseInt(config.queryPollSecs, 10) || 30) * 1000;
}

// One live-query poll cycle. Polls for pending queries, executes each with the
// READ-ONLY allowlist, emits an audit event, and POSTs the answer rows. Never
// throws into the interval — a failing query reports 'failed', never crashes.
async function liveQueryTick() {
  if (shuttingDown || !config.enableLiveQuery) return;
  try {
    const res = await sendWithRetry(`${config.url}/api/agents/queries/pending`, "GET", {});
    const parsed = JSON.parse(res.body || "{}");
    const queries = Array.isArray(parsed.queries) ? parsed.queries : [];
    if (queries.length === 0) return;

    for (const query of queries) {
      let outcome;
      // Authenticity before anything else: with the server's key pinned, a
      // query without a valid Ed25519 signature bound to this agent is refused
      // here — before structural validation, before any collector runs — and
      // the refusal is reported as a failed result so the server records it
      // (the same shape as an execute failure; the server's ownership and HMAC
      // checks on the result callback are about the stored row, not this).
      const sigVerdict = checkQuerySignature(query);
      const queryFailed = (error) => ({ status: "failed", rows: [], rowCount: 0, error });
      const already = sigVerdict.ok ? claimCommandOnce(queryLedger, query, sigVerdict, "live-query", queryFailed) : null;
      if (!sigVerdict.ok) {
        outcome = queryFailed(`refused: ${sigVerdict.reason}`);
      } else if (already) {
        outcome = already;
      } else {
        try {
          outcome = liveQuery.execute(query);
        } catch (e) {
          outcome = queryFailed(`execute threw: ${e.message}`);
        }
        queryLedger.settle(query.id, outcome);
      }

      enqueue({
        message: `Live query ${query.queryType} -> ${outcome.status}` +
          (outcome.status === "completed" ? ` (${outcome.rowCount} rows)` : (outcome.error ? `: ${outcome.error}` : "")),
        source: "live-query",
        level: "info",
        category: "agent-audit",
        metadata: {
          queryId: query.id,
          queryType: query.queryType,
          params: query.params,
          status: outcome.status,
          rowCount: outcome.rowCount,
        },
      });

      // Report the outcome; a failed report must never crash the loop.
      try {
        const body = outcome.status === "completed"
          ? { status: "completed", result: outcome.rows, rowCount: outcome.rowCount }
          : { status: "failed", result: { error: outcome.error } };
        await sendWithRetry(
          `${config.url}/api/agents/queries/${encodeURIComponent(query.id)}/result`,
          "POST",
          body,
        );
      } catch (e) {
        stats.lastError = `query-result report failed: ${e.message}`;
      }
    }
    await flushQueue();
  } catch (err) {
    // Non-fatal — polling resumes on the next tick.
    stats.lastError = err.message;
  }
}

// One monitoring cycle. Never throws — the module isolates enumeration and each
// analysis stage; a failure warns once and yields no events.
async function scanNetwork() {
  if (!config.enableNetworkMonitor) return;
  try {
    const result = netMon.scan({ includeInternal: config.netMonitorIncludeInternal });
    for (const ev of result.events) enqueue(ev);
  } catch (err) {
    console.warn("[net-monitor] Scan failed:", err.message);
  }
}

// ── Container / Docker runtime monitoring ─────────────────────────────────────
// exsiem-container.js enumerates the host's running containers each cycle
// (docker → podman → nerdctl), flags risky configurations (--privileged, host
// net/pid namespaces, docker.sock bind-mounts, root user, dangerous caps),
// reports start/stop lifecycle changes, and feeds EACH container through the
// pre-detection engine's container-target rules (so an admin rule like
// privileged==true or an untrusted-image regex fires and rides the durable
// spool). With no reachable runtime it disables itself honestly. OFF BY DEFAULT.
const containerMon = createContainerMonitor({
  log: (m) => console.warn("[container-monitor] " + m),
  // Only route containers through pre-detection when local detection is on; the
  // built-in engine holds the compiled container rules alongside process/log/net.
  evalContainer: (c) => (config.enableLocalDetection ? preDetect.evalContainer(c) : []),
});

function containerMonIntervalMs() {
  return Math.max(30, parseInt(config.containerMonitorIntervalSecs, 10) || 120) * 1000;
}

// One monitoring cycle. Never throws — the module isolates runtime detection,
// enumeration, and each analysis stage; a failure warns once and yields no events.
async function scanContainers() {
  if (!config.enableContainerMonitor) return;
  try {
    const result = containerMon.scan();
    for (const ev of result.events) enqueue(ev);
  } catch (err) {
    console.warn("[container-monitor] Scan failed:", err.message);
  }
}

// ── Signed agent self-upgrade ─────────────────────────────────────────────────
// exsiem-selfupdate.js pulls GET /api/agents/version, and when the server
// advertises a newer semver, downloads the manifest files to a staging dir,
// verifies sha256 per file (and, if an updateVerifyToken is configured, the
// HMAC signature), then swaps them into the install dir (this __dirname) with a
// .bak rollback and restarts. OFF BY DEFAULT (config.enableAutoUpgrade). See the
// module header + agent/README.md for the honest trust model.
/**
 * True when this agent IS the single Windows executable rather than a directory
 * of .js files run by a separate Node.
 *
 * It changes what an upgrade means. A SEA carries the whole agent COMPILED
 * INSIDE the executable, so the .js files beside it are inert: replacing them
 * changes nothing about what runs, while looking, at every step, like a
 * successful upgrade. So the agent tells the server which kind it is and the
 * server answers with a manifest describing the file that actually executes.
 *
 * node:sea landed in Node 20.12; the agent supports Node 18, where the require
 * throws. A plain install answers false either way, which is the correct answer.
 */
const IS_SEA = (() => {
  try { return !!require("node:sea").isSea(); } catch { return false; }
})();

// __dirname is the directory holding the executable when this runs as a SEA
// (verified: a SEA's __dirname is dirname(process.execPath)), and the directory
// holding exsiem-agent.js otherwise. Both are the install directory.
const INSTALL_DIR = __dirname;
// status.json (exsiem-statusfile.js): what ExSIEM last answered, for the
// installer's confirmation and the notification-area icon. On Windows it lives
// beside the executable; elsewhere only where EXSIEM_STATUS_FILE points.
const STATUS_FILE_PATH = process.env.EXSIEM_STATUS_FILE
  || (PLATFORM === "win32" ? path.join(INSTALL_DIR, "status.json") : "");
const statusFile = STATUS_FILE_PATH ? createStatusFile({
  path: STATUS_FILE_PATH,
  agentVersion: AGENT_VERSION,
  hostname: config.hostname,
  serverUrl: config.url,
  installDir: INSTALL_DIR,
}) : null;
// The same two facts, kept in memory on every platform for the local console
// (status.json is written only where something reads it).
let lastContactAtForConsole = null;
let lastFailureForConsole = null;
function noteContact(kind, ok, detail) {
  if (ok) { lastContactAtForConsole = new Date().toISOString(); lastFailureForConsole = null; }
  else lastFailureForConsole = `${kind}: ${String(detail || "unknown error").replace(/\s+/g, " ").slice(0, 300)}`;
  if (!statusFile) return;
  try {
    statusFile.counters({ sent: stats.totalSent, queued: logQueue.length, dropped: stats.totalDropped, ...deliverySummary() });
    if (ok) statusFile.contactOk(kind, serverAgentId || detail);
    else statusFile.contactFailed(kind, detail);
  } catch { /* the status file is a convenience; it never stops the agent */ }
}
const UPGRADE_STAGING_DIR = path.join(process.cwd(), "agent-upgrade-staging");
const UPGRADE_BACKUP_DIR = path.join(process.cwd(), "agent-upgrade-backup");
const UPGRADE_MARKER_PATH = path.join(process.cwd(), "agent-upgrade.marker");

// Binary-safe download of a whitelisted runtime file to a destination path.
function downloadToFile(url, destPath, timeoutMs = 30000) {
  return new Promise((resolve, reject) => {
    const parsed = new URL(url);
    const options = {
      hostname: parsed.hostname,
      port: parsed.port || (parsed.protocol === "https:" ? 443 : 80),
      path: parsed.pathname + parsed.search,
      method: "GET",
      headers: {
        "Authorization": `Bearer ${config.apiKey}`,
        "X-Agent-Version": AGENT_VERSION,
        "X-Agent-Hostname": config.hostname,
      },
      timeout: timeoutMs,
    };
    const _serverPin = parsed.protocol === "https:" ? applyServerTls(options) : null;
    applyProxy(options, url, proxyEnv(), config.proxyUrl);
    const mod = pickModule(url);
    const req = mod.request(options, (res) => {
      if (res.statusCode < 200 || res.statusCode >= 300) {
        res.resume();
        reject(new Error(`HTTP ${res.statusCode} downloading ${url}`));
        return;
      }
      // Cap the download body the same way doRequest caps control-plane responses:
      // a compromised/MITM server must not be able to stream an unbounded body and
      // OOM-kill the root agent before the post-download sha256 check ever runs.
      // Downloads (Node runtime, sidecars) are larger than API bodies, so use a
      // generous, configurable cap (default 256 MB).
      const MAX_DOWNLOAD_BYTES = Number(config.maxDownloadBytes) > 0 ? Number(config.maxDownloadBytes) : 256 * 1024 * 1024;
      // Stream to disk: buffering the whole body held up to 256 MB in the root
      // process per file before the sha256 check.
      let total = 0;
      let out;
      try {
        const dir = path.dirname(destPath);
        if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
        out = fs.createWriteStream(destPath, { mode: 0o600 });
      } catch (e) { res.resume(); reject(e); return; }
      out.on("error", (e) => { req.destroy(e); reject(e); });
      res.on("data", (c) => {
        total += c.length;
        if (total > MAX_DOWNLOAD_BYTES) { req.destroy(new Error(`Download exceeds ${Math.round(MAX_DOWNLOAD_BYTES / 1048576)} MB cap`)); return; }
        if (!out.write(c)) { res.pause(); out.once("drain", () => res.resume()); }
      });
      res.on("end", () => {
        try {
          // Resolve when the bytes are ON DISK, not when the last chunk was
          // handed to the stream. out.end() only BEGINS the flush, and every
          // caller here sha256s this path the moment the promise settles — the
          // Node runtime bootstrap, the kernel-telemetry sidecars, and the
          // self-upgrade. On a small file over a fast link the read won the
          // race and hashed an empty file, so a download that was perfectly
          // fine was reported as a checksum mismatch and refused. Caught by
          // booting a real agent and commanding an upgrade
          // (tests/agent-remote-upgrade.test.ts).
          out.end(() => resolve());
        } catch (e) { reject(e); }
      });
    });
    enforceFingerprintPin(req, _serverPin);
    req.on("timeout", () => { req.destroy(); reject(new Error("Download timeout")); });
    req.on("error", reject);
    req.end();
  });
}

// Detect whether we're supervised by a service manager that will restart us on
// a clean exit (systemd sets INVOCATION_ID; launchd/SCM run the install script's
// service). When supervised, exit(0) and let it restart; bare runs just exit and
// log "restart me".
function restartAgent() {
  // On Windows the ONLY supported deployment is the scheduled task the
  // installers register, and that task restarts a FAILED run (-RestartCount),
  // never a clean one. Neither INVOCATION_ID (systemd) nor a task-set env var
  // exists there, so every Windows agent took the "no service manager" branch,
  // exited 0 after an upgrade, and stayed stopped until the next reboot — the
  // exact failure the exit-75 comment below was written to prevent, on the one
  // platform where it never fired. New installs also set EXSIEM_SERVICE_MANAGED
  // explicitly (exsiem-agent-sea.js run()); this covers the ones already out
  // there. An operator running the agent by hand on Windows can set
  // EXSIEM_SERVICE_MANAGED=0 to get the old exit code.
  const supervised = isSupervised(PLATFORM, process.env);
  if (supervised) {
    console.log("[upgrade] New version installed — exiting with EX_TEMPFAIL (75) so the service manager restarts the agent.");
  } else {
    console.log("[upgrade] New version installed — please restart the agent (no service manager detected).");
  }
  // flushQueue best-effort, then exit. shutdown() would also work but we want a
  // non-zero-delay hard restart here.
  //
  // NON-ZERO exit on purpose. The units the installers shipped for years say
  // Restart=on-failure and the Windows task uses -RestartCount, both of which
  // restart only a FAILED process — a clean exit 0 after a fleet-wide
  // auto-upgrade left every systemd and Windows host stopped until someone
  // logged in. New installers say Restart=always, but the exit code is what
  // makes the restart happen on the units already in the field (launchd
  // KeepAlive restarts either way). 75 = EX_TEMPFAIL: "try again".
  setTimeout(() => process.exit(supervised ? 75 : 0), 250);
}

const selfUpdate = createSelfUpdate({
  currentVersion: AGENT_VERSION,
  installDir: INSTALL_DIR,
  stagingDir: UPGRADE_STAGING_DIR,
  backupDir: UPGRADE_BACKUP_DIR,
  markerPath: UPGRADE_MARKER_PATH,
  enabled: () => !!config.enableAutoUpgrade,
  verifyToken: () => config.updateVerifyToken,
  // The pinned server key (see adoptServerIdentity); local-only like the token.
  serverSigningKey: () => config.serverSigningKey,
  // Local-only (never a REMOTE_CONFIG_KEY): a server that could set this would
  // be waiving the very check that protects against it.
  allowUnsignedUpgrade: () => config.allowUnsignedUpgrade,
  fetchManifest: async () => {
    // ?kind=sea tells the server this agent is a single executable, so the
    // manifest it signs names ExSIEMAgent.exe rather than the .js runtime that
    // is compiled inside it and never loaded. Asking for the wrong one is an
    // upgrade that verifies, swaps, restarts and changes nothing.
    const url = `${config.url}/api/agents/version${IS_SEA ? "?kind=sea" : ""}`;
    const res = await sendWithRetry(url, "GET", {});
    return JSON.parse(res.body || "{}");
  },
  downloadFile: (name, destPath) => downloadToFile(`${config.url}/downloads/agent/${name}`, destPath),
  emit: (ev) => enqueue(ev),
  log: (m) => console.log("[upgrade] " + m),
  restart: restartAgent,
});

// Run one self-upgrade check. Never throws (the module swallows errors).
let upgradeInProgress = false;
async function upgradeCheckTick() {
  if (shuttingDown || !config.enableAutoUpgrade) return;
  // Two overlapping checks (the interval + the immediate check a config push
  // fires) both wiped the staging dir and could both restart.
  if (upgradeInProgress) return;
  upgradeInProgress = true;
  try {
    await selfUpdate.check();
    await flushQueue();
  } catch (err) {
    stats.lastError = `upgrade check failed: ${err.message}`;
  } finally {
    upgradeInProgress = false;
  }
}

// ── Agent self-protection / anti-tamper ───────────────────────────────────────
// exsiem-selfprotect.js hashes the agent's own runtime files + config into a
// baseline and reports tampering (a swapped module, monitoring disabled locally,
// a deliberate stop, or a prior kill -9). The runtime file set MUST mirror the
// signed self-upgrade's RUNTIME_JS (plus the sca-policies it loads) so the
// integrity baseline covers exactly the files a legitimate upgrade rewrites —
// exsiem-selfprotect.js is in the list so the module protects ITSELF.
// UPGRADE HANDSHAKE: isUpgradeInProgress() is true whenever the self-upgrade
// marker exists (swap-restart until confirmUpgrade), so an upgrade's file
// changes re-baseline silently instead of alerting; the agent also calls
// selfProtect.rebaseline() on a confirmed upgrade and on a rollback.
const SELFPROTECT_BASELINE_PATH = path.join(process.cwd(), "agent-selfprotect-baseline.json");
const SELFPROTECT_CLEAN_MARKER_PATH = path.join(process.cwd(), "agent-selfprotect-clean.marker");
const SELFPROTECT_CONFIG_PATH = path.join(process.cwd(), "agent-config.json");
// Every module the agent require()s belongs here: self-protection hashes these
// at boot and reports a mismatch, so a module left OUT is one an attacker can
// rewrite silently. Nine were missing — including exsiem-mtls.js (the transport
// identity), exsiem-files.js and exsiem-persist-remove.js (the response modules
// that delete and quarantine) and exsiem-watchdog.js (the thing that restarts
// the agent). tests/agent-winlog-channels.test.ts now derives the require list
// from this file and fails on any that is not covered, so the two cannot drift
// apart again. A name that is not present on disk is skipped, not an error.
const SELFPROTECT_RUNTIME_FILES = [
  "exsiem-agent.js", "exsiem-sca.js", "exsiem-inventory.js", "exsiem-deps.js",
  "exsiem-schedule.js", "exsiem-spool.js", "exsiem-rootcheck.js", "exsiem-whodata.js", "exsiem-regfim.js",
  "exsiem-actions.js", "exsiem-threatscan.js", "exsiem-predetect.js",
  "exsiem-netmon.js", "exsiem-container.js", "exsiem-selfupdate.js", "exsiem-selfprotect.js",
  "exsiem-keypin.js", "exsiem-winsys.js",
  "exsiem-livequery.js", "exsiem-logpipe.js", "exsiem-cloudmeta.js",
  "exsiem-proctree.js", "exsiem-credguard.js", "exsiem-persist.js",
  "exsiem-identity.js",
  "exsiem-winlog.js",
  "exsiem-oslog.js",
  "exsiem-budget.js",
  "exsiem-fimwatch.js",
  "exsiem-usbmon.js",
  "exsiem-fwmon.js",
  "exsiem-kmod.js",
  "exsiem-dnsmon.js",
  "exsiem-cryptomine.js",
  "exsiem-ktelemetry.js",
  "exsiem-ktelfetch.js",
  "exsiem-mtls.js",
  "exsiem-otlp.js",
  "exsiem-proxy.js",
  "exsiem-watchdog.js",
  "exsiem-files.js",
  "exsiem-persist-remove.js",
  "exsiem-hostfiles.js",
  "exsiem-tailstate.js",
  "exsiem-decoy.js",
  "exsiem-statusfile.js",
  "exsiem-console.js",
  "exsiem-aiclient.js",
  "sca-policies/linux-baseline.json",
];

const selfProtect = createSelfProtect({
  installDir: INSTALL_DIR,
  runtimeFiles: SELFPROTECT_RUNTIME_FILES,
  baselinePath: SELFPROTECT_BASELINE_PATH,
  cleanMarkerPath: SELFPROTECT_CLEAN_MARKER_PATH,
  configPath: SELFPROTECT_CONFIG_PATH,
  hashFile, // REUSE FIM's sha256 helper
  log: (m) => console.warn("[self-protect] " + m),
  // The upgrade handshake suppresses tamper alerts, so a bare existsSync() let an
  // attacker `touch agent-upgrade.marker` to silence self-protection while editing
  // the runtime. Require the marker to be the JSON the self-updater actually
  // writes ({toVersion, ts, ...}) AND to be recent: an upgrade completes in
  // seconds, so only a marker written within the last 15 min suppresses alerts.
  // This also auto-expires a stale marker from a crashed upgrade (which otherwise
  // disabled tamper detection permanently).
  isUpgradeInProgress: () => {
    try {
      const raw = fs.readFileSync(UPGRADE_MARKER_PATH, "utf8");
      const m = JSON.parse(raw);
      if (!m || typeof m.toVersion !== "string" || !m.ts) return false;
      const tsMs = new Date(m.ts).getTime();
      if (!Number.isFinite(tsMs)) return false;
      const ageMs = Date.now() - tsMs;
      return ageMs >= -5 * 60 * 1000 && ageMs <= 15 * 60 * 1000; // recent, allow small clock skew
    } catch { return false; }
  },
  serviceManaged: () => !!process.env.INVOCATION_ID || process.env.EXSIEM_SERVICE_MANAGED === "1",
});

function selfProtectIntervalMs() {
  return Math.max(30, parseInt(config.selfProtectionIntervalSecs, 10) || 120) * 1000;
}

function cloudMetaRefreshMs() {
  return Math.max(300, parseInt(config.cloudMetadataRefreshSecs, 10) || 3600) * 1000;
}

// One self-protection cycle. Never throws — the module isolates each stage; a
// failure warns once and yields no events.
async function scanSelfProtect() {
  if (!config.enableSelfProtection) return;
  try {
    const result = selfProtect.check();
    for (const ev of result.events) enqueue(ev);
  } catch (err) {
    console.warn("[self-protect] Check failed:", err.message);
  }
}

// Load-or-create the integrity baseline, then (startup only) report if the
// previous run didn't record a clean shutdown. Wrapped so a state-dir problem
// can't stop the agent from booting.
function initSelfProtect(reportLiveness) {
  if (!config.enableSelfProtection) return;
  try {
    selfProtect.ensureBaseline();
    if (reportLiveness) {
      const unclean = selfProtect.checkStartupLiveness();
      if (unclean) enqueue(unclean);
    }
  } catch (err) {
    console.warn("[self-protect] Startup init failed:", err.message);
  }
}

// ── Windows registry FIM ──────────────────────────────────────────────────────
// Poll-based value diffing of the configured registry keys (persistence
// classics by default) on the FIM interval; baseline lives in a sibling
// state file. No-op off win32. See exsiem-regfim.js for parsing/severity.
const REGISTRY_BASELINE_PATH = path.join(process.cwd(), "agent-registry-baseline.json");
const registryFim = createRegistryFim({ baselinePath: REGISTRY_BASELINE_PATH });

async function scanRegistry() {
  if (PLATFORM !== "win32" || !config.enableFim) return;
  if (!Array.isArray(config.registryPaths) || config.registryPaths.length === 0) return;
  try {
    const result = registryFim.scan(config.registryPaths);
    for (const ev of result.events) enqueue(ev);
  } catch (err) {
    console.warn("[fim] Registry scan failed:", err.message);
  }
}

// Bound directory expansion so a mistakenly-broad watch (e.g. "/") can't make a
// FIM cycle walk the whole filesystem. Matches the spirit of the rootcheck caps.
const FIM_MAX_DEPTH = 12;
const FIM_MAX_FILES = 10000;
const fimOversizedNoted = new Set();
// Set by collectFimTargets when a walk stopped at FIM_MAX_FILES. While a root
// is truncated, the deletion sweep must not run: a file merely EVICTED from
// this cycle's window is not deleted, and reporting it as "removed" then
// re-"added" with its current hash lets a modification made while evicted go
// unreported — an attacker who can create 10 000 files under a watched tree
// could hide a change that way. Truncation is stated instead.
let fimWalkTruncated = false;
let fimTruncationWarned = false;

// Expand a configured FIM path into the concrete files to hash. A file yields
// itself; a directory is walked recursively (bounded) so watching a directory
// tracks every file under it — the primary FIM use case. Symlinks are not
// followed (lstat), so a watched dir can't be redirected into an unbounded tree.
function collectFimTargets(rootPath, out) {
  let st;
  try {
    st = fs.lstatSync(rootPath);
  } catch {
    return; // missing/unreadable — caller handles deletion via the baseline
  }
  if (st.isSymbolicLink()) return;
  if (st.isFile()) { out.push(rootPath); return; }
  if (!st.isDirectory()) return;

  const stack = [{ dir: rootPath, depth: 0 }];
  while (stack.length && out.length < FIM_MAX_FILES) {
    if (out.length >= FIM_MAX_FILES - 1) fimWalkTruncated = true;
    const { dir, depth } = stack.pop();
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      continue; // unreadable subdir — skip, don't abort the whole walk
    }
    for (const ent of entries) {
      if (out.length >= FIM_MAX_FILES) { fimWalkTruncated = true; break; }
      const full = path.join(dir, ent.name);
      if (ent.isSymbolicLink()) continue;
      if (ent.isDirectory()) {
        if (depth < FIM_MAX_DEPTH) stack.push({ dir: full, depth: depth + 1 });
      } else if (ent.isFile()) {
        out.push(full);
      }
    }
  }
}

// File ATTRIBUTES, tracked alongside the content hash.
//
// FIM used to compare content only — the baseline was {hash, size, mtimeMs} and
// the test was `prior.hash !== hash`. A `chmod 777 /etc/shadow` or a `chown` of
// sshd_config changes no bytes, so it produced no event at all: the two changes
// a hardening baseline most wants to hear about were the two it could not see.
// mode is masked to the permission bits; uid/gid are numeric (name resolution
// would need /etc/passwd on every scan and would be wrong inside a container).
function fileAttributes(stat) {
  return {
    mode: typeof stat.mode === "number" ? (stat.mode & 0o7777) : null,
    uid: typeof stat.uid === "number" ? stat.uid : null,
    gid: typeof stat.gid === "number" ? stat.gid : null,
  };
}

const octal = (m) => (m === null || m === undefined ? "unknown" : m.toString(8).padStart(4, "0"));

// Which attributes actually differ. Returns [] when the prior baseline predates
// attribute tracking (an agent upgraded in place), so the first scan after an
// upgrade adopts the current values instead of reporting every watched file as
// having just changed permissions.
function attributeChanges(prior, next) {
  if (!prior || prior.mode === undefined) return [];
  const changes = [];
  if (prior.mode !== next.mode) changes.push({ field: "mode", from: octal(prior.mode), to: octal(next.mode) });
  if (prior.uid !== next.uid) changes.push({ field: "uid", from: prior.uid, to: next.uid });
  if (prior.gid !== next.gid) changes.push({ field: "gid", from: prior.gid, to: next.gid });
  return changes;
}

function processFimFile(filePath, stat, isInitial) {
  let hash;
  try {
    hash = hashFile(filePath, stat.size);
  } catch {
    return; // Unreadable (permissions) — skip rather than spam errors
  }
  if (hash === null) {
    // Over the hash cap: track by size+mtime so a change is still noticed,
    // never by content. Sentinel keeps the baseline shape.
    hash = `oversized:${stat.size}:${Math.floor(stat.mtimeMs || 0)}`;
    if (!fimOversizedNoted.has(filePath)) {
      fimOversizedNoted.add(filePath);
      console.warn(`[fim] ${filePath} is larger than ${Math.round(FIM_MAX_HASH_BYTES / 1048576)} MB — tracked by size/mtime only (FIM_MAX_HASH_MB)`);
    }
  }

  const prior = fimBaseline[filePath];
  const attrs = fileAttributes(stat);
  const severity = FIM_HIGH_SEVERITY.test(filePath) ? "error" : "warn";

  if (!prior) {
    if (!isInitial) {
      const who = whodata.attributionFor(filePath);
      enqueue({
        message: `File integrity: new file now being tracked — ${filePath}`,
        source: "file-integrity",
        level: severity,
        category: "file-integrity",
        metadata: {
          path: filePath, action: "added", hash, size: stat.size,
          ...attrs,
          ...(who ? { who } : {}),
        },
      });
      // Threat-scan the newly-appeared file (attacker drop is the primary
      // case). Distinct higher-severity threat events; the FIM event stays.
      if (config.enableThreatScan) {
        for (const ev of threatScan.scan({ filePath, sha256: hash, size: stat.size, who })) enqueue(ev);
      }
    }
  } else if (prior.hash !== hash) {
    const who = whodata.attributionFor(filePath);
    enqueue({
      message: `File integrity: watched file modified — ${filePath}`,
      source: "file-integrity",
      level: severity,
      category: "file-integrity",
      metadata: {
        path: filePath, action: "modified",
        previousHash: prior.hash, hash, size: stat.size,
        ...attrs,
        ...(who ? { who } : {}),
      },
    });
    // Trojanized / hot-swapped file — scan the new contents.
    if (config.enableThreatScan) {
      for (const ev of threatScan.scan({ filePath, sha256: hash, size: stat.size, who })) enqueue(ev);
    }
  }

  // Permissions/ownership are checked independently of content: a file whose
  // bytes are untouched can still have been opened up to the world. Reported
  // even on the same pass as a content change, since they are separate acts.
  if (prior) {
    const attrChanges = attributeChanges(prior, attrs);
    if (attrChanges.length > 0) {
      const who = whodata.attributionFor(filePath);
      enqueue({
        message: `File integrity: permissions or ownership changed — ${filePath} (` +
          attrChanges.map((c) => `${c.field} ${c.from} → ${c.to}`).join(", ") + ")",
        source: "file-integrity",
        level: severity,
        category: "file-integrity",
        metadata: {
          path: filePath, action: "attributes-changed",
          changes: attrChanges, hash, size: stat.size,
          ...attrs,
          ...(who ? { who } : {}),
        },
      });
    }
  }

  fimBaseline[filePath] = { hash, size: stat.size, mtimeMs: stat.mtimeMs, ...attrs };
}

async function scanFim(isInitial) {
  if (!config.enableFim || config.fimPaths.length === 0) return;
  // Over the memory budget, this cycle does not run at all. A walk that is
  // killed halfway leaves the baseline holding files it never re-saw, which the
  // deletion sweep below would report as deletions.
  if (!budget.withinMemory("File-integrity scan")) return;
  budget.begin();

  // Reset the threat-scanner's per-cycle event cap so a burst of matches in
  // one FIM scan can't flood the queue.
  if (config.enableThreatScan) threatScan.beginCycle();

  const seen = new Set();

  // Expand configured paths (files kept as-is, directories walked) into the
  // concrete file set for this cycle.
  const targets = [];
  for (const rawPath of safeStringList(config.fimPaths)) {
    const root = path.isAbsolute(rawPath) ? rawPath : path.join(process.cwd(), rawPath);
    collectFimTargets(root, targets);
  }

  for (const filePath of targets) {
    if (seen.has(filePath)) continue;
    seen.add(filePath);
    let stat;
    try {
      stat = fs.statSync(filePath);
    } catch {
      continue; // vanished between listing and stat — handled by the sweep below
    }
    if (!stat.isFile()) continue;
    processFimFile(filePath, stat, isInitial);
    // Hashing every watched file is the agent's hottest loop. Pacing it against
    // measured CPU makes the walk take longer and leaves the host usable.
    await budget.pace();
  }

  // Anything in the baseline we didn't see this cycle was removed (a deleted
  // file, or a path dropped from config). Report deletions for tracked files —
  // unless the walk was truncated (see fimWalkTruncated), and only after
  // confirming with lstat that the path is really gone.
  if (fimWalkTruncated) {
    if (!fimTruncationWarned) {
      fimTruncationWarned = true;
      enqueue({
        message: `File integrity: watched tree exceeds ${FIM_MAX_FILES} files — coverage is truncated and deletion tracking is paused until the tree shrinks`,
        source: "file-integrity",
        level: "warn",
        category: "file-integrity",
        metadata: { action: "truncated", maxFiles: FIM_MAX_FILES },
      });
    }
    fimWalkTruncated = false;
    saveFimBaseline();
    return;
  }
  fimTruncationWarned = false;
  for (const knownPath of Object.keys(fimBaseline)) {
    if (seen.has(knownPath)) continue;
    try { fs.lstatSync(knownPath); continue; } catch { /* really gone */ }
    const who = whodata.attributionFor(knownPath);
    enqueue({
      message: `File integrity: watched file removed — ${knownPath}`,
      source: "file-integrity",
      level: "error",
      category: "file-integrity",
      metadata: {
        path: knownPath, action: "deleted", previousHash: fimBaseline[knownPath].hash,
        ...(who ? { who } : {}),
      },
    });
    delete fimBaseline[knownPath];
  }

  saveFimBaseline();
}

// ── Configuration Assessment (SCA) ───────────────────────────────────────────
// Runs whatever policy files are listed in config.scaPolicies (filenames
// relative to sca-policies/ next to this script) through exsiem-sca.js and
// reports one event per check. Off by default — see agent/README.md.
const SCA_POLICIES_DIR = path.join(__dirname, "sca-policies");

async function scanSca() {
  if (!config.enableSca || !Array.isArray(config.scaPolicies) || config.scaPolicies.length === 0) return;

  for (const filename of config.scaPolicies) {
    // scaPolicies is server-pushable (REMOTE_CONFIG_KEYS), so the name must be contained
    // to sca-policies/. An absolute path or a `..` traversal would let a compromised/MITM
    // server load an arbitrary on-disk JSON policy — whose `c:` rules run via execSync as
    // root. Reject absolute/traversal and force a basename inside the policy dir (mirrors
    // exsiem-selfupdate.js isSafeName).
    if (typeof filename !== "string" || path.isAbsolute(filename) ||
        filename.split(/[\\/]/).some((s) => s === "" || s === "." || s === "..")) {
      console.warn(`[sca] Ignoring unsafe policy name: ${filename}`);
      continue;
    }
    const filePath = path.join(SCA_POLICIES_DIR, filename);
    try {
      if (!fs.existsSync(filePath)) {
        console.warn(`[sca] Policy file not found: ${filePath}`);
        continue;
      }
      const policy = sca.loadPolicyFile(filePath);
      const { policyId, results } = sca.runScaPolicy(policy, { listProcesses });
      for (const r of results) {
        // "error" means the check could not be evaluated on this host — a
        // missing command, an unreadable file, a policy aimed at another OS.
        // It is reported as its own state and never folded into passed: a
        // control nobody could measure is not a control that is in place.
        enqueue({
          message: `Configuration assessment: ${r.title} — ${r.result}` +
            (r.reason ? ` (${r.reason})` : ""),
          source: "compliance-sca",
          level: r.result === "failed" ? "warn" : r.result === "error" ? "warn" : "info",
          category: "compliance-sca",
          metadata: {
            policyId, checkId: r.checkId, title: r.title, result: r.result,
            ...(r.reason ? { reason: r.reason } : {}),
            ...(r.controls ? { controls: r.controls } : {}),
          },
        });
      }
    } catch (e) {
      console.warn(`[sca] Failed to run policy ${filename}:`, e.message);
    }
  }
}

// ── Asset Inventory ───────────────────────────────────────────────────────────
// Native-command collection (installed packages, listening ports, local
// users, pending OS updates, firewall status) — off by default. Reports a
// summary event through the normal log pipeline and POSTs the full snapshot
// to /api/agents/inventory so it can be surfaced as a network asset.
async function scanInventory() {
  if (!config.enableInventory) return false;

  try {
    // The Windows Update search can take minutes on a first online scan; it
    // runs asynchronously so heartbeats and telemetry keep flowing meanwhile.
    const data = await inventory.collectInventoryAsync();

    // Application-dependency (SCA) scan — only when enabled. Walks deployed
    // code roots for lockfiles and Java archives (no code execution, no
    // installs, nothing extracted). Bounded and never throws; a failure just
    // yields an empty dependency list.
    let depResult = { dependencies: [], truncated: false, stats: {}, warnings: [], lockfiles: [] };
    let removedApps = [];
    if (config.enableDepScan) {
      depResult = inventory.collectDependencies({ roots: config.depScanPaths, platform: PLATFORM });
      // A finished walk compares its lockfiles with the last finished walk the
      // server received: an ecosystem whose every lockfile is gone from disk is
      // a removed app (exsiem-deps.js removedEcosystems).
      if (!depResult.truncated) removedApps = depsLib.removedEcosystems(depsLib.readDepsState(DEPS_STATE_PATH), depResult.lockfiles);
    }

    enqueue({
      message: `Asset inventory: ${data.packages.length} packages` +
        (data.packagesComplete === false ? " (a partial list — the package listing was cut off; nothing will be marked fixed from it)" : "") +
        `, ${data.ports.length} listening ports, ` +
        // Service accounts are now reported too (they used to be filtered out),
        // so name the login-capable subset rather than letting the total read as
        // if it had grown fivefold.
        `${data.users.length} local users` +
        (data.users.some((u) => typeof u.canLogin === "boolean")
          ? ` (${data.users.filter((u) => u.canLogin !== false).length} able to log in)` : "") +
        (PLATFORM === "win32" && data.patches.pendingAvailable !== true
          ? `, Windows Update not searched (${data.patches.searchError || "unknown reason"}), `
          : `, ${data.patches.upgradable?.length ?? 0} pending updates, `) +
        `firewall ${data.firewall.active === null ? "unknown" : data.firewall.active ? "active" : "inactive"}` +
        (config.enableDepScan ? `, ${depResult.dependencies.length} app dependencies` : ""),
      source: "asset-inventory",
      level: "info",
      category: "asset-inventory",
      metadata: {
        packageCount: data.packages.length,
        packagesComplete: data.packagesComplete !== false,
        portCount: data.ports.length,
        userCount: data.users.length,
        pendingUpdates: data.patches.upgradable?.length ?? 0,
        ...(PLATFORM === "win32" ? {
          updatesSearched: data.patches.pendingAvailable === true,
          updateService: data.patches.updateService || null,
          updateSearchError: data.patches.searchError || null,
          windowsBuild: data.patches.windowsBuild ? data.patches.windowsBuild.build : null,
          rebootRequired: data.patches.rebootRequired ?? null,
        } : {}),
        firewallActive: data.firewall.active,
        firewallBackend: data.firewall.backend,
        ...(config.enableDepScan ? {
          dependencyCount: depResult.dependencies.length,
          dependenciesTruncated: !!depResult.truncated,
          // Ecosystems with a lockfile or Java archive the walk could not read:
          // their part of the list is partial (exsiem-deps.js; AGT-01).
          dependenciesIncomplete: depResult.incompleteEcosystems || [],
          javaArchivesSkipped: depResult.stats && depResult.stats.archivesSkipped,
          depScanDurationMs: depResult.stats && depResult.stats.durationMs,
          // Java archives read, and those with no pom.properties — which are
          // reported as nothing rather than guessed at (exsiem-deps.js).
          javaArchivesRead: depResult.stats && depResult.stats.archivesRead,
          javaArchivesUnidentified: depResult.stats && depResult.stats.archivesUnidentified,
        } : {}),
      },
    });

    await sendWithRetry(`${config.url}/api/agents/inventory`, "POST", {
      hostname: config.hostname,
      operatingSystem: data.operatingSystem,
      packages: data.packages,
      // false: a listing cut off at its timeout, the Mac's versionless pkgutil
      // fallback, a list past the cap. The server records it and marks nothing
      // fixed from it — a package the list never reached is not an uninstalled one.
      packagesComplete: data.packagesComplete !== false,
      ports: data.ports,
      users: data.users,
      patches: data.patches,
      firewall: data.firewall,
      dependencies: depResult.dependencies,
      // Whether the dependency walk finished. A walk that hit its directory,
      // file or time budget lists only part of the host; the server must not
      // read a dependency it never reached as one that was removed.
      // removed: ecosystems whose every lockfile from the last finished walk is
      // gone from disk — the only way a removed app's findings close.
      // incomplete: ecosystems the walk reached but could not read in full (an
      // unreadable Java archive, a malformed lockfile) — the server resolves
      // none of their findings from this list.
      dependencyScan: config.enableDepScan ? { truncated: !!depResult.truncated, removed: removedApps, incomplete: depResult.incompleteEcosystems || [] } : undefined,
      // Cloud identity for the network-asset record (region/account/role NAME —
      // never credentials). Omitted on a non-cloud host / when the module is off.
      cloudMetadata: (config.enableCloudMetadata && cloudMeta.isActive()) ? cloudMeta.getContext() : undefined,
    });
    // Only once the server has it: a walk recorded but never delivered would
    // hide a removal from the next comparison.
    if (config.enableDepScan && !depResult.truncated) depsLib.writeDepsState(DEPS_STATE_PATH, depResult.lockfiles);
    return true;
  } catch (err) {
    console.warn("[inventory] Scan failed:", err.message);
    return false;
  }
}

// ── Rootkit & anomaly checks (rootcheck) ─────────────────────────────────────
// Cross-view detection via exsiem-rootcheck.js: hidden processes (/proc vs
// ps), hidden listening ports (/proc/net vs ss/netstat), new SUID/SGID
// binaries against a persisted baseline (state-dir JSON like the FIM
// baseline; the first scan establishes it silently), world-writable dirs
// missing the sticky bit, and unowned files. Off by default — see
// agent/README.md for what each check can and can't catch.
const ROOTCHECK_BASELINE_PATH = path.join(process.cwd(), "agent-rootcheck-baseline.json");
const rootcheck = createRootcheck({ baselinePath: ROOTCHECK_BASELINE_PATH });

function rootcheckIntervalMs() {
  return Math.max(300, parseInt(config.rootcheckIntervalSecs, 10) || 3600) * 1000;
}

async function scanRootcheck() {
  if (!config.enableRootcheck) return;

  try {
    const result = rootcheck.scan({ paths: config.rootcheckPaths });

    for (const f of result.findings) {
      const ev = {
        message: f.message,
        source: "rootcheck",
        level: f.level,
        category: "rootcheck",
        metadata: { check: f.check, ...f.metadata },
      };
      enqueue(ev);
      // Also run rootkit findings through on-device pre-detection so operator
      // rules (e.g. a specific hidden-port or SUID path) fire locally too.
      feedPollDetection(ev, "rootcheck");
    }

    const total = Object.values(result.counts).reduce((a, b) => a + b, 0);
    enqueue({
      message: `Rootcheck scan complete: ${total} finding${total === 1 ? "" : "s"} ` +
        `(hidden-process ${result.counts["hidden-process"]}, hidden-port ${result.counts["hidden-port"]}, ` +
        `suid-new ${result.counts["suid-new"]}, world-writable ${result.counts["world-writable"]}, ` +
        `ld-preload ${result.counts["ld-preload"] ?? 0}, fileless ${result.counts["fileless"] ?? 0}, ptrace ${result.counts["ptrace"] ?? 0}, ` +
        `unowned ${result.counts["unowned"]}) in ${result.durationMs}ms` +
        (result.firstRun ? " — SUID baseline established" : "") +
        (result.suidCut ? " — the SUID walk did not finish in time, so no SUID binary was compared and the baseline is unchanged (the next scan, usually on a warm disk cache, tries again)" : ""),
      source: "rootcheck",
      level: "info",
      category: "rootcheck",
      metadata: {
        check: "summary",
        counts: result.counts,
        suidTotal: result.suidTotal,
        firstRun: result.firstRun,
        suidCut: !!result.suidCut,
        truncated: result.truncated,
        collectorErrors: result.errors,
        durationMs: result.durationMs,
      },
    });
  } catch (err) {
    console.warn("[rootcheck] Scan failed:", err.message);
  }
}

// ── Active Response (server-commanded actions) ───────────────────────────────
// Polls GET /api/agents/actions/pending (gated by enableActiveResponse, OFF by
// default), executes each action through exsiem-actions.js with strict
// guardrails, reports the outcome, and emits an audit event per action. See
// that module's header for the honest trust model. Everything here is wrapped
// so a failed action reports status 'failed' and never crashes the poll loop.
let siemServerIp = null;
let siemServerPort = 443;
let defaultGatewayIp = null;

function siemHostPort() {
  try {
    const u = new URL(config.url);
    return { host: u.hostname, port: parseInt(u.port, 10) || (u.protocol === "https:" ? 443 : 80) };
  } catch { return { host: null, port: 443 }; }
}

// Resolve the facts the guardrails need: the SIEM server IP (isolation must
// keep this reachable), its port, and the default gateway (never block it).
async function resolveActiveResponseContext() {
  const { host, port } = siemHostPort();
  siemServerPort = port;
  if (host) {
    if (/^[0-9.]+$/.test(host) || host.includes(":")) {
      siemServerIp = host; // already a literal IP
    } else {
      siemServerIp = await new Promise((resolve) => {
        try { dns.lookup(host, (err, addr) => resolve(err ? null : addr)); }
        catch { resolve(null); }
      });
    }
  }
  if (PLATFORM === "linux") {
    try {
      const out = execSync("ip route show default 2>/dev/null || route -n 2>/dev/null", { encoding: "utf8", timeout: 5000 });
      const m = out.match(/default via ([0-9.]+)/) || out.match(/^0\.0\.0\.0\s+([0-9.]+)/m);
      if (m) defaultGatewayIp = m[1];
    } catch {}
  }
}

function makeActionRunner() {
  return createActions({
    platform: PLATFORM,
    siemServerIp,
    siemServerPort,
    gatewayIp: defaultGatewayIp,
    // The snapshot is also the "isolated by this agent" marker, so it lives
    // beside the agent, not in whatever working directory the service manager
    // happened to start it from: a unit started from / and a console-run from
    // the install dir must find the same file.
    snapshotPath: path.join(INSTALL_DIR, PLATFORM === "win32" ? "agent-isolation-snapshot.wfw" : "agent-isolation-snapshot.rules"),
  });
}

/**
 * Run an operator-issued "Update agent".
 *
 * The SAME verification the unattended path uses — signed manifest, per-file
 * sha256, all-or-nothing swap, rollback marker. What `force` skips is only the
 * enableAutoUpgrade timer switch, because an admin clicking Update in the
 * console is not an unattended upgrade. Never throws: a failed upgrade reports
 * `failed` with the reason and the agent keeps running the version it has.
 */
async function runRemoteUpgrade() {
  if (upgradeInProgress) {
    return { status: "failed", result: { message: "an upgrade is already in progress on this agent", stdout: "", stderr: "", exitCode: null, commands: [] } };
  }
  upgradeInProgress = true;
  try {
    const r = await selfUpdate.check({ force: true });
    // Map the module's own vocabulary onto the action status the console shows.
    // "up-to-date" is a COMPLETED action: the agent did what was asked and is on
    // the version the server advertises. Everything the module reports as a
    // refusal stays failed, with its reason intact rather than flattened.
    const ok = r.status === "applied" || r.status === "up-to-date";
    const detail = {
      applied: () => `upgraded ${r.fromVersion} -> ${r.toVersion}; restarting`,
      "up-to-date": () => `already on ${r.currentVersion} (server advertises ${r.serverVersion})`,
      "no-files": () => `server advertises ${r.serverVersion} but lists no files for this install kind` +
        (IS_SEA ? " — this server has not built ExSIEMAgent.exe yet" : ""),
      "verify-failed": () => `refused: ${r.reason}${r.file ? ` (${r.file})` : ""}`,
      disabled: () => "self-upgrade is disabled on this agent",
      "invalid-manifest": () => "the server returned an unusable version manifest",
      error: () => `error: ${r.error}`,
    }[r.status];
    return {
      status: ok ? "completed" : "failed",
      result: {
        message: detail ? detail() : `upgrade returned ${r.status}`,
        upgrade: r, installKind: IS_SEA ? "executable" : "script",
        stdout: "", stderr: "", exitCode: null, commands: [],
      },
    };
  } catch (e) {
    return { status: "failed", result: { message: `upgrade threw: ${e.message}`, stdout: "", stderr: "", exitCode: null, commands: [] } };
  } finally {
    upgradeInProgress = false;
  }
}

/**
 * Remove this agent from the machine it is running on.
 *
 * ORDER IS THE WHOLE DESIGN. The outcome is reported to the server FIRST, by
 * the caller, and only then does this run — because an agent that removed
 * itself and then tried to report would be reporting from a process that no
 * longer has a service, a config, or (on Windows) a file on disk. The console
 * would be left unable to tell "uninstalled cleanly" from "went offline",
 * which is the one distinction the operator pressed the button to learn.
 *
 * The DELETION IS DETACHED for the same reason a program cannot saw off the
 * branch it stands on: on Windows a running image cannot be deleted, and on
 * Linux the systemd stop kills this process mid-rm. So the service is torn down
 * from here, and a short detached helper does the file deletion after this
 * process is gone.
 *
 * Returns a description of what it did; never throws.
 */
// Linux: the cleanup the uninstall action started (held) before it reported.
let pendingLinuxRemoval = null;
function removeSelfFromEndpoint() {
  const dir = INSTALL_DIR;
  const steps = [];
  let exitSelf = PLATFORM === "win32";
  const run = (cmd, args) => {
    try { execFileSync(cmd, args, { stdio: "ignore", timeout: 30000 }); return true; }
    catch { return false; }
  };

  try {
    if (PLATFORM === "win32") {
      // Unregister first: with the task gone, nothing restarts the agent when
      // this process exits, and the endpoint is already effectively removed
      // even if the file deletion below is refused.
      steps.push(run("schtasks.exe", ["/Delete", "/TN", "ExSIEM Agent", "/F"])
        ? "scheduled task removed" : "scheduled task could not be removed");
      // What the installer added around it: the status icon's sign-in entry
      // and running copies, and the Settings → Apps entry. Absent is fine —
      // an install without the icon, or a pre-window install, has none.
      if (run("reg.exe", ["delete", "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run", "/v", "ExSIEM Agent Tray", "/f"])) steps.push("status icon no longer starts at sign-in");
      run("taskkill.exe", ["/IM", "ExSIEMAgentTray.exe", "/F"]);
      if (run("reg.exe", ["delete", "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\ExSIEMAgent", "/f"])) steps.push("Settings → Apps entry removed");
      // A detached cmd that outlives this process, waits for it to exit, then
      // deletes the directory — including the running executable, which Windows
      // will not let this process delete while it is running.
      const { spawn } = require("child_process");
      const child = spawn("cmd.exe",
        ["/c", "ping", "127.0.0.1", "-n", "6", ">nul", "&", "rmdir", "/s", "/q", `"${dir}"`],
        { detached: true, stdio: "ignore", windowsVerbatimArguments: true });
      child.unref();
      steps.push("install directory scheduled for deletion");
    } else if (PLATFORM === "darwin") {
      const plist = "/Library/LaunchDaemons/com.exsiem.agent.plist";
      steps.push(run("launchctl", ["unload", plist]) ? "launchd daemon unloaded" : "launchd daemon was not loaded");
      try { fs.rmSync(plist, { force: true }); steps.push("launchd plist removed"); } catch {}
      try { fs.rmSync("/usr/local/bin/exsiem-console", { force: true }); } catch {}
      const { spawn } = require("child_process");
      spawn("/bin/sh", ["-c", `sleep 5; rm -rf '${dir.replace(/'/g, "'\\''")}'`],
        { detached: true, stdio: "ignore" }).unref();
      steps.push("install directory scheduled for deletion");
    } else {
      // Started before the outcome was reported, outside this service's
      // cgroup, and held until now (exsiem-hostfiles.js): a helper started
      // from inside the service was stopped by its own `systemctl disable
      // --now` before it had removed the unit file or the directory.
      const pending = pendingLinuxRemoval || scheduleLinuxRemoval({ dir, execFileSync, spawn: require("child_process").spawn });
      pendingLinuxRemoval = null;
      if (pending.scheduled && pending.release()) {
        steps.push(`systemd unit, package and install directory removal released — ${pending.detail}`);
        // Not a systemd service: nothing will stop this process for us.
        if (pending.how === "detached") exitSelf = true;
      } else {
        steps.push(`removal NOT started: ${pending.scheduled ? "the helper could not be released; it proceeds by itself within two minutes" : pending.detail}`);
      }
    }
  } catch (e) {
    steps.push(`removal error: ${e.message}`);
  }
  // Who ends this process matters. On Windows the task is already gone, so
  // exiting is safe and nothing restarts us. Under systemd/launchd the unit is
  // still active with Restart=always — exiting would just be restarted, and
  // `disable` does not change that for a running unit. So there the detached
  // helper STOPS the service, which is what ends this process, and we simply
  // stop working and wait for it.
  return { detail: steps.join("; "), exitSelf };
}

/**
 * Upload an artifact this agent was asked to collect.
 *
 * The bytes go to the server keyed by the ACTION that asked for them, so the
 * server can refuse an upload no action requested — an endpoint must not be able
 * to push files at its manager just because it holds a credential.
 */
async function uploadArtifact(actionId, meta, content) {
  const url = `${config.url}/api/agents/artifacts?actionId=${encodeURIComponent(actionId)}`;
  return await new Promise((resolve, reject) => {
    const parsed = new URL(url);
    const options = {
      hostname: parsed.hostname,
      port: parsed.port || (parsed.protocol === "https:" ? 443 : 80),
      path: parsed.pathname + parsed.search,
      method: "POST",
      headers: {
        "Content-Type": "application/octet-stream",
        "Content-Length": content.length,
        "Authorization": `Bearer ${config.apiKey}`,
        "X-Agent-Version": AGENT_VERSION,
        "X-Artifact-Filename": String(meta.filename || "artifact.bin").replace(/[^\x20-\x7e]/g, "_"),
        "X-Artifact-Sha256": String(meta.sha256 || ""),
        "X-Artifact-Source-Path": String(meta.sourcePath || "").replace(/[^\x20-\x7e]/g, "_"),
      },
      timeout: 120000,
    };
    const pin = parsed.protocol === "https:" ? applyServerTls(options) : null;
    applyProxy(options, url, proxyEnv(), config.proxyUrl);
    const req = pickModule(url).request(options, (res) => {
      let body = "";
      res.on("data", (c) => { if (body.length < 4096) body += c; });
      res.on("end", () => (res.statusCode >= 200 && res.statusCode < 300
        ? resolve(JSON.parse(body || "{}"))
        : reject(new Error(`HTTP ${res.statusCode}: ${body.slice(0, 200)}`))));
    });
    enforceFingerprintPin(req, pin);
    req.on("timeout", () => { req.destroy(); reject(new Error("upload timed out")); });
    req.on("error", reject);
    req.end(content);
  });
}

/** collect_file / quarantine_file / restore_file / collect_diagnostics. */
async function runFileAction(action) {
  const fail = (message) => ({ status: "failed", result: { message, stdout: "", stderr: "", exitCode: null, commands: [] } });
  const done = (message, extra) => ({ status: "completed", result: { message, ...(extra || {}), stdout: "", stderr: "", exitCode: null, commands: [] } });
  const p = (action && action.params) || {};

  try {
    if (action.actionType === "collect_file") {
      const r = collectFile({ path: String(p.path || "") });
      if (!r.ok) return fail(r.reason);
      const up = await uploadArtifact(action.id, r, r.content);
      return done(`collected ${r.sourcePath} (${r.size} bytes, sha256 ${r.sha256})`, { artifactId: up.id, sha256: r.sha256, size: r.size });
    }

    if (action.actionType === "quarantine_file") {
      const r = quarantineFile({ path: String(p.path || ""), platform: PLATFORM, installDir: INSTALL_DIR });
      if (!r.ok) return fail(r.reason);
      return done(`quarantined ${r.sourcePath} (sha256 ${r.sha256})`, {
        quarantinePath: r.quarantinePath, sourcePath: r.sourcePath, sha256: r.sha256, size: r.size, filename: r.filename,
      });
    }

    if (action.actionType === "restore_file") {
      // The signed payload is { sha256, path, quarantinePath? }: the server has
      // resolved whatever the console named into the hash this agent filed the
      // copy under and the absolute path it came from. quarantinePath is the
      // exact locator this agent reported when it quarantined; without it the
      // copy is where quarantine_file always puts one, <quarantine>/<sha256>.
      // The hash is checked as hex BEFORE it becomes a path component, and
      // restoreFile() then refuses anything outside the quarantine directory,
      // any symlink, and any destination the machine needs in order to boot.
      const sha256 = String(p.sha256 || "");
      if (p.quarantinePath !== undefined && typeof p.quarantinePath !== "string") return fail("params.quarantinePath must be a string");
      if (!p.quarantinePath && !/^[0-9a-f]{64}$/.test(sha256)) {
        return fail("restore_file needs the quarantine locator: a quarantinePath, or the sha256 the file was quarantined under");
      }
      const qPath = String(p.quarantinePath || "") || require("path").join(quarantineDir(INSTALL_DIR), `${sha256}.quarantined`);
      const r = restoreFile({ quarantinePath: qPath, originalPath: String(p.path || ""), installDir: INSTALL_DIR, platform: PLATFORM });
      if (!r.ok) return fail(r.reason);
      return done(`restored ${r.restoredTo}`, { restoredTo: r.restoredTo, ...(sha256 ? { sha256 } : {}) });
    }

    if (action.actionType === "collect_diagnostics") {
      const os = require("os"), fsx = require("fs"), pathx = require("path");
      const out = pathx.join(os.tmpdir(), `exsiem-diagnostics-${Date.now()}.tar`);
      try {
        // Redaction is ON (the default): the bundle is meant to be uploadable.
        await require("./exsiem-agent-collect.js").main([`--install-dir=${INSTALL_DIR}`, `--out=${out}`]);
        const buf = fsx.readFileSync(out);
        const sha256 = require("crypto").createHash("sha256").update(buf).digest("hex");
        const up = await uploadArtifact(action.id, { filename: pathx.basename(out), sha256, sourcePath: out }, buf);
        return done(`diagnostics bundle uploaded (${buf.length} bytes)`, { artifactId: up.id, size: buf.length, sha256 });
      } finally { try { fsx.rmSync(out, { force: true }); } catch {} }
    }

    return fail(`unhandled action ${action.actionType}`);
  } catch (e) {
    return fail(`${action.actionType} failed: ${e.message}`);
  }
}

/**
 * restart_host and remove_persistence.
 *
 * Both are privileged CHANGES to the machine rather than reads, and both are
 * held to the same rule the rest of this channel follows: the console names
 * WHAT, never WHERE. restart_host takes a bounded delay and nothing else;
 * remove_persistence takes the exact {surface, id} this agent itself minted
 * through the persistence monitor, and the agent re-enumerates and acts only on
 * an entry it can still see with both fields matching. See
 * agent/exsiem-persist-remove.js for the surfaces it refuses and why.
 */
function runHostAction(action) {
  const p = (action && action.params) || {};
  if (action.actionType === "restart_host") {
    return restartHost({ delaySecs: p.delaySecs }, { platform: PLATFORM });
  }
  // remove_persistence. The monitor's enumerate() is the ONLY source of records
  // here: if the persistence monitor has never looked at this host, there is no
  // identifier to match against and the honest answer is to say so rather than
  // to start deleting things by name.
  return removePersistence(
    { surface: p.surface, id: p.id },
    {
      installDir: INSTALL_DIR,
      platform: PLATFORM,
      enumerate: () => persist.enumerate(),
      // Shares exsiem-files.js's quarantine directory and, with it, restore_file
      // as the undo for any autorun that IS a whole file.
      quarantine: (filePath) => {
        const r = quarantineFile({ path: filePath, platform: PLATFORM, installDir: INSTALL_DIR });
        return r.ok ? { ok: true, quarantinePath: r.quarantinePath, sha256: r.sha256 } : { ok: false, error: r.reason };
      },
    },
  );
}

async function actionsTick() {
  // TWO capabilities feed this one queue, and they are not the same permission.
  // enableActiveResponse (default OFF) is "this agent may be commanded to block,
  // kill, disable and isolate". enableRemoteUpgrade (default ON) is "this agent
  // may be asked to update itself". Requiring the containment switch for an
  // update would mean no fleet could be patched from the console without first
  // arming its most dangerous capability.
  //
  // The queue is polled whichever of them is on — and when NEITHER is. An
  // uninstall is always permitted (below), but with both switches off the
  // queue was never read, so it could never arrive: the console moved the
  // agent to "decommissioning", the server refused its logs from then on, and
  // the agent stayed installed, running and unheard. Each action is still
  // checked against its own switch before it runs.
  if (shuttingDown) return;
  try {
    const res = await sendWithRetry(`${config.url}/api/agents/actions/pending`, "GET", {});
    const parsed = JSON.parse(res.body || "{}");
    const actions = Array.isArray(parsed.actions) ? parsed.actions : [];
    if (actions.length === 0) return;

    const runner = makeActionRunner();
    let uninstallRequested = false;
    let restartRequested = false;
    for (const action of actions) {
      const isUpgrade = action && action.actionType === "upgrade_agent";
      const isUninstall = action && action.actionType === "uninstall_agent";
      const isFileAction = action && ["collect_file", "quarantine_file", "restore_file", "collect_diagnostics"]
        .includes(action.actionType);
      const isRestartSelf = action && action.actionType === "restart_agent";
      const isHostAction = action && ["restart_host", "remove_persistence"].includes(action.actionType);
      let outcome;
      // A command this agent is not permitted to run is REPORTED, not dropped.
      // Silence here looks identical to an offline agent in the console, and an
      // operator waiting on a containment that was never permitted is worse off
      // than one told why it did not happen.
      // An uninstall is always permitted: it is the operator taking their own
      // agent off their own machine, and an agent that could refuse to be
      // removed would be the harder problem. It is rate-capped server-side with
      // the containment actions instead.
      // collect/quarantine/restore/diagnostics ride the containment capability:
      // they read or move files on the endpoint, which is what enableActiveResponse
      // is the switch for. An update and an uninstall are their own questions.
      // restart_agent rides enableRemoteUpgrade, NOT the containment switch:
      // "bounce yourself" is the same class of permission as "replace yourself"
      // and nothing like "isolate this host". An operator whose agent is wedged
      // should not have to arm the most dangerous capability in the product to
      // restart it. restart_host and remove_persistence are containment: one
      // takes the machine off the network the hard way, the other changes how it
      // boots.
      const permitted = isUninstall ? true
        : (isUpgrade || isRestartSelf) ? config.enableRemoteUpgrade
        : config.enableActiveResponse;
      void isFileAction;
      // Authenticity before anything else: with the server's key pinned, an
      // action without a valid Ed25519 signature bound to this agent is refused
      // here — before the permission check, before any dispatch — and the
      // refusal is reported as a failed result so the server records it.
      const sigVerdict = checkActionSignature(action);
      const actionFailed = (message) => ({ status: "failed", result: { message, stdout: "", stderr: "", exitCode: null, commands: [] } });
      // Once verified and permitted, the id is claimed BEFORE anything runs:
      // the same action id never runs twice on this endpoint (a redelivery
      // re-reports what it did the first time).
      const already = sigVerdict.ok && permitted
        ? claimCommandOnce(actionLedger, action, sigVerdict, "active-response", actionFailed)
        : null;
      const claimed = sigVerdict.ok && permitted && !already;
      if (!sigVerdict.ok) {
        outcome = actionFailed(`refused: ${sigVerdict.reason}`);
      } else if (already) {
        outcome = already;
      } else if (!permitted) {
        outcome = { status: "failed", result: {
          message: (isUpgrade || isRestartSelf)
            ? "remote upgrade is disabled on this agent (enableRemoteUpgrade=false)"
            : "active response is disabled on this agent (enableActiveResponse=false)",
          stdout: "", stderr: "", exitCode: null, commands: [] } };
      } else if (isUpgrade) {
        outcome = await runRemoteUpgrade();
      } else if (isFileAction) {
        outcome = await runFileAction(action);
      } else if (isHostAction) {
        try {
          outcome = runHostAction(action);
        } catch (e) {
          outcome = { status: "failed", result: { message: `${action.actionType} threw: ${e.message}`, stdout: "", stderr: "", exitCode: null, commands: [] } };
        }
      } else if (isRestartSelf) {
        // Say it BEFORE doing it, for the same reason uninstall does: a process
        // that restarts first has no way to report, and the console cannot tell
        // "restarted as asked" from "went offline" — which is the one thing the
        // operator pressed the button to learn.
        outcome = { status: "completed", result: {
          message: `restarting this agent (${IS_SEA ? "executable" : "script"} install at ${INSTALL_DIR})`,
          stdout: "", stderr: "", exitCode: null, commands: [],
        } };
        restartRequested = true;
      } else if (isUninstall) {
        // Describe what WILL happen, report it, and only then do it. See
        // removeSelfFromEndpoint(): reporting after the fact is impossible.
        //
        // On Linux the cleanup is STARTED first (held, outside this service):
        // "completed" makes the server delete this agent's record, and it used
        // to be sent before anything had been started — a cleanup that then
        // could not run left a live agent the console no longer listed.
        //
        // And on Linux "completed" is no longer said HERE at all. The server
        // deletes this agent's record on that word, and it was sent while the
        // cleanup was still held — before the service was stopped or a file
        // removed, and whatever the cleanup then did. The cleanup now checks
        // its own work and its reporter (this runtime, started by the cleanup
        // with EXSIEM_FINISH_UNINSTALL) sends the verified outcome for this
        // action: "completed", or "failed" and what is left.
        const scheduled = PLATFORM === "linux" ? scheduleLinuxRemoval({
          dir: INSTALL_DIR, execFileSync, spawn: require("child_process").spawn,
          actionId: action.id,
          reporter: IS_SEA ? [process.execPath] : [process.execPath, __filename],
        }) : null;
        if (scheduled && !scheduled.scheduled) {
          outcome = { status: "failed", result: {
            message: `this agent was NOT removed from ${INSTALL_DIR}: ${scheduled.detail}`,
            installKind: IS_SEA ? "executable" : "script",
            stdout: "", stderr: "", exitCode: null, commands: [],
          } };
        } else {
          pendingLinuxRemoval = scheduled;
          outcome = { status: "completed", result: {
            message: `removing this agent from ${INSTALL_DIR}${scheduled ? ` — ${scheduled.detail}` : ""}`,
            installKind: IS_SEA ? "executable" : "script",
            stdout: "", stderr: "", exitCode: null, commands: [],
          } };
          // The cleanup reports for itself once it has verified the removal.
          if (scheduled && scheduled.reports) outcome.reportedByCleanup = true;
          uninstallRequested = true;
        }
      } else {
      try {
        outcome = runner.execute(action);
      } catch (e) {
        outcome = { status: "failed", result: { message: `execute threw: ${e.message}`, stdout: "", stderr: "", exitCode: null, commands: [] } };
      }
      }

      // A containment that DID NOT take is the most dangerous outcome this
      // function has, and it used to log at the same level as one that did.
      // "isolate-host -> failed" and "isolate-host -> completed" were both
      // `warn`, so the failure carried no more weight in the log store than the
      // success, and an analyst reading the offence timeline saw a containment
      // dispatched with nothing to say it had not landed. The level now follows
      // the outcome: a failure is an error, a success is routine.
      if (claimed) actionLedger.settle(action.id, outcome);
      const failed = outcome.status !== "completed";
      enqueue({
        message: `Active response ${action.actionType} -> ${outcome.reportedByCleanup ? "started (the cleanup reports the result once it has checked the removal)" : outcome.status}` +
          (outcome.result && outcome.result.message ? `: ${outcome.result.message}` : "") +
          (failed ? " — the endpoint is NOT contained" : ""),
        source: "active-response",
        level: failed ? "error" : "info",
        category: "active-response",
        metadata: {
          actionId: action.id,
          actionType: action.actionType,
          params: action.params,
          status: outcome.status,
          exitCode: outcome.result ? outcome.result.exitCode : null,
          reason: action.reason,
        },
      });

      // Report the outcome; a failed report must never crash the loop.
      if (!outcome.reportedByCleanup) try {
        await sendWithRetry(
          `${config.url}/api/agents/actions/${encodeURIComponent(action.id)}/result`,
          "POST",
          { status: outcome.status, result: outcome.result },
        );
      } catch (e) {
        stats.lastError = `action-result report failed: ${e.message}`;
      }

      // NOW remove ourselves — after the report is on the wire and after the
      // event queue is flushed below. Everything this agent will ever say has
      // been said by this point.
      if (restartRequested) {
        // The report is on the wire and the queue is flushed; everything this
        // process still had to say has been said.
        await flushQueue().catch(() => {});
        console.log("[restart] restarting on request from the console");
        shuttingDown = true;
        clearManagedIntervals();
        // restartAgent() exits 75 (EX_TEMPFAIL) under a supervisor, which is
        // what actually makes systemd and the Windows scheduled task start us
        // again — a clean exit 0 leaves both of them stopped. Unsupervised, it
        // says so rather than exiting into nothing.
        restartAgent();
        return;
      }

      if (uninstallRequested) {
        await flushQueue().catch(() => {});
        const removal = removeSelfFromEndpoint();
        console.log(`[uninstall] ${removal.detail}`);
        shuttingDown = true;                 // stop every other loop from firing
        clearManagedIntervals();
        if (removal.exitSelf) {
          // Exit 0, NOT the 75 an upgrade uses: 75 exists to make a supervisor
          // restart us, and this is the one case where being restarted would
          // undo exactly what was asked for.
          setTimeout(() => process.exit(0), 500);
        }
        return;
      }
    }
    await flushQueue();
  } catch (err) {
    // Non-fatal — polling resumes on the next tick.
    stats.lastError = err.message;
  }
}

// ── Service watchdog ─────────────────────────────────────────────────────────
// See exsiem-watchdog.js for the honest scope. Suspended while an upgrade is
// mid-flight (the swap legitimately disturbs things) and while this agent is
// being uninstalled on purpose — a watchdog that fought an authorised removal
// would be a bug, not a feature.
function watchdogRun() {
  if (shuttingDown || !config.enableWatchdog) return;
  try {
    watchdogTick({
      platform: PLATFORM,
      isSea: IS_SEA,
      execPath: process.execPath,
      exec: (cmd, args) => execFileSync(cmd, args, { encoding: "utf8", timeout: 30000, stdio: ["ignore", "pipe", "pipe"] }),
      suspended: () => upgradeInProgress || (selfUpdate.hasPendingUpgrade && selfUpdate.hasPendingUpgrade()),
      emit: (ev) => enqueue(ev),
    });
  } catch (e) {
    stats.lastError = `watchdog: ${e.message}`;
  }
}

// Arm, re-arm or disarm the watchdog from the current config — at startup and
// whenever a push touches enableWatchdog / watchdogIntervalSecs. Both keys were
// in REMOTE_CONFIG_KEYS with no handler, so a pushed change did nothing until
// the next restart.
function syncWatchdog() {
  if (config.enableWatchdog) {
    setManagedInterval("watchdog", watchdogRun, watchdogIntervalMs());
  } else if (managedIntervals.has("watchdog")) {
    clearInterval(managedIntervals.get("watchdog"));
    managedIntervals.delete("watchdog");
  }
}

// ── Certificate-pinned auth (mTLS) ────────────────────────────────────────────
// Instantiate the client-cert handler, load or generate the cert, and remember
// its fingerprint. Best-effort: any failure degrades to Bearer-only.
function initMtls() {
  if (!config.enableMtls) return;
  try {
    mtls = createMtls({
      certPath: config.clientCertPath,
      keyPath: config.clientKeyPath,
      subject: `/CN=${(config.hostname || "exsiem-agent").slice(0, 64)}`,
      log: (m) => console.log(m),
    });
    const st = mtls.ensureCert();
    if (st.ready) {
      console.log(`[mtls] Client certificate ready (fingerprint ${st.fingerprint.slice(0, 16)}…).`);
    }
    // When not ready, ensureCert() already logged the reason once. Keep the
    // handler (isReady() stays false, getFingerprint() null) so no cert/header
    // is presented but the banner can still report the reason.
  } catch (e) {
    console.warn("[mtls] Initialization failed; staying Bearer-only:", e.message);
    mtls = null;
  }
}

// Self-enroll (TOFU) the client-cert fingerprint with the SIEM so the server
// pins it. No-op unless mTLS is enabled and the cert is ready. Best-effort: a
// 403 (already pinned, self-enroll not allowed) or any error is non-fatal — the
// agent still presents the cert/header, and an admin can pin via the API.
async function selfEnrollCert() {
  if (!config.enableMtls || !mtls || !mtls.isReady()) return;
  const fingerprint = mtls.getFingerprint();
  if (!fingerprint) return;
  try {
    await sendWithRetry(`${config.url}/api/agents/enroll-cert`, "POST", { certificateFingerprint: fingerprint });
    console.log("[mtls] Certificate fingerprint enrolled with the SIEM (pinned).");
  } catch (err) {
    // 403 = already pinned and self re-enroll disabled; that's expected + fine.
    console.log(`[mtls] Self-enroll skipped (${err.message.slice(0, 80)}); presenting cert regardless.`);
  }
}

// ── Self-registration ─────────────────────────────────────────────────────────
async function register() {
  try {
    const capabilities = ["metrics", "auth-logs", "process-monitor"];
    if (config.enableProcessExec) capabilities.push("process-exec");
    if (config.enableCredentialGuard) capabilities.push("credential-guard");
    if (config.enablePersistence) capabilities.push("persistence");
    if (config.enableIdentity) capabilities.push("identity");
    if (config.enableUsbMonitor) capabilities.push("usb-monitor");
    if (config.enableFirewallMonitor) capabilities.push("firewall-monitor");
    if (config.enableKernelMonitor) capabilities.push("kernel-monitor");
    if (config.enableDnsMonitor) capabilities.push("dns-monitor");
    if (config.enableCryptominerMonitor) capabilities.push("cryptominer-monitor");
    if (config.enableKernelTelemetry) capabilities.push("kernel-telemetry");
    if (config.enableSyslog) capabilities.push("syslog-forward");
    if (config.enableOtlp) capabilities.push("otlp-receiver");
    if (config.logSources.length > 0) capabilities.push("custom-logs");
    if (PLATFORM === "win32" && config.enableWinEventLog) capabilities.push("windows-eventlog");
    if (PLATFORM !== "win32" && config.enableOsLog && osLog.isAvailable()) capabilities.push("os-log");
    if (config.enableFim && config.fimPaths.length > 0) capabilities.push("file-integrity");
    if (config.enableSca && config.scaPolicies.length > 0) capabilities.push("compliance-sca");
    if (config.enableInventory) capabilities.push("asset-inventory");
    if (config.enableDepScan) capabilities.push("dep-scan");
    if (config.enableRootcheck) capabilities.push("rootcheck");
    if (PLATFORM === "linux" && config.enableFim && config.enableWhodata) capabilities.push("fim-whodata");
    if (PLATFORM === "win32" && config.enableFim && config.registryPaths.length > 0) capabilities.push("registry-fim");
    if (config.enableActiveResponse) capabilities.push("active-response");
    if (config.enableRemoteUpgrade) capabilities.push("remote-upgrade");
    if (config.enableWatchdog) capabilities.push("watchdog");
    if (config.uninstallToken) capabilities.push("uninstall-protected");
    if (IS_SEA) capabilities.push("single-executable");
    if (config.enableThreatScan) capabilities.push("threat-scan");
    if (config.enableLocalDetection) capabilities.push("local-detection");
    if (config.enableLogPipeline) capabilities.push("log-pipeline");
    if (config.enableNetworkMonitor) capabilities.push("network-monitor");
    if (config.enableContainerMonitor) capabilities.push("container-monitor");
    if (config.enableLiveQuery) capabilities.push("live-query");
    if (config.enableAutoUpgrade) capabilities.push("auto-upgrade");
    if (config.enableSelfProtection) capabilities.push("self-protection");
    if (config.enableMtls && mtls && mtls.isReady()) capabilities.push("mtls");
    if (config.enableCloudMetadata && cloudMeta.isActive()) capabilities.push("cloud-metadata");

    const res = await sendWithRetry(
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
        // Cloud identity (instance id / region / account / role NAME only — never
        // credentials) so the server can show which cloud/instance this agent is.
        // null on a non-cloud host or when the module is off.
        cloudMetadata: (config.enableCloudMetadata && cloudMeta.isActive()) ? cloudMeta.getContext() : undefined,
      },
    );
    console.log("[agent] Registered with ExSIEM");
    // The answer carries our agent id and the server's signing key (pinned on
    // first contact, never replaced — see adoptServerIdentity).
    try { adoptServerIdentity(JSON.parse(res.body || "{}")); } catch { /* an empty or non-JSON answer changes nothing */ }
    noteContact("register", true);
    return true;
  } catch (err) {
    console.warn("[agent] Registration failed (will retry on next start):", err.message);
    noteContact("register", false, err.message);
    return false;
  }
}

// ── Heartbeat ─────────────────────────────────────────────────────────────────
async function sendHeartbeat() {
  try {
    const res = await sendWithRetry(
      `${config.url}/api/agents/heartbeat`,
      "POST",
      {
        hostname: config.hostname,
        version: AGENT_VERSION,
        queueDepth: logQueue.length,
        totalSent: stats.totalSent,
        uptime: Math.round(process.uptime()),
        // Fleet health SLA (Wave 8b): report cheap resource metrics so the server
        // can derive healthy/degraded against the tenant thresholds. Best-effort —
        // any collector error yields an empty health object (staleness still works).
        health: (() => {
          try {
            return {
              cpuPercent: getCpuPercent(),
              ramPercent: getRamPercent(),
              diskPercent: getDiskPercent(),
            };
          } catch { return {}; }
        })(),
        cloudMetadata: (config.enableCloudMetadata && cloudMeta.isActive()) ? cloudMeta.getContext() : undefined,
      },
    );
    // Same answer shape as register(): an agent whose registration did not get
    // through at boot still learns its id and pins the key on the first heartbeat.
    try { adoptServerIdentity(JSON.parse(res.body || "{}")); } catch { /* an empty or non-JSON answer changes nothing */ }
    noteContact("heartbeat", true);
    if (debugSwitch.on()) dbg("heartbeat answered");
  } catch (err) {
    // Non-fatal — but kept, so the icon and --status can say why.
    noteContact("heartbeat", false, err && err.message);
    if (debugSwitch.on()) dbg(`heartbeat FAILED: ${err && err.message}`);
  }
}

// ── Remote config pull ────────────────────────────────────────────────────────
// Polled once at startup and on every heartbeat. Cheap no-op when nothing
// changed: the server returns configUpdatedAt unconditionally, compared
// against what we last applied before doing any merge work.
async function pullRemoteConfig() {
  try {
    const res = await sendWithRetry(`${config.url}/api/agents/config`, "GET", {});
    const parsed = JSON.parse(res.body || "{}");
    if (!parsed || parsed.configUpdatedAt === lastConfigUpdatedAt) return true;
    // Authenticity before anything else: with the server's key pinned, a
    // document whose Ed25519 signature is missing, from another key, for
    // another agent or for a different configUpdatedAt is not applied (and
    // lastConfigUpdatedAt is left alone, so a later correctly-signed copy of
    // the same document still applies). The server WAS reachable, so this is
    // still `true` to the caller (the upgrade-confirm gate in main()).
    if (!checkConfigSignature(parsed).ok) return true;

    const remote = parsed.config || {};
    const changedKeys = [];
    const disabledSecurity = [];
    for (const key of REMOTE_CONFIG_KEYS) {
      if (remote[key] === undefined) continue;
      CENTRAL_KEYS.add(key);
      if (JSON.stringify(config[key]) !== JSON.stringify(remote[key])) {
        if (SECURITY_ENABLE_KEYS.has(key) && config[key] === true && remote[key] === false) disabledSecurity.push(key);
        changedKeys.push(key);
        config[key] = remote[key];
      }
    }
    coerceListConfig();
    // serverSigningKey is local-only, and a push that carries it is not merely
    // ignored but recorded as tamper: the only reason a server has to set the
    // key its own instructions are checked against is to bring one of its own
    // choosing. Never applied.
    if (remote.serverSigningKey !== undefined) {
      enqueue({
        message: "Remote config attempted to set serverSigningKey — ignored (local-only: the pinned server signing key changes only through agent-config.json or a reinstall)",
        source: "agent-tamper",
        level: "warning",
        category: "agent-tamper",
        metadata: { event: "remote-signing-key", configUpdatedAt: parsed.configUpdatedAt },
      });
    }
    // A pushed change that turns a security control OFF is recorded as tamper:
    // self-protection only watched the operator file, so a remote disable of
    // FIM / local detection / threat scan left no trace at all.
    if (disabledSecurity.length) {
      // source "agent-tamper" is in the log pipeline's AGENT_OWN_SOURCES, so a
      // pushed drop rule on this category cannot silence it (it had only the
      // category, which isAgentOwnEvent() does not recognise).
      enqueue({
        message: `Remote config disabled security control(s): ${disabledSecurity.join(", ")}`,
        source: "agent-tamper",
        level: "warning",
        category: "agent-tamper",
        metadata: { event: "remote-disable", keys: disabledSecurity, configUpdatedAt: parsed.configUpdatedAt },
      });
    }
    lastConfigUpdatedAt = parsed.configUpdatedAt;
    persistRuntimeConfig(lastConfigUpdatedAt);

    if (changedKeys.length === 0) return;
    console.log(`[config] Applied centrally-pushed config: ${changedKeys.join(", ")}`);

    // Re-arm whatever can take effect live. logSources/syslog changes are
    // picked up on the next restart — watchers aren't torn down/rebuilt here.
    if (changedKeys.includes("intervalSecs")) {
      setManagedInterval("metrics", metricsTick, metricsIntervalMs());
    }
    if (changedKeys.includes("fimIntervalSecs") || changedKeys.includes("enableFim")) {
      setManagedInterval("fim", fimTick, fimIntervalMs());
    }
    if (changedKeys.includes("enableSca") || changedKeys.includes("scaIntervalSecs") || changedKeys.includes("scaPolicies")) {
      if (config.enableSca) {
        setCatchUpSchedule("sca", scaTick, scaIntervalMs());
      } else {
        cancelCatchUpSchedule("sca");
      }
    }
    if (changedKeys.includes("enableInventory") || changedKeys.includes("inventoryIntervalSecs")) {
      if (config.enableInventory) {
        setCatchUpSchedule("inventory", inventoryTick, inventoryIntervalMs());
      } else {
        cancelCatchUpSchedule("inventory");
      }
    }
    if (changedKeys.includes("enableRootcheck") || changedKeys.includes("rootcheckIntervalSecs") || changedKeys.includes("rootcheckPaths")) {
      if (config.enableRootcheck) {
        setManagedInterval("rootcheck", rootcheckTick, rootcheckIntervalMs());
      } else if (managedIntervals.has("rootcheck")) {
        clearInterval(managedIntervals.get("rootcheck"));
        managedIntervals.delete("rootcheck");
      }
    }
    // Whodata follows FIM: a change to its toggle, the FIM toggle, or the
    // watched path set re-syncs the auditd rules/tail live (only our rule
    // delta is touched). registryPaths needs no re-arm — the registry scan
    // reads config on every FIM tick.
    // Process-exec telemetry: a change to the toggle or poll interval (dis)arms
    // the source live. syncProcExec starts/stops the auditd rule / proc-poll / ps
    // source and (re)arms the poll interval for the poll-driven fallbacks.
    if (changedKeys.some((k) => ["enableProcessExec", "procExecPollSecs"].includes(k))) {
      syncProcExec();
    }
    // Credential-guard: a change to the toggle or poll interval (dis)arms the
    // source live. A change to the signature or LSASS whitelist lists needs a
    // restart (they are compiled once at module construction); log that once.
    if (changedKeys.some((k) => ["enableCredentialGuard", "credGuardPollSecs"].includes(k))) {
      syncCredGuard();
    }
    if (changedKeys.some((k) => ["credSignatures", "credLsassWhitelist"].includes(k))) {
      console.log("[credential-guard] Signature / whitelist changes require an agent restart to take effect.");
    }
    // Persistence: a change to the toggle or poll interval (dis)arms the monitor live.
    if (changedKeys.some((k) => ["enablePersistence", "persistPollSecs"].includes(k))) {
      syncPersist();
    }
    // Identity: a change to the toggle or poll interval (dis)arms the monitor live.
    if (changedKeys.some((k) => ["enableIdentity", "identityPollSecs"].includes(k))) {
      syncIdentity();
    }
    // Windows channels: a change to the toggle, the channel list, the poll
    // interval or either cap (dis)arms or re-arms collection live. The channel
    // list is rebuilt from scratch, so a removed channel stops being read and a
    // newly added one seeds at its newest record rather than replaying history.
    if (changedKeys.some((k) => ["enableWinEventLog", "winlogChannels", "winlogPollSecs",
      "winlogMaxEventsPerPoll", "winlogMaxEventsPerSec"].includes(k))) {
      rebuildWinLog();
    }
    // journald / unified log: the same rebuild rule, for the same reason.
    if (changedKeys.some((k) => ["enableOsLog", "osLogPriority", "osLogUnits", "osLogPollSecs",
      "osLogMaxEventsPerPoll", "osLogMaxEventsPerSec"].includes(k))) {
      rebuildOsLog();
    }
    // Budget: a pushed CPU or memory number takes effect on the next scan.
    if (changedKeys.some((k) => ["agentCpuPercent", "agentMaxMemoryMb"].includes(k))) {
      rebuildBudget();
    }
    // Realtime FIM: a changed path list, debounce or cap re-establishes the
    // watches. Also re-run when FIM itself is toggled, so realtime does not
    // outlive the feature it belongs to.
    if (changedKeys.some((k) => ["enableFim", "enableFimRealtime", "fimPaths", "fimDebounceMs", "fimMaxWatchedDirs"].includes(k))) {
      syncFimWatch();
    }
    // USB monitor: a change to the toggle or poll interval (dis)arms the monitor live.
    if (changedKeys.some((k) => ["enableUsbMonitor", "usbMonPollSecs"].includes(k))) {
      syncUsbMon();
    }
    // AI-client telemetry: its own branch (it used to ride on the USB monitor's,
    // and its keys were defined nowhere). The keys are env/file-only until
    // updateAgentConfigSchema accepts them — see the note under REMOTE_CONFIG_KEYS.
    if (changedKeys.some((k) => ["enableAiClientMonitor", "aiClientPollSecs"].includes(k))) {
      syncAiClient();
    }
    if (changedKeys.includes("aiClientCaptureToolInput")) {
      console.log("[ai-client] Tool-input capture changes require an agent restart to take effect.");
    }
    // Decoy traps: a toggle or trap-set change (dis)arms listeners/canaries live.
    if (changedKeys.some((k) => ["enableDecoy", "decoyPorts", "decoyFiles", "decoyMaxEventsPerMin"].includes(k))) {
      syncDecoy();
    }
    if (changedKeys.some((k) => ["enableFirewallMonitor", "fwMonPollSecs"].includes(k))) {
      syncFwMon();
    }
    // Kernel monitor: a change to the toggle or poll interval (dis)arms it live.
    if (changedKeys.some((k) => ["enableKernelMonitor", "kernelMonPollSecs"].includes(k))) {
      syncKmod();
    }
    // DNS monitor: a toggle or poll-interval change (dis)arms it live. A blocklist
    // or query-log-path change requires a re-sync — the module merges the blocklist
    // at build, so we stop/start it to pick up the new list/source.
    if (changedKeys.some((k) => ["enableDnsMonitor", "dnsMonPollSecs"].includes(k))) {
      syncDnsMon();
    }
    if (changedKeys.some((k) => ["dnsQueryLogPath", "dnsBlocklist"].includes(k))) {
      console.log("[dns-monitor] Blocklist / query-log-path changes require an agent restart to take effect.");
    }
    // Cryptominer monitor: a toggle, poll-interval or CPU-threshold change (dis)arms
    // it live. A minerSignatures change is merged at build, so we stop/start it (via
    // syncCryptoMine's re-sync path) to pick up the new list — log it like credguard.
    if (changedKeys.some((k) => ["enableCryptominerMonitor", "cryptoMonPollSecs", "cryptoCpuThreshold"].includes(k))) {
      syncCryptoMine();
    }
    if (changedKeys.includes("minerSignatures")) {
      console.log("[cryptominer] Miner-signature list changes require an agent restart to take effect.");
    }
    // Kernel telemetry: an enable toggle (dis)arms the sidecar supervisor live. The
    // sidecar path + event allowlist are baked into the module at construction (like
    // the cryptominer signature list), so a change to those re-syncs the toggle but
    // needs an agent restart to fully re-spawn against the new path/allowlist.
    if (changedKeys.some((k) => ["enableKernelTelemetry", "kernelTelemetrySidecarPath", "kernelTelemetryEvents", "kernelTelemetrySidecarSha256", "kernelTelemetryAutoProvision"].includes(k))) {
      syncKTelemetry();
    }
    if (changedKeys.some((k) => ["kernelTelemetrySidecarPath", "kernelTelemetryEvents"].includes(k))) {
      console.log("[kernel-telemetry] Sidecar-path / event-allowlist changes require an agent restart to take effect.");
    }
    if (changedKeys.some((k) => ["enableWhodata", "enableFim", "fimPaths"].includes(k))) {
      syncWhodata();
    }
    if (changedKeys.includes("queueMaxDiskMb")) {
      const dropped = logSpool.setMaxDiskMb(config.queueMaxDiskMb);
      if (dropped > 0) {
        stats.totalDropped += dropped;
        reportEventLoss(
          "drop-cap-lowered",
          dropped,
          `the disk-spool cap was lowered to ${config.queueMaxDiskMb} MB, discarding the oldest spooled events`,
          { queueMaxDiskMb: config.queueMaxDiskMb },
        );
      }
    }
    // Active response: (dis)arm the poll loop live. Enabling re-resolves the
    // SIEM IP/gateway context the guardrails depend on.
    if (changedKeys.some((k) => ["enableActiveResponse", "enableRemoteUpgrade", "actionPollSecs"].includes(k))) {
      // The poll stays armed with both off: an uninstall must still arrive.
      if (config.enableActiveResponse) await resolveActiveResponseContext();
      setManagedInterval("actions", actionsTick, actionPollMs());
    }
    // Threat scanning: a change to the toggle, the size cap, or the local
    // hash/rule lists recompiles the engine live. Enabling also pulls the
    // tenant's server-managed rules immediately.
    if (changedKeys.some((k) => ["enableThreatScan", "threatScanMaxBytes", "threatHashes", "threatYaraRules"].includes(k))) {
      if (config.enableThreatScan) {
        await pullThreatRules();
      } else {
        serverThreatRules = { hashes: [], yaraRules: [] };
        reloadThreatScan();
      }
    }
    // Local pre-detection: a change to the toggle or the inline rule list
    // recompiles the engine live. Enabling also pulls the tenant's server-
    // managed rules immediately; the built-in defaults are always present.
    if (changedKeys.some((k) => ["enableLocalDetection", "localDetectionRules"].includes(k))) {
      if (config.enableLocalDetection) {
        await pullDetectionRules();
      } else {
        serverDetectionRules = [];
        reloadPreDetect();
      }
    }
    // Edge log pipeline: a change to the toggle or the inline rule list
    // recompiles the engine live. Enabling also pulls the tenant's server-
    // managed rules immediately; disabling clears them so enqueue() passes
    // through untouched again.
    if (changedKeys.some((k) => ["enableLogPipeline", "logPipelineRules"].includes(k))) {
      if (config.enableLogPipeline) {
        reloadLogPipeline();
        await pullLogPipelineRules();
      } else {
        serverPipelineRules = [];
        reloadLogPipeline();
      }
    }
    // Network monitor: a change to the toggle or interval (dis)arms the poll
    // loop live. netMonitorIncludeInternal needs no re-arm — the scan reads it
    // on every tick.
    if (changedKeys.some((k) => ["enableNetworkMonitor", "netMonitorIntervalSecs"].includes(k))) {
      if (config.enableNetworkMonitor) {
        setManagedInterval("netmon", netMonTick, netMonIntervalMs());
      } else if (managedIntervals.has("netmon")) {
        clearInterval(managedIntervals.get("netmon"));
        managedIntervals.delete("netmon");
      }
    }
    // Container monitor: a change to the toggle or interval (dis)arms the poll
    // loop live, same as the network monitor.
    if (changedKeys.some((k) => ["enableContainerMonitor", "containerMonitorIntervalSecs"].includes(k))) {
      if (config.enableContainerMonitor) {
        setManagedInterval("container", containerMonTick, containerMonIntervalMs());
      } else if (managedIntervals.has("container")) {
        clearInterval(managedIntervals.get("container"));
        managedIntervals.delete("container");
      }
    }
    // Live query: (dis)arm the READ-ONLY on-demand poll loop live.
    if (changedKeys.some((k) => ["enableLiveQuery", "queryPollSecs"].includes(k))) {
      if (config.enableLiveQuery) {
        setManagedInterval("livequery", liveQueryTick, queryPollIntervalMs());
      } else if (managedIntervals.has("livequery")) {
        clearInterval(managedIntervals.get("livequery"));
        managedIntervals.delete("livequery");
      }
    }
    // Self-protection: a change to the toggle or interval (dis)arms the anti-
    // tamper check loop live. Enabling establishes the baseline immediately (so
    // the first tick already has something to diff against); the startup-only
    // unclean-shutdown check is NOT re-run here (a live enable isn't a restart).
    if (changedKeys.some((k) => ["enableSelfProtection", "selfProtectionIntervalSecs"].includes(k))) {
      if (config.enableSelfProtection) {
        initSelfProtect(false);
        setManagedInterval("selfprotect", selfProtectTick, selfProtectIntervalMs());
      } else if (managedIntervals.has("selfprotect")) {
        clearInterval(managedIntervals.get("selfprotect"));
        managedIntervals.delete("selfprotect");
      }
    }
    // Self-upgrade: (dis)arm the periodic version check live. Enabling also runs
    // an immediate check so a fleet-wide "turn on auto-upgrade" via a group
    // template takes effect without waiting a full interval.
    if (changedKeys.some((k) => ["enableAutoUpgrade", "upgradeCheckSecs"].includes(k))) {
      if (config.enableAutoUpgrade) {
        setManagedInterval("upgrade", upgradeCheckTick, upgradeCheckMs());
        upgradeCheckTick();
      } else if (managedIntervals.has("upgrade")) {
        clearInterval(managedIntervals.get("upgrade"));
        managedIntervals.delete("upgrade");
      }
    }
    // Service watchdog: (dis)arm or re-arm the probe loop live.
    if (changedKeys.some((k) => ["enableWatchdog", "watchdogIntervalSecs"].includes(k))) {
      syncWatchdog();
    }
    // Cloud metadata: a change to the toggle or refresh interval (dis)arms the
    // collect loop live. Enabling collects immediately (so the very next event
    // is already stamped) and re-arms the refresh; disabling clears the loop and
    // drops the cached context so enqueue() stops stamping.
    if (changedKeys.some((k) => ["enableCloudMetadata", "cloudMetadataRefreshSecs"].includes(k))) {
      if (config.enableCloudMetadata) {
        await refreshCloudMeta(true);
        setManagedInterval("cloudmeta", () => { refreshCloudMeta(false); }, cloudMetaRefreshMs());
      } else if (managedIntervals.has("cloudmeta")) {
        clearInterval(managedIntervals.get("cloudmeta"));
        managedIntervals.delete("cloudmeta");
        lastCloudFindingKeys = "";
      }
    }
    if (changedKeys.some((k) => ["enableSyslog", "syslogPort", "logSources"].includes(k))) {
      console.log("[config] Log source / syslog changes require an agent restart to take effect.");
    }
    // OTLP receiver hot-reload: an HTTP listener can be closed/rebound live
    // (unlike the syslog restart note above), so apply enable/port/bind/cap
    // changes in place without a full agent restart.
    if (changedKeys.some((k) => ["enableOtlp", "otlpPort", "otlpBind", "otlpMaxBodyMb"].includes(k))) {
      if (otlpReceiver) { otlpReceiver.stop(); otlpReceiver = null; }
      startOtlpReceiver();
      console.log(`[config] OTLP receiver ${config.enableOtlp ? `restarted on ${config.otlpBind}:${config.otlpPort}` : "stopped"}.`);
    }
  } catch {
    // Non-fatal — keep running on the last-known config
    return false;
  }
  return true;
}

// ── Status logging ────────────────────────────────────────────────────────────
function logStatus() {
  const uptime = Math.round((Date.now() - stats.startedAt.getTime()) / 1000);
  const uptimeStr = `${Math.floor(uptime / 3600)}h ${Math.floor((uptime % 3600) / 60)}m ${uptime % 60}s`;
  console.log(
    `[status] uptime=${uptimeStr} sent=${stats.totalSent} dropped=${stats.totalDropped}` +
    ` queue=${logQueue.length} cycles=${stats.cycleCount}` +
    (logSpool.hasData() ? ` spool=${Math.round(logSpool.sizeBytes() / 1024)}KB` : "") +
    (stats.lastError ? ` lastError="${stats.lastError}"` : "") +
    (() => { const d = deliverySummary(); return ` deliveryMs(avg/max)=${d.deliveryMsAvg}/${d.deliveryMsMax} loopLagMax=${d.loopLagMaxMs}ms`; })(),
  );
  // Per status interval: the next line describes the next interval.
  delivery.n = 0; delivery.sumMs = 0; delivery.maxMs = 0; delivery.loopLagMaxMs = 0;
}

// ── Shutdown ──────────────────────────────────────────────────────────────────
let shuttingDown = false;

async function shutdown(signal) {
  if (shuttingDown) return;
  shuttingDown = true;
  console.log(`\n[agent] ${signal} received — flushing and shutting down...`);
  try { if (localConsole) localConsole.stop(); } catch {}

  // Record the stop BEFORE flushing so a deliberate kill is captured and rides
  // the durable spool to the next successful delivery even if the process is
  // killed immediately after. A managed/upgrade stop is info; an unexpected one
  // is a warn. This only RECORDS the stop — it never blocks it.
  if (config.enableSelfProtection) {
    try {
      const ev = selfProtect.stopSignalEvent(signal);
      if (ev) enqueue(ev);
    } catch {}
  }

  // Stop file watchers (clear the poll timer and close the held descriptor)
  for (const [, watcher] of fileWatchers) {
    clearInterval(watcher.interval);
    if (watcher.close) watcher.close();
  }
  // Where each file was read up to: the next start resumes there, so what is
  // written from now until then is collected, not skipped.
  if (awaitedTailTimer) clearInterval(awaitedTailTimer);
  if (tailStateTimer) clearInterval(tailStateTimer);
  tailState.save();

  // Stop Windows event watcher
  if (winEventInterval) clearInterval(winEventInterval);

  // Remove ONLY the auditd watch rules this agent added (whodata tracks
  // them per path); the system audit ruleset is never flushed.
  try { whodata.stop(); } catch {}

  // Stop the process-exec source and remove ONLY our execve audit rule
  // (key exsiem_exec) — distinct from whodata's exsiem_fim; never flushes.
  try { procTree.stop(); } catch {}

  // Stop credential-guard and remove ONLY our cred audit rules (key exsiem_cred,
  // distinct from exsiem_fim/exsiem_exec) — never flushes the ruleset.
  try { credGuard.stop(); } catch {}

  // Close syslog server
  if (syslogServer) {
    try { syslogServer.close(); } catch {}
  }

  // Close the embedded OTLP/HTTP receiver
  if (otlpReceiver) {
    try { otlpReceiver.stop(); } catch {}
    otlpReceiver = null;
  }

  // If a flush is already in progress it holds a batch it spliced out of logQueue
  // and may be sitting in a send attempt (a delivery outage at shutdown). Wait a
  // bounded window for it to finish — with shuttingDown set, sendWithRetry now
  // fails fast rather than backing off, so a failed in-flight flush spools its own
  // batch via its catch quickly. Without this, flushQueue() below would no-op and
  // we'd spool only what's LEFT in logQueue, losing the in-flight batch while still
  // writing a clean-exit marker.
  //
  // That wait alone lost the batch when the server had READ the request and was
  // simply not answering: nothing fails for the request's 10 s timeout, the 4 s
  // wait ran out, the process exited 0, and the batch was in neither the queue
  // nor the spool. So: a short wait for an answer already on its way, then end
  // the request ourselves — its catch spools the batch — and if the flush still
  // has not let go, put the batch it holds on disk here. An event the server
  // did store may then be sent again after restart; one it did not is not lost.
  const waitForFlush = async (ms) => {
    const until = Date.now() + ms;
    while (flushInProgress && Date.now() < until) await sleep(50);
  };
  await waitForFlush(1500);
  if (flushInProgress) {
    abortActiveRequests("agent is shutting down");
    await waitForFlush(2500);
  }
  if (flushInProgress && inFlightBatch) {
    const held = inFlightBatch;
    inFlightBatch = null; // the flush's own catch now leaves it alone
    try {
      if (logSpool.enabled() && logSpool.append(held).appended > 0) console.log(`[queue] Persisted ${held.length} event(s) of an unanswered send to the disk spool.`);
      else logQueue = held.concat(logQueue);
    } catch (e) {
      console.warn("[queue] Failed to persist an unanswered send to the disk spool:", e.message);
    }
  }

  // Flush remaining logs
  try {
    await flushQueue();
  } catch {}

  // Anything still undelivered survives on disk and is replayed next start.
  if (logSpool.enabled() && logQueue.length > 0) {
    try {
      const leftover = logQueue.splice(0, logQueue.length);
      urgentHead = 0;
      const { appended } = logSpool.append(leftover);
      console.log(`[queue] Persisted ${appended} undelivered events to the disk spool.`);
    } catch (e) {
      console.warn("[queue] Failed to persist queue to disk spool:", e.message);
    }
  }

  // Record a clean shutdown so the next start knows this stop was orderly (a
  // missing marker there means an unexpected termination — e.g. kill -9).
  if (config.enableSelfProtection) {
    try { selfProtect.markCleanExit(); } catch {}
  }

  console.log("[agent] Shutdown complete.");
  process.exit(0);
}

process.on("SIGTERM", () => shutdown("SIGTERM"));
process.on("SIGINT",  () => shutdown("SIGINT"));

// ── Recurring tick callbacks ──────────────────────────────────────────────────
// Named (not inline in main()) so pullRemoteConfig() can re-arm them via
// setManagedInterval when a centrally-pushed interval value changes.
async function metricsTick() {
  if (shuttingDown) return;
  try {
    await collectMetrics();
    await checkProcesses();
    await flushQueue();
    stats.cycleCount++;
  } catch (err) {
    stats.lastError = err.message;
  }
}

async function fimTick() {
  if (shuttingDown || !config.enableFim) return;
  try {
    await scanFim(false);
    await scanRegistry();
    await flushQueue();
  } catch (err) {
    stats.lastError = err.message;
  }
}

// Both resolve false when the scan did not complete, so the schedule
// (agent/exsiem-schedule.js) does not count it as run.
async function scaTick() {
  if (shuttingDown || !config.enableSca) return false;
  if (!budget.withinMemory("Configuration assessment")) return false;
  try {
    await scanSca();
    await flushQueue();
    return true;
  } catch (err) {
    stats.lastError = err.message;
    return false;
  }
}

async function inventoryTick() {
  if (shuttingDown || !config.enableInventory) return false;
  if (!budget.withinMemory("Inventory scan")) return false;
  try {
    const delivered = await scanInventory();
    await flushQueue();
    return delivered === true;
  } catch (err) {
    stats.lastError = err.message;
    return false;
  }
}

async function rootcheckTick() {
  if (shuttingDown || !config.enableRootcheck) return;
  try {
    await scanRootcheck();
    await flushQueue();
  } catch (err) {
    stats.lastError = err.message;
  }
}

async function netMonTick() {
  if (shuttingDown || !config.enableNetworkMonitor) return;
  try {
    await scanNetwork();
    await flushQueue();
  } catch (err) {
    stats.lastError = err.message;
  }
}

async function containerMonTick() {
  if (shuttingDown || !config.enableContainerMonitor) return;
  try {
    await scanContainers();
    await flushQueue();
  } catch (err) {
    stats.lastError = err.message;
  }
}

async function selfProtectTick() {
  if (shuttingDown || !config.enableSelfProtection) return;
  try {
    await scanSelfProtect();
    await flushQueue();
  } catch (err) {
    stats.lastError = err.message;
  }
}

// ── Main loop ─────────────────────────────────────────────────────────────────
// ── Fleet self-enrollment ─────────────────────────────────────────────────────
// Exchange a SHARED enrollment token for this machine's OWN unique agent key,
// exactly once, on first boot. No-op when a key is already present.
//
// This is what lets one artifact deploy to a fleet. The alternative it replaces
// is one hand-downloaded, uniquely-keyed installer per endpoint, which is fine
// for ten machines and cannot be done at all for a thousand.
//
// Persisting the key is not an optimisation, it is the correctness property.
// The token may carry a maxUses cap, so if a restart re-enrolled, a fleet would
// burn its budget on reboots and every machine would also accumulate a duplicate
// agent row on the server. Writing the key back to agent-config.json means
// exactly one enrolment per host, ever.
async function ensureEnrolled() {
  if (config.apiKey) return true;
  if (!config.enrollToken) return false; // loadConfig already rejected this case

  const url = `${config.url}/api/agents/enroll`;
  const body = {
    hostname: config.hostname,
    platform: `${os.type()} ${os.release()}`.slice(0, 100),
    version: AGENT_VERSION,
    nodeVersion: process.version,
  };

  // A fleet rollout is a thundering herd: a whole OU powers on at once and every
  // machine calls this within the same few minutes. Retry with backoff and
  // jitter so a transient 429/503 does not leave a machine permanently
  // unenrolled, and so the retries themselves do not re-synchronise into a
  // second herd.
  const MAX_ATTEMPTS = 5;
  for (let attempt = 1; attempt <= MAX_ATTEMPTS; attempt++) {
    try {
      // doRequest resolves only on 2xx and REJECTS every other status with an
      // "HTTP <code>: <body>" Error, so the non-2xx handling lives in the catch.
      const res = await doRequest(url, "POST", body, 15000, {
        "X-Enrollment-Token": config.enrollToken,
      });
      const data = typeof res.body === "string" ? JSON.parse(res.body) : res.body;
      if (!data || !data.apiKey) throw new Error("enrollment response carried no apiKey");
      config.apiKey = data.apiKey;
      persistEnrolledKey(data.apiKey, data.agentId, data.agentName);
      console.log(`[enroll] Enrolled as "${data.agentName}" (${data.agentId}).`);
      return true;
    } catch (e) {
      // 401 means the token is invalid, expired, revoked or exhausted. Retrying
      // cannot change any of those, and each retry burns this IP's failure
      // budget in the server's enrollLimiter — which on a NATed office is a
      // budget shared with every other machine still trying to enrol. Stop.
      if (/^HTTP 401\b/.test(e.message || "")) {
        console.error("[enroll] Enrollment token rejected (invalid, expired, revoked, or fully used). Not retrying.");
        return false;
      }
      // 409 means another agent of this tenant is already enrolled under this
      // hostname, and only an administrator can resolve that (revoke or remove
      // the old agent). Wait for it here, asking every 5 minutes: exiting would
      // let the service manager restart us every few seconds, spending this
      // address's enrolment failure budget, or (Windows task) give up after
      // three restarts so the host never enrols once the admin has acted.
      if (/^HTTP 409\b/.test(e.message || "")) {
        console.error(`[enroll] Refused: an agent is already enrolled as "${config.hostname}". ` +
          "If this machine was re-imaged or reinstalled, an administrator must revoke or remove the old agent on the Agents page; " +
          `this agent asks again every 5 minutes. (${e.message.slice(0, 300)})`);
        await new Promise((r) => setTimeout(r, 5 * 60 * 1000));
        attempt = 0;
        continue;
      }
      if (attempt === MAX_ATTEMPTS) {
        console.error(`[enroll] Enrollment failed after ${MAX_ATTEMPTS} attempts: ${e.message}`);
        return false;
      }
      const backoff = Math.min(30000, 2000 * 2 ** (attempt - 1));
      const jitter = Math.floor(Math.random() * 1000);
      console.warn(`[enroll] Attempt ${attempt} failed (${e.message}); retrying in ${Math.round((backoff + jitter) / 1000)}s`);
      await new Promise((r) => setTimeout(r, backoff + jitter));
    }
  }
  return false;
}

// Write the issued key back into agent-config.json, preserving whatever else the
// installer put there. BOM-less UTF-8 on purpose — Windows PowerShell's
// `Set-Content -Encoding UTF8` writes a byte-order mark, JSON.parse refuses it,
// and every host so configured exited "EXSIEM_URL is required" on the next boot.
function persistEnrolledKey(apiKey, agentId, agentName) {
  const configPath = path.join(process.cwd(), "agent-config.json");
  try {
    const existing = readJsonForRewrite(configPath, { log: (m) => console.warn(`[config] ${m}`) });
    existing.apiKey = apiKey;
    existing.agentId = agentId;
    existing.agentName = agentName;
    // Drop the shared token once it has been redeemed. Leaving a fleet-wide
    // credential sitting on every endpoint it enrolled would mean one stolen
    // laptop yields a token that can enrol attacker-controlled machines into the
    // tenant for the rest of its validity window. The per-agent key that
    // replaces it is scoped to this one agent.
    delete existing.enrollToken;
    // Whole or not at all: the enrollment token is spent by now, so a config
    // cut short here left an agent with neither the token nor the key.
    writeFileAtomic(configPath, JSON.stringify(existing, null, 2));
  } catch (e) {
    // Not fatal for THIS run — the key is in memory and the agent works. It is
    // fatal for the next boot, which would re-enrol and create a duplicate row,
    // so it is an error rather than a warning.
    console.error(`[enroll] Could not persist the issued key to agent-config.json (${e.message}). ` +
      `This host will re-enrol on next start and appear as a duplicate agent.`);
  }
}

// ── Local agent console (exsiem-console.js) ──────────────────────────────────
let localConsole = null;
function consoleOverview() {
  const st = statusFile ? statusFile.snapshot() : null;
  const verdict = contactVerdict(st || { lastContactAt: lastContactAtForConsole, lastFailure: lastFailureForConsole }, Date.now(), Math.max(3, Math.ceil((config.intervalSecs * 3) / 60)) * 60_000);
  let mem = null;
  try { mem = Math.round(process.memoryUsage().rss / 1048576); } catch {}
  return {
    status: {
      agentVersion: AGENT_VERSION, hostname: config.hostname, platform: PLATFORM, nodeVersion: process.version,
      serverUrl: (() => { try { const u = new URL(config.url); return `${u.protocol}//${u.host}`; } catch { return ""; } })(),
      agentId: serverAgentId || null,
      connected: verdict.connected, connectionDetail: verdict.reason,
      lastContactAt: (st && st.lastContactAt) || lastContactAtForConsole, lastFailure: (st && st.lastFailure) || lastFailureForConsole,
      startedAt: stats.startedAt.toISOString(),
      eventsSent: stats.totalSent, eventsQueued: logQueue.length, eventsDropped: stats.totalDropped,
      spoolKb: Math.round(logSpool.sizeBytes() / 1024),
      ...deliverySummary(),
      lastError: stats.lastError, rssMb: mem, installDir: INSTALL_DIR,
      configUpdatedAt: lastConfigUpdatedAt,
    },
    modules: describeModules().map(({ name, state }) => ({ name, state })),
  };
}
function consoleSettings() {
  return Object.keys(config).sort().map((key) => ({
    key,
    value: config[key],
    source: CENTRAL_KEYS.has(key) ? "ExSIEM" : (CONFIG_SOURCES[key] || "agent"),
  }));
}
// Contact ExSIEM once, now, without the retries a heartbeat makes, and say
// exactly what happened — the first thing anyone debugging an agent asks.
async function consoleTestConnection() {
  const t0 = Date.now();
  let origin = config.url;
  try { const u = new URL(config.url); origin = `${u.protocol}//${u.host}`; } catch {}
  try {
    const res = await doRequest(`${config.url}/api/agents/heartbeat`, "POST", {
      hostname: config.hostname, version: AGENT_VERSION, queueDepth: logQueue.length, totalSent: stats.totalSent, uptime: Math.round(process.uptime()),
    }, 15000);
    try { adoptServerIdentity(JSON.parse(res.body || "{}")); } catch {}
    noteContact("heartbeat", true);
    return { ok: true, detail: `ExSIEM at ${origin} answered the heartbeat in ${Date.now() - t0} ms (agent id ${serverAgentId || "not yet assigned"}). Egress: ${describeProxy(config.url, proxyEnv(), config.proxyUrl)}` };
  } catch (err) {
    noteContact("heartbeat", false, err && err.message);
    return { ok: false, detail: `No answer from ExSIEM at ${origin} after ${Date.now() - t0} ms: ${err && err.message}. Egress: ${describeProxy(config.url, proxyEnv(), config.proxyUrl)}` };
  }
}
/**
 * The console's "Deliver the queue now". Delivered means nothing is waiting
 * ANYWHERE: this answered ok whenever the live queue was empty, so a spool the
 * server had just refused (HTTP 503, 1 KB kept on disk) read as delivered, and
 * so did a press that did nothing because a delivery was already running.
 */
async function consoleFlushAction() {
  const q = logQueue.length;
  const alreadyRunning = flushInProgress;
  await flushQueue();
  const spoolBytes = logSpool.sizeBytes();
  const onDisk = logSpool.hasData();
  const ok = !alreadyRunning && logQueue.length === 0 && !onDisk;
  const parts = [`${q} queued before, ${logQueue.length} after`, `spool ${Math.ceil(spoolBytes / 1024)} KB${onDisk ? " still waiting on disk" : ""}`];
  if (alreadyRunning) parts.push("a delivery was already running, so this one did not start — try again when it finishes");
  if (onDisk && lastSpoolReplayError) parts.push(`replay failed: ${lastSpoolReplayError}`);
  else if (!ok && stats.lastError) parts.push(`last error: ${stats.lastError}`);
  return { ok, detail: parts.join("; ") };
}

async function startLocalConsole() {
  if (!config.enableLocalConsole || localConsole) return;
  const run = (fn, what) => async () => {
    const r = await fn();
    if (r === false) return { ok: false, detail: `${what} did not complete — see the log` };
    return { ok: true, detail: typeof r === "string" ? r : `${what} done` };
  };
  const actions = {
    "test-connection": { label: "Contact ExSIEM now", run: consoleTestConnection },
    "pull-config": { label: "Pull the central configuration", run: async () => {
      const before = lastConfigUpdatedAt;
      const r = await pullRemoteConfig();
      if (r === false) return { ok: false, detail: "the configuration could not be fetched — see the log" };
      return { ok: true, detail: before === lastConfigUpdatedAt ? `unchanged (version ${lastConfigUpdatedAt || "none"})` : `applied version ${lastConfigUpdatedAt}` };
    } },
    "flush": { label: "Deliver the queue now", run: consoleFlushAction },
  };
  if (config.enableInventory) actions.inventory = { label: "Run the inventory now", run: run(inventoryTick, "Inventory") };
  if (config.enableSca) actions.sca = { label: "Run the configuration assessment now", run: run(scaTick, "Configuration assessment") };
  if (config.enableRootcheck) actions.rootcheck = { label: "Run rootcheck now", run: run(async () => { await rootcheckTick(); return true; }, "Rootcheck") };
  const c = createLocalConsole({
    // Beside agent-config.json: the working directory every service manager
    // gives the agent is its install directory (root / Administrators only).
    dir: process.cwd(),
    port: config.localConsolePort,
    version: AGENT_VERSION,
    log: (m) => console.log(m),
    overview: consoleOverview,
    settings: consoleSettings,
    logs: consoleLogRing,
    actions,
    debug: debugSwitch,
  });
  const port = await c.start();
  if (port) localConsole = c;
}

// What each module is doing, as the startup banner prints it and the local
// console's Modules view shows it: one list, so the two cannot disagree.
function describeModules() {
  const rows = [];
  const add = (label, state) => rows.push({ label, name: label.replace(/\s*:\s*$/, ""), state: String(state) });
  add("Platform : ", `${PLATFORM}`);
  add("Hostname : ", `${config.hostname}`);
  add("Server   : ", `${config.url}`);
  add("Interval : ", `${config.intervalSecs}s`);
  add("Syslog   : ", `${config.enableSyslog ? `enabled (UDP :${config.syslogPort})` : "disabled"}`);
  add("OTLP     : ", `${config.enableOtlp ? `enabled (HTTP ${config.otlpBind}:${config.otlpPort})` : "disabled"}`);
  add("Log files: ", `${config.logSources.length > 0 ? config.logSources.join(", ") : "none"}`);
  if (PLATFORM === "win32") {
    add("Windows channels: ", `${config.enableWinEventLog ? winLog.channels().join(", ") : "disabled"}`);
    add("Budget: ", `CPU target ${budget.cpuPercent()}%, memory cap ${budget.memMb() || "none"}${budget.memMb() ? "MB" : ""}`);
  } else {
    add("Budget: ", `CPU target ${budget.cpuPercent()}%, memory cap ${budget.memMb() || "none"}${budget.memMb() ? "MB" : ""}`);
    add("OS log: ", `${!config.enableOsLog ? "disabled" : osLog.isAvailable() ? (PLATFORM === "darwin" ? "unified log" : `journald (priority <= ${config.osLogPriority}, ${osLog.units().length} unit(s))`) : "unavailable on this host"}`);
  }
  add("FIM      : ", `${config.enableFim && config.fimPaths.length > 0 ? `enabled (${config.fimPaths.length} paths, every ${config.fimIntervalSecs}s)` : "disabled"}`);
  add("Whodata  : ", `${PLATFORM === "linux" && config.enableFim && config.enableWhodata ? "enabled (auditd attribution, key exsiem_fim)" : "disabled"}`);
  add("ProcExec : ", `${config.enableProcessExec ? `enabled (exec telemetry + lineage, source: ${procExecStarted ? procTree.getSource() : "pending"}${procTree.isPollDriven() ? `, poll every ${Math.round(procExecPollMs() / 1000)}s` : ""})` : "disabled"}`);
  add("CredGuard: ", `${config.enableCredentialGuard ? `enabled (T1003 credential-dumping detection, source: ${credGuardStarted ? credGuard.getSource() : "pending"}, ${credGuard.signatureCount()} signatures${credGuard.isPollDriven() ? `, cmdline poll every ${Math.round(credGuardPollMs() / 1000)}s` : ""})` : "disabled"}`);
  add("RegFIM   : ", `${PLATFORM === "win32" && config.enableFim && config.registryPaths.length > 0 ? `enabled (${config.registryPaths.length} keys, on the FIM interval)` : "disabled"}`);
  add("SCA      : ", `${config.enableSca && config.scaPolicies.length > 0 ? `enabled (${config.scaPolicies.length} policies, every ${config.scaIntervalSecs}s)` : "disabled"}`);
  add("Inventory: ", `${config.enableInventory ? `enabled (every ${config.inventoryIntervalSecs}s)` : "disabled"}`);
  add("DepScan  : ", `${config.enableDepScan ? `enabled (lockfiles + installed packages + Java archives${config.depScanPaths.length ? `, ${config.depScanPaths.length} roots` : ", default roots"})` : "disabled"}`);
  add("Rootcheck: ", `${config.enableRootcheck ? `enabled (every ${Math.round(rootcheckIntervalMs() / 1000)}s)` : "disabled"}`);
  add("ActiveRsp: ", `${config.enableActiveResponse ? `ENABLED (poll every ${Math.round(actionPollMs() / 1000)}s — privileged commands)` : "disabled"}`);
  add("Watchdog : ", `${config.enableWatchdog ? `ENABLED (re-registers the service if it is removed, every ${Math.round(watchdogIntervalMs() / 1000)}s)` : "disabled"}${config.uninstallToken ? " · local uninstall requires a token" : ""}`);
  add("Egress   : ", `${describeProxy(config.url, proxyEnv(), config.proxyUrl)}`);
  add("RemoteUpg: ", `${config.enableRemoteUpgrade ? `ENABLED (an admin can update this ${IS_SEA ? "executable" : "agent"} from the console)` : "disabled"}`);
  add("ThreatScn: ", `${config.enableThreatScan ? `enabled (FIM-flagged files; hash + YARA-subset, ${Math.round(config.threatScanMaxBytes / 1024 / 1024)} MB cap)` : "disabled"}`);
  add("PreDetect: ", `${config.enableLocalDetection ? `enabled (local detection engine; ${preDetect.summary().ruleCount} rules, ${preDetect.summary().processRuleCount} process / ${preDetect.summary().logRuleCount} log / ${preDetect.summary().connectionRuleCount} connection / ${preDetect.summary().containerRuleCount} container)` : "disabled"}`);
  add("LogPipe  : ", `${config.enableLogPipeline ? `enabled (edge drop/sample/redact/enrich, ${logPipeline.ruleCount()} rules; agent-own events bypass)` : "disabled (passthrough)"}`);
  add("NetMon   : ", `${config.enableNetworkMonitor ? `enabled (connection monitor + C2 beaconing, every ${Math.round(netMonIntervalMs() / 1000)}s${config.netMonitorIncludeInternal ? ", incl. internal" : ""})` : "disabled"}`);
  add("Container: ", `${config.enableContainerMonitor ? `enabled (docker/podman/nerdctl risky-config + lifecycle, every ${Math.round(containerMonIntervalMs() / 1000)}s)` : "disabled"}`);
  add("LiveQry  : ", `${config.enableLiveQuery ? `enabled (on-demand READ-ONLY queries, poll every ${Math.round(queryPollIntervalMs() / 1000)}s)` : "disabled"}`);
  add("AIClient : ", `${config.enableAiClientMonitor ? `enabled (local AI desktop/CLI client telemetry, poll every ${Math.round(aiClientPollMs() / 1000)}s, ${config.aiClientCaptureToolInput === true ? "tool input captured" : "metadata only"})` : "disabled"}`);
  add("AutoUpgr : ", `${config.enableAutoUpgrade ? `ENABLED (signed self-upgrade, check every ${Math.round(upgradeCheckMs() / 1000)}s${config.updateVerifyToken ? ", signature-verified" : config.allowUnsignedUpgrade ? ", UNSIGNED (allowUnsignedUpgrade=true)" : ", NO VERIFY TOKEN — upgrades will be refused"})` : "disabled"}`);
  add("SelfProt : ", `${config.enableSelfProtection ? `enabled (runtime+config tamper detection + stop/kill recording, every ${Math.round(selfProtectIntervalMs() / 1000)}s)` : "disabled"}`);
  add("Signing  : ", `${config.serverSigningKey ? (isEd25519PublicKey(config.serverSigningKey) ? `server key pinned (${pinnedSigningKeyId()}) — manifests, actions, live queries and the config document verified locally` : "serverSigningKey in agent-config.json is NOT a valid Ed25519 public key — every manifest, action, live query and config document will be refused until it is fixed") : "no server key pinned yet — the key the server offers on first contact will be pinned (trust-on-first-use)"}`);
  add("mTLS     : ", `${config.enableMtls ? (mtls && mtls.isReady() ? `enabled (client cert pinned, fingerprint ${mtls.getFingerprint().slice(0, 16)}…)` : `enabled but cert NOT ready (${(mtls && mtls.getReason && mtls.getReason()) || "unavailable"}) — Bearer-only`) : "disabled"}`);
  add("CloudMeta: ", `${config.enableCloudMetadata ? `enabled (IMDS detect + enrich, ${cloudMeta.describe()}; refresh every ${Math.round(cloudMetaRefreshMs() / 1000)}s)` : "disabled"}`);
  add("KTelem   : ", `${config.enableKernelTelemetry ? `enabled (kernel-telemetry sidecar consumer, source: ${kTelemetryStarted ? kTelemetry.getSource() : "pending"})` : "disabled"}`);
  add("Console  : ", `${!config.enableLocalConsole ? "disabled (enableLocalConsole)" : localConsole && localConsole.port() ? `127.0.0.1:${localConsole.port()} — open it with: ${PLATFORM === "win32" ? "ExSIEMAgent.exe --console" : "sudo exsiem-console"}` : "starting"}`);
  add("Spool    : ", `${config.queueMaxDiskMb > 0 ? `enabled (cap ${config.queueMaxDiskMb} MB on disk)` : "disabled"}`);
  return rows;
}

// How long startup waits, in all, for the server before collection begins.
const STARTUP_SERVER_WAIT_MS = 20000;
/**
 * The reporter the Linux cleanup starts (exsiem-hostfiles.js): wait for the
 * cleanup's verified outcome and send it as the uninstall action's result.
 * Runs instead of the agent — nothing is collected, nothing is started.
 */
async function finishUninstall(workDir) {
  try { initMtls(); } catch { /* reported by the request itself */ }
  const out = await reportRemovalOutcome({
    workDir,
    warm: () => doRequest(`${config.url}/api/agents/actions/pending`, "GET", {}, 5000),
    send: async (actionId, status, message) => {
      try {
        await doRequest(`${config.url}/api/agents/actions/${encodeURIComponent(actionId)}/result`, "POST", {
          status,
          result: { message, verified: true, installKind: IS_SEA ? "executable" : "script", stdout: "", stderr: "", exitCode: null, commands: [] },
        });
      } catch (e) {
        // The server answered and will not take it (unknown action, not ours):
        // asking again changes nothing.
        if (/^HTTP (400|403|404|409)\b/.test(String(e && e.message))) e.final = true;
        throw e;
      }
    },
  });
  console.log(`[uninstall] ${out.status}: ${out.message}${out.delivered ? "" : " — the server could NOT be told"}`);
  process.exit(out.delivered ? 0 : 1);
}

async function main() {
  if (process.env.EXSIEM_FINISH_UNINSTALL) return finishUninstall(process.env.EXSIEM_FINISH_UNINSTALL);
  // The private Node an older install script unpacked belongs to the tarball's
  // uid, not root (exsiem-hostfiles.js): take it back before anything else.
  if (PLATFORM !== "win32") {
    try {
      const claimed = claimPrivateRuntime(INSTALL_DIR);
      if (claimed.changed) console.log(`[agent] ${claimed.changed} file(s) of the private Node runtime in ${path.join(INSTALL_DIR, "node")} did not belong to root — ownership corrected.`);
      if (claimed.error) console.warn(`[agent] Could not correct the ownership of the private Node runtime: ${claimed.error}`);
    } catch { /* never a reason not to start */ }
  }
  // Exchange the fleet enrollment token for this host's own key BEFORE anything
  // that needs to authenticate. Everything downstream — the banner, register(),
  // the first config pull — assumes config.apiKey is set.
  if (!config.apiKey) {
    const ok = await ensureEnrolled();
    if (!ok) {
      console.error("[enroll] Cannot continue without an agent key. Exiting.");
      process.exit(1);
    }
  }

  // The persisted runtime overlay (centrally-pushed config) was applied at
  // module level, before any collector was constructed — see
  // loadRuntimeConfigOverlay(). Applying it here was too late for every value a
  // collector captures at construction.
  // Early self-upgrade guard: if a prior upgrade left an in-progress marker,
  // count this boot and roll back from .bak if the new version keeps failing to
  // start (or the running version isn't the upgrade target). Runs regardless of
  // the current enableAutoUpgrade setting so a pending rollback always resolves.
  let startupUpgrade = null;
  try { startupUpgrade = selfUpdate.onStartup(); } catch {}
  // If onStartup ROLLED BACK, the restored (previous-version) files are now the
  // authorized set — re-baseline so the self-protection integrity check doesn't
  // flag them (the process may restart momentarily; this is best-effort).
  if (startupUpgrade && startupUpgrade.status === "rolled-back") {
    try { if (config.enableSelfProtection) selfProtect.rebaseline("upgrade-rollback"); } catch {}
  }
  logSpool.setMaxDiskMb(config.queueMaxDiskMb);
  // Compile the local detection rule set (built-in defaults + inline) up front
  // so the startup banner reflects it and processes/logs are covered from tick 0.
  reloadPreDetect();
  // Load/generate the client cert up front so the banner + register() capability
  // reflect it and every request from here on presents it.
  initMtls();

  // Detect the cloud + collect instance identity ONCE up front so the banner +
  // register() capability + the first enqueued events all carry cloud context.
  // Bounded (short per-IMDS timeout, first responder wins); a non-cloud host
  // fails fast and this is a no-op. No-op entirely when the module is disabled.
  await refreshCloudMeta(true);

  // Start the process-exec telemetry source (auditd rule / proc-poll / eventlog /
  // ps) up front so the banner + register() capability reflect the real source
  // and the poll interval (if any) is armed. No-op when disabled.
  syncProcExec();

  // Start credential-guard (auditd cred rules / wevtutil / ps cmdline poll) up
  // front so the banner + register() capability reflect the real source and the
  // cmdline poll interval (if any) is armed. No-op when disabled.
  syncCredGuard();
  syncPersist();
  syncIdentity();
  syncWinLog();
  syncOsLog();
  // The FIM baseline is loaded BEFORE realtime watching is armed. Armed first,
  // a change during the multi-second startup window was processed against an
  // empty baseline and then saveFimBaseline() overwrote the on-disk baseline
  // with that one entry — real history lost, and a modification made while the
  // agent was down masked as 'added'. The first-scan decision is taken here too,
  // before a realtime event can add an entry and flip the silent first scan loud.
  loadFimBaseline();
  const fimFirstScan = Object.keys(fimBaseline).length === 0;
  syncFimWatch();
  // Scheduling priority is a local decision (it is not remotely pushable): a
  // server that could deprioritise the agent could also delay its own alerts.
  const nice = applyNiceness(config.agentNiceness, { log: (m) => console.warn("[budget] " + m) });
  if (nice !== null) console.log(`[budget] process priority lowered to ${nice}`);
  syncUsbMon();
  syncAiClient();
  syncDecoy();
  syncFwMon();
  syncKmod();
  syncDnsMon();
  syncCryptoMine();
  syncKTelemetry();

  // The local console first, so it can answer even while ExSIEM cannot be reached.
  await startLocalConsole();
  console.log(`ExSIEM Endpoint Agent v${AGENT_VERSION}`);
  for (const row of describeModules()) console.log(`  ${row.label}${row.state}`);
  console.log("");

  // Leftover spool segments from a previous run (crash or offline shutdown)
  // are replayed through the normal flush cycle once delivery succeeds.
  if (logSpool.hasData()) {
    console.log(`[queue] Found ${Math.round(logSpool.sizeBytes() / 1024)} KB of spooled events from a previous run — will replay after delivery resumes.`);
  }

  // Register with ExSIEM, then pull any centrally-pushed config immediately
  // (don't wait for the first heartbeat cycle to apply it)
  //
  // COLLECTION DOES NOT WAIT ON THE SERVER. Every step from here to "Start
  // long-running watchers" asks the server something, each with its own
  // retries; with the server down or not answering at boot they ran one after
  // another for minutes, and until they had all given up the agent tailed no
  // log, watched no auth file and forwarded no syslog — the events the disk
  // spool exists to hold were never read. All of them now share one budget
  // (STARTUP_SERVER_WAIT_MS). A step that has not answered when it runs out is
  // left to finish in the background, and the periodic cycle asks again.
  const startupBudgetEnds = Date.now() + STARTUP_SERVER_WAIT_MS;
  const withinStartup = async (what, promise, fallback) => {
    const NOT_YET = {};
    let timer;
    const late = new Promise((resolve) => { timer = setTimeout(() => resolve(NOT_YET), Math.max(0, startupBudgetEnds - Date.now())); });
    const answer = await Promise.race([Promise.resolve(promise).catch(() => fallback), late]);
    clearTimeout(timer);
    if (answer !== NOT_YET) return answer;
    console.warn(`[agent] ${what}: the server has not answered — starting collection without it; it is retried in the background`);
    return fallback;
  };
  const registered = await withinStartup("registration", register(), false);
  // Pin our client-cert fingerprint with the SIEM (TOFU). After this, the server
  // requires the matching cert on every request — which we now present.
  await withinStartup("client-certificate enrollment", selfEnrollCert(), undefined);
  const configPulled = await withinStartup("the central configuration", pullRemoteConfig(), false);

  // Commit a pending self-upgrade ONLY when the new runtime actually reached
  // the server (registered + config pull answered): confirming unconditionally
  // committed a runtime whose HTTP/TLS path was broken — the exact regression
  // rollback exists for — and deleted the .bak it would have rolled back to.
  let confirmUpgradeResult = null;
  if (registered && configPulled !== false) {
    try { confirmUpgradeResult = selfUpdate.confirmUpgrade(); } catch {}
  } else if (selfUpdate.hasPendingUpgrade && selfUpdate.hasPendingUpgrade()) {
    console.warn("[agent] Upgrade NOT confirmed: the server was unreachable on first boot; rollback stays armed");
  }
  // A just-confirmed upgrade means the NEW runtime files are the authorized set:
  // re-baseline the self-protection integrity check to them so the change the
  // upgrade made never trips the tamper alarm.
  if (confirmUpgradeResult && confirmUpgradeResult.status === "confirmed") {
    try { if (config.enableSelfProtection) selfProtect.rebaseline("upgrade-confirmed"); } catch {}
  }
  // AGT-07: a systemd, launchd or scheduled-task install that predates the
  // stable bootstrap still runs this file directly, so nothing outside the
  // runtime guards its next upgrade. With no upgrade in flight, adopt the
  // bootstrap once — verified download, one value of the unit / plist / task,
  // the service manager asked before and after, reverted unless it took
  // (exsiem-selfupdate.js adoptBootstrap). Nothing restarts. A no-op on every
  // other install (Docker, the single executable), and on one already
  // started through exsiem-boot.js.
  if (!(selfUpdate.hasPendingUpgrade && selfUpdate.hasPendingUpgrade())) {
    let cgroup = "";
    try { cgroup = fs.readFileSync("/proc/self/cgroup", "utf8"); } catch {}
    adoptBootstrap({
      platform: PLATFORM,
      isSea: IS_SEA,
      mainFile: require.main && require.main.filename,
      env: process.env,
      cgroup,
      installDir: INSTALL_DIR,
      execPath: process.execPath,
      pid: process.pid,
      // opts.env: the values a PowerShell program reads with $env: (never its text).
      exec: (cmd, args, opts) => require("child_process").spawnSync(cmd, args, {
        encoding: "utf8", timeout: 60000, windowsHide: true,
        env: opts && opts.env ? { ...process.env, ...opts.env } : process.env,
      }),
      download: (name, dest) => downloadToFile(`${config.url}/downloads/agent/${name}`, dest),
      pendingUpgrade: () => !!(selfUpdate.hasPendingUpgrade && selfUpdate.hasPendingUpgrade()),
      log: (m) => console.log("[upgrade] " + m),
      emit: (message, level, metadata) => enqueue({ message, level, source: "agent-upgrade", category: "agent-health", metadata }),
    }).catch(() => {});
  }

  // Compile any locally-configured threat rules, then pull + merge the
  // tenant's server-managed hash/YARA rules (no-op when threat scanning is off).
  reloadThreatScan();
  await withinStartup("threat rules", pullThreatRules(), undefined);

  // Merge the tenant's server-managed detection rules into the local engine
  // (built-in defaults + inline are already compiled; no-op when off).
  await withinStartup("detection rules", pullDetectionRules(), undefined);

  // Compile any locally-configured pipeline rules, then pull + merge the
  // tenant's server-managed rules (no-op when the pipeline is off = passthrough).
  reloadLogPipeline();
  await withinStartup("log pipeline rules", pullLogPipelineRules(), undefined);

  // Start long-running watchers
  watchAuthLogs();
  startCustomLogWatchers();
  startSyslogForwarder();
  startOtlpReceiver();

  // Establish the FIM baseline (no events on the very first scan; the baseline
  // itself was loaded before realtime watching was armed, above). Whodata
  // rules/tail come up first so changes during the run are attributable;
  // if auditd is missing this logs once and FIM continues without it.
  syncWhodata();
  await scanFim(fimFirstScan);
  // Registry FIM baseline (win32; first scan of each key is silent)
  await scanRegistry();

  // Self-protection: settle the runtime+config integrity baseline (any just-
  // confirmed upgrade already re-baselined above) and — startup only — report if
  // the previous run didn't record a clean shutdown (catches a prior kill -9).
  initSelfProtect(true);

  // Run first cycle immediately
  await metricsTick();

  // Periodic metric collection + flush — managed so a remote config push can
  // re-arm this with a new interval without a restart.
  setManagedInterval("metrics", metricsTick, metricsIntervalMs());

  // Flush queued file-watch logs every 5 seconds (also drains any disk
  // spool backlog once the queue itself is delivering again)
  const flushInterval = setInterval(async () => {
    if (shuttingDown || (logQueue.length === 0 && !logSpool.hasData())) return;
    try {
      await flushQueue();
    } catch {}
  }, 5000);

  // Heartbeat every 60 seconds — also where the agent checks in for new
  // centrally-pushed config (mirrors how the FIM/metrics loops already work).
  const heartbeatInterval = setInterval(async () => {
    if (shuttingDown) return;
    await sendHeartbeat();
    await pullRemoteConfig();
    await pullThreatRules();
    await pullDetectionRules();
    await pullLogPipelineRules();
    // Emit an edge-pipeline stats health event (bypasses the pipeline itself).
    emitLogPipelineStats();
  }, 60_000);

  // Status to stdout every 60 seconds
  const statusInterval = setInterval(() => {
    if (!shuttingDown) logStatus();
  }, 60_000);

  // Periodic FIM scan — managed for the same reason as the metrics tick.
  setManagedInterval("fim", fimTick, fimIntervalMs());

  // Periodic SCA scan — only armed once an admin has enabled it centrally.
  // Both once-a-day scans run soon after start when due, not a day later.
  if (config.enableSca) {
    setCatchUpSchedule("sca", scaTick, scaIntervalMs());
  }

  // Periodic asset inventory scan — on by default (it feeds vulnerability matching).
  if (config.enableInventory) {
    setCatchUpSchedule("inventory", inventoryTick, inventoryIntervalMs());
  }

  // Periodic rootkit & anomaly scan — same opt-in pattern. The first scan
  // (which establishes the SUID baseline silently) runs on the first tick
  // rather than at startup so it doesn't delay registration.
  if (config.enableRootcheck) {
    setManagedInterval("rootcheck", rootcheckTick, rootcheckIntervalMs());
  }

  // Periodic network connection monitor — same opt-in pattern. The first scan
  // seeds the connection baseline silently (like the rootcheck SUID baseline)
  // and runs on the first tick rather than at startup so it doesn't delay
  // registration.
  if (config.enableNetworkMonitor) {
    setManagedInterval("netmon", netMonTick, netMonIntervalMs());
  }

  // Periodic container / Docker runtime monitor — same opt-in pattern. The first
  // scan seeds the lifecycle baseline silently (running containers are not
  // reported as "started"); risky-config flags fire from the first tick.
  if (config.enableContainerMonitor) {
    setManagedInterval("container", containerMonTick, containerMonIntervalMs());
  }

  // Periodic self-protection / anti-tamper check — same opt-in pattern. The
  // baseline is already established above; the tick re-hashes and diffs.
  if (config.enableSelfProtection) {
    setManagedInterval("selfprotect", selfProtectTick, selfProtectIntervalMs());
  }

  // Periodic cloud-metadata refresh — the initial collect already ran before the
  // banner; this re-collects on a long interval so a rotated IAM role / tags (or
  // a fixed IMDSv1 misconfig) are picked up without a restart. Bounded + no-op
  // on a non-cloud host.
  if (config.enableCloudMetadata) {
    setManagedInterval("cloudmeta", () => { refreshCloudMeta(false); }, cloudMetaRefreshMs());
  }

  // Command poll loop. Armed for active response (containment) OR remote
  // upgrade — one queue, two capabilities, each checked per action. Resolves
  // the SIEM IP + gateway the containment guardrails need before the first poll;
  // an upgrade-only agent does not need that context and does not pay for it.
  // Armed with both switches off too: an uninstall is always permitted and has
  // to be able to arrive (actionsTick).
  if (config.enableActiveResponse) await resolveActiveResponseContext();
  setManagedInterval("actions", actionsTick, actionPollMs());

  // Service watchdog — on by default; see exsiem-watchdog.js.
  syncWatchdog();

  // Live query poll loop — only armed when explicitly enabled. READ-ONLY
  // allowlisted collectors only; no privileged context to resolve.
  if (config.enableLiveQuery) {
    setManagedInterval("livequery", liveQueryTick, queryPollIntervalMs());
  }

  // Signed self-upgrade check loop — only armed when explicitly enabled. Runs an
  // immediate check at startup so an outdated agent upgrades promptly.
  if (config.enableAutoUpgrade) {
    setManagedInterval("upgrade", upgradeCheckTick, upgradeCheckMs());
    upgradeCheckTick();
  }

  // Keep process alive
  process.on("exit", () => {
    clearManagedIntervals();
    clearInterval(flushInterval);
    clearInterval(heartbeatInterval);
    clearInterval(statusInterval);
  });
}

main().catch((err) => {
  console.error("[agent] Fatal startup error:", err.message);
  process.exit(1);
});
