/**
 * What the endpoint agent actually DOES, and what it SENDS BACK — the single
 * source of truth behind the Deploy Agent screen's capability matrix.
 *
 * The Agents page could tell an operator how to install an agent but never what
 * it would do once installed: no capability list, no per-OS matrix, and no
 * statement of what leaves the machine. That is the first question anyone asks
 * before putting an agent on a production host, and the second is "what does it
 * send to you". Both were unanswerable from the UI.
 *
 * Every entry here is backed by a real module in agent/ and, where it is
 * togglable, by the exact `AgentConfig` key the Configure dialog writes — so the
 * screen describes the shipped agent rather than an aspiration. A test
 * (tests/agent-capabilities.test.ts) cross-checks both, so a capability cannot
 * be advertised without the module that implements it.
 *
 * Pure data — safe to import from client, server, or tests.
 *
 * #StumpIndustriesLLC;)
 */

export type AgentOs = "windows" | "linux" | "debian" | "macos" | "docker";

/**
 * What the capability lookups accept. An INSTALLER variant name is not always
 * an agent OS: Windows ships two packages — the MSI ("windows") and the
 * PowerShell script ("windows-ps1") — which install the same agent on the same
 * operating system. Capabilities are a property of the HOST, never of the
 * packaging, so the lookups take either and normalise.
 *
 * They used to take AgentOs only, and an installer name that was not one fell
 * through `c.os.includes(os)` as simply false — reporting zero capabilities and
 * zero on by default, which reads as "this agent does nothing on Windows"
 * rather than as an unknown key. Accepting the variant here means no caller can
 * produce that.
 */
export type CapabilityOsInput = AgentOs | "windows-ps1" | "windows-exe" | "macos-pkg";

/** The agent OS an installer variant lands on. The one definition of that map. */
export function normalizeCapabilityOs(os: CapabilityOsInput): AgentOs {
  if (os === "windows-ps1" || os === "windows-exe") return "windows";
  return os === "macos-pkg" ? "macos" : os;
}

/** The families the matrix groups by, in display order. */
export const CAPABILITY_GROUPS = [
  "Detection",
  "Visibility",
  "Integrity",
  "Response",
  "Operations",
] as const;
export type CapabilityGroup = (typeof CAPABILITY_GROUPS)[number];

export interface AgentCapability {
  id: string;
  label: string;
  group: CapabilityGroup;
  /** One line: what it watches. */
  what: string;
  /** One line: what it sends back to ExSIEM. Never vague — this is the privacy answer. */
  sends: string;
  /** Operating systems where this actually runs. */
  os: AgentOs[];
  /** The agent/ module that implements it (existence is asserted by the test). */
  module: string;
  /** The AgentConfig key that turns it on/off, when it is togglable. */
  configKey?: string;
  /** True when it ships enabled unless the operator turns it off. */
  defaultOn: boolean;
}

// Every OS the installer builds for. Kept in step with AGENT_INSTALLER_OPTIONS.
const ALL: AgentOs[] = ["windows", "linux", "debian", "macos", "docker"];
const NIX: AgentOs[] = ["linux", "debian", "macos", "docker"];
const LINUXISH: AgentOs[] = ["linux", "debian", "docker"];

export const AGENT_CAPABILITIES: AgentCapability[] = [
  // ── Detection ────────────────────────────────────────────────────────────
  {
    id: "predetect", label: "On-device detection", group: "Detection",
    what: "Evaluates process, DNS, firewall and crypto-mining activity against detection rules on the host itself.",
    sends: "Only the alerts that fire, with the triggering event. Non-matching activity never leaves the machine.",
    os: ALL, module: "exsiem-predetect.js", defaultOn: true,
  },
  {
    id: "threatscan", label: "Threat scanning", group: "Detection",
    what: "Matches files and processes against threat-intelligence indicators pushed from the server.",
    sends: "Indicator matches only — the file hash and path, not file contents.",
    os: ALL, module: "exsiem-threatscan.js", defaultOn: true,
  },
  {
    id: "credguard", label: "Credential-theft detection", group: "Detection",
    what: "Watches for memory access against credential stores (MITRE T1003, OS Credential Dumping).",
    sends: "The accessing process, target, and access mask when a rule matches.",
    os: ALL, module: "exsiem-credguard.js", defaultOn: true,
  },
  {
    id: "rootcheck", label: "Rootkit & anomaly checks", group: "Detection",
    what: "Cross-view checks against native OS interfaces to surface hidden processes, ports and files.",
    sends: "Discrepancies found, with the check that found them.",
    os: NIX, module: "exsiem-rootcheck.js", configKey: "enableRootcheck", defaultOn: false,
  },
  {
    id: "cryptomine", label: "Crypto-mining detection", group: "Detection",
    what: "Flags mining pool connections and known miner process behaviour.",
    sends: "The process, its command line, and the destination it contacted.",
    os: ALL, module: "exsiem-cryptomine.js", defaultOn: true,
  },
  {
    id: "kernel", label: "Kernel telemetry (eBPF / ETW)", group: "Detection",
    what: "Kernel-level process, file and network events via an eBPF (Linux) or ETW (Windows) sidecar.",
    sends: "Kernel events matching the configured tracepoints. Off unless explicitly enabled.",
    os: ["windows", "linux", "debian"], module: "exsiem-ktelemetry.js",
    configKey: "enableKernelTelemetry", defaultOn: false,
  },

  // ── Visibility ───────────────────────────────────────────────────────────
  {
    id: "logs", label: "Log collection", group: "Visibility",
    what: "Tails the log files and OS event channels you list, with multi-line joining.",
    sends: "The log lines themselves, after the noise filter.",
    os: ALL, module: "exsiem-logpipe.js", configKey: "logSources", defaultOn: true,
  },
  {
    id: "winlog", label: "Windows event channels", group: "Visibility",
    what: "Tails whole Windows Event Log channels — System and Application at Warning and worse, PowerShell script blocks, Defender, Task Scheduler and WinRM — from a saved position that survives a restart.",
    sends: "Each event with its channel, id, provider, level and named fields.",
    os: ["windows"], module: "exsiem-winlog.js", configKey: "enableWinEventLog", defaultOn: true,
  },
  {
    id: "oslog", label: "System journal", group: "Visibility",
    what: "Reads the operating system's own log store — journald on Linux, the unified log on macOS — from a saved position, for hosts that keep no syslog files to tail.",
    sends: "Warning-and-worse entries, plus anything from sshd, sudo, systemd, cron and the firewall.",
    os: NIX, module: "exsiem-oslog.js", configKey: "enableOsLog", defaultOn: true,
  },
  {
    id: "syslog", label: "Syslog receiver", group: "Visibility",
    what: "Listens on a local syslog port so nearby appliances can relay through this host.",
    sends: "Relayed syslog messages, attributed to this agent.",
    os: NIX, module: "exsiem-agent.js", configKey: "enableSyslog", defaultOn: false,
  },
  {
    id: "proctree", label: "Process monitoring", group: "Visibility",
    what: "Process starts with full parent lineage, so an alert shows how a process was reached.",
    sends: "Process name, command line, user, and the ancestry chain.",
    os: ALL, module: "exsiem-proctree.js", configKey: "enableProcessMonitor", defaultOn: true,
  },
  {
    id: "netmon", label: "Network connections", group: "Visibility",
    what: "Outbound and listening sockets, mapped to the owning process.",
    sends: "Connection tuples and the process that owns them. No packet contents.",
    os: ALL, module: "exsiem-netmon.js", defaultOn: true,
  },
  {
    id: "dnsmon", label: "DNS monitoring", group: "Visibility",
    what: "DNS queries made by the host, for exfiltration and C2 detection.",
    sends: "Queried names and the asking process.",
    os: ALL, module: "exsiem-dnsmon.js", defaultOn: true,
  },
  {
    id: "fwmon", label: "Firewall activity", group: "Visibility",
    what: "Local firewall accepts and drops.",
    sends: "Rule verdicts with the connection they applied to.",
    os: ALL, module: "exsiem-fwmon.js", defaultOn: true,
  },
  {
    id: "usbmon", label: "Removable media", group: "Visibility",
    what: "USB storage attach/detach — initial access and exfiltration via removable media.",
    sends: "Device identity, mount point, and the user who attached it. Not file contents.",
    os: ["windows", "linux", "debian", "macos"], module: "exsiem-usbmon.js", defaultOn: true,
  },
  {
    id: "identity", label: "Logons & identity", group: "Visibility",
    what: "Interactive and remote logons, privilege changes, and account modifications.",
    sends: "Who, from where, and the outcome.",
    os: ALL, module: "exsiem-identity.js", defaultOn: true,
  },
  {
    id: "container", label: "Container runtime", group: "Visibility",
    what: "Docker runtime events — container start/stop, image pulls, exec into a running container.",
    sends: "Container and image identity plus the event. Not container filesystem contents.",
    os: LINUXISH, module: "exsiem-container.js", defaultOn: true,
  },
  {
    id: "inventory", label: "Asset inventory", group: "Visibility",
    what: "Installed packages, OS build, hardware and network interfaces.",
    sends: "A periodic inventory snapshot.",
    os: ALL, module: "exsiem-inventory.js", configKey: "enableInventory", defaultOn: false,
  },
  {
    id: "cloudmeta", label: "Cloud instance metadata", group: "Visibility",
    what: "Identifies the cloud account, region and instance this host runs in.",
    sends: "Instance identity so events can be grouped by account and region.",
    os: ALL, module: "exsiem-cloudmeta.js", defaultOn: true,
  },
  {
    id: "deps", label: "Software dependencies", group: "Visibility",
    what: "Application dependency manifests, for supply-chain and vulnerability work.",
    sends: "Package names and versions. Not source code.",
    os: ALL, module: "exsiem-deps.js", defaultOn: false,
  },

  // ── Integrity ────────────────────────────────────────────────────────────
  {
    id: "fim", label: "File integrity monitoring", group: "Integrity",
    what: "Watches the paths you list for create, modify and delete.",
    sends: "Path, change type, and a hash — never the file's contents.",
    os: ALL, module: "exsiem-agent.js", configKey: "enableFim", defaultOn: true,
  },
  {
    id: "fimrealtime", label: "Realtime file integrity", group: "Integrity",
    what: "Watches the files you protect and reacts when one changes, instead of waiting for the next scheduled walk.",
    sends: "The same change events as the walk, within about a second of the change.",
    os: ALL, module: "exsiem-fimwatch.js", configKey: "enableFimRealtime", defaultOn: true,
  },
  {
    id: "whodata", label: "FIM attribution (who-data)", group: "Integrity",
    what: "Answers \"who changed that file\" by joining FIM events to Linux auditd.",
    sends: "The user and process responsible for each file change.",
    os: LINUXISH, module: "exsiem-whodata.js", configKey: "enableWhodata", defaultOn: false,
  },
  {
    id: "regfim", label: "Registry integrity", group: "Integrity",
    what: "Monitors autorun, service and IFEO registry keys for persistence.",
    sends: "The key, the value that changed, and its new data.",
    os: ["windows"], module: "exsiem-regfim.js", configKey: "registryPaths", defaultOn: true,
  },
  {
    id: "persist", label: "Persistence monitoring", group: "Integrity",
    what: "Startup items, scheduled tasks, services and cron — the places attackers stay.",
    sends: "New or changed persistence entries.",
    os: ALL, module: "exsiem-persist.js", defaultOn: true,
  },
  {
    id: "kmod", label: "Kernel module loads", group: "Integrity",
    what: "Kernel module and driver loads.",
    sends: "Module name, path and signer where available.",
    os: ["windows", "linux", "debian"], module: "exsiem-kmod.js", defaultOn: true,
  },
  {
    id: "sca", label: "Configuration assessment", group: "Integrity",
    what: "Evaluates the host against CIS-style hardening policies.",
    sends: "Per-check pass/fail with the policy that was evaluated.",
    os: ALL, module: "exsiem-sca.js", configKey: "enableSca", defaultOn: false,
  },

  // ── Response ─────────────────────────────────────────────────────────────
  {
    id: "actions", label: "Active response", group: "Response",
    what: "Runs approved containment actions — isolate host, kill process, block IP — when you or a playbook trigger them.",
    sends: "The action taken and its result. Nothing runs without a server-issued instruction.",
    os: ALL, module: "exsiem-actions.js", configKey: "enableActiveResponse", defaultOn: false,
  },
  {
    id: "fileresponse", label: "File collection & quarantine", group: "Response",
    what: "Collects a file for analysis, moves one out of harm's way, or puts a quarantined file back.",
    sends: "The file itself (collection), or the hash and original path (quarantine).",
    // Rides the active-response capability: these read or move files on the
    // endpoint, which is exactly what that switch is for. The agent refuses
    // anything the machine needs to boot and anything belonging to the agent.
    os: ALL, module: "exsiem-files.js", configKey: "enableActiveResponse", defaultOn: false,
  },
  {
    id: "persistresponse", label: "Autorun removal & host restart", group: "Response",
    what: "Removes an autorun this agent itself reported — a cron line, a Run key, a scheduled task — and can restart the machine.",
    sends: "What was removed and where the previous state was backed up, or why it refused.",
    // The console names WHAT, never WHERE: the command carries the exact
    // identifier this agent minted for an autorun it saw, and the agent removes
    // only an entry it can still see with that identifier. Boot-critical
    // surfaces (Winlogon, Windows services) are refused outright — see
    // agent/exsiem-persist-remove.js.
    os: ALL, module: "exsiem-persist-remove.js", configKey: "enableActiveResponse", defaultOn: false,
  },
  {
    id: "livequery", label: "Live query", group: "Response",
    what: "Answers on-demand questions about processes, files and directories during an investigation.",
    sends: "Only the answer to the specific question asked, with the reason it was asked recorded.",
    os: ALL, module: "exsiem-livequery.js", configKey: "enableLiveQuery", defaultOn: false,
  },

  // ── Operations ───────────────────────────────────────────────────────────
  {
    id: "budget", label: "Resource budget", group: "Operations",
    what: "Paces the heavy scans against the CPU time they actually use, and stands a scan down when memory is already over budget.",
    sends: "Nothing of its own; it changes how hard the other capabilities work.",
    os: ALL, module: "exsiem-budget.js", configKey: "agentCpuPercent", defaultOn: true,
  },
  {
    id: "spool", label: "Durable spooling", group: "Operations",
    what: "Buffers events to disk when the server is unreachable, and replays them on reconnect.",
    sends: "Nothing extra — it is what stops events being lost during an outage.",
    os: ALL, module: "exsiem-spool.js", configKey: "queueMaxDiskMb", defaultOn: true,
  },
  {
    id: "mtls", label: "Mutual TLS", group: "Operations",
    what: "Authenticates the agent to the server with a client certificate.",
    sends: "Nothing — it secures the channel everything else uses.",
    os: ALL, module: "exsiem-mtls.js", defaultOn: false,
  },
  {
    id: "selfprotect", label: "Self-protection", group: "Operations",
    what: "Resists tampering with the agent's own process and files.",
    sends: "Tamper attempts.",
    os: ALL, module: "exsiem-selfprotect.js", defaultOn: true,
  },
  {
    id: "selfupdate", label: "Automatic upgrades", group: "Operations",
    what: "Pulls and verifies a new agent build when one is published.",
    sends: "Its current version, so the fleet view can show what is outdated.",
    os: ALL, module: "exsiem-selfupdate.js", configKey: "enableAutoUpgrade", defaultOn: false,
  },
  {
    id: "watchdog", label: "Service watchdog", group: "Operations",
    what: "Checks that the service or scheduled task which starts the agent still exists, and puts it back if it was removed.",
    sends: "A high-severity event when the service was removed, and whether it was restored.",
    // Tamper RESISTANCE, next to selfprotect's tamper EVIDENCE. It does not make
    // the agent unkillable — nothing running as an ordinary process on a box a
    // root attacker owns can be — but a removal that leaves the agent alive is
    // undone and reported instead of going unnoticed until the endpoint never
    // comes back.
    os: ALL, module: "exsiem-watchdog.js", configKey: "enableWatchdog", defaultOn: true,
  },
  {
    id: "remoteupgrade", label: "Update from the console", group: "Operations",
    what: "Accepts an operator-issued \"Update agent\" and upgrades itself to the version this server signs.",
    sends: "The outcome of the upgrade, and its version afterwards.",
    // Same module as the automatic path: an operator pressing Update runs the
    // same signed, sha256-verified, all-or-nothing swap. Only the trigger differs.
    os: ALL, module: "exsiem-selfupdate.js", configKey: "enableRemoteUpgrade", defaultOn: true,
  },
  {
    id: "otlp", label: "OpenTelemetry export", group: "Operations",
    what: "Speaks OTLP directly, so the agent can feed an OTel pipeline as well as ExSIEM.",
    sends: "The same events, in OTLP form, to any collector you point it at.",
    os: ALL, module: "exsiem-otlp.js", defaultOn: false,
  },
];

/** Capabilities available on a given OS, in group order then declaration order. */
export function capabilitiesForOs(osInput: CapabilityOsInput): AgentCapability[] {
  const os = normalizeCapabilityOs(osInput);
  const byGroup = new Map<CapabilityGroup, AgentCapability[]>();
  for (const g of CAPABILITY_GROUPS) byGroup.set(g, []);
  for (const c of AGENT_CAPABILITIES) {
    if (c.os.includes(os)) byGroup.get(c.group)!.push(c);
  }
  return CAPABILITY_GROUPS.flatMap((g) => byGroup.get(g)!);
}

/** Capabilities that exist somewhere but NOT on this OS — shown as unavailable. */
export function capabilitiesUnavailableOn(osInput: CapabilityOsInput): AgentCapability[] {
  const os = normalizeCapabilityOs(osInput);
  return AGENT_CAPABILITIES.filter((c) => !c.os.includes(os));
}

/** Count of what ships on by default for an OS — the headline number. */
export function defaultOnCountForOs(os: CapabilityOsInput): number {
  return capabilitiesForOs(os).filter((c) => c.defaultOn).length;
}
