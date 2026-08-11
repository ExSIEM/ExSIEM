// ─────────────────────────────────────────────────────────────────────────────
// Endpoint-Agent MITRE ATT&CK technique-coverage map (Wave 9b).
//
// The manager-rule coverage view (server/mitreCoverageRoutes.ts) answers "which
// techniques do my correlation rules / recent alerts cover?". THIS module answers
// a different, agent-centric question:
//
//     "Given the capabilities my endpoint agents actually report, plus the
//      tenant's enabled agent-detection rules, which ATT&CK techniques can the
//      endpoint fleet SURFACE a signal for?"
//
// HONEST FRAMING (important — read before trusting a green cell):
//   * A "covered" cell means the agent CAN surface telemetry/a finding for that
//     technique, NOT that a tuned, low-false-positive detection is deployed.
//     Several capabilities (process-exec, network-monitor, FIM, …) produce a
//     telemetry stream that a *rule* keys on; the capability lights the cell
//     because it is the enabling signal, but real detection quality depends on
//     the rules layered on top.
//   * Most agent capabilities are OFF BY DEFAULT (enableCredentialGuard,
//     enableProcessExec, enableNetworkMonitor, enableFim, …). A cell only lights
//     up when ≥1 ACTIVE agent actually reports the enabling capability — so this
//     map reflects the *deployed* posture, not the theoretical maximum.
//   * We only claim a technique when the module genuinely produces a signal for
//     it. Capabilities that are hardening / posture / response / operational
//     (SCA, inventory, dep-scan, active-response, live-query, …) are documented
//     but DO NOT contribute technique coverage — see NON_DETECTION_CAPABILITIES.
//
// The capability strings below are the exact ones the agent self-reports at
// register time (agent/exsiem-agent.js → config.reported.capabilities), read on
// the server from agent.config.reported.capabilities.
// ─────────────────────────────────────────────────────────────────────────────

import type { Express, Request, Response } from "express";
import { isAuthenticated } from "./auth";
import { enforceTenantIsolation, requestTenantId } from "./security";
import { CacheService } from "./cacheService";
import { createChildLogger } from "./logger";
import { storage } from "./storage";
import { MITRE_FRAMEWORK, type MitreTactic } from "./mitreCoverageRoutes";

const agentCovLog = createChildLogger("agent-attack-coverage");

// ─── Capability → technique map (curated, documented, honest) ────────────────
//
// Each entry maps a reported agent capability to the ATT&CK technique(s) the
// underlying module genuinely produces a signal for. `kind`:
//   'detection' — the module surfaces a signal an analyst/rule can detect on.
//   'response'  — acts on findings, does not itself detect (excluded from coverage).
//   'posture'   — hardening / inventory / vuln posture, not a technique detector.
//   'meta'      — rule engine / transport; coverage comes from the RULES, folded
//                 in separately, so these carry no static technique list.
//
// `techniques` are validated at test time to (a) be well-formed Txxxx[.yyy] ids
// and (b) exist in the shared MITRE_FRAMEWORK catalog. We deliberately map to
// technique ids PRESENT in that catalog: e.g. credential-guard fires on T1003.007
// (proc-filesystem) / T1003.008 (/etc/shadow) too, but those sub-techniques are
// not in the platform catalog, so we roll them up under the T1003 base (which
// IS covered) rather than inventing catalog entries.

export type CapabilityKind = "detection" | "response" | "posture" | "meta";

export interface CapabilityMapping {
  capability: string;
  kind: CapabilityKind;
  description: string;
  /** Technique ids this capability surfaces a signal for (detection kind only). */
  techniques: string[];
  /** Why these — kept honest; documents what the module actually does. */
  rationale: string;
}

export const CAPABILITY_MAP: CapabilityMapping[] = [
  {
    capability: "credential-guard",
    kind: "detection",
    description: "Credential-theft / memory-access detection (exsiem-credguard.js)",
    // Fires on LSASS/SAM access, /etc/shadow reads, ptrace/proc-mem, keychain dumps.
    // Real sub-techniques: T1003.001/.002/.007/.008 + macOS keychain (T1555). The
    // .007/.008 subs aren't in the catalog, so covered at the T1003 base.
    techniques: ["T1003", "T1003.001", "T1003.002", "T1555"],
    rationale:
      "Sysmon-10/4656 LSASS access, reg-save SAM, comsvcs MiniDump, mimikatz/procdump cmdlines (T1003.001/.002); Linux auditd ptrace/process_vm_readv + /etc/shadow reads (roll up to T1003); macOS security dump-keychain (T1555). High-signal, precise sub-technique per finding.",
  },
  {
    capability: "persistence",
    kind: "detection",
    description: "Persistence / autoruns change monitoring (exsiem-persist.js)",
    // Baselines the OS autostart surfaces and reports added/changed/removed
    // autoruns per platform. Real sub-techniques per surface: cron (T1053.003) /
    // scheduled task (T1053.005) / systemd timer (T1053.006); systemd service
    // (T1543.002) / Windows service (T1543.003) / LaunchAgent-Daemon (T1543.001);
    // Run keys + Startup folder (T1547.001) / login items (T1547.015); shell
    // profiles (T1546.004) / Winlogon-IFEO (T1546.012); rc.local (T1037.004).
    // Only the sub-techniques present in the platform catalog are listed
    // explicitly; the rest (T1053.003, the T1543/.001/.002/.003 subs, T1547.015,
    // the T1546.* subs, T1037.004) roll up to their covered base — same honesty
    // convention as credential-guard's T1003.007/.008.
    techniques: [
      "T1053", "T1053.005", "T1053.006",
      "T1543",
      "T1547", "T1547.001",
      "T1546", "T1037",
    ],
    rationale:
      "Change-detection over the autostart surfaces: cron/scheduled-task/systemd-timer jobs (T1053/.005/.006), systemd/Windows/launchd services & agents (T1543), Run-key/Startup-folder & login-item autostart (T1547/.001), shell-profile & Winlogon/IFEO event-triggered execution (T1546), and rc/init boot scripts (T1037). Reports NEW/CHANGED/REMOVED autoruns against a baseline; sub-techniques absent from the platform catalog roll up to their covered base.",
  },
  {
    capability: "identity",
    kind: "detection",
    description: "Identity / local-account & logon-activity monitoring (exsiem-identity.js)",
    // Baselines the identity surfaces and reports added/changed/removed accounts,
    // privilege changes and logon events per platform. Real (sub-)techniques per
    // surface: new local account (T1136.001); UID→0 / nologin→shell escalation
    // (T1078.003); privileged-group membership + SSH authorized_keys + Windows
    // group/password changes (T1098; the SSH-keys sub T1098.004 isn't in the
    // platform catalog, so it rolls up to the T1098 base); sudoers NOPASSWD grants
    // (T1548.003); Windows 4672 admin logon (T1078). Only catalog-present ids are
    // listed explicitly; the rest roll up to their covered base — same honesty
    // convention as credential-guard's T1003.007/.008.
    techniques: [
      "T1136", "T1136.001",
      "T1098",
      "T1078", "T1078.003",
      "T1548", "T1548.003",
    ],
    rationale:
      "Change-detection over the account/identity surfaces: new/removed local accounts (T1136/.001), UID→0 and dormant-account-enabled privilege escalation (T1078.003), privileged-group membership + SSH authorized_keys + Windows group/password changes (T1098; SSH-keys sub rolls up), and sudoers NOPASSWD grants (T1548/.003); Windows Security-log 4720/4722/4724/4728/4732 account changes + 4672 admin logon (T1078). Reports NEW/CHANGED/REMOVED against a baseline; sub-techniques absent from the platform catalog roll up to their covered base.",
  },
  {
    capability: "usb-monitor",
    kind: "detection",
    description: "Removable-media / USB storage device monitoring (exsiem-usbmon.js)",
    // Baselines the removable-storage surfaces (Linux /sys/block removable
    // devices + /proc/mounts; Windows removable logical disks via Get-CimInstance;
    // macOS /Volumes + diskutil) and reports ATTACHED/REMOVED devices. Real
    // techniques this surfaces: attaching a removable-storage device is the
    // Replication Through Removable Media vector (T1091) and a Hardware Addition
    // (T1200); the mounted medium then enables Data from Removable Media (T1025)
    // and exfiltration over the physical/USB medium (T1052; the USB sub T1052.001
    // isn't in the platform catalog, so it rolls up to the T1052 base — same
    // honesty convention as identity's T1098.004 rollup).
    techniques: ["T1091", "T1200", "T1025", "T1052"],
    rationale:
      "Baseline+diff over the removable-storage surfaces: a newly-attached USB thumb drive / external disk is Replication Through Removable Media (T1091) and a Hardware Addition (T1200); once mounted it enables Data from Removable Media (T1025) and Exfiltration Over Physical Medium / USB (T1052; the USB sub T1052.001 is absent from the platform catalog and rolls up to its covered T1052 base). Reports ATTACHED (warning) / REMOVED (info) devices per platform against a FIM-style baseline — an insider-threat / DLP / malware-via-USB dimension no other capability covers.",
  },
  {
    capability: "firewall-monitor",
    kind: "detection",
    description: "Host-firewall change monitoring (exsiem-fwmon.js)",
    // Snapshots the host firewall posture (Linux ufw / iptables / firewalld;
    // Windows netsh advfirewall per-profile state + inbound rules; macOS
    // socketfilterfw + pfctl) and reports against a FIM-style baseline: the
    // firewall DISABLED / RE-ENABLED per profile/backend, and inbound ALLOW rules
    // ADDED / REMOVED. Disabling the host firewall or modifying its ruleset is
    // Impair Defenses: Disable or Modify System Firewall (T1562.004, a sub of the
    // T1562 base) — both ids exist in the platform catalog so both are claimed.
    techniques: ["T1562", "T1562.004"],
    rationale:
      "Baseline+diff over the host firewall posture: turning the firewall OFF (error) or opening an inbound ALLOW rule (warning) is a classic defense-evasion / backdoor-exposure move — Impair Defenses: Disable or Modify System Firewall (T1562.004, folded up into the T1562 base). Backends: Linux ufw (Status: active/inactive + ALLOW rules) / iptables (INPUT policy + ACCEPT --dport rules) / firewalld; Windows netsh advfirewall (per-profile State ON/OFF + inbound allow rules); macOS socketfilterfw + pfctl (best-effort). Reports DISABLED/RE-ENABLED and rule ADDED/REMOVED against a baseline — the firewall-posture dimension no other capability covers.",
  },
  {
    capability: "kernel-monitor",
    kind: "detection",
    description: "Loaded kernel-module / driver-load monitoring (exsiem-kmod.js)",
    // Enumerates the loaded ring-0 module surface (Linux /proc/modules +
    // /sys/module/<name>/taint; Windows driverquery kernel-type drivers; macOS
    // kextstat) and reports against a FIM-style baseline: a module/driver newly
    // LOADED (escalated to error when unsigned / out-of-tree / tainted — the
    // rootkit / BYOVD shape) or UNLOADED. Loading a kernel module/driver is Boot
    // or Logon Autostart Execution: Kernel Modules and Extensions (T1547.006 —
    // absent from the platform catalog, so it rolls up to the covered T1547 base,
    // same honesty convention as persistence's autoruns subs); an unsigned /
    // tainted load is the Rootkit (T1014) / BYOVD Exploitation for Privilege
    // Escalation (T1068) shape — both ids ARE in the catalog so both are claimed.
    techniques: ["T1547", "T1014", "T1068"],
    rationale:
      "Baseline+diff over the loaded kernel-module / driver surface: a newly-loaded ring-0 module is Boot or Logon Autostart Execution: Kernel Modules and Extensions (T1547.006, folded up into the covered T1547 base), and when it is unsigned / out-of-tree / tainted it is the Rootkit (T1014) / BYOVD Exploitation for Privilege Escalation (T1068) shape and is escalated to an error. Sources: Linux /proc/modules (+ /sys/module/<name>/taint for the E/O/P unsigned/out-of-tree flags); Windows driverquery /v /fo csv (kernel-type drivers); macOS kextstat (best-effort). Reports LOADED (warning/error) / UNLOADED (info) against a baseline — the kernel-module / rootkit / BYOVD dimension the /proc-based rootcheck explicitly does not cover.",
  },
  {
    capability: "dns-monitor",
    kind: "detection",
    description: "DNS-activity monitoring — DGA / tunneling / exfil / C2 (exsiem-dnsmon.js)",
    // Observes the domains the host resolves (Windows ipconfig /displaydns; Linux a
    // configurable dnsmasq-style query log; macOS dscacheutil) and emits ONLY the
    // new domains a pure heuristic flags. A random/high-entropy SLD is a Domain
    // Generation Algorithm (T1568.002 — absent from the platform catalog, so it
    // rolls up to the covered T1568 base, the same honesty convention kernel-monitor
    // uses for T1547.006); long/base32/hex labels or a high distinct-subdomain
    // cardinality under one parent is Exfiltration Over Unencrypted Non-C2 Protocol
    // (T1048.003); a blocklist hit / DNS command channel is Application Layer
    // Protocol: DNS (T1071.004, plus the T1071 base) — all three ARE in the catalog
    // so they are claimed directly.
    techniques: ["T1568", "T1048.003", "T1071.004", "T1071"],
    rationale:
      "Observe+flag over the host's resolved domains: a high-entropy / random SLD is a Domain Generation Algorithm rendezvous (T1568.002, folded up into the covered T1568 base); long / base32 / hex labels, an over-long qname, or a high count of distinct subdomains under one registrable parent is DNS tunneling / Exfiltration Over Unencrypted Non-C2 Protocol (T1048.003); an exact/suffix hit on the merged blocklist is a known DNS command-and-control channel — Application Layer Protocol: DNS (T1071.004 / T1071 base). Sources: Windows ipconfig /displaydns (universal); Linux a configurable dnsmasq-style query log (honest no-op until an admin points dnsQueryLogPath at one); macOS dscacheutil (best-effort). Emits ONLY suspicious NEW domains against a baseline seen-set (benign lookups never emit) — the DNS-layer DGA / tunneling / exfil / C2 dimension no other capability covers.",
  },
  {
    capability: "cryptominer-monitor",
    kind: "detection",
    description: "Cryptomining / resource-hijacking detection (exsiem-cryptomine.js)",
    // Enumerates the host's processes with their %CPU (Linux /proc/<pid> stat+cmdline
    // %CPU delta; Windows Win32_PerfFormattedData_PerfProc_Process; macOS ps pcpu)
    // and emits ONLY on a real signal, KEEPING FALSE POSITIVES LOW: a curated miner
    // signature match (xmrig / cpuminer / a stratum+tcp:// pool URL / a
    // --donate-level flag, …) fires regardless of CPU, and a process sustained above
    // the CPU threshold for N consecutive polls FROM a suspicious exe path (/tmp,
    // /dev/shm, /var/tmp, a hidden dir, or a `(deleted)` inode — the fileless/dropped
    // miner shape) fires as well. Sustained high CPU on a BENIGN path never emits, so
    // a busy compiler/db/encoder is not flagged. This is Resource Hijacking (T1496 —
    // in the catalog, claimed directly).
    techniques: ["T1496"],
    rationale:
      "Detects cryptojacking / resource hijacking (T1496) with a deliberately low false-positive design: a curated miner-behavior signature (process name or cmdline — xmrig/cpuminer/minerd/…, a stratum+tcp:// pool URL, a --donate-level / --nicehash / --cpu-priority flag) is a confident, CPU-independent hit, merged with an admin-supplied minerSignatures list; a process holding >= the CPU threshold for >= sustainedSamples consecutive polls AND running from a suspicious exe path (/tmp, /dev/shm, /var/tmp, a hidden directory, or a `(deleted)` inode) is the fileless / dropped-miner shape. A busy-but-legitimate process at high CPU on a normal path never raises an alert. Sources: Linux /proc/<pid> stat+cmdline with a per-interval %CPU delta (CLK_TCK assumed 100); Windows Win32_PerfFormattedData_PerfProc_Process (Name-only signature match); macOS ps pcpu. Read-only, poll-driven, OFF BY DEFAULT — the endpoint producer for the platform's cryptominer hunts.",
  },
  {
    capability: "kernel-telemetry",
    kind: "detection",
    description: "Kernel-level real-time telemetry via an optional native sidecar (exsiem-ktelemetry.js)",
    // Wave K-0: the agent-side supervisor + normalizer that consumes an OPTIONAL
    // native kernel-telemetry SIDECAR (Go CO-RE eBPF on Linux, .NET-AOT ETW on
    // Windows — a documented FUTURE phase) streaming NDJSON kernel events. It is
    // the event-driven, between-poll-gap-free source behind the SAME detections:
    // real-time exec (T1059) incl. sub-interval processes that /proc-poll misses
    // and injection via anomalous parentage (T1055); outbound connect (T1071);
    // ptrace / process_vm_readv credential access (T1003); kernel module load
    // (T1547.006 — absent from the platform catalog, so it rolls up to the covered
    // T1547 base, same honesty convention as kernel-monitor); setuid / credential
    // change (T1548); and suspicious mount / container escape (T1611). This cell
    // ONLY lights up when a sidecar is actually deployed AND the capability is
    // reported — with no sidecar the module is a silent no-op and reports nothing.
    techniques: ["T1059", "T1055", "T1071", "T1003", "T1547", "T1548", "T1611"],
    rationale:
      "Consumes an optional native kernel-telemetry sidecar (eBPF on Linux / ETW on Windows) that streams normalized NDJSON kernel events into the agent's existing enqueue() + pre-detection path — the event-driven, real-time source that closes the between-poll gap the userland modules have. Surfaces: every process exec incl. sub-interval ones (T1059) and injection via anomalous parentage (T1055); outbound/inbound connect with PID (T1071); ptrace / process_vm_readv credential access, the LSASS-equivalent (T1003); kernel module / driver load (T1547.006, folded up into the covered T1547 base); setuid / credential change (T1548); and container-escape mounts (T1611). STREAM-driven (the sidecar self-drives, like auditd), zero-dependency Node core, OFF BY DEFAULT — lights up ONLY when a verified sidecar binary is deployed; a clean no-op otherwise. The compiled sidecars are a future phase; this is the consumer half.",
  },
  {
    capability: "process-exec",
    kind: "detection",
    description: "Process-execution telemetry + parent→child lineage (exsiem-proctree.js)",
    // The module is the EXECUTION EVENT STREAM lineage rules key on. It doesn't
    // detect on its own — it surfaces the exec+lineage signal (parentName ==
    // winword.exe AND cmd contains powershell, etc.). Honest: it enables these.
    techniques: ["T1059", "T1055", "T1055.001", "T1053", "T1543", "T1036"],
    rationale:
      "Surfaces the process exec + ppid-lineage stream lineage rules match on: interpreter spawns (T1059), injection via anomalous parentage (T1055/.001), scheduled-task/service-spawned processes (T1053/T1543), and mismatched name/path masquerading (T1036). Telemetry-enabling, not a standalone detection.",
  },
  {
    capability: "network-monitor",
    kind: "detection",
    description: "Host connection monitor + C2 beaconing detection (exsiem-netmon.js)",
    // Enumerates the host's OWN live connections (no packet capture). Strong
    // signals: new external connection + beaconing regularity → C2. It watches
    // outbound, so app-layer C2 (T1071) and beacon-to-unusual-port (T1571) are
    // defensible; it does NOT scan or measure exfil volume, so we do NOT claim
    // T1046 (discovery) or T1041 (exfil-over-C2) — that would be aspirational.
    techniques: ["T1071", "T1071.001", "T1571"],
    rationale:
      "First-seen external connections + beaconing-interval regularity to a remote endpoint indicate application-layer C2 (T1071/.001); beacons to an unusual remote port map to non-standard port (T1571). Excludes discovery/exfil — the module measures neither.",
  },
  {
    capability: "file-integrity",
    kind: "detection",
    description: "File Integrity Monitoring — add/modify/delete of watched paths (FIM)",
    // FIM on the persistence-classic paths surfaces autostart drops, unit files,
    // init-script tampering, and deletions. Honest to the file paths watched.
    techniques: ["T1547", "T1547.001", "T1543", "T1037", "T1565", "T1070.004"],
    rationale:
      "Watched-path add/modify/delete surfaces startup-folder/autostart drops (T1547/.001), systemd/launchd unit changes (T1543), boot/logon init-script tampering (T1037), stored-data manipulation (T1565), and file deletion (T1070.004).",
  },
  {
    capability: "fim-whodata",
    kind: "detection",
    description: "FIM who-data attribution via Linux auditd (exsiem-whodata.js)",
    // Adds WHO/why to FIM events; technique-wise it strengthens the same FIM
    // persistence signals (attribution), so it maps to a subset of the FIM set.
    techniques: ["T1547", "T1543", "T1546"],
    rationale:
      "auditd attribution for FIM changes — answers who modified an autostart/service/event-trigger path (T1547/T1543/T1546). Enhances FIM coverage with the responsible process/user rather than adding new techniques.",
  },
  {
    capability: "registry-fim",
    kind: "detection",
    description: "Windows registry integrity monitoring (exsiem-regfim.js)",
    // Watches Run/RunOnce, Services, IFEO, Winlogon — the persistence classics.
    techniques: ["T1547", "T1547.001", "T1547.004", "T1543", "T1546", "T1112"],
    rationale:
      "Diffs Run/RunOnce (T1547.001), Services (T1543), Image File Execution Options + Winlogon Helper (T1546/T1547.004); every value diff is itself a registry modification (T1112).",
  },
  {
    capability: "rootcheck",
    kind: "detection",
    description: "Rootkit & anomaly cross-view checks (exsiem-rootcheck.js)",
    // hidden-process/hidden-port cross-view = rootkit + hidden artifacts;
    // new-suid = setuid/setgid escalation. world-writable/unowned are hygiene.
    techniques: ["T1014", "T1564", "T1548.001"],
    rationale:
      "/proc-vs-ps and /proc/net-vs-ss cross-view catches kernel/userland hiding (T1014 rootkit, T1564 hide artifacts); new SUID/SGID binaries in tmp/home map to setuid/setgid (T1548.001). Hygiene checks (world-writable/unowned) excluded — not a technique.",
  },
  {
    capability: "threat-scan",
    kind: "detection",
    description: "On-endpoint hash + YARA-subset scan of FIM-flagged files (exsiem-threatscan.js)",
    techniques: ["T1027", "T1105", "T1204"],
    rationale:
      "YARA-subset content match flags packed/obfuscated malware (T1027); known-bad hash hit on a newly written file indicates an ingressed tool (T1105); a malicious file staged for a user to run maps to user execution (T1204).",
  },
  {
    capability: "container-monitor",
    kind: "detection",
    description: "Container / Docker runtime monitor (exsiem-container.js)",
    // Risky-config posture (privileged, docker.sock mount, host-net/pid) = escape
    // vector; a new/unexpected container appearing = deploy container.
    techniques: ["T1610", "T1611"],
    rationale:
      "New running container surfaces deploy-container (T1610); --privileged / docker.sock-mounted / host-namespace posture is the classic escape-to-host vector (T1611). Container discovery (T1613) excluded — the agent enumerates for defense, it does not observe an attacker's discovery.",
  },

  // ── Non-detection capabilities — documented, but contribute NO technique
  //    coverage. Represented honestly so the UI can show them without inflating
  //    the coverage number. ────────────────────────────────────────────────────
  {
    capability: "active-response",
    kind: "response",
    description: "Automated response actions (exsiem-actions.js)",
    techniques: [],
    rationale: "Acts on findings (block/kill/quarantine). Response, not detection — never counted toward coverage.",
  },
  {
    capability: "compliance-sca",
    kind: "posture",
    description: "Security Configuration Assessment (exsiem-sca.js)",
    techniques: [],
    rationale: "Hardening/benchmark pass-fail (D3FEND-style). Reduces attack surface but does not detect a specific technique — excluded from technique coverage.",
  },
  {
    capability: "asset-inventory",
    kind: "posture",
    description: "OS package / asset inventory (exsiem-inventory.js)",
    techniques: [],
    rationale: "Posture/asset context, not a technique detector.",
  },
  {
    capability: "dep-scan",
    kind: "posture",
    description: "Application dependency (SCA) collection for CVE correlation (exsiem-deps.js)",
    techniques: [],
    rationale: "Vulnerability posture (OSV.dev CVE correlation). Not a runtime technique detector.",
  },
  {
    capability: "local-detection",
    kind: "meta",
    description: "On-endpoint detection rule engine",
    techniques: [],
    rationale: "Rule engine — technique coverage comes from the enabled agent-detection RULES, folded in separately, not from the capability itself.",
  },
  {
    capability: "log-pipeline",
    kind: "meta",
    description: "Pre-detection log pipeline (exsiem-logpipe.js / exsiem-predetect.js)",
    techniques: [],
    rationale: "Transport + pre-detection matcher. Coverage is contributed by the rules that run on the pipeline, folded in separately.",
  },
];

// Capabilities that are purely operational (no detection, no posture value to
// show on the ATT&CK map). Documented so the map is exhaustive about what a
// capability means, without cluttering coverage.
export const OPERATIONAL_CAPABILITIES = new Set<string>([
  "syslog-forward",
  "custom-logs",
  "auto-upgrade",
  "self-protection",
  "mtls",
  "cloud-metadata",
  "live-query",
]);

// Fast lookup: capability → detection technique ids (detection kind only).
const CAPABILITY_TECHNIQUES: Map<string, string[]> = new Map(
  CAPABILITY_MAP.filter((c) => c.kind === "detection").map((c) => [c.capability, c.techniques]),
);

// ─── Types ───────────────────────────────────────────────────────────────────

export interface CoverageAgentInput {
  status: string;
  capabilities: string[];
}

export interface CoverageRuleInput {
  id: string;
  mitre: string | null | undefined;
  enabled: boolean;
}

export interface TechniqueCoverage {
  techniqueId: string;
  name: string;
  tactic: string;
  covered: boolean;
  source: string[]; // e.g. ["capability:credential-guard", "rule:<id>"]
  agentCount: number;
}

export interface TacticCoverage {
  id: string;
  name: string;
  covered: number;
  total: number;
  percent: number;
}

export interface GapEntry {
  id: string;
  name: string;
  tacticId: string;
  tacticName: string;
  recommendation: string;
}

export interface AgentCoveragePayload {
  tactics: { id: string; name: string; techniques: TechniqueCoverage[] }[];
  summary: {
    totalTechniques: number;
    coveredTechniques: number;
    coveragePercent: number;
    activeAgents: number;
    capabilitiesInFleet: string[];
    tacticRollup: TacticCoverage[];
  };
  gaps: GapEntry[];
  capabilityMap: CapabilityMapping[];
}

// ─── Helpers ─────────────────────────────────────────────────────────────────

/** Base technique id: "T1003.001" → "T1003"; "T1003" → "T1003". */
function baseId(id: string): string {
  const m = id.trim().toUpperCase().match(/^(T\d{4})/);
  return m ? m[1] : id.trim().toUpperCase();
}

/** Normalise a rule's mitre value to a canonical Txxxx[.yyy] id, or null. */
function normaliseMitre(raw: string | null | undefined): string | null {
  if (!raw || typeof raw !== "string") return null;
  const m = raw.trim().toUpperCase().match(/^(T\d{4}(?:\.\d{3})?)/);
  return m ? m[1] : null;
}

/** Read the capabilities an agent self-reported (config.reported.capabilities). */
export function agentReportedCapabilities(agent: any): string[] {
  const caps = agent?.config?.reported?.capabilities;
  return Array.isArray(caps) ? caps.filter((c: unknown) => typeof c === "string") : [];
}

// ─── Coverage computation (pure — unit-testable without storage/db) ──────────

export function computeAgentAttackCoverage(
  agents: CoverageAgentInput[],
  rules: CoverageRuleInput[],
): AgentCoveragePayload {
  const activeAgents = agents.filter((a) => a.status === "active");

  // techId (exact AND base) → set of capabilities that can surface it.
  const techToCaps = new Map<string, Set<string>>();
  const addTechCap = (techId: string, cap: string) => {
    for (const key of new Set([techId, baseId(techId)])) {
      let s = techToCaps.get(key);
      if (!s) techToCaps.set(key, (s = new Set()));
      s.add(cap);
    }
  };
  for (const [cap, techniques] of CAPABILITY_TECHNIQUES) {
    for (const t of techniques) addTechCap(t, cap);
  }

  // Which detection capabilities does at least one ACTIVE agent report, and
  // how many active agents report each.
  const activeCapCount = new Map<string, number>();
  for (const a of activeAgents) {
    for (const cap of new Set(a.capabilities)) {
      if (CAPABILITY_TECHNIQUES.has(cap)) {
        activeCapCount.set(cap, (activeCapCount.get(cap) ?? 0) + 1);
      }
    }
  }
  const capabilitiesInFleet = Array.from(activeCapCount.keys()).sort();

  // techId (exact AND base) → set of rule sources (rule:<id>) via enabled rules.
  const techToRules = new Map<string, Set<string>>();
  for (const r of rules) {
    if (r.enabled === false) continue;
    const id = normaliseMitre(r.mitre);
    if (!id) continue;
    for (const key of new Set([id, baseId(id)])) {
      let s = techToRules.get(key);
      if (!s) techToRules.set(key, (s = new Set()));
      s.add(`rule:${r.id}`);
    }
  }

  // Build per-tactic technique coverage cells (mirrors the manager-rule view,
  // counting each (tactic, technique) cell — a technique in two tactics counts
  // in both, keeping the heatmap totals consistent with mitreCoverageRoutes).
  let totalTechniques = 0;
  let coveredTechniques = 0;
  // Dedupe the SUMMARY counters by technique id. Many techniques appear under
  // several tactics in MITRE_FRAMEWORK (T1078 ×4, etc.), so counting per cell
  // inflated coveragePercent and made it disagree with the manager view
  // (mitreCoverageRoutes), which already dedupes via seenTechniques. A
  // technique's covered status is keyed on tech.id (not tactic), so first-seen
  // is authoritative. The per-tactic rollup/heatmap stays per-cell.
  const seenTechniques = new Set<string>();
  const tacticRollup: TacticCoverage[] = [];
  const gaps: GapEntry[] = [];

  const tactics = (MITRE_FRAMEWORK as MitreTactic[]).map((tactic) => {
    let tacCovered = 0;
    const techniques: TechniqueCoverage[] = tactic.techniques.map((tech) => {
      const enablingCaps = techToCaps.get(tech.id) ?? new Set<string>();
      // capabilities that CAN cover this AND are present on ≥1 active agent
      const presentCaps = Array.from(enablingCaps).filter((c) => (activeCapCount.get(c) ?? 0) > 0);
      // distinct active agents that report any enabling capability
      let agentCount = 0;
      if (enablingCaps.size > 0) {
        agentCount = activeAgents.filter((a) => a.capabilities.some((c) => enablingCaps.has(c))).length;
      }
      const ruleSources = techToRules.get(tech.id) ?? new Set<string>();
      const source = [
        ...presentCaps.map((c) => `capability:${c}`).sort(),
        ...Array.from(ruleSources).sort(),
      ];
      const covered = source.length > 0;

      if (!seenTechniques.has(tech.id)) {
        seenTechniques.add(tech.id);
        totalTechniques++;
        if (covered) coveredTechniques++;
      }
      if (covered) {
        tacCovered++;
      } else {
        // Recommendation: if a capability COULD cover it (but no active agent
        // reports it) suggest enabling it; else suggest a rule.
        const enablers = Array.from(enablingCaps).sort();
        const recommendation =
          enablers.length > 0
            ? `Enable capability: ${enablers.join(" or ")} on an agent`
            : `Add an agent detection rule tagged ${tech.id}`;
        gaps.push({
          id: tech.id,
          name: tech.name,
          tacticId: tactic.id,
          tacticName: tactic.name,
          recommendation,
        });
      }

      return { techniqueId: tech.id, name: tech.name, tactic: tactic.name, covered, source, agentCount };
    });

    const total = tactic.techniques.length;
    tacticRollup.push({
      id: tactic.id,
      name: tactic.name,
      covered: tacCovered,
      total,
      percent: total > 0 ? Math.round((tacCovered / total) * 100) : 0,
    });
    return { id: tactic.id, name: tactic.name, techniques };
  });

  const coveragePercent = totalTechniques > 0 ? Math.round((coveredTechniques / totalTechniques) * 100) : 0;

  return {
    tactics,
    summary: {
      totalTechniques,
      coveredTechniques,
      coveragePercent,
      activeAgents: activeAgents.length,
      capabilitiesInFleet,
      tacticRollup,
    },
    gaps,
    capabilityMap: CAPABILITY_MAP,
  };
}

// ─── Route registration ──────────────────────────────────────────────────────

export function registerAgentAttackCoverageRoutes(app: Express): void {
  // GET /api/agents/attack-coverage — tenant-scoped endpoint-agent ATT&CK map.
  app.get(
    "/api/agents/attack-coverage",
    isAuthenticated,
    enforceTenantIsolation,
    async (req: Request, res: Response) => {
      try {
        const tenantId = requestTenantId(req);
        if (!tenantId) return res.status(400).json({ error: "Tenant context required" });

        const cache = CacheService.getInstance();
        const cacheKey = `agent-attack-coverage:${tenantId}`;
        const cached = cache.get<object>("query", cacheKey);
        if (cached) {
          res.set("Cache-Control", "private, max-age=120, stale-while-revalidate=300");
          return res.json(cached);
        }

        const [agents, rules] = await Promise.all([
          storage.getAgents(tenantId),
          storage.getAgentDetectionRules(tenantId, true),
        ]);

        const agentInputs: CoverageAgentInput[] = agents.map((a: any) => ({
          status: a.status,
          capabilities: agentReportedCapabilities(a),
        }));
        const ruleInputs: CoverageRuleInput[] = rules.map((r: any) => ({
          id: r.id,
          mitre: r.mitre,
          enabled: r.enabled !== false,
        }));

        const payload = computeAgentAttackCoverage(agentInputs, ruleInputs);
        cache.set("query", cacheKey, payload);
        res.set("Cache-Control", "private, max-age=120, stale-while-revalidate=300");
        res.json(payload);
      } catch (err: any) {
        agentCovLog.error(`Route error: ${err?.message ?? String(err)}`, { stack: err?.stack });
        res.status(500).json({ message: "Internal server error" });
      }
    },
  );
}
