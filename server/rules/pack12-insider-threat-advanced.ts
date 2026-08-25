/**
 * ExSIEM Out-of-Box Rules — pack 12 of 14.
 *
 * MECHANICALLY SPLIT from server/outOfBoxRules.ts: every entry below is
 * byte-verbatim from the original OUT_OF_BOX_RULES array. Order is
 * load-bearing — resolveRuleLibrary merges duplicate names by FIRST-SEEN
 * order across the concatenated packs — so do not reorder entries or packs.
 * The packs are concatenated, in numeric order, in server/outOfBoxRules.ts.
 */
import type { SeedRule } from "./types";

export const RULES_PACK12: SeedRule[] = [
  // ── Insider Threat Advanced ───────────────────────────────────────────────────
  {
    name: "Departing Employee Data Staging",
    description: "Detects data staging behavior from employees who have submitted resignation or are on notice period.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(departing.*employee.*data.*copy|resignation.*user.*bulk.*download|offboarding.*employee.*data.*stage|notice.*period.*user.*data.*collect|terminating.*employee.*file.*copy.*anomaly|ex-employee.*data.*exfil)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 60,
    outputSeverity: "high",
    outputCategory: "Insider Threat",
    alertTitle: "Departing Employee Data Staging Detected",
    mitreTactics: ["TA0009"],
    mitreTechniqueIds: ["T1074"],
  },
  {
    name: "Privileged User Accessing HR Systems for Targeting",
    description: "Detects IT administrators or privileged users accessing HR systems for employee data beyond their job function.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(IT.*admin.*HR.*system.*access|sysadmin.*employee.*record.*access|privileged.*user.*HR.*database|admin.*payroll.*system.*unauthori[sz]ed.*access|IT.*personnel.*HR.*data.*anomaly|admin.*access.*HR.*beyond.*role)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Insider Threat",
    alertTitle: "Privileged User Accessing HR System Anomaly",
    mitreTactics: ["TA0009"],
    mitreTechniqueIds: ["T1213"],
  },
  {
    name: "Employee Transferring Files to Personal Accounts",
    description: "Detects employees uploading corporate data to personal cloud accounts or email addresses.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(corporate.*file.*personal.*email|work.*data.*gmail.*personal|corporate.*upload.*personal.*dropbox|work.*file.*icloud.*personal|sensitive.*data.*personal.*cloud.*upload|corporate.*data.*personal.*account.*transfer)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 15,
    outputSeverity: "high",
    outputCategory: "Insider Threat",
    alertTitle: "Corporate Files Transferred to Personal Account",
    mitreTactics: ["TA0010"],
    mitreTechniqueIds: ["T1567.002"],
  },
  {
    name: "Abnormal Working Hours Pattern",
    description: "Detects significant deviation from an employee's normal working hours pattern suggesting account compromise or insider threat.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(working.*hours.*anomaly.*user|user.*access.*outside.*normal.*hours|employee.*activity.*unusual.*time|access.*pattern.*time.*anomaly|UEBA.*working.*hours.*deviation|user.*behavior.*time.*anomaly)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 60,
    outputSeverity: "medium",
    outputCategory: "Insider Threat",
    alertTitle: "Abnormal Working Hours Access Pattern",
    mitreTactics: ["TA0009"],
    mitreTechniqueIds: ["T1078"],
  },

  // ── Nation-State Advanced Persistent Threat ───────────────────────────────────
  // "Midnight Blizzard Russia-Nexus Credential Attack" stood here until
  // 2.1062.0. An earlier fix had stripped its OAuth/credential conditions —
  // techniques every OAuth-abusing actor uses — leaving a pattern that did
  // nothing but name the actor: SUNBURST, TEARDROP, NOBELIUM, APT29, Cozy Bear,
  // Midnight Blizzard. That is the job "APT29 Cozy Bear TTPs Detected" already
  // held, so one SUNBURST detection raised two threshold-one criticals for one
  // group under two of its names (B52-DET-001) — the very duplication the
  // alias-consolidation map exists to prevent, arriving from a rule the map
  // predated. Retired into that survivor via RETIRED_RULE_NAMES, with its six
  // unique indicators (UNC2452, Dark Halo, MagicWeb, FOGGYWEB, GoldMax,
  // GoldFinder) folded into the survivor's pattern first. Narrowing it back to
  // behaviour instead would have restored exactly the OAuth conditions the
  // earlier fix removed for firing on routine single-tenant app consent.
  {
    name: "Salt Typhoon Telecom Espionage Activity",
    description: "Detects Salt Typhoon (Earth Estries/FamousSparrow) China-nexus APT targeting telecom carriers.",
    ruleType: "pattern_match",
    conditions: [
      // Rewritten on real evidence. The campaign is known by its tooling -- Demodex,
      // JumbledPath -- and by what it went after: the lawful-intercept plane, where
      // an unauthorised configuration change is both the finding and, in most
      // jurisdictions, a reportable event on its own.
      { field: "message", operator: "regex", value: "(?i)(\\bSalt[\\s_-]?Typhoon\\b|\\bGhostEmperor\\b|\\bDemodex\\b|\\bJumbledPath\\b|\\bFamousSparrow\\b|(lawful[\\s_-]?intercept|\\bCALEA\\b)[^\\n]{0,60}(unauthori[sz]ed|export|configuration[\\s_-]?chang|tap[\\s_-]?add)|(telecom|carrier)[^\\n]{0,40}(core|signalling)[^\\n]{0,40}(espionage|implant|persistent[\\s_-]?access))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "APT",
    alertTitle: "Salt Typhoon Telecom Espionage Detected",
    mitreTactics: ["TA0009"],
    mitreTechniqueIds: ["T1119"],
  },
  {
    name: "Iranian APT MuddyWater Activity",
    description: "Detects MuddyWater (MERCURY/Static Kitten) Iran-nexus APT targeting government and telecom sectors.",
    ruleType: "pattern_match",
    conditions: [
      // Tool names first -- POWERSTATS, MORIAGENT, SmallSieve, PhonyC2, MuddyC2Go are MuddyWater's and nobody else's. The actor aliases only count next to evidence of a sighting, because a threat bulletin naming MERCURY is not an intrusion. The RMM branch is the group's signature move: a legitimate remote-access agent installed from a lure, which is why it needs the delivery context to fire.
      { field: "message", operator: "regex", value: "(?i)(\\b(?:POWERSTATS|MORIAGENT|SmallSieve|PhonyC2|MuddyC2Go|CANDYKING|SLOWPOUR)\\b|(?:MuddyWater|MERCURY|Static[\\s_-]?Kitten|Mango[\\s_-]?Sandstorm|Seedworm|Earth[\\s_-]?Vetala)[^\\n]{0,60}(?:\\bC2\\b|beacon|implant|backdoor|payload|infrastructure|indicator)|(?:AteraAgent|ScreenConnect\\.ClientService|RemoteUtilities|SimpleHelp|\\bSyncro\\b)[^\\n]{0,70}(?:onehub|storage\\.googleapis|lure|phish|unapproved|unauthori[sz]ed))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "APT",
    alertTitle: "MuddyWater Iranian APT Activity Detected",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1566"],
  },

  // ── Security Operations Center (SOC) Health Monitoring ────────────────────────
  {
    name: "SIEM Query Performance Degradation",
    description: "Detects significant SIEM query performance degradation that may impact security monitoring effectiveness.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(SIEM.*query.*timeout|security.*platform.*performance.*degraded|correlation.*engine.*slow|SIEM.*search.*performance.*alert|security.*analytics.*latency.*high|SIEM.*ingestion.*lag)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 15,
    outputSeverity: "medium",
    outputCategory: "SOC Operations",
    alertTitle: "SIEM Performance Degradation Detected",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1499"],
  },
  {
    name: "Alert Fatigue Detection - Analyst Workload Spike",
    description: "Detects alert volume spikes that may overwhelm SOC analysts leading to missed detections.",
    ruleType: "threshold",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(alert.*volume.*spike.*SOC|analyst.*workload.*exceed|SOC.*alert.*queue.*overflow|security.*alert.*backlog.*high|analyst.*unhandled.*alert.*spike|SOC.*alert.*fatigue.*detect)" },
    ],
    ruleLogic: { threshold: 1000 },
    timeWindowMinutes: 60,
    outputSeverity: "high",
    outputCategory: "SOC Operations",
    alertTitle: "Alert Volume Spike - SOC Analyst Overload Risk",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1498"],
  },
  {
    name: "Threat Intelligence Feed Health Check Failure",
    description: "Detects when threat intelligence feeds fail to update, reducing detection quality.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(threat.*intel.*feed.*fail|TI.*feed.*update.*error|IOC.*feed.*stale|threat.*intelligence.*sync.*fail|TIP.*feed.*down|threat.*feed.*last.*update.*stale)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 60,
    outputSeverity: "medium",
    outputCategory: "SOC Operations",
    alertTitle: "Threat Intelligence Feed Update Failure",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1499"],
  },

  // ── Extended MITRE Techniques Coverage ────────────────────────────────────────
  {
    name: "T1218.009 Regsvcs/Regasm Execution",
    description: "Detects abuse of Regsvcs.exe or Regasm.exe to execute COM components bypassing application control.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(regsvcs\\.exe.*execute|regasm\\.exe.*exec|regsvcs.*COM.*bypass|regasm.*applocker.*bypass|regsvcs.*malicious.*dll|regasm.*unsigned.*dll.*exec)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "Regsvcs/Regasm Application Control Bypass",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1218.009"],
  },
  {
    name: "T1134.002 Create Process with Token",
    description: "Detects CreateProcessWithToken API calls used for privilege escalation via token manipulation.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(CreateProcessWithToken.*detect|CreateProcessAsUser.*privilege|token.*duplication.*create.*process|DuplicateTokenEx.*process.*create|CreateProcessWithLogon.*anomaly|runas.*token.*steal)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Privilege Escalation",
    alertTitle: "CreateProcessWithToken Token Manipulation Detected",
    mitreTactics: ["TA0004"],
    mitreTechniqueIds: ["T1134.002"],
  },
  {
    name: "T1036.003 Binary Renamed to Masquerade",
    description: "Detects binaries renamed to masquerade as legitimate system processes to evade detection.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(renamed.*binary.*masquerade|svchost.*renamed.*detect|lsass.*renamed.*exec|masquerade.*legitimate.*process|binary.*renamed.*system32.*fake|process.*name.*masquerade.*detect)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "Binary Renamed to Masquerade as System Process",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1036.003"],
  },
  {
    name: "T1070.003 Clear Command History",
    description: "Detects clearing of command history to remove forensic evidence of attacker activity.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(history.*clear.*shell|Set-PSReadLineOption.*HistorySaveStyle.*SaveNothing|Clear-History.*powershell|bash.*history.*clear|unset.*HISTFILE|HISTSIZE.*0.*clear|history.*-c.*bash|/dev/null.*HISTFILE)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Defense Evasion",
    alertTitle: "Command History Cleared to Evade Detection",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1070.003"],
  },
  {
    name: "T1070.004 File Deletion After Execution",
    description: "Detects malware deleting itself or payloads after execution to remove evidence.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(self.*delete.*malware|payload.*delete.*after.*exec|malware.*file.*remove.*self|del.*\\/f.*\\/q.*exec.*cleanup|payload.*self.*destruct|dropper.*delete.*after.*run)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "Malware Self-Deletion After Execution",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1070.004"],
  },
  {
    name: "T1560.001 Archive via Utility (7zip/WinRAR)",
    description: "Detects data archiving using 7zip or WinRAR as part of data staging for exfiltration.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(7z\\.exe.*a.*staging|winrar.*compress.*sensitive|7zip.*archive.*collect|rar\\.exe.*collect.*exfil|7z.*password.*encrypt.*stage|winrar.*data.*stage.*exfil)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 15,
    outputSeverity: "high",
    outputCategory: "Collection",
    alertTitle: "Data Archiving for Exfiltration Staging (7zip/WinRAR)",
    mitreTactics: ["TA0009"],
    mitreTechniqueIds: ["T1560.001"],
  },
  {
    name: "T1074.002 Remote Data Staging",
    description: "Detects data being staged on remote systems before exfiltration to avoid detection on source systems.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(remote.*data.*stage.*exfil|data.*collect.*intermediate.*host|staging.*server.*data.*collect|lateral.*collect.*stage.*exfil|remote.*file.*stage.*before.*exfil|pivot.*host.*data.*staging)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 30,
    outputSeverity: "high",
    outputCategory: "Collection",
    alertTitle: "Remote Data Staging Before Exfiltration",
    mitreTactics: ["TA0009"],
    mitreTechniqueIds: ["T1074.002"],
  },
  {
    name: "T1119 Automated Collection via Scripts",
    description: "Detects automated data collection scripts gathering sensitive files, documents, or data for exfiltration.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(automated.*collect.*script.*sensitive|script.*bulk.*file.*collect|powershell.*collect.*documents.*script|python.*script.*data.*collect.*automated|bash.*collect.*sensitive.*files.*script|automated.*recon.*data.*collect)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "Collection",
    alertTitle: "Automated Data Collection Script Detected",
    mitreTactics: ["TA0009"],
    mitreTechniqueIds: ["T1119"],
  },

  // ── Specific Windows Lateral Movement Techniques ──────────────────────────────
  {
    name: "WMI Lateral Movement via Remote Process Creation",
    description: "Detects WMI-based lateral movement using remote process creation, a common attacker technique.",
    ruleType: "pattern_match",
    conditions: [
      // Survivor of a five-way family. tools/bench-alert-multiplicity.ts measured ONE
      // wmic remote-exec line raising SEVEN alerts, four of which were this same
      // detection under four names. Widened to the proven union of the three
      // retired patterns first — /computername:, /command:, -ComputerName and a
      // bare wmiexec were each unique to one of them — and every retired
      // alternative was re-checked against this pattern before retiring it.
      //
      // "WMI Lateral Movement" is deliberately NOT folded in: it also covers
      // `wmic os get` (local inventory) and WMI persistence, which are different
      // evidence and must not inherit a critical remote-execution severity.
      // Survivor of the WMI pair. The absorbed rule carried the tool names
      // (wmiexec, Invoke-WmiMethod) that this one lacked; this one carried the
      // /node: precision that the other lacked, and fired at a higher severity on
      // the same line. Union, and `wmic os get caption` still stays quiet.
      { field: "message", operator: "regex", value: "(?i)(wmic[^\\n]{0,120}/(\\bnode|computername):[^\\n]{0,200}(process[^\\n]{0,20}call[^\\n]{0,20}create|/command:|\\bcmd)|wmic[^\\n]{0,40}process[^\\n]{0,20}call[^\\n]{0,20}create|Win32_Process[^\\n]{0,40}Create|\\bwmiexec|\\bwmipersist|Invoke-WmiMethod[^\\n]{0,120}(-ComputerName|Win32_Process)|Invoke-CimMethod[^\\n]{0,120}Win32_Process)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Lateral Movement",
    alertTitle: "WMI Remote Process Creation Lateral Movement",
    mitreTactics: ["TA0008"],
    mitreTechniqueIds: ["T1047"],
  },
  {
    name: "DCOM-Based Lateral Movement via ShellBrowserWindow",
    description: "Detects lateral movement via DCOM ShellBrowserWindow or ShellWindows objects.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(DCOM.*ShellBrowserWindow.*lateral|ShellWindows.*DCOM.*exec|DCOM.*MMC20.*lateral|Excel.*DCOM.*lateral.*move|DCOM.*lateral.*SWbemObjectSet|DCOM.*remote.*COM.*exec.*lateral)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Lateral Movement",
    alertTitle: "DCOM ShellBrowserWindow Lateral Movement",
    mitreTactics: ["TA0008"],
    mitreTechniqueIds: ["T1021.003"],
  },
  {
    name: "WinRM Remote Command Execution",
    description: "Detects lateral movement using Windows Remote Management (WinRM) for remote command execution.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(winrm.*remote.*exec|Invoke-Command.*ComputerName.*exec|Enter-PSSession.*remote.*cmd|wsmprovhost.*spawn.*cmd|winrm.*lateral.*movement|winrm.*command.*exec.*remote|New-PSSession.*exec)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Lateral Movement",
    alertTitle: "WinRM Remote Command Execution Detected",
    mitreTactics: ["TA0008"],
    mitreTechniqueIds: ["T1021.006"],
  },
  {
    name: "At.exe Scheduled Task for Lateral Movement",
    description: "Detects use of at.exe (legacy Windows task scheduler) for remote code execution.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(at\\.exe.*remote.*exec|at\\.exe.*\\\\\\\\.*schedule|at\\.exe.*\\/.*exec.*cmd|net.*schedule.*at.*exec|at\\.exe.*lateral.*movement|at\\.exe.*cmd.*schedule.*remote)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Lateral Movement",
    alertTitle: "at.exe Remote Scheduled Task Lateral Movement",
    mitreTactics: ["TA0008"],
    mitreTechniqueIds: ["T1053.002"],
  },

  // ── Specific Persistence Techniques ──────────────────────────────────────────
  {
    name: "Startup Folder Backdoor Placed",
    description: "Detects files placed in Windows startup folders for automatic execution persistence.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(startup.*folder.*new.*file|%APPDATA%.*Microsoft.*Windows.*Start.*Menu.*Programs.*Startup|shell:startup.*new.*file|startup.*folder.*exe.*dropped|ProgramData.*Microsoft.*Windows.*Start.*Menu.*Startup.*file)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Persistence",
    alertTitle: "Backdoor File Placed in Startup Folder",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1547.001"],
  },
  {
    name: "Windows NetSh Helper DLL Persistence",
    description: "Detects netsh helper DLL additions used for persistence in the Windows network shell.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(netsh.*add.*helper.*dll|netsh.*advfirewall.*helper.*persist|netsh.*helper.*dll.*persistence|HKLM.*NetSh.*dll.*persist|netsh.*helper.*malicious.*dll)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Persistence",
    alertTitle: "NetSh Helper DLL Persistence Detected",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1546.007"],
  },

  // ── Advanced Discovery Techniques ─────────────────────────────────────────────
  {
    name: "Active Directory Trust Relationship Enumeration",
    description: "Detects enumeration of AD trust relationships to plan cross-domain or cross-forest attacks.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(AD.*trust.*relationship.*enum|nltest.*domain.*trust|Get-ADTrust.*enum|netdom.*trust.*query|nltest.*\\/dclist.*trust|AD.*forest.*trust.*enum|domain.*trust.*enum.*lateral)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Discovery",
    alertTitle: "Active Directory Trust Relationship Enumeration",
    mitreTactics: ["TA0007"],
    mitreTechniqueIds: ["T1482"],
  },
  {
    name: "Cloud Infrastructure Discovery via AWS/Azure/GCP APIs",
    description: "Detects bulk enumeration of cloud infrastructure resources via API calls.",
    ruleType: "threshold",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(aws.*describe.*instances.*bulk|azure.*list.*resources.*enumerate|GCP.*list.*compute.*bulk|cloud.*infrastructure.*enum.*API|aws.*ec2.*describe.*all.*regions|azure.*subscription.*resource.*list.*bulk)" },
    ],
    ruleLogic: { threshold: 20, groupBy: "user" },
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "Discovery",
    alertTitle: "Cloud Infrastructure Bulk Enumeration Detected",
    mitreTactics: ["TA0007"],
    mitreTechniqueIds: ["T1580"],
  },
  {
    name: "Container/Pod Environment Variable Discovery",
    description: "Detects enumeration of container environment variables which may contain secrets and credentials.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(container.*env.*variable.*dump|kubectl.*exec.*printenv|docker.*inspect.*env.*variable|pod.*env.*secret.*discover|printenv.*container.*credential|k8s.*secret.*env.*discover)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Discovery",
    alertTitle: "Container Environment Variable Discovery",
    mitreTactics: ["TA0007"],
    mitreTechniqueIds: ["T1083"],
  },
  {
    name: "Network Configuration Discovery Commands",
    description: "Detects enumeration of network configuration using multiple system commands for attack planning.",
    ruleType: "threshold",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(ipconfig.*\\/all|netstat.*-ano|arp.*-a.*discovery|route.*print.*discovery|netsh.*interface.*ip.*show|ip.*addr.*show.*enum|ifconfig.*-a.*discovery)" },
    ],
    ruleLogic: { threshold: 5, groupBy: "src_ip" },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Discovery",
    alertTitle: "Network Configuration Enumeration Commands",
    mitreTactics: ["TA0007"],
    mitreTechniqueIds: ["T1016"],
  },

  // ── Advanced Evasion Techniques ───────────────────────────────────────────────
  {
    name: "Heaven's Gate WoW64 Evasion",
    description: "Detects Heaven's Gate technique where 32-bit code directly calls 64-bit system calls to evade EDR hooks.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(heaven.*gate.*wow64|WoW64.*direct.*syscall|32bit.*64bit.*syscall.*bypass|WoW64.*evasion.*detect|heaven.*gate.*evasion.*EDR|wow64.*jmp.*64bit.*direct)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "Heaven's Gate WoW64 EDR Evasion Detected",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1055"],
  },
  {
    name: "Indirect Syscall EDR Bypass",
    description: "Detects indirect syscall techniques used to bypass EDR userland hooks by jumping to syscall instructions.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(indirect.*syscall.*bypass|direct.*syscall.*EDR.*evade|syscall.*stub.*EDR.*bypass|unhook.*EDR.*syscall|syscall.*native.*API.*direct|EDR.*hook.*bypass.*syscall)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "Indirect Syscall EDR Bypass Technique",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1562.001"],
  },
  {
    name: "Binary Padding Anti-Analysis",
    description: "Detects malware using binary padding with null bytes or junk data to avoid signature matching and increase file size.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(binary.*padding.*detect|file.*null.*byte.*pad.*anomaly|PE.*file.*padding.*anti.*detect|malware.*file.*size.*inflate|binary.*junk.*data.*append|PE.*overlay.*padding.*anomaly)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Defense Evasion",
    alertTitle: "Binary Padding Anti-Analysis Technique",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1027.001"],
  },
  {
    name: "Virtualization/Sandbox Detection by Malware",
    description: "Detects malware performing virtual machine or sandbox environment checks to avoid analysis.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(VM.*detect.*malware|sandbox.*detect.*malware|virtual.*machine.*check.*malware|CPUID.*VM.*detect|RDTSC.*timing.*VM.*check|registry.*VBOX.*check.*malware|malware.*VM.*aware.*detect)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Defense Evasion",
    alertTitle: "Malware VM/Sandbox Environment Detection Attempt",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1497"],
  },
  {
    name: "Sleep Obfuscation / Ekko Technique",
    description: "Detects Ekko and similar sleep obfuscation techniques used by C2 implants to evade memory scanning during idle periods.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(sleep.*obfuscat.*Ekko|memory.*encrypt.*sleep|C2.*implant.*sleep.*obfuscat|Ekko.*sleep.*technique|FOLIAGE.*sleep.*obfuscat|APC.*sleep.*encrypt.*implant)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "Sleep Obfuscation (Ekko) Evasion Technique",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1497.003"],
  },

  // ── Web Application Firewall Evasion ──────────────────────────────────────────
  {
    name: "WAF Bypass via Unicode Encoding",
    description: "Detects WAF evasion attempts using Unicode encoding, homoglyph attacks, or overlong UTF-8 sequences.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(WAF.*bypass.*unicode|unicode.*encode.*WAF.*evade|overlong.*UTF-8.*WAF.*bypass|homoglyph.*attack.*WAF|unicode.*normalization.*bypass.*WAF|UTF-8.*overlong.*inject)" },
    ],
    ruleLogic: { threshold: 5, groupBy: "src_ip" },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "WAF Bypass via Unicode Encoding Detected",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1027"],
  },
  {
    name: "WAF Bypass via HTTP Parameter Pollution",
    description: "Detects HTTP Parameter Pollution (HPP) attacks used to bypass WAF rules by duplicating parameters.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(HTTP.*parameter.*pollution.*WAF|HPP.*bypass.*WAF|duplicate.*parameter.*inject|parameter.*pollution.*detect|query.*param.*duplicate.*bypass|HPP.*attack.*detect)" },
    ],
    ruleLogic: { threshold: 5, groupBy: "src_ip" },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Defense Evasion",
    alertTitle: "HTTP Parameter Pollution WAF Bypass",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1190"],
  },

  // ── Specific Industry: Banking & Financial Services Advanced ──────────────────
  {
    name: "SWIFT Transaction Manipulation",
    description: "Detects unauthorized modification of SWIFT financial messaging transactions.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(SWIFT.*transaction.*tamper|SWIFT.*message.*modify.*unauthori[sz]ed|MT103.*unauthori[sz]ed.*modify|SWIFT.*payment.*message.*inject|SWIFT.*interbank.*fraud|SWIFT.*network.*unauthori[sz]ed.*send)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Financial Crime",
    alertTitle: "SWIFT Transaction Manipulation Detected",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1565.001"],
  },
  {
    name: "ATM Jackpotting Attack",
    description: "Detects ATM jackpotting attacks using Ploutus, Tyupkin, or other ATM malware for physical cash dispensing.",
    ruleType: "pattern_match",
    conditions: [
      // Materialised: 2 definitions shipped under this one name and
      // the seeder unioned them AT SEED TIME, so the shipped pattern was a
      // machine-made OR that no one had read and the source described a rule
      // that did not run. This IS that union, written out -- same pattern, same
      // highest-of severity, same unioned technique ids -- so behaviour is
      // unchanged and the rule is finally reviewable.
      { field: "message", operator: "regex", value: "(?i)(?:(ATM.*jackpot.*attack|Ploutus.*ATM.*malware|Tyupkin.*ATM.*detect|ATM.*dispense.*unauthori[sz]ed|ATM.*malware.*cash.*out|jackpotting.*ATM.*XFS|ATM.*unauthori[sz]ed.*dispense))|(?:(atm.*jackpot|atm.*malware|ploutus.*atm|tyupkin.*atm|ATM.*dispense.*unauthori[sz]ed|atm.*black.*box.*attack|atm.*cash.*dispens.*attack|XFS.*ATM.*inject|NCR.*ATM.*malware|Diebold.*ATM.*attack))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Financial Crime",
    alertTitle: "ATM Jackpotting Attack Detected",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1657","T1486"],
  },
  {
    name: "Trading System Algorithm Manipulation",
    description: "Detects unauthorized modifications to algorithmic trading systems that could cause market manipulation.",
    ruleType: "pattern_match",
    conditions: [
      // Every branch needed "unauthorized" or "tamper". A trading platform writes
      // that a strategy or model was MODIFIED, and that a risk limit or kill
      // switch was disabled; it does not editorialise. Orders and startups stay
      // quiet.
      { field: "message", operator: "regex", value: "(?i)((\\btrading|\\balgo|\\bquant|\\bhft|market[\\s_-]?making|\\bexecution)[\\s_-]{0,3}(algorithm|model|strateg|engine|bot|param)[^\\n]{0,60}(\\bmodif|\\bchang|\\bupdat|\\bdeploy|\\boverrid|\\brollback|\\bedit|\\bwrit)|(\\bmodif|\\bchang|\\bupdat|\\bdeploy|\\boverrid|\\bedit)\\w{0,4}[^\\n]{0,60}(\\btrading|\\balgo|\\bquant|\\bhft)[\\s_-]{0,3}(algorithm|model|strateg|engine|bot|param)|(risk[\\s_-]?limit|position[\\s_-]?limit|kill[\\s_-]?switch|circuit[\\s_-]?breaker)[^\\n]{0,40}(\\bdisabl|\\brais|\\bremov|\\boverrid|\\bbypass|\\boff))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Financial Crime",
    alertTitle: "Trading Algorithm Unauthorized Modification",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1565.001"],
  },
  {
    name: "Money Laundering via Structured Transactions",
    description: "Detects potential money laundering through structured transactions (smurfing) below reporting thresholds.",
    ruleType: "threshold",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(structured.*transaction.*detect|smurfing.*detect|below.*threshold.*transaction.*pattern|transaction.*just.*below.*reporting|CTR.*avoidance.*structure|9000.*transaction.*pattern.*avoid)" },
    ],
    ruleLogic: { threshold: 5, groupBy: "user" },
    timeWindowMinutes: 1440,
    outputSeverity: "high",
    outputCategory: "Financial Crime",
    alertTitle: "Structured Transaction (Smurfing) Pattern Detected",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1657"],
  },

  // ── Specific Industry: Healthcare Advanced ────────────────────────────────────
  {
    name: "Medical Device Network Communication Anomaly",
    description: "Detects anomalous network communications from medical devices that could indicate compromise or tampering.",
    ruleType: "pattern_match",
    conditions: [
      // Every branch needed the log to state a CONCLUSION, so the rule could not
      // fire on a real estate however the attack went. The verdict branches stay
      // — a product that genuinely says this is real evidence — and what the
      // system actually records is added alongside.
      { field: "message", operator: "regex", value: "(?i)(\\bDICOM\\b|\\bC-?STORE\\b|\\bC-?FIND\\b|AE[\\s_-]?title|\\bHL7\\b|\\bMLLP\\b|\\bADT\\^A\\d\\d)[^\\n]{0,60}(anomal|unauthori[sz]|unexpected|reject|unknown[\\s_-]?(peer|AE)|denied)|\\b(104|11112|2575)\\b[^\\n]{0,40}(dicom|hl7|mllp)[^\\n]{0,30}(unknown|unexpected|reject)|medical[\\s_-]?device[^\\n]{0,30}(network|comm)[^\\n]{0,20}(anomal|unexpected)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "ICS/OT",
    alertTitle: "Medical Device Network Communication Anomaly",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1565"],
  },

  // ── Emerging Threats 2025 ─────────────────────────────────────────────────────
  {
    name: "AI-Generated Deepfake for Fraud",
    description: "Detects indicators of AI-generated deepfake audio or video used for CEO fraud or identity verification bypass.",
    ruleType: "pattern_match",
    conditions: [
      // Survivor of THREE rules — "DeepFake Audio/Video Used in Social
      // Engineering" and "Voice Cloning / Deepfake Audio Attack" described the
      // same event in the same vocabulary. Union of all three, plus the two
      // things none of them read: an identity-verification liveness failure and
      // the detection vendors by name. A deepfake AWARENESS TRAINING record stays
      // quiet, which the bare `deepfake` token could not manage — a fraud,
      // attack, impersonation or spoof word has to be within 60 characters.
      { field: "message", operator: "regex", value: "(?i)((deep[\\s_-]?fake|synthetic[\\s_-]?(voice|media|audio|video)|voice[\\s_-]?clon\\w{0,3}|face[\\s_-]?swap)[^\\n]{0,60}(fraud|attack|attempt|impersonat|scam|suspect|detect|bypass|spoof)|(liveness|voice[\\s_-]?biometric)[^\\n]{0,40}(fail|spoof|mismatch|reject|presentation[\\s_-]?attack)|(reality[\\s_-]?defender|pindrop|sensity)[^\\n]{0,40}(detect|flag|score))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Fraud",
    alertTitle: "AI Deepfake Used for Identity Fraud",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1566"],
  },
  {
    name: "GenAI Coding Tool Secret Leakage",
    description: "Detects potential leakage of corporate secrets or credentials through developer AI coding assistant interactions.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(copilot.*secret.*leak|ChatGPT.*credential.*paste|AI.*coding.*assistant.*secret.*share|LLM.*code.*secret.*input|Copilot.*API.*key.*paste|AI.*assistant.*proprietary.*code.*share)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "Data Exfiltration",
    alertTitle: "GenAI Tool Secret/Credential Leakage Risk",
    mitreTactics: ["TA0010"],
    mitreTechniqueIds: ["T1552"],
  },
  {
    name: "MFA Bypass via OTP Bot",
    description: "Detects OTP interception bot attacks that real-time relay stolen OTPs to bypass MFA.",
    ruleType: "pattern_match",
    conditions: [
      // Rewritten on real evidence. The bot is an interactive relay: it phones the
      // victim, reads out a script, and types the code the victim reads back into a
      // real login. What the identity provider records is the SHAPE around that --
      // a burst of denied push prompts followed by an approval, a code redeemed from
      // an address that never asked for it, or the reverse-proxy toolkits by name.
      { field: "message", operator: "regex", value: "(?i)((MFA|2FA|OTP|multi-?factor)[^\\n]{0,50}(fatigue|bombing|spam|push[\\s_-]?(spam|flood))|(MFA|2FA|push)[^\\n]{0,40}(denied|rejected)[^\\n]{0,60}(then|followed[\\s_-]?by)[^\\n]{0,40}(approv|accept)|OTP[^\\n]{0,40}(\\bbot\\b|relay|phish|intercept)|(one[\\s_-]?time[\\s_-]?(code|password)|\\bOTP\\b)[^\\n]{0,50}(entered|used|redeem)[^\\n]{0,50}(different|new|unexpected)[^\\n]{0,20}(IP|device|location)|adversary-in-the-middle|\\bAiTM\\b|evilginx|modlishka|muraena)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Credential Access",
    alertTitle: "MFA OTP Bot Interception Attack Detected",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1557"],
  },
  {
    name: "Passkey/FIDO2 Bypass Attempt",
    description: "Detects attempts to bypass FIDO2 passkey authentication through downgrade attacks or protocol weaknesses.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(FIDO2.*bypass.*attempt|passkey.*downgrade.*attack|WebAuthn.*bypass|FIDO2.*token.*clone.*attempt|passkey.*phishing.*AiTM|WebAuthn.*credential.*steal)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Credential Access",
    alertTitle: "FIDO2/Passkey Authentication Bypass Attempt",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1556"],
  },
  {
    name: "Browser-in-the-Browser (BitB) Attack",
    description: "Detects Browser-in-the-Browser attacks that create fake browser windows to steal credentials from users.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(browser.*in.*browser.*attack|BitB.*phishing|fake.*browser.*window.*credential|BitB.*popup.*spoof|browser.*window.*spoof.*detect|SSO.*popup.*spoof.*BitB)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Credential Access",
    alertTitle: "Browser-in-the-Browser (BitB) Phishing Attack",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1056.003"],
  },
  {
    name: "SIM Swapping Attack Indicator",
    description: "Detects indicators of SIM swapping attacks targeting corporate executives or privileged users.",
    ruleType: "pattern_match",
    conditions: [
      // Rewritten on real evidence, and absorbs "Mobile Device SIM Swap Attack" -- two
      // prose chains for one fraud. What a carrier or an MDM actually emits is an
      // IMSI or ICCID change, a port-out request, or an MFA enrolment landing on a
      // device that was not there yesterday. None of them say "SIM swap detect".
      { field: "message", operator: "regex", value: "(?i)((SIM|IMSI|ICCID)[^\\n]{0,40}(swap|chang|replac|reassign|port(ed|ing)?[\\s_-]?out)|(port[\\s_-]?out|number[\\s_-]?port(ing)?)[^\\n]{0,50}(request|complet|unauthori[sz]ed|fraud)|(MSISDN|mobile[\\s_-]?number)[^\\n]{0,40}(reassign|transfer)[^\\n]{0,40}(unauthori[sz]ed|fraud|unexpected)|(SMS|OTP)[\\s_-]?(MFA|2FA)[^\\n]{0,40}(new[\\s_-]?device|different[\\s_-]?SIM|re-?enrol))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Credential Access",
    alertTitle: "SIM Swapping Attack Indicator Detected",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1449"],
  },

  // ── Threat Hunting Hypotheses Rules ──────────────────────────────────────────
  {
    name: "Hypothesis: Kerberos Ticket Anomaly Hunt",
    description: "Threat hunting rule detecting anomalous Kerberos ticket patterns including unusual encryption types and lifetimes.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(kerberos.*RC4.*encrypt.*anomaly|TGT.*lifetime.*anomaly|Kerberos.*ticket.*unusual.*enctype|kerberos.*DES.*encrypt.*modern|Kerberos.*renewable.*anomaly.*lifetime|Kerberos.*forwardable.*TGT.*anomaly)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 15,
    outputSeverity: "medium",
    outputCategory: "Threat Hunting",
    alertTitle: "Hunt: Kerberos Ticket Anomaly Pattern",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1558"],
  },
  {
    name: "Hypothesis: Unusual PowerShell Execution Context",
    description: "Threat hunting rule detecting PowerShell executing from unusual parent processes or with unusual characteristics.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(powershell.*unusual.*parent|powershell.*NoProfile.*hidden.*encode|powershell.*spawned.*from.*browser|powershell.*from.*word.*excel|powershell.*constrained.*language.*bypass|powershell.*execution.*policy.*bypass.*unusual)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Threat Hunting",
    alertTitle: "Hunt: Unusual PowerShell Execution Context",
    mitreTactics: ["TA0002"],
    mitreTechniqueIds: ["T1059.001"],
  },
  {
    name: "Hypothesis: Lateral Movement via Trusted Binary",
    description: "Threat hunting hypothesis detecting trusted Windows binaries used for lateral movement.",
    ruleType: "pattern_match",
    conditions: [
      // Seven LOLBAS binaries, each requiring the word "lateral" next to it. What
      // a command line actually shows is the remote target: msiexec pointed at an
      // https URL, msdeploy with computerName=, bitsadmin downloading.
      { field: "message", operator: "regex", value: "(?i)(msiexec[^\\n]{0,60}/(i|\\bpackage)\\s*https?:|msdeploy[^\\n]{0,120}-dest:[^\\n]{0,60}computerName=|diskshadow[^\\n]{0,20}/s\\b|SyncAppvPublishingServer[^\\n]{0,20}[\"']|dfsvc\\.exe[^\\n]{0,80}https?:|presentationhost[^\\n]{0,60}https?:|(\\bexpand|\\bextrac32)[^\\n]{0,40}\\\\\\\\[^\\n]{0,60}\\\\|bitsadmin[^\\n]{0,60}(/transfer|/create)[^\\n]{0,80}https?:)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Threat Hunting",
    alertTitle: "Hunt: Lateral Movement via Trusted Binary",
    mitreTactics: ["TA0008"],
    mitreTechniqueIds: ["T1218"],
  },
  {
    name: "Hypothesis: Cross-Process Memory Reads",
    description: "Threat hunting hypothesis for cross-process memory reads that could indicate credential dumping or code injection.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(ReadProcessMemory.*lsass|cross.*process.*memory.*read.*anomaly|OpenProcess.*PROCESS_VM_READ.*lsass|ReadProcessMemory.*sensitive.*process|VirtualQueryEx.*foreign.*process|cross.*process.*read.*hunt)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Threat Hunting",
    alertTitle: "Hunt: Cross-Process Memory Read Anomaly",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1003"],
  },

  // ── Cloud Identity & Access Advanced ─────────────────────────────────────────
  {
    name: "Federated Identity Provider Hijacking",
    description: "Detects unauthorized changes to federated identity provider configurations that could enable account takeover.",
    ruleType: "pattern_match",
    conditions: [
      // Most branches waited for a product to state a conclusion, so the rule's
      // real coverage was a fraction of its name. Rewritten on what the system
      // records; the verdict branches stay, because a product that genuinely
      // does say it is real evidence.
      { field: "message", operator: "regex", value: "(?i)(Set-MsolDomainFederationSettings|Set-MgDomainFederationConfiguration|Update-AdfsRelyingPartyTrust|Add-AdfsRelyingPartyTrust|ConvertTo-Mg?Domain(Federated|Managed)|\\bAADInternals\\b|(federat\\w{0,4})[^\\n]{0,40}(trust|domain|realm)[^\\n]{0,40}(add|modif|chang|convert)|token[\\s_-]?signing[^\\n]{0,30}(certificate|cert)[^\\n]{0,30}(new|chang|replac|export)|IssuerUri[^\\n]{0,40}(chang|set))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Persistence",
    alertTitle: "Federated Identity Provider Configuration Tampered",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1484.002"],
  },
  {
    name: "OAuth Application with Excessive Permissions Granted",
    description: "Detects OAuth applications being granted excessive or dangerous permissions by users.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(OAuth.*app.*excessive.*permission|OAuth.*consent.*mail\\.readwrite|OAuth.*app.*user.*impersonation.*grant|OAuth.*dangerous.*scope.*grant|OAuth.*full.*access.*grant.*anomaly|OAuth.*app.*admin.*consent.*all)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Privilege Escalation",
    alertTitle: "OAuth App Granted Excessive Permissions",
    mitreTactics: ["TA0004"],
    mitreTechniqueIds: ["T1528"],
  },
  {
    name: "Cross-Tenant Application Abuse",
    description: "Detects multi-tenant OAuth/SAML application abuse for credential bypass or unauthorized cross-tenant access.",
    ruleType: "pattern_match",
    conditions: [
      // Every branch needed the log to state a CONCLUSION, so the rule could not
      // fire on a real estate however the attack went. The verdict branches stay
      // — a product that genuinely says this is real evidence — and what the
      // system actually records is added alongside.
      { field: "message", operator: "regex", value: "(?i)(cross[\\s_-]?tenant[^\\n]{0,40}(abuse|unauthori[sz]|bypass|access[\\s_-]?settings?|inbound|outbound)|homeTenantId[^\\n]{0,80}resourceTenantId|(Consent to application|Add service principal|Add delegated permission grant)[^\\n]{0,80}(multi[\\s_-]?tenant|foreign|external[\\s_-]?tenant)|tenant[\\s_-]?(confusion|isolation)[^\\n]{0,20}(attack|bypass)|multi[\\s_-]?tenant[^\\n]{0,30}app[^\\n]{0,30}(unauthori[sz]|consent))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Privilege Escalation",
    alertTitle: "Cross-Tenant Application Abuse Detected",
    mitreTactics: ["TA0004"],
    mitreTechniqueIds: ["T1550.001"],
  },

  // ── Specific Cloud Service Attacks ────────────────────────────────────────────
  {
    name: "AWS Organizations Service Control Policy Bypass",
    description: "Detects attempts to bypass or modify AWS Organizations Service Control Policies (SCPs).",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(SCP.*bypass.*AWS.*organization|service.*control.*policy.*delete|AWS.*Organizations.*SCP.*modify|SCP.*detach.*account|AWS.*organizations.*policy.*remove|SCP.*guardrail.*bypass)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Defense Evasion",
    alertTitle: "AWS Organizations SCP Bypass Attempt",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1562"],
  },
  {
    name: "Azure Management Group Policy Modification",
    description: "Detects unauthorized modification of Azure Management Group policies used as guardrails.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(azure.*management.*group.*policy.*modify|azure.*policy.*initiative.*delete|management.*group.*deny.*assignment.*remove|azure.*policy.*compliance.*bypass|azure.*management.*group.*exclude.*resource)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Defense Evasion",
    alertTitle: "Azure Management Group Policy Tampered",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1562"],
  },
  {
    name: "GCP Organization Policy Constraint Bypass",
    description: "Detects disabling of GCP Organization Policy constraints that enforce security guardrails.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(GCP.*org.*policy.*constraint.*bypass|GCP.*organization.*policy.*delete|org.*constraint.*disable.*GCP|GCP.*policy.*constraint.*allow.*all|google.*cloud.*org.*policy.*remove)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Defense Evasion",
    alertTitle: "GCP Organization Policy Constraint Disabled",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1562"],
  },
  {
    name: "Cloud Account Hijacking via Exposed Credentials",
    description: "Detects cloud account access using credentials found in public repositories or data breaches.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(cloud.*account.*hijack.*exposed.*cred|AWS.*login.*leaked.*key|azure.*login.*breach.*credential|GCP.*hijack.*exposed.*service.*account|cloud.*auth.*anomaly.*exposed.*cred|cloud.*account.*takeover.*credential)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Account Takeover",
    alertTitle: "Cloud Account Hijacked via Exposed Credentials",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1078.004"],
  },

  // ── Data Loss Prevention (DLP) Advanced ──────────────────────────────────────
  {
    name: "Credit Card Data in Unencrypted Email",
    description: "Detects credit card numbers or PCI data sent via unencrypted email, violating PCI DSS requirements.",
    ruleType: "pattern_match",
    conditions: [
      // Rewritten on real evidence, as three conditions. A DLP engine names the policy
      // it matched and, separately, the transport it matched on -- it does not write
      // "credit card number email unencrypt" in that order. The card-number shapes
      // are included because a mail gateway without DLP still logs the body it
      // rejected, and an IIN prefix plus length is what a PAN looks like.
      //
      // The not_regex is carried across from the PHI rule next door, which had the
      // identical hole and was caught by a decoy: DLP inspects every outbound
      // message and logs each scan, so a scan that matched NOTHING must not read as
      // a finding. Fixed here on the same evidence rather than waiting for it to be
      // demonstrated twice.
      { field: "message", operator: "regex", value: "(?i)((\\bDLP\\b|data[\\s_-]?loss|content[\\s_-]?filter)[^\\n]{0,60}(\\bPAN\\b|\\bPCI\\b|credit[\\s_-]?card|cardholder)|(\\bPAN\\b|\\bPCI\\b|credit[\\s_-]?card|cardholder)[^\\n]{0,60}(\\bDLP\\b|polic|violation|match)|\\b(4[0-9]{3}|5[1-5][0-9]{2})[\\s-]?[0-9]{4}[\\s-]?[0-9]{4}[\\s-]?[0-9]{4}\\b)" },
      { field: "message", operator: "regex", value: "(?i)(\\bsmtp\\b|\\bemail\\b|\\bmail\\b|message[\\s_-]?id|recipient|attachment|outbound[\\s_-]?mail)" },
      { field: "message", operator: "not_regex", value: "(?i)(no[\\s_-]polic\\w{0,4}[\\s_-]?match|no[\\s_-]violation|nothing[\\s_-]?match|scan[\\s_-]?complet\\w{0,3}[^\\n]{0,40}\\bno\\b|permitted and delivered|\\bdelivered\\b[^\\n]{0,20}\\bclean\\b)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Compliance",
    alertTitle: "Credit Card Data in Unencrypted Email",
    mitreTactics: ["TA0010"],
    mitreTechniqueIds: ["T1048"],
  },
  {
    name: "Source Code Repository Intellectual Property Theft",
    description: "Detects bulk cloning or download of source code repositories containing proprietary code.",
    ruleType: "pattern_match",
    conditions: [
      // Most branches waited for a product to state a conclusion, so the rule's
      // real coverage was a fraction of its name. Rewritten on what the system
      // records; the verdict branches stay, because a product that genuinely
      // does say it is real evidence.
      { field: "message", operator: "regex", value: "(?i)((repo|repository)[\\s_.-]?(clone|download_zip|archive|export)[^\\n]{0,60}(\\d{2,}|bulk|mass)|(git[\\s_-]?clone|git[\\s_-]?fetch)[^\\n]{0,40}(\\d{2,}\\s*(repos|repositories)|bulk)|(GitHub|GitLab|Bitbucket)[^\\n]{0,40}audit[^\\n]{0,40}(repo\\.(clone|download)|project_export)|(\\d{2,})\\s*(repos|repositories)[^\\n]{0,30}(clon|download|export)[^\\n]{0,30}(one|single|same)[^\\n]{0,20}(user|actor|token))" },
    ],
    ruleLogic: { threshold: 5, groupBy: "user" },
    timeWindowMinutes: 30,
    outputSeverity: "critical",
    outputCategory: "Data Exfiltration",
    alertTitle: "Bulk Source Code Repository Exfiltration",
    mitreTactics: ["TA0010"],
    mitreTechniqueIds: ["T1213"],
  },
  {
    name: "Database Column-Level Encryption Bypass",
    description: "Detects attempts to bypass column-level database encryption controls to access plaintext sensitive data.",
    ruleType: "pattern_match",
    conditions: [
      // Was `column.*encrypt.*bypass`. Column encryption is bypassed with
      // specific SQL: OPEN SYMMETRIC KEY and DECRYPTBYKEY, a read of the column
      // master/encryption key metadata, ALTER DATABASE SET ENCRYPTION OFF,
      // pgp_sym_decrypt. TDE being enabled stays quiet.
      { field: "message", operator: "regex", value: "(?i)(DECRYPTBYKEY|OPEN\\s{1,3}SYMMETRIC\\s{1,3}KEY|column_master_key|column_encryption_key|ALTER\\s{1,3}DATABASE[^\\n]{0,60}SET\\s{1,3}ENCRYPTION\\s{1,3}OFF|ALTER\\s{1,3}TABLE[^\\n]{0,60}DROP\\s{1,3}ENCRYPTED|pgp_sym_decrypt|always[\\s_-]?encrypted[^\\n]{0,40}(disabl|bypass|plaintext))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Credential Access",
    alertTitle: "Database Column-Level Encryption Bypass",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1213"],
  },
  {
    name: "USB Mass Storage Device Data Transfer",
    description: "Detects large data transfers to USB mass storage devices on sensitive systems.",
    ruleType: "threshold",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(USB.*mass.*storage.*data.*transfer.*large|removable.*media.*data.*copy.*large|USB.*drive.*data.*exfil|external.*USB.*file.*copy.*anomaly|removable.*storage.*sensitive.*data.*copy|USB.*storage.*DLP.*alert)" },
    ],
    ruleLogic: { threshold: 100 },
    timeWindowMinutes: 30,
    outputSeverity: "high",
    outputCategory: "Exfiltration",
    alertTitle: "Large Data Transfer to USB Storage Device",
    mitreTactics: ["TA0010"],
    mitreTechniqueIds: ["T1052.001"],
  },

  // ── Specific Application Attacks ──────────────────────────────────────────────
  {
    name: "WordPress/CMS Plugin Exploitation",
    description: "Detects exploitation of vulnerable WordPress plugins or other CMS components.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(wordpress.*plugin.*exploit|wp-plugin.*vulnerability.*exploit|WP.*RCE.*plugin|wordpress.*plugin.*SQLi|wordpress.*plugin.*LFI|wordpress.*plugin.*upload.*shell|elementor.*plugin.*exploit)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Exploitation",
    alertTitle: "WordPress/CMS Plugin Exploitation Detected",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1190"],
  },
  {
    name: "Magento/E-commerce Platform Attack",
    description: "Detects attacks against Magento or other e-commerce platforms including admin panel brute force and code injection.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(magento.*admin.*brute|magento.*RCE.*exploit|magento.*file.*include.*exploit|magento.*admin.*unauthori[sz]ed.*access|OpenCart.*exploit|PrestaShop.*attack|e-commerce.*admin.*brute.*force)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Exploitation",
    alertTitle: "E-commerce Platform (Magento) Attack Detected",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1190"],
  },
  {
    name: "Jenkins/CI Server Remote Code Execution",
    description: "Detects exploitation of Jenkins or other CI servers for remote code execution.",
    ruleType: "pattern_match",
    conditions: [
      // Jenkins hands out remote code execution through documented endpoints, so the endpoints are the evidence: /scriptText and /script are the Groovy console, /securityRealm/user/.../descriptorByName is the 2018 pre-auth path, and jenkins-cli reading @/etc/passwd is CVE-2024-23897. GroovyShell and hudson.model.Hudson appear in the stack trace when one of them succeeds.
      { field: "message", operator: "regex", value: "(?i)((?:POST|GET)[^\\n]{0,70}/(?:scriptText|script)\\b[^\\n]{0,70}(?:jenkins|hudson)|(?:jenkins|hudson)[^\\n]{0,70}(?:POST|GET)[^\\n]{0,40}/scriptText\\b|/securityRealm/user/[^\\s]{1,30}/descriptorByName/|jenkins-cli[^\\n]{0,70}@/(?:etc|proc|root|var)/|\\bGroovyShell\\b|groovy\\.lang\\.Groovy[^\\n]{0,40}(?:evaluate|Shell)|hudson\\.model\\.Hudson[^\\n]{0,60}(?:exec|Runtime))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Exploitation",
    alertTitle: "Jenkins CI Server Remote Code Execution",
    mitreTactics: ["TA0002"],
    mitreTechniqueIds: ["T1059"],
  },
  {
    name: "Confluence/Jira Exploitation",
    description: "Detects exploitation of Atlassian Confluence or Jira vulnerabilities for unauthorized access or code execution.",
    ruleType: "pattern_match",
    conditions: [
      // Was `confluence.*RCE.*exploit` and six more phrasings of a verdict. Every
      // Confluence and Jira RCE of the last five years arrives as a REQUEST to a
      // specific endpoint — /json/setup-restore.action, setupadministrator.action,
      // doenterpagevariables.action, the bootstrapStatusProvider query — so the
      // web log already holds the evidence. A page being edited stays quiet.
      { field: "message", operator: "regex", value: "(?i)(CVE-2022-26134|CVE-2023-2251[58]|CVE-2021-26084|CVE-2019-11581|CVE-2022-0540|setupadministrator\\.action|setup-restore(-local)?\\.action|doenterpagevariables\\.action|bootstrapStatusProvider|ContactAdministrators!default\\.jspa|(confluence|jira)[^\\n]{0,60}(\\bognl\\b|template[\\s_-]?inject|unauthenticated[\\s_-]?admin))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Exploitation",
    alertTitle: "Atlassian Confluence/Jira Exploitation Detected",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1190"],
  },
  {
    name: "Apache ActiveMQ/RocketMQ Deserialization RCE",
    description: "Detects deserialization exploitation of Apache ActiveMQ or RocketMQ for remote code execution.",
    ruleType: "pattern_match",
    conditions: [
      // Was `activemq.*deserializ.*exploit` and `ActiveMQ.*ClassInfo.*exploit`.
      // Now reads the two CVE ids, the Spring class the OpenWire gadget loads,
      // the RocketMQ updateBrokerConfig/rocketmqHome injection, and an OpenWire
      // unmarshal failure. A broker starting up on 61616 stays quiet.
      { field: "message", operator: "regex", value: "(?i)(CVE-2023-46604|CVE-2023-33246|ClassPathXmlApplicationContext|activemq[^\\n]{0,50}(deserializ|\\bRCE\\b|remote[\\s_-]?code[\\s_-]?exec)|rocketmq[^\\n]{0,50}(updateBrokerConfig|rocketmqHome)|openwire[^\\n]{0,40}unmarshal[^\\n]{0,40}(fail|error|exception))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Exploitation",
    alertTitle: "Apache ActiveMQ Deserialization RCE Detected",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1190"],
  },
  {
    name: "Elasticsearch/OpenSearch Unauthorized Data Access",
    description: "Detects unauthorized access to Elasticsearch or OpenSearch clusters exposing sensitive indexed data.",
    ruleType: "pattern_match",
    conditions: [
      // Rewritten on real evidence. The recurring incident is not a clever exploit -- it
      // is a cluster listening on every interface with security switched off, which
      // the node itself announces at startup. The other half is the security
      // exception the cluster logs when a request arrives with no credentials.
      { field: "message", operator: "regex", value: "(?i)((elasticsearch|opensearch)[^\\n]{0,70}(security_exception|authentication[\\s_-]?(failed|missing)|unauthenticated|anonymous[\\s_-]?access)|(_search|_msearch|_cat\\/indices)[^\\n]{0,70}(unauthori[sz]ed|anonymous|no[\\s_-]?credential|\\b40[13]\\b)|(elasticsearch|opensearch|kibana)[^\\n]{0,60}(cluster|index|node)[^\\n]{0,50}(exposed|public|0\\.0\\.0\\.0)[^\\n]{0,50}(no[\\s_-]?auth|xpack[^\\n]{0,20}disabled|security[^\\n]{0,14}disabled))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Unauthorized Access",
    alertTitle: "Elasticsearch Unauthorized Data Access",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1190"],
  },

  // ── Container Registry Security ───────────────────────────────────────────────
  {
    name: "Malicious Container Image Pushed to Registry",
    description: "Detects pushing of container images with known malware or unusual characteristics to internal registries.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(container.*image.*malicious.*push|docker.*image.*malware.*scan.*fail|container.*registry.*push.*suspicious.*image|ECR.*image.*push.*policy.*violation|ACR.*image.*security.*fail.*push|harbor.*image.*scan.*critical)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Supply Chain",
    alertTitle: "Malicious Container Image Pushed to Registry",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1195"],
  },
  {
    name: "Container Image Tampering in Transit",
    description: "Detects container image integrity violations where images are modified between pull and run.",
    ruleType: "pattern_match",
    conditions: [
      // Was `container.*image.*tamper.*in.*transit`. The supply chain reports this
      // itself: cosign or notation failing to verify, a digest or checksum
      // mismatch, an admission controller rejecting an unsigned image. A
      // successful verify stays quiet.
      { field: "message", operator: "regex", value: "(?i)(cosign[^\\n]{0,40}(verify[^\\n]{0,20}fail|no matching signatures)|notation[^\\n]{0,40}verify[^\\n]{0,20}fail|(image|manifest|content)[^\\n]{0,40}(digest|hash|checksum)[^\\n]{0,20}mismatch|image[^\\n]{0,40}signature[^\\n]{0,30}(fail|invalid|unverified|missing)|manifest[^\\n]{0,20}(unknown|invalid)[^\\n]{0,40}(verif|pull))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Supply Chain",
    alertTitle: "Container Image Integrity Violation Detected",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1195.003"],
  },

  // ── Extended SOAR Integration Triggers ───────────────────────────────────────
  {
    name: "Critical Vulnerability Exploited in Production",
    description: "Triggers SOAR emergency patching playbook when critical vulnerabilities are actively exploited in production.",
    ruleType: "pattern_match",
    conditions: [
      // `exploit attempt` removed from the last branch. The rule is named for a
      // vulnerability being EXPLOITED and fired on an attempt that an IPS had blocked
      // against a host that was not vulnerable to it -- an attempt is not an
      // exploitation, and "CVE Exploit Attempt" already owns attempts.
      //
      // What remains says something about the VULNERABILITY rather than about one
      // packet: on CISA's KEV list, actively exploited in the wild, weaponised, or
      // carrying an EPSS score that says the same thing numerically. Those are the
      // facts that make a CVE worth waking someone for.
      { field: "message", operator: "regex", value: "(?i)((CISA[\\s_-]?)?\\bKEV\\b|known[\\s_-]?exploited[\\s_-]?vulnerabilit)[^\\n]{0,80}CVE-\\d{4}-\\d{4,7}|CVE-\\d{4}-\\d{4,7}[^\\n]{0,60}((CISA[\\s_-]?)?\\bKEV\\b|known[\\s_-]?exploited)|EPSS[^\\n]{0,20}(0\\.[89]|score[^\\n]{0,10}high)|CVSS[^\\n]{0,20}(9\\.\\d|10(\\.0)?)[^\\n]{0,60}(exploit|active|weaponiz)|CVE-\\d{4}-\\d{4,7}[^\\n]{0,60}(actively[\\s_-]?exploit|in[\\s_-]?the[\\s_-]?wild|weaponiz)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Vulnerability",
    alertTitle: "SOAR: Critical CVE Actively Exploited in Production",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1190"],
  },
  {
    name: "Security Control Failure - Compensating Control Required",
    description: "Detects failure of primary security controls requiring SOAR to activate compensating controls.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(primary.*security.*control.*fail|compensating.*control.*activate|security.*tool.*unavailable.*compensate|EDR.*offline.*compensate|firewall.*policy.*fail.*alternate|security.*control.*failure.*alert)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "SOC Operations",
    alertTitle: "SOAR: Security Control Failure - Activate Compensating Control",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1499"],
  },
  {
    name: "Third-Party Vendor Access Anomaly",
    description: "Triggers SOAR vendor access review when third-party vendor accounts exhibit anomalous behavior.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(vendor.*access.*anomaly|third.*party.*account.*unusual|supplier.*access.*outside.*window|vendor.*access.*unauthori[sz]ed.*system|third.*party.*user.*anomalous.*activity|vendor.*account.*privilege.*escalation)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "Third-Party Risk",
    alertTitle: "SOAR: Third-Party Vendor Access Anomaly",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1078"],
  },

  // ── Specific Windows Registry Attacks ─────────────────────────────────────────
  {
    name: "Registry Persistence via Run Key Modification",
    description: "Detects new entries added to Windows Run/RunOnce registry keys for persistence.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(HKCU.*Software.*Microsoft.*Windows.*CurrentVersion.*Run.*new|HKLM.*CurrentVersion.*Run.*new.*value|Run.*registry.*key.*new.*entry|RunOnce.*registry.*persist|registry.*run.*key.*malware.*add|Run.*key.*suspicious.*entry.*add)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Persistence",
    alertTitle: "Registry Run Key Persistence Entry Added",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1547.001"],
  },
  {
    name: "Registry Modification to Disable Windows Defender",
    // The Exclusions branch: adding a path/process/extension under
    // HKLM\...\Windows Defender\Exclusions\* is the quiet form of the same
    // tampering — Defender stays "on" but no longer looks where the attacker
    // works. A Sysmon "Registry value set" on that tree carried no
    // disable/tamper token, so the efficacy scenario for it (T1112, Defender
    // exclusion added) fired no rule at all. `.{0,4}` bridges the backslash
    // between "Defender" and "Exclusions" without regex-escaping games.
    description: "Detects registry modifications to disable Windows Defender or quietly blind it by adding exclusions.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(DisableAntiSpyware.*1.*registry|DisableRealtimeMonitoring.*1.*registry|windows.*defender.*registry.*disable|HKLM.*Windows.*Defender.*disable.*registry|DisableRoutinelyTakingAction.*1|defender.*registry.*tamper|windows.?defender.{0,4}exclusions)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Defense Evasion",
    alertTitle: "Windows Defender Disabled via Registry",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1562.001", "T1112"],
  },
  {
    name: "RDP Enabled via Registry Modification",
    // fDenyTSConnections → 0 switches Remote Desktop ON. Attackers flip it
    // (reg.exe / PowerShell / Sysmon EID 13) right before lateral movement;
    // no shipped rule watched the value, so the efficacy scenario for it
    // (T1021.001) fired nothing. The value match is a whole zero token —
    // plain `0` or DWORD `0x00000000` — so setting it to 1 (disabling RDP,
    // the hardening direction) does not alert.
    description: "Detects Remote Desktop being enabled by clearing the fDenyTSConnections registry value.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)fDenyTSConnections\\D{0,40}[\\s(:=]0x?0{0,8}\\b" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "Remote Desktop Enabled via Registry",
    mitreTactics: ["TA0008", "TA0005"],
    mitreTechniqueIds: ["T1021.001", "T1112"],
  },

  // ── Network Security Monitoring ───────────────────────────────────────────────
  {
    name: "ARP Spoofing / ARP Cache Poisoning",
    description: "Detects ARP spoofing attacks that can enable man-in-the-middle attacks on local networks.",
    ruleType: "pattern_match",
    conditions: [
            // Survivor of a name-collision pair found by `npm run rules:names`. The
      // union keeps every alternative both sides had; the twin is retired so one
      // event raises one alert.
      { field: "message", operator: "regex", value: "(?i)(ARP[^\\n]{0,20}spoof|ARP[^\\n]{0,20}cache[^\\n]{0,20}poison|ARP[^\\n]{0,20}poison[^\\n]{0,20}MitM|gratuitous[^\\n]{0,20}ARP[^\\n]{0,30}(suspicious|anomal|flood)|ARP[^\\n]{0,20}flood|duplicate[^\\n]{0,20}IP[^\\n]{0,40}(different[^\\n]{0,10}MAC|anomal|conflict)|ARP[^\\n]{0,20}MAC[^\\n]{0,20}(mismatch|conflict))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Network Attack",
    alertTitle: "ARP Spoofing/Cache Poisoning Detected",
    mitreTactics: ["TA0011"],
    mitreTechniqueIds: ["T1557.002"],
  },
  // A second "DHCP Starvation Attack" lived here — same name, same technique, but
  // conclusion-shaped conditions ("DHCP.*starvation.*attack") that no server ever
  // emits, gated behind a 1000-event threshold that made it doubly unreachable.
  // Its whole strategy is now covered, and covered on real wire evidence, by the
  // distinct-MAC counter and the pool-exhausted rule in the network section
  // above, so it is removed rather than left as a dead duplicate for the name
  // resolver to rename and ship.
  {
    name: "OSPF Route Injection Attack",
    description: "Detects unauthorized OSPF route injections that could redirect enterprise traffic.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(OSPF.*route.*inject|OSPF.*unauthori[sz]ed.*LSA|OSPF.*neighbor.*spoof|OSPF.*route.*manipulate.*attack|OSPF.*poisoning.*detect|rogue.*OSPF.*router)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Network Attack",
    alertTitle: "OSPF Route Injection Attack Detected",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1565"],
  },
  {
    name: "NetBIOS/LLMNR Poisoning Attack",
    description: "Detects NetBIOS and LLMNR poisoning attacks used to capture credentials via Responder tool.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(LLMNR.*poison|NetBIOS.*poison|Responder.*tool.*detect|NBT-NS.*spoof|LLMNR.*credential.*capture|NetBIOS.*name.*poison|mDNS.*poison.*responder)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Credential Access",
    alertTitle: "LLMNR/NetBIOS Poisoning Attack Detected",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1557.001"],
  },
  {
    name: "IEEE 802.1X Authentication Bypass",
    description: "Detects attempts to bypass IEEE 802.1X network access control authentication.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(802\\.1X.*bypass|NAC.*802\\.1X.*bypass|EAP.*bypass.*detect|802\\.1X.*auth.*circumvent|network.*access.*control.*802\\.1X.*bypass|RADIUS.*802\\.1X.*bypass)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Initial Access",
    alertTitle: "IEEE 802.1X Network Access Control Bypass",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1078"],
  },

  // ── Specialized Windows Credential Attacks ────────────────────────────────────
  {
    name: "NTDS.dit Active Directory Database Theft",
    description: "Detects attempts to copy or extract the NTDS.dit file containing all Active Directory password hashes.",
    ruleType: "pattern_match",
    conditions: [
      // Survivor of the NTDS pair. One ntdsutil IFM raised three criticals (this,
      // its twin, and the SAM/NTDS rule); the twin is folded in here and the
      // SAM rule keeps its own scope.
      { field: "message", operator: "regex", value: "(?i)(ntds\\.dit|ntdsa\\.dll[^\\n]{0,20}copy|ntdsutil[^\\n]{0,60}(\\bifm|\\bsnapshot)|(\\bvss|\\bdiskshadow|volume shadow|shadow copy)[^\\n]{0,60}ntds|secretsdump|Active[^\\n]{0,10}Directory[^\\n]{0,10}database[^\\n]{0,20}(\\bsteal|\\btheft|\\bcopy|\\bextract)|domain[^\\n]{0,10}hashes[^\\n]{0,20}(\\bdump|\\bextract))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Credential Access",
    alertTitle: "NTDS.dit Active Directory Database Theft Attempt",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1003.003"],
  },
  {
    name: "LSASS Memory Dump via Comsvcs.dll",
    description: "Detects LSASS memory dumping via comsvcs.dll MiniDump method, a living-off-the-land credential theft technique.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(comsvcs.*dll.*MiniDump.*lsass|rundll32.*comsvcs.*mini.*dump|MiniDump.*lsass.*pid|comsvcs.*lsass.*credential.*dump|MiniDump.*lsass.*comsvcs)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Credential Access",
    alertTitle: "LSASS Memory Dump via comsvcs.dll Detected",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1003.001"],
  },
  {
    name: "Active Directory Recycle Bin Credential Recovery",
    description: "Detects unauthorized use of AD Recycle Bin to recover deleted privileged accounts or credentials.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(AD.*Recycle.*Bin.*recover.*account|Active.*Directory.*recycle.*bin.*privileged|Restore-ADObject.*privileged.*account|AD.*deleted.*object.*recover.*unauthori[sz]ed|recycle.*bin.*AD.*credential.*recover)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Credential Access",
    alertTitle: "AD Recycle Bin Used for Credential Recovery",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1078.002"],
  },

  // ── Extended Linux/Unix Attacks ───────────────────────────────────────────────
  {
    name: "Sudo Rights Abuse for Privilege Escalation",
    description: "Detects abuse of sudo privileges to run commands as root beyond authorized scope.",
    ruleType: "pattern_match",
    conditions: [
      // Was seven `sudo.*<verdict>` phrasings. Sudo abuse is visible in the
      // command line: `sudo -l` enumeration, a NOPASSWD ALL entry appearing in
      // sudoers, or one of the GTFOBins shells — find -exec, awk BEGIN{system(),
      // vim -c, less, env, nice, tee. `sudo apt-get update` stays quiet.
      { field: "message", operator: "regex", value: "(?i)(sudo[^\\n]{0,20}-l\\b|NOPASSWD[\\s:]{0,3}ALL|\\bGTFOBins\\b|sudo[^\\n]{0,20}(find|vim?|less|more|awk|nmap|perl|python[0-9]?|ruby|env|nice|tee|man)\\b[^\\n]{0,60}(-exec|BEGIN\\{|!\\/bin\\/|-c\\s|system\\()|(visudo|sudoers)[^\\n]{0,60}(ALL[\\s:=)]{0,3}ALL|NOPASSWD))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Privilege Escalation",
    alertTitle: "Sudo Rights Abuse for Privilege Escalation",
    mitreTactics: ["TA0004"],
    mitreTechniqueIds: ["T1548.003"],
  },
  {
    name: "Linux Kernel Exploit Detected",
    description: "Detects kernel exploitation attempts on Linux systems including dirty cow, dirty pipe, and similar local privilege escalation.",
    ruleType: "pattern_match",
    conditions: [
      // Nearly every branch waited for a product to state a conclusion, so the
      // rule's real coverage was a sliver of what its name promised. What the
      // system actually records is added; the verdict branches stay, because a
      // product that genuinely does say it is real evidence.
      //
      // 2.1122.0 folded in the RAW evidence for the two exploits this rule
      // previously knew only by name, and the gap was real: a PwnKit run writes
      // "SHELL variable was not found" to auth.log and never writes the word
      // PwnKit, and Looney Tunables travels as a GLIBC_TUNABLES environment
      // string on an suid execve. Both were measured missing before the fold.
      // io_uring and ksmbd join nf_tables as the modules a 2023-2025 LPE lands
      // in. The material came from "Kernel Exploit for Local Privilege
      // Escalation", retired into this rule rather than shipped beside it.
      { field: "message", operator: "regex", value: "(?i)(dirty[\\s_-]?(cow|pipe|cred)|\\bPwnKit\\b|Looney[\\s_-]?Tunables|baron[\\s_-]?samedit|pkexec[^\\n]{0,130}(SHELL variable was not found|GCONV_PATH=)|GLIBC_TUNABLES=[^\\n]{0,60}glibc\\.malloc\\.(tcache|mxfast)|CVE-201[6-9]-\\d{4,5}[^\\n]{0,20}kernel|CVE-202[0-9]-(5195|0847|4034|4911|1086|3269|32233|2588)|\\b(nf_tables|io_uring|ksmbd)\\b[^\\n]{0,30}(exploit|UAF|use-after-free)|kernel[^\\n]{0,20}(BUG:|Oops:|general protection fault)|(setuid|commit_creds|prepare_kernel_cred)[^\\n]{0,30}(exploit|shell|root))" },
      // The CVE branches are the reason this exclusion exists. A vulnerability
      // scanner reporting CVE-2021-4034 writes the same number as an intrusion
      // does, and calling a REMEDIATED host compromised costs an analyst more
      // than a missed alert on a patched box would have. Nothing a kernel oops
      // or an execve record contains is affected.
      { field: "message", operator: "not_regex", value: "(?i)(remediat|\\bpatched\\b|not vulnerable|no longer vulnerable|vulnerability (?:report|assessment|scan)|compliance (?:report|scan)|false positive)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Privilege Escalation",
    alertTitle: "Linux Kernel Privilege Escalation Exploit",
    mitreTactics: ["TA0004"],
    mitreTechniqueIds: ["T1068"],
  },
  {
    name: "Linux /tmp Directory Execution",
    description: "Detects execution of binaries from /tmp or other world-writable directories, common in malware.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(/tmp/.*execute|/tmp/.*\\.sh.*exec|/var/tmp/.*exec.*binary|/tmp/.*compiled.*exec|process.*exec.*from.*/tmp|/dev/shm/.*execute|/tmp/.*dropper.*exec)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Execution",
    alertTitle: "Binary Executed from /tmp or World-Writable Directory",
    mitreTactics: ["TA0002"],
    mitreTechniqueIds: ["T1059.004"],
  },
  {
    name: "SSH Daemon Configuration Modification",
    description: "Detects unauthorized modifications to SSH daemon configuration that could weaken authentication.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(sshd_config.*modify.*unauthori[sz]ed|PermitRootLogin.*yes.*set|PasswordAuthentication.*yes.*change|sshd.*config.*tamper|SSH.*config.*weakened|sshd_config.*unauthori[sz]ed.*write|AllowUsers.*sshd.*config.*change)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Defense Evasion",
    alertTitle: "SSH Daemon Configuration Weakened",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1556.001"],
  },
  {
    name: "Systemd Service Unit File Backdoor",
    description: "Detects creation of malicious systemd service unit files for persistence on Linux systems.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(systemd.*service.*unit.*malicious|/etc/systemd/system.*new.*suspicious|systemctl.*enable.*new.*service.*suspicious|systemd.*unit.*backdoor|systemd.*service.*persist.*malware|/lib/systemd/system.*malicious)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Persistence",
    alertTitle: "Malicious Systemd Service Unit File Created",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1543.002"],
  },

  // ── Advanced C2 Communication Techniques ──────────────────────────────────────
  {
    name: "C2 via Microsoft Graph API",
    description: "Detects C2 communication using Microsoft Graph API to blend with legitimate O365 traffic.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(Microsoft.*Graph.*API.*C2|graph\\.microsoft\\.com.*C2|MS.*Graph.*API.*command.*control|graph.*API.*malware.*beacon|Office365.*Graph.*C2.*evade|graph.*api.*covert.*channel)" },
    ],
    ruleLogic: { threshold: 5 },
    timeWindowMinutes: 15,
    outputSeverity: "high",
    outputCategory: "Command and Control",
    alertTitle: "C2 Communication via Microsoft Graph API",
    mitreTactics: ["TA0011"],
    mitreTechniqueIds: ["T1102.002"],
  },
  {
    name: "C2 via Slack/Teams API",
    description: "Detects malware using Slack or Microsoft Teams APIs as C2 communication channels.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(Slack.*API.*C2|Teams.*API.*command.*control|slack.*bot.*C2.*malware|teams.*webhook.*C2|slack.*token.*C2.*channel|ms.*teams.*C2.*detect|slack.*malware.*beacon)" },
    ],
    ruleLogic: { threshold: 5 },
    timeWindowMinutes: 15,
    outputSeverity: "high",
    outputCategory: "Command and Control",
    alertTitle: "C2 via Collaboration Platform (Slack/Teams) API",
    mitreTactics: ["TA0011"],
    mitreTechniqueIds: ["T1102.002"],
  },
  {
    name: "C2 via Discord Webhook",
    description: "Detects malware using Discord webhooks as command and control communication channels.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(discord.*webhook.*C2|discord.*webhook.*malware|discordapp.*com.*api.*webhook.*C2|discord.*channel.*command.*control|discord.*webhook.*steal.*data|discord.*C2.*bot.*detect)" },
    ],
    ruleLogic: { threshold: 3 },
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "Command and Control",
    alertTitle: "Malware C2 via Discord Webhook Detected",
    mitreTactics: ["TA0011"],
    mitreTechniqueIds: ["T1102.001"],
  },
  {
    name: "C2 via GitHub Issues/Gists",
    description: "Detects malware using GitHub Issues, Gists, or repositories as C2 dead drop command channels.",
    ruleType: "pattern_match",
    conditions: [
      // A dead-drop resolver leaves a request to a raw gist or the GitHub API from
      // something that is not a browser. "github … C2" is the analyst's summary
      // written after the fact. A developer browsing github.com over CONNECT, and
      // a git clone, both stay quiet.
      { field: "message", operator: "regex", value: "(?i)(gist\\.githubusercontent\\.com|gist\\.github\\.com/[^\\n]{0,60}/raw|raw\\.githubusercontent\\.com[^\\n]{0,120}(python-requests|curl/|Go-http-client|\\bpowershell|\\bWinHttp)|api\\.github\\.com/(\\bgists|repos/[^\\n]{0,40}/issues)[^\\n]{0,120}(python-requests|curl/|Go-http-client|\\bpowershell)|github[^\\n]{0,20}(\\bgist|\\bissue|\\brepo)[^\\n]{0,20}(dead[\\s-]?drop|\\bc2|\\bbeacon))" },
    ],
    ruleLogic: { threshold: 5 },
    timeWindowMinutes: 15,
    outputSeverity: "high",
    outputCategory: "Command and Control",
    alertTitle: "C2 Dead Drop via GitHub Gist/Issues Detected",
    mitreTactics: ["TA0011"],
    mitreTechniqueIds: ["T1102.001"],
  },
  {
    name: "C2 via Cloud Storage (S3/Blob/GCS)",
    description: "Detects malware using cloud storage services as C2 communication channels or dead drops.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(S3.*bucket.*C2.*dead.*drop|Azure.*blob.*C2.*malware|GCS.*bucket.*command.*control|cloud.*storage.*C2.*channel|S3.*presigned.*url.*C2|cloud.*object.*storage.*C2.*detect)" },
    ],
    ruleLogic: { threshold: 5 },
    timeWindowMinutes: 15,
    outputSeverity: "high",
    outputCategory: "Command and Control",
    alertTitle: "Malware C2 via Cloud Storage Dead Drop",
    mitreTactics: ["TA0011"],
    mitreTechniqueIds: ["T1102.001"],
  },

  // ── Multi-Cloud Security ──────────────────────────────────────────────────────
  {
    name: "Cross-Cloud Lateral Movement",
    description: "Detects lateral movement between cloud environments (AWS to Azure, Azure to GCP) using shared credentials or misconfigurations.",
    ruleType: "pattern_match",
    conditions: [
      // Rewritten on real evidence, and absorbs "Multi-Cloud Privilege Escalation
      // Chain" -- two prose chains for one technique. The pivot between clouds runs
      // over federation, and CloudTrail records exactly which: AssumeRoleWithWebIdentity
      // carrying an issuer that belongs to another provider. That issuer URL is the
      // detection, and it is in the event.
      { field: "message", operator: "regex", value: "(?i)((AssumeRoleWithWebIdentity|AssumeRoleWithSAML)[^\\n]{0,220}(sts\\.windows\\.net|login\\.microsoftonline|accounts\\.google\\.com|token\\.actions\\.githubusercontent)|(workload[\\s_-]?identity[\\s_-]?federation|OIDC[\\s_-]?federat\\w{0,3})[^\\n]{0,70}(assume|token[\\s_-]?exchange|impersonat)|cross[\\s_-]?cloud[^\\n]{0,50}(lateral|pivot|credential[\\s_-]?reuse)|(AWS|Azure|GCP)[^\\n]{0,30}(credential|token)[^\\n]{0,40}(used|replay)[^\\n]{0,40}(Azure|AWS|GCP))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 10,
    outputSeverity: "critical",
    outputCategory: "Lateral Movement",
    alertTitle: "Cross-Cloud Lateral Movement Detected",
    mitreTactics: ["TA0008"],
    mitreTechniqueIds: ["T1550"],
  },
  {
    name: "Cloud Workload Identity Token Theft",
    description: "Detects theft of workload identity tokens (AWS instance profiles, Azure managed identities, GCP workload identity).",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(workload.*identity.*token.*steal|instance.*profile.*credential.*theft|managed.*identity.*token.*steal|GCP.*workload.*identity.*abuse|Azure.*managed.*identity.*token.*exfil|AWS.*instance.*profile.*credential.*steal)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Credential Access",
    alertTitle: "Cloud Workload Identity Token Theft",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1552.005"],
  },
  {
    name: "Terraform/IaC Code Injection Attack",
    description: "Detects malicious code injection into Infrastructure-as-Code pipelines (Terraform, CloudFormation, Pulumi).",
    ruleType: "pattern_match",
    conditions: [
      // Rewritten on real evidence. Infrastructure-as-code is code, and Terraform has
      // two features that run it: a local-exec provisioner and an external data
      // source. Both appear verbatim in a plan or an apply log, and a module sourced
      // from an arbitrary GitHub account is how someone else's code gets in.
      { field: "message", operator: "regex", value: "(?i)((terraform|opentofu)[^\\n]{0,70}(provisioner[^\\n]{0,10}local-exec|remote-exec|external[\\s_-]?data[\\s_-]?source)|provisioner[^\\n]{0,14}local-exec[^\\n]{0,80}(curl|wget|\\bbash\\b|sh\\s-c|powershell|base64)|(data[\\s_.]external|external[\\s_-]?program)[^\\n]{0,60}(curl|\\bbash\\b|python|\\bsh\\b)|module[^\\n]{0,14}source[^\\n]{0,60}(github\\.com\\/[^\\n\\/]{1,30}\\/|http:\\/\\/)|(pulumi|cloudformation|\\bARM\\b[\\s_-]?template)[^\\n]{0,60}(inject|arbitrary[\\s_-]?command))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Supply Chain",
    alertTitle: "IaC Pipeline Code Injection Attack",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1195"],
  },

  // ── Advanced Persistence Mechanisms ───────────────────────────────────────────
  {
    name: "Scheduled Task with Encoded Command",
    description: "Detects scheduled tasks running encoded PowerShell or other obfuscated commands.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(schtasks.*EncodedCommand|scheduled.*task.*powershell.*-enc|Task.*Scheduler.*base64.*command|schtasks.*powershell.*-e.*anomaly|scheduled.*task.*obfuscated.*command|schtasks.*-enc.*payload)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Persistence",
    alertTitle: "Scheduled Task with Encoded/Obfuscated Command",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1053.005"],
  },
  {
    name: "Group Policy Object Modification for Persistence",
    description: "Detects unauthorized GPO modifications used to push malicious configurations or scripts across a domain.",
    ruleType: "pattern_match",
    conditions: [
      // Group Policy is edited through the DIRECTORY. Windows logs 5136 against
      // the GPO's own object, and the policy itself lands in SYSVOL as scripts and
      // Registry.pol. None of that carries the word "malicious", which is what all
      // seven branches were waiting for — so the single most durable domain
      // persistence there is had no working detection.
      { field: "message", operator: "regex", value: "(?i)((?:^|[^\\d])5136\\b[^\\n]{0,200}(groupPolicyContainer|gPCFileSysPath|gPCMachineExtensionNames)|SYSVOL[^\\n]{0,160}(\\bMachine|\\bUser)\\\\{1,2}(Scripts|Preferences|Registry\\.pol)|gPCFileSysPath|Registry\\.pol\\b|(New-GPO|Set-GPRegistryValue|New-GPLink|Set-GPLink|Set-GPPrefRegistryValue|Backup-GPO)\\b|(?:^|[^\\d])(4739|5137|5141)\\b[^\\n]{0,160}(groupPolicyContainer|Group Policy))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Persistence",
    alertTitle: "Group Policy Object Modified for Persistence",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1484.001"],
  },
  {
    name: "IIS Module/Handler Backdoor",
    description: "Detects installation of malicious IIS modules or handlers for web server persistence and credential theft.",
    ruleType: "pattern_match",
    conditions: [
      // Rewritten on real evidence. A native IIS module runs inside w3wp for every
      // request and survives reboots, which is why it is a favourite web-server
      // backdoor. Installing one is an appcmd invocation or an edit to
      // applicationHost.config's globalModules section, and both are logged.
      { field: "message", operator: "regex", value: "(?i)(appcmd(\\.exe)?[^\\n]{0,60}(install|add)[^\\n]{0,30}module|applicationHost\\.config[^\\n]{0,80}(globalModules|<modules)[^\\n]{0,60}(add|image)|(gacutil|regsvr32)[^\\n]{0,60}inetsrv|IIS[^\\n]{0,40}(native[\\s_-]?module|handler)[^\\n]{0,50}(unsigned|unexpected|unknown|backdoor)|web\\.config[^\\n]{0,60}(httpHandler|add[^\\n]{0,20}verb)[^\\n]{0,60}(\\.asmx|\\.ashx|assembly))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Persistence",
    alertTitle: "Malicious IIS Module/Handler Installed",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1505.004"],
  },
  {
    name: "Office Template Macro Persistence",
    description: "Detects Office template files modified to contain macros for user-triggered persistence.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(office.*template.*macro.*persist|Normal\\.dotm.*macro.*modify|excel.*Personal\\.xlsb.*macro|office.*startup.*template.*macro|word.*template.*macro.*backdoor|dotm.*template.*malicious.*macro)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Persistence",
    alertTitle: "Office Template Macro Persistence Established",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1137.001"],
  },

  // ── Extended Impact Techniques ────────────────────────────────────────────────
  {
    name: "Website Defacement Attempt",
    description: "Detects attempts to deface web content by modifying web server files or injecting content.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(website.*defacement|web.*shell.*deface|web.*content.*unauthori[sz]ed.*replace|index\\.html.*overwrite.*detect|web.*defacement.*hacked|webserver.*content.*modify.*unauthori[sz]ed)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Impact",
    alertTitle: "Website Defacement Attempt Detected",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1491.002"],
  },
  {
    name: "Backup System Destruction",
    description: "Detects destruction or corruption of backup systems to maximize ransomware impact.",
    ruleType: "pattern_match",
    conditions: [
      // Was `backup.*system.*destroy` and five more phrasings of the same verdict.
      // Destroying backups is the step before encryption, and it is loud: the
      // shadow-copy and catalog deletions, the vendor CLIs that unregister a job
      // (Veeam, Commvault, NetBackup, Rubrik, Cohesity), an expiry forced to
      // zero, and immutability being switched off on a hardened repository. A
      // backup completing, or retention ageing points out, stays quiet.
      // Was `backup.*system.*destroy` and five more phrasings of the same
      // verdict. Now reads the backup PRODUCT being attacked: a Veeam/Commvault/
      // NetBackup/Rubrik/Cohesity job or repository deleted, Remove-VBRBackup,
      // an expiry forced to zero, immutability switched off on a hardened
      // repository. vssadmin and wbadmin are deliberately NOT here — "Shadow
      // Copy Deletion" owns Windows local recovery, and carrying both meant one
      // ransomware precursor raised two criticals.
      { field: "message", operator: "regex", value: "(?i)(Remove-VBR\\w{0,12}|bpexpdate[^\\n]{0,30}-d\\s{0,2}0\\b|(veeam|commvault|networker|netbackup|rubrik|cohesity|acronis|datto)[^\\n]{0,60}(backup|repositor|job)[^\\n]{0,40}(delet|destroy|purg|wipe|unregister)|immutab\\w{0,6}[^\\n]{0,30}(disabl|remov|turned?[\\s_-]?off)|backup[^\\n]{0,30}(repositor|catalog)[^\\n]{0,30}(delet|format|wipe))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Impact",
    alertTitle: "Backup System Destruction Detected",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1490"],
  },
  {
    name: "Database Encryption by Ransomware",
    description: "Detects ransomware encrypting database files including MDF, LDF, MYD, IBD file types.",
    ruleType: "pattern_match",
    conditions: [
      // Was `.mdf.*encrypt.*ransomware` — the log has to volunteer the word
      // "ransomware". A database being encrypted looks like a rename: the data
      // files (.mdf, .ldf, .ibd, .myd) gaining an extension, or a ransom note
      // dropped in the data directory. A backup of the same .mdf stays quiet.
      { field: "message", operator: "regex", value: "(?i)((\\.mdf|\\.ldf|\\.ndf|\\.ibd|\\.frm|\\.myd|\\.dbf)[^\\n]{0,40}(renamed|encrypted|\\.locked|\\.crypt)|(renam|encrypt)\\w{0,4}[^\\n]{0,40}(\\.mdf|\\.ldf|\\.ibd|\\.myd)|ransom[\\s_-]?note[^\\n]{0,60}(MSSQL|data[\\s_-]?director|PGDATA|mysql)|mass[\\s_-]?(rename|encrypt)[^\\n]{0,40}database)" },
    ],
    ruleLogic: { threshold: 3 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Ransomware",
    alertTitle: "Database Files Encrypted by Ransomware",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1486"],
  },
  {
    name: "NAS/File Server Ransomware Encryption",
    description: "Detects ransomware encrypting NAS or file server shares at high speed.",
    ruleType: "threshold",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(NAS.*file.*encrypt.*bulk|file.*server.*share.*encrypt.*ransomware|SMB.*share.*file.*encrypt.*rapid|CIFS.*share.*mass.*encrypt|network.*share.*file.*modify.*rapid.*bulk|NAS.*share.*ransomware)" },
    ],
    ruleLogic: { threshold: 500 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Ransomware",
    alertTitle: "NAS/File Server Ransomware Encryption In Progress",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1486"],
  },

  // ── Security Tool Integration ─────────────────────────────────────────────────
  {
    name: "CrowdStrike Falcon Critical Prevention",
    description: "Detects critical prevention actions by CrowdStrike Falcon EDR requiring SOC investigation.",
    ruleType: "pattern_match",
    conditions: [
      // PatternDisposition is what a Falcon detection actually carries -- the field that says whether the sensor blocked, killed or merely watched. FalconHostLink and the CrowdStrike|FalconHost CEF header are unique to this product. The severity branch requires a detection field beside it so a stray `Severity: High` from another product cannot claim to be a Falcon prevention.
      { field: "message", operator: "regex", value: "(?i)(PatternDispositionDescription[^\\n]{0,80}(?:blocked|terminated|quarantined|prevented|killed)|\\bPatternDispositionValue\\b|CrowdStrike\\|FalconHost|\\bFalconHostLink\\b|(?:SeverityName|Severity)[\"'\\s:=]{1,4}\"?(?:Critical|High|[45])\\b[^\\n]{0,90}(?:DetectName|DetectDescription|Technique|Objective)|DetectName[\"'\\s:=]{1,4}\"?[^\\n]{0,60}(?:Credential|Ransom|Exploit|Malware|Injection))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Malware",
    alertTitle: "CrowdStrike Falcon Critical Prevention Alert",
    mitreTactics: ["TA0002"],
    mitreTechniqueIds: ["T1204"],
  },
  {
    name: "Microsoft Defender for Endpoint Critical Alert",
    description: "Detects Microsoft Defender for Endpoint critical severity alerts requiring SOC response.",
    ruleType: "pattern_match",
    conditions: [
      // ServiceSource and DetectionSource are the Defender XDR schema columns that name the sensor; ThreatFamilyName is the malware name it assigns. Event IDs 1116 and 1117 are the on-box Windows Defender Operational log, which is what a small estate forwards when it has no XDR licence at all -- that half of the estate had no coverage here before. AlertSeverity alone is not enough and has to sit near the word Defender, because Sentinel writes that column for every connected product.
      { field: "message", operator: "regex", value: "(?i)(ServiceSource[\"'\\s:=]{1,4}\"?Microsoft Defender for Endpoint|DetectionSource[\"'\\s:=]{1,4}\"?(?:WindowsDefenderAtp|WindowsDefenderAv|AntivirusDetection|CustomDetection|SmartScreen|EDR)\\b|\\bThreatFamilyName\\b|Defender[^\\n]{0,80}AlertSeverity[\"'\\s:=]{1,4}\"?(?:High|Critical)\\b|AlertSeverity[\"'\\s:=]{1,4}\"?(?:High|Critical)\\b[^\\n]{0,80}Defender|\\b111[67]\\b[^\\n]{0,70}(?:malware|unwanted software|Defender)[^\\n]{0,40}(?:detect|action))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Malware",
    alertTitle: "Microsoft Defender for Endpoint Critical Alert",
    mitreTactics: ["TA0002"],
    mitreTechniqueIds: ["T1204"],
  },
  {
    name: "Palo Alto Cortex XDR High Severity Incident",
    description: "Detects high severity incidents from Palo Alto Cortex XDR requiring analyst investigation.",
    ruleType: "pattern_match",
    conditions: [
      // Cortex writes its severity as an enum, not an adjective: SEV_040_HIGH and SEV_050_CRITICAL are literal strings in the alert payload and in the syslog forwarder's output. xdr_url and action_pretty are equally unique to this product. Every branch here is a token no other vendor emits, which is what the prose it replaces was reaching for and never got.
      { field: "message", operator: "regex", value: "(?i)(Palo Alto Networks\\|Cortex XDR|\\bSEV_0[45]0?_?(?:HIGH|CRITICAL)\\b|severity[\"'\\s:=]{1,4}\"?SEV_0[45]|\\bxdr_url\\b|action_pretty[\"'\\s:=]{1,4}\"?[^\\n]{0,30}(?:Blocked|Prevented|Partially Blocked)|Cortex XDR[^\\n]{0,70}(?:alert_name|alert_category|mitre_tactic|agent_hostname))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Malware",
    alertTitle: "Palo Alto Cortex XDR High Severity Incident",
    mitreTactics: ["TA0002"],
    mitreTechniqueIds: ["T1204"],
  },
  {
    name: "Splunk SIEM Correlation Rule Alert",
    description: "Detects critical Splunk SIEM correlation rule alerts being forwarded to ExSIEM for correlation.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(Splunk.*correlation.*rule.*critical|Splunk.*notable.*event.*critical|Splunk.*ES.*critical.*alert|Splunk.*Enterprise.*Security.*alert|Splunk.*risk.*score.*high.*critical)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Correlation",
    alertTitle: "Splunk SIEM Critical Correlation Rule Alert",
    mitreTactics: ["TA0002"],
    mitreTechniqueIds: ["T1204"],
  },

  // ── Operational Technology / ICS Extended ────────────────────────────────────
  {
    name: "Historian Server Unauthorized Data Access",
    description: "Detects unauthorized access to OT/ICS historian servers containing process data time series.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(historian.*server.*unauthori[sz]ed.*access|OSIsoft.*PI.*unauthori[sz]ed|Wonderware.*historian.*unauthori[sz]ed|AVEVA.*historian.*breach|OPC.*historian.*unauthori[sz]ed.*query|process.*historian.*data.*exfil)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "ICS/OT",
    alertTitle: "OT Historian Server Unauthorized Access",
    mitreTactics: ["TA0009"],
    mitreTechniqueIds: ["T1213"],
  },
  {
    name: "Engineering Workstation Compromise",
    description: "Detects compromise of OT/ICS engineering workstations used to configure industrial control systems.",
    ruleType: "pattern_match",
    conditions: [
      // Was `engineering.*workstation.*malware`. An EWS is identifiable by what
      // runs on it — TIA Portal, Step 7, RSLogix, Studio 5000, CODESYS, WinCC —
      // so the rule reads one of those spawning a shell or being injected into.
      // An engineer saving a project stays quiet.
      { field: "message", operator: "regex", value: "(?i)((TIA[\\s_-]?Portal|Step[\\s_-]?7|RSLogix|Studio[\\s_-]?5000|Unity[\\s_-]?Pro|CODESYS|WinCC|SIMATIC)[^\\n]{0,60}(cmd\\.exe|powershell|spawn|inject|unauthori[sz]|malware|beacon)|engineering[\\s_-]?workstation[^\\n]{0,60}(malware|compromis|beacon|\\bc2\\b|unauthori[sz]|ransomware)|\\bEWS\\b[^\\n]{0,40}(malware|compromis|beacon|unauthori[sz]))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "ICS/OT",
    alertTitle: "OT Engineering Workstation Compromised",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1199"],
  },
  {
    name: "Safety Instrumented System (SIS) Attack",
    description: "Detects attacks against Safety Instrumented Systems (SIS) similar to TRITON/TRISIS malware.",
    ruleType: "pattern_match",
    conditions: [
      // Nearly every branch waited for a product to state a conclusion, so the
      // rule's real coverage was a sliver of what its name promised. What the
      // system actually records is added; the verdict branches stay, because a
      // product that genuinely does say it is real evidence.
      { field: "message", operator: "regex", value: "(?i)(\\bTRITON\\b|\\bTRISIS\\b|\\bHATMAN\\b|Triconex|TriStation|\\bSIS\\b[^\\n]{0,30}(attack|tamper|bypass|unauthori[sz]|program[\\s_-]?mode)|safety[\\s_-]?(instrumented[\\s_-]?system|controller)[^\\n]{0,40}(attack|tamper|bypass|unauthori[sz]|disabl|write)|key[\\s_-]?switch[^\\n]{0,24}PROGRAM|\\bSIL[\\s_-]?[1-4]\\b[^\\n]{0,30}(bypass|disabl|compromis))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "ICS/OT",
    alertTitle: "Safety Instrumented System (SIS) Attack Detected",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1489"],
  },
  {
    name: "OPC-UA Protocol Exploitation",
    description: "Detects exploitation of OPC-UA (Unified Architecture) protocol vulnerabilities in industrial environments.",
    ruleType: "pattern_match",
    conditions: [
      // Every branch of this rule needed the log to state a CONCLUSION —
      // `.*unauthorized`, `.*anomaly`, `.*detect`, `.*exploit`. No device on
      // this protocol describes its own traffic that way, so the rule could
      // not fire on a real estate however the attack went. The reachability
      // audit passed it because a record built from the rule's own conditions
      // contains the verdict word — that is the gap a per-BRANCH sweep closes
      // and a whole-rule one does not.
      //
      // The verdict branches STAY: a product that genuinely does say this is
      // real evidence. What is added is what the protocol actually puts on the
      // wire, so the rule no longer depends on somebody else's conclusion.
      { field: "message", operator: "regex", value: "(?i)(opc[\\s_-]?ua[^\\n]{0,40}(exploit|unauthori[sz]|anonymous|WriteRequest|CreateSession|ActivateSession|SecurityPolicy[^\\n]{0,10}None)|opc\\.tcp://|\\b4840\\b[^\\n]{0,40}(opc|session|write)|(ActivateSession|CreateSession)[^\\n]{0,40}(Anonymous|None\\b)|OPCUA[^\\n]{0,30}(certificate[^\\n]{0,20}(reject|invalid)|BadUserAccessDenied))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "ICS/OT",
    alertTitle: "OPC-UA Protocol Exploitation Detected",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1190"],
  },
];
