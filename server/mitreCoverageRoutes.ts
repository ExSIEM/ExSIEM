import { sql, eq } from "drizzle-orm";
import { rollUpToGrid, canonicalTechniqueId } from "./mitreTechniqueIds";
import { db } from "./db";
import { correlationRules, tenants } from "@shared/schema";
import { isAuthenticated } from "./auth";
import { enforceTenantIsolation, requestTenantId } from "./security";
import { CacheService } from "./cacheService";
import { createChildLogger } from "./logger";
import type { Express, Request, Response } from "express";
import { computeDataSourceCoverage, type CoverageStatus } from "./detectionCoverage";
import {
  buildNavigatorLayer,
  navigatorLayerFilename,
  navigatorStatusFor,
  type NavigatorLayerTechniqueInput,
} from "./attackNavigatorLayer";

const mitreLog = createChildLogger("mitre-coverage");

// ─── MITRE ATT&CK Framework Inline (all 14 tactics + ~200 techniques) ────────

export interface MitreTechnique {
  id: string;
  name: string;
}

export interface MitreTactic {
  id: string;
  name: string;
  techniques: MitreTechnique[];
}

// Exported so the endpoint-agent coverage map (server/agentAttackCoverage.ts)
// reuses the SAME technique catalog — identical ids/names/tactics as the
// manager-rule coverage view, keeping the two heatmaps consistent.
export const MITRE_FRAMEWORK: MitreTactic[] = [
  {
    id: "TA0001",
    name: "Initial Access",
    techniques: [
      { id: "T1566",     name: "Phishing" },
      { id: "T1566.001", name: "Spearphishing Attachment" },
      { id: "T1566.002", name: "Spearphishing Link" },
      { id: "T1566.003", name: "Spearphishing via Service" },
      { id: "T1190",     name: "Exploit Public-Facing App" },
      { id: "T1133",     name: "External Remote Services" },
      { id: "T1200",     name: "Hardware Additions" },
      { id: "T1091",     name: "Replication Through Removable Media" },
      { id: "T1195",     name: "Supply Chain Compromise" },
      { id: "T1195.001", name: "Compromise Software Dependencies" },
      { id: "T1195.002", name: "Compromise Software Supply Chain" },
      { id: "T1195.003", name: "Compromise Hardware Supply Chain" },
      { id: "T1199",     name: "Trusted Relationship" },
      { id: "T1078",     name: "Valid Accounts" },
      { id: "T1078.001", name: "Default Accounts" },
      { id: "T1078.002", name: "Domain Accounts" },
      { id: "T1078.003", name: "Local Accounts" },
      { id: "T1078.004", name: "Cloud Accounts" },
    ],
  },
  {
    id: "TA0002",
    name: "Execution",
    techniques: [
      { id: "T1059",     name: "Command and Scripting Interpreter" },
      { id: "T1059.001", name: "PowerShell" },
      { id: "T1059.002", name: "AppleScript" },
      { id: "T1059.003", name: "Windows Command Shell" },
      { id: "T1059.004", name: "Unix Shell" },
      { id: "T1059.005", name: "Visual Basic" },
      { id: "T1059.006", name: "Python" },
      { id: "T1059.007", name: "JavaScript" },
      { id: "T1059.008", name: "Network Device CLI" },
      { id: "T1203",     name: "Exploitation for Client Execution" },
      { id: "T1559",     name: "Inter-Process Communication" },
      { id: "T1106",     name: "Native API" },
      { id: "T1053",     name: "Scheduled Task/Job" },
      { id: "T1053.002", name: "At" },
      { id: "T1053.005", name: "Scheduled Task" },
      { id: "T1053.006", name: "Systemd Timers" },
      { id: "T1129",     name: "Shared Modules" },
      { id: "T1072",     name: "Software Deployment Tools" },
      { id: "T1569",     name: "System Services" },
      { id: "T1204",     name: "User Execution" },
      { id: "T1047",     name: "Windows Management Instrumentation" },
    ],
  },
  {
    id: "TA0003",
    name: "Persistence",
    techniques: [
      { id: "T1098",     name: "Account Manipulation" },
      { id: "T1098.001", name: "Additional Cloud Credentials" },
      { id: "T1098.002", name: "Additional Email Delegate Permissions" },
      { id: "T1197",     name: "BITS Jobs" },
      { id: "T1547",     name: "Boot or Logon Autostart Execution" },
      { id: "T1547.001", name: "Registry Run Keys / Startup Folder" },
      { id: "T1547.004", name: "Winlogon Helper DLL" },
      { id: "T1037",     name: "Boot or Logon Initialization Scripts" },
      { id: "T1176",     name: "Browser Extensions" },
      { id: "T1554",     name: "Compromise Client Software Binary" },
      { id: "T1136",     name: "Create Account" },
      { id: "T1136.001", name: "Local Account" },
      { id: "T1136.002", name: "Domain Account" },
      { id: "T1136.003", name: "Cloud Account" },
      { id: "T1543",     name: "Create or Modify System Process" },
      { id: "T1546",     name: "Event Triggered Execution" },
      { id: "T1133",     name: "External Remote Services" },
      { id: "T1574",     name: "Hijack Execution Flow" },
      { id: "T1525",     name: "Implant Internal Image" },
      { id: "T1556",     name: "Modify Authentication Process" },
      { id: "T1137",     name: "Office Application Startup" },
      { id: "T1505",     name: "Server Software Component" },
      { id: "T1078",     name: "Valid Accounts" },
    ],
  },
  {
    id: "TA0004",
    name: "Privilege Escalation",
    techniques: [
      { id: "T1548",     name: "Abuse Elevation Control Mechanism" },
      { id: "T1548.001", name: "Setuid and Setgid" },
      { id: "T1548.002", name: "Bypass User Account Control" },
      { id: "T1548.003", name: "Sudo and Sudo Caching" },
      { id: "T1134",     name: "Access Token Manipulation" },
      { id: "T1134.001", name: "Token Impersonation/Theft" },
      { id: "T1134.002", name: "Create Process with Token" },
      { id: "T1547",     name: "Boot or Logon Autostart Execution" },
      { id: "T1037",     name: "Boot or Logon Initialization Scripts" },
      { id: "T1543",     name: "Create or Modify System Process" },
      { id: "T1484",     name: "Domain Policy Modification" },
      { id: "T1611",     name: "Escape to Host" },
      { id: "T1546",     name: "Event Triggered Execution" },
      { id: "T1068",     name: "Exploitation for Privilege Escalation" },
      { id: "T1574",     name: "Hijack Execution Flow" },
      { id: "T1055",     name: "Process Injection" },
      { id: "T1055.001", name: "Dynamic-link Library Injection" },
      { id: "T1055.002", name: "Portable Executable Injection" },
      { id: "T1053",     name: "Scheduled Task/Job" },
      { id: "T1078",     name: "Valid Accounts" },
    ],
  },
  {
    id: "TA0005",
    name: "Defense Evasion",
    techniques: [
      { id: "T1548",     name: "Abuse Elevation Control Mechanism" },
      { id: "T1134",     name: "Access Token Manipulation" },
      { id: "T1197",     name: "BITS Jobs" },
      { id: "T1622",     name: "Debugger Evasion" },
      { id: "T1140",     name: "Deobfuscate/Decode Files or Info" },
      { id: "T1610",     name: "Deploy Container" },
      { id: "T1006",     name: "Direct Volume Access" },
      { id: "T1484",     name: "Domain Policy Modification" },
      { id: "T1480",     name: "Execution Guardrails" },
      { id: "T1211",     name: "Exploitation for Defense Evasion" },
      { id: "T1222",     name: "File and Directory Permissions Modification" },
      { id: "T1564",     name: "Hide Artifacts" },
      { id: "T1574",     name: "Hijack Execution Flow" },
      { id: "T1562",     name: "Impair Defenses" },
      { id: "T1562.001", name: "Disable or Modify Tools" },
      { id: "T1562.002", name: "Disable Windows Event Logging" },
      { id: "T1562.004", name: "Disable or Modify System Firewall" },
      { id: "T1070",     name: "Indicator Removal" },
      { id: "T1070.001", name: "Clear Windows Event Logs" },
      { id: "T1070.004", name: "File Deletion" },
      { id: "T1202",     name: "Indirect Command Execution" },
      { id: "T1036",     name: "Masquerading" },
      { id: "T1556",     name: "Modify Authentication Process" },
      { id: "T1112",     name: "Modify Registry" },
      { id: "T1027",     name: "Obfuscated Files or Information" },
      { id: "T1542",     name: "Pre-OS Boot" },
      { id: "T1055",     name: "Process Injection" },
      { id: "T1207",     name: "Rogue Domain Controller" },
      { id: "T1014",     name: "Rootkit" },
      { id: "T1218",     name: "System Binary Proxy Execution" },
      { id: "T1553",     name: "Subvert Trust Controls" },
      { id: "T1078",     name: "Valid Accounts" },
      { id: "T1497",     name: "Virtualization/Sandbox Evasion" },
    ],
  },
  {
    id: "TA0006",
    name: "Credential Access",
    techniques: [
      { id: "T1110",     name: "Brute Force" },
      { id: "T1110.001", name: "Password Guessing" },
      { id: "T1110.002", name: "Password Cracking" },
      { id: "T1110.003", name: "Password Spraying" },
      { id: "T1110.004", name: "Credential Stuffing" },
      { id: "T1555",     name: "Credentials from Password Stores" },
      { id: "T1212",     name: "Exploitation for Credential Access" },
      { id: "T1187",     name: "Forced Authentication" },
      { id: "T1606",     name: "Forge Web Credentials" },
      { id: "T1056",     name: "Input Capture" },
      { id: "T1056.001", name: "Keylogging" },
      { id: "T1556",     name: "Modify Authentication Process" },
      { id: "T1111",     name: "Multi-Factor Authentication Interception" },
      { id: "T1621",     name: "Multi-Factor Authentication Request Generation" },
      { id: "T1040",     name: "Network Sniffing" },
      { id: "T1003",     name: "OS Credential Dumping" },
      { id: "T1003.001", name: "LSASS Memory" },
      { id: "T1003.002", name: "Security Account Manager" },
      { id: "T1003.003", name: "NTDS" },
      { id: "T1003.006", name: "DCSync" },
      { id: "T1528",     name: "Steal Application Access Token" },
      { id: "T1558",     name: "Steal or Forge Kerberos Tickets" },
      { id: "T1558.001", name: "Golden Ticket" },
      { id: "T1558.003", name: "Kerberoasting" },
      { id: "T1539",     name: "Steal Web Session Cookie" },
    ],
  },
  {
    id: "TA0007",
    name: "Discovery",
    techniques: [
      { id: "T1087",     name: "Account Discovery" },
      { id: "T1087.001", name: "Local Account" },
      { id: "T1087.002", name: "Domain Account" },
      { id: "T1010",     name: "Application Window Discovery" },
      { id: "T1217",     name: "Browser Bookmark Discovery" },
      { id: "T1580",     name: "Cloud Infrastructure Discovery" },
      { id: "T1538",     name: "Cloud Service Dashboard" },
      { id: "T1526",     name: "Cloud Service Discovery" },
      { id: "T1613",     name: "Container and Resource Discovery" },
      { id: "T1622",     name: "Debugger Evasion" },
      { id: "T1652",     name: "Device Driver Discovery" },
      { id: "T1482",     name: "Domain Trust Discovery" },
      { id: "T1083",     name: "File and Directory Discovery" },
      { id: "T1615",     name: "Group Policy Discovery" },
      { id: "T1654",     name: "Log Enumeration" },
      { id: "T1046",     name: "Network Service Discovery" },
      { id: "T1135",     name: "Network Share Discovery" },
      { id: "T1040",     name: "Network Sniffing" },
      { id: "T1201",     name: "Password Policy Discovery" },
      { id: "T1120",     name: "Peripheral Device Discovery" },
      { id: "T1069",     name: "Permission Groups Discovery" },
      { id: "T1057",     name: "Process Discovery" },
      { id: "T1012",     name: "Query Registry" },
      { id: "T1018",     name: "Remote System Discovery" },
      { id: "T1518",     name: "Software Discovery" },
      { id: "T1082",     name: "System Information Discovery" },
      { id: "T1614",     name: "System Location Discovery" },
      { id: "T1016",     name: "System Network Configuration Discovery" },
      { id: "T1049",     name: "System Network Connections Discovery" },
      { id: "T1033",     name: "System Owner/User Discovery" },
      { id: "T1007",     name: "System Service Discovery" },
      { id: "T1124",     name: "System Time Discovery" },
      { id: "T1497",     name: "Virtualization/Sandbox Evasion" },
    ],
  },
  {
    id: "TA0008",
    name: "Lateral Movement",
    techniques: [
      { id: "T1210",     name: "Exploitation of Remote Services" },
      { id: "T1534",     name: "Internal Spearphishing" },
      { id: "T1570",     name: "Lateral Tool Transfer" },
      { id: "T1563",     name: "Remote Service Session Hijacking" },
      { id: "T1563.001", name: "SSH Hijacking" },
      { id: "T1563.002", name: "RDP Hijacking" },
      { id: "T1021",     name: "Remote Services" },
      { id: "T1021.001", name: "Remote Desktop Protocol" },
      { id: "T1021.002", name: "SMB/Windows Admin Shares" },
      { id: "T1021.004", name: "SSH" },
      { id: "T1021.006", name: "Windows Remote Management" },
      { id: "T1091",     name: "Replication Through Removable Media" },
      { id: "T1072",     name: "Software Deployment Tools" },
      { id: "T1080",     name: "Taint Shared Content" },
      { id: "T1550",     name: "Use Alternate Authentication Material" },
      { id: "T1550.001", name: "Application Access Token" },
      { id: "T1550.002", name: "Pass the Hash" },
      { id: "T1550.003", name: "Pass the Ticket" },
    ],
  },
  {
    id: "TA0009",
    name: "Collection",
    techniques: [
      { id: "T1560",     name: "Archive Collected Data" },
      { id: "T1123",     name: "Audio Capture" },
      { id: "T1119",     name: "Automated Collection" },
      { id: "T1115",     name: "Clipboard Data" },
      { id: "T1530",     name: "Data from Cloud Storage" },
      { id: "T1602",     name: "Data from Configuration Repository" },
      { id: "T1213",     name: "Data from Information Repositories" },
      { id: "T1213.001", name: "Confluence" },
      { id: "T1213.002", name: "Sharepoint" },
      { id: "T1005",     name: "Data from Local System" },
      { id: "T1039",     name: "Data from Network Shared Drive" },
      { id: "T1025",     name: "Data from Removable Media" },
      { id: "T1074",     name: "Data Staged" },
      { id: "T1114",     name: "Email Collection" },
      { id: "T1056",     name: "Input Capture" },
      { id: "T1185",     name: "Browser Session Hijacking" },
      { id: "T1113",     name: "Screen Capture" },
      { id: "T1125",     name: "Video Capture" },
    ],
  },
  {
    id: "TA0011",
    name: "Command and Control",
    techniques: [
      { id: "T1071",     name: "Application Layer Protocol" },
      { id: "T1071.001", name: "Web Protocols" },
      { id: "T1071.002", name: "File Transfer Protocols" },
      { id: "T1071.003", name: "Mail Protocols" },
      { id: "T1071.004", name: "DNS" },
      { id: "T1092",     name: "Communication Through Removable Media" },
      { id: "T1132",     name: "Data Encoding" },
      { id: "T1001",     name: "Data Obfuscation" },
      { id: "T1568",     name: "Dynamic Resolution" },
      { id: "T1573",     name: "Encrypted Channel" },
      { id: "T1008",     name: "Fallback Channels" },
      { id: "T1105",     name: "Ingress Tool Transfer" },
      { id: "T1104",     name: "Multi-Stage Channels" },
      { id: "T1095",     name: "Non-Application Layer Protocol" },
      { id: "T1571",     name: "Non-Standard Port" },
      { id: "T1572",     name: "Protocol Tunneling" },
      { id: "T1090",     name: "Proxy" },
      { id: "T1090.001", name: "Internal Proxy" },
      { id: "T1090.002", name: "External Proxy" },
      { id: "T1090.003", name: "Multi-hop Proxy" },
      { id: "T1090.004", name: "Domain Fronting" },
      { id: "T1219",     name: "Remote Access Software" },
      { id: "T1205",     name: "Traffic Signaling" },
      { id: "T1102",     name: "Web Service" },
    ],
  },
  {
    id: "TA0010",
    name: "Exfiltration",
    techniques: [
      { id: "T1020",     name: "Automated Exfiltration" },
      { id: "T1030",     name: "Data Transfer Size Limits" },
      { id: "T1048",     name: "Exfiltration Over Alternative Protocol" },
      { id: "T1048.001", name: "Exfil Over Symmetric Encrypted Non-C2" },
      { id: "T1048.002", name: "Exfil Over Asymmetric Encrypted Non-C2" },
      { id: "T1048.003", name: "Exfil Over Unencrypted Non-C2 Protocol" },
      { id: "T1041",     name: "Exfiltration Over C2 Channel" },
      { id: "T1011",     name: "Exfiltration Over Other Network Medium" },
      { id: "T1052",     name: "Exfiltration Over Physical Medium" },
      { id: "T1567",     name: "Exfiltration Over Web Service" },
      { id: "T1567.001", name: "Exfil to Code Repository" },
      { id: "T1567.002", name: "Exfil to Cloud Storage" },
      { id: "T1029",     name: "Scheduled Transfer" },
      { id: "T1537",     name: "Transfer Data to Cloud Account" },
      { id: "T1022",     name: "Data Encrypted" },
    ],
  },
  {
    id: "TA0040",
    name: "Impact",
    techniques: [
      { id: "T1531",     name: "Account Access Removal" },
      { id: "T1485",     name: "Data Destruction" },
      { id: "T1486",     name: "Data Encrypted for Impact" },
      { id: "T1565",     name: "Data Manipulation" },
      { id: "T1491",     name: "Defacement" },
      { id: "T1561",     name: "Disk Wipe" },
      { id: "T1499",     name: "Endpoint Denial of Service" },
      { id: "T1657",     name: "Financial Theft" },
      { id: "T1495",     name: "Firmware Corruption" },
      { id: "T1490",     name: "Inhibit System Recovery" },
      { id: "T1498",     name: "Network Denial of Service" },
      { id: "T1496",     name: "Resource Hijacking" },
      { id: "T1489",     name: "Service Stop" },
      { id: "T1529",     name: "System Shutdown/Reboot" },
      { id: "T1488",     name: "Disk Content Wipe" },
      { id: "T1469",     name: "Adversary-in-the-Middle" },
    ],
  },
  {
    id: "TA0042",
    name: "Resource Development",
    techniques: [
      { id: "T1583",     name: "Acquire Infrastructure" },
      { id: "T1583.001", name: "Domains" },
      { id: "T1583.002", name: "DNS Server" },
      { id: "T1583.003", name: "Virtual Private Server" },
      { id: "T1583.004", name: "Server" },
      { id: "T1583.005", name: "Botnet" },
      { id: "T1583.006", name: "Web Services" },
      { id: "T1586",     name: "Compromise Accounts" },
      { id: "T1584",     name: "Compromise Infrastructure" },
      { id: "T1587",     name: "Develop Capabilities" },
      { id: "T1585",     name: "Establish Accounts" },
      { id: "T1588",     name: "Obtain Capabilities" },
      { id: "T1588.001", name: "Malware" },
      { id: "T1588.002", name: "Tool" },
      { id: "T1588.003", name: "Code Signing Certificates" },
      { id: "T1608",     name: "Stage Capabilities" },
    ],
  },
  {
    id: "TA0043",
    name: "Reconnaissance",
    techniques: [
      { id: "T1595",     name: "Active Scanning" },
      { id: "T1595.001", name: "Scanning IP Blocks" },
      { id: "T1595.002", name: "Vulnerability Scanning" },
      { id: "T1592",     name: "Gather Victim Host Info" },
      { id: "T1589",     name: "Gather Victim Identity Info" },
      { id: "T1590",     name: "Gather Victim Network Info" },
      { id: "T1591",     name: "Gather Victim Org Info" },
      { id: "T1598",     name: "Phishing for Information" },
      { id: "T1597",     name: "Search Closed Sources" },
      { id: "T1596",     name: "Search Open Technical Databases" },
      { id: "T1593",     name: "Search Open Websites/Domains" },
      { id: "T1594",     name: "Search Victim-Owned Websites" },
      { id: "T1656",     name: "Impersonation" },
      { id: "T1650",     name: "Acquire Access" },
      { id: "T1651",     name: "Cloud Administration Command" },
      { id: "T1653",     name: "Power Settings" },
    ],
  },
];

// CISA KEV priority list — most exploited techniques in the wild
const CISA_KEV_PRIORITY: Record<string, number> = {
  "T1190": 10, "T1133": 9,  "T1059.001": 9, "T1003.001": 9, "T1566.001": 9,
  "T1078":  9, "T1055":  8, "T1059.003":  8, "T1486":      8, "T1110.003": 8,
  "T1021.001": 8, "T1021.002": 8, "T1562.001": 7, "T1070.001": 7, "T1047": 7,
  "T1059": 7, "T1003": 7, "T1558.003": 7, "T1550.002": 7, "T1218": 6,
  "T1036": 6, "T1027": 6, "T1070.004": 6, "T1112": 6, "T1548.002": 6,
  "T1210": 8, "T1068": 8, "T1499": 7, "T1496": 6,
  "T1485": 7, "T1490": 7, "T1041": 6, "T1071.001": 6, "T1572": 6,
};

// ─── Coverage computation ─────────────────────────────────────────────────────

interface TechniqueStats {
  alertCount: number;
  ruleCount: number;
  lastDetected: string | null;
}


/**
 * "A rule is mapped to this technique" is NOT coverage.
 *
 * This heatmap — and the CSV an auditor exports from it — called a technique
 * COVERED whenever `ruleCount > 0`, with no check that any telemetry feeding
 * that rule is actually arriving. `detectionCoverage.computeDataSourceCoverage`
 * already makes the distinction the whole module was written for, and even
 * publishes `naiveCoveragePercent` / `overstatementPoints` — its own comment
 * calls the naive number "the size of the lie the classic heatmap tells this
 * tenant". That honest verdict simply was not wired to the heatmap.
 *
 * Measured on a tenant with three ENABLED rules and ZERO logs:
 *
 *   /api/mitre-coverage/export   T1003 / T1486 / T1059  ->  "Covered: Yes"
 *   /api/detection-coverage      T1003 / T1486 / T1059  ->  BLIND, realCoveragePercent 0
 *
 * Best-status-wins when a MITRE_FRAMEWORK cell (a base technique) maps to several
 * sub-techniques in the grid: if any sub-technique is genuinely COVERED the base
 * cell is not downgraded. Deliberately the generous direction — this change must
 * only ever REMOVE an unearned green, never manufacture a red.
 */
const STATUS_RANK: Record<CoverageStatus, number> = { COVERED: 3, BLIND: 2, GAP: 1, UNMONITORED: 0 };

export interface TelemetryVerdict {
  statusById: Map<string, CoverageStatus>;
  missingById: Map<string, string[]>;
  /** What stands behind a COVERED cell — see TechniqueCoverage.proof. Best of the cell and its sub-techniques. */
  proofById: Map<string, CoverageProof>;
  verified: boolean;
  warning?: string;
}

/**
 * The ONE coverage decision, shared by the heatmap, the gap list and the CSV.
 *
 * Inlined three times before, it drifted from the telemetry-aware module and gave
 * auditors a bare "Covered: Yes" for techniques whose data source was dark.
 *
 *   - An alert that actually FIRED is proof of detection, whatever the current
 *     inventory says, so it always counts.
 *   - Otherwise a mapped rule only counts when its data source is genuinely
 *     arriving (status COVERED).
 *   - If telemetry could not be verified at all we fall back to the old naive
 *     answer rather than inventing a red — but the caller marks it UNVERIFIED.
 */
export function isTechniqueCovered(
  stat: { ruleCount: number; alertCount: number },
  verdict: TelemetryVerdict,
  techniqueId: string,
): boolean {
  if (stat.alertCount > 0) return true;
  const naive = stat.ruleCount > 0 || stat.alertCount > 0;
  return verdict.verified ? verdict.statusById.get(techniqueId) === "COVERED" : naive;
}

type CoverageProof = "proven" | "unlisted" | "unexamined" | "n/a";
const PROOF_RANK: Record<CoverageProof, number> = { "n/a": 0, unexamined: 1, unlisted: 2, proven: 3 };

export async function getTelemetryVerdict(tenantId: string): Promise<TelemetryVerdict> {
  const statusById = new Map<string, CoverageStatus>();
  const missingById = new Map<string, string[]>();
  const proofById = new Map<string, CoverageProof>();
  try {
    const report = await computeDataSourceCoverage(tenantId);
    for (const t of report.techniques) {
      const base = t.id.replace(/^(T\d{4}).*$/, "$1");
      for (const key of new Set([t.id, base])) {
        const prev = statusById.get(key);
        if (!prev || STATUS_RANK[t.status] > STATUS_RANK[prev]) {
          statusById.set(key, t.status);
          missingById.set(key, t.missingDataSources ?? []);
        }
        const proof = (t.proof ?? "n/a") as CoverageProof;
        if (PROOF_RANK[proof] > PROOF_RANK[proofById.get(key) ?? "n/a"]) proofById.set(key, proof);
      }
    }
    return { statusById, missingById, proofById, verified: true };
  } catch (err: any) {
    // The telemetry inventory is unreadable (computeDataSourceCoverage throws
    // TELEMETRY_UNAVAILABLE rather than inventing an empty one). Fall back to the
    // rule-based count — but SAY SO. Presenting the naive number as a verified
    // coverage claim is the defect this function exists to fix; presenting it
    // labelled is honest.
    mitreLog.warn(`telemetry verdict unavailable for tenant ${tenantId}: ${err?.message ?? String(err)}`);
    return {
      statusById, missingById, proofById, verified: false,
      warning: "Telemetry could not be verified, so these figures count any mapped rule as coverage and may overstate it.",
    };
  }
}

/**
 * Per-technique rule and alert counts over the heatmap grid. An id the grid
 * does not list is rolled up to its parent technique (T1027.002 counts under
 * T1027) — it used to count under nothing — and an id that neither the grid
 * nor a parent covers is reported through `out.unknownTechniqueIds` instead of
 * being dropped silently (server/mitreTechniqueIds.ts).
 */
export async function computeCoverage(tenantId: string, out?: { unknownTechniqueIds: Set<string> }): Promise<Map<string, TechniqueStats>> {
  const thirtyDaysAgo = new Date(Date.now() - 30 * 24 * 60 * 60 * 1000);
  const stats = new Map<string, TechniqueStats>();
  const cellFor = (id: string): string | null => rollUpToGrid(id, (c) => stats.has(c));

  // Initialise all techniques to zero
  for (const tactic of MITRE_FRAMEWORK) {
    for (const technique of tactic.techniques) {
      if (!stats.has(technique.id)) {
        stats.set(technique.id, { alertCount: 0, ruleCount: 0, lastDetected: null });
      }
    }
  }

  // ── Correlation rules coverage ────────────────────────────────────────────
  try {
    const rules = await db
      .select({
        mitreTechniqueIds: correlationRules.mitreTechniqueIds,
        isEnabled: correlationRules.isEnabled,
      })
      .from(correlationRules)
      .where(eq(correlationRules.tenantId, tenantId));

    for (const rule of rules) {
      if (!rule.isEnabled) continue;
      const techIds: string[] = rule.mitreTechniqueIds ?? [];
      for (const tid of techIds) {
        const cell = cellFor(tid);
        if (!cell) { out?.unknownTechniqueIds.add(canonicalTechniqueId(tid)); continue; }
        stats.get(cell)!.ruleCount += 1;
      }
    }
  } catch (_e) {
    // Table may not exist yet — gracefully skip
  }

  // ── Alerts coverage (last 30 days) ───────────────────────────────────────
  // Aggregate per-technique in SQL over EVERY in-window alert. The prior code
  // pulled up to 5000 alert rows into JS (`.limit(5000)`, no ORDER BY) and
  // counted them, so a tenant with >5000 alerts/30d had its detection coverage
  // computed from an arbitrary truncated subset — under-counting alertCount and,
  // for a technique detected ONLY by alerts in the dropped tail (and carried by
  // no enabled rule), mis-reporting it as an uncovered GAP in the compliance
  // coverage export/heatmap (a report silently understating real coverage).
  // This is the same "count rows in JS → silent truncation for busy tenants"
  // defect the exec-risk dashboard (executiveRiskRoutes) was already fixed for;
  // unnest + GROUP BY is exact at any scale and deterministic. The SQL mirrors
  // the JS normalization: upper/trim, then collapse a raw technique id (incl.
  // sub-technique + any trailing text) to T#### or T####.### via the same regex.
  try {
    const aggRows: any = await db.execute(sql`
      SELECT
        regexp_replace(upper(btrim(tech)), '^(T[0-9]{4}(\\.[0-9]{3})?).*$', '\\1') AS key,
        COUNT(*)::int AS cnt,
        MAX(a.created_at) AS last_detected
      FROM alerts a, unnest(a.mitre_technique_ids) AS tech
      WHERE a.tenant_id = ${tenantId} AND a.created_at >= ${thirtyDaysAgo}
      GROUP BY 1
    `);
    for (const r of (aggRows.rows ?? aggRows) as Array<{ key: string; cnt: number; last_detected: any }>) {
      const cell = cellFor(String(r.key));
      if (!cell) { out?.unknownTechniqueIds.add(canonicalTechniqueId(String(r.key))); continue; }
      const existing = stats.get(cell);
      if (existing) {
        existing.alertCount += Number(r.cnt) || 0;
        const ld = r.last_detected ? new Date(r.last_detected as any).toISOString() : null;
        if (ld && (!existing.lastDetected || ld > existing.lastDetected)) {
          existing.lastDetected = ld;
        }
      }
    }
  } catch (_e) {
    // gracefully skip
  }

  return stats;
}

// ─── Route registration ───────────────────────────────────────────────────────

export function registerMitreCoverageRoutes(app: Express): void {

  // GET /api/mitre-coverage
  app.get("/api/mitre-coverage", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
    try {
      const tenantId = requestTenantId(req);
      if (!tenantId) return res.status(400).json({ error: "Tenant context required" });

      const cache = CacheService.getInstance();
      const cacheKey = `mitre-coverage:${tenantId}`;
      const cached = cache.get<object>('query', cacheKey);
      if (cached) {
        res.set("Cache-Control", "private, max-age=300, stale-while-revalidate=900");
        return res.json(cached);
      }

      const unknown = { unknownTechniqueIds: new Set<string>() };
      const stats = await computeCoverage(tenantId, unknown);
      const verdict = await getTelemetryVerdict(tenantId);

      let totalTechniques = 0;
      let coveredTechniques = 0;
      let blindTechniques = 0;
      let naiveCovered = 0;
      let provenTechniques = 0;
      let unexaminedTechniques = 0;
      const criticalGaps: string[] = [];
      const strongCoverage: string[] = [];

      // Count each technique once for the summary: many techniques appear under
      // several tactics in MITRE_FRAMEWORK (e.g. T1078 under 4), so counting per
      // (tactic,technique) cell inflated coveragePercent and filled the
      // gap/strong lists with duplicates. The per-tactic heatmap below still
      // lists every cell.
      const seenTechniques = new Set<string>();
      const tactics = MITRE_FRAMEWORK.map((tactic) => ({
        id: tactic.id,
        name: tactic.name,
        techniques: tactic.techniques.map((technique) => {
          const s = stats.get(technique.id) ?? { alertCount: 0, ruleCount: 0, lastDetected: null };
          // What the old, data-source-blind heatmap claimed. Kept so the
          // overstatement is visible rather than silently rewritten.
          const naive = s.ruleCount > 0 || s.alertCount > 0;
          const status = verdict.statusById.get(technique.id);
          const covered = isTechniqueCovered(s, verdict, technique.id);
          const blind = verdict.verified && s.alertCount === 0 && status === "BLIND";
          // What stands behind "covered". An alert that FIRED in this tenant is the
          // strongest evidence there is; failing that, whether any live rule has
          // been observed to fire on a real record (shared/ruleProof.ts). `null`
          // when the telemetry verdict is unavailable — proof is not guessed.
          const proof: "fired" | CoverageProof | null = !covered ? "n/a"
            : s.alertCount > 0 ? "fired"
            : verdict.verified ? (verdict.proofById.get(technique.id) ?? "n/a") : null;

          if (!seenTechniques.has(technique.id)) {
            seenTechniques.add(technique.id);
            totalTechniques++;
            if (covered) coveredTechniques++;
            if (naive) naiveCovered++;
            if (blind) blindTechniques++;
            if (proof === "fired" || proof === "proven") provenTechniques++;
            if (proof === "unexamined") unexaminedTechniques++;

            // Identify critical gaps — high-KEV-priority uncovered
            const kevPriority = CISA_KEV_PRIORITY[technique.id] ?? 0;
            if (!covered && kevPriority >= 8) criticalGaps.push(`${technique.id} - ${technique.name}`);
            if (s.alertCount >= 6) strongCoverage.push(`${technique.id} - ${technique.name}`);
          }

          return {
            id: technique.id,
            name: technique.name,
            covered,
            blind,
            proof,
            status: verdict.verified ? (status ?? "UNMONITORED") : null,
            missingDataSources: verdict.missingById.get(technique.id) ?? [],
            alertCount: s.alertCount,
            ruleCount: s.ruleCount,
            lastDetected: s.lastDetected,
          };
        }),
      }));

      const coveragePercent = totalTechniques > 0
        ? Math.round((coveredTechniques / totalTechniques) * 100)
        : 0;

      const naiveCoveragePercent = totalTechniques > 0
        ? Math.round((naiveCovered / totalTechniques) * 100)
        : 0;

      const payload = {
        tactics,
        summary: {
          totalTechniques,
          coveredTechniques,
          coveragePercent,
          // A rule mapped to a technique whose data source is dark cannot detect
          // anything. Surfacing both numbers — and the gap between them — is the
          // point: it is the difference between what this heatmap used to claim
          // and what the telemetry actually supports.
          blindTechniques,
          naiveCoveragePercent,
          overstatementPoints: Math.max(0, naiveCoveragePercent - coveragePercent),
          // Covered is not the same as seen to work. `provenTechniques` are covered
          // cells where an alert fired here or a live rule has fired on a real
          // record; `unexaminedTechniques` are covered only by shipped rules
          // nothing has ever reached.
          provenTechniques,
          unexaminedTechniques,
          provenCoveragePercent: totalTechniques > 0 ? Math.round((provenTechniques / totalTechniques) * 100) : 0,
          telemetryVerified: verdict.verified,
          ...(verdict.warning ? { warning: verdict.warning } : {}),
          // Ids on rules or alerts that no grid cell (nor a parent) can place:
          // reported, so a typo or an id outside the shipped library is visible
          // rather than silently uncounted.
          unknownTechniqueIds: [...unknown.unknownTechniqueIds].sort().slice(0, 50),
          unknownTechniqueIdCount: unknown.unknownTechniqueIds.size,
          criticalGaps: criticalGaps.slice(0, 20),
          strongCoverage: strongCoverage.slice(0, 20),
        },
      };
      cache.set('query', cacheKey, payload);
      res.set("Cache-Control", "private, max-age=300, stale-while-revalidate=900");
      res.json(payload);
    } catch (err: any) {
      mitreLog.error(`Route error: ${err?.message ?? String(err)}`, { stack: err?.stack });
      res.status(500).json({ message: "Internal server error" });
    }
  });

  // GET /api/mitre-coverage/gaps
  app.get("/api/mitre-coverage/gaps", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
    try {
      const tenantId = requestTenantId(req);
      if (!tenantId) return res.status(400).json({ error: "Tenant context required" });

      const cache = CacheService.getInstance();
      const gapsCacheKey = `mitre-gaps:${tenantId}`;
      const cachedGaps = cache.get<object>('query', gapsCacheKey);
      if (cachedGaps) {
        res.set("Cache-Control", "private, max-age=300, stale-while-revalidate=900");
        return res.json(cachedGaps);
      }

      const stats = await computeCoverage(tenantId);
      // The gap list drives "what should we build next". Counting a BLIND
      // technique as covered hid the most actionable gaps of all — the ones where
      // content already exists and only the data source is missing, which is
      // cheaper to close than writing a rule from scratch.
      const verdict = await getTelemetryVerdict(tenantId);

      interface Gap {
        id: string;
        name: string;
        tacticId: string;
        tacticName: string;
        kevPriority: number;
        blind: boolean;
        recommendedRuleType: string;
      }

      const gaps: Gap[] = [];
      for (const tactic of MITRE_FRAMEWORK) {
        for (const technique of tactic.techniques) {
          const s = stats.get(technique.id) ?? { alertCount: 0, ruleCount: 0, lastDetected: null };
          const status = verdict.statusById.get(technique.id);
          const covered = isTechniqueCovered(s, verdict, technique.id);
          if (!covered) {
            const kevPriority = CISA_KEV_PRIORITY[technique.id] ?? 0;
            // A BLIND technique needs a data source, not another rule — saying
            // "write a pattern-match rule" for content that already exists is the
            // wrong remediation.
            const blind = verdict.verified && status === "BLIND";
            const recommendedRuleType = blind
              ? `Onboard telemetry — rule exists but its data source is not ingesting${
                  (verdict.missingById.get(technique.id) ?? []).length
                    ? ` (missing: ${(verdict.missingById.get(technique.id) ?? []).join(", ")})` : ""}`
              : getRecommendedRuleType(technique.id);
            gaps.push({
              id: technique.id,
              name: technique.name,
              tacticId: tactic.id,
              tacticName: tactic.name,
              kevPriority,
              blind,
              recommendedRuleType,
            });
          }
        }
      }

      // Sort by KEV priority descending
      gaps.sort((a, b) => b.kevPriority - a.kevPriority);

      const gapsPayload = { gaps };
      cache.set('query', gapsCacheKey, gapsPayload);
      res.set("Cache-Control", "private, max-age=300, stale-while-revalidate=900");
      res.json(gapsPayload);
    } catch (err: any) {
      mitreLog.error(`Route error: ${err?.message ?? String(err)}`, { stack: err?.stack });
      res.status(500).json({ message: "Internal server error" });
    }
  });

  // GET /api/mitre-coverage/export
  app.get("/api/mitre-coverage/export", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
    try {
      const tenantId = requestTenantId(req);
      if (!tenantId) return res.status(400).json({ error: "Tenant context required" });
      const stats = await computeCoverage(tenantId);
      // This CSV is the artefact an auditor reads. "Covered,Yes" for a technique
      // whose data source is dark is the exact claim this round was opened to
      // remove — a Status column plus the missing sources makes the verdict
      // checkable instead of a bare Yes.
      const verdict = await getTelemetryVerdict(tenantId);

      const rows: string[] = [];
      if (!verdict.verified) {
        rows.push(`"# ${verdict.warning}"`);
      }
      rows.push(
        "Tactic ID,Tactic Name,Technique ID,Technique Name,Covered,Status,Missing Data Sources,Alert Count (30d),Rule Count,Last Detected,CISA KEV Priority",
      );

      for (const tactic of MITRE_FRAMEWORK) {
        for (const technique of tactic.techniques) {
          const s = stats.get(technique.id) ?? { alertCount: 0, ruleCount: 0, lastDetected: null };
          const status = verdict.statusById.get(technique.id);
          const covered = isTechniqueCovered(s, verdict, technique.id);
          const missing = (verdict.missingById.get(technique.id) ?? []).join("; ");
          const kev = CISA_KEV_PRIORITY[technique.id] ?? 0;
          rows.push(
            [
              tactic.id,
              `"${tactic.name}"`,
              technique.id,
              `"${technique.name}"`,
              covered ? "Yes" : "No",
              verdict.verified ? (status ?? "UNMONITORED") : "UNVERIFIED",
              `"${missing}"`,
              s.alertCount,
              s.ruleCount,
              s.lastDetected ?? "",
              kev,
            ].join(",")
          );
        }
      }

      const csv = rows.join("\n");
      res.setHeader("Content-Type", "text/csv");
      res.setHeader("Content-Disposition", `attachment; filename="mitre-coverage-${new Date().toISOString().split("T")[0]}.csv"`);
      res.send(csv);
    } catch (err: any) {
      mitreLog.error(`Route error: ${err?.message ?? String(err)}`, { stack: err?.stack });
      res.status(500).json({ message: "Internal server error" });
    }
  });

  // GET /api/mitre-coverage/navigator-layer
  //
  // The heatmap's verdict in the file the MITRE ATT&CK Navigator opens directly
  // (layer format 4.5). Registered beside the CSV export with the same middleware
  // and the same tenant handling, and built from the same computeCoverage +
  // getTelemetryVerdict data, so the picture that ends up in a slide deck cannot
  // paint a BLIND technique green any more than the auditor's CSV can. The layer
  // itself is assembled by server/attackNavigatorLayer.ts, which stays
  // import-free so tests/attack-navigator-layer.test.ts can exercise it without
  // booting the server.
  app.get("/api/mitre-coverage/navigator-layer", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
    try {
      const tenantId = requestTenantId(req);
      if (!tenantId) return res.status(400).json({ error: "Tenant context required" });
      const stats = await computeCoverage(tenantId);
      const verdict = await getTelemetryVerdict(tenantId);

      // One row per technique: MITRE_FRAMEWORK lists a technique under every
      // tactic it belongs to, and a Navigator entry without `tactic` already
      // applies to all of them.
      const seen = new Set<string>();
      const techniques: NavigatorLayerTechniqueInput[] = [];
      for (const tactic of MITRE_FRAMEWORK) {
        for (const technique of tactic.techniques) {
          if (seen.has(technique.id)) continue;
          seen.add(technique.id);
          const s = stats.get(technique.id) ?? { alertCount: 0, ruleCount: 0, lastDetected: null };
          techniques.push({
            id: technique.id,
            name: technique.name,
            status: navigatorStatusFor(s, verdict.verified, verdict.statusById.get(technique.id)),
            ruleCount: s.ruleCount,
            alertCount: s.alertCount,
            missingDataSources: verdict.missingById.get(technique.id) ?? [],
          });
        }
      }

      // The tenant's display name is cosmetic — the id still identifies the
      // layer if the lookup fails.
      let tenantName: string | undefined;
      try {
        const [row] = await db.select({ name: tenants.name }).from(tenants).where(eq(tenants.id, tenantId)).limit(1);
        tenantName = row?.name ?? undefined;
      } catch (_e) {
        tenantName = undefined;
      }

      const computedAt = new Date();
      const layer = buildNavigatorLayer({
        tenantId,
        tenantName,
        techniques,
        verified: verdict.verified,
        warning: verdict.warning,
        computedAt,
      });
      res.setHeader("Content-Type", "application/json; charset=utf-8");
      res.setHeader("Content-Disposition", `attachment; filename="${navigatorLayerFilename(computedAt)}"`);
      res.send(JSON.stringify(layer, null, 2));
    } catch (err: any) {
      mitreLog.error(`Route error: ${err?.message ?? String(err)}`, { stack: err?.stack });
      res.status(500).json({ message: "Internal server error" });
    }
  });
}

// ─── Helpers ──────────────────────────────────────────────────────────────────

function getRecommendedRuleType(techniqueId: string): string {
  const map: Record<string, string> = {
    "T1059": "Threshold — command execution spikes",
    "T1078": "Anomaly — impossible travel / off-hours login",
    "T1003": "Pattern Match — LSASS access / mimikatz strings",
    "T1110": "Threshold — failed auth count",
    "T1021": "Sequence — lateral movement chain",
    "T1190": "Pattern Match — exploit signatures",
    "T1566": "Pattern Match — phishing indicators",
    "T1486": "Pattern Match — ransom extension changes",
    "T1041": "Threshold — high outbound volume",
    "T1055": "Pattern Match — injection signatures",
    "T1562": "Sequence — defence tool disabled then attack",
    "T1070": "Pattern Match — log clearing events",
  };

  // Match on base technique ID (first 5 chars of T1xxx)
  const base = techniqueId.substring(0, 5);
  return map[base] ?? map[techniqueId] ?? "Pattern Match — behavioural rule";
}
