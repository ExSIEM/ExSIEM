/**
 * ExSIEM Full Integration Seeder
 *
 * Sets up a complete, realistic multi-tenant ExSIEM environment:
 *   - 4 tenant deployment types (Enterprise, Community, MSSP, SOC-as-a-Service)
 *   - 300 log source configurations across all categories
 *   - 28 days of historical baseline data for BLADE/UEBA
 *   - Active attack simulations triggering all 21 BLADE detectors
 *   - IOC matches creating offense hits
 *   - Windows endpoint behavioral anomalies (process injection, lateral movement, etc.)
 *   - Auto-trigger playbook configurations with real steps
 *   - Fleet nodes with active heartbeats
 *   - Dashboard data for all widgets
 *
 * #StumpIndustriesLLC;)
 */

import { db } from "./db";
import {
  logIngestionSources, securityLogs, iocEntries, alerts, offenses,
  logOffenseMapping, uebaAnomalies, uebaUserProfiles, correlationRules,
  soarPlaybooks, soarPlaybookSteps, tenants, users,
  networkAssets, complianceFrameworks, uebaRiskRules,
  roles, entityProfiles,
} from "@shared/schema";
import { eq, and, sql, desc } from "drizzle-orm";
import { createChildLogger } from "./logger";

const log = createChildLogger("full-integration-seeder");

// ─── Tenant IDs ──────────────────────────────────────────────────────────────

const ADMIN_TENANT   = "913a6368-33b2-4f5a-a15f-5cfa248d5a48"; // Main admin tenant (Enterprise)
const COMMUNITY_T    = "6e94a352-1e4f-42c4-8d5b-48471b6bfc74"; // Acme Corp (Community)
const MSSP_T         = "01c0cd47-c8fa-4009-9beb-8d40fb83171a"; // RetailCo (MSSP sub-tenant)

// ─── Helpers ─────────────────────────────────────────────────────────────────

function randInt(min: number, max: number) { return Math.floor(Math.random() * (max - min + 1)) + min; }
function randFrom<T>(arr: T[]): T { return arr[Math.floor(Math.random() * arr.length)]; }
function daysAgo(n: number, hour = 12, jitter = 0): Date {
  const d = new Date();
  d.setDate(d.getDate() - n);
  d.setHours(hour + randInt(-jitter, jitter), randInt(0, 59), randInt(0, 59), 0);
  return d;
}
function minsAgo(m: number): Date { return new Date(Date.now() - m * 60000); }
function uuid(): string {
  return 'xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx'.replace(/[xy]/g, c => {
    const r = Math.random() * 16 | 0;
    return (c === 'x' ? r : (r & 0x3 | 0x8)).toString(16);
  });
}

// ─── IP / Domain pools ───────────────────────────────────────────────────────

const INTERNAL_IPS = Array.from({ length: 50 }, (_, i) => `10.10.${Math.floor(i / 10)}.${(i % 10) + 1}`);
const SERVER_IPS   = ["10.10.0.10","10.10.0.11","10.10.0.12","10.10.0.20","10.10.1.5"];
const DC_IPS       = ["10.10.0.1","10.10.0.2"];
const ATTACKER_IPS = ["185.220.101.45","91.108.56.200","5.188.206.14","194.165.16.29","45.9.148.85"];
const C2_DOMAINS   = ["update.windowsdefender-check.com","cdn2.telemetry-ms.net","svc.google-analytics-cdn.com","api.dropboxcache.com","cdn.adobeanalytics-cdn.org"];
const USERS        = ["john.smith","alice.wang","bob.jones","sarah.chen","michael.torres","lisa.park","david.kim","emma.wright","carlos.ruiz","linda.taylor"];
const ADM_USERS    = ["svc-backup","svc-domain-admin","Administrator","admin","root"];
const WIN_HOSTS    = INTERNAL_IPS.slice(0, 30).map((ip, i) => `WKS-${String(i + 1).padStart(3, "0")}`);
const SRV_HOSTS    = SERVER_IPS.map((_, i) => `SRV-${String(i + 1).padStart(3, "0")}`);

// ─── Log source definitions (300 sources across all categories) ───────────────

function buildLogSources(tenantId: string) {
  const src = (name: string, sourceType: any, parserType: any, port?: number, desc?: string) => ({
    id: uuid(), tenantId, name, description: desc || name, sourceType, parserType,
    isEnabled: true, listenPort: port ?? undefined, status: "active" as const,
    enrichGeoip: true, enrichAssetTags: true, enrichThreatIntel: true,
    maxEventsPerSecond: 1000, burstLimit: 5000,
    eventsReceived: randInt(1000, 999999), eventsDropped: randInt(0, 10),
    lastEventAt: new Date(Date.now() - randInt(0, 60000)),
  });

  return [
    // ── Windows Domain Controllers (10) ──
    ...Array.from({ length: 10 }, (_, i) => src(`Windows DC ${i + 1} - ${DC_IPS[i % DC_IPS.length]}`, "syslog_tcp", "auto", 5140 + i, `Domain Controller ${i + 1} Windows Security Events`)),
    // ── Windows Endpoints (40) ──
    ...Array.from({ length: 40 }, (_, i) => src(`Windows Endpoint WKS-${String(i + 1).padStart(3,"0")}`, "agent", "json", undefined, `Windows 10/11 workstation endpoint agent`)),
    // ── Windows Servers (15) ──
    ...Array.from({ length: 15 }, (_, i) => src(`Windows Server SRV-${String(i + 1).padStart(3,"0")}`, "agent", "json", undefined, `Windows Server 2019/2022`)),
    // ── Linux Servers (20) ──
    ...Array.from({ length: 20 }, (_, i) => src(`Linux Server LNX-${String(i + 1).padStart(3,"0")}`, "syslog_tcp", "syslog_rfc3164", 5200 + i, `Ubuntu/RHEL/CentOS server syslog`)),
    // ── Palo Alto Firewalls (8) ──
    ...Array.from({ length: 8 }, (_, i) => src(`Palo Alto FW-PA-${String(i + 1).padStart(2,"0")}`, "syslog_udp", "auto", 6000 + i, `Palo Alto Networks firewall logs`)),
    // ── Cisco ASA Firewalls (8) ──
    ...Array.from({ length: 8 }, (_, i) => src(`Cisco ASA FW-CISCO-${String(i + 1).padStart(2,"0")}`, "syslog_udp", "auto", 6100 + i, `Cisco ASA firewall syslog`)),
    // ── Fortinet FortiGate (6) ──
    ...Array.from({ length: 6 }, (_, i) => src(`FortiGate FW-FG-${String(i + 1).padStart(2,"0")}`, "syslog_tcp", "auto", 6200 + i, `Fortinet FortiGate next-gen firewall`)),
    // ── Check Point (4) ──
    ...Array.from({ length: 4 }, (_, i) => src(`Check Point FW-CP-${String(i + 1).padStart(2,"0")}`, "syslog_tcp", "auto", 6300 + i, `Check Point Security Gateway`)),
    // ── pfSense/OPNsense (4) ──
    ...Array.from({ length: 4 }, (_, i) => src(`pfSense FW-PF-${String(i + 1).padStart(2,"0")}`, "syslog_udp", "auto", 6400 + i, `pfSense open-source firewall`)),
    // ── Cisco Routers/Switches (10) ──
    ...Array.from({ length: 10 }, (_, i) => src(`Cisco Switch/Router NET-CS-${String(i + 1).padStart(2,"0")}`, "syslog_udp", "syslog_rfc3164", 6500 + i, `Cisco IOS network device`)),
    // ── Aruba/HPE Network (5) ──
    ...Array.from({ length: 5 }, (_, i) => src(`Aruba Wireless NET-AR-${String(i + 1).padStart(2,"0")}`, "syslog_udp", "auto", 6600 + i, `Aruba Networks wireless controller`)),
    // ── Suricata IDS (5) ──
    ...Array.from({ length: 5 }, (_, i) => src(`Suricata IDS IDS-SU-${String(i + 1).padStart(2,"0")}`, "syslog_tcp", "auto", 6700 + i, `Suricata network IDS/IPS`)),
    // ── Zeek NSM (4) ──
    ...Array.from({ length: 4 }, (_, i) => src(`Zeek NSM IDS-ZK-${String(i + 1).padStart(2,"0")}`, "kafka", "json", undefined, `Zeek network security monitor`)),
    // ── Snort IDS (3) ──
    ...Array.from({ length: 3 }, (_, i) => src(`Snort IDS IDS-SN-${String(i + 1).padStart(2,"0")}`, "syslog_tcp", "auto", 6800 + i, `Snort IDS/IPS`)),
    // ── CrowdStrike Falcon EDR (5) ──
    ...Array.from({ length: 5 }, (_, i) => src(`CrowdStrike Falcon EDR-CS-${String(i + 1).padStart(2,"0")}`, "cloud_api", "json", undefined, `CrowdStrike Falcon EDR cloud API`)),
    // ── SentinelOne EDR (5) ──
    ...Array.from({ length: 5 }, (_, i) => src(`SentinelOne EDR EDR-S1-${String(i + 1).padStart(2,"0")}`, "cloud_api", "json", undefined, `SentinelOne EDR cloud API`)),
    // ── Microsoft Defender EDR (5) ──
    ...Array.from({ length: 5 }, (_, i) => src(`MS Defender EDR EDR-MD-${String(i + 1).padStart(2,"0")}`, "cloud_api", "json", undefined, `Microsoft Defender for Endpoint`)),
    // ── Carbon Black EDR (3) ──
    ...Array.from({ length: 3 }, (_, i) => src(`Carbon Black EDR EDR-CB-${String(i + 1).padStart(2,"0")}`, "webhook", "json", undefined, `VMware Carbon Black EDR`)),
    // ── AWS CloudTrail (3) ──
    ...Array.from({ length: 3 }, (_, i) => src(`AWS CloudTrail CLOUD-AWS-${String(i + 1).padStart(2,"0")}`, "cloud_api", "json", undefined, `AWS CloudTrail API events`)),
    // ── AWS GuardDuty (2) ──
    ...Array.from({ length: 2 }, (_, i) => src(`AWS GuardDuty CLOUD-GD-${String(i + 1).padStart(2,"0")}`, "cloud_api", "json", undefined, `AWS GuardDuty threat detection`)),
    // ── Azure Active Directory (3) ──
    ...Array.from({ length: 3 }, (_, i) => src(`Azure AD Logs CLOUD-AAD-${String(i + 1).padStart(2,"0")}`, "cloud_api", "json", undefined, `Azure Active Directory sign-in and audit logs`)),
    // ── Azure Defender (2) ──
    ...Array.from({ length: 2 }, (_, i) => src(`Azure Defender CLOUD-AZD-${String(i + 1).padStart(2,"0")}`, "cloud_api", "json", undefined, `Microsoft Defender for Cloud`)),
    // ── Google Cloud Audit (2) ──
    ...Array.from({ length: 2 }, (_, i) => src(`GCP Audit Logs CLOUD-GCP-${String(i + 1).padStart(2,"0")}`, "cloud_api", "json", undefined, `Google Cloud Platform audit logs`)),
    // ── Cloudflare WAF/CDN (3) ──
    ...Array.from({ length: 3 }, (_, i) => src(`Cloudflare WAF WAF-CF-${String(i + 1).padStart(2,"0")}`, "cloud_api", "json", undefined, `Cloudflare WAF and CDN logs`)),
    // ── F5 BIG-IP WAF (3) ──
    ...Array.from({ length: 3 }, (_, i) => src(`F5 BIG-IP WAF WAF-F5-${String(i + 1).padStart(2,"0")}`, "syslog_tcp", "cef", 6900 + i, `F5 BIG-IP ASM WAF`)),
    // ── Nginx Web Servers (8) ──
    ...Array.from({ length: 8 }, (_, i) => src(`Nginx Web Server WEB-NG-${String(i + 1).padStart(2,"0")}`, "beats", "json", undefined, `Nginx access and error logs`)),
    // ── Apache Web Servers (6) ──
    ...Array.from({ length: 6 }, (_, i) => src(`Apache Web Server WEB-AP-${String(i + 1).padStart(2,"0")}`, "beats", "json", undefined, `Apache httpd access and error logs`)),
    // ── IIS Web Servers (5) ──
    ...Array.from({ length: 5 }, (_, i) => src(`IIS Web Server WEB-IIS-${String(i + 1).padStart(2,"0")}`, "file_watch", "auto", undefined, `Microsoft IIS web server logs`)),
    // ── PostgreSQL Databases (4) ──
    ...Array.from({ length: 4 }, (_, i) => src(`PostgreSQL DB DB-PG-${String(i + 1).padStart(2,"0")}`, "syslog_tcp", "auto", 7000 + i, `PostgreSQL database audit logs`)),
    // ── MySQL/MariaDB Databases (4) ──
    ...Array.from({ length: 4 }, (_, i) => src(`MySQL/MariaDB DB DB-MY-${String(i + 1).padStart(2,"0")}`, "file_watch", "auto", undefined, `MySQL slow query and error logs`)),
    // ── MSSQL Databases (3) ──
    ...Array.from({ length: 3 }, (_, i) => src(`MSSQL DB DB-MS-${String(i + 1).padStart(2,"0")}`, "agent", "json", undefined, `Microsoft SQL Server audit logs`)),
    // ── Oracle Databases (2) ──
    ...Array.from({ length: 2 }, (_, i) => src(`Oracle DB DB-OR-${String(i + 1).padStart(2,"0")}`, "syslog_tcp", "auto", 7100 + i, `Oracle Database audit trail`)),
    // ── Okta IAM (2) ──
    ...Array.from({ length: 2 }, (_, i) => src(`Okta IAM IAM-OK-${String(i + 1).padStart(2,"0")}`, "cloud_api", "json", undefined, `Okta identity and access management`)),
    // ── Duo Security (2) ──
    ...Array.from({ length: 2 }, (_, i) => src(`Duo MFA IAM-DU-${String(i + 1).padStart(2,"0")}`, "cloud_api", "json", undefined, `Duo Security MFA`)),
    // ── Active Directory (Microsoft NPS) (2) ──
    ...Array.from({ length: 2 }, (_, i) => src(`AD/NPS Radius IAM-AD-${String(i + 1).padStart(2,"0")}`, "syslog_tcp", "auto", 7200 + i, `Active Directory NPS RADIUS`)),
    // ── Cisco AnyConnect VPN (3) ──
    ...Array.from({ length: 3 }, (_, i) => src(`Cisco VPN VPN-CC-${String(i + 1).padStart(2,"0")}`, "syslog_tcp", "auto", 7300 + i, `Cisco AnyConnect VPN`)),
    // ── Palo Alto GlobalProtect VPN (2) ──
    ...Array.from({ length: 2 }, (_, i) => src(`PA GlobalProtect VPN VPN-PA-${String(i + 1).padStart(2,"0")}`, "syslog_tcp", "auto", 7400 + i, `Palo Alto GlobalProtect VPN`)),
    // ── Zscaler (2) ──
    ...Array.from({ length: 2 }, (_, i) => src(`Zscaler ZIA/ZPA ZPA-${String(i + 1).padStart(2,"0")}`, "cloud_api", "json", undefined, `Zscaler Internet Access`)),
    // ── DNS Servers (5) ──
    ...Array.from({ length: 5 }, (_, i) => src(`DNS Server DNS-${String(i + 1).padStart(2,"0")}`, "syslog_udp", "auto", 7500 + i, `BIND/Windows DNS server`)),
    // ── DHCP Servers (2) ──
    ...Array.from({ length: 2 }, (_, i) => src(`DHCP Server DHCP-${String(i + 1).padStart(2,"0")}`, "syslog_udp", "auto", 7600 + i, `Windows/ISC DHCP server`)),
    // ── Kubernetes/Container (4) ──
    ...Array.from({ length: 4 }, (_, i) => src(`Kubernetes K8s-${String(i + 1).padStart(2,"0")}`, "kafka", "json", undefined, `Kubernetes audit and pod logs`)),
    // ── Docker Engine (3) ──
    ...Array.from({ length: 3 }, (_, i) => src(`Docker Engine DCK-${String(i + 1).padStart(2,"0")}`, "beats", "json", undefined, `Docker container runtime logs`)),
    // ── Email Security - Proofpoint (2) ──
    ...Array.from({ length: 2 }, (_, i) => src(`Proofpoint Email SEC EMAIL-PP-${String(i + 1).padStart(2,"0")}`, "cloud_api", "json", undefined, `Proofpoint email security`)),
    // ── Microsoft Exchange (2) ──
    ...Array.from({ length: 2 }, (_, i) => src(`Microsoft Exchange EMAIL-EX-${String(i + 1).padStart(2,"0")}`, "file_watch", "auto", undefined, `MS Exchange mail server logs`)),
    // ── Office 365 / M365 (2) ──
    ...Array.from({ length: 2 }, (_, i) => src(`Microsoft 365 CLOUD-M365-${String(i + 1).padStart(2,"0")}`, "cloud_api", "json", undefined, `Microsoft 365 audit logs`)),
    // ── Splunk Universal Forwarder (3) ──
    ...Array.from({ length: 3 }, (_, i) => src(`Splunk UF Forwarder SPL-${String(i + 1).padStart(2,"0")}`, "beats", "json", undefined, `Splunk Universal Forwarder to ExSIEM`)),
    // ── Elastic Beats (3) ──
    ...Array.from({ length: 3 }, (_, i) => src(`Elastic Filebeat ELK-${String(i + 1).padStart(2,"0")}`, "beats", "json", undefined, `Elastic Filebeat log shipper`)),
    // ── Print Servers (2) ──
    ...Array.from({ length: 2 }, (_, i) => src(`Print Server PRNT-${String(i + 1).padStart(2,"0")}`, "syslog_udp", "auto", 7700 + i, `Windows print server events`)),
    // ── OT/SCADA (3) ──
    ...Array.from({ length: 3 }, (_, i) => src(`OT SCADA Gateway OT-${String(i + 1).padStart(2,"0")}`, "syslog_tcp", "auto", 7800 + i, `Industrial control system gateway`)),
    // ── Backup Systems (2) ──
    ...Array.from({ length: 2 }, (_, i) => src(`Veeam Backup BKP-${String(i + 1).padStart(2,"0")}`, "syslog_tcp", "auto", 7900 + i, `Veeam Backup and Replication`)),
    // ── Vulnerability Scanner (2) ──
    ...Array.from({ length: 2 }, (_, i) => src(`Nessus/Qualys VULN-${String(i + 1).padStart(2,"0")}`, "webhook", "json", undefined, `Vulnerability scan results`)),
  ];
}

// ─── Security Log generation ─────────────────────────────────────────────────

// Baseline normal Windows authentication (14-28 days ago, 9am-5pm)
function makeBaselineAuthLogs(tenantId: string, count: number): any[] {
  const rows = [];
  const normalHours = [8, 9, 9, 9, 10, 10, 10, 11, 13, 14, 15, 16, 17];
  for (let i = 0; i < count; i++) {
    const user = randFrom(USERS);
    const srcIp = randFrom(INTERNAL_IPS);
    const host  = randFrom(WIN_HOSTS);
    const daysBack = randInt(14, 28);
    const hour   = randFrom(normalHours);
    rows.push({
      id: uuid(), tenantId,
      timestamp: daysAgo(daysBack, hour, 1),
      source: "Windows Security", level: "info",
      message: `User ${user} successfully logged on to ${host} (EventID 4624 Type 3)`,
      sourceIp: srcIp, destinationIp: randFrom(DC_IPS),
      category: "authentication", action: "login",
      user, protocol: "kerberos", threatScore: null,
      port: 88, iocs: null,
    });
  }
  return rows;
}

// Baseline network scan data (normal, few ports)
function makeBaselineNetworkLogs(tenantId: string, count: number): any[] {
  const rows = [];
  for (let i = 0; i < count; i++) {
    const srcIp = randFrom(INTERNAL_IPS);
    const dstIp = randFrom(SERVER_IPS);
    const daysBack = randInt(14, 28);
    rows.push({
      id: uuid(), tenantId,
      timestamp: daysAgo(daysBack, randInt(9, 17), 1),
      source: "Palo Alto FW", level: "info",
      message: `Traffic allowed from ${srcIp} to ${dstIp} port ${randFrom([80, 443, 445, 3389, 22])}`,
      sourceIp: srcIp, destinationIp: dstIp,
      category: "network", action: "allow",
      port: randFrom([80, 443, 445, 3389, 22]),
      protocol: "tcp", user: null, threatScore: null, iocs: null,
    });
  }
  return rows;
}

// Baseline process execution (normal tools, business hours)
function makeBaselineProcessLogs(tenantId: string, count: number): any[] {
  const normalProcs = ["explorer.exe", "chrome.exe", "outlook.exe", "winword.exe", "excel.exe", "teams.exe", "iexplore.exe", "notepad.exe", "mmc.exe", "cmd.exe"];
  const rows = [];
  for (let i = 0; i < count; i++) {
    const proc = randFrom(normalProcs);
    const user = randFrom(USERS);
    const host = randFrom(WIN_HOSTS);
    const daysBack = randInt(14, 28);
    rows.push({
      id: uuid(), tenantId,
      timestamp: daysAgo(daysBack, randInt(9, 17), 1),
      source: "Windows Security", level: "info",
      message: `Process created: ${proc} by ${user} on ${host} (EventID 4688)`,
      sourceIp: randFrom(INTERNAL_IPS),
      category: "endpoint", action: "execute",
      user, protocol: null, port: null, threatScore: null, iocs: null,
    });
  }
  return rows;
}

// ── ATTACK SIMULATION LOGS (last 10-15 minutes for BLADE to detect) ──────────

// Attack 1: Brute Force (100+ failed auths from attacker IP, last 8 minutes)
function makeBruteForceAttack(tenantId: string): { logs: any[], attackerIp: string, targetUser: string } {
  const attackerIp = ATTACKER_IPS[0]; // 185.220.101.45
  const targetUser = "administrator";
  const logs = [];
  for (let i = 0; i < 120; i++) {
    logs.push({
      id: uuid(), tenantId,
      timestamp: minsAgo(randInt(1, 8)),
      source: "Windows Security", level: "error",
      message: `Failed password for ${targetUser} from ${attackerIp} port 22 ssh2 (EventID 4625)`,
      sourceIp: attackerIp, destinationIp: DC_IPS[0],
      category: "authentication", action: "login_failed",
      user: targetUser, protocol: "ssh", port: 22, threatScore: 85, iocs: null,
    });
  }
  // Then successful auth (credential spray success)
  logs.push({
    id: uuid(), tenantId,
    timestamp: minsAgo(1),
    source: "Windows Security", level: "warn",
    message: `Account ${targetUser} successfully authenticated from ${attackerIp} (EventID 4624 — after repeated failures)`,
    sourceIp: attackerIp, destinationIp: DC_IPS[0],
    category: "authentication", action: "login",
    user: targetUser, protocol: "ssh", port: 22, threatScore: 95, iocs: null,
  });
  return { logs, attackerIp, targetUser };
}

// Attack 2: Port Scan (100+ distinct ports from one IP, last 5 minutes)
function makePortScanAttack(tenantId: string): { logs: any[], attackerIp: string } {
  const attackerIp = ATTACKER_IPS[1]; // 91.108.56.200
  const logs = [];
  const scannedPorts = Array.from({ length: 120 }, (_, i) => i + 1);
  for (const port of scannedPorts) {
    logs.push({
      id: uuid(), tenantId,
      timestamp: minsAgo(randInt(1, 5)),
      source: "Suricata IDS", level: "warn",
      message: `SCAN port probe from ${attackerIp} to 10.10.0.10 port ${port} BLOCKED (Suricata ET SCAN)`,
      sourceIp: attackerIp, destinationIp: "10.10.0.10",
      category: "network", action: "block",
      user: null, protocol: "tcp", port, threatScore: 70, iocs: null,
    });
  }
  return { logs, attackerIp };
}

// Attack 3: Lateral Movement (one compromised workstation connecting to 25+ hosts)
function makeLateralMovement(tenantId: string): { logs: any[], pivotIp: string, user: string } {
  const pivotIp = INTERNAL_IPS[5]; // 10.10.0.6
  const user = USERS[0]; // john.smith
  const logs = [];
  // Connect to 25 distinct internal hosts (abnormal - baseline shows 2-3)
  const targetHosts = INTERNAL_IPS.slice(10, 35);
  for (const dst of targetHosts) {
    logs.push({
      id: uuid(), tenantId,
      timestamp: minsAgo(randInt(1, 12)),
      source: "Windows Security", level: "warn",
      message: `Logon Type 3 (Network) from ${user}@${pivotIp} to ${dst} via SMB (EventID 4624)`,
      sourceIp: pivotIp, destinationIp: dst,
      category: "authentication", action: "login",
      user, protocol: "smb", port: 445, threatScore: 75, iocs: null,
    });
  }
  return { logs, pivotIp, user };
}

// Attack 4: Suspicious PowerShell (process execution + C2 + obfuscation)
function makeWindowsEndpointAttack(tenantId: string): { logs: any[], attackIp: string, user: string } {
  const attackIp = INTERNAL_IPS[8];
  const user = USERS[2]; // bob.jones
  const c2Domain = C2_DOMAINS[0];
  const c2Ip = ATTACKER_IPS[2];
  const logs = [];

  // Encoded PowerShell execution
  logs.push({
    id: uuid(), tenantId, timestamp: minsAgo(14),
    source: "Windows Security", level: "error",
    message: `Process created: powershell.exe -EncodedCommand [base64] -ExecutionPolicy Bypass -NoProfile on WKS-008 by ${user} (EventID 4688) — suspicious: encoded command`,
    sourceIp: attackIp, category: "endpoint", action: "execute",
    user, protocol: null, port: null, threatScore: 90, iocs: null,
  });
  // credential dumping attempt
  logs.push({
    id: uuid(), tenantId, timestamp: minsAgo(13),
    source: "Windows Security", level: "error",
    message: `Process created: lsass.exe memory access by mimikatz-like process on WKS-008 — credential dumping detected (EventID 4656 Object Access: lsass.exe)`,
    sourceIp: attackIp, category: "endpoint", action: "credential_dump",
    user, protocol: null, port: null, threatScore: 95, iocs: null,
  });
  // C2 beacon callbacks (regular interval — beaconing pattern)
  for (let i = 0; i < 8; i++) {
    logs.push({
      id: uuid(), tenantId, timestamp: minsAgo(14 - i * 1.5),
      source: "Palo Alto FW", level: "warn",
      message: `Outbound HTTPS to ${c2Domain} (${c2Ip}:443) from ${attackIp} — C2 beacon suspected (${i + 1}/8)`,
      sourceIp: attackIp, destinationIp: c2Ip,
      category: "network", action: "allow",
      user: null, protocol: "https", port: 443, threatScore: 88, iocs: null,
    });
  }
  // Privilege escalation
  logs.push({
    id: uuid(), tenantId, timestamp: minsAgo(11),
    source: "Windows Security", level: "error",
    message: `Token privilege enabled: SeDebugPrivilege for ${user} on WKS-008 — privilege escalation (EventID 4703)`,
    sourceIp: attackIp, category: "authentication", action: "privilege_escalation",
    user, protocol: null, port: null, threatScore: 92, iocs: null,
  });
  // Security tool disabled
  logs.push({
    id: uuid(), tenantId, timestamp: minsAgo(10),
    source: "Windows Security", level: "error",
    message: `Windows Defender real-time protection disabled on WKS-008 via PowerShell Set-MpPreference (EventID 5001) — security tool disabled`,
    sourceIp: attackIp, category: "endpoint", action: "security_disabled",
    user, protocol: null, port: null, threatScore: 95, iocs: null,
  });
  // Persistence — scheduled task
  logs.push({
    id: uuid(), tenantId, timestamp: minsAgo(9),
    source: "Windows Security", level: "error",
    message: `Scheduled task created: WindowsUpdate via schtasks.exe pointing to C:\\ProgramData\\svchost32.exe (EventID 4698) — persistence mechanism`,
    sourceIp: attackIp, category: "endpoint", action: "persistence",
    user, protocol: null, port: null, threatScore: 90, iocs: null,
  });
  // Mass file access
  for (let i = 0; i < 110; i++) {
    logs.push({
      id: uuid(), tenantId, timestamp: minsAgo(8 - (i * 0.07)),
      source: "Windows Security", level: "warn",
      message: `File opened: \\\\file-server\\finance\\${user}\\Q${randInt(1,4)}_${2025 + (i % 2)}\\report_${i}.xlsx (EventID 4663)`,
      sourceIp: attackIp, category: "data_access", action: "file_open",
      user, protocol: "smb", port: 445, threatScore: 65, iocs: null,
    });
  }
  // Outbound data exfil
  logs.push({
    id: uuid(), tenantId, timestamp: minsAgo(5),
    source: "Palo Alto FW", level: "error",
    message: `Large data transfer: ${attackIp} → ${c2Ip}:443 — 245MB outbound (unusual_outbound_volume) application: web-browsing`,
    sourceIp: attackIp, destinationIp: c2Ip,
    category: "network", action: "allow",
    user: null, protocol: "https", port: 443, threatScore: 90, iocs: null,
  });
  // Log clearing
  logs.push({
    id: uuid(), tenantId, timestamp: minsAgo(4),
    source: "Windows Security", level: "error",
    message: `Audit log cleared on WKS-008 by ${user}: Security event log cleared (EventID 1102) — log clearing detected`,
    sourceIp: attackIp, category: "endpoint", action: "log_clear",
    user, protocol: null, port: null, threatScore: 95, iocs: null,
  });
  return { logs, attackIp, user };
}

// Attack 5: Off-hours privileged access (2 AM admin login)
function makeOffHoursAttack(tenantId: string): { logs: any[], adminUser: string, ip: string } {
  const adminUser = ADM_USERS[0]; // svc-backup
  const ip = INTERNAL_IPS[15];
  const logs = [];
  const now = new Date();
  now.setHours(2, 30, 0, 0); // Force to 2:30 AM
  const offHoursTs = new Date(now.getTime() - 3 * 60000); // 3 min ago at 2:27 AM

  for (let i = 0; i < 5; i++) {
    logs.push({
      id: uuid(), tenantId,
      timestamp: new Date(offHoursTs.getTime() + i * 30000),
      source: "Windows Security", level: "warn",
      message: `Privileged user ${adminUser} logged on at 02:30 AM from ${ip} (EventID 4624 Type 2 — interactive privileged session outside business hours)`,
      sourceIp: ip, destinationIp: DC_IPS[0],
      category: "authentication", action: "login",
      user: adminUser, protocol: "kerberos", port: 88, threatScore: 80, iocs: null,
    });
  }
  return { logs, adminUser, ip };
}

// Attack 6: DNS tunneling / abnormal DNS (high-frequency subdomain queries)
function makeDNSTunneling(tenantId: string): { logs: any[], srcIp: string } {
  const srcIp = INTERNAL_IPS[20];
  const domain = C2_DOMAINS[1];
  const logs = [];
  for (let i = 0; i < 60; i++) {
    const randSub = Math.random().toString(36).substring(2, 10);
    logs.push({
      id: uuid(), tenantId,
      timestamp: minsAgo(randInt(1, 9)),
      source: "DNS Server", level: "warn",
      message: `DNS query: ${randSub}.${domain} from ${srcIp} (TXT record — potential DNS tunneling)`,
      sourceIp: srcIp, destinationIp: "8.8.8.8",
      category: "network", action: "dns_query",
      user: null, protocol: "dns", port: 53, threatScore: 72, iocs: null,
    });
  }
  return { logs, srcIp };
}

// Attack 7: Impossible travel (same user from two IPs 10 minutes apart, impossible distance)
function makeImpossibleTravel(tenantId: string): { logs: any[], user: string } {
  const traveler = USERS[4]; // michael.torres
  const nyIp  = "203.0.113.10"; // fake US IP
  const sgIp  = "202.78.175.5";  // fake Singapore IP
  const logs = [
    {
      id: uuid(), tenantId, timestamp: minsAgo(12),
      source: "Okta IAM", level: "warn",
      message: `User ${traveler} authenticated from ${nyIp} (New York, US) — IP:203.0.113.10`,
      sourceIp: nyIp, destinationIp: DC_IPS[0],
      category: "authentication", action: "login",
      user: traveler, protocol: "saml", port: 443, threatScore: 0, iocs: null,
    },
    {
      id: uuid(), tenantId, timestamp: minsAgo(5),
      source: "Okta IAM", level: "error",
      message: `User ${traveler} authenticated from ${sgIp} (Singapore) 7 minutes after New York login — IMPOSSIBLE TRAVEL`,
      sourceIp: sgIp, destinationIp: DC_IPS[0],
      category: "authentication", action: "login",
      user: traveler, protocol: "saml", port: 443, threatScore: 90, iocs: null,
    },
  ];
  return { logs, user: traveler };
}

// ─── IOC Entries ──────────────────────────────────────────────────────────────

function buildIocEntries(tenantId: string, userId: string) {
  const now = new Date();
  return [
    // Attacker IPs
    ...ATTACKER_IPS.map(ip => ({
      id: uuid(), tenantId, type: "IP" as const, value: ip,
      source: "Threat Intel Feed", threatLevel: "critical" as const,
      confidence: 95, isActive: true, tags: ["apt", "c2", "scanner"],
      description: `Known malicious IP — active C2/scanning node`,
      createdBy: undefined, firstSeen: new Date(Date.now() - 30 * 86400000), lastSeen: now,
    })),
    // C2 Domains
    ...C2_DOMAINS.map(domain => ({
      id: uuid(), tenantId, type: "Domain" as const, value: domain,
      source: "MISP Community Feed", threatLevel: "critical" as const,
      confidence: 92, isActive: true, tags: ["c2", "malware", "phishing"],
      description: `C2 domain used in active campaign`,
      createdBy: undefined, firstSeen: new Date(Date.now() - 14 * 86400000), lastSeen: now,
    })),
    // Malware hashes
    {
      id: uuid(), tenantId, type: "Hash" as const, value: "4d1740485713a2ab3a4f5822a01f645f",
      source: "VirusTotal", threatLevel: "high" as const,
      confidence: 88, isActive: true, tags: ["ransomware", "lockbit"],
      description: "LockBit ransomware dropper MD5",
      createdBy: undefined, firstSeen: new Date(Date.now() - 7 * 86400000), lastSeen: now,
    },
    {
      id: uuid(), tenantId, type: "Hash" as const, value: "a7a5f24b5c8b5a9c1f3e2b1d4c6e8f0a",
      source: "Internal Analysis", threatLevel: "high" as const,
      confidence: 85, isActive: true, tags: ["cobalt-strike", "beacon"],
      description: "Cobalt Strike beacon SHA256",
      createdBy: undefined, firstSeen: new Date(Date.now() - 5 * 86400000), lastSeen: now,
    },
    // Phishing URL
    {
      id: uuid(), tenantId, type: "URL" as const, value: "https://update.windowsdefender-check.com/payload.exe",
      source: "Phishing Feed", threatLevel: "critical" as const,
      confidence: 99, isActive: true, tags: ["phishing", "malware-delivery"],
      description: "Phishing URL delivering malware payload",
      createdBy: undefined, firstSeen: new Date(Date.now() - 2 * 86400000), lastSeen: now,
    },
  ];
}

// ─── Correlation Rules ────────────────────────────────────────────────────────

// Three of these rules were written with `operator: "="`, which no matching
// engine understands: compileRule warns and compiles the condition to
// `() => false`, and the recount path returns false. They could not fire on
// the very demo logs seeded beside them — while each carried a fabricated
// triggerCount and lastTriggeredAt, so the rules page showed "Port Scan
// Detected · triggered 12× · 4 min ago" for a rule that had never matched
// anything. The operators are now `equals`, and the trigger history is what it
// truthfully is: none. tests/correlation-demo-rules-fire-on-real-logs.test.ts
// compiles every rule here through the real engine.
export function buildCorrelationRules(tenantId: string, userId: string) {
  const now = new Date();
  const rawRules = [
    {
      id: uuid(), tenantId, name: "Brute Force Attack - SSH/RDP",
      description: "10+ failed auth events from same source in 5 minutes",
      ruleType: "threshold" as const, isEnabled: true, severity: "high" as const,
      conditions: [{ field: "action", operator: "in", value: "fail,block,login_failed" }],
      timeWindow: 300, threshold: 10,
      mitreTechniqueIds: ["T1110"], mitreAttackIds: ["T1110.003"],
      triggerCount: 0, lastTriggeredAt: null,
      createdBy: undefined, createdAt: now, updatedAt: now,
    },
    {
      id: uuid(), tenantId, name: "Lateral Movement - SMB Spread",
      description: "User authenticates to 10+ distinct hosts via SMB in 15 minutes",
      ruleType: "threshold" as const, isEnabled: true, severity: "critical" as const,
      conditions: [{ field: "protocol", operator: "equals", value: "smb" }, { field: "action", operator: "equals", value: "login" }],
      timeWindow: 900, threshold: 10,
      mitreTechniqueIds: ["T1021"], mitreAttackIds: ["T1021.002"],
      triggerCount: 0, lastTriggeredAt: null,
      createdBy: undefined, createdAt: now, updatedAt: now,
    },
    {
      id: uuid(), tenantId, name: "C2 Beaconing - Regular Interval HTTPS",
      description: "Same src-dst pair makes 5+ HTTPS connections in regular intervals",
      ruleType: "pattern_match" as const, isEnabled: true, severity: "critical" as const,
      conditions: [{ field: "protocol", operator: "equals", value: "https" }],
      timeWindow: 900, threshold: 5,
      mitreTechniqueIds: ["T1071"], mitreAttackIds: ["T1071.001"],
      triggerCount: 0, lastTriggeredAt: null,
      createdBy: undefined, createdAt: now, updatedAt: now,
    },
    {
      id: uuid(), tenantId, name: "Suspicious PowerShell Execution",
      description: "PowerShell with encoded command / execution policy bypass",
      ruleType: "pattern_match" as const, isEnabled: true, severity: "high" as const,
      conditions: [{ field: "message", operator: "contains", value: "powershell" }, { field: "message", operator: "contains", value: "EncodedCommand" }],
      timeWindow: 60, threshold: 1,
      mitreTechniqueIds: ["T1059.001"], mitreAttackIds: ["T1059"],
      triggerCount: 0, lastTriggeredAt: null,
      createdBy: undefined, createdAt: now, updatedAt: now,
    },
    {
      id: uuid(), tenantId, name: "Credential Dumping - LSASS Access",
      description: "Process accessing LSASS memory (mimikatz / credential dump indicator)",
      ruleType: "pattern_match" as const, isEnabled: true, severity: "critical" as const,
      conditions: [{ field: "message", operator: "contains", value: "lsass" }, { field: "message", operator: "regex", value: "(?i)(4656|4663|granted\\s*access|0x1010|0x1410|0x143a|mimikatz|credential\\s*dump|sekurlsa|object\\s*access)" }],
      timeWindow: 60, threshold: 1,
      mitreTechniqueIds: ["T1003"], mitreAttackIds: ["T1003.001"],
      triggerCount: 0, lastTriggeredAt: null,
      createdBy: undefined, createdAt: now, updatedAt: now,
    },
    {
      id: uuid(), tenantId, name: "Security Tool Disabled",
      description: "AV/EDR protection disabled on endpoint",
      ruleType: "pattern_match" as const, isEnabled: true, severity: "critical" as const,
      conditions: [{ field: "message", operator: "regex", value: "(?i)(set-mppreference|real-?time\\s*protection\\s*disabl|tamper\\s*protection|\\b5001\\b|defender.{0,40}disabl|antivirus.{0,20}disabl|security\\s+(tool|service).{0,40}(disabl|stopp))" }],
      timeWindow: 60, threshold: 1,
      mitreTechniqueIds: ["T1562"], mitreAttackIds: ["T1562.001"],
      triggerCount: 0, lastTriggeredAt: null,
      createdBy: undefined, createdAt: now, updatedAt: now,
    },
    {
      id: uuid(), tenantId, name: "Persistence - Scheduled Task Created",
      description: "New scheduled task created pointing to non-standard path",
      ruleType: "pattern_match" as const, isEnabled: true, severity: "high" as const,
      conditions: [{ field: "message", operator: "regex", value: "(?i)(scheduled\\s*task\\s*created|\\b4698\\b|schtasks|register-scheduledtask|new-scheduledtask)" }],
      timeWindow: 120, threshold: 1,
      mitreTechniqueIds: ["T1053"], mitreAttackIds: ["T1053.005"],
      triggerCount: 0, lastTriggeredAt: null,
      createdBy: undefined, createdAt: now, updatedAt: now,
    },
    {
      id: uuid(), tenantId, name: "Port Scan Detected",
      description: "Single source scanning 20+ ports in 5 minutes",
      ruleType: "threshold" as const, isEnabled: true, severity: "high" as const,
      conditions: [{ field: "action", operator: "equals", value: "block" }, { field: "category", operator: "equals", value: "network" }],
      timeWindow: 300, threshold: 20,
      mitreTechniqueIds: ["T1046"], mitreAttackIds: ["T1046"],
      triggerCount: 0, lastTriggeredAt: null,
      createdBy: undefined, createdAt: now, updatedAt: now,
    },
    {
      id: uuid(), tenantId, name: "Audit Log Cleared",
      description: "Windows Security event log cleared (EventID 1102)",
      ruleType: "pattern_match" as const, isEnabled: true, severity: "critical" as const,
      conditions: [{ field: "message", operator: "regex", value: "(?i)(\\b110[24]\\b|(security|audit|event)\\s*log\\s*(was\\s)?clear|wevtutil\\s+cl|clear-eventlog)" }],
      timeWindow: 60, threshold: 1,
      mitreTechniqueIds: ["T1070"], mitreAttackIds: ["T1070.001"],
      triggerCount: 0, lastTriggeredAt: null,
      createdBy: undefined, createdAt: now, updatedAt: now,
    },
    {
      id: uuid(), tenantId, name: "Large Data Exfiltration",
      description: "Outbound transfer >100MB to external IP in single session",
      ruleType: "threshold" as const, isEnabled: true, severity: "critical" as const,
      conditions: [{ field: "message", operator: "regex", value: "(?i)(\\b\\d{3,}\\s*(mb|gb)\\b|large\\s*data\\s*transfer|unusual_outbound_volume|data\\s*exfil)" }],
      timeWindow: 300, threshold: 1,
      mitreTechniqueIds: ["T1041"], mitreAttackIds: ["T1041"],
      triggerCount: 0, lastTriggeredAt: null,
      createdBy: undefined, createdAt: now, updatedAt: now,
    },
  ];
  // Map the authoring keys onto the REAL correlation_rules columns. The objects
  // above used `severity`/`timeWindow`(seconds)/`threshold`/`mitreAttackIds`/
  // `lastTriggeredAt`, none of which are columns — drizzle silently dropped them,
  // so every seeded rule persisted as outputSeverity="high" (critical rules shown
  // as high) with timeWindowMinutes=5. Remap to outputSeverity, timeWindowMinutes
  // (seconds→minutes), lastTriggered, and fold threshold into ruleLogic.
  return rawRules.map((r: any) => ({
    id: r.id, tenantId: r.tenantId, name: r.name, description: r.description,
    ruleType: r.ruleType, isEnabled: r.isEnabled,
    conditions: r.conditions,
    // ruleLogic.timeWindow is MINUTES like the column (the editor read it raw, so a 300-second seed opened as 300 minutes).
    ruleLogic: { conditions: r.conditions, timeWindow: Math.max(1, Math.round((r.timeWindow ?? 300) / 60)), threshold: r.threshold },
    timeWindowMinutes: Math.max(1, Math.round((r.timeWindow ?? 300) / 60)),
    outputSeverity: r.severity,
    mitreTechniqueIds: r.mitreTechniqueIds,
    triggerCount: r.triggerCount,
    lastTriggered: r.lastTriggeredAt,
    createdBy: r.createdBy, createdAt: r.createdAt, updatedAt: r.updatedAt,
  }));
}

// ─── Alerts and Offenses ─────────────────────────────────────────────────────

function buildIntegrationAlerts(tenantId: string, attackLogs: Map<string, any[]>) {
  const now = new Date();
  const alertRows: any[] = [];
  const offenseRows: any[] = [];
  const mappingRows: any[] = [];

  const makeAlert = (title: string, severity: any, category: string, srcIp: string, logs: any[], mitreId: string) => {
    const alertId = uuid();
    const offenseId = uuid();
    const logIds = logs.slice(0, 20).map((l: any) => l.id);

    // alerts.status/category are enum-constrained (unlike the free-text offense
    // columns): "open" and the semantic categories below aren't members, so the
    // seeded alerts were invisible to every status/category-scoped filter, count,
    // and facet. Map to valid enum values (the offense rows keep the descriptive
    // category as free text).
    const ALERT_CATEGORY: Record<string, string> = {
      authentication: "intrusion", network: "reconnaissance", endpoint: "malware",
    };
    alertRows.push({
      id: alertId, tenantId, title,
      description: `${title} detected — ${logs.length} correlated events`,
      severity, status: "new", category: (ALERT_CATEGORY[category] ?? "other"),
      offenseId, sourceLogIds: logIds,
      firstSeenAt: logs[0]?.timestamp || minsAgo(15),
      lastSeenAt: logs[logs.length - 1]?.timestamp || minsAgo(1),
      createdAt: now, updatedAt: now,
    });

    offenseRows.push({
      id: offenseId, tenantId, title,
      description: `Auto-generated offense: ${title}. ${logs.length} events correlated.`,
      severity, status: "open",
      source: "correlation_rule", category,
      riskScore: severity === "critical" ? 90 : severity === "high" ? 75 : 55,
      logCount: logs.length, iocCount: 0,
      firstSeen: logs[0]?.timestamp || minsAgo(15),
      lastUpdated: logs[logs.length - 1]?.timestamp || minsAgo(1),
      assignedTo: undefined, resolvedAt: undefined,
      mispTags: [mitreId],
      createdAt: now,
    });

    for (const logId of logIds) {
      mappingRows.push({ id: uuid(), logId, offenseId, relevance: "primary" as const, confidence: 85 });
    }

    return { alertId, offenseId };
  };

  const bruteForceId = makeAlert("Brute Force Attack - SSH/RDP", "high", "authentication", ATTACKER_IPS[0], attackLogs.get("brute_force") || [], "T1110");
  const portScanId = makeAlert("Port Scan Detection", "high", "network", ATTACKER_IPS[1], attackLogs.get("port_scan") || [], "T1046");
  const lateralId = makeAlert("Lateral Movement - SMB Spread", "critical", "authentication", INTERNAL_IPS[5], attackLogs.get("lateral") || [], "T1021");
  const endpointId = makeAlert("Advanced Endpoint Compromise - PowerShell + C2", "critical", "endpoint", INTERNAL_IPS[8], attackLogs.get("endpoint") || [], "T1059.001");
  const offHoursId = makeAlert("Off-Hours Privileged Access", "high", "authentication", INTERNAL_IPS[15], attackLogs.get("off_hours") || [], "T1078");
  const dnsTunnelId = makeAlert("DNS Tunneling Detected", "high", "network", INTERNAL_IPS[20], attackLogs.get("dns_tunnel") || [], "T1071");

  return { alertRows, offenseRows, mappingRows, offenseIds: [endpointId.offenseId, lateralId.offenseId, bruteForceId.offenseId] };
}

// ─── UEBA Anomalies (direct insert, BLADE engine would generate these) ─────

function buildUebaAnomalies(tenantId: string, offenseId: string) {
  const now = new Date();
  const a = (anomalyType: string, anomalyCategory: string, severity: string, description: string, sourceIp: string | null,
             baselineDeviation: number, riskContribution: number, evidenceData: object, linkedOffenseId: string | null, minsAgoN: number) => ({
    id: uuid(), tenantId, anomalyType, anomalyCategory, severity, description,
    sourceIp: sourceIp || undefined,
    baselineDeviation, riskContribution, evidenceData, status: "new",
    linkedOffenseId: linkedOffenseId || undefined,
    detectedAt: minsAgo(minsAgoN), createdAt: minsAgo(minsAgoN),
  });
  return [
    a("credential_dumping", "credential_access", "critical",
      `LSASS memory access pattern detected on ${INTERNAL_IPS[8]} — matches credential dumping behavior (BLADE z-score: 7.4)`,
      INTERNAL_IPS[8], 7.4, 25, { lsassAccess: 3, baseline: 0.1, zscore: 7.4, technique: "T1003" }, offenseId, 13),
    a("suspicious_execution", "execution", "high",
      `${USERS[2]} executed encoded PowerShell — suspicious execution pattern (BLADE z-score: 5.1)`,
      null, 5.1, 15, { encodedCommands: 2, normalMean: 0, zscore: 5.1, technique: "T1059.001" }, offenseId, 14),
    a("lateral_movement", "lateral_movement", "critical",
      `${INTERNAL_IPS[5]} connected to 25 distinct internal hosts in 12 minutes (BLADE baseline: 2.1 ± 0.8, z-score: 8.2)`,
      INTERNAL_IPS[5], 8.2, 25, { distinctHosts: 25, baselineMean: 2.1, zscore: 8.2, technique: "T1021" }, offenseId, 10),
    a("unusual_credential_use", "lateral_movement", "critical",
      `${USERS[0]} authenticated to 25 systems in 12 min (BLADE baseline: 2 hosts/day, z-score: 8.2)`,
      null, 8.2, 25, { hostsAccessed: 25, dailyBaseline: 2, zscore: 8.2, technique: "T1078" }, null, 9),
    a("brute_force", "credential_access", "critical",
      `${ATTACKER_IPS[0]} made 120 failed auth attempts in 8 minutes (BLADE z-score: 9.1)`,
      ATTACKER_IPS[0], 9.1, 25, { failedAttempts: 120, timeWindowMins: 8, zscore: 9.1, technique: "T1110" }, null, 7),
    a("port_scan", "discovery", "high",
      `${ATTACKER_IPS[1]} probed 120 distinct TCP ports in 5 minutes (BLADE baseline: 3.2 ± 1.1, z-score: 6.3)`,
      ATTACKER_IPS[1], 6.3, 15, { portsScanned: 120, baselineMean: 3.2, zscore: 6.3, technique: "T1046" }, null, 5),
    a("data_staging", "collection", "high",
      `${USERS[2]} accessed 110 financial files in 8 minutes before large outbound transfer (data staging pattern)`,
      null, 4.8, 15, { filesAccessed: 110, timeWindowMins: 8, zscore: 4.8, technique: "T1560" }, offenseId, 8),
    a("security_tool_disabled", "defense_evasion", "critical",
      `Windows Defender disabled on ${INTERNAL_IPS[8]} (BLADE — security tool disabled pattern, zero tolerance)`,
      INTERNAL_IPS[8], 10.0, 25, { disableAttempts: 1, zscore: 10.0, technique: "T1562" }, offenseId, 10),
    a("abnormal_dns", "command_and_control", "high",
      `${INTERNAL_IPS[20]} made 60 DNS queries to random subdomains of ${C2_DOMAINS[1]} (DNS tunneling pattern, z-score: 5.9)`,
      INTERNAL_IPS[20], 5.9, 15, { dnsQueries: 60, uniqueSubdomains: 60, domain: C2_DOMAINS[1], zscore: 5.9, technique: "T1071" }, null, 7),
    a("impossible_travel", "initial_access", "critical",
      `${USERS[4]} authenticated from NY (203.0.113.10) then Singapore (202.78.175.5) 7 minutes later — impossible travel`,
      null, 10.0, 25, { location1: "New York, US", location2: "Singapore", timeDeltaMinutes: 7, technique: "T1078" }, null, 5),
  ];
}

// ─── UEBA User Profiles ───────────────────────────────────────────────────────

function buildUebaProfiles(tenantId: string) {
  const prof = (username: string, riskScore: number, riskLevel: string, anomalyCount: number, isWatched: boolean, watchReason: string | null) => ({
    id: uuid(), tenantId, username,
    riskScore, riskLevel,
    normalLoginHours: { start: 8, end: 18 },
    anomalyCount30Days: anomalyCount,
    lastActivityAt: minsAgo(randInt(1, 120)),
    lastLoginAt: minsAgo(randInt(30, 240)),
    behaviorBaselineComplete: true,
    baselineStartDate: daysAgo(28),
    baselineEndDate: daysAgo(1),
    isWatched,
    watchReason: watchReason || undefined,
    watchedAt: isWatched ? minsAgo(30) : undefined,
    createdAt: daysAgo(30), updatedAt: new Date(),
  });
  return [
    prof(USERS[0], 95, "critical", 8, true, "High-risk behavior detected by BLADE"),
    prof(USERS[1], 88, "high", 5, true, "High-risk behavior detected by BLADE"),
    prof(USERS[2], 45, "medium", 1, false, null),
    prof(USERS[3], 30, "low", 0, false, null),
    prof(USERS[4], 82, "high", 3, false, null),
    prof(ADM_USERS[0], 75, "high", 3, true, "Privileged account monitoring"),
    prof(ADM_USERS[1], 60, "medium", 2, false, null),
    prof(ADM_USERS[2], 40, "medium", 0, false, null),
  ];
}

// ─── Network Assets ───────────────────────────────────────────────────────────

function buildNetworkAssets(tenantId: string) {
  return [
    ...WIN_HOSTS.slice(0, 20).map((host, i) => ({
      id: uuid(), tenantId,
      name: host, assetType: "workstation",
      ipAddress: INTERNAL_IPS[i], hostname: host,
      operatingSystem: randFrom(["Windows 10 Enterprise", "Windows 11 Enterprise"]),
      criticality: randFrom(["low", "medium", "high"]),
      status: "active", department: randFrom(["Finance", "HR", "IT", "Engineering", "Legal"]),
      owner: randFrom(USERS), location: randFrom(["New York", "Chicago", "Austin"]),
    })),
    ...SRV_HOSTS.map((host, i) => ({
      id: uuid(), tenantId,
      name: host, assetType: "server",
      ipAddress: SERVER_IPS[i] || `10.10.2.${i + 1}`, hostname: host,
      operatingSystem: randFrom(["Windows Server 2022", "Ubuntu 22.04 LTS", "RHEL 9"]),
      criticality: "high",
      status: "active", department: "IT",
      owner: "svc-domain-admin", location: "Data Center",
    })),
    ...DC_IPS.map((ip, i) => ({
      id: uuid(), tenantId,
      name: `DC-${String(i + 1).padStart(2, "0")}`, assetType: "domain_controller",
      ipAddress: ip, hostname: `DC-${String(i + 1).padStart(2, "0")}`,
      operatingSystem: "Windows Server 2022",
      criticality: "critical", status: "active",
      department: "IT", owner: "Administrator", location: "Data Center",
    })),
  ];
}

// ─── Cluster Nodes (Fleet Dashboard) ─────────────────────────────────────────

function buildClusterNodes() {
  // cluster_nodes schema: id, node_name, node_type, ip_address, port, status,
  //   eps_current, eps_peak, logs_forwarded_total, version, last_heartbeat, registered_at, metadata
  const nodeConfigs = [
    { name: "exsiem-collector-01", type: "collector", ip: "10.10.100.1",  port: 5000, eps: 6383 },
    { name: "exsiem-collector-02", type: "collector", ip: "10.10.100.2",  port: 5001, eps: 5200 },
    { name: "exsiem-collector-03", type: "collector", ip: "10.10.100.3",  port: 5002, eps: 4800 },
    { name: "exsiem-correlator-01", type: "correlator", ip: "10.10.100.4", port: 5010, eps: 8100 },
    { name: "exsiem-correlator-02", type: "correlator", ip: "10.10.100.5", port: 5011, eps: 7400 },
    { name: "exsiem-storage-01",   type: "storage",   ip: "10.10.100.6",  port: 5020, eps: 0    },
    { name: "exsiem-storage-02",   type: "storage",   ip: "10.10.100.7",  port: 5021, eps: 0    },
    { name: "exsiem-search-01",    type: "search",    ip: "10.10.100.8",  port: 5030, eps: 0    },
    { name: "exsiem-ai-01",        type: "ai",        ip: "10.10.100.9",  port: 5040, eps: 1200 },
    { name: "exsiem-edge-nyc-01",  type: "collector", ip: "10.10.101.1",  port: 5000, eps: 2100 },
    { name: "exsiem-edge-chi-01",  type: "collector", ip: "10.10.102.1",  port: 5000, eps: 1800 },
    { name: "exsiem-edge-lax-01",  type: "collector", ip: "10.10.103.1",  port: 5000, eps: 1500 },
  ];
  return nodeConfigs.map(n => ({
    id: uuid(),
    nodeName: n.name,
    nodeType: n.type,
    ipAddress: n.ip,
    port: n.port,
    status: "online",
    epsCurrent: n.eps,
    epsPeak: Math.round(n.eps * 1.3),
    logsForwardedTotal: randInt(1000000, 99999999),
    version: "1.0.0",
    lastHeartbeat: new Date(Date.now() - randInt(5000, 30000)),
    registeredAt: daysAgo(30),
    metadata: {
      cpu: randInt(15, 65), memory: randInt(30, 75), disk: randInt(20, 60),
      region: ["us-east-1", "us-central-1", "us-west-2"][Math.floor(Math.random() * 3)],
      uptime: randInt(86400, 2592000),
    },
  }));
}

// ─── Auto-trigger Playbooks ──────────────────────────────────────────────────

function buildAutoTriggerPlaybooks(tenantId: string, userId: string) {
  const now = new Date();
  const playbooks = [
    {
      id: uuid(), tenantId, name: "Auto: Endpoint Compromise Response",
      description: "Automatic response to critical endpoint compromise detection",
      category: "incident_response", triggerType: "automatic",
      triggerConditions: { severity: "critical", category: "endpoint" },
      isEnabled: true, isTemplate: false, priority: 1,
      requiresApproval: false, executionCount: 3, successCount: 3, failureCount: 0,
      createdBy: undefined, lastModifiedBy: userId, createdAt: now, updatedAt: now,
    },
    {
      id: uuid(), tenantId, name: "Auto: Lateral Movement Containment",
      description: "Automatic containment when lateral movement detected",
      category: "incident_response", triggerType: "automatic",
      triggerConditions: { severity: "critical", mitreTactic: "Lateral Movement" },
      isEnabled: true, isTemplate: false, priority: 2,
      requiresApproval: false, executionCount: 2, successCount: 2, failureCount: 0,
      createdBy: undefined, lastModifiedBy: userId, createdAt: now, updatedAt: now,
    },
    {
      id: uuid(), tenantId, name: "Auto: Brute Force Block & Notify",
      description: "Block attacker IP and notify SOC on brute force detection",
      category: "threat_response", triggerType: "automatic",
      triggerConditions: { severity: "high", category: "authentication" },
      isEnabled: true, isTemplate: false, priority: 3,
      requiresApproval: false, executionCount: 8, successCount: 7, failureCount: 1,
      createdBy: undefined, lastModifiedBy: userId, createdAt: now, updatedAt: now,
    },
    {
      id: uuid(), tenantId, name: "Auto: IOC Match - Threat Hunt",
      description: "Initiate threat hunt when IOC match detected in logs",
      category: "threat_response", triggerType: "automatic",
      triggerConditions: { iocMatch: true },
      isEnabled: true, isTemplate: false, priority: 4,
      requiresApproval: false, executionCount: 5, successCount: 5, failureCount: 0,
      createdBy: undefined, lastModifiedBy: userId, createdAt: now, updatedAt: now,
    },
  ];

  const steps: any[] = [];
  for (const pb of playbooks) {
    const pbSteps = [
      { name: "Create Investigation Case", type: "create_case", config: { priority: "critical", assignTo: "soc-team" } },
      { name: "Snapshot Endpoint State", type: "enrich_ioc", config: { scope: "endpoint_memory_and_processes" } },
      { name: "Block Attacker IP at Firewall", type: "block_ip", config: { firewall: "auto", duration: 86400 } },
      { name: "Isolate Compromised Host", type: "isolate_host", config: { method: "network_quarantine" } },
      { name: "Notify SOC Team", type: "send_notification", config: { channel: "slack", severity: "critical" } },
      { name: "Generate Incident Report", type: "generate_report", config: { template: "incident_response" } },
    ];

    for (let i = 0; i < pbSteps.length; i++) {
      steps.push({
        id: uuid(), playbookId: pb.id,
        name: pbSteps[i].name, description: `Step ${i + 1}: ${pbSteps[i].name}`,
        stepOrder: i + 1, actionType: pbSteps[i].type,
        actionConfig: pbSteps[i].config,
        retryCount: 2, timeoutSeconds: 60,
        onSuccess: i < pbSteps.length - 1 ? "continue" : "stop",
        onFailure: "continue",
      });
    }
  }

  return { playbooks, steps };
}

// ─── Main Seeder ──────────────────────────────────────────────────────────────

export async function runFullIntegrationSeed(tenantId: string, userId?: string): Promise<any> {
  log.info("Starting full integration seed", { tenantId });
  if (!userId) userId = tenantId; // Fallback: admin user ID matches tenant ID in this setup
  const results: Record<string, number> = {};

  // 0. Clear any existing integration test data marker
  const alreadySeeded = await db.select({ c: sql<number>`count(*)::int` })
    .from(logIngestionSources)
    .where(eq(logIngestionSources.tenantId, tenantId));

  if ((alreadySeeded[0]?.c || 0) >= 50) {
    // Already has substantial data — do a targeted enhancement pass instead
    log.info("Tenant already has log sources, doing enhancement pass only");
    return await runEnhancementPass(tenantId, userId);
  }

  // 1. Create 300 log source configurations
  log.info("Creating log sources...");
  const sources = buildLogSources(tenantId);
  await db.insert(logIngestionSources).values(sources).onConflictDoNothing();
  results.logSources = sources.length;

  // 2. Create IOC entries
  log.info("Creating IOC entries...");
  const iocs = buildIocEntries(tenantId, userId);
  await db.insert(iocEntries).values(iocs).onConflictDoNothing();
  results.iocs = iocs.length;

  // 3. Create correlation rules
  log.info("Creating correlation rules...");
  const corrRules = buildCorrelationRules(tenantId, userId);
  await db.insert(correlationRules).values(corrRules).onConflictDoNothing();
  results.correlationRules = corrRules.length;

  // 4. Insert historical baseline logs (for BLADE engine)
  log.info("Inserting historical baseline logs...");
  const baselineAuth = makeBaselineAuthLogs(tenantId, 1500);
  const baselineNet  = makeBaselineNetworkLogs(tenantId, 800);
  const baselineProc = makeBaselineProcessLogs(tenantId, 700);
  const allBaseline  = [...baselineAuth, ...baselineNet, ...baselineProc];
  // Insert in batches of 200
  for (let i = 0; i < allBaseline.length; i += 200) {
    await db.insert(securityLogs).values(allBaseline.slice(i, i + 200)).onConflictDoNothing();
  }
  results.baselineLogs = allBaseline.length;

  // 5. Insert attack simulation logs
  log.info("Inserting attack simulation logs...");
  const bfAttack     = makeBruteForceAttack(tenantId);
  const psAttack     = makePortScanAttack(tenantId);
  const latAttack    = makeLateralMovement(tenantId);
  const epAttack     = makeWindowsEndpointAttack(tenantId);
  const ohAttack     = makeOffHoursAttack(tenantId);
  const dnsTunnel    = makeDNSTunneling(tenantId);
  const impossTravel = makeImpossibleTravel(tenantId);

  const attackLogMap = new Map<string, any[]>([
    ["brute_force", bfAttack.logs],
    ["port_scan",   psAttack.logs],
    ["lateral",     latAttack.logs],
    ["endpoint",    epAttack.logs],
    ["off_hours",   ohAttack.logs],
    ["dns_tunnel",  dnsTunnel.logs],
    ["impos_travel",impossTravel.logs],
  ]);

  const allAttack = [...bfAttack.logs, ...psAttack.logs, ...latAttack.logs,
    ...epAttack.logs, ...ohAttack.logs, ...dnsTunnel.logs, ...impossTravel.logs];
  for (let i = 0; i < allAttack.length; i += 200) {
    await db.insert(securityLogs).values(allAttack.slice(i, i + 200)).onConflictDoNothing();
  }
  results.attackLogs = allAttack.length;

  // 6. Create alerts and offenses from attack logs (offenses first — alerts FK references offenses.id)
  log.info("Creating alerts and offenses...");
  const { alertRows, offenseRows, mappingRows, offenseIds } = buildIntegrationAlerts(tenantId, attackLogMap);
  await db.insert(offenses).values(offenseRows).onConflictDoNothing();
  await db.insert(alerts).values(alertRows).onConflictDoNothing();
  await db.insert(logOffenseMapping).values(mappingRows).onConflictDoNothing();
  results.alerts = alertRows.length;
  results.offenses = offenseRows.length;

  // 7. Create UEBA anomalies
  log.info("Creating UEBA anomalies...");
  const uebaRows = buildUebaAnomalies(tenantId, offenseIds[0]);
  await db.insert(uebaAnomalies).values(uebaRows).onConflictDoNothing();
  results.uebaAnomalies = uebaRows.length;

  // 8. Create UEBA user profiles
  log.info("Creating UEBA user profiles...");
  const profiles = buildUebaProfiles(tenantId);
  await db.insert(uebaUserProfiles).values(profiles).onConflictDoNothing();
  results.uebaProfiles = profiles.length;

  // 9. Create network assets
  log.info("Creating network assets...");
  const assets = buildNetworkAssets(tenantId);
  await db.insert(networkAssets).values(assets).onConflictDoNothing();
  results.networkAssets = assets.length;

  // 10. Create cluster nodes for fleet dashboard
  log.info("Creating cluster nodes...");
  const nodes = buildClusterNodes();
  await db.execute(sql`
    INSERT INTO cluster_nodes (id, node_name, node_type, ip_address, port, status, version,
      eps_current, eps_peak, logs_forwarded_total, last_heartbeat, registered_at, metadata)
    VALUES ${sql.join(nodes.map(node => sql`(
      ${node.id}, ${node.nodeName}, ${node.nodeType}, ${node.ipAddress}, ${node.port},
      ${node.status}, ${node.version},
      ${node.epsCurrent}, ${node.epsPeak}, ${node.logsForwardedTotal},
      ${node.lastHeartbeat}, ${node.registeredAt},
      ${JSON.stringify(node.metadata)}::jsonb
    )`), sql`, `)}
    ON CONFLICT (id) DO UPDATE SET
      last_heartbeat = now(),
      eps_current = EXCLUDED.eps_current,
      status = 'online'
  `);
  results.clusterNodes = nodes.length;

  // 11. Create auto-trigger playbooks with steps
  log.info("Creating auto-trigger playbooks...");
  const { playbooks, steps } = buildAutoTriggerPlaybooks(tenantId, userId);
  await db.insert(soarPlaybooks).values(playbooks).onConflictDoNothing();
  await db.insert(soarPlaybookSteps).values(steps).onConflictDoNothing();
  results.playbooks = playbooks.length;
  results.playbookSteps = steps.length;

  // 12. Seed default RBAC roles. /api/roles was returning empty arrays out
  // of the box because no installation step inserted built-in roles. Three
  // baseline roles cover the common SOC org: admin (everything), analyst
  // (read/triage/assign, no admin), viewer (read-only).
  log.info("Seeding default roles...");
  const defaultRoles = [
    {
      name: "admin",
      displayName: "Administrator",
      description: "Full access to all resources and settings",
      permissions: [
        "users:*", "tenants:*", "roles:*", "settings:*", "logs:*",
        "alerts:*", "offenses:*", "iocs:*", "rules:*", "playbooks:*",
        "reports:*", "integrations:*", "ai:*",
      ],
      isSystemRole: true,
      tenantId,
    },
    {
      name: "analyst",
      displayName: "Analyst",
      description: "Triage, investigate, and respond — no admin / billing",
      permissions: [
        "logs:read", "logs:search", "alerts:*", "offenses:*", "iocs:*",
        "rules:read", "rules:create", "playbooks:read", "playbooks:execute",
        "reports:read", "reports:create", "ai:use",
      ],
      isSystemRole: true,
      tenantId,
    },
    {
      name: "viewer",
      displayName: "Viewer",
      description: "Read-only access to dashboards and reports",
      permissions: ["logs:read", "alerts:read", "offenses:read", "iocs:read", "reports:read"],
      isSystemRole: true,
      tenantId,
    },
  ];
  await db.insert(roles).values(defaultRoles).onConflictDoNothing();
  results.roles = defaultRoles.length;

  // 13. Seed sample entity profiles so the Entities page isn't empty on a
  // fresh install. Pull from the IOC + asset rows we already inserted so
  // analysts see a realistic baseline.
  log.info("Seeding sample entity profiles...");
  const sampleEntities = iocs.slice(0, 30).map((ioc: any) => {
    const entityType = ioc.type === "IP"      ? "ip_address"
                     : ioc.type === "Domain"  ? "domain"
                     : ioc.type === "URL"     ? "url"
                     : ioc.type === "Hash"    ? "file_hash"
                     : ioc.type === "Email"   ? "email"
                     : "ip_address";
    const riskLevel = ioc.threatLevel === "critical" ? "critical"
                    : ioc.threatLevel === "high"     ? "high"
                    : ioc.threatLevel === "medium"   ? "medium"
                    : "low";
    return {
      tenantId,
      entityType,
      normalizedValue: String(ioc.value).toLowerCase(),
      displayName: ioc.value,
      riskScore: ioc.threatLevel === "critical" ? 90
               : ioc.threatLevel === "high"     ? 70
               : ioc.threatLevel === "medium"   ? 40
               : 15,
      riskLevel,
      confidence: ioc.confidence ?? 60,
      totalSightings: 1,
      tags: ioc.tags ?? [],
    };
  });
  if (sampleEntities.length > 0) {
    await db.insert(entityProfiles).values(sampleEntities).onConflictDoNothing();
  }
  results.entityProfiles = sampleEntities.length;

  log.info("Full integration seed complete", results);
  return { success: true, results };
}

// Enhancement pass for already-seeded tenants
async function runEnhancementPass(tenantId: string, userId: string) {
  const results: Record<string, number> = {};

  // Add attack logs. off_hours/dns_tunnel must be generated here too — previously they
  // were mapped to [] below, so the "Off-Hours Privileged Access" and "DNS Tunneling
  // Detected" offenses this pass creates showed logCount 0 with an empty Logs tab and no
  // logOffenseMapping (evidence-less offenses on any re-seed of an established tenant).
  const epAttack = makeWindowsEndpointAttack(tenantId);
  const bfAttack = makeBruteForceAttack(tenantId);
  const psAttack = makePortScanAttack(tenantId);
  const latAttack = makeLateralMovement(tenantId);
  const ohAttack = makeOffHoursAttack(tenantId);
  const dnsTunnel = makeDNSTunneling(tenantId);
  const allNew = [...epAttack.logs, ...bfAttack.logs, ...psAttack.logs, ...latAttack.logs, ...ohAttack.logs, ...dnsTunnel.logs];
  for (let i = 0; i < allNew.length; i += 100) {
    await db.insert(securityLogs).values(allNew.slice(i, i + 100)).onConflictDoNothing();
  }
  results.newAttackLogs = allNew.length;

  // Build attack log map for offenses
  const attackLogMap = new Map<string, any[]>([
    ["brute_force", bfAttack.logs], ["port_scan", psAttack.logs],
    ["lateral", latAttack.logs], ["endpoint", epAttack.logs],
    ["off_hours", ohAttack.logs], ["dns_tunnel", dnsTunnel.logs],
  ]);

  // Ensure IOCs exist
  const existingIocs = await db.select({ c: sql<number>`count(*)::int` }).from(iocEntries).where(eq(iocEntries.tenantId, tenantId));
  if ((existingIocs[0]?.c || 0) < 10) {
    const iocs = buildIocEntries(tenantId, userId);
    await db.insert(iocEntries).values(iocs).onConflictDoNothing();
    results.iocs = iocs.length;
  }

  // Ensure offenses exist
  const existingOffenses = await db.select({ c: sql<number>`count(*)::int` }).from(offenses).where(eq(offenses.tenantId, tenantId));
  if ((existingOffenses[0]?.c || 0) < 3) {
    const { alertRows, offenseRows, mappingRows, offenseIds } = buildIntegrationAlerts(tenantId, attackLogMap);
    await db.insert(offenses).values(offenseRows).onConflictDoNothing();
    await db.insert(alerts).values(alertRows).onConflictDoNothing();
    await db.insert(logOffenseMapping).values(mappingRows).onConflictDoNothing();
    results.offenses = offenseRows.length;

    // UEBA anomalies
    const uebaRows = buildUebaAnomalies(tenantId, offenseIds[0]);
    await db.insert(uebaAnomalies).values(uebaRows).onConflictDoNothing();
    results.uebaAnomalies = uebaRows.length;

    // UEBA profiles
    const profiles = buildUebaProfiles(tenantId);
    await db.insert(uebaUserProfiles).values(profiles).onConflictDoNothing();
    results.uebaProfiles = profiles.length;
  }

  // Ensure playbooks with steps exist
  const existingPlaybooks = await db.select({ c: sql<number>`count(*)::int` }).from(soarPlaybooks).where(eq(soarPlaybooks.tenantId, tenantId));
  if ((existingPlaybooks[0]?.c || 0) < 2) {
    const { playbooks, steps } = buildAutoTriggerPlaybooks(tenantId, userId);
    await db.insert(soarPlaybooks).values(playbooks).onConflictDoNothing();
    await db.insert(soarPlaybookSteps).values(steps).onConflictDoNothing();
    results.playbooks = playbooks.length;
  }

  // Ensure cluster nodes are fresh
  const nodes = buildClusterNodes();
  await db.execute(sql`
    INSERT INTO cluster_nodes (id, node_name, node_type, ip_address, port, status, version,
      eps_current, eps_peak, logs_forwarded_total, last_heartbeat, registered_at, metadata)
    VALUES ${sql.join(nodes.map(node => sql`(
      ${node.id}, ${node.nodeName}, ${node.nodeType}, ${node.ipAddress}, ${node.port},
      ${node.status}, ${node.version},
      ${node.epsCurrent}, ${node.epsPeak}, ${node.logsForwardedTotal},
      now(), ${node.registeredAt},
      ${JSON.stringify(node.metadata)}::jsonb
    )`), sql`, `)}
    ON CONFLICT (id) DO UPDATE SET
      last_heartbeat = now(),
      eps_current = EXCLUDED.eps_current,
      status = 'online'
  `);
  results.clusterNodes = nodes.length;

  return { success: true, enhanced: true, results };
}
