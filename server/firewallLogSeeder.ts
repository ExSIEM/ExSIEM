/**
 * High-volume firewall log seeder — generates realistic 1000 EPS firewall traffic
 * across all configured firewall sources (Palo Alto, FortiGate, Cisco ASA, Check Point, pfSense).
 *
 * Usage: npx tsx server/firewallLogSeeder.ts
 *
 * #StumpIndustriesLLC;)
 */

import { db } from "./db";
import { securityLogs, logIngestionSources } from "@shared/schema";
import { eq, and, or, ilike, sql } from "drizzle-orm";
import { randomUUID } from "crypto";

const TENANT_ID = "913a6368-33b2-4f5a-a15f-5cfa248d5a48";
const TARGET_EPS = 1000;
const WINDOW_SECONDS = 30; // simulate 30 seconds of 1000 EPS = 30,000 events
const BATCH_SIZE = 500;

// ── Realistic firewall data ──────────────────────────────────────────────────

const INTERNAL_SUBNETS = [
  "10.0.1", "10.0.2", "10.0.3", "10.1.0", "10.1.1",
  "172.16.0", "172.16.1", "172.16.2", "192.168.1", "192.168.2",
];
const INTERNAL_IP = () => {
  const subnet = INTERNAL_SUBNETS[Math.floor(Math.random() * INTERNAL_SUBNETS.length)];
  return `${subnet}.${Math.floor(Math.random() * 253) + 2}`;
};

// Known-malicious IPs mixed in (match IOC entries for offense correlation)
const THREAT_IPS = [
  "185.220.101.45", "91.108.56.200", "192.0.2.45", "5.188.206.14",
  "194.165.16.29", "185.220.101.5", "45.142.212.100", "91.92.240.15",
  "77.73.134.55",  "5.188.86.172",  "45.133.216.190", "198.51.100.77",
  // additional Tor exit nodes / known scanners
  "104.244.72.115", "23.129.64.135", "185.100.87.202", "199.87.154.255",
  "171.25.193.77",  "176.10.99.200",  "109.70.100.25",  "162.247.74.74",
];

const CLEAN_EXTERNAL_IPS = Array.from({ length: 100 }, (_, i) => {
  const octets = [
    [8, 8, 8], [1, 1, 1], [104, 18, 0], [172, 217, 0], [216, 58, 0],
    [13, 107, 0], [151, 101, 0], [3, 5, 0], [52, 202, 0], [34, 120, 0],
  ][i % 10];
  return `${octets[0]}.${octets[1]}.${octets[2] + Math.floor(i / 10)}.${(i * 7 + 1) % 254}`;
});
const EXTERNAL_IP = () => {
  if (Math.random() < 0.08) return THREAT_IPS[Math.floor(Math.random() * THREAT_IPS.length)];
  return CLEAN_EXTERNAL_IPS[Math.floor(Math.random() * CLEAN_EXTERNAL_IPS.length)];
};

const SERVICES: Array<{ port: number; proto: string; app: string }> = [
  { port: 443,  proto: "tcp",  app: "ssl"         },
  { port: 80,   proto: "tcp",  app: "web-browsing" },
  { port: 22,   proto: "tcp",  app: "ssh"          },
  { port: 53,   proto: "udp",  app: "dns"          },
  { port: 3389, proto: "tcp",  app: "rdp"          },
  { port: 445,  proto: "tcp",  app: "smb"          },
  { port: 8443, proto: "tcp",  app: "ssl"          },
  { port: 8080, proto: "tcp",  app: "web-browsing" },
  { port: 25,   proto: "tcp",  app: "smtp"         },
  { port: 587,  proto: "tcp",  app: "smtp"         },
  { port: 993,  proto: "tcp",  app: "imaps"        },
  { port: 3306, proto: "tcp",  app: "mysql"        },
  { port: 5432, proto: "tcp",  app: "postgres"     },
  { port: 1433, proto: "tcp",  app: "mssql"        },
  { port: 389,  proto: "tcp",  app: "ldap"         },
  { port: 636,  proto: "tcp",  app: "ldaps"        },
  { port: 123,  proto: "udp",  app: "ntp"          },
  { port: 161,  proto: "udp",  app: "snmp"         },
  { port: 500,  proto: "udp",  app: "ipsec"        },
  { port: 4444, proto: "tcp",  app: "unknown"      }, // suspicious
  { port: 4445, proto: "tcp",  app: "unknown"      }, // suspicious
  { port: 6667, proto: "tcp",  app: "irc"          }, // C2 channel
  { port: 31337, proto: "tcp", app: "unknown"      }, // classic backdoor port
  { port: 9001, proto: "tcp",  app: "tor"          }, // Tor relay
  { port: 9030, proto: "tcp",  app: "tor"          }, // Tor relay
];

const ACTIONS = ["allow", "allow", "allow", "allow", "allow", "allow", "deny", "deny", "drop", "reset-both"];
const RULE_NAMES = [
  "allow-outbound-web", "allow-outbound-web", "allow-outbound-dns",
  "allow-internal-to-dmz", "allow-vpn-users", "allow-corp-to-dc",
  "block-known-threats", "block-known-threats", "block-tor-exit",
  "block-malware-c2", "drop-invalid-state", "default-deny",
  "allow-smtp-relay", "allow-ldap-internal", "block-lateral-rdp",
  "block-smb-external", "ips-block", "geo-block-cn",
  "geo-block-ru", "geo-block-kp",
];
const ZONES_INBOUND = ["untrust", "internet", "dmz", "vpn"];
const ZONES_OUTBOUND = ["trust", "internal", "lan", "users"];

// Firewall vendor-specific log formatters
type FWSource = {
  name: string;
  id: string;
  vendor: "paloalto" | "fortigate" | "cisco_asa" | "checkpoint" | "pfsense";
};

function palaoAltoLog(
  srcIp: string, dstIp: string, srcPort: number, dstPort: number,
  proto: string, action: string, bytes: number, rule: string, app: string,
  srcZone: string, dstZone: string, isThreat: boolean
): string {
  const sessionId = Math.floor(Math.random() * 999999);
  const repeats = Math.floor(Math.random() * 10) + 1;
  const threatId = isThreat ? `THREAT:${dstPort}:${rule}` : "";
  return [
    `type=TRAFFIC`,
    `action=${action}`,
    `src=${srcIp}`,
    `dst=${dstIp}`,
    `sport=${srcPort}`,
    `dport=${dstPort}`,
    `proto=${proto}`,
    `bytes=${bytes}`,
    `rule="${rule}"`,
    `app=${app}`,
    `from=${srcZone}`,
    `to=${dstZone}`,
    `sessionid=${sessionId}`,
    `repeat=${repeats}`,
    isThreat ? `threat-id=${threatId} severity=critical category=malware` : "",
  ].filter(Boolean).join(" ");
}

function fortiGateLog(
  srcIp: string, dstIp: string, srcPort: number, dstPort: number,
  proto: string, action: string, bytes: number, rule: string, app: string,
  isThreat: boolean
): string {
  const sessionId = Math.floor(Math.random() * 9999999);
  const threatLevel = isThreat ? "high" : "info";
  return [
    `logid=0000000001`,
    `type=utm`,
    `subtype=webfilter`,
    `level=${threatLevel}`,
    `action=${action === "allow" ? "passthrough" : "blocked"}`,
    `srcip=${srcIp}`,
    `dstip=${dstIp}`,
    `srcport=${srcPort}`,
    `dstport=${dstPort}`,
    `proto=${proto === "tcp" ? 6 : 17}`,
    `sentbyte=${bytes}`,
    `rcvdbyte=${Math.floor(bytes * 0.3)}`,
    `policyname="${rule}"`,
    `appid=${Math.floor(Math.random() * 40000)}`,
    `appcat="${app}"`,
    `sessionid=${sessionId}`,
    isThreat ? `attack="Botnet communication" attackid=12345` : "",
  ].filter(Boolean).join(" ");
}

function ciscoASALog(
  srcIp: string, dstIp: string, srcPort: number, dstPort: number,
  proto: string, action: string, bytes: number, iface: string
): string {
  const msgId = action === "allow" ? "302013" : "106023";
  const connId = Math.floor(Math.random() * 999999999);
  if (action === "allow") {
    return `%ASA-6-${msgId}: Built ${proto.toUpperCase()} connection ${connId} for ${iface}:${srcIp}/${srcPort} (${srcIp}/${srcPort}) to inside:${dstIp}/${dstPort} (${dstIp}/${dstPort}) totalbytes ${bytes}`;
  }
  return `%ASA-4-${msgId}: Deny ${proto} src ${iface}:${srcIp}/${srcPort} dst inside:${dstIp}/${dstPort} by access-group "ACL_OUTSIDE_IN" [0x0, 0x0]`;
}

function checkPointLog(
  srcIp: string, dstIp: string, srcPort: number, dstPort: number,
  proto: string, action: string, bytes: number, rule: string, isThreat: boolean
): string {
  const ruleNum = Math.floor(Math.random() * 200) + 1;
  const xlateIp = `10.0.100.${Math.floor(Math.random() * 200) + 1}`;
  return [
    `product=Firewall`,
    `action=${action === "allow" ? "Accept" : "Drop"}`,
    `src=${srcIp}`,
    `dst=${dstIp}`,
    `proto=${proto}`,
    `sport=${srcPort}`,
    `dport=${dstPort}`,
    `bytes=${bytes}`,
    `rule=${ruleNum}`,
    `rule_name="${rule}"`,
    `xlatesrc=${xlateIp}`,
    isThreat ? `blade="Anti-Bot" protection_name="Botnet.${dstPort}" confidence=high` : `blade="Firewall"`,
  ].filter(Boolean).join(";");
}

function pfSenseLog(
  srcIp: string, dstIp: string, srcPort: number, dstPort: number,
  proto: string, action: string, iface: string
): string {
  const ruleNum = Math.floor(Math.random() * 100) + 1;
  const act = action === "allow" ? "PASS" : "BLOCK";
  return `filterlog: ${act},,,${ruleNum},,${Math.floor(Math.random()*99999)},${iface},ipv4,${proto},,,${srcIp},${dstIp},${srcPort},${dstPort},${Math.floor(Math.random()*64)+1}`;
}

// ── Build log entries ─────────────────────────────────────────────────────────

function buildFirewallLog(
  source: FWSource,
  timestamp: Date,
  tenantId: string
): Record<string, any> {
  const svc = SERVICES[Math.floor(Math.random() * SERVICES.length)];
  const srcPort = 1024 + Math.floor(Math.random() * 62000);
  const dstPort = svc.port;
  const proto = svc.proto;
  const app = svc.app;

  // 70% outbound (internal→external), 30% inbound (external→internal)
  const isOutbound = Math.random() < 0.70;
  const srcIp = isOutbound ? INTERNAL_IP() : EXTERNAL_IP();
  const dstIp = isOutbound ? EXTERNAL_IP() : INTERNAL_IP();
  const isThreat = THREAT_IPS.includes(srcIp) || THREAT_IPS.includes(dstIp);

  // Higher block rate for threat IPs and suspicious ports
  const isSuspiciousPort = [4444, 4445, 6667, 31337, 9001, 9030].includes(dstPort);
  let actionWeight = isThreat || isSuspiciousPort ? 0.7 : 0.15; // block probability
  const rand = Math.random();
  let action: string;
  if (rand < actionWeight * 0.5) action = "deny";
  else if (rand < actionWeight) action = "drop";
  else action = "allow";

  const bytes = Math.floor(Math.random() * 50000) + 100;
  const rule = RULE_NAMES[Math.floor(Math.random() * RULE_NAMES.length)];
  const srcZone = isOutbound ? ZONES_OUTBOUND[Math.floor(Math.random() * ZONES_OUTBOUND.length)] : ZONES_INBOUND[Math.floor(Math.random() * ZONES_INBOUND.length)];
  const dstZone = isOutbound ? ZONES_INBOUND[Math.floor(Math.random() * ZONES_INBOUND.length)] : ZONES_OUTBOUND[Math.floor(Math.random() * ZONES_OUTBOUND.length)];
  const iface = isOutbound ? "outside" : "inside";

  let message: string;
  switch (source.vendor) {
    case "paloalto":
      message = palaoAltoLog(srcIp, dstIp, srcPort, dstPort, proto, action, bytes, rule, app, srcZone, dstZone, isThreat);
      break;
    case "fortigate":
      message = fortiGateLog(srcIp, dstIp, srcPort, dstPort, proto, action, bytes, rule, app, isThreat);
      break;
    case "cisco_asa":
      message = ciscoASALog(srcIp, dstIp, srcPort, dstPort, proto, action, bytes, iface);
      break;
    case "checkpoint":
      message = checkPointLog(srcIp, dstIp, srcPort, dstPort, proto, action, bytes, rule, isThreat);
      break;
    case "pfsense":
      message = pfSenseLog(srcIp, dstIp, srcPort, dstPort, proto, action, iface);
      break;
  }

  const level = isThreat || isSuspiciousPort ? "error" :
                action !== "allow" ? "warn" : "info";
  const category = isThreat ? "intrusion" :
                   isSuspiciousPort ? "threat_detection" :
                   action !== "allow" ? "policy_violation" : "network";

  return {
    id: randomUUID(),
    tenantId,
    timestamp,
    source: source.name,
    level,
    category,
    message,
    sourceIp: srcIp,
    destinationIp: dstIp,
    port: dstPort,
    protocol: proto,
    action,
    threatScore: isThreat ? Math.floor(Math.random() * 40) + 60 : undefined,
    sourceAgentId: source.id,
  };
}

// ── Main seeder ───────────────────────────────────────────────────────────────

async function seedFirewallLogs() {
  console.log(`\n🔥 ExSIEM Firewall Log Stress Test — ${TARGET_EPS} EPS × ${WINDOW_SECONDS}s\n`);

  // Fetch all firewall sources for admin tenant
  const sources = await db.select({ id: logIngestionSources.id, name: logIngestionSources.name })
    .from(logIngestionSources)
    .where(
      and(
        eq(logIngestionSources.tenantId, TENANT_ID),
        or(
          ilike(logIngestionSources.name, "%Palo Alto%"),
          ilike(logIngestionSources.name, "%FortiGate%"),
          ilike(logIngestionSources.name, "%Cisco ASA%"),
          ilike(logIngestionSources.name, "%Check Point%"),
          ilike(logIngestionSources.name, "%pfSense%"),
        )
      )
    );

  if (sources.length === 0) {
    console.error("No firewall log sources found for admin tenant");
    process.exit(1);
  }

  // Map to vendor type
  const fwSources: FWSource[] = sources.map((s: { id: string; name: string }) => ({
    id: s.id,
    name: s.name,
    vendor: s.name.toLowerCase().includes("palo") ? "paloalto"
          : s.name.toLowerCase().includes("forti") ? "fortigate"
          : s.name.toLowerCase().includes("cisco") ? "cisco_asa"
          : s.name.toLowerCase().includes("check") ? "checkpoint"
          : "pfsense",
  }));

  console.log(`📡 Firewall sources: ${fwSources.length}`);
  const byVendor = fwSources.reduce((acc, s) => { acc[s.vendor] = (acc[s.vendor] || 0) + 1; return acc; }, {} as Record<string, number>);
  Object.entries(byVendor).forEach(([v, n]) => console.log(`   ${v}: ${n} sources`));

  const totalLogs = TARGET_EPS * WINDOW_SECONDS;
  console.log(`\n📊 Generating ${totalLogs.toLocaleString()} firewall events (${TARGET_EPS} EPS × ${WINDOW_SECONDS}s)...`);

  const now = new Date();
  const windowStart = new Date(now.getTime() - WINDOW_SECONDS * 1000);

  let inserted = 0;
  let batchNum = 0;
  const startTime = Date.now();

  while (inserted < totalLogs) {
    const batchSize = Math.min(BATCH_SIZE, totalLogs - inserted);
    const batch: Record<string, any>[] = [];

    for (let i = 0; i < batchSize; i++) {
      const source = fwSources[(inserted + i) % fwSources.length];
      // Distribute events uniformly across the time window
      const offsetMs = ((inserted + i) / totalLogs) * WINDOW_SECONDS * 1000;
      const timestamp = new Date(windowStart.getTime() + offsetMs);
      batch.push(buildFirewallLog(source, timestamp, TENANT_ID));
    }

    await db.insert(securityLogs).values(batch);
    inserted += batchSize;
    batchNum++;

    if (batchNum % 10 === 0) {
      const elapsed = (Date.now() - startTime) / 1000;
      const rate = Math.floor(inserted / elapsed);
      process.stdout.write(`\r   ${inserted.toLocaleString()}/${totalLogs.toLocaleString()} inserted (${rate.toLocaleString()} rows/s, ${Math.floor(inserted/totalLogs*100)}%)  `);
    }
  }

  const totalMs = Date.now() - startTime;
  console.log(`\n\n✅ Done! ${totalLogs.toLocaleString()} firewall logs inserted in ${(totalMs/1000).toFixed(1)}s (${Math.floor(totalLogs/(totalMs/1000)).toLocaleString()} rows/s)`);

  // Summary stats — query with Drizzle
  const statsResult = await db.execute(sql`
    SELECT
      COUNT(*)::int as total,
      SUM(CASE WHEN action IN ('deny','drop') THEN 1 ELSE 0 END)::int as blocked,
      SUM(CASE WHEN level = 'error' THEN 1 ELSE 0 END)::int as threats,
      COUNT(DISTINCT source_ip)::int as unique_src_ips,
      COUNT(DISTINCT destination_ip)::int as unique_dst_ips,
      COUNT(DISTINCT source)::int as sources_active
    FROM security_logs
    WHERE tenant_id = ${TENANT_ID}
      AND (source ILIKE '%Palo Alto%' OR source ILIKE '%FortiGate%'
           OR source ILIKE '%Cisco ASA%' OR source ILIKE '%Check Point%'
           OR source ILIKE '%pfSense%')
  `);
  const statsRows = (statsResult as any).rows ?? Object.values(statsResult);
  const s = Array.isArray(statsRows) ? statsRows[0] : statsRows;
  console.log("\n📈 All-time firewall stats:");
  console.log(`   Total events:    ${Number(s.total).toLocaleString()}`);
  console.log(`   Blocked/Dropped: ${Number(s.blocked).toLocaleString()} (${(Number(s.blocked)/Number(s.total)*100).toFixed(1)}%)`);
  console.log(`   Threat events:   ${Number(s.threats).toLocaleString()}`);
  console.log(`   Unique src IPs:  ${Number(s.unique_src_ips).toLocaleString()}`);
  console.log(`   Unique dst IPs:  ${Number(s.unique_dst_ips).toLocaleString()}`);
  console.log(`   Active sources:  ${Number(s.sources_active).toLocaleString()}`);

  // Top blocked IPs (with IOC correlation)
  const blockedResult = await db.execute(sql`
    SELECT sl.source_ip, COUNT(*)::int as hits,
      MAX(ie.threat_level) as threat_level
    FROM security_logs sl
    LEFT JOIN ioc_entries ie ON ie.value = sl.source_ip AND ie.tenant_id = sl.tenant_id
    WHERE sl.tenant_id = ${TENANT_ID}
      AND sl.action IN ('deny','drop')
      AND (sl.source ILIKE '%Palo Alto%' OR sl.source ILIKE '%FortiGate%'
           OR sl.source ILIKE '%Cisco ASA%' OR sl.source ILIKE '%Check Point%'
           OR sl.source ILIKE '%pfSense%')
      AND sl.source_ip IS NOT NULL
    GROUP BY sl.source_ip
    ORDER BY hits DESC LIMIT 12
  `);
  const blockedRows = (blockedResult as any).rows ?? [];
  console.log("\n🚫 Top 12 blocked source IPs:");
  for (const row of blockedRows) {
    const isMalicious = row.threat_level || THREAT_IPS.includes(row.source_ip);
    console.log(`   ${String(row.source_ip).padEnd(22)} ${String(row.hits).padStart(5)} blocks  ${isMalicious ? `⚠  IOC [${row.threat_level || "known-bad"}]` : ""}`);
  }

  // Top destination ports
  const portsResult = await db.execute(sql`
    SELECT port as dest_port, COUNT(*)::int as hits,
      SUM(CASE WHEN action IN ('deny','drop') THEN 1 ELSE 0 END)::int as blocked
    FROM security_logs
    WHERE tenant_id = ${TENANT_ID}
      AND (source ILIKE '%Palo Alto%' OR source ILIKE '%FortiGate%'
           OR source ILIKE '%Cisco ASA%' OR source ILIKE '%Check Point%'
           OR source ILIKE '%pfSense%')
      AND port IS NOT NULL
    GROUP BY port ORDER BY hits DESC LIMIT 12
  `);
  const portRows = (portsResult as any).rows ?? [];
  console.log("\n🔌 Top 12 destination ports:");
  for (const row of portRows) {
    console.log(`   Port ${String(row.dest_port).padEnd(8)} ${String(row.hits).padStart(6)} events  ${String(row.blocked).padStart(5)} blocked`);
  }

  // Update log_ingestion_sources counters
  await db.execute(sql`
    UPDATE log_ingestion_sources
    SET events_received = COALESCE(events_received, 0) + ${Math.floor(totalLogs / fwSources.length)},
        last_event_at = ${now},
        status = 'active',
        updated_at = NOW()
    WHERE tenant_id = ${TENANT_ID}
      AND (name ILIKE '%Palo Alto%' OR name ILIKE '%FortiGate%'
           OR name ILIKE '%Cisco ASA%' OR name ILIKE '%Check Point%'
           OR name ILIKE '%pfSense%')
  `);
  console.log(`\n✅ Updated ${fwSources.length} firewall source counters to active with event totals`);
}

seedFirewallLogs()
  .then(() => { console.log("\nFirewall stress test complete.\n"); process.exit(0); })
  .catch(e => { console.error("Error:", e); process.exit(1); });
