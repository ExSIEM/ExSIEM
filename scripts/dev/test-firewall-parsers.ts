/**
 * Exhaustive Firewall Log Parser + Rule Integration Test
 * Tests all 51 firewall-vendor parsers against realistic log samples.
 * Run: DATABASE_URL="postgresql://test:test@localhost:5432/test" npx tsx scripts/dev/test-firewall-parsers.ts
 */

import { parseLogLine } from "../../server/logParsers.js";
import { OUT_OF_BOX_RULES } from "../../server/outOfBoxRules.js";

// ── Inline rule evaluator (mirrors realtimePipeline.ts) ───────────────────────
const REDOS_CHECKS = [
  /(\+|\*|\{[0-9,]+\})[+*?]/,
  /\([^)]*(\+|\*)[^)]*\)(\+|\*|\?)/,
];
function safeRegex(p: string): RegExp | null {
  if (!p || p.length > 2000) return null;
  const c = p.replace(/^\(\?[imsx]+\)/i, "");
  if (REDOS_CHECKS.some((r) => r.test(c))) return null;
  try { return new RegExp(c, "i"); } catch { return null; }
}
function evalRule(log: Record<string, string>, rule: (typeof OUT_OF_BOX_RULES)[0]): boolean {
  return (rule.conditions as any[]).every((cond) => {
    const val = String(log[cond.field ?? "message"] ?? log.message ?? "");
    switch (cond.operator ?? "contains") {
      case "contains":      return val.toLowerCase().includes((cond.value ?? "").toLowerCase());
      case "equals":        return val === cond.value;
      case "not_contains":  return !val.toLowerCase().includes((cond.value ?? "").toLowerCase());
      case "regex":         return (cond.operator === "regex" ? safeRegex(cond.value) : null)?.test(val) ?? false;
      case "gt":            return Number(val) > Number(cond.value);
      case "lt":            return Number(val) < Number(cond.value);
      default:              return val.toLowerCase().includes((cond.value ?? "").toLowerCase());
    }
  });
}
// Pre-compile all regex conditions once
const COMPILED_RULES = OUT_OF_BOX_RULES.map((r) => ({
  ...r,
  conditions: (r.conditions as any[]).map((c) => ({
    ...c,
    regex: c.operator === "regex" ? safeRegex(c.value) : null,
  })),
}));
function evalCompiledRule(log: Record<string, string>, rule: (typeof COMPILED_RULES)[0]): boolean {
  return rule.conditions.every((cond) => {
    const val = String(log[cond.field ?? "message"] ?? log.message ?? "");
    switch (cond.operator ?? "contains") {
      case "contains":      return val.toLowerCase().includes((cond.value ?? "").toLowerCase());
      case "equals":        return val === cond.value;
      case "not_contains":  return !val.toLowerCase().includes((cond.value ?? "").toLowerCase());
      case "regex":         return cond.regex?.test(val) ?? false;
      case "gt":            return Number(val) > Number(cond.value);
      case "lt":            return Number(val) < Number(cond.value);
      default:              return val.toLowerCase().includes((cond.value ?? "").toLowerCase());
    }
  });
}
function matchedRules(parsedMsg: string, rawLine: string): string[] {
  const logObj: Record<string, string> = { message: parsedMsg, rawLine };
  const rawObj: Record<string, string> = { message: rawLine, rawLine };
  const fired = new Set<string>();
  for (const rule of COMPILED_RULES) {
    if (evalCompiledRule(logObj, rule) || evalCompiledRule(rawObj, rule)) {
      fired.add(rule.name);
    }
  }
  return [...fired];
}

// ── Test cases ────────────────────────────────────────────────────────────────
interface FWTestCase {
  label: string;
  vendor: string;
  line: string;
  expectParser: string;       // expected parserUsed substring
  expectRules: string[];      // at least one must fire
}

const FW_TESTS: FWTestCase[] = [

  // ── 1. Palo Alto PAN-OS TRAFFIC (allow) ──────────────────────────────────
  {
    label: "PAN-OS TRAFFIC allow outbound",
    vendor: "Palo Alto",
    line: `2025-05-03T09:00:00.000Z 1,2025/05/03 09:00:00,001234567890,TRAFFIC,end,2049,2025/05/03 09:00:00,192.168.1.10,8.8.8.8,0.0.0.0,0.0.0.0,OutboundDNS,corp\\jdoe,dns,vsys1,trust,untrust,ethernet1/1,ethernet1/2,ForwardAll,2025/05/03 09:00:00,12345,1,54321,53,0,0,0x400000,udp,allow,"",100,200,50,1,2025/05/03 09:00:00,0,any,0,0,0x0,10.0.0.0-10.255.255.255,1.2.3.4-1.2.3.255,0,1,1,aged-out`,
    expectParser: "paloalto",
    expectRules: [],
  },

  // ── 2. Palo Alto PAN-OS THREAT (ransomware WildFire) ─────────────────────
  {
    label: "PAN-OS THREAT wildfire ransomware",
    vendor: "Palo Alto",
    line: `2025-05-03T09:00:00.000Z 1,2025/05/03 09:00:00,001234567890,THREAT,wildfire-virus,2049,2025/05/03 09:00:00,192.168.1.10,10.0.0.5,0.0.0.0,0.0.0.0,OutboundToInternet,corp\\jdoe,msedge,vsys1,trust,untrust,ethernet1/1,ethernet1/2,ForwardAll,2025/05/03 09:00:00,12345,1,65432,443,0,0,0x80000000,tcp,alert,"lockbit.exe",LockBit.Ransomware,ransomware,informational,server-to-client,0,0x0,192.168.0.0-192.168.255.255,1.2.3.4-1.2.3.255,0,1,1,blocked`,
    expectParser: "paloalto",
    expectRules: ["Ransomware Indicator", "LockBit Ransomware Indicators"],
  },

  // ── 3. Palo Alto PAN-OS THREAT (SQL injection) ────────────────────────────
  {
    label: "PAN-OS THREAT SQL injection",
    vendor: "Palo Alto",
    line: `2025-05-03T10:00:00.000Z 1,2025/05/03 10:00:00,001234567890,THREAT,vulnerability,2049,2025/05/03 10:00:00,203.0.113.5,10.0.0.100,0.0.0.0,0.0.0.0,InboundWeb,unknown,web-browsing,vsys1,untrust,dmz,ethernet1/1,ethernet1/2,ForwardAll,2025/05/03 10:00:00,99999,1,41234,80,0,0,0x80000000,tcp,reset-both,"GET /login.php?id=1+UNION+SELECT",SQL-Injection,brute-force,medium,client-to-server,0,0x0,0.0.0.0-255.255.255.255,10.0.0.0-10.255.255.255,0,1,1,blocked`,
    expectParser: "paloalto",
    expectRules: ["SQL Injection Attempt Detected"],
  },

  // ── 4. Fortinet FortiGate traffic blocked ─────────────────────────────────
  {
    label: "FortiGate traffic block outbound",
    vendor: "Fortinet",
    line: `date=2025-05-03 time=10:00:00 devname="FG01" devid="FG100E3Z18000001" logid="0000000013" type="traffic" subtype="forward" level="notice" vd="root" eventtime=1746266400 srcip=192.168.1.55 srcport=54321 srcintf="lan" srcintfrole="lan" dstip=185.220.101.45 dstport=443 dstintf="wan1" dstintfrole="wan" sessionid=123456 proto=6 action=deny policyid=5 policytype="policy" service="HTTPS" dstcountry="Netherlands" srccountry="Reserved" trandisp="noop" duration=0 sentbyte=0 rcvdbyte=0 sentpkt=0 rcvdpkt=0 appcat="unscanned" crscore=50 craction=262144`,
    expectParser: "fortinet",
    expectRules: [],
  },

  // ── 5. Fortinet FortiGate IPS alert ──────────────────────────────────────
  {
    label: "FortiGate IPS exploit blocked",
    vendor: "Fortinet",
    line: `date=2025-05-03 time=10:05:00 devname="FG01" devid="FG100E" logid="0419016384" type="utm" subtype="ips" level="alert" vd="root" eventtime=1746266700 severity="critical" srcip=203.0.113.50 srcport=44321 srcintf="wan1" dstip=10.0.0.50 dstport=445 dstintf="lan" sessionid=654321 action="dropped" proto=6 service="MS-DS" policyid=1 attack="MS.Windows.SMB.Server.SMB1.Remote.Code.Execution" attackid=39730 profile="default" ref="http://www.fortiguard.com/encyclopedia/ips/39730" incidentserialno=1234567 msg=MS.Windows.SMB.Server.SMB1 exploit attempt blocked EternalBlue SMB`,
    expectParser: "fortinet",
    expectRules: ["EternalBlue MS17-010 Exploitation"],
  },

  // ── 6. Fortinet FortiGate web filter ─────────────────────────────────────
  {
    label: "FortiGate webfilter malicious URL",
    vendor: "Fortinet",
    line: `date=2025-05-03 time=11:00:00 devname="FG01" devid="FG100E" logid="0316013056" type="utm" subtype="webfilter" level="warning" vd="root" eventtime=1746270000 policyid=2 sessionid=789012 srcip=192.168.1.100 srcport=55555 dstip=185.220.101.45 dstport=80 proto=6 service="HTTP" hostname="malware-c2.ru" profile="default" action="blocked" reqtype="direct" url="http://malware-c2.ru/download/payload.exe" sentbyte=0 rcvdbyte=0 msg=URL was blocked - malware category`,
    expectParser: "fortinet",
    expectRules: [],
  },

  // ── 7. Cisco ASA deny ─────────────────────────────────────────────────────
  {
    label: "Cisco ASA deny inbound TCP",
    vendor: "Cisco ASA",
    line: `May  3 10:00:00 asa01 %ASA-4-106023: Deny tcp src outside:203.0.113.100/44444 dst inside:10.0.0.50/445 by access-group "outside_access_in" [0x0, 0x0]`,
    expectParser: "cisco",
    expectRules: [],
  },

  // ── 8. Cisco ASA connection built ────────────────────────────────────────
  {
    label: "Cisco ASA connection built",
    vendor: "Cisco ASA",
    line: `May  3 10:01:00 asa01 %ASA-6-302013: Built inbound TCP connection 123456 for outside:203.0.113.10/52345 (203.0.113.10/52345) to inside:10.0.0.100/443 (10.0.0.100/443) for access-group "outside_access_in"`,
    expectParser: "cisco",
    expectRules: [],
  },

  // ── 9. Cisco ASA VPN tunnel established ──────────────────────────────────
  {
    label: "Cisco ASA VPN tunnel up",
    vendor: "Cisco ASA",
    line: `May  3 10:02:00 asa01 %ASA-5-713041: IP = 203.0.113.200, IKE Initiator: New Phase 1, Intf inside, IKE Peer 203.0.113.200  local Proxy Address 10.0.0.0, remote Proxy Address 10.1.0.0,  Crypto map tag = outside_map, seq num = 10`,
    expectParser: "cisco",
    expectRules: [],
  },

  // ── 10. Cisco FTD deny ────────────────────────────────────────────────────
  {
    label: "Cisco FTD block + IPS alert",
    vendor: "Cisco FTD",
    line: `May  3 10:00:00 ftd01 %FTD-2-430003: EventPriority: High, DeviceUUID: a1b2c3, InstanceID: 12345, ConnectionID: 99, AccessControlRuleAction: Block, SrcIP: 203.0.113.55, DstIP: 10.0.0.80, SrcPort: 54321, DstPort: 80, Protocol: tcp, IngressInterface: outside, EgressInterface: inside, IngressZone: outside, EgressZone: dmz, ACPolicy: MainPolicy, AccessControlRuleName: Block-Malware, Prefilter Policy: Default, User: No Authentication Required, Client: Unknown, ApplicationProtocol: HTTP, WebApplication: Unknown, HTTPReferer: Unknown, HTTPResponse: Unknown, HTTPResponseCode: Unknown, NetBIOSDomain: Unknown, InitiatorPackets: 1, ResponderPackets: 0, NAPPolicy: Balanced Security`,
    expectParser: "cisco",
    expectRules: [],
  },

  // ── 11. Check Point firewall accept/drop ─────────────────────────────────
  {
    label: "Check Point accept inbound HTTPS",
    vendor: "Check Point",
    line: `2025-05-03 10:00:00 gw01 CheckPoint action="Accept" orig="gw01" i/f_dir="inbound" i/f_name="eth0" has_accounting="0" uuid="<00000001,00000000,00000000,00000000>" product="VPN-1 & FireWall-1" src="203.0.113.10" dst="10.0.0.100" proto="6" sport="54321" dport="443" service="https" s_port="54321" rule="10" rule_name="Allow-HTTPS-Inbound" xlatesrc="203.0.113.10" xlatedst="10.0.0.100"`,
    expectParser: "checkpoint",
    expectRules: [],
  },

  // ── 12. Check Point IPS drop ─────────────────────────────────────────────
  {
    label: "Check Point IPS drop SQLi attempt",
    vendor: "Check Point",
    line: `2025-05-03 10:05:00 gw01 CheckPoint action="Drop" orig="gw01" product="SmartDefense" src="203.0.113.5" dst="10.0.0.50" proto="6" sport="12345" dport="80" service="http" rule="IPS-Block" rule_name="SQL-Injection-Prevention" attack="SQL Injection" severity="High" malware_action="Prevent" protection_name="SQL Injection"`,
    expectParser: "checkpoint",
    expectRules: ["SQL Injection Attempt Detected"],
  },

  // ── 13. Juniper SRX session deny ─────────────────────────────────────────
  {
    label: "Juniper SRX session deny",
    vendor: "Juniper SRX",
    line: `May  3 10:00:00 srx01 RT_FLOW: RT_FLOW_SESSION_DENY: session denied 203.0.113.75/44444->10.0.0.22/22 junos-ssh(None) untrust trust deny-all-policy(1) 6`,
    expectParser: "juniper",
    expectRules: [],
  },

  // ── 14. Juniper SRX session created ──────────────────────────────────────
  {
    label: "Juniper SRX session created",
    vendor: "Juniper SRX",
    line: `May  3 10:01:00 srx01 RT_FLOW: RT_FLOW_SESSION_CREATE: session created 192.168.1.10/54321->8.8.8.8/53 junos-dns-udp(None) trust untrust permit-dns(5) 17 a0:23:9f:01:23:45 ethernet 10.0.0.1`,
    expectParser: "juniper",
    expectRules: [],
  },

  // ── 15. SonicWall traffic block ───────────────────────────────────────────
  {
    label: "SonicWall traffic block",
    vendor: "SonicWall",
    line: `id=firewall sn=C0EAE48A0001 time="2025-05-03 10:00:00" fw=192.168.168.168 pri=6 c=1024 gcat=1 m=537 msg="Connection Dropped" app=49234 n=123456 src=203.0.113.99:45678:X1 dst=10.0.0.50:445:X0 proto=tcp/ip sent=0 rcvd=0 rule="Auto-Block-List"`,
    expectParser: "sonicwall",
    expectRules: [],
  },

  // ── 16. SonicWall brute force blocked ─────────────────────────────────────
  {
    label: "SonicWall brute force admin interface",
    vendor: "SonicWall",
    line: `id=firewall sn=C0EAE48A0001 time="2025-05-03 10:00:00" fw=192.168.168.168 pri=1 c=32 gcat=6 m=23 msg="Administrator login denied - incorrect username or password" n=99 src=203.0.113.200:54321:X1 dst=192.168.168.168:8443:X0 proto=tcp/ip`,
    expectParser: "sonicwall",
    expectRules: ["Firewall Admin Login Failure", "Network Device Admin Login Failure"],
  },

  // ── 17. pfSense/OPNsense filterlog block ─────────────────────────────────
  {
    label: "pfSense filterlog block inbound",
    vendor: "pfSense/OPNsense",
    line: `May  3 10:00:00 pfSense filterlog[12345]: 4,,,1000000103,em0,match,block,in,4,0x0,,64,12345,0,none,6,tcp,52,203.0.113.100,10.0.0.50,12345,445,0,S,1234567890,,65535,,`,
    expectParser: "pfsense",
    expectRules: [],
  },

  // ── 18. Sophos UTM/XG allow ───────────────────────────────────────────────
  {
    label: "Sophos XG firewall allow",
    vendor: "Sophos XG",
    line: `device="SFW" date=2025-05-03 time=10:00:00 timezone="UTC" device_name="SG310" device_id=S310XXXXXXXXXX log_id=010101600001 log_type="Firewall" log_component="Firewall Rule" log_subtype="Allowed" status="Allow" priority=Information duration=10 fw_rule_id=5 fw_rule_name="LAN_to_WAN_HTTPS" in_interface="Port1" out_interface="Port2" src_mac=00:11:22:33:44:55 src_ip=192.168.1.100 src_country_code=R1 dst_ip=8.8.8.8 dst_country_code=USA protocol="TCP" src_port=54321 dst_port=443 sent_pkts=10 recv_pkts=8 sent_bytes=1500 recv_bytes=3000 tran_src_ip= tran_src_port=0 tran_dst_ip= tran_dst_port=0 srczonetype="LAN" srczone="LAN" dstzonetype="WAN" dstzone="WAN" dir_disp="" connid=1234567890 vconnid= hb_health="No Heartbeat" message="" appresolvedby="Firewall" app_name="" app_is_cloud=0`,
    expectParser: "sophos",
    expectRules: [],
  },

  // ── 19. Sophos XG IPS drop ────────────────────────────────────────────────
  {
    label: "Sophos XG IPS drop exploit",
    vendor: "Sophos XG",
    line: `device="SFW" date=2025-05-03 time=10:10:00 timezone="UTC" device_name="SG310" log_type="IPS" log_component="Signatures" log_subtype="Drop" status="Drop" priority=Critical src_ip=203.0.113.5 dst_ip=10.0.0.50 protocol="TCP" src_port=12345 dst_port=80 signature_id=22222 signature_msg="SQL Injection Attack" classification="web-application-attack" rule_priority="1" action="Drop"`,
    expectParser: "sophos",
    expectRules: ["SQL Injection Attempt Detected"],
  },

  // ── 20. WatchGuard Firebox deny ───────────────────────────────────────────
  {
    label: "WatchGuard Firebox traffic deny",
    vendor: "WatchGuard",
    line: `2025-05-03T10:00:00Z watchguard-fw01 WatchGuard msg_id="3000-0148" type="traffic" op="TCP" src_ip="203.0.113.100" src_port="54321" dst_ip="10.0.0.50" dst_port="22" interface="External" policy="Unhandled External Packet" disp="Deny" duration="0" sent_bytes="0" rcvd_bytes="0" protocol="TCP"`,
    expectParser: "watchguard",
    expectRules: [],
  },

  // ── 21. AWS VPC Flow Log (reject) ─────────────────────────────────────────
  {
    label: "AWS VPC Flow Log REJECT",
    vendor: "AWS VPC Flow",
    line: `2 123456789012 eni-abc12345 203.0.113.100 10.0.0.50 54321 22 6 5 300 1746266400 1746266460 REJECT OK`,
    expectParser: "vpcflow",
    expectRules: [],
  },

  // ── 22. AWS VPC Flow Log (accept) ─────────────────────────────────────────
  {
    label: "AWS VPC Flow Log ACCEPT HTTPS",
    vendor: "AWS VPC Flow",
    line: `2 123456789012 eni-def67890 10.0.0.100 52.86.1.1 54567 443 6 20 12000 1746266400 1746266460 ACCEPT OK`,
    expectParser: "vpcflow",
    expectRules: [],
  },

  // ── 23. Barracuda NGFW traffic block ─────────────────────────────────────
  {
    label: "Barracuda NGFW traffic block",
    vendor: "Barracuda NGFW",
    line: `2025-05-03T10:00:00Z barracuda-fw01 Type=TRAFFIC Action=Block Src-IP=203.0.113.200 Src-Port=54321 Dst-IP=10.0.0.50 Dst-Port=3389 Proto=TCP Rule=Block-RDP-Inbound App=RDP SentBytes=0 RcvdBytes=0 Duration=0`,
    expectParser: "barracuda",
    expectRules: [],
  },

  // ── 24. Barracuda WAF block SQLi ──────────────────────────────────────────
  {
    label: "Barracuda WAF SQL injection block",
    vendor: "Barracuda WAF",
    line: `2025-05-03T10:00:00Z barracuda-waf01 Barracuda log_type=WF action=DENY srcIP=203.0.113.5 srcPort=12345 dstPort=80 url=/login.php?user=admin%27+OR+1=1-- method=GET status=403 attackType=SQL+Injection ruleId=100002 severity=HIGH`,
    expectParser: "barracuda",
    expectRules: ["SQL Injection Attempt Detected"],
  },

  // ── 25. Huawei USG firewall deny ──────────────────────────────────────────
  {
    label: "Huawei USG deny",
    vendor: "Huawei USG",
    line: `2025-05-03T10:00:00 huawei-usg01 %%01VSYS/4/POLICY_DENY:OID 1.3.6.1.4.1.2011.5.25.219.2.3.1.7 Srcip=203.0.113.100, Srcport=54321, Dstip=10.0.0.50, Dstport=445, Protocol=TCP, USG6630 USG deny`,
    expectParser: "huawei",
    expectRules: [],
  },

  // ── 26. Forcepoint NGFW drop ──────────────────────────────────────────────
  {
    label: "Forcepoint NGFW traffic drop",
    vendor: "Forcepoint",
    line: `2025-05-03T10:00:00Z forcepoint-ngfw01 stonesoft forcepoint action=DROP src_ip=203.0.113.100 src_port=54321 dst_ip=10.0.0.50 dst_port=445 protocol=TCP policy=DefaultPolicy rule=Block-SMB duration=0 sent=0 received=0`,
    expectParser: "forcepoint",
    expectRules: [],
  },

  // ── 27. Hillstone NGFW deny ───────────────────────────────────────────────
  {
    label: "Hillstone NGFW deny",
    vendor: "Hillstone",
    line: `2025-05-03T10:00:00Z hillstone-fw01 iSG5060 StoneOS type=traffic action=deny src=203.0.113.100 src_port=54321 dst=10.0.0.50 dst_port=22 proto=TCP policy=Block-External duration=0`,
    expectParser: "hillstone",
    expectRules: [],
  },

  // ── 28. Check Point Infinity/SmartConsole ─────────────────────────────────
  {
    label: "Check Point Infinity IPS drop",
    vendor: "Check Point Infinity",
    line: `2025-05-03T10:00:00Z cp-gw01 checkpoint blade=IPS policy=Site-Policy rule_name=SQL-Injection-Block action=Drop src=203.0.113.5 dst=10.0.0.100 proto=TCP sport=12345 dport=80 protection_name="SQL Injection" severity=High confidence_level=High`,
    expectParser: "checkpoint",
    expectRules: ["SQL Injection Attempt Detected"],
  },

  // ── 29. Palo Alto Panorama ────────────────────────────────────────────────
  {
    label: "Palo Alto Panorama THREAT log",
    vendor: "Palo Alto Panorama",
    line: `2025-05-03T10:00:00Z panorama01 panorama type=THREAT serial=001234567890 subtype=virus src=192.168.1.50 dst=10.0.0.100 srcport=54321 dstport=80 proto=TCP action=reset-both severity=Critical app=web-browsing rule=Block-Malware threat=Mimikatz.Gen description=Credential dumping tool mimikatz detected`,
    expectParser: "panorama",
    expectRules: ["Mimikatz Credential Dumping Activity"],
  },

  // ── 30. Azure NSG Flow Log (syslog) ───────────────────────────────────────
  {
    label: "Azure NSG Flow syslog DENY",
    vendor: "Azure NSG",
    line: `2025-05-03T10:00:00Z azure-nsg01 azure-nsg resourceGroup=prod-rg nsg=prod-nsg rule=DenyAllInbound action=D direction=I protocol=T src_ip=203.0.113.100 src_port=54321 dst_ip=10.0.0.50 dst_port=3389 packets=1 bytes=60`,
    expectParser: "azure",
    expectRules: [],
  },

  // ── 31. Azure NSG Flow Log (JSON) ─────────────────────────────────────────
  {
    label: "Azure NSG Flow JSON ALLOW",
    vendor: "Azure NSG",
    line: JSON.stringify({
      category: "NetworkSecurityGroupFlowEvent",
      nsgName: "prod-nsg",
      resourceGroup: "prod-rg",
      properties: {
        flows: [{
          rule: "AllowHTTPS",
          flows: [{
            mac: "000D3A123456",
            flowTuples: ["1746266400,10.0.0.100,52.86.1.1,54321,443,T,O,A"]
          }]
        }]
      },
      time: "2025-05-03T10:00:00Z"
    }),
    expectParser: "azure",
    expectRules: [],
  },

  // ── 32. GCP VPC Flow Log (JSON) ───────────────────────────────────────────
  {
    label: "GCP VPC Flow Log JSON",
    vendor: "GCP VPC Flow",
    line: JSON.stringify({
      resource: { type: "gce_subnetwork", labels: { subnetwork_name: "default", project_id: "my-project" } },
      jsonPayload: {
        connection: { src_ip: "10.0.0.100", dest_ip: "8.8.8.8", src_port: 54321, dest_port: 53, protocol: 17 },
        bytes_sent: "200",
        packets_sent: "1",
        reporter: "SRC",
      },
      timestamp: "2025-05-03T10:00:00Z",
    }),
    expectParser: "gcp",
    expectRules: [],
  },

  // ── 33. Azure Firewall (syslog) ───────────────────────────────────────────
  {
    label: "Azure Firewall syslog DENY",
    vendor: "Azure Firewall",
    line: `2025-05-03T10:00:00Z azfw01 AzureFirewall rule_collection=BlockInbound rule=DenyRDP action=Deny src_ip=203.0.113.100 src_port=54321 dst_ip=10.0.0.50 dst_port=3389 protocol=TCP threat_intelligence=true`,
    expectParser: "azure",
    expectRules: [],
  },

  // ── 34. Azure Firewall (JSON) ─────────────────────────────────────────────
  {
    label: "Azure Firewall JSON network rule",
    vendor: "Azure Firewall",
    line: JSON.stringify({
      category: "AzureFirewallNetworkRule",
      properties: {
        msg: "TCP request from 203.0.113.100:54321 to 10.0.0.50:3389 Action: Deny",
        sourceIp: "203.0.113.100",
        sourcePort: "54321",
        destinationIp: "10.0.0.50",
        destinationPort: "3389",
        protocol: "TCP",
        action: "Deny",
      },
      time: "2025-05-03T10:00:00Z",
    }),
    expectParser: "azure",
    expectRules: [],
  },

  // ── 35. AWS Network Firewall (JSON) ───────────────────────────────────────
  {
    label: "AWS Network Firewall JSON alert",
    vendor: "AWS Network Firewall",
    line: JSON.stringify({
      firewall_name: "prod-firewall",
      availability_zone: "us-east-1a",
      event: {
        timestamp: "2025-05-03T10:00:00Z",
        flow_id: 1234567890,
        event_type: "alert",
        src_ip: "203.0.113.100",
        src_port: 54321,
        dest_ip: "10.0.0.50",
        dest_port: 445,
        proto: "TCP",
        alert: {
          action: "blocked",
          signature_id: 2009585,
          rev: 7,
          signature: "ET EXPLOIT EternalBlue MS17-010",
          category: "Attempted Administrator Privilege Gain",
          severity: 1,
        },
      },
    }),
    expectParser: "aws",
    expectRules: ["EternalBlue MS17-010 Exploitation"],
  },

  // ── 36. iptables DROP ─────────────────────────────────────────────────────
  {
    label: "iptables DROP inbound",
    vendor: "iptables/nftables",
    line: `May  3 10:00:00 linuxfw01 kernel: [12345.678901] iptables DROP IN=eth0 OUT= MAC=00:11:22:33:44:55:66:77:88:99:aa:bb:08:00 SRC=203.0.113.100 DST=10.0.0.50 LEN=52 TOS=0x00 PREC=0x00 TTL=64 ID=12345 DF PROTO=TCP SPT=54321 DPT=22 WINDOW=65535 RES=0x00 SYN URGP=0`,
    expectParser: "iptables",
    expectRules: [],
  },

  // ── 37. UFW BLOCK ─────────────────────────────────────────────────────────
  {
    label: "UFW BLOCK inbound TCP",
    vendor: "UFW (iptables)",
    line: `May  3 10:01:00 ubuntu-fw01 kernel: [23456.789012] [UFW BLOCK] IN=eth0 OUT= MAC=00:11:22:33:44:55 SRC=203.0.113.200 DST=10.0.0.50 LEN=60 TOS=0x00 PREC=0x00 TTL=53 ID=54321 DF PROTO=TCP SPT=12345 DPT=3389 WINDOW=14600 RES=0x00 SYN URGP=0`,
    expectParser: "iptables",
    expectRules: [],
  },

  // ── 38. Meraki MX firewall flows ──────────────────────────────────────────
  {
    label: "Meraki MX firewall flows",
    vendor: "Cisco Meraki",
    line: `2025-05-03T10:00:00.000000 meraki01 flows src=192.168.1.100 dst=8.8.8.8 mac=00:11:22:33:44:55 protocol=udp sport=54321 dport=53 pattern=- translated_src_ip=203.0.113.1 port=54321`,
    expectParser: "meraki",
    expectRules: [],
  },

  // ── 39. Meraki MX IDS alert ───────────────────────────────────────────────
  {
    label: "Meraki MX IDS security event",
    vendor: "Cisco Meraki",
    line: `2025-05-03T10:05:00.000000 meraki01 ids-alerts signature=ET/MALWARE/CobaltStrike priority=1 timestamp=1746266700 dhost=10:11:22:33:44:55 message="ET MALWARE Cobalt Strike Beacon HTTP" src=192.168.1.50:54321 dst=185.220.101.45:443 proto=tcp`,
    expectParser: "meraki",
    expectRules: ["Cobalt Strike Beacon Indicator"],
  },

  // ── 40. Juniper Mist wireless event ───────────────────────────────────────
  {
    label: "Juniper Mist wireless auth failure",
    vendor: "Juniper Mist",
    line: `2025-05-03T10:00:00Z mist-cloud01 juniper mist site_name="HQ-Office" ap_mac=a1:b2:c3:d4:e5:f6 event_type=CLIENT_AUTH_FAIL client_mac=11:22:33:44:55:66 ssid="Corp-WiFi" reason="wrong_password" bssid=a1:b2:c3:d4:e5:f7`,
    expectParser: "juniper",
    expectRules: [],
  },

  // ── 41. Fortinet SSL-VPN login attempt ───────────────────────────────────
  {
    label: "Fortinet SSL-VPN login failure",
    vendor: "Fortinet SSL-VPN",
    line: `date=2025-05-03 time=10:00:00 devname=FG01 devid=FG100E logid=0101037127 type=event subtype=vpn level=alert vd=root eventtime=1746266400 logdesc=SSL VPN login fail action=ssl-login-fail tunneltype=ssl user=jdoe group=N/A dst_host=N/A reason=sslvpn_login_permission_denied msg=SSL VPN login fail from sslvpn fortigate`,
    expectParser: "fortinet",
    expectRules: [],
  },

  // ── 42. Check Point VPN IKE ───────────────────────────────────────────────
  {
    label: "Check Point VPN IKE failure",
    vendor: "Check Point VPN",
    line: `2025-05-03T10:00:00Z cp-gw01 checkpoint-vpn product=VPN-1 IKE_fail src=203.0.113.200 message=IKE phase 1 failed encryption=AES method=IKEv2 reason=no_proposal_chosen`,
    expectParser: "checkpoint",
    expectRules: [],
  },

  // ── 43. Check Point Harmony endpoint ──────────────────────────────────────
  {
    label: "Check Point Harmony ransomware blocked",
    vendor: "Check Point Harmony",
    line: `2025-05-03T10:00:00Z cp-endpoint01 harmony-endpoint check-point-harmony blade=Anti-Ransomware protection_name="LockBit Ransomware" malware_action=encrypt confidence_level=High severity=Critical src=10.0.0.50 user=jdoe action=Prevent`,
    expectParser: "checkpoint",
    expectRules: ["LockBit Ransomware Indicators"],
  },

  // ── 44. Azure Application Gateway WAF ────────────────────────────────────
  {
    label: "Azure App Gateway WAF XSS block",
    vendor: "Azure App Gateway WAF",
    line: `2025-05-03T10:00:00Z azappgw01 ApplicationGateway WAF Firewall ruleId=941100 action=Blocked clientIP=203.0.113.5 requestUri=/search?q=<script>alert(1)</script> message=XSS Attack Detected matchVariable=QueryString`,
    expectParser: "azure",
    expectRules: [],
  },

  // ── 45. Sophos UTM firewall log ───────────────────────────────────────────
  {
    label: "Sophos UTM web filter block malware",
    vendor: "Sophos UTM",
    line: `2025-05-03T10:00:00Z sophos-utm01 id="0001" severity="warn" sys="SecureWeb" sub="http" srcip="192.168.1.100" dstip="185.220.101.45" request="GET http://malware-c2.ru/beacon" statuscode="403" reason="Blocked by policy" error="" user="" ad_domain="" categoryname="Malware" log_type="content_filter"`,
    expectParser: "sophos",
    expectRules: [],
  },

  // ── 46. Palo Alto PAN-OS AUTH log ─────────────────────────────────────────
  {
    label: "PAN-OS AUTH log admin login failure",
    vendor: "Palo Alto AUTH",
    line: `2025-05-03T10:00:00.000Z 1,2025/05/03 10:00:00,001234567890,AUTH,0,0,2025/05/03 10:00:00,203.0.113.5,vsys1,admin,web,Authentication failed: Invalid username/password,Failed,RADIUS,0,,`,
    expectParser: "paloalto",
    expectRules: ["Firewall Admin Login Failure", "Network Device Admin Login Failure"],
  },

  // ── 47. Cisco Meraki MX VPN event ─────────────────────────────────────────
  {
    label: "Meraki MX VPN connectivity",
    vendor: "Cisco Meraki VPN",
    line: `2025-05-03T10:00:00.000000 meraki01 events type=vpn_connectivity_change vpn_type='site-to-site' peer_contact='203.0.113.100:51827' peer_ident='MERAKI_VPN_PEER' connectivity='true'`,
    expectParser: "meraki",
    expectRules: [],
  },

  // ── 48. Fortinet FortiGate botnet C2 blocked ──────────────────────────────
  {
    label: "FortiGate botnet C2 IP blocked",
    vendor: "Fortinet",
    line: `date=2025-05-03 time=10:00:00 devname="FG01" devid="FG100E" logid="0419016385" type="utm" subtype="ips" level="critical" vd="root" srcip=192.168.1.200 srcport=54321 dstip=185.220.101.45 dstport=443 proto=6 action="blocked" attack="Botnet.C2.Communication" severity="critical" msg=Botnet C2 callback detected ransomware cobalt strike beacon`,
    expectParser: "fortinet",
    expectRules: ["Cobalt Strike Beacon Indicator", "Ransomware Indicator"],
  },

  // ── 49. AWS Network Firewall syslog ───────────────────────────────────────
  {
    label: "AWS Network Firewall syslog alert",
    vendor: "AWS Network Firewall",
    line: `2025-05-03T10:00:00Z aws-nfw01 AWSNetworkFirewall NetworkFirewall firewall.name=prod-firewall type=alert action=DROP src=203.0.113.100 src_port=54321 dst=10.0.0.50 dst_port=445 proto=TCP signature="ET EXPLOIT EternalBlue"`,
    expectParser: "aws",
    expectRules: ["EternalBlue MS17-010 Exploitation"],
  },

  // ── 50. Juniper SRX JSON ──────────────────────────────────────────────────
  {
    label: "Juniper SRX JSON session deny",
    vendor: "Juniper SRX JSON",
    line: JSON.stringify({
      "event-tag": "RT_FLOW_SESSION_DENY",
      vendor: "juniper",
      product: "srx",
      "source-address": "203.0.113.100",
      "source-port": 54321,
      "destination-address": "10.0.0.50",
      "destination-port": 22,
      protocol: "TCP",
      "policy-name": "deny-all",
      "from-zone": "untrust",
      "to-zone": "trust",
      timestamp: "2025-05-03T10:00:00Z",
    }),
    expectParser: "juniper",
    expectRules: [],
  },

  // ── 51. Palo Alto PAN-OS THREAT (Cobalt Strike) ───────────────────────────
  {
    label: "PAN-OS THREAT Cobalt Strike C2",
    vendor: "Palo Alto",
    line: `2025-05-03T10:00:00.000Z 1,2025/05/03 10:00:00,001234567890,THREAT,command-and-control,2049,2025/05/03 10:00:00,192.168.1.50,185.220.101.45,0.0.0.0,0.0.0.0,OutboundC2,corp\\jdoe,ssl,vsys1,trust,untrust,ethernet1/1,ethernet1/2,ForwardAll,2025/05/03 10:00:00,55555,1,54321,443,0,0,0x80000000,tcp,alert,"",Cobalt.Strike.Beacon,command-and-control,critical,client-to-server,0,0x0,10.0.0.0-10.255.255.255,0.0.0.0-255.255.255.255,0,1,1,blocked`,
    expectParser: "paloalto",
    expectRules: ["Cobalt Strike Beacon Indicator"],
  },

  // ── 52. Fortinet FortiGate brute-force admin ──────────────────────────────
  {
    label: "FortiGate admin brute-force login",
    vendor: "Fortinet",
    line: `date=2025-05-03 time=10:00:00 devname=FG01 devid=FG100E logid=0100032002 type=event subtype=user level=warning vd=root eventtime=1746266400 logdesc=Login failed srcip=203.0.113.5 user=admin ui=ssh msg=Administrator admin login failed from ssh(203.0.113.5)`,
    expectParser: "fortinet",
    expectRules: ["Firewall Admin Login Failure", "Network Device Admin Login Failure"],
  },

  // ── 53. Check Point SmartDefense DDoS ────────────────────────────────────
  {
    label: "Check Point SYN flood drop",
    vendor: "Check Point",
    line: `2025-05-03 10:00:00 cp-gw01 CheckPoint action="Drop" product="SmartDefense" src="203.0.113.100" dst="10.0.0.50" proto="6" sport="12345" dport="80" rule_name="SYN-Flood-Protection" attack="SYN Flood" bytes_sent=50000 packets=5000`,
    expectParser: "checkpoint",
    expectRules: [],
  },

  // ── 54. pfSense filterlog pass ────────────────────────────────────────────
  {
    label: "pfSense filterlog pass outbound",
    vendor: "pfSense/OPNsense",
    line: `May  3 10:05:00 pfSense filterlog[12345]: 4,,,1000000105,em1,match,pass,out,4,0x0,,64,99999,0,none,6,tcp,60,192.168.1.100,8.8.8.8,54321,443,0,S,9876543210,,65535,,`,
    expectParser: "pfsense",
    expectRules: [],
  },

  // ── 55. nftables DROP ─────────────────────────────────────────────────────
  {
    label: "nftables DROP input chain",
    vendor: "nftables",
    line: `May  3 10:02:00 linux01 kernel: [34567.890123] nftables DROP IN=ens3 OUT= MAC=aa:bb:cc:dd:ee:ff SRC=203.0.113.150 DST=10.0.0.50 LEN=40 TOS=0x00 PREC=0x00 TTL=45 ID=22222 PROTO=TCP SPT=33333 DPT=6379 WINDOW=0 RES=0x00 RST URGP=0`,
    expectParser: "iptables",
    expectRules: [],
  },

];

// ── Run tests ─────────────────────────────────────────────────────────────────
function runFWTests(): void {
  let passed = 0, failed = 0, parserFail = 0, ruleMiss = 0;
  const failDetails: string[] = [];

  console.log("\n══════════════════════════════════════════════════════════════════════════");
  console.log("  ExSIEM Firewall Log Parser + Rule Integration Test");
  console.log(`  ${FW_TESTS.length} test cases  |  ${OUT_OF_BOX_RULES.length} OOB rules  |  ${COMPILED_RULES.length} compiled`);
  console.log("══════════════════════════════════════════════════════════════════════════\n");
  console.log("Vendor                       Parser Used             Rules Fired               Status");
  console.log("───────────────────────────  ──────────────────────  ────────────────────────  ──────");

  for (const tc of FW_TESTS) {
    const parsed = parseLogLine(tc.line, "test-tenant");
    const parserOk = tc.expectParser === ""
      || (parsed.parserUsed ?? "").toLowerCase().includes(tc.expectParser.toLowerCase());

    const fired = matchedRules(parsed.message, tc.line);
    const missingRules = tc.expectRules.filter((r) => !fired.includes(r));
    const ruleOk = tc.expectRules.length === 0 || missingRules.length === 0;

    const ok = parserOk && ruleOk;
    if (ok) passed++; else failed++;
    if (!parserOk) parserFail++;
    if (!ruleOk) ruleMiss++;

    const icon = ok ? "✅" : "❌";
    const vendor = tc.vendor.padEnd(28).slice(0, 28);
    const parser = (parsed.parserUsed ?? "NONE").padEnd(23).slice(0, 23);
    const rulesSummary = fired.length > 0
      ? fired.slice(0, 2).join(", ") + (fired.length > 2 ? ` +${fired.length - 2}` : "")
      : "(none)";
    const ruleDisplay = rulesSummary.padEnd(25).slice(0, 25);

    console.log(`${vendor}  ${parser}  ${ruleDisplay}  ${icon}`);

    if (!ok) {
      const detail = [
        `  ❌ ${tc.label}`,
        `     Vendor:      ${tc.vendor}`,
        `     Parser got:  ${parsed.parserUsed ?? "NONE"}  (expected contains: "${tc.expectParser}")`,
        `     Message:     ${parsed.message.substring(0, 120)}`,
        ...(missingRules.length > 0 ? [`     Missing rules: ${missingRules.join(", ")}`] : []),
        ...(fired.length > 0 ? [`     Fired rules:   ${fired.slice(0, 5).join(", ")}`] : []),
      ];
      failDetails.push(detail.join("\n"));
    }
  }

  if (failDetails.length > 0) {
    console.log("\n──────────────────────────────────────────────────────────────────────────");
    console.log("  FAILURE DETAIL");
    console.log("──────────────────────────────────────────────────────────────────────────");
    failDetails.forEach((d) => console.log(d + "\n"));
  }

  // ── Per-vendor breakdown ──────────────────────────────────────────────────
  const vendorMap: Record<string, { pass: number; fail: number }> = {};
  for (const tc of FW_TESTS) {
    const parsed = parseLogLine(tc.line, "test-tenant");
    const parserOk = tc.expectParser === "" || (parsed.parserUsed ?? "").toLowerCase().includes(tc.expectParser.toLowerCase());
    const fired = matchedRules(parsed.message, tc.line);
    const ruleOk = tc.expectRules.length === 0 || tc.expectRules.every((r) => fired.includes(r));
    const ok = parserOk && ruleOk;
    const key = tc.vendor.split("/")[0].split(" ")[0];
    if (!vendorMap[key]) vendorMap[key] = { pass: 0, fail: 0 };
    if (ok) vendorMap[key].pass++; else vendorMap[key].fail++;
  }

  console.log("\n══════════════════════════════════════════════════════════════════════════");
  console.log("  SUMMARY");
  console.log("══════════════════════════════════════════════════════════════════════════");
  console.log(`  Total test cases:     ${FW_TESTS.length}`);
  console.log(`  Passed:               ${passed}`);
  console.log(`  Failed:               ${failed}`);
  console.log(`  Parser mismatches:    ${parserFail}`);
  console.log(`  Missing rule fires:   ${ruleMiss}`);

  console.log("\n  Per-vendor:");
  for (const [vendor, { pass, fail }] of Object.entries(vendorMap).sort()) {
    const icon = fail === 0 ? "✅" : "❌";
    console.log(`    ${icon} ${vendor.padEnd(20)} pass=${pass} fail=${fail}`);
  }
  console.log("══════════════════════════════════════════════════════════════════════════\n");

  if (failed > 0) process.exit(1);
}

runFWTests();
