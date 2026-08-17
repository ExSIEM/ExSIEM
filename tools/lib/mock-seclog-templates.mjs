/**
 * mock-seclog-templates — built-in synthetic security-log templates.
 *
 * Used by tools/mock-seclog-firehose.mjs. Each template is a small function
 * that renders ONE realistic line of a given vendor/format, with every
 * volatile field (timestamps, addresses, users, hosts, ports, IDs) drawn
 * fresh from the caller's seeded RNG context. They exist so the firehose
 * works on a bare install with no fixture corpus present, and so the stream
 * has unbounded field variety rather than replaying a fixed sample set.
 *
 * Contract for every entry:
 *   label   stable id, used by --parsers <substr> filtering and stats
 *   family  coarse bucket, used by --families / --exclude-families
 *   format  wire shape, used by --formats  (syslog|cef|leef|json|kv|csv|tsv|raw)
 *   wrap    optional: false to forbid a syslog header (the line carries its
 *           own, or is a JSON blob that a collector would relay verbatim)
 *   gen(c)  render the line; `c` is the context built by the firehose
 *
 * All external addresses come from the RFC 5737 documentation ranges
 * (203.0.113.0/24, 198.51.100.0/24, 192.0.2.0/24) — the same rule the soak
 * generator follows, so synthetic traffic can never be confused with, or
 * attributed to, a real host.
 *
 * #StumpIndustriesLLC;)
 */

/** @typedef {import("../mock-seclog-firehose.mjs").GenContext} GenContext */

const T = [];
const def = (label, family, format, gen, opts = {}) =>
  T.push({ label, family, format, gen, wrap: opts.wrap !== false });

// ── AUTH / OS ────────────────────────────────────────────────────────────────

def("linux-sshd-failed-password", "auth", "syslog", (c) =>
  `${c.ts.bsd()} ${c.host()} sshd[${c.int(1000, 40000)}]: Failed password for ${c.rnd() < 0.4 ? "invalid user " : ""}${c.user()} from ${c.ipExt()} port ${c.ephPort()} ssh2`);

def("linux-sshd-accepted", "auth", "syslog", (c) =>
  `${c.ts.bsd()} ${c.host()} sshd[${c.int(1000, 40000)}]: Accepted ${c.pick(["password", "publickey"])} for ${c.user()} from ${c.ipInt()} port ${c.ephPort()} ssh2`);

def("linux-sudo-command", "auth", "syslog", (c) =>
  `${c.ts.bsd()} ${c.host()} sudo: ${c.user()} : TTY=pts/${c.int(0, 6)} ; PWD=/home/${c.user()} ; USER=root ; COMMAND=${c.pick(["/bin/cat /etc/shadow", "/usr/bin/apt-get install nmap", "/bin/systemctl restart sshd", "/usr/bin/vi /etc/sudoers", "/bin/chmod 777 /var/www"])}`);

def("linux-su-failed", "auth", "syslog", (c) =>
  `${c.ts.bsd()} ${c.host()} su: FAILED SU (to root) ${c.user()} on pts/${c.int(0, 6)}`);

def("linux-auditd-execve", "auth", "kv", (c) =>
  `type=SYSCALL msg=audit(${c.ts.epoch()}.${c.int(100, 999)}:${c.int(1000, 99999)}): arch=c000003e syscall=59 success=yes exit=0 ppid=${c.int(500, 9000)} pid=${c.int(500, 9000)} auid=${c.int(1000, 1050)} uid=0 gid=0 euid=0 tty=pts${c.int(0, 4)} ses=${c.int(1, 99)} comm="${c.pick(["curl", "wget", "nc", "python3", "bash"])}" exe="/usr/bin/${c.pick(["curl", "wget", "nc", "python3", "bash"])}" key="suspicious-exec"`);

def("linux-pam-auth-failure", "auth", "syslog", (c) =>
  `${c.ts.bsd()} ${c.host()} sshd[${c.int(1000, 40000)}]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=${c.ipExt()} user=${c.user()}`);

def("linux-cron-job", "auth", "syslog", (c) =>
  `${c.ts.bsd()} ${c.host()} CRON[${c.int(1000, 40000)}]: (${c.user()}) CMD (${c.pick(["/usr/local/bin/backup.sh", "run-parts /etc/cron.hourly", "/opt/scripts/sync.sh"])})`);

def("linux-useradd", "auth", "syslog", (c) =>
  `${c.ts.bsd()} ${c.host()} useradd[${c.int(1000, 40000)}]: new user: name=${c.user()}, UID=${c.int(1001, 1999)}, GID=${c.int(1001, 1999)}, home=/home/${c.user()}, shell=/bin/bash`);

// ── WINDOWS ──────────────────────────────────────────────────────────────────

def("windows-4625-failed-logon", "endpoint", "kv", (c) =>
  `${c.host()}\tMSWinEventLog\t1\tSecurity\t${c.int(10000, 99999)}\t${c.ts.iso()}\t4625\tMicrosoft-Windows-Security-Auditing\t${c.user()}\tN/A\tFailure Audit\t${c.host()}\tLogon\t\tAn account failed to log on. Account Name: ${c.user()} Logon Type: ${c.pick([3, 10, 2])} Source Network Address: ${c.ipExt()} Failure Reason: Unknown user name or bad password. Status: 0xC000006D Sub Status: 0xC000006A`);

def("windows-4624-logon", "endpoint", "kv", (c) =>
  `${c.host()}\tMSWinEventLog\t1\tSecurity\t${c.int(10000, 99999)}\t${c.ts.iso()}\t4624\tMicrosoft-Windows-Security-Auditing\t${c.user()}\tN/A\tSuccess Audit\t${c.host()}\tLogon\t\tAn account was successfully logged on. Account Name: ${c.user()} Account Domain: CORP Logon Type: ${c.pick([2, 3, 10, 11])} Source Network Address: ${c.ipInt()} Logon Process: ${c.pick(["Advapi", "NtLmSsp", "Kerberos"])}`);

def("windows-4688-process-create", "endpoint", "kv", (c) =>
  `${c.host()}\tMSWinEventLog\t1\tSecurity\t${c.int(10000, 99999)}\t${c.ts.iso()}\t4688\tMicrosoft-Windows-Security-Auditing\t${c.user()}\tN/A\tSuccess Audit\t${c.host()}\tProcess Creation\t\tA new process has been created. Creator Process Name: C:\\Windows\\System32\\${c.pick(["cmd.exe", "explorer.exe", "services.exe"])} New Process Name: C:\\Windows\\System32\\${c.pick(["powershell.exe", "whoami.exe", "net.exe", "rundll32.exe", "wmic.exe"])} Account Name: ${c.user()} Command Line: ${c.pick(["powershell -enc SQBFAFgA", "net group \"Domain Admins\" /domain", "whoami /all", "rundll32.exe comsvcs.dll MiniDump"])}`);

def("windows-4672-special-privileges", "endpoint", "kv", (c) =>
  `${c.host()}\tMSWinEventLog\t1\tSecurity\t${c.int(10000, 99999)}\t${c.ts.iso()}\t4672\tMicrosoft-Windows-Security-Auditing\t${c.user()}\tN/A\tSuccess Audit\t${c.host()}\tSpecial Logon\t\tSpecial privileges assigned to new logon. Account Name: ${c.user()} Privileges: SeDebugPrivilege SeTcbPrivilege SeBackupPrivilege`);

def("windows-4768-kerberos-tgt", "identity", "kv", (c) =>
  `${c.host()}\tMSWinEventLog\t1\tSecurity\t${c.int(10000, 99999)}\t${c.ts.iso()}\t4768\tMicrosoft-Windows-Security-Auditing\t${c.user()}\tN/A\tSuccess Audit\t${c.host()}\tKerberos Authentication Service\t\tA Kerberos authentication ticket (TGT) was requested. Account Name: ${c.user()} Service Name: krbtgt Client Address: ::ffff:${c.ipInt()} Ticket Encryption Type: 0x${c.pick(["12", "17", "17", "3"])} Result Code: 0x${c.pick(["0", "0", "0", "18", "6"])}`);

def("windows-defender-detection", "endpoint", "kv", (c) =>
  `${c.host()}\tMSWinEventLog\t1\tMicrosoft-Windows-Windows Defender/Operational\t${c.int(10000, 99999)}\t${c.ts.iso()}\t1116\tMicrosoft-Windows-Windows Defender\t${c.user()}\tN/A\tWarning\t${c.host()}\tMalware Detected\t\tMicrosoft Defender Antivirus has detected malware. Name: ${c.malware()} Severity: Severe Category: Trojan Path: file:_C:\\Users\\${c.user()}\\Downloads\\${c.pick(["invoice.exe", "update.dll", "setup.scr"])} Detection Origin: Local machine Action: Quarantine SHA256: ${c.sha256()}`);

// ── FIREWALL / NETWORK ───────────────────────────────────────────────────────

def("fortigate-traffic-kv", "firewall", "kv", (c) =>
  `date=${c.ts.date()} time=${c.ts.time()} devname="FGT-${c.int(1, 8)}" devid="FG100F${c.int(100000, 999999)}" logid="0000000013" type="traffic" subtype="forward" level="notice" vd="root" eventtime=${c.ts.epochNs()} srcip=${c.ipInt()} srcport=${c.ephPort()} srcintf="internal" dstip=${c.ipExt()} dstport=${c.svcPort()} dstintf="wan1" proto=6 action="${c.pick(["accept", "accept", "deny", "close"])}" policyid=${c.int(1, 60)} service="${c.pick(["HTTPS", "DNS", "HTTP", "SSH", "RDP"])}" trandisp="snat" appid=${c.int(10000, 40000)} app="${c.pick(["HTTPS.BROWSER", "DNS", "SSH", "SMB"])}" duration=${c.int(1, 900)} sentbyte=${c.int(200, 900000)} rcvdbyte=${c.int(200, 9000000)} user="${c.user()}"`);

def("fortigate-utm-ips", "ids", "kv", (c) =>
  `date=${c.ts.date()} time=${c.ts.time()} devname="FGT-${c.int(1, 8)}" devid="FG100F${c.int(100000, 999999)}" logid="0419016384" type="utm" subtype="ips" eventtype="signature" level="alert" severity="${c.pick(["critical", "high", "medium"])}" srcip=${c.ipExt()} dstip=${c.ipInt()} srcport=${c.ephPort()} dstport=${c.svcPort()} proto=6 action="dropped" attack="${c.pick(["Apache.Log4j.Error.Log.Remote.Code.Execution", "MS.SMB.Server.Trans.Peeking.Data.Information.Disclosure", "HTTP.Path.Traversal", "SQL.Injection.Attempt"])}" attackid=${c.int(10000, 60000)} profile="default" ref="http://www.fortinet.com/ids/VID${c.int(10000, 60000)}"`);

def("palo-alto-traffic-csv", "firewall", "csv", (c) =>
  `1,${c.ts.slash()},01${c.int(100000, 999999)},TRAFFIC,end,2561,${c.ts.slash()},${c.ipInt()},${c.ipExt()},0.0.0.0,0.0.0.0,rule${c.int(1, 40)},corp\\${c.user()},,${c.pick(["web-browsing", "ssl", "dns", "ssh", "ms-rdp"])},vsys1,trust,untrust,ethernet1/2,ethernet1/1,fwd,${c.ts.slash()},${c.int(10000, 99999)},1,${c.ephPort()},${c.svcPort()},0,0,0x19,${c.pick(["tcp", "udp"])},${c.pick(["allow", "allow", "deny"])},${c.int(200, 900000)},${c.int(100, 5000)},${c.int(100, 5000)},${c.int(2, 400)},${c.ts.slash()},0,any,0,${c.int(100000, 999999)},0x0,US,US,0,${c.int(1, 40)},${c.int(1, 40)}`);

def("palo-alto-threat-csv", "ids", "csv", (c) =>
  `1,${c.ts.slash()},01${c.int(100000, 999999)},THREAT,${c.pick(["vulnerability", "spyware", "virus", "url"])},2561,${c.ts.slash()},${c.ipExt()},${c.ipInt()},0.0.0.0,0.0.0.0,rule${c.int(1, 40)},,corp\\${c.user()},web-browsing,vsys1,untrust,trust,ethernet1/1,ethernet1/2,fwd,${c.ts.slash()},${c.int(10000, 99999)},1,${c.ephPort()},443,0,0,0x0,tcp,${c.pick(["reset-both", "alert", "block-url"])},"${c.pick(["evil.example.com/payload.bin", "cmd.exe?dir", "/etc/passwd"])}",${c.pick(["Apache Log4j RCE(91991)", "Generic Trojan(29873)", "SQL Injection Attempt(30012)"])},${c.pick(["critical", "high", "medium"])},client-to-server`);

def("cisco-asa-302013", "firewall", "syslog", (c) =>
  `%ASA-6-302013: Built ${c.pick(["inbound", "outbound"])} TCP connection ${c.int(10000, 999999)} for outside:${c.ipExt()}/${c.ephPort()} (${c.ipExt()}/${c.ephPort()}) to inside:${c.ipInt()}/${c.svcPort()} (${c.ipInt()}/${c.svcPort()})`);

def("cisco-asa-106023-deny", "firewall", "syslog", (c) =>
  `%ASA-4-106023: Deny ${c.pick(["tcp", "udp"])} src outside:${c.ipExt()}/${c.ephPort()} dst inside:${c.ipInt()}/${c.svcPort()} by access-group "outside_access_in" [0x0, 0x0]`);

def("cisco-ios-authfail", "network", "syslog", (c) =>
  `%SEC_LOGIN-4-LOGIN_FAILED: Login failed [user: ${c.user()}] [Source: ${c.ipExt()}] [localport: 22] [Reason: Login Authentication Failed] at ${c.ts.time()} UTC ${c.ts.date()}`);

def("iptables-ufw-block", "firewall", "kv", (c) =>
  `${c.ts.bsd()} ${c.host()} kernel: [${c.int(10000, 999999)}.${c.int(100000, 999999)}] [UFW BLOCK] IN=eth0 OUT= MAC=00:16:3e:${c.hex(2)}:${c.hex(2)}:${c.hex(2)} SRC=${c.ipExt()} DST=${c.ipInt()} LEN=${c.int(40, 1500)} TOS=0x00 PREC=0x00 TTL=${c.int(40, 64)} ID=${c.int(1, 65000)} PROTO=TCP SPT=${c.ephPort()} DPT=${c.svcPort()} WINDOW=1024 RES=0x00 SYN URGP=0`);

def("sonicwall-fw", "firewall", "kv", (c) =>
  `id=firewall sn=${c.hex(12).toUpperCase()} time="${c.ts.slash()}" fw=${c.ipInt()} pri=${c.int(1, 6)} c=${c.int(100, 1200)} m=${c.int(1, 900)} msg="${c.pick(["TCP connection dropped", "Web site access denied", "Possible port scan detected"])}" n=${c.int(1, 99999)} src=${c.ipExt()}:${c.ephPort()}:X1 dst=${c.ipInt()}:${c.svcPort()}:X0 proto=tcp/${c.svcPort()} fw_action="${c.pick(["drop", "allow"])}"`);

def("checkpoint-kv", "firewall", "kv", (c) =>
  `${c.ts.bsd()} ${c.host()} time="${c.ts.slash()}" action="${c.pick(["accept", "drop", "reject"])}" orig="${c.ipInt()}" i/f_dir="${c.pick(["inbound", "outbound"])}" i/f_name="eth${c.int(0, 3)}" product="VPN-1 & FireWall-1" src="${c.ipExt()}" s_port="${c.ephPort()}" dst="${c.ipInt()}" service="${c.svcPort()}" proto="tcp" rule="${c.int(1, 60)}" rule_uid="{${c.uuid()}}" service_id="${c.pick(["https", "domain-udp", "ssh"])}"`);

def("juniper-srx-flow", "firewall", "kv", (c) =>
  `${c.ts.bsd()} ${c.host()} RT_FLOW: RT_FLOW_SESSION_${c.pick(["CREATE", "CLOSE", "DENY"])}: session created ${c.ipExt()}/${c.ephPort()}->${c.ipInt()}/${c.svcPort()} junos-${c.pick(["https", "dns", "ssh"])} ${c.ipExt()}/${c.ephPort()}->${c.ipInt()}/${c.svcPort()} None None 6 ${c.pick(["trust-to-untrust", "untrust-to-trust"])} trust untrust ${c.int(1000, 99999)} N/A(N/A) ge-0/0/${c.int(0, 3)}.0 UNKNOWN UNKNOWN UNKNOWN`);

def("meraki-flow", "firewall", "kv", (c) =>
  `${c.ts.epoch()}.${c.int(100000, 999999)} MX${c.int(60, 100)}-${c.host()} flows src=${c.ipInt()} dst=${c.ipExt()} mac=00:18:0A:${c.hex(2)}:${c.hex(2)}:${c.hex(2)} protocol=tcp sport=${c.ephPort()} dport=${c.svcPort()} pattern: ${c.pick(["allow", "deny"])} all`);

def("pfsense-filterlog", "firewall", "csv", (c) =>
  `${c.ts.bsd()} ${c.host()} filterlog: ${c.int(1, 200)},,,${c.int(100000000, 999999999)},em${c.int(0, 2)},match,${c.pick(["block", "pass"])},in,4,0x0,,${c.int(40, 64)},${c.int(1, 65000)},0,DF,6,tcp,${c.int(40, 1500)},${c.ipExt()},${c.ipInt()},${c.ephPort()},${c.svcPort()},0,S,${c.int(100000, 999999)},,${c.int(1000, 65535)},,mss;nop;wscale;sackOK;TS`);

def("netflow-v9-text", "network", "raw", (c) =>
  `${c.ts.slash()} ${c.ipInt()}:${c.ephPort()} -> ${c.ipExt()}:${c.svcPort()} ${c.pick(["TCP", "UDP"])} ${c.int(1, 5000)} packets ${c.int(64, 9000000)} bytes flows=1 duration=${c.int(1, 600)}s router=${c.ipInt()} in_if=${c.int(1, 20)} out_if=${c.int(1, 20)}`);

// ── PROXY / WEB ──────────────────────────────────────────────────────────────

def("apache-combined", "web", "raw", (c) =>
  `${c.ipExt()} - ${c.rnd() < 0.3 ? c.user() : "-"} [${c.ts.clf()}] "${c.pick(["GET", "POST", "PUT", "HEAD"])} ${c.pick(["/index.php", "/admin/login", "/api/v1/users", "/wp-admin/admin-ajax.php", "/../../etc/passwd", "/search?q=1' OR '1'='1"])} HTTP/1.1" ${c.pick([200, 200, 301, 401, 403, 404, 500])} ${c.int(200, 90000)} "${c.pick(["-", "https://example.com/"])}" "${c.ua()}"`);

def("nginx-error", "web", "raw", (c) =>
  `${c.ts.slash()} [error] ${c.int(100, 9999)}#0: *${c.int(1, 99999)} ${c.pick(["open() \"/var/www/html/x\" failed (2: No such file or directory)", "access forbidden by rule", "upstream timed out (110: Connection timed out)"])}, client: ${c.ipExt()}, server: ${c.host()}.corp.local, request: "GET /${c.pick(["admin", ".env", "config.php"])} HTTP/1.1", host: "${c.host()}.corp.local"`);

def("iis-w3c", "web", "csv", (c) =>
  `${c.ts.date()} ${c.ts.time()} ${c.ipInt()} ${c.pick(["GET", "POST"])} /${c.pick(["default.aspx", "owa/auth.owa", "api/data"])} - 443 ${c.rnd() < 0.4 ? "CORP\\" + c.user() : "-"} ${c.ipExt()} ${c.ua().replace(/[ ,]/g, "+")} - ${c.pick([200, 302, 401, 404, 500])} 0 0 ${c.int(1, 3000)}`);

def("squid-access", "proxy", "raw", (c) =>
  `${c.ts.epoch()}.${c.int(100, 999)} ${c.int(10, 9000)} ${c.ipInt()} ${c.pick(["TCP_MISS/200", "TCP_DENIED/403", "TCP_HIT/200", "TCP_TUNNEL/200"])} ${c.int(300, 900000)} ${c.pick(["GET", "CONNECT", "POST"])} ${c.pick([`http://${c.badDomain()}/payload.bin`, "https://update.example.com/pkg", "http://intranet.corp.local/report"])} ${c.rnd() < 0.5 ? c.user() : "-"} ${c.pick(["DIRECT", "HIER_NONE"])}/${c.ipExt()} ${c.pick(["application/octet-stream", "text/html", "-"])}`);

def("zscaler-nss-web", "proxy", "kv", (c) =>
  `${c.ts.bsd()} ${c.host()} ZscalerNSS: datetime=${c.ts.iso()} reason="${c.pick(["Blocked-Malware", "Allowed", "Blocked-Policy"])}" event_id=${c.int(100000, 999999)} protocol=HTTPS action="${c.pick(["Allowed", "Blocked"])}" transactionsize=${c.int(500, 900000)} responsesize=${c.int(200, 800000)} requestsize=${c.int(100, 5000)} urlcategory="${c.pick(["Malware", "Business", "Streaming"])}" urlclass="${c.pick(["Security Risk", "Business Use"])}" appname="${c.pick(["Dropbox", "Generic Browser"])}" url="${c.pick([`http://${c.badDomain()}/beacon`, "https://sharepoint.example.com/doc"])}" clientip=${c.ipInt()} serverip=${c.ipExt()} user="${c.user()}@corp.local" location="HQ" dept="${c.pick(["IT", "Finance", "Sales"])}"`);

def("haproxy-http", "web", "raw", (c) =>
  `${c.ts.bsd()} ${c.host()} haproxy[${c.int(1000, 40000)}]: ${c.ipExt()}:${c.ephPort()} [${c.ts.clfNoTz()}] fe_https~ be_app/srv${c.int(1, 6)} ${c.int(0, 50)}/${c.int(0, 20)}/${c.int(0, 30)}/${c.int(1, 900)}/${c.int(1, 950)} ${c.pick([200, 302, 403, 500])} ${c.int(300, 90000)} - - ---- ${c.int(1, 200)}/${c.int(1, 200)}/${c.int(0, 20)}/${c.int(0, 5)}/0 0/0 "GET /${c.pick(["api/v1/orders", "login", "health"])} HTTP/1.1"`);

// ── IDS / NDR ────────────────────────────────────────────────────────────────

def("suricata-eve-alert", "ids", "json", (c) => JSON.stringify({
  timestamp: c.ts.isoMicro(), flow_id: c.int(100000000, 999999999), event_type: "alert",
  src_ip: c.ipExt(), src_port: c.ephPort(), dest_ip: c.ipInt(), dest_port: c.svcPort(), proto: "TCP",
  alert: {
    action: c.pick(["allowed", "blocked"]), gid: 1, signature_id: c.int(2000000, 2900000), rev: c.int(1, 12),
    signature: c.pick(["ET EXPLOIT Apache log4j RCE Attempt", "ET MALWARE Cobalt Strike Beacon Observed", "ET SCAN Nmap Scripting Engine User-Agent", "ET TROJAN Generic .bin Download From Dotted Quad"]),
    category: c.pick(["Attempted Administrator Privilege Gain", "A Network Trojan was detected", "Attempted Information Leak"]),
    severity: c.pick([1, 1, 2, 3]),
  },
  http: { hostname: c.badDomain(), url: "/" + c.pick(["beacon", "payload.bin", "jndi"]), http_user_agent: c.ua(), http_method: "GET", status: 200 },
}), { wrap: false });

def("zeek-conn-tsv", "ids", "tsv", (c) =>
  `${c.ts.epoch()}.${c.int(100000, 999999)}\tC${c.hex(8)}\t${c.ipInt()}\t${c.ephPort()}\t${c.ipExt()}\t${c.svcPort()}\ttcp\t${c.pick(["http", "ssl", "dns", "-"])}\t${c.int(1, 600)}.${c.int(100000, 999999)}\t${c.int(100, 900000)}\t${c.int(100, 900000)}\t${c.pick(["SF", "S0", "REJ", "RSTO"])}\t-\t-\t0\t${c.pick(["ShADadFf", "S", "Dd"])}\t${c.int(1, 900)}\t${c.int(100, 90000)}\t${c.int(1, 900)}\t${c.int(100, 90000)}\t-`, { wrap: false });

def("zeek-dns-tsv", "dns", "tsv", (c) =>
  `${c.ts.epoch()}.${c.int(100000, 999999)}\tC${c.hex(8)}\t${c.ipInt()}\t${c.ephPort()}\t${c.ipInt()}\t53\tudp\t${c.int(1000, 65000)}\t0.00${c.int(1, 99)}\t${c.pick([c.badDomain(), "updates.example.com", "login.microsoftonline.com"])}\t1\tC_INTERNET\t${c.pick([1, 28, 16])}\t${c.pick(["A", "AAAA", "TXT"])}\t0\tNOERROR\tF\tF\tT\tT\t0\t${c.ipExt()}\t60.000000\tF`, { wrap: false });

def("snort-alert", "ids", "raw", (c) =>
  `${c.ts.bsd()} ${c.host()} snort[${c.int(1000, 40000)}]: [1:${c.int(1000, 99999)}:${c.int(1, 20)}] ${c.pick(["ET SCAN Potential SSH Scan", "SQL Injection Attempt", "SHELLCODE x86 NOOP"])} [Classification: ${c.pick(["Attempted Information Leak", "Web Application Attack", "Executable Code was Detected"])}] [Priority: ${c.int(1, 3)}] {TCP} ${c.ipExt()}:${c.ephPort()} -> ${c.ipInt()}:${c.svcPort()}`);

// ── STANDARD ENVELOPES ───────────────────────────────────────────────────────

def("cef-generic", "endpoint", "cef", (c) =>
  `CEF:0|${c.pick(["ExampleVendor", "Trend Micro", "Imperva", "McAfee"])}|${c.pick(["NGAV", "Deep Security", "SecureSphere", "ePO"])}|${c.int(1, 9)}.${c.int(0, 9)}|${c.int(100, 900)}|${c.pick(["Malware blocked", "Policy violation", "Exploit attempt blocked", "Suspicious process"])}|${c.int(3, 10)}|src=${c.ipExt()} spt=${c.ephPort()} dst=${c.ipInt()} dpt=${c.svcPort()} proto=TCP suser=${c.user()} duser=${c.user()} act=${c.pick(["blocked", "allowed", "quarantined"])} cs1Label=Signature cs1=${c.malware()} fileHash=${c.sha256()} deviceExternalId=${c.int(1000, 9999)} cn1Label=Confidence cn1=${c.int(50, 100)}`);

def("leef-qradar", "endpoint", "leef", (c) =>
  `LEEF:2.0|${c.pick(["Lancope", "IBM", "Trend Micro"])}|${c.pick(["StealthWatch", "Guardium", "Apex One"])}|${c.int(1, 9)}.0|${c.pick(["ALERT", "BLOCK", "AUDIT"])}|^|src=${c.ipExt()}^dst=${c.ipInt()}^srcPort=${c.ephPort()}^dstPort=${c.svcPort()}^proto=TCP^usrName=${c.user()}^sev=${c.int(1, 10)}^cat=${c.pick(["Malware", "Recon", "PolicyViolation"])}^msg=${c.pick(["Suspicious flow detected", "Blocked by policy", "Credential dump attempt"])}`);

def("rfc5424-structured", "auth", "syslog", (c) =>
  `<${c.int(1, 190)}>1 ${c.ts.iso()} ${c.host()}.corp.local ${c.pick(["sshd", "kernel", "app"])} ${c.int(100, 40000)} ID${c.int(1, 99)} [exsiemSDID@32473 srcip="${c.ipExt()}" user="${c.user()}" result="${c.pick(["fail", "success"])}"] ${c.pick(["authentication failure", "session opened", "policy applied"])} for user ${c.user()} from ${c.ipExt()}`, { wrap: false });

def("json-app-event", "app", "json", (c) => JSON.stringify({
  timestamp: c.ts.iso(), level: c.pick(["info", "warn", "error"]), service: `api-${c.int(1, 12)}`,
  message: c.pick(["request completed", "authentication failed", "rate limit exceeded", "permission denied"]),
  status: c.pick([200, 201, 400, 401, 403, 429, 500]), src_ip: c.ipExt(), dst_ip: c.ipInt(),
  user: c.user(), method: c.pick(["GET", "POST", "DELETE"]), path: c.pick(["/api/v1/login", "/api/v1/keys", "/api/v1/admin/users"]),
  duration_ms: c.int(1, 4000), trace_id: c.uuid(),
}), { wrap: false });

// ── CLOUD ────────────────────────────────────────────────────────────────────

def("aws-cloudtrail", "cloud", "json", (c) => JSON.stringify({
  eventVersion: "1.09",
  userIdentity: { type: c.pick(["IAMUser", "AssumedRole"]), principalId: "AIDA" + c.hex(8).toUpperCase(), arn: `arn:aws:iam::${c.int(100000000000, 999999999999)}:user/${c.user()}`, accountId: String(c.int(100000000000, 999999999999)), userName: c.user() },
  eventTime: c.ts.iso(), eventSource: c.pick(["signin.amazonaws.com", "iam.amazonaws.com", "s3.amazonaws.com", "ec2.amazonaws.com"]),
  eventName: c.pick(["ConsoleLogin", "CreateUser", "PutBucketPolicy", "RunInstances", "DeleteTrail", "AttachUserPolicy"]),
  awsRegion: c.pick(["us-east-1", "us-west-2", "eu-west-1"]), sourceIPAddress: c.ipExt(), userAgent: c.pick(["aws-cli/2.15.0", "console.amazonaws.com", "Boto3/1.34.0"]),
  errorCode: c.rnd() < 0.2 ? "AccessDenied" : undefined,
  responseElements: { ConsoleLogin: c.pick(["Success", "Failure"]) },
  additionalEventData: { MFAUsed: c.pick(["Yes", "No"]) },
  eventID: c.uuid(), eventType: "AwsApiCall", recipientAccountId: String(c.int(100000000000, 999999999999)),
}), { wrap: false });

def("aws-vpc-flow", "cloud", "raw", (c) =>
  `2 ${c.int(100000000000, 999999999999)} eni-${c.hex(8)} ${c.ipExt()} ${c.ipInt()} ${c.ephPort()} ${c.svcPort()} 6 ${c.int(1, 5000)} ${c.int(64, 900000)} ${c.ts.epoch() - 60} ${c.ts.epoch()} ${c.pick(["ACCEPT", "REJECT"])} OK`, { wrap: false });

def("aws-guardduty", "cloud", "json", (c) => JSON.stringify({
  schemaVersion: "2.0", accountId: String(c.int(100000000000, 999999999999)), region: "us-east-1",
  id: c.hex(32), type: c.pick(["UnauthorizedAccess:EC2/SSHBruteForce", "CryptoCurrency:EC2/BitcoinTool.B!DNS", "Backdoor:EC2/C&CActivity.B", "Discovery:S3/MaliciousIPCaller"]),
  severity: c.pick([2, 5, 8, 8]), title: "Suspicious activity detected", createdAt: c.ts.iso(), updatedAt: c.ts.iso(),
  service: { action: { actionType: "NETWORK_CONNECTION", networkConnectionAction: { remoteIpDetails: { ipAddressV4: c.ipExt(), country: { countryName: c.pick(["Russia", "China", "Netherlands"]) } }, localPortDetails: { port: c.svcPort() }, connectionDirection: "INBOUND" } }, count: c.int(1, 200) },
  resource: { instanceDetails: { instanceId: "i-" + c.hex(8), instanceType: "t3.medium" } },
}), { wrap: false });

def("azure-ad-signin", "identity", "json", (c) => JSON.stringify({
  time: c.ts.iso(), resourceId: `/tenants/${c.uuid()}/providers/Microsoft.aad`, operationName: "Sign-in activity",
  category: "SignInLogs", tenantId: c.uuid(), resultType: c.pick(["0", "0", "50126", "50053", "53003"]),
  resultDescription: c.pick(["", "Invalid username or password", "Account is locked", "Blocked by Conditional Access"]),
  properties: {
    id: c.uuid(), userPrincipalName: `${c.user()}@corp.onmicrosoft.com`, userDisplayName: c.user(),
    appDisplayName: c.pick(["Office 365 Exchange Online", "Azure Portal", "Microsoft Teams"]),
    ipAddress: c.ipExt(), clientAppUsed: c.pick(["Browser", "Mobile Apps and Desktop clients"]),
    location: { city: c.pick(["Seattle", "Moscow", "Lagos", "Berlin"]), countryOrRegion: c.pick(["US", "RU", "NG", "DE"]) },
    status: { errorCode: c.pick([0, 0, 50126, 53003]) }, riskLevelDuringSignIn: c.pick(["none", "low", "medium", "high"]),
    conditionalAccessStatus: c.pick(["success", "failure", "notApplied"]), mfaDetail: {},
  },
}), { wrap: false });

def("o365-unified-audit", "cloud", "json", (c) => JSON.stringify({
  CreationTime: c.ts.iso().replace(/\.\d+Z$/, ""), Id: c.uuid(), Operation: c.pick(["UserLoggedIn", "FileDownloaded", "New-InboxRule", "Add-MailboxPermission", "MailItemsAccessed"]),
  OrganizationId: c.uuid(), RecordType: c.pick([15, 6, 8]), ResultStatus: c.pick(["Succeeded", "Failed"]),
  UserKey: c.uuid(), UserType: 0, Workload: c.pick(["AzureActiveDirectory", "SharePoint", "Exchange"]),
  ClientIP: c.ipExt(), UserId: `${c.user()}@corp.onmicrosoft.com`, ObjectId: c.pick(["https://corp.sharepoint.com/sites/Finance/Q4.xlsx", "mailbox"]),
}), { wrap: false });

def("gcp-audit", "cloud", "json", (c) => JSON.stringify({
  protoPayload: {
    "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
    authenticationInfo: { principalEmail: `${c.user()}@corp.iam.gserviceaccount.com` },
    requestMetadata: { callerIp: c.ipExt(), callerSuppliedUserAgent: "google-cloud-sdk" },
    serviceName: c.pick(["cloudresourcemanager.googleapis.com", "storage.googleapis.com", "compute.googleapis.com"]),
    methodName: c.pick(["SetIamPolicy", "storage.buckets.delete", "v1.compute.instances.insert"]),
    resourceName: `projects/corp-${c.int(100, 999)}`,
    status: c.rnd() < 0.2 ? { code: 7, message: "PERMISSION_DENIED" } : {},
  },
  insertId: c.hex(10), resource: { type: "gce_instance" }, timestamp: c.ts.iso(), severity: c.pick(["NOTICE", "ERROR", "INFO"]), logName: "projects/corp/logs/cloudaudit.googleapis.com%2Factivity",
}), { wrap: false });

def("kubernetes-audit", "container", "json", (c) => JSON.stringify({
  kind: "Event", apiVersion: "audit.k8s.io/v1", level: "RequestResponse", auditID: c.uuid(),
  stage: "ResponseComplete", requestURI: c.pick(["/api/v1/namespaces/default/pods", "/api/v1/secrets", "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings"]),
  verb: c.pick(["create", "delete", "get", "list"]),
  user: { username: c.pick([`system:serviceaccount:default:${c.user()}`, `${c.user()}@corp.local`]), groups: ["system:authenticated"] },
  sourceIPs: [c.ipInt()], userAgent: "kubectl/v1.29.0",
  objectRef: { resource: c.pick(["pods", "secrets", "clusterrolebindings"]), namespace: "default", name: `app-${c.int(1, 50)}` },
  responseStatus: { code: c.pick([200, 201, 403, 403]) }, requestReceivedTimestamp: c.ts.iso(), stageTimestamp: c.ts.iso(),
}), { wrap: false });

def("falco-alert", "container", "json", (c) => JSON.stringify({
  output: `${c.ts.iso()}: ${c.pick(["Warning", "Critical", "Notice"])} ${c.pick(["Shell spawned in container", "Sensitive file opened for reading", "Outbound connection to C2 server"])} (user=${c.user()} container_id=${c.hex(6)} image=${c.pick(["nginx:1.25", "alpine:3.19", "app/api:2.1"])})`,
  priority: c.pick(["Warning", "Critical", "Notice"]), rule: c.pick(["Terminal shell in container", "Read sensitive file untrusted", "Unexpected outbound connection"]),
  time: c.ts.iso(), output_fields: { "container.id": c.hex(6), "proc.cmdline": c.pick(["bash", "cat /etc/shadow", "curl http://" + c.badDomain()]), "user.name": c.user(), "fd.sip": c.ipExt() },
  source: "syscall", hostname: c.host(),
}), { wrap: false });

def("docker-daemon", "container", "syslog", (c) =>
  `${c.ts.bsd()} ${c.host()} dockerd[${c.int(500, 9000)}]: time="${c.ts.iso()}" level=${c.pick(["info", "warning", "error"])} msg="${c.pick(["Container start", "OOM killed", "Health check failed"])}" container=${c.hex(12)} image=${c.pick(["nginx:1.25", "redis:7", "app/api:2.1"])}`);

// ── IDENTITY / SSO / MFA ─────────────────────────────────────────────────────

def("okta-syslog", "identity", "json", (c) => JSON.stringify({
  uuid: c.uuid(), published: c.ts.iso(),
  eventType: c.pick(["user.session.start", "user.authentication.auth_via_mfa", "user.account.lock", "policy.lifecycle.update", "user.session.access_admin_app"]),
  version: "0", severity: c.pick(["INFO", "WARN", "ERROR"]),
  displayMessage: c.pick(["User login to Okta", "Authentication of user via MFA", "Max sign in attempts exceeded"]),
  actor: { id: "00u" + c.hex(8), type: "User", alternateId: `${c.user()}@corp.com`, displayName: c.user() },
  client: { userAgent: { rawUserAgent: c.ua(), os: "Windows 10", browser: "CHROME" }, ipAddress: c.ipExt(), geographicalContext: { city: c.pick(["Austin", "Kyiv", "Singapore"]), country: c.pick(["United States", "Ukraine", "Singapore"]) } },
  outcome: { result: c.pick(["SUCCESS", "SUCCESS", "FAILURE"]), reason: c.pick(["", "INVALID_CREDENTIALS", "VERIFICATION_ERROR"]) },
}), { wrap: false });

def("duo-auth", "identity", "json", (c) => JSON.stringify({
  timestamp: c.ts.epoch(), eventtype: "authentication", factor: c.pick(["duo_push", "sms", "phone_call", "bypass_code"]),
  result: c.pick(["success", "success", "denied", "fraud"]), reason: c.pick(["user_approved", "user_marked_fraud", "invalid_passcode", "locked_out"]),
  username: c.user(), access_device: { ip: c.ipExt(), os: c.pick(["Windows", "Mac OS X", "Android"]), location: { city: c.pick(["Denver", "Minsk", "Manila"]), country: c.pick(["US", "BY", "PH"]) } },
  application: { name: c.pick(["VPN", "Okta SSO", "AWS Console"]) }, txid: c.uuid(),
}), { wrap: false });

def("cisco-ise-radius", "identity", "kv", (c) =>
  `${c.ts.bsd()} ${c.host()} CISE_${c.pick(["Passed_Authentications", "Failed_Attempts"])} ${c.int(1000000, 9999999)} 1 0 ${c.ts.iso()} ${c.int(1, 999999)} ${c.pick(["5200 Authentication succeeded", "5400 Authentication failed"])}, ConfigVersionId=${c.int(1, 99)}, Device IP Address=${c.ipInt()}, UserName=${c.user()}, NetworkDeviceName=SW-${c.int(1, 20)}, NAS-IP-Address=${c.ipInt()}, NAS-Port-Type=Ethernet, Calling-Station-ID=00-16-3E-${c.hex(2).toUpperCase()}-${c.hex(2).toUpperCase()}-${c.hex(2).toUpperCase()}, AuthenticationMethod=${c.pick(["MSCHAPV2", "PAP_ASCII", "EAP-TLS"])}, SelectedAccessService=Default Network Access`);

// ── VPN / REMOTE ACCESS ──────────────────────────────────────────────────────

def("cisco-anyconnect-vpn", "vpn", "syslog", (c) =>
  `%ASA-6-113039: Group <${c.pick(["Employees", "Contractors"])}> User <${c.user()}> IP <${c.ipExt()}> AnyConnect parent session started.`);

def("globalprotect-gateway", "vpn", "csv", (c) =>
  `1,${c.ts.slash()},01${c.int(100000, 999999)},GLOBALPROTECT,0,2561,${c.ts.slash()},vsys1,${c.pick(["gateway-auth", "portal-auth", "gateway-connect"])},${c.pick(["login", "connect", "logout"])},${c.pick(["success", "failure"])},${c.user()},corp,${c.ipExt()},${c.ipInt()},${c.pick(["Windows 10", "macOS 14", "iOS 17"])},GP-Gateway-${c.int(1, 4)},${c.int(1, 999)},${c.pick(["Authentication failed", ""])}`);

def("openvpn-server", "vpn", "syslog", (c) =>
  `${c.ts.bsd()} ${c.host()} openvpn[${c.int(1000, 9000)}]: ${c.ipExt()}:${c.ephPort()} [${c.user()}] ${c.pick(["Peer Connection Initiated", "TLS Error: TLS handshake failed", "VERIFY ERROR: depth=0"])} with [AF_INET]${c.ipExt()}:${c.ephPort()}`);

// ── EDR / ENDPOINT ───────────────────────────────────────────────────────────

def("crowdstrike-detection", "edr", "json", (c) => JSON.stringify({
  metadata: { customerIDString: c.hex(16), offset: c.int(1, 999999), eventType: "DetectionSummaryEvent", eventCreationTime: c.ts.epochMs(), version: "1.0" },
  event: {
    ProcessStartTime: c.ts.epoch(), ComputerName: c.host(), UserName: c.user(), DetectName: c.pick(["Credential Dumping", "Malicious Document", "Suspicious PowerShell", "Ransomware Behavior"]),
    DetectDescription: c.pick(["A process attempted to dump credentials from LSASS", "Encoded PowerShell command detected", "Mass file encryption detected"]),
    Severity: c.pick([2, 5, 8, 10]), SeverityName: c.pick(["Low", "Medium", "High", "Critical"]),
    FileName: c.pick(["powershell.exe", "rundll32.exe", "mimikatz.exe", "wscript.exe"]), FilePath: "\\Device\\HarddiskVolume2\\Windows\\System32",
    CommandLine: c.pick(["powershell -nop -w hidden -enc SQBFAFgA", "rundll32 comsvcs.dll,MiniDump 624", "vssadmin delete shadows /all /quiet"]),
    SHA256String: c.sha256(), MD5String: c.hex(32), LocalIP: c.ipInt(), MachineDomain: "CORP",
    Tactic: c.pick(["Credential Access", "Defense Evasion", "Execution", "Impact"]), Technique: c.pick(["OS Credential Dumping", "Obfuscated Files or Information", "Command and Scripting Interpreter"]),
  },
}), { wrap: false });

def("sentinelone-threat", "edr", "json", (c) => JSON.stringify({
  id: String(c.int(100000000, 999999999)), createdAt: c.ts.iso(),
  threatInfo: {
    threatName: c.pick(["Trojan.GenericKD", "Ransom.Lockbit", "HackTool.Mimikatz"]), classification: c.pick(["Trojan", "Ransomware", "Hacktool"]),
    confidenceLevel: c.pick(["malicious", "suspicious"]), mitigationStatus: c.pick(["mitigated", "not_mitigated", "marked_as_benign"]),
    sha256: c.sha256(), filePath: `C:\\Users\\${c.user()}\\AppData\\Local\\Temp\\${c.pick(["a.exe", "svchost.exe", "update.dll"])}`,
    initiatedBy: "agent_policy", incidentStatus: c.pick(["unresolved", "in_progress"]),
  },
  agentRealtimeInfo: { agentComputerName: c.host(), agentOsName: "Windows 10 Pro", agentIp: c.ipInt(), agentDomain: "CORP" },
  agentDetectionInfo: { agentIpV4: c.ipInt(), agentLastLoggedInUserName: c.user() },
}), { wrap: false });

def("carbonblack-alert", "edr", "json", (c) => JSON.stringify({
  type: "CB_ANALYTICS", id: c.uuid(), create_time: c.ts.iso(), device_name: c.host(), device_username: `CORP\\${c.user()}`,
  device_external_ip: c.ipExt(), device_internal_ip: c.ipInt(), severity: c.int(1, 10),
  reason: c.pick(["The application powershell.exe invoked another application", "Suspicious injection into lsass.exe"]),
  threat_id: c.hex(32), process_name: c.pick(["powershell.exe", "rundll32.exe", "cmd.exe"]), process_sha256: c.sha256(),
  policy_applied: c.pick(["APPLIED", "NOT_APPLIED"]), sensor_action: c.pick(["TERMINATE", "DENY", "ALLOW"]),
  threat_indicators: [{ process_name: "powershell.exe", ttps: [c.pick(["MITRE_T1059_001_POWERSHELL", "MITRE_T1003_LSASS", "POLICY_TERMINATE"])] }],
}), { wrap: false });

def("osquery-result", "endpoint", "json", (c) => JSON.stringify({
  name: c.pick(["pack/incident-response/listening_ports", "pack/it-compliance/users", "pack/osquery-monitoring/processes"]),
  hostIdentifier: c.host(), calendarTime: c.ts.utcString(), unixTime: c.ts.epoch(), epoch: 0, counter: c.int(1, 9999),
  action: c.pick(["added", "removed"]),
  columns: { pid: String(c.int(100, 40000)), name: c.pick(["nc", "python3", "sshd"]), port: String(c.svcPort()), address: c.ipInt(), user: c.user() },
}), { wrap: false });

// ── EMAIL ────────────────────────────────────────────────────────────────────

def("proofpoint-tap", "email", "json", (c) => JSON.stringify({
  GUID: c.uuid(), QID: c.hex(12), messageID: `<${c.uuid()}@corp.com>`, messageTime: c.ts.iso(),
  sender: `${c.user()}@${c.badDomain()}`, recipient: [`${c.user()}@corp.com`], fromAddress: [`${c.user()}@${c.badDomain()}`],
  subject: c.pick(["Invoice overdue - action required", "Your package could not be delivered", "Password expiry notice"]),
  senderIP: c.ipExt(), phishScore: c.int(0, 100), spamScore: c.int(0, 100), malwareScore: c.int(0, 100), impostorScore: c.int(0, 100),
  quarantineFolder: c.pick(["Phish", "Malware", ""]), threatsInfoMap: [{ threat: c.badDomain(), threatType: c.pick(["url", "attachment"]), classification: c.pick(["phish", "malware", "spam"]), threatStatus: "active" }],
}), { wrap: false });

def("mimecast-email", "email", "kv", (c) =>
  `${c.ts.bsd()} ${c.host()} mimecast: datetime=${c.ts.iso()} aCode=${c.hex(10)} acc=C${c.int(1000, 9999)} action=${c.pick(["Hold", "Rej", "Acc"])} senderDomain=${c.badDomain()} sender=${c.user()}@${c.badDomain()} rcpt=${c.user()}@corp.com subject="${c.pick(["Urgent wire transfer", "Shared document", "Re: Invoice"])}" msgid=<${c.uuid()}@corp.com> route=inbound virusFound=${c.pick(["no", "yes"])} spamScore=${c.int(0, 10)} attSize=${c.int(1000, 9000000)}`);

def("exchange-message-trace", "email", "csv", (c) =>
  `${c.ts.iso()},${c.user()}@${c.badDomain()},${c.user()}@corp.com,${c.pick(["Invoice", "Meeting request", "Payroll update"])},<${c.uuid()}@corp.com>,${c.pick(["Delivered", "FilteredAsSpam", "Quarantined", "Failed"])},${c.int(1000, 900000)},${c.ipExt()},${c.ipInt()}`);

// ── DATA / DB / DLP ──────────────────────────────────────────────────────────

def("mysql-audit", "database", "json", (c) => JSON.stringify({
  timestamp: c.ts.utcString(), name: c.pick(["Query", "Connect", "Quit"]), record: `${c.int(1, 99999)}_${c.ts.iso()}`,
  connection_id: String(c.int(1, 99999)), status: c.pick([0, 0, 1045]),
  user: `${c.user()}[${c.user()}] @ ${c.host()} [${c.ipInt()}]`, priv_user: c.user(), host: c.host(), ip: c.ipInt(),
  sqltext: c.pick(["SELECT * FROM customers WHERE ssn IS NOT NULL", "GRANT ALL PRIVILEGES ON *.* TO 'app'@'%'", "DROP TABLE audit_log", "SELECT card_number FROM payments LIMIT 10000"]),
  command_class: c.pick(["select", "grant", "drop_table"]),
}), { wrap: false });

def("postgres-log", "database", "raw", (c) =>
  `${c.ts.slash()} UTC [${c.int(100, 40000)}] ${c.user()}@corpdb ${c.pick(["LOG", "FATAL", "ERROR"])}:  ${c.pick(["connection authorized: user=" + c.user() + " database=corpdb SSL=on", "password authentication failed for user \"" + c.user() + "\"", "statement: SELECT * FROM pg_shadow", "permission denied for table customers"])}`);

def("varonis-dlp", "dlp", "kv", (c) =>
  `${c.ts.bsd()} ${c.host()} Varonis: eventTime=${c.ts.iso()} eventType="${c.pick(["File Access", "Mass Delete", "Permission Change", "Sensitive Data Access"])}" user="CORP\\${c.user()}" clientIP=${c.ipInt()} filePath="\\\\fileserver\\Finance\\${c.pick(["Payroll_2026.xlsx", "M&A_Notes.docx", "customers.csv"])}" fileServer="fileserver01" operation="${c.pick(["Read", "Write", "Delete", "Rename"])}" result="${c.pick(["Success", "Denied"])}" sensitivity="${c.pick(["PII", "PCI", "Confidential"])}" alertSeverity="${c.pick(["High", "Medium", "Low"])}" fileCount=${c.int(1, 5000)}`);

def("netskope-dlp", "dlp", "json", (c) => JSON.stringify({
  timestamp: c.ts.epoch(), type: "nspolicy", alert_type: "DLP", app: c.pick(["Google Drive", "Dropbox", "Box", "OneDrive"]),
  user: `${c.user()}@corp.com`, srcip: c.ipExt(), dstip: c.ipInt(), activity: c.pick(["Upload", "Download", "Share"]),
  dlp_profile: c.pick(["PCI-DSS", "PII-US", "Source Code"]), dlp_incident_id: String(c.int(100000, 999999)),
  file_name: c.pick(["customers.csv", "keys.pem", "q4-forecast.xlsx"]), file_size: c.int(1000, 90000000),
  action: c.pick(["block", "alert", "user alert"]), severity: c.pick(["high", "medium", "low"]), object_type: "File",
}), { wrap: false });

// ── DNS / DHCP / INFRA ───────────────────────────────────────────────────────

def("bind-query", "dns", "syslog", (c) =>
  `${c.ts.bsd()} ${c.host()} named[${c.int(500, 9000)}]: client @0x${c.hex(8)} ${c.ipInt()}#${c.ephPort()} (${c.pick([c.badDomain(), "www.example.com", "login.microsoftonline.com"])}): query: ${c.pick([c.badDomain(), "www.example.com"])} IN ${c.pick(["A", "AAAA", "TXT", "MX"])} + (${c.ipInt()})`);

def("windows-dns-debug", "dns", "raw", (c) =>
  `${c.ts.slash()} 0x${c.hex(4)} PACKET  0x${c.hex(8)} UDP Rcv ${c.ipInt()}   ${c.hex(4)} Q [0001   D   NOERROR] ${c.pick(["A", "AAAA", "TXT"])}     (3)${c.badDomain().split(".").join("(3)")}(0)`);

def("dhcp-lease", "network", "csv", (c) =>
  `${c.int(10, 36)},${c.ts.date()},${c.ts.time()},${c.pick(["Assign", "Renew", "Release", "Conflict"])},${c.ipInt()},${c.host()}.corp.local,${c.hex(12).toUpperCase()},,${c.int(100000, 999999)},0,,,,0x0,,,,0`);

// ── OT / ICS / PHYSICAL ──────────────────────────────────────────────────────

def("ot-modbus-alert", "ot", "kv", (c) =>
  `${c.ts.bsd()} ${c.host()} ot-monitor: timestamp=${c.ts.iso()} protocol=modbus src_ip=${c.ipInt()} dst_ip=${c.ipInt()} function_code=${c.pick([1, 3, 5, 6, 16])} unit_id=${c.int(1, 247)} event="${c.pick(["Unauthorized write to coil", "Firmware download attempt", "Scan of holding registers"])}" severity=${c.pick(["high", "critical", "medium"])} asset="PLC-${c.int(1, 40)}" zone="${c.pick(["Level1-Control", "Level2-Supervisory"])}" action=${c.pick(["alert", "block"])}`);

def("physical-badge-access", "physical", "kv", (c) =>
  `${c.ts.bsd()} ${c.host()} accesscontrol: event_time=${c.ts.iso()} event_type="${c.pick(["access_granted", "access_denied", "door_forced", "badge_not_found"])}" badge_id=${c.int(100000, 999999)} user="${c.user()}" door="${c.pick(["DataCenter-East", "Lobby-Main", "Server-Room-2"])}" reader_id=RDR-${c.int(1, 60)} site="HQ" result="${c.pick(["granted", "denied"])}" reason="${c.pick(["valid_credential", "expired_credential", "no_access_rights", "after_hours"])}"`);

// ── SAAS / DEV ───────────────────────────────────────────────────────────────

def("github-audit", "saas", "json", (c) => JSON.stringify({
  "@timestamp": c.ts.epochMs(), action: c.pick(["repo.destroy", "org.add_member", "protected_branch.destroy", "personal_access_token.create", "repo.change_visibility"]),
  actor: c.user(), actor_ip: c.ipExt(), org: "corp-eng", repo: `corp-eng/${c.pick(["payments", "infra", "web"])}`,
  user: c.user(), visibility: c.pick(["private", "public"]), _document_id: c.hex(16),
}), { wrap: false });

def("slack-audit", "saas", "json", (c) => JSON.stringify({
  id: c.hex(12), date_create: c.ts.epoch(), action: c.pick(["user_login", "user_login_failed", "file_downloaded", "app_installed", "channel_created"]),
  actor: { type: "user", user: { id: "U" + c.hex(8).toUpperCase(), name: c.user(), email: `${c.user()}@corp.com` } },
  entity: { type: "workspace", workspace: { id: "T" + c.hex(8).toUpperCase(), name: "corp" } },
  context: { ip_address: c.ipExt(), ua: c.ua(), location: { type: "workspace", name: "corp" } },
}), { wrap: false });

def("salesforce-event", "saas", "csv", (c) =>
  `"${c.ts.iso()}","${c.pick(["Login", "ReportExport", "ApiTotalUsage", "LightningError"])}","${c.hex(15)}","${c.user()}@corp.com","${c.ipExt()}","${c.pick(["Success", "Failed"])}","${c.pick(["Chrome", "Firefox", "Salesforce Mobile"])}","${c.int(1, 90000)}","${c.pick(["Standard", "Partner", "API"])}"`);

// ── VULN / THREAT INTEL ──────────────────────────────────────────────────────

def("tenable-vuln", "vuln", "json", (c) => JSON.stringify({
  asset: { hostname: c.host(), ipv4: c.ipInt(), uuid: c.uuid(), operating_system: [c.pick(["Windows Server 2019", "Ubuntu 22.04", "RHEL 9"])] },
  plugin: { id: c.int(10000, 200000), name: c.pick(["Log4Shell Remote Code Execution", "OpenSSH < 9.6 Vulnerability", "SMB Signing Not Required"]), family: c.pick(["Web Servers", "Misc.", "Windows"]), cve: [c.cve()], cvss3_base_score: (c.int(10, 100) / 10).toFixed(1) },
  severity: c.pick(["critical", "high", "medium", "low"]), state: c.pick(["OPEN", "REOPENED", "FIXED"]),
  first_found: c.ts.iso(), last_found: c.ts.iso(), port: { port: c.svcPort(), protocol: "TCP" },
}), { wrap: false });

def("threat-intel-match", "intel", "kv", (c) =>
  `${c.ts.bsd()} ${c.host()} ti-gateway: time=${c.ts.iso()} feed="${c.pick(["abuse.ch", "AlienVault OTX", "MISP-internal"])}" indicator="${c.pick([c.badIp(), c.badDomain(), c.sha256()])}" indicator_type="${c.pick(["ipv4", "domain", "sha256"])}" confidence=${c.int(50, 100)} severity="${c.pick(["high", "critical", "medium"])}" src_ip=${c.ipInt()} dst_ip=${c.badIp()} action="${c.pick(["blocked", "alerted"])}" campaign="${c.pick(["APT29", "TA505", "Unattributed"])}" ttp="${c.pick(["T1071.001", "T1566.002", "T1041"])}"`);

// ── AI CONTROL PLANE ─────────────────────────────────────────────────────────

def("ai-model-invocation", "ai", "json", (c) => JSON.stringify({
  timestamp: c.ts.iso(), eventSource: c.pick(["bedrock.amazonaws.com", "openai.azure.com", "aiplatform.googleapis.com"]),
  eventName: c.pick(["InvokeModel", "ChatCompletions_Create", "PredictionService.Predict"]),
  modelId: c.pick(["anthropic.claude-3-5-sonnet", "gpt-4o", "gemini-1.5-pro"]),
  identity: { principal: `${c.user()}@corp.com`, apiKeyId: "key_" + c.hex(8) }, sourceIPAddress: c.ipExt(),
  inputTokens: c.int(50, 20000), outputTokens: c.int(10, 4000),
  guardrailAction: c.pick(["NONE", "NONE", "INTERVENED"]), guardrailReason: c.pick(["", "PROMPT_ATTACK", "SENSITIVE_INFORMATION"]),
  requestId: c.uuid(),
}), { wrap: false });

def("mcp-tool-call", "ai", "json", (c) => JSON.stringify({
  timestamp: c.ts.iso(), component: "mcp-server", server: c.pick(["filesystem", "shell", "database"]),
  method: c.pick(["tools/call", "resources/read", "sampling/createMessage"]),
  tool: c.pick(["execute_command", "read_file", "query"]),
  arguments: { command: c.pick(["cat /etc/shadow", "ls -la /", "curl http://" + c.badDomain()]) },
  client: { name: "agent-runtime", version: "1.4.0", ip: c.ipInt() }, user: `${c.user()}@corp.com`,
  result: c.pick(["ok", "denied"]), risk: c.pick(["low", "medium", "high"]), session_id: c.uuid(),
}), { wrap: false });

export const TEMPLATES = T;

/** Distinct family names across the built-in template set. */
export const TEMPLATE_FAMILIES = [...new Set(T.map((t) => t.family))].sort();

/** Distinct wire formats across the built-in template set. */
export const TEMPLATE_FORMATS = [...new Set(T.map((t) => t.format))].sort();
